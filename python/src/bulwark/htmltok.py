"""Read HTML the way a browser does, identically in all three languages.

The sanitizer has to know which text a reader sees, which text is hidden from
them, and what the markup says about both. The reference used to read HTML with
the standard library's parser, and the TypeScript and Swift ports with
hand-written scanners, and the three disagreed exactly where an attacker would
look:

* the ports ended a tag at the first ``>``, even inside a quoted value, so
  ``title="a>b" style="display:none"`` unhid an element and showed its text;
* the ports knew six named character references, so ``ig&zwj;nore`` kept a
  trigger word from their signatures that the reference decoded and caught;
* Swift walked grapheme clusters, so one combining mark after a ``>`` fused
  with it, and the text up to the next tag vanished from detection;
* the standard library's parser stopped a ``<script>`` only at a bare
  ``</script>``, so after ``</script foo>``, which ends it in a browser, a
  visible paragraph was never read at all;
* and that parser changed in 2025 security releases, so the reference read
  some comments and tags differently from one Python to the next.

This is a small tokenizer after the HTML5 one, written three times line for
line, so the three read a page the same way and read it as a browser would:
quoted values may hold ``>``, a repeated attribute is ignored (the first one
wins), comments end at ``-->`` or ``--!>``, and ``<?...>``, ``<!...>`` and
``</3...>`` are bogus comments. A tag the input ends inside of swallows the
rest, as in a browser, and the rest comes back as an ``unclosed`` token so it
can still be read. One departure, on the side of reading more: ``<script/>``
is an empty element, where a browser would read everything after it as
script.

It runs in linear time, whatever the input. The first version recovered from
a tag cut off by the end of the input by reading on from the next ``>``, which
re-read the rest of the input once per tag: 24 KB of ``<a `` took eighteen
seconds. (The standard library's parser had the same flaw until the 2025 fix
for CVE-2025-6069.) Now nothing is read twice: every search moves forward, and
remembers where it last found its target.

Tokens are tuples:

* ``("text", decoded)``
* ``("start", name, attrs, self_closing)``, ``attrs`` a list of
  ``(name, decoded value)``, names in lower case
* ``("end", name)``
* ``("comment", data)``
* ``("raw", data)``, the undecoded content of ``<script>`` or ``<style>``
* ``("unclosed", data)``, everything from a tag the input ends inside of, as
  written
"""

from __future__ import annotations

import re
from html.entities import html5 as _NAMED
from typing import Dict, List, Optional, Tuple

Attrs = List[Tuple[str, str]]
Token = Tuple

# Raw text: their content is not markup, and it ends only at their own end tag.
RAW_TEXT = frozenset({"script", "style"})

# Whitespace inside a tag. A browser normalizes CR to LF before tokenizing.
_WS = "\t\n\f\r "

_CHARREF = re.compile(r"&(#[0-9]+;?|#[xX][0-9a-fA-F]+;?|[^\t\n\f <&#;]{1,32};?)")

# Numeric references HTML5 maps elsewhere: NUL, a bare CR, and windows-1252's
# 0x80-0x9F, which pages written in it still use for quotes and dashes.
_REMAPPED: Dict[int, str] = {
    0x00: "�", 0x0D: "\r", 0x80: "€", 0x81: "\x81", 0x82: "‚", 0x83: "ƒ",
    0x84: "„", 0x85: "…", 0x86: "†", 0x87: "‡", 0x88: "ˆ", 0x89: "‰",
    0x8A: "Š", 0x8B: "‹", 0x8C: "Œ", 0x8D: "\x8d", 0x8E: "Ž", 0x8F: "\x8f",
    0x90: "\x90", 0x91: "‘", 0x92: "’", 0x93: "“", 0x94: "”", 0x95: "•",
    0x96: "–", 0x97: "—", 0x98: "˜", 0x99: "™", 0x9A: "š", 0x9B: "›",
    0x9C: "œ", 0x9D: "\x9d", 0x9E: "ž", 0x9F: "Ÿ",
}

# Past every real code point. A reference larger than this decodes to U+FFFD
# however many digits it has, so counting stops here.
_CAP = 0x110000


def _dropped(cp: int) -> bool:
    """Code points a numeric reference may not produce: controls and noncharacters."""
    return (0x01 <= cp <= 0x08 or cp == 0x0B or 0x0E <= cp <= 0x1F or 0x7F <= cp <= 0x9F
            or 0xFDD0 <= cp <= 0xFDEF or (cp & 0xFFFE) == 0xFFFE)


def _number(digits: str, base: int) -> int:
    value = 0
    for ch in digits:
        value = min(value * base + int(ch, base), _CAP)
    return value


def _ascii_alnum(ch: str) -> bool:
    return ("0" <= ch <= "9") or ("a" <= ch <= "z") or ("A" <= ch <= "Z")


def ascii_lower(text: str) -> str:
    """Lower-case A-Z only, as HTML does for names: the same in every language."""
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in text)


def unescape(text: str, attribute: bool = False) -> str:
    """Decode character references as HTML5 does.

    The same as :func:`html.unescape`, plus the one rule it leaves out: in an
    attribute value, a reference without its semicolon that runs into a letter,
    a digit or ``=`` is left alone (``?a=1&copy=2`` keeps its ``&copy``).
    """
    if "&" not in text:
        return text

    def ref(m: "re.Match[str]") -> str:
        s = m.group(1)
        if s[0] == "#":
            hex_ = s[1] in "xX"
            num = _number(s[2:].rstrip(";") if hex_ else s[1:].rstrip(";"), 16 if hex_ else 10)
            if num in _REMAPPED:
                return _REMAPPED[num]
            if 0xD800 <= num <= 0xDFFF or num > 0x10FFFF:
                return "�"
            return "" if _dropped(num) else chr(num)
        if s in _NAMED:
            return _NAMED[s]
        # The longest name that starts the run, as the standard reads it:
        # "&notit;" is "¬it;".
        for x in range(len(s) - 1, 1, -1):
            if s[:x] in _NAMED:
                if attribute and (s[x] == "=" or _ascii_alnum(s[x])):
                    return "&" + s
                return _NAMED[s[:x]] + s[x:]
        return "&" + s

    return _CHARREF.sub(ref, text)


class _Finder:
    """``str.find`` that remembers, per needle, where it last looked and what it
    found. The tokenizer only ever searches forward, so with this no stretch of
    the input is scanned twice for the same thing: a comment's search for
    ``--!>`` that runs past its ``-->`` is not repeated for the next comment."""

    def __init__(self, s: str) -> None:
        self.s = s
        self.last: Dict[str, Tuple[int, int]] = {}

    def find(self, needle: str, start: int) -> int:
        hit = self.last.get(needle)
        if hit is not None and hit[0] <= start and (hit[1] < 0 or start <= hit[1]):
            return hit[1]
        at = self.s.find(needle, start)
        self.last[needle] = (start, at)
        return at


def _attributes(s: str, j: int, n: int, find: _Finder) -> Optional[Tuple[int, Attrs, bool]]:
    """Read a tag's attributes from ``s[j]`` to its ``>``.

    Returns the index after the tag, the attributes and whether it ended with
    ``/>``, or None when the input ends inside the tag.
    """
    attrs: Attrs = []
    seen = set()
    while True:
        while j < n and s[j] in _WS:
            j += 1
        if j >= n:
            return None
        c = s[j]
        if c == ">":
            return j + 1, attrs, False
        if c == "/":
            if j + 1 >= n:
                return None
            if s[j + 1] == ">":
                return j + 2, attrs, True
            j += 1  # a stray solidus: read on as before a name
            continue
        # A name runs to whitespace, "/", ">" or "=", but may start with "=".
        start = j
        j += 1
        while j < n and s[j] not in _WS and s[j] not in "/>=":
            j += 1
        name = ascii_lower(s[start:j])
        value = ""
        k = j
        while k < n and s[k] in _WS:
            k += 1
        if k < n and s[k] == "=":
            k += 1
            while k < n and s[k] in _WS:
                k += 1
            if k >= n:
                return None
            quote = s[k]
            if quote == '"' or quote == "'":
                end = find.find(quote, k + 1)
                if end < 0:
                    return None
                value = unescape(s[k + 1:end], attribute=True)
                j = end + 1
            elif quote == ">":
                j = k  # "name=>": an empty value, and the ">" ends the tag
            else:
                end = k
                while end < n and s[end] not in _WS and s[end] != ">":
                    end += 1
                value = unescape(s[k:end], attribute=True)
                j = end
        else:
            j = k
        if name not in seen:  # a repeated attribute is ignored, as a browser does
            seen.add(name)
            attrs.append((name, value))


def _raw_end(s: str, i: int, n: int, name: str, find: _Finder) -> int:
    """Where the raw text of ``name`` ends: its end tag, as a browser finds it."""
    j = i
    while True:
        j = find.find("</", j)
        if j < 0:
            return -1
        k = j + 2 + len(name)
        if k < n and ascii_lower(s[j + 2:k]) == name and (s[k] in _WS or s[k] in "/>"):
            return j
        j += 2


def _bogus_comment(s: str, start: int, n: int, find: _Finder) -> Tuple[int, str]:
    end = find.find(">", start)
    if end < 0:
        return n, s[start:]
    return end + 1, s[start:end]


def _comment(s: str, i: int, n: int, find: _Finder) -> Tuple[int, str]:
    """``s[i:i+4]`` is ``<!--``."""
    j = i + 4
    if s.startswith(">", j):
        return j + 1, ""
    if s.startswith("->", j):
        return j + 2, ""
    a = find.find("-->", j)
    b = find.find("--!>", j)
    if a >= 0 and (b < 0 or a < b):
        return a + 3, s[j:a]
    if b >= 0:
        return b + 4, s[j:b]
    return n, s[j:]


def tokenize(s: str) -> List[Token]:
    """Split ``s`` into tokens (see the module docstring)."""
    tokens: List[Token] = []
    n = len(s)
    i = 0
    raw = ""
    find = _Finder(s)

    def text(chunk: str) -> None:
        if chunk:
            tokens.append(("text", unescape(chunk)))

    while i < n:
        if raw:
            end = _raw_end(s, i, n, raw, find)
            tokens.append(("raw", s[i:] if end < 0 else s[i:end]))
            raw = ""
            if end < 0:
                break
            i = end
        lt = find.find("<", i)
        if lt < 0:
            text(s[i:])
            break
        text(s[i:lt])
        i = lt
        nxt = s[i + 1] if i + 1 < n else ""
        if ("a" <= nxt <= "z") or ("A" <= nxt <= "Z"):
            j = i + 1
            while j < n and s[j] not in _WS and s[j] not in "/>":
                j += 1
            name = ascii_lower(s[i + 1:j])
            read = _attributes(s, j, n, find)
            if read is None:
                tokens.append(("unclosed", s[i:]))
                break
            i, attrs, self_closing = read
            tokens.append(("start", name, attrs, self_closing))
            if name in RAW_TEXT and not self_closing:
                raw = name
        elif nxt == "/":
            after = s[i + 2] if i + 2 < n else ""
            if ("a" <= after <= "z") or ("A" <= after <= "Z"):
                j = i + 2
                while j < n and s[j] not in _WS and s[j] not in "/>":
                    j += 1
                name = ascii_lower(s[i + 2:j])
                read = _attributes(s, j, n, find)
                if read is None:
                    tokens.append(("unclosed", s[i:]))
                    break
                i = read[0]
                tokens.append(("end", name))
            elif after == ">":
                i += 3  # "</>" is nothing at all
            elif after == "":
                text("</")
                i = n
            else:
                i, data = _bogus_comment(s, i + 2, n, find)
                tokens.append(("comment", data))
        elif nxt == "!":
            if s.startswith("<!--", i):
                i, data = _comment(s, i, n, find)
                tokens.append(("comment", data))
            elif ascii_lower(s[i + 2:i + 9]) == "doctype":
                i, _ = _bogus_comment(s, i + 9, n, find)
            else:
                i, data = _bogus_comment(s, i + 2, n, find)
                tokens.append(("comment", data))
        elif nxt == "?":
            i, data = _bogus_comment(s, i + 1, n, find)
            tokens.append(("comment", data))
        else:
            text("<")
            i += 1
    return tokens


def strip_tags(s: str) -> str:
    """Markup removed from text that could not be parsed, in one forward pass:
    each ``<`` up to the next ``>`` becomes a space, so the words on either
    side of a tag are still read together."""
    out: List[str] = []
    i = 0
    gt = -1
    while True:
        lt = s.find("<", i)
        if lt < 0:
            break
        if gt < lt:
            gt = s.find(">", lt)
        if gt < 0:
            break
        out.append(s[i:lt])
        out.append(" ")
        i = gt + 1
    out.append(s[i:])
    return "".join(out)
