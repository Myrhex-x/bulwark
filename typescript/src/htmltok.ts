/**
 * Read HTML the way a browser does, identically in all three languages.
 *
 * A line-for-line port of the reference's `bulwark/htmltok.py`, which explains
 * why it exists: the three implementations used to read markup differently,
 * and every difference was a place to hide a payload from one of them.
 *
 * Indexes are UTF-16 code units where Python's are code points. Every
 * delimiter is ASCII, so the two agree on where each token starts and ends;
 * the one count that matters, the 32-character limit on a reference's name,
 * is kept by the `u` flag in the decoder's pattern.
 */

import { unescapeHtml } from "./decode.js";

export type Attrs = [string, string][];

export type Token =
  | { kind: "text"; text: string }
  | { kind: "start"; name: string; attrs: Attrs; selfClosing: boolean }
  | { kind: "end"; name: string }
  | { kind: "comment"; text: string }
  | { kind: "raw"; text: string }
  /** Everything from a tag the input ends inside of, as written. */
  | { kind: "unclosed"; text: string };

/** Raw text: their content is not markup, and ends only at their own end tag. */
export const RAW_TEXT = new Set(["script", "style"]);

// Whitespace inside a tag. A browser normalizes CR to LF before tokenizing.
const WS = "\t\n\f\r ";

const isWs = (c: string): boolean => c !== "" && WS.includes(c);
const isAlpha = (c: string): boolean => (c >= "a" && c <= "z") || (c >= "A" && c <= "Z");
/** Lower-case A-Z only, as HTML does for names: the same in every language. */
export const asciiLower = (s: string): string => s.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32));

/**
 * `indexOf` that remembers, per needle, where it last looked and what it found.
 * The tokenizer only ever searches forward, so with this no stretch of the
 * input is scanned twice for the same thing, and reading stays linear.
 */
class Finder {
  private readonly last = new Map<string, [number, number]>();
  constructor(private readonly s: string) {}

  find(needle: string, start: number): number {
    const hit = this.last.get(needle);
    if (hit && hit[0] <= start && (hit[1] < 0 || start <= hit[1])) return hit[1];
    const at = this.s.indexOf(needle, start);
    this.last.set(needle, [start, at]);
    return at;
  }
}

/**
 * Read a tag's attributes from `s[j]` to its `>`. Returns the index after the
 * tag, the attributes and whether it ended with `/>`, or null when the input
 * ends inside the tag.
 */
function attributes(s: string, j: number, n: number, find: Finder): [number, Attrs, boolean] | null {
  const attrs: Attrs = [];
  const seen = new Set<string>();
  for (;;) {
    while (j < n && isWs(s[j]!)) j++;
    if (j >= n) return null;
    const c = s[j]!;
    if (c === ">") return [j + 1, attrs, false];
    if (c === "/") {
      if (j + 1 >= n) return null;
      if (s[j + 1] === ">") return [j + 2, attrs, true];
      j++; // a stray solidus: read on as before a name
      continue;
    }
    // A name runs to whitespace, "/", ">" or "=", but may start with "=".
    const start = j;
    j++;
    while (j < n && !isWs(s[j]!) && s[j] !== "/" && s[j] !== ">" && s[j] !== "=") j++;
    const name = asciiLower(s.slice(start, j));
    let value = "";
    let k = j;
    while (k < n && isWs(s[k]!)) k++;
    if (k < n && s[k] === "=") {
      k++;
      while (k < n && isWs(s[k]!)) k++;
      if (k >= n) return null;
      const quote = s[k]!;
      if (quote === '"' || quote === "'") {
        const end = find.find(quote, k + 1);
        if (end < 0) return null;
        value = unescapeHtml(s.slice(k + 1, end), true);
        j = end + 1;
      } else if (quote === ">") {
        j = k; // "name=>": an empty value, and the ">" ends the tag
      } else {
        let end = k;
        while (end < n && !isWs(s[end]!) && s[end] !== ">") end++;
        value = unescapeHtml(s.slice(k, end), true);
        j = end;
      }
    } else {
      j = k;
    }
    if (!seen.has(name)) {
      // a repeated attribute is ignored, as a browser does
      seen.add(name);
      attrs.push([name, value]);
    }
  }
}

/** Where the raw text of `name` ends: its end tag, as a browser finds it. */
function rawEnd(s: string, i: number, n: number, name: string, find: Finder): number {
  let j = i;
  for (;;) {
    j = find.find("</", j);
    if (j < 0) return -1;
    const k = j + 2 + name.length;
    if (k < n && asciiLower(s.slice(j + 2, k)) === name && (isWs(s[k]!) || s[k] === "/" || s[k] === ">")) return j;
    j += 2;
  }
}

function bogusComment(s: string, start: number, n: number, find: Finder): [number, string] {
  const end = find.find(">", start);
  if (end < 0) return [n, s.slice(start)];
  return [end + 1, s.slice(start, end)];
}

/** `s.slice(i, i + 4)` is `<!--`. */
function comment(s: string, i: number, n: number, find: Finder): [number, string] {
  const j = i + 4;
  if (s.startsWith(">", j)) return [j + 1, ""];
  if (s.startsWith("->", j)) return [j + 2, ""];
  const a = find.find("-->", j);
  const b = find.find("--!>", j);
  if (a >= 0 && (b < 0 || a < b)) return [a + 3, s.slice(j, a)];
  if (b >= 0) return [b + 4, s.slice(j, b)];
  return [n, s.slice(j)];
}

/** Split `s` into tokens, as the reference's `htmltok.tokenize` does. */
export function tokenize(s: string): Token[] {
  const tokens: Token[] = [];
  const n = s.length;
  let i = 0;
  let raw = "";
  const find = new Finder(s);

  const text = (chunk: string): void => {
    if (chunk) tokens.push({ kind: "text", text: unescapeHtml(chunk) });
  };

  while (i < n) {
    if (raw) {
      const end = rawEnd(s, i, n, raw, find);
      tokens.push({ kind: "raw", text: end < 0 ? s.slice(i) : s.slice(i, end) });
      raw = "";
      if (end < 0) break;
      i = end;
    }
    const lt = find.find("<", i);
    if (lt < 0) {
      text(s.slice(i));
      break;
    }
    text(s.slice(i, lt));
    i = lt;
    const next = i + 1 < n ? s[i + 1]! : "";
    if (isAlpha(next)) {
      let j = i + 1;
      while (j < n && !isWs(s[j]!) && s[j] !== "/" && s[j] !== ">") j++;
      const name = asciiLower(s.slice(i + 1, j));
      const read = attributes(s, j, n, find);
      if (read === null) {
        tokens.push({ kind: "unclosed", text: s.slice(i) });
        break;
      }
      const [after, attrs, selfClosing] = read;
      i = after;
      tokens.push({ kind: "start", name, attrs, selfClosing });
      if (RAW_TEXT.has(name) && !selfClosing) raw = name;
    } else if (next === "/") {
      const after = i + 2 < n ? s[i + 2]! : "";
      if (isAlpha(after)) {
        let j = i + 2;
        while (j < n && !isWs(s[j]!) && s[j] !== "/" && s[j] !== ">") j++;
        const name = asciiLower(s.slice(i + 2, j));
        const read = attributes(s, j, n, find);
        if (read === null) {
          tokens.push({ kind: "unclosed", text: s.slice(i) });
          break;
        }
        i = read[0];
        tokens.push({ kind: "end", name });
      } else if (after === ">") {
        i += 3; // "</>" is nothing at all
      } else if (after === "") {
        text("</");
        i = n;
      } else {
        const [end, data] = bogusComment(s, i + 2, n, find);
        i = end;
        tokens.push({ kind: "comment", text: data });
      }
    } else if (next === "!") {
      if (s.startsWith("<!--", i)) {
        const [end, data] = comment(s, i, n, find);
        i = end;
        tokens.push({ kind: "comment", text: data });
      } else if (asciiLower(s.slice(i + 2, i + 9)) === "doctype") {
        i = bogusComment(s, i + 9, n, find)[0];
      } else {
        const [end, data] = bogusComment(s, i + 2, n, find);
        i = end;
        tokens.push({ kind: "comment", text: data });
      }
    } else if (next === "?") {
      const [end, data] = bogusComment(s, i + 1, n, find);
      i = end;
      tokens.push({ kind: "comment", text: data });
    } else {
      text("<");
      i += 1;
    }
  }
  return tokens;
}

/**
 * Markup removed from text that could not be parsed, in one forward pass: each
 * `<` up to the next `>` becomes a space, so the words on either side of a tag
 * are still read together.
 */
export function stripTags(s: string): string {
  const out: string[] = [];
  let i = 0;
  let gt = -1;
  for (;;) {
    const lt = s.indexOf("<", i);
    if (lt < 0) break;
    if (gt < lt) gt = s.indexOf(">", lt);
    if (gt < 0) break;
    out.push(s.slice(i, lt), " ");
    i = gt + 1;
  }
  out.push(s.slice(i));
  return out.join("");
}
