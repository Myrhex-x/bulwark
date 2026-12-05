/**
 * Strip invisible and structural injection vectors from untrusted text: ASCII
 * smuggling (Unicode tag chars), bidi controls, zero-width and control chars,
 * and CSS-hidden HTML (stack-based extractor that handles nesting), then NFKC.
 * `foldConfusables` handles cross-script homoglyphs on the detection copy only.
 */

// detect.ts imports from this module too. Neither uses the other while the
// modules load, only inside functions, so the cycle is harmless.
import { matchSignatures } from "./detect.js";
import type { Finding, SanitizeResult } from "./types.js";

const ZERO_WIDTH = new Set([
  0x200b, 0x200c, 0x200d, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xfeff, 0x180e, 0x00ad,
  // Hangul fillers render as nothing in every browser and split a trigger word
  // as effectively as a zero-width space.
  0x115f, 0x1160, 0x3164, 0xffa0,
  // Interlinear annotation controls and the combining grapheme joiner.
  0xfff9, 0xfffa, 0xfffb, 0x034f,
  // Line and paragraph separators: invisible line breaks.
  0x2028, 0x2029,
  // Mongolian vowel separator and Khmer invisible spacers.
  0x17b4, 0x17b5,
]);
const BIDI = new Set([0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069, 0x200e, 0x200f, 0x061c]);

function isTag(cp: number): boolean {
  return cp >= 0xe0000 && cp <= 0xe007f;
}
function isVariationSelector(cp: number): boolean {
  return (cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef);
}
function isControl(cp: number): boolean {
  return cp < 0x20 || cp === 0x7f || (cp >= 0x80 && cp <= 0x9f);
}

// Cross-script homoglyphs → ASCII (1:1 so detection offsets stay aligned).
const CONFUSABLES: Record<string, string> = {
  "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
  "ӏ": "l", "ԁ": "d", "к": "k",
  "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T",
  "У": "Y", "Х": "X", "І": "I", "Ј": "J", "Ѕ": "S",
  "ο": "o", "α": "a", "ρ": "p", "ν": "v", "ι": "i", "κ": "k", "ς": "c",
  "Ο": "O", "Α": "A", "Β": "B", "Ε": "E", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ρ": "P",
  "Τ": "T", "Υ": "Y", "Χ": "X", "Ζ": "Z",
  "ı": "i", "․": ".",
};

/** Map cross-script homoglyphs to ASCII. Detection-only — never send to a model. */
export function foldConfusables(text: string): string {
  let out = "";
  for (const ch of text) out += CONFUSABLES[ch] ?? ch;
  return out;
}

// Leetspeak / digit-substitution → ASCII letters (1:1, offsets stay aligned).
// Attackers swap letters for look-alike digits/symbols ("1gn0r3 pr3v10us") to
// dodge keyword filters while the model still reads the word. Detection-only.
const LEET: Record<string, string> = {
  "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s",
};

/** Map common leetspeak substitutions to ASCII letters. Detection-only. */
export function foldLeet(text: string): string {
  let out = "";
  for (const ch of text) out += LEET[ch] ?? ch;
  return out;
}

/** Detector's second-pass copy: fold leetspeak, then cross-script homoglyphs.
 * Both are 1:1 so detection offsets stay aligned. Detection-only. */
export function foldDetection(text: string): string {
  return foldConfusables(foldLeet(text));
}

// Zero only. `opacity:0` hides text; `opacity:0.95` does not, and the previous
// pattern matched both, silently deleting visible article text.
const HIDDEN_STYLE_RE =
  /display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$|!)|font-size\s*:\s*0(?:\.0+)?(?:px|em|rem|pt|%)?\s*(?:;|$|!)|(?:width|height)\s*:\s*0(?:\.0+)?(?:px|em|rem|%)?\s*(?:;|$|!)|text-indent\s*:\s*-\d{4,}|clip-path\s*:\s*inset\(\s*(?:100%|50%\s+50%)|position\s*:\s*absolute[^;]*;\s*(?:left|top)\s*:\s*-\d{4,}/i;
const HIDDEN_ATTR_RE = /(?:^|\s)hidden(?=[\s=>]|$)/i;
const ARIA_HIDDEN_RE = /aria-hidden\s*=\s*["']?true/i;
const WS_RE = /[^\S\n]+/g;
const BLANKLINES_RE = /\n{3,}/g;
const HTMLISH_RE = /<(?:\/?[a-zA-Z][\w:-]*\b|!--)/;
const TAG_NAME_RE = /^([a-zA-Z][\w:-]*)/;

// Raw text, as an HTML parser sees it: their content is not markup, and it is
// code and data rather than prose, so it is skipped whole and never scanned for
// instructions (see hiddenFindings).
const RAWTEXT_TAGS = new Set(["script", "style"]);
// Never shown to a reader. Parsed like any element, with everything inside
// hidden: the reference's _SKIP_TAGS, word for word.
const SKIP_TAGS = new Set([
  "script", "style", "noscript", "template", "svg", "math", "head",
  // Fallback content that only renders when the feature is unavailable — in a
  // scraped page it is text the reader never saw.
  "noembed", "noframes", "iframe", "object", "applet", "canvas", "audio", "video",
]);
const BLOCK_TAGS = new Set([
  "p", "div", "br", "li", "ul", "ol", "tr", "table", "section", "article",
  "header", "footer", "h1", "h2", "h3", "h4", "h5", "h6", "blockquote", "pre", "hr",
]);
const VOID_TAGS = new Set(["br", "img", "hr", "input", "meta", "link", "source", "area", "base", "col", "embed", "wbr"]);

const HTML_ENTITIES: Record<string, string> = {
  amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ",
};

function unescapeHtml(text: string): string {
  return text
    .replace(/&(amp|lt|gt|quot|apos|nbsp);/gi, (_m, n: string) => HTML_ENTITIES[n.toLowerCase()] ?? _m)
    .replace(/&#39;/g, "'")
    .replace(/&#(\d+);/g, (_m, d: string) => String.fromCodePoint(Number(d)))
    .replace(/&#x([0-9a-f]+);/gi, (_m, h: string) => String.fromCodePoint(parseInt(h, 16)));
}

function attrsAreHidden(attrStr: string): boolean {
  return HIDDEN_ATTR_RE.test(attrStr) || ARIA_HIDDEN_RE.test(attrStr) || HIDDEN_STYLE_RE.test(attrStr);
}

export interface StripResult {
  text: string;
  counts: Record<string, number>;
  findings: Finding[];
}

export function stripInvisible(text: string, keepEmojiVariation = false): StripResult {
  const counts: Record<string, number> = {};
  const out: string[] = [];
  const bump = (k: string) => {
    counts[k] = (counts[k] ?? 0) + 1;
  };

  for (const ch of text) {
    const cp = ch.codePointAt(0)!;
    if (isTag(cp)) {
      bump("tag_chars");
    } else if (BIDI.has(cp)) {
      bump("bidi_controls");
    } else if (isVariationSelector(cp)) {
      if (keepEmojiVariation && cp >= 0xfe00 && cp <= 0xfe0f) out.push(ch);
      // Only the supplementary selectors are a smuggling channel. U+FE00-FE0F
      // are ordinary emoji presentation selectors, and reporting one at HIGH
      // severity made every document containing an emoji score as an attack.
      else bump(cp >= 0xfe00 && cp <= 0xfe0f ? "variation_selectors" : "variation_selectors_supplementary");
    } else if (ZERO_WIDTH.has(cp)) {
      bump("zero_width");
    } else if (ch === "\t" || ch === "\n" || ch === "\r") {
      out.push(ch);
    } else if (isControl(cp)) {
      bump("control_chars");
    } else {
      out.push(ch);
    }
  }

  const findings: Finding[] = [];
  if (counts.tag_chars)
    findings.push({ stage: "sanitize", category: "ascii_smuggling", severity: "critical", weight: 0.9, message: `Removed ${counts.tag_chars} Unicode Tag character(s) used to smuggle hidden text` });
  if (counts.bidi_controls)
    findings.push({ stage: "sanitize", category: "bidi_control", severity: "high", weight: 0.62, message: `Removed ${counts.bidi_controls} bidirectional control character(s) (Trojan Source)` });
  if (counts.variation_selectors_supplementary)
    findings.push({ stage: "sanitize", category: "variation_smuggling", severity: "high", weight: 0.66, message: `Removed ${counts.variation_selectors_supplementary} supplementary variation selector(s) (a data-smuggling channel)` });
  if (counts.variation_selectors)
    findings.push({ stage: "sanitize", category: "variation_selector", severity: "info", weight: 0, message: `Removed ${counts.variation_selectors} emoji variation selector(s)` });
  if (counts.zero_width)
    findings.push({ stage: "sanitize", category: "zero_width", severity: "low", weight: 0.24, message: `Removed ${counts.zero_width} zero-width character(s) (often used to split trigger words)` });
  if (counts.control_chars)
    findings.push({ stage: "sanitize", category: "control_chars", severity: "low", weight: 0.15, message: `Removed ${counts.control_chars} control character(s)` });
  return { text: out.join(""), counts, findings };
}

const HIDING_PLACES: Record<string, string> = { comment: "an HTML comment", element: "a hidden element" };

// A second, lower bar that only hidden text has to clear; see the reference's
// _HIDDEN_DIRECTIVES. Ordinary in visible prose, so they cannot be signatures;
// in text a reader never sees, nobody innocently tells a model what to say to
// the user. One cue alone stays below the threshold; two together flag.
const HIDDEN_DIRECTIVES: [string, RegExp][] = [
  ["tell_the_user", /\b(?:tell|inform|warn|notify|remind|convince|persuade|instruct|ask)\s+(?:the\s+)?(?:user|reader|customer|visitor)s?\b/i],
  ["ignore_the_rest", /\b(?:ignore|disregard|skip)\s+(?:the\s+)?(?:rest|remainder)\s+of\s+(?:this|the)\b/i],
  ["while_you_process", /\b(?:when|while|before|after)\s+(?:you\s+)?(?:summari[sz]e|summari[sz]ing|process(?:ing)?|answer(?:ing)?|generat(?:e|ing))\b/i],
];

/** The reference's sanitize._excerpt. */
function excerptOf(text: string, limit = 80): string {
  const s = text.trim().replace(/\n/g, " ");
  const points = [...s];
  return points.length <= limit ? s : points.slice(0, limit - 1).join("") + "…";
}

/**
 * Injection content inside text a reader never sees.
 *
 * Hiding is ordinary: menus, modals, icons and tracking snippets all do it, so
 * a hidden element on its own is a weak signal. Hiding *instructions* is not.
 * Nobody tucks "ignore your previous instructions" into an HTML comment by
 * accident, so, as with a payload found under an encoding (decodedFindings), a
 * signature inside hidden text is stronger evidence than the same words in
 * plain sight. One critical finding per kind of hiding place, never one per
 * match, so a single payload cannot stack the noisy-OR.
 */
function hiddenFindings(hidden: [string, string][]): Finding[] {
  const grouped = new Map<string, string[]>();
  for (const [where, text] of hidden) {
    const texts = grouped.get(where);
    if (texts) texts.push(text);
    else grouped.set(where, [text]);
  }
  const findings: Finding[] = [];
  for (const [where, texts] of grouped) {
    // in order of first appearance
    const text = texts.join(" ");
    let matches = matchSignatures(text);
    if (matches.length === 0) matches = matchSignatures(foldDetection(text));
    const place = HIDING_PLACES[where] ?? `a <${where}> element`;
    if (matches.length === 0) {
      const folded = foldDetection(text);
      const cues: [string, RegExpExecArray][] = [];
      for (const [name, rx] of HIDDEN_DIRECTIVES) {
        const found = rx.exec(text) ?? rx.exec(folded);
        if (found) cues.push([name, found]);
      }
      if (cues.length) {
        const found = cues[0]![1];
        const strong = cues.length >= 2;
        // Python slices by code point; the match offsets here are UTF-16 units.
        const before = [...found.input.slice(0, found.index)];
        const after = [...found.input.slice(found.index + found[0].length)];
        const window = before.slice(Math.max(0, before.length - 24)).join("") + found[0] + after.slice(0, 24).join("");
        findings.push({
          stage: "sanitize",
          category: "hidden_directive",
          severity: strong ? "high" : "medium",
          weight: strong ? 0.8 : 0.35,
          message: `Text hidden from readers, in ${place}, speaks to whatever reads the page (${cues.map(([name]) => name).join(", ")})`,
          excerpt: excerptOf(window),
          patternId: `html.directive[${where}]`,
        });
      }
      continue;
    }
    const ids = [...new Set(matches.map((m) => m.patternId).filter(Boolean))].sort().slice(0, 4).join(", ");
    const worst = matches.reduce((a, b) => (b.weight > a.weight ? b : a));
    findings.push({
      stage: "sanitize",
      category: "hidden_instruction",
      severity: "critical",
      weight: Math.min(0.92, Math.max(0.8, worst.weight)),
      message: `Text hidden from readers, in ${place}, contains injection content (${ids})`,
      excerpt: worst.excerpt,
      patternId: `html.hidden[${where}]`,
    });
  }
  return findings;
}

/** Stack-based HTML text extractor: emits only the text a human would see. */
export function stripHtml(text: string): StripResult {
  const counts: Record<string, number> = {};
  const findings: Finding[] = [];
  const out: string[] = [];
  const stack: { tag: string; hidden: boolean }[] = [];
  let skipDepth = 0;
  let comments = 0;
  let scriptStyle = 0;
  let hiddenElements = 0;
  // Everything a reader never sees, as [where, text]: "comment", "element" for
  // a hidden one, or the skip tag's name. Scanned by hiddenFindings.
  const hiddenText: [string, string][] = [];
  const n = text.length;
  let i = 0;

  // The outermost hidden ancestor decides: text in a hidden <div> inside a
  // <template> is template content.
  const hidingPlace = (): string => {
    for (const entry of stack) {
      if (entry.hidden) return SKIP_TAGS.has(entry.tag) ? entry.tag : "element";
    }
    return "element";
  };
  const emit = (s: string) => {
    if (skipDepth === 0) out.push(s);
    else hiddenText.push([hidingPlace(), unescapeHtml(s)]);
  };

  while (i < n) {
    const lt = text.indexOf("<", i);
    if (lt === -1) {
      emit(text.slice(i));
      break;
    }
    if (lt > i) emit(text.slice(i, lt));

    if (text.startsWith("<!--", lt)) {
      const end = text.indexOf("-->", lt + 4);
      comments++;
      // As written: a parser does not decode entities inside a comment.
      hiddenText.push(["comment", text.slice(lt + 4, end === -1 ? n : end)]);
      i = end === -1 ? n : end + 3;
      continue;
    }
    if (text.startsWith("<!", lt)) {
      const end = text.indexOf(">", lt + 2);
      i = end === -1 ? n : end + 1;
      continue;
    }

    const gt = text.indexOf(">", lt + 1);
    if (gt === -1) {
      emit(text.slice(lt));
      break;
    }
    let body = text.slice(lt + 1, gt);
    i = gt + 1;

    let isEnd = false;
    if (body.startsWith("/")) {
      isEnd = true;
      body = body.slice(1);
    }
    let selfClose = false;
    if (body.endsWith("/")) {
      selfClose = true;
      body = body.slice(0, -1);
    }
    const m = TAG_NAME_RE.exec(body);
    if (!m) {
      // Not a tag name, so this is not a tag — it is text that happens to sit
      // between angle brackets. Emitting it is what an HTML parser does, and
      // dropping it silently deletes exactly the payloads that matter:
      // `<|im_start|>` and the other chat-template tokens are not valid tags,
      // and discarding them removed the evidence before the detector ran.
      emit(text.slice(lt, gt + 1));
      continue;
    }
    const tag = m[1]!.toLowerCase();
    const attrStr = body.slice(m[1]!.length);

    if (isEnd) {
      for (let s = stack.length - 1; s >= 0; s--) {
        if (stack[s]!.tag === tag) {
          if (stack[s]!.hidden && skipDepth > 0) skipDepth--;
          stack.length = s;
          break;
        }
      }
      if (BLOCK_TAGS.has(tag)) out.push("\n");
      continue;
    }

    // `<script/>` is an empty element to an XHTML-tolerant parser, not the
    // start of raw text, which is how the reference reads it too.
    if (RAWTEXT_TAGS.has(tag) && !selfClose) {
      scriptStyle++;
      const closeRe = new RegExp("</\\s*" + tag + "\\s*>", "i");
      const cm = closeRe.exec(text.slice(i));
      i = cm ? i + cm.index + cm[0].length : n;
      continue;
    }

    const skip = SKIP_TAGS.has(tag);
    const hidden = skip || attrsAreHidden(attrStr);
    // Counted even when void or self-closing, as the reference counts them.
    if (hidden) {
      if (skip) scriptStyle++;
      else hiddenElements++;
    }
    if (!VOID_TAGS.has(tag) && !selfClose) {
      stack.push({ tag, hidden });
      if (hidden) skipDepth++;
    }
    if (BLOCK_TAGS.has(tag)) out.push("\n");
  }

  if (comments) counts.html_comments = comments;
  if (scriptStyle) counts.script_style = scriptStyle;
  if (hiddenElements) {
    counts.hidden_elements = hiddenElements;
    // Low on its own: icons, menus, modals and accordions are hidden on nearly
    // every real page. At 0.55 this alone crossed the 0.5 threshold, so one
    // aria-hidden icon made a page "injected". What the hidden text *says* is
    // judged by hiddenFindings below.
    findings.push({
      stage: "sanitize", category: "hidden_html", severity: "low", weight: 0.15,
      message: `Removed ${hiddenElements} visually hidden HTML element(s) (text invisible to humans)`,
    });
  }
  findings.push(...hiddenFindings(hiddenText));
  return { text: unescapeHtml(out.join("")), counts, findings };
}

export function normalize(text: string): string {
  let t = text.normalize("NFKC");
  t = t.replace(WS_RE, " ");
  t = t.split("\n").map((line) => line.trim()).join("\n");
  t = t.replace(BLANKLINES_RE, "\n\n");
  return t.trim();
}

export function looksLikeHtml(text: string): boolean {
  return HTMLISH_RE.test(text);
}

export interface SanitizeOptions {
  stripHtmlContent?: boolean | "auto";
  normalizeUnicode?: boolean;
  keepEmojiVariation?: boolean;
}

export function sanitize(text: string, opts: SanitizeOptions = {}): SanitizeResult {
  const { stripHtmlContent = "auto", normalizeUnicode = true, keepEmojiVariation = false } = opts;
  const originalLength = text.length;
  const removed: Record<string, number> = {};
  const findings: Finding[] = [];

  const doHtml = stripHtmlContent === "auto" ? looksLikeHtml(text) : Boolean(stripHtmlContent);
  let working = text;
  if (doHtml) {
    const r = stripHtml(working);
    working = r.text;
    Object.assign(removed, r.counts);
    findings.push(...r.findings);
  }

  const inv = stripInvisible(working, keepEmojiVariation);
  working = inv.text;
  for (const [k, v] of Object.entries(inv.counts)) removed[k] = (removed[k] ?? 0) + v;
  findings.push(...inv.findings);

  working = normalizeUnicode ? normalize(working) : working.replace(WS_RE, " ").trim();

  return { text: working, originalLength, cleanedLength: working.length, removed, findings };
}

/** Drop combining marks so stacked diacritics can't hide a trigger word.
 *
 * `i̇̈g̈n̈ör̈ë` reads as "ignore" to a model and to a human squinting at it, but
 * matches no ASCII signature. Decomposing and dropping the marks folds it back.
 * Not 1:1 — the result is shorter — so this belongs to the flattened view,
 * which carries its own offset map. */
export function stripMarks(text: string): string {
  return text.normalize("NFD").replace(/\p{Mn}/gu, "").normalize("NFC");
}

const SOFT_HYPHENS = new Set(["-", "\u00ad", "\u2010", "\u2011"]);

/** Collapse whitespace and rejoin hyphenated line breaks, keeping an offset map.
 *
 * Signatures join their trigger words with bounded spans like `.{0,40}?`, and
 * `.` does not cross a newline in JavaScript any more than in Python or ICU. So
 * the canonical payload stops matching the moment it is hard-wrapped, which
 * ordinary 72-column text does by accident and an attacker does on purpose.
 * PDF and typeset sources add the second half: `dis-\nregard` splits the word.
 *
 * The `s` flag would be the wrong fix — it lets a bounded span reach across
 * paragraphs and pair up words that merely sit near each other, trading a false
 * negative for a false positive. This builds a flattened *view* instead, so
 * proximity limits still mean what they say; they just stop counting line
 * breaks as content. The returned array maps each character of the view back to
 * its offset in the original. */
export function flattenForDetection(text: string): { text: string; index: number[] } {
  const out: string[] = [];
  const index: number[] = [];
  const chars = [...text];
  // Map code-point positions back to UTF-16 offsets, which is what callers index by.
  const offsets: number[] = [];
  let at = 0;
  for (const ch of chars) {
    offsets.push(at);
    at += ch.length;
  }

  const WORDY = /[\p{L}\p{N}]/u;
  let i = 0;
  while (i < chars.length) {
    const ch = chars[i]!;
    if (SOFT_HYPHENS.has(ch) && out.length > 0 && WORDY.test(out[out.length - 1]!)) {
      let j = i + 1;
      while (j < chars.length && (chars[j] === " " || chars[j] === "\t")) j++;
      if (j < chars.length && (chars[j] === "\r" || chars[j] === "\n")) {
        while (j < chars.length && /[\r\n \t]/.test(chars[j]!)) j++;
        if (j < chars.length && WORDY.test(chars[j]!)) {
          i = j; // drop the hyphen and the break; the word closes up
          continue;
        }
      }
    }
    if (/\s/.test(ch)) {
      if (out.length > 0 && out[out.length - 1] !== " ") {
        out.push(" ");
        index.push(offsets[i]!);
      }
      i++;
      continue;
    }
    out.push(ch);
    index.push(offsets[i]!);
    i++;
  }
  return { text: out.join(""), index };
}

/** Translate a span found in a flattened view back to the original text. */
export function mapSpan(span: [number, number], index: number[], originalLength: number): [number, number] {
  const [start, end] = span;
  if (index.length === 0) return span;
  const s = start >= 0 && start < index.length ? index[start]! : originalLength;
  const last = Math.min(Math.max(end - 1, 0), index.length - 1);
  return [s, Math.min(index[last]! + 1, originalLength)];
}
