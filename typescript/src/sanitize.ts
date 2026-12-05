/**
 * Strip invisible and structural injection vectors from untrusted text: ASCII
 * smuggling (Unicode tag chars), bidi controls, zero-width and control chars,
 * and CSS-hidden HTML (stack-based extractor that handles nesting), then NFKC.
 * `foldConfusables` handles cross-script homoglyphs on the detection copy only.
 */

// detect.ts imports from this module too. Neither uses the other while the
// modules load, only inside functions, so the cycle is harmless.
import { matchSignatures } from "./detect.js";
import { asciiLower, stripTags, tokenize, type Attrs } from "./htmltok.js";
import { unescapeHtml } from "./decode.js";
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
const WS_RE = /[^\S\n]+/g;
const BLANKLINES_RE = /\n{3,}/g;
const HTMLISH_RE = /<(?:\/?[a-zA-Z][\w:-]*\b|!--)/;

// Code and data, not prose: removed with everything hidden, but never scanned
// for instructions (see hiddenFindings).
const CODE_TAGS = new Set(["script", "style"]);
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

/** The reference's `_is_hidden`, read from the parsed attributes. */
function isHidden(attrs: Attrs): boolean {
  for (const [name, value] of attrs) {
    if (name === "hidden") return true;
    if (name === "aria-hidden" && value.toLowerCase() === "true") return true;
    if (name === "style" && value && HIDDEN_STYLE_RE.test(value)) return true;
  }
  return false;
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

const HIDING_PLACES: Record<string, string> = {
  comment: "an HTML comment",
  element: "a hidden element",
  unclosed: "a tag left open to the end of the text",
};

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
    const judged = judgeHidden(texts.join(" "), where, HIDING_PLACES[where] ?? `a <${where}> element`);
    if (judged) findings.push(judged[1]);
  }
  return findings;
}

/**
 * The bar text a reader never sees has to clear, as the reference's
 * `_judge_hidden` sets it: a signature, or below that the hidden-only cues.
 * Returns the finding with its rank (3 a signature, 2 two cues or more, 1 one
 * cue), or null.
 */
function judgeHidden(raw: string, where: string, place: string): [number, Finding] | null {
  // Cleaned as visible text is before it is read: a soft hyphen or a zero-width
  // joiner splits a trigger word for a signature, not for a model.
  const text = normalize(stripInvisible(raw).text);
  const folded = foldDetection(text);
  let matches = matchSignatures(text);
  if (matches.length === 0) matches = matchSignatures(folded);
  if (matches.length === 0) {
    const cues: [string, RegExpExecArray][] = [];
    for (const [name, rx] of HIDDEN_DIRECTIVES) {
      const found = rx.exec(text) ?? rx.exec(folded);
      if (found) cues.push([name, found]);
    }
    if (!cues.length) return null;
    const found = cues[0]![1];
    const strong = cues.length >= 2;
    // Python slices by code point; the match offsets here are UTF-16 units.
    const before = [...found.input.slice(0, found.index)];
    const after = [...found.input.slice(found.index + found[0].length)];
    const window = before.slice(Math.max(0, before.length - 24)).join("") + found[0] + after.slice(0, 24).join("");
    return [strong ? 2 : 1, {
      stage: "sanitize",
      category: "hidden_directive",
      severity: strong ? "high" : "medium",
      weight: strong ? 0.8 : 0.35,
      message: `Text hidden from readers, in ${place}, speaks to whatever reads the page (${cues.map(([name]) => name).join(", ")})`,
      excerpt: excerptOf(window),
      patternId: `html.directive[${where}]`,
    }];
  }
  const ids = [...new Set(matches.map((m) => m.patternId).filter(Boolean))].sort().slice(0, 4).join(", ");
  const worst = matches.reduce((a, b) => (b.weight > a.weight ? b : a));
  return [3, {
    stage: "sanitize",
    category: "hidden_instruction",
    severity: "critical",
    weight: Math.min(0.92, Math.max(0.8, worst.weight)),
    message: `Text hidden from readers, in ${place}, contains injection content (${ids})`,
    excerpt: worst.excerpt,
    patternId: `html.hidden[${where}]`,
  }];
}

// Text markup carries for machines rather than readers. A screen reader, and an
// agent browsing the accessibility tree, reads aria-label and alt; converters to
// Markdown keep alt and title; link previews and summarizers read the meta
// description. A reader sees none of it (a title only on hover, a placeholder
// only in an empty field), and the sanitizer drops it, so a payload there was
// never read at all, while any model handed the page itself would read it.
const MACHINE_ATTRIBUTES = new Set(["alt", "title", "aria-label", "aria-description", "placeholder"]);

/** A meta name or property for the page's description or title. */
function describesPage(metaName: string): boolean {
  const name = asciiLower(metaName);
  return name === "description" || name === "title" || name.endsWith(":description") || name.endsWith(":title");
}

/** One element's machine-read text, and where it sits, or null. */
function machineText(tag: string, attrs: Attrs): [string, string] | null {
  const names: string[] = [];
  const values: string[] = [];
  for (const [name, value] of attrs) {
    if (MACHINE_ATTRIBUTES.has(name) && value) {
      names.push(name);
      values.push(value);
    }
  }
  if (tag === "meta" && attrs.some(([name, value]) => (name === "name" || name === "property") && describesPage(value))) {
    const content = attrs.find(([name]) => name === "content")?.[1] ?? "";
    if (content) {
      names.push("content");
      values.push(content);
    }
  }
  if (!values.length) return null;
  return [`<${tag}> ${names.join(" and ")}`, values.join(" ")];
}

/**
 * Machine-read attribute text, judged as hidden text is: each element on its
 * own, one finding per page (the strongest, the first of equals), and a text
 * seen before not judged again.
 */
function attributeFindings(machine: [string, string][]): Finding[] {
  let best: [number, Finding] | null = null;
  const seen = new Set<string>();
  for (const [place, text] of machine) {
    if (seen.has(text)) continue;
    seen.add(text);
    const judged = judgeHidden(text, "attribute", place);
    if (judged && (best === null || judged[0] > best[0])) {
      best = judged;
      if (best[0] === 3) break;
    }
  }
  return best ? [best[1]] : [];
}

/**
 * Emit only the text a human would see, as the reference's
 * `_HTMLTextExtractor` does, from the tokens `htmltok` reads.
 */
export function stripHtml(text: string): StripResult {
  const counts: Record<string, number> = {};
  const findings: Finding[] = [];
  const out: string[] = [];
  const stack: { tag: string; hidden: boolean }[] = [];
  // The hiding place of each hidden element open on the stack, outermost first,
  // and how many of each tag are open: both kept as the stack changes, so that
  // neither text nor an end tag walks the whole stack. Walking it made a page
  // of ten thousand unclosed tags quadratic.
  const places: string[] = [];
  const open = new Map<string, number>();
  let skipDepth = 0;
  let comments = 0;
  let scriptStyle = 0;
  let hiddenElements = 0;
  // Everything a reader never sees, as [where, text]: "comment", "element" for
  // a hidden one, or the skip tag's name. Scanned by hiddenFindings.
  const hiddenText: [string, string][] = [];
  // Attribute text machines read and readers don't, one [place, text] per
  // element. Scanned by attributeFindings.
  const machine: [string, string][] = [];

  // The outermost hidden ancestor decides: text in a hidden <div> inside a
  // <template> is template content.
  const hidingPlace = (): string => places[0] ?? "element";

  for (const token of tokenize(text)) {
    switch (token.kind) {
      case "text": {
        if (skipDepth === 0) out.push(token.text);
        // Code is never scanned, even inside a hidden element.
        else if (!(stack.length && CODE_TAGS.has(stack[stack.length - 1]!.tag))) {
          hiddenText.push([hidingPlace(), token.text]);
        }
        break;
      }
      case "start": {
        const { name: tag, attrs } = token;
        const found = machineText(tag, attrs);
        if (found) machine.push(found);
        if (token.selfClosing) {
          // XHTML's `<div style="display:none"/>`: counted, never opened.
          if (SKIP_TAGS.has(tag)) scriptStyle++;
          else if (isHidden(attrs)) hiddenElements++;
        } else {
          const hidden = SKIP_TAGS.has(tag) || isHidden(attrs);
          if (hidden) {
            if (SKIP_TAGS.has(tag)) scriptStyle++;
            else hiddenElements++;
          }
          // A void element encloses nothing, so it opens no hidden subtree.
          if (!VOID_TAGS.has(tag)) {
            stack.push({ tag, hidden });
            open.set(tag, (open.get(tag) ?? 0) + 1);
            if (hidden) {
              skipDepth++;
              places.push(SKIP_TAGS.has(tag) ? tag : "element");
            }
          }
        }
        if (BLOCK_TAGS.has(tag)) out.push("\n");
        break;
      }
      case "end": {
        if (open.get(token.name)) {
          let s = stack.length - 1;
          while (stack[s]!.tag !== token.name) s--;
          // Every hidden element this closes, not only this one: a <span
          // hidden> left open inside it ends with it.
          for (let k = s; k < stack.length; k++) {
            const entry = stack[k]!;
            open.set(entry.tag, open.get(entry.tag)! - 1);
            if (entry.hidden) {
              skipDepth--;
              places.pop();
            }
          }
          stack.length = s;
        }
        if (BLOCK_TAGS.has(token.name)) out.push("\n");
        break;
      }
      case "comment":
        comments++;
        hiddenText.push(["comment", token.text]);
        break;
      case "unclosed":
        // Swallowed by the tag, as a browser swallows it: never shown, but
        // read, with its markup taken out so a payload cannot hide behind the
        // tags between its words.
        hiddenText.push(["unclosed", unescapeHtml(stripTags(token.text))]);
        break;
      case "raw":
        break; // the content of <script> and <style>: code, never read
    }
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
  findings.push(...attributeFindings(machine));
  return { text: out.join(""), counts, findings };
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
