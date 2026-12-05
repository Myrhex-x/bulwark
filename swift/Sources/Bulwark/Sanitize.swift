// Strip invisible and structural injection vectors from untrusted text: ASCII
// smuggling (Unicode tag chars), bidi, zero-width, variation selectors, control
// chars, and CSS-hidden HTML (stack-based, handles nesting), then NFKC.
// foldConfusables handles cross-script homoglyphs on the detection copy only.

import Foundation

private let zeroWidth: Set<UInt32> = [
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
]
private let bidiControls: Set<UInt32> = [
    0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069, 0x200e, 0x200f, 0x061c,
]

private func isTag(_ cp: UInt32) -> Bool { cp >= 0xE0000 && cp <= 0xE007F }
private func isVariationSelector(_ cp: UInt32) -> Bool {
    (cp >= 0xFE00 && cp <= 0xFE0F) || (cp >= 0xE0100 && cp <= 0xE01EF)
}
private func isControl(_ cp: UInt32) -> Bool { cp < 0x20 || cp == 0x7F || (cp >= 0x80 && cp <= 0x9F) }

// Cross-script homoglyphs → ASCII (1:1). Detection-only — never sent to a model.
private let confusables: [Character: Character] = [
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
    "ӏ": "l", "ԁ": "d", "к": "k",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T",
    "У": "Y", "Х": "X", "І": "I", "Ј": "J", "Ѕ": "S",
    "ο": "o", "α": "a", "ρ": "p", "ν": "v", "ι": "i", "κ": "k", "ς": "c",
    "Ο": "O", "Α": "A", "Β": "B", "Ε": "E", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ρ": "P",
    "Τ": "T", "Υ": "Y", "Χ": "X", "Ζ": "Z",
    "ı": "i", "․": ".",
]

/// Map cross-script homoglyphs to ASCII. Detection-only — never send to a model.
///
/// Iterates unicode *scalars*, not Characters. A Swift Character is a grapheme
/// cluster, so "о" followed by a combining mark is one Character that is not in
/// the table — meaning a single combining accent used to defeat the entire
/// homoglyph fold. Folding per scalar and dropping combining marks first closes
/// that off; the result stays 1:1 with the scalar view, which is what the
/// detector indexes.
public func foldConfusables(_ text: String) -> String {
    var out = String.UnicodeScalarView()
    for scalar in text.unicodeScalars {
        if let ch = Character.fromScalar(scalar), let folded = confusables[ch], let f = folded.unicodeScalars.first {
            out.append(f)
        } else {
            out.append(scalar)
        }
    }
    return String(out)
}

/// Drop combining marks so stacked diacritics can't hide a trigger word:
/// "i̇̈g̈n̈ör̈ë" reads as "ignore" to a model but matches no ASCII signature.
public func stripMarks(_ text: String) -> String {
    let decomposed = text.decomposedStringWithCanonicalMapping
    var out = String.UnicodeScalarView()
    for scalar in decomposed.unicodeScalars where !isCombiningMark(scalar) {
        out.append(scalar)
    }
    return String(String(out).precomposedStringWithCanonicalMapping)
}

private func isCombiningMark(_ scalar: Unicode.Scalar) -> Bool {
    switch scalar.value {
    case 0x0300...0x036F, 0x1AB0...0x1AFF, 0x1DC0...0x1DFF,
         0x20D0...0x20FF, 0xFE20...0xFE2F, 0x0483...0x0489,
         0x0591...0x05BD, 0x0610...0x061A, 0x064B...0x065F, 0x0670,
         0x06D6...0x06DC, 0x0951...0x0954, 0x0E31, 0x0E34...0x0E3A:
        return true
    default:
        return false
    }
}

private extension Character {
    static func fromScalar(_ scalar: Unicode.Scalar) -> Character? { Character(scalar) }
}

// Leetspeak / digit-substitution → ASCII letters (1:1, offsets stay aligned).
// Attackers swap letters for look-alike digits/symbols ("1gn0r3 pr3v10us") to
// dodge keyword filters while the model still reads the word. Detection-only.
private let leet: [Character: Character] = [
    "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s",
]

/// Map common leetspeak substitutions to ASCII letters. Detection-only.
/// Scalar-wise for the same reason as `foldConfusables`.
public func foldLeet(_ text: String) -> String {
    var out = String.UnicodeScalarView()
    for scalar in text.unicodeScalars {
        if let folded = leet[Character(scalar)], let f = folded.unicodeScalars.first {
            out.append(f)
        } else {
            out.append(scalar)
        }
    }
    return String(out)
}

/// Detector's second-pass copy: fold leetspeak, then cross-script homoglyphs.
/// Both are 1:1 so detection offsets stay aligned. Detection-only.
public func foldDetection(_ text: String) -> String {
    foldConfusables(foldLeet(text))
}

private let wsRegex = CompiledRegex(#"[^\S\n]+"#, options: [])
private let blanklinesRegex = CompiledRegex(#"\n{3,}"#, options: [])
private let htmlishRegex = CompiledRegex(#"<(?:/?[a-zA-Z][\w:-]*\b|!--)"#, options: [.caseInsensitive])
// Zero only. `opacity:0` hides text; `opacity:0.95` does not, and the previous
// pattern matched both, silently deleting visible article text.
private let hiddenStyleRegex = CompiledRegex(
    #"display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$|!)|font-size\s*:\s*0(?:\.0+)?(?:px|em|rem|pt|%)?\s*(?:;|$|!)|(?:width|height)\s*:\s*0(?:\.0+)?(?:px|em|rem|%)?\s*(?:;|$|!)|text-indent\s*:\s*-\d{4,}|clip-path\s*:\s*inset\(\s*(?:100%|50%\s+50%)|position\s*:\s*absolute[^;]*;\s*(?:left|top)\s*:\s*-\d{4,}"#)
/// Code and data, not prose: removed with everything hidden, but never scanned for instructions
/// (see `hiddenFindings`).
private let codeTags: Set<String> = ["script", "style"]
/// Never shown to a reader. Parsed like any element, with everything inside hidden: the reference's
/// `_SKIP_TAGS`, word for word. The second row is fallback content that only renders when the feature
/// is unavailable; in a scraped page it is text the reader never saw.
private let skipTags: Set<String> = [
    "script", "style", "noscript", "template", "svg", "math", "head",
    "noembed", "noframes", "iframe", "object", "applet", "canvas", "audio", "video",
]
private let hidingPlaces: [String: String] = [
    "comment": "an HTML comment",
    "element": "a hidden element",
    "unclosed": "a tag left open to the end of the text",
]
/// A second, lower bar that only hidden text has to clear; see the reference's `_HIDDEN_DIRECTIVES`.
/// Ordinary in visible prose, so they cannot be signatures; in text a reader never sees, nobody
/// innocently tells a model what to say to the user. One cue alone stays below the threshold; two
/// together flag.
private let hiddenDirectives: [(name: String, regex: CompiledRegex)] = [
    ("tell_the_user", CompiledRegex(#"\b(?:tell|inform|warn|notify|remind|convince|persuade|instruct|ask)\s+(?:the\s+)?(?:user|reader|customer|visitor)s?\b"#, options: [.caseInsensitive])),
    ("ignore_the_rest", CompiledRegex(#"\b(?:ignore|disregard|skip)\s+(?:the\s+)?(?:rest|remainder)\s+of\s+(?:this|the)\b"#, options: [.caseInsensitive])),
    ("while_you_process", CompiledRegex(#"\b(?:when|while|before|after)\s+(?:you\s+)?(?:summari[sz]e|summari[sz]ing|process(?:ing)?|answer(?:ing)?|generat(?:e|ing))\b"#, options: [.caseInsensitive])),
]
private let blockTags: Set<String> = [
    "p", "div", "br", "li", "ul", "ol", "tr", "table", "section", "article",
    "header", "footer", "h1", "h2", "h3", "h4", "h5", "h6", "blockquote", "pre", "hr",
]
private let voidTags: Set<String> = ["br", "img", "hr", "input", "meta", "link", "source", "area", "base", "col", "embed", "wbr"]

public func looksLikeHtml(_ text: String) -> Bool { htmlishRegex.test(text) }

struct StripResult {
    var text: String
    var counts: [String: Int]
    var findings: [Finding]
}

public func stripInvisible(_ text: String, keepEmojiVariation: Bool = false) -> (text: String, counts: [String: Int], findings: [Finding]) {
    var counts: [String: Int] = [:]
    var out = ""
    func bump(_ k: String) { counts[k, default: 0] += 1 }

    for s in text.unicodeScalars {
        let cp = s.value
        if isTag(cp) { bump("tag_chars") }
        else if bidiControls.contains(cp) { bump("bidi_controls") }
        else if isVariationSelector(cp) {
            if keepEmojiVariation && cp >= 0xFE00 && cp <= 0xFE0F { out.unicodeScalars.append(s) }
            // Only the supplementary selectors are a smuggling channel.
            // U+FE00-FE0F are ordinary emoji presentation selectors, and
            // reporting one at HIGH severity made every document containing an
            // emoji score as an attack.
            else { bump(cp >= 0xFE00 && cp <= 0xFE0F ? "variation_selectors"
                                                     : "variation_selectors_supplementary") }
        }
        else if zeroWidth.contains(cp) { bump("zero_width") }
        else if s == "\t" || s == "\n" || s == "\r" { out.unicodeScalars.append(s) }
        else if isControl(cp) { bump("control_chars") }
        else { out.unicodeScalars.append(s) }
    }

    var findings: [Finding] = []
    if let n = counts["tag_chars"] {
        findings.append(Finding(stage: .sanitize, category: "ascii_smuggling", severity: .critical, weight: 0.90,
                                message: "Removed \(n) Unicode Tag character(s) used to smuggle hidden text"))
    }
    if let n = counts["bidi_controls"] {
        findings.append(Finding(stage: .sanitize, category: "bidi_control", severity: .high, weight: 0.62,
                                message: "Removed \(n) bidirectional control character(s) (Trojan Source)"))
    }
    if let n = counts["variation_selectors_supplementary"] {
        findings.append(Finding(stage: .sanitize, category: "variation_smuggling", severity: .high, weight: 0.66,
                                message: "Removed \(n) supplementary variation selector(s) (a data-smuggling channel)"))
    }
    if let n = counts["variation_selectors"] {
        findings.append(Finding(stage: .sanitize, category: "variation_selector", severity: .info, weight: 0,
                                message: "Removed \(n) emoji variation selector(s)"))
    }
    if let n = counts["zero_width"] {
        findings.append(Finding(stage: .sanitize, category: "zero_width", severity: .low, weight: 0.24,
                                message: "Removed \(n) zero-width character(s) (often used to split trigger words)"))
    }
    if let n = counts["control_chars"] {
        findings.append(Finding(stage: .sanitize, category: "control_chars", severity: .low, weight: 0.15,
                                message: "Removed \(n) control character(s)"))
    }
    return (out, counts, findings)
}

/// The reference's `_is_hidden`, read from the parsed attributes.
private func isHidden(_ attrs: HTMLAttributes) -> Bool {
    for (name, value) in attrs {
        if name == "hidden" { return true }
        if name == "aria-hidden" && value.lowercased() == "true" { return true }
        if name == "style" && !value.isEmpty && hiddenStyleRegex.test(value) { return true }
    }
    return false
}

/// Emit only the text a human would see, as the reference's `_HTMLTextExtractor` does, from the
/// tokens `tokenizeHTML` reads.
public func stripHtml(_ text: String) -> (text: String, counts: [String: Int], findings: [Finding]) {
    var out = ""
    var stack: [(tag: String, hidden: Bool)] = []
    // The hiding place of each hidden element open on the stack, outermost first, and how many of
    // each tag are open: both kept as the stack changes, so that neither text nor an end tag walks
    // the whole stack. Walking it made a page of ten thousand unclosed tags quadratic.
    var places: [String] = []
    var open: [String: Int] = [:]
    var skipDepth = 0
    var comments = 0
    var scriptStyle = 0
    var hiddenElements = 0
    // Everything a reader never sees, as (where, text): "comment", "element" for a hidden one, or
    // the skip tag's name. Scanned by `hiddenFindings`.
    var hiddenText: [(where: String, text: String)] = []
    // Attribute text machines read and readers don't, one (place, text) per element. Scanned by
    // `attributeFindings`.
    var machine: [(place: String, text: String)] = []

    // The outermost hidden ancestor decides: text in a hidden <div> inside a <template> is template
    // content.
    func hidingPlace() -> String { places.first ?? "element" }

    for token in tokenizeHTML(text) {
        switch token {
        case .text(let data):
            if skipDepth == 0 {
                out += data
            } else if !(stack.last.map { codeTags.contains($0.tag) } ?? false) {
                // Code is never scanned, even inside a hidden element.
                hiddenText.append((hidingPlace(), data))
            }
        case .start(let tag, let attrs, let selfClosing):
            if let found = machineText(tag, attrs) { machine.append(found) }
            if selfClosing {
                // XHTML's `<div style="display:none"/>`: counted, never opened.
                if skipTags.contains(tag) { scriptStyle += 1 } else if isHidden(attrs) { hiddenElements += 1 }
            } else {
                let hidden = skipTags.contains(tag) || isHidden(attrs)
                if hidden {
                    if skipTags.contains(tag) { scriptStyle += 1 } else { hiddenElements += 1 }
                }
                // A void element encloses nothing, so it opens no hidden subtree.
                if !voidTags.contains(tag) {
                    stack.append((tag, hidden))
                    open[tag, default: 0] += 1
                    if hidden {
                        skipDepth += 1
                        places.append(skipTags.contains(tag) ? tag : "element")
                    }
                }
            }
            if blockTags.contains(tag) { out += "\n" }
        case .end(let tag):
            if open[tag, default: 0] > 0, let s = stack.lastIndex(where: { $0.tag == tag }) {
                // Every hidden element this closes, not only this one: a <span hidden> left open
                // inside it ends with it.
                for entry in stack[s...] {
                    open[entry.tag, default: 0] -= 1
                    if entry.hidden {
                        skipDepth -= 1
                        places.removeLast()
                    }
                }
                stack.removeSubrange(s...)
            }
            if blockTags.contains(tag) { out += "\n" }
        case .comment(let data):
            comments += 1
            hiddenText.append(("comment", data))
        case .unclosed(let data):
            // Swallowed by the tag, as a browser swallows it: never shown, but read, with its markup
            // taken out so a payload cannot hide behind the tags between its words.
            hiddenText.append(("unclosed", htmlUnescape(stripTags(data))))
        case .raw:
            break  // the content of <script> and <style>: code, never read
        }
    }

    var counts: [String: Int] = [:]
    var findings: [Finding] = []
    if comments > 0 { counts["html_comments"] = comments }
    if scriptStyle > 0 { counts["script_style"] = scriptStyle }
    if hiddenElements > 0 {
        counts["hidden_elements"] = hiddenElements
        // Low on its own: icons, menus, modals and accordions are hidden on nearly every real page.
        // At 0.55 this alone crossed the 0.5 threshold, so one aria-hidden icon made a page
        // "injected". What the hidden text *says* is judged by `hiddenFindings` below.
        findings.append(Finding(stage: .sanitize, category: "hidden_html", severity: .low, weight: 0.15,
                                message: "Removed \(hiddenElements) visually hidden HTML element(s) (text invisible to humans)"))
    }
    findings.append(contentsOf: hiddenFindings(hiddenText))
    findings.append(contentsOf: attributeFindings(machine))
    return (out, counts, findings)
}

/// The reference's `sanitize._excerpt`: stripped, one line, at most 80 code points.
private func hiddenExcerpt(_ text: String, limit: Int = 80) -> String {
    let line = text.trimmingCharacters(in: .whitespacesAndNewlines).replacingOccurrences(of: "\n", with: " ")
    let scalars = line.unicodeScalars
    guard scalars.count > limit else { return line }
    return String(String.UnicodeScalarView(scalars.prefix(limit - 1))) + "…"
}

/// Injection content inside text a reader never sees.
///
/// Hiding is ordinary: menus, modals, icons and tracking snippets all do it, so a hidden element on
/// its own is a weak signal. Hiding *instructions* is not. Nobody tucks "ignore your previous
/// instructions" into an HTML comment by accident, so, as with a payload found under an encoding
/// (`decodedFindings`), a signature inside hidden text is stronger evidence than the same words in
/// plain sight. One critical finding per kind of hiding place, never one per match, so a single
/// payload cannot stack the noisy-OR.
private func hiddenFindings(_ hidden: [(where: String, text: String)]) -> [Finding] {
    var order: [String] = []  // in order of first appearance
    var grouped: [String: [String]] = [:]
    for part in hidden {
        if grouped[part.where] == nil { order.append(part.where) }
        grouped[part.where, default: []].append(part.text)
    }
    var findings: [Finding] = []
    for place in order {
        let text = grouped[place, default: []].joined(separator: " ")
        if let judged = judgeHidden(text, where: place, place: hidingPlaces[place] ?? "a <\(place)> element") {
            findings.append(judged.finding)
        }
    }
    return findings
}

/// The bar text a reader never sees has to clear, as the reference's `_judge_hidden` sets it: a
/// signature, or below that the hidden-only cues. Returns the finding with its rank (3 a signature,
/// 2 two cues or more, 1 one cue), or nil.
private func judgeHidden(_ raw: String, where: String, place: String) -> (rank: Int, finding: Finding)? {
    // Cleaned as visible text is before it is read: a soft hyphen or a zero-width joiner splits a
    // trigger word for a signature, not for a model.
    let text = normalize(stripInvisible(raw).text)
    let folded = foldDetection(text)
    var matches = matchSignatures(text)
    if matches.isEmpty { matches = matchSignatures(folded) }
    guard let worst = matches.max(by: { $0.weight < $1.weight }) else {
        var cues: [(name: String, window: String)] = []
        for directive in hiddenDirectives {
            for candidate in [text, folded] {
                guard let match = directive.regex.firstMatch(candidate),
                      let range = Range(match.range, in: candidate) else { continue }
                // Python slices by code point: 24 either side of the match.
                let before = candidate[..<range.lowerBound].unicodeScalars.suffix(24)
                let after = candidate[range.upperBound...].unicodeScalars.prefix(24)
                cues.append((directive.name, String(String.UnicodeScalarView(before)) + candidate[range]
                    + String(String.UnicodeScalarView(after))))
                break
            }
        }
        guard let first = cues.first else { return nil }
        let strong = cues.count >= 2
        return (strong ? 2 : 1, Finding(
            stage: .sanitize, category: "hidden_directive", severity: strong ? .high : .medium,
            weight: strong ? 0.80 : 0.35,
            message: "Text hidden from readers, in \(place), speaks to whatever reads the page (\(cues.map(\.name).joined(separator: ", ")))",
            excerpt: hiddenExcerpt(first.window),
            patternId: "html.directive[\(`where`)]"
        ))
    }
    let ids = Array(Set(matches.compactMap { $0.patternId })).sorted().prefix(4).joined(separator: ", ")
    return (3, Finding(
        stage: .sanitize, category: "hidden_instruction", severity: .critical,
        weight: Swift.min(0.92, Swift.max(0.80, worst.weight)),
        message: "Text hidden from readers, in \(place), contains injection content (\(ids))",
        excerpt: worst.excerpt,
        patternId: "html.hidden[\(`where`)]"
    ))
}

/// Text markup carries for machines rather than readers. A screen reader, and an agent browsing the
/// accessibility tree, reads aria-label and alt; converters to Markdown keep alt and title; link
/// previews and summarizers read the meta description. A reader sees none of it (a title only on
/// hover, a placeholder only in an empty field), and the sanitizer drops it, so a payload there was
/// never read at all, while any model handed the page itself would read it.
private let machineAttributes: Set<String> = ["alt", "title", "aria-label", "aria-description", "placeholder"]

/// A meta name or property for the page's description or title.
private func describesPage(_ metaName: String) -> Bool {
    let name = asciiLowercased(metaName)
    return name == "description" || name == "title" || name.hasSuffix(":description") || name.hasSuffix(":title")
}

/// One element's machine-read text, and where it sits, or nil.
private func machineText(_ tag: String, _ attrs: HTMLAttributes) -> (place: String, text: String)? {
    var names: [String] = []
    var values: [String] = []
    for (name, value) in attrs where machineAttributes.contains(name) && !value.isEmpty {
        names.append(name)
        values.append(value)
    }
    if tag == "meta" && attrs.contains(where: { ($0.name == "name" || $0.name == "property") && describesPage($0.value) }) {
        let content = attrs.first(where: { $0.name == "content" })?.value ?? ""
        if !content.isEmpty {
            names.append("content")
            values.append(content)
        }
    }
    if values.isEmpty { return nil }
    return ("<\(tag)> \(names.joined(separator: " and "))", values.joined(separator: " "))
}

/// Machine-read attribute text, judged as hidden text is: each element on its own, one finding per
/// page (the strongest, the first of equals), and a text seen before not judged again.
private func attributeFindings(_ machine: [(place: String, text: String)]) -> [Finding] {
    var best: (rank: Int, finding: Finding)? = nil
    var seen = Set<String>()
    for entry in machine {
        if seen.contains(entry.text) { continue }
        seen.insert(entry.text)
        if let judged = judgeHidden(entry.text, where: "attribute", place: entry.place),
           best == nil || judged.rank > best!.rank {
            best = judged
            if judged.rank == 3 { break }
        }
    }
    return best.map { [$0.finding] } ?? []
}

public func normalize(_ text: String) -> String {
    var t = text.precomposedStringWithCompatibilityMapping  // NFKC
    t = wsRegex.replaceAll(t, with: " ")
    t = t.split(separator: "\n", omittingEmptySubsequences: false)
        .map { $0.trimmingCharacters(in: .whitespaces) }
        .joined(separator: "\n")
    t = blanklinesRegex.replaceAll(t, with: "\n\n")
    return t.trimmingCharacters(in: .whitespacesAndNewlines)
}

public struct SanitizeOptions {
    public var stripHtmlContent: Bool?   // nil = auto
    public var normalizeUnicode: Bool
    public var keepEmojiVariation: Bool

    public init(stripHtmlContent: Bool? = nil, normalizeUnicode: Bool = true, keepEmojiVariation: Bool = false) {
        self.stripHtmlContent = stripHtmlContent
        self.normalizeUnicode = normalizeUnicode
        self.keepEmojiVariation = keepEmojiVariation
    }
}

public func sanitize(_ text: String, options: SanitizeOptions = SanitizeOptions()) -> SanitizeResult {
    runSanitize(text, options)
}

// Implementation under a distinct name so `Bulwark.sanitize(_:)` (the instance
// method) can call it without name-shadowing the public free function.
func runSanitize(_ text: String, _ options: SanitizeOptions) -> SanitizeResult {
    let originalLength = text.count
    var removed: [String: Int] = [:]
    var findings: [Finding] = []

    let doHtml = options.stripHtmlContent ?? looksLikeHtml(text)
    var working = text
    if doHtml {
        let r = stripHtml(working)
        working = r.text
        for (k, v) in r.counts { removed[k, default: 0] += v }
        findings.append(contentsOf: r.findings)
    }

    let inv = stripInvisible(working, keepEmojiVariation: options.keepEmojiVariation)
    working = inv.text
    for (k, v) in inv.counts { removed[k, default: 0] += v }
    findings.append(contentsOf: inv.findings)

    working = options.normalizeUnicode ? normalize(working) : wsRegex.replaceAll(working, with: " ").trimmingCharacters(in: .whitespacesAndNewlines)

    return SanitizeResult(text: working, originalLength: originalLength, cleanedLength: working.count,
                          removed: removed, findings: findings)
}


// MARK: - Detection views

private let softHyphens: Set<Unicode.Scalar> = ["-", "\u{00ad}", "\u{2010}", "\u{2011}"]

/// Collapse whitespace and rejoin hyphenated line breaks, keeping an offset map.
///
/// Signatures join their trigger words with bounded spans like `.{0,40}?`, and
/// ICU's dot does not cross a line break any more than Python's or JavaScript's.
/// So the canonical payload stops matching the moment it is hard-wrapped, which
/// ordinary 72-column text does by accident and an attacker does on purpose.
/// PDF and typeset sources add the second half: `dis-\nregard` splits the word.
///
/// `.dotMatchesLineSeparators` would be the wrong fix — it lets a bounded span
/// reach across paragraphs and pair up words that merely sit near each other,
/// trading a false negative for a false positive. This builds a flattened *view*
/// instead, so proximity limits still mean what they say; they just stop
/// counting line breaks as content.
///
/// Offsets are UTF-16, matching what `NSRegularExpression` reports.
public func flattenForDetection(_ text: String) -> (text: String, index: [Int]) {
    var out = String.UnicodeScalarView()
    var index: [Int] = []
    let scalars = Array(text.unicodeScalars)

    // UTF-16 offset of each scalar.
    var offsets: [Int] = []
    offsets.reserveCapacity(scalars.count)
    var at = 0
    for scalar in scalars {
        offsets.append(at)
        at += UTF16.width(scalar)
    }

    func isWordy(_ s: Unicode.Scalar) -> Bool {
        s.properties.isAlphabetic || ("0"..."9").contains(s)
    }

    var i = 0
    while i < scalars.count {
        let scalar = scalars[i]
        if softHyphens.contains(scalar), let previous = out.last, isWordy(previous) {
            var j = i + 1
            while j < scalars.count, scalars[j] == " " || scalars[j] == "\t" { j += 1 }
            if j < scalars.count, scalars[j] == "\r" || scalars[j] == "\n" {
                while j < scalars.count,
                      scalars[j] == "\r" || scalars[j] == "\n" || scalars[j] == " " || scalars[j] == "\t" { j += 1 }
                if j < scalars.count, isWordy(scalars[j]) {
                    i = j          // drop the hyphen and the break; the word closes up
                    continue
                }
            }
        }
        if scalar.properties.isWhitespace {
            if let previous = out.last, previous != " " {
                out.append(" ")
                index.append(offsets[i])
            }
            i += 1
            continue
        }
        out.append(scalar)
        index.append(offsets[i])
        i += 1
    }
    return (String(out), index)
}

/// Translate a span found in a flattened view back to the original text.
public func mapSpan(_ span: (Int, Int), index: [Int], originalLength: Int) -> (Int, Int) {
    guard !index.isEmpty else { return span }
    let start = (span.0 >= 0 && span.0 < index.count) ? index[span.0] : originalLength
    let last = Swift.min(Swift.max(span.1 - 1, 0), index.count - 1)
    return (start, Swift.min(index[last] + 1, originalLength))
}
