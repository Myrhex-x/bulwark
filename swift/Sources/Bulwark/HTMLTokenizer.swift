import Foundation

// Read HTML the way a browser does, identically in all three languages.
//
// A line-for-line port of the reference's `bulwark/htmltok.py`, which explains why it exists: the
// three implementations used to read markup differently, and every difference was a place to hide a
// payload from one of them. This one walks Unicode scalars, as Python walks code points. It used to
// walk grapheme clusters, and a combining mark after a `>` fused with it into one character that
// was no longer a `>`, so the tag never closed and the text after it was never read.

typealias HTMLAttributes = [(name: String, value: String)]

enum HTMLToken {
    case text(String)
    case start(name: String, attrs: HTMLAttributes, selfClosing: Bool)
    case end(name: String)
    case comment(String)
    /// The undecoded content of `<script>` or `<style>`.
    case raw(String)
    /// Everything from a tag the input ends inside of, as written.
    case unclosed(String)
}

/// Raw text: their content is not markup, and ends only at their own end tag.
let htmlRawTextTags: Set<String> = ["script", "style"]

private struct ScalarText {
    let s: [Unicode.Scalar]
    var n: Int { s.count }

    subscript(_ i: Int) -> Unicode.Scalar { s[i] }

    func slice(_ a: Int, _ b: Int) -> String {
        let lo = max(0, min(a, n)), hi = max(lo, min(b, n))
        return String(String.UnicodeScalarView(s[lo..<hi]))
    }

    func find(_ needle: String, _ from: Int) -> Int {
        let pattern = Array(needle.unicodeScalars)
        guard !pattern.isEmpty else { return from }
        var i = max(from, 0)
        while i + pattern.count <= n {
            var k = 0
            while k < pattern.count && s[i + k] == pattern[k] { k += 1 }
            if k == pattern.count { return i }
            i += 1
        }
        return -1
    }

    func startsWith(_ prefix: String, _ at: Int) -> Bool {
        let pattern = Array(prefix.unicodeScalars)
        guard at >= 0, at + pattern.count <= n else { return false }
        for k in 0..<pattern.count where s[at + k] != pattern[k] { return false }
        return true
    }
}

/// `find` that remembers, per needle, where it last looked and what it found. The tokenizer only ever
/// searches forward, so with this no stretch of the input is scanned twice for the same thing, and
/// reading stays linear.
private final class Finder {
    private let t: ScalarText
    private var last: [String: (from: Int, at: Int)] = [:]

    init(_ t: ScalarText) { self.t = t }

    func find(_ needle: String, _ start: Int) -> Int {
        if let hit = last[needle], hit.from <= start, hit.at < 0 || start <= hit.at { return hit.at }
        let at = t.find(needle, start)
        last[needle] = (start, at)
        return at
    }
}

/// Whitespace inside a tag. A browser normalizes CR to LF before tokenizing.
private func isTagSpace(_ c: Unicode.Scalar) -> Bool {
    c == "\t" || c == "\n" || c == "\u{0C}" || c == "\r" || c == " "
}

private func isASCIIAlpha(_ c: Unicode.Scalar) -> Bool {
    (c >= "a" && c <= "z") || (c >= "A" && c <= "Z")
}

func asciiLowercased(_ text: String) -> String {
    var out = String.UnicodeScalarView()
    for c in text.unicodeScalars {
        out.append(c >= "A" && c <= "Z" ? Unicode.Scalar(c.value + 32)! : c)
    }
    return String(out)
}

/// Read a tag's attributes from `t[j]` to its `>`. Returns the index after the tag, the attributes
/// and whether it ended with `/>`, or nil when the input ends inside the tag.
private func readAttributes(_ t: ScalarText, _ start: Int, _ finder: Finder) -> (end: Int, attrs: HTMLAttributes, selfClosing: Bool)? {
    let n = t.n
    var j = start
    var attrs: HTMLAttributes = []
    var seen = Set<String>()
    while true {
        while j < n && isTagSpace(t[j]) { j += 1 }
        if j >= n { return nil }
        let c = t[j]
        if c == ">" { return (j + 1, attrs, false) }
        if c == "/" {
            if j + 1 >= n { return nil }
            if t[j + 1] == ">" { return (j + 2, attrs, true) }
            j += 1  // a stray solidus: read on as before a name
            continue
        }
        // A name runs to whitespace, "/", ">" or "=", but may start with "=".
        let nameStart = j
        j += 1
        while j < n && !isTagSpace(t[j]) && t[j] != "/" && t[j] != ">" && t[j] != "=" { j += 1 }
        let name = asciiLowercased(t.slice(nameStart, j))
        var value = ""
        var k = j
        while k < n && isTagSpace(t[k]) { k += 1 }
        if k < n && t[k] == "=" {
            k += 1
            while k < n && isTagSpace(t[k]) { k += 1 }
            if k >= n { return nil }
            let quote = t[k]
            if quote == "\"" || quote == "'" {
                let end = finder.find(String(quote), k + 1)
                if end < 0 { return nil }
                value = htmlUnescape(t.slice(k + 1, end), attribute: true)
                j = end + 1
            } else if quote == ">" {
                j = k  // "name=>": an empty value, and the ">" ends the tag
            } else {
                var end = k
                while end < n && !isTagSpace(t[end]) && t[end] != ">" { end += 1 }
                value = htmlUnescape(t.slice(k, end), attribute: true)
                j = end
            }
        } else {
            j = k
        }
        if !seen.contains(name) {  // a repeated attribute is ignored, as a browser does
            seen.insert(name)
            attrs.append((name, value))
        }
    }
}

/// Where the raw text of `name` ends: its end tag, as a browser finds it.
private func rawTextEnd(_ t: ScalarText, _ from: Int, _ name: String, _ finder: Finder) -> Int {
    let length = name.unicodeScalars.count
    var j = from
    while true {
        j = finder.find("</", j)
        if j < 0 { return -1 }
        let k = j + 2 + length
        if k < t.n && asciiLowercased(t.slice(j + 2, k)) == name
            && (isTagSpace(t[k]) || t[k] == "/" || t[k] == ">") {
            return j
        }
        j += 2
    }
}

private func bogusComment(_ t: ScalarText, _ start: Int, _ finder: Finder) -> (end: Int, data: String) {
    let end = finder.find(">", start)
    if end < 0 { return (t.n, t.slice(start, t.n)) }
    return (end + 1, t.slice(start, end))
}

/// `t[i..<i+4]` is `<!--`.
private func readComment(_ t: ScalarText, _ i: Int, _ finder: Finder) -> (end: Int, data: String) {
    let j = i + 4
    if t.startsWith(">", j) { return (j + 1, "") }
    if t.startsWith("->", j) { return (j + 2, "") }
    let a = finder.find("-->", j)
    let b = finder.find("--!>", j)
    if a >= 0 && (b < 0 || a < b) { return (a + 3, t.slice(j, a)) }
    if b >= 0 { return (b + 4, t.slice(j, b)) }
    return (t.n, t.slice(j, t.n))
}

/// Split `text` into tokens, as the reference's `htmltok.tokenize` does.
func tokenizeHTML(_ text: String) -> [HTMLToken] {
    let t = ScalarText(s: Array(text.unicodeScalars))
    let n = t.n
    let finder = Finder(t)
    var tokens: [HTMLToken] = []
    var i = 0
    var raw = ""

    func emitText(_ chunk: String) {
        if !chunk.isEmpty { tokens.append(.text(htmlUnescape(chunk))) }
    }

    while i < n {
        if !raw.isEmpty {
            let end = rawTextEnd(t, i, raw, finder)
            tokens.append(.raw(end < 0 ? t.slice(i, n) : t.slice(i, end)))
            raw = ""
            if end < 0 { break }
            i = end
        }
        let lt = finder.find("<", i)
        if lt < 0 {
            emitText(t.slice(i, n))
            break
        }
        emitText(t.slice(i, lt))
        i = lt
        let next: Unicode.Scalar? = i + 1 < n ? t[i + 1] : nil
        if let c = next, isASCIIAlpha(c) {
            var j = i + 1
            while j < n && !isTagSpace(t[j]) && t[j] != "/" && t[j] != ">" { j += 1 }
            let name = asciiLowercased(t.slice(i + 1, j))
            guard let read = readAttributes(t, j, finder) else {
                tokens.append(.unclosed(t.slice(i, n)))
                break
            }
            i = read.end
            tokens.append(.start(name: name, attrs: read.attrs, selfClosing: read.selfClosing))
            if htmlRawTextTags.contains(name) && !read.selfClosing { raw = name }
        } else if next == "/" {
            let after: Unicode.Scalar? = i + 2 < n ? t[i + 2] : nil
            if let c = after, isASCIIAlpha(c) {
                var j = i + 2
                while j < n && !isTagSpace(t[j]) && t[j] != "/" && t[j] != ">" { j += 1 }
                let name = asciiLowercased(t.slice(i + 2, j))
                guard let read = readAttributes(t, j, finder) else {
                    tokens.append(.unclosed(t.slice(i, n)))
                    break
                }
                i = read.end
                tokens.append(.end(name: name))
            } else if after == ">" {
                i += 3  // "</>" is nothing at all
            } else if after == nil {
                emitText("</")
                i = n
            } else {
                let bogus = bogusComment(t, i + 2, finder)
                i = bogus.end
                tokens.append(.comment(bogus.data))
            }
        } else if next == "!" {
            if t.startsWith("<!--", i) {
                let comment = readComment(t, i, finder)
                i = comment.end
                tokens.append(.comment(comment.data))
            } else if asciiLowercased(t.slice(i + 2, i + 9)) == "doctype" {
                i = bogusComment(t, i + 9, finder).end
            } else {
                let bogus = bogusComment(t, i + 2, finder)
                i = bogus.end
                tokens.append(.comment(bogus.data))
            }
        } else if next == "?" {
            let bogus = bogusComment(t, i + 1, finder)
            i = bogus.end
            tokens.append(.comment(bogus.data))
        } else {
            emitText("<")
            i += 1
        }
    }
    return tokens
}

/// Markup removed from text that could not be parsed, in one forward pass: each `<` up to the next
/// `>` becomes a space, so the words on either side of a tag are still read together.
func stripTags(_ text: String) -> String {
    let t = ScalarText(s: Array(text.unicodeScalars))
    var out = ""
    var i = 0
    var gt = -1
    while true {
        let lt = t.find("<", i)
        if lt < 0 { break }
        if gt < lt { gt = t.find(">", lt) }
        if gt < 0 { break }
        out += t.slice(i, lt)
        out += " "
        i = gt + 1
    }
    out += t.slice(i, t.n)
    return out
}
