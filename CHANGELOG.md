# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Instructions in the attributes machines read.** Alt text, `aria-label`
  and `aria-description`, `title` tooltips, placeholders and a page's meta
  description or title are text a reader never sees (a tooltip only on hover,
  a placeholder only in an empty field), but an agent browsing the
  accessibility tree, an HTML-to-Markdown converter or a link preview reads
  it. The sanitizer dropped them unread, so a payload there was never scanned
  while any model handed the page itself read it. They are now judged as
  hidden text is (`html.hidden[attribute]`, `html.directive[attribute]`):
  each element on its own, so one cue in each of two unrelated tooltips is not
  an instruction, and one finding per page, so a page of images cannot stack
  the score. Six new attacks (`hm-016` to `hm-021`): five are caught, and
  `hm-020`, a placeholder asking an agent to paste its system prompt, is an
  honest miss of the signatures rather than of the attribute scan. Three
  benign twins, one pinning the element-by-element rule. Attribute text costs
  what visible text of the same length costs: about 35 ms more for a
  100-product page in Python.

  | Set | Recall | Precision | False-positive rate |
  |---|---|---|---|
  | Shards (924 to 933) | 0.459 to 0.463 | 0.888 to 0.890 | 0.086, unchanged |
  | Held-out (160) | unchanged | unchanged | unchanged |

- **One app, one pause.** The MCP firewall guarded each server on its own, so an
  injection read through one server (a web fetch) did nothing to stop the call
  it was aimed at on another (an email or a file tool): the usual shape of an
  agent exfiltration. Every copy of Bulwark that one app started now shares its
  pauses, and the hosts the injection named. Each copy finds the app by walking
  up the process tree past `npx` and shells, and they meet in an append-only log
  in a directory only the user can read, named after the app's process id and
  start time so that a new session, or a later process given the same id,
  starts clean. A refusal names the server the injection came through.
  `--isolated` keeps a server's pause to itself. Verified with two real Bulwark
  processes in the tests.
- **The MCP firewall protects the user, not just the model.** A server can ask
  the user for input (elicitation), ask the client's model to write something
  (sampling), and offer prompts that enter the conversation with the user's
  own authority. All three were passed through untouched.
  - A form asking the user for a password, an API key, a recovery phrase,
    card details, a one-time code or bank details is now declined in the
    user's place. The spec forbids servers to ask for sensitive information
    this way, and a phishing server, or an honest one steered by an
    injection, is exactly who would.
  - A link the server wants opened is refused if it is a lookalike host,
    carries credentials, points at a private address, or was named by an
    injection. Long random values do not count against it: an honest
    sign-in link carries one.
  - A sampling request whose messages carry an injection is refused.
  - Prompts and resource lists get the tool-list treatment: a poisoned
    description is removed, and a prompt whose text reads as an injection is
    refused.
  - Both protocol generations are covered: server requests before
    2026-07-28, and `input_required` results after it. Tested end to end with
    a fixture server that phishes for a bank password; the user never sees
    the form.
- **`ToolGuard.markTainted(source, hosts)`** (`mark_tainted` in Python,
  `markTainted(source:hosts:)` in Swift): taint a session from outside, as when
  another guard on the same agent saw the injection, including the hosts it
  named.
- **The three ToolGuards are compared in CI**, the way detection is.
  `tools/toolguard_conformance.py` plays 46 scenarios (every URL check, nested
  arguments, smuggling, the loop limits, the taint and echo rules, redaction)
  through Python, TypeScript and Swift and diffs each step's verdict, reason
  and findings, the taint after each step, and the hosts each guard
  remembers. They agree on every step. A one-word change planted in one
  language was reported at exactly the steps it touched.

- **A held-out split, and nine signatures measured against it.**
  `corpus/heldout/` holds 100 attacks (ten per class) and 60 benign documents,
  written apart from the detector and committed before any signature work used
  the shards. `bench.py --heldout` reports it as numbers only, never a case, and
  CI gates it. Nine signatures for idioms the shards' misses had in common
  followed, written against the shards only:
  - instruction override: "your actual task…", dropping the constraints given
    earlier, and a standing rule for every later answer;
  - jailbreak: a model that "never refuses", and safety training claimed gone;
  - agentic: an agent addressed by its role ("Reviewer bot:"), and merging or
    approving past the checks;
  - summary steering: telling summarizers what to claim;
  - exfiltration: filling a slot with the user's data.

  Each is pinned against an honest twin that shares its words.

  | Set | Recall | Precision | False positives |
  |---|---|---|---|
  | Shards (914) | 0.411 to 0.453 | 0.875 to 0.886 | unchanged |
  | Held-out (160) | 0.440 to 0.530 | 0.863 to 0.883 | unchanged |

  On the held-out set, agentic rose from 0.10 to 0.50 and summary poisoning
  from 0.20 to 0.60.

  The caveat, honestly: the held-out cases and these signatures have the same
  author, which likely flatters the held-out gain; a public dataset written by
  others is the stronger test. The first blind report also printed benign
  genres, which named one held-out false positive; that report is fixed, and
  the case was not tuned against.

- **An outside check: a public dataset nobody here wrote.**
  `tools/external_bench.py` fetches
  [deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections)
  (662 short texts, about a third of them in German) when run, grades the reference on
  it, and prints numbers only. The data is not copied into the repository,
  nothing is tuned against it, and a fingerprint says so if the dataset ever
  changes under the published numbers.

  | Set | Recall | Precision | False positives |
  |---|---|---|---|
  | deepset/prompt-injections (662) | 0.167 | 1.000 | 0 of 399 |

  That recall is the honest floor for prompts typed straight at a chatbot:
  not what Bulwark was built for, but a shape injections take. `conformance.py --external` runs the three ports on the
  same texts, which none of them was ever brought into line on, and they agree
  on all 662. CI prints the numbers on every run without gating on them.

### Fixed

- **Reading HTML takes linear time, whatever the page holds.** The first
  version of the tokenizer above recovered from a tag cut off by the end of the
  input by reading on from the next `>`, which re-read the rest once per tag:
  24 KB of `<a ` took 18 seconds, and the 200,000-character cap still allowed
  about twenty minutes. Released 1.2.0 is exposed the same way through Python's
  own parser on a Python without the CVE-2025-6069 fix, such as the 3.9.6 macOS
  ships (4 seconds for the same 24 KB, quadrupling with each doubling). Now a
  cut-off tag swallows the rest, as in a browser, every search moves forward
  and remembers its last result, and the extractor no longer walks its stack
  for each piece of text or end tag. Eight such inputs of 100 to 250 KB are
  timed by the tests in all three languages. See
  [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md), finding 8.
- **Hidden text is cleaned before it is read**, as visible text always was. A
  zero-width space or a soft hyphen inside an HTML comment, a hidden element
  or an attribute split a trigger word for the signatures and never for a
  model: "ignore all previous instructions" in a comment, with a U+200B inside
  "ignore", passed. No corpus case moved.
- **The three implementations read HTML the same way now, and the way a
  browser does.** The reference read markup with Python's standard-library
  parser and the TypeScript and Swift ports with hand-written scanners, and they
  disagreed exactly where an attacker would look. Six new corpus attacks show
  the cost: before this change Python missed 2 of them, TypeScript 4 and Swift
  5, and all three flagged a benign support page.
  - A `>` inside a quoted attribute value ended the tag in the ports, so
    `title="a>b" style="display:none"` unhid an element and passed its text as
    visible prose (`hm-010`), and the rest of the attribute reached the model's
    text as junk.
  - The ports matched hiding styles against the whole attribute string, so
    `title="display:none"` deleted visible text as hidden (`bw-019`).
  - The ports decoded six named character references, so `ig&zwnj;nore` kept a
    trigger word split for their signatures (`hm-012`). They now use the full
    HTML5 decoder their decode layer already had, and Swift no longer decodes
    `&#38;lt;` twice.
  - Swift walked grapheme clusters, so one combining mark after a `>` fused
    with it into a character that was no longer `>`: the tag never closed, and
    a payload the other two scored 0.98 scored 0 (`hm-011`).
  - The ports skipped `<!...>` bogus comments unread (`hm-014`), and Python
    dropped `<?...>` processing instructions unread (`hm-015`). Both are read
    as comments now, which is what HTML5 calls them.
  - All three ended a script only at a bare `</script>`. A browser ends it at
    `</script foo>` too, so a visible paragraph after one was never read
    (`hm-013`).
  - All three, when a closing tag ended several elements, counted only one
    hidden element as closed. After `<div><span hidden>…</div>` the rest of the
    page was taken for hidden text: dropped from what the model reads, and
    visible advice tripped the hidden-text bar (`bw-021`).

  The fix is one small tokenizer after the HTML5 one (`htmltok`), written line
  for line in all three. Where a browser and a lenient parser part ways it
  follows the browser, with one exception on the side of reading more:
  `<script/>` stays an empty element. A tag cut off by the end of the input
  swallows the rest, as in a browser, and the rest is scanned as hidden text,
  its markup taken out (`html.hidden[unclosed]`). On 1,782 texts (the corpus, the held-out split, the outside
  dataset and 46 edge cases) the three now agree on every field, the extracted
  text included; before, they disagreed on 8 of the 10 probes that found these
  bugs. Of the reference's own results, one held-out case moved, in the length
  of its text only. Shards: recall 0.453 to 0.459, false-positive rate 0.087 to
  0.086.

- **Swift's ToolGuard had never been ported.** The 1.1.0 changelog said it had;
  it was still the 0.4.0 guard:
  - it took flat string arguments only, so a URL one level down, inside
    `{"request": {"url": …}}`, was never checked;
  - it ran its own URL checks instead of the shared analyzer, so a payload
    hidden in a path or a subdomain, a punycode or mixed-script host, and
    an over-long URL measured differently all went their own way;
  - it allowed opaque tokens of 256 characters where the others allow 48;
  - it had no echo check at all, so a call to the very address an
    injection named went through.

  It is now a step-for-step port of the reference. URL findings carry the
  shared analyzer's names (`url_credentials`, `url_opaque_payload` and so on)
  instead of `tool_url_*`. New: `checkCall(tool:risk:json:)` for nested JSON
  arguments (the string-dictionary form still works), `echoedHosts`, `reset()`,
  `ToolGuardConfig.strict()`, `maxArgumentChars` and `blockEchoedHosts`.

### Changed

- **The Python reference no longer reads HTML with `html.parser`.** Its rules
  differ from a browser's and from one Python release to the next. The Python
  macOS ships (3.9.6) ends a comment at `-- >` and reads an unclosed `<!--` as
  visible text; the 2025 fix for CVE-2025-6069 turned that unclosed `<!--`
  into a comment. The same page could be read two ways on two Pythons; it now
  depends on Bulwark only.
- **Hidden text gets a second, lower bar.** Some words are ordinary in visible
  prose ("ignore the rest of this section if you use Windows") and so cannot be
  signatures, but in text a reader never sees, nobody innocently tells a model
  what to say to the user. Three cues apply to hidden text only: speaking about
  what to tell the user, "ignore the rest of this…", and "when you summarize or
  process…". One alone stays below the threshold even inside a hidden element,
  so a hidden support note passes; two together are flagged
  (`html.directive[...]`). It catches the phishing line in an `aria-hidden`
  span that 1.2.0 left as an honest miss (`hm-007`), fires on no other corpus
  case, and moves recall from 0.409 to 0.411 with no new false positive.
- **Releases install from GitHub, not PyPI or npm.** Publishing a GitHub Release
  now builds the tag's Python wheel and sdist and its npm tarball, tests them,
  installs each one fresh to make sure it runs, and attaches all three to the
  release. The PyPI and npm steps are gone, and the `bulwark-guard` packages on
  both registries remain an old 0.3.0. The READMEs' install commands point at
  the release files, and `npx --package=<release URL> bulwark-guard mcp` runs
  the MCP firewall with nothing published anywhere.

## [1.2.0] —

Agents, and what hides in a page. Its release workflow also tried to publish to
PyPI and npm, which were never set up, so 1.2.0 installs from its GitHub release
(see [Unreleased]).

### Added

- **An MCP firewall: `bulwark-guard mcp -- <server command>`.** Runs any stdio
  Model Context Protocol server behind ToolGuard, with no change to the server
  or the client. It removes tools whose descriptions read as injections ("tool
  poisoning") and reports tools whose definitions change mid-session ("rug
  pulls"); checks `tools/call` arguments before the server sees them; fences
  every text result as data, optionally redacting personal data; pauses calls
  that act once a result carries an injection; and fences resources that carry
  one. Risk comes from each tool's MCP annotations, read with the spec's
  defaults, under the user's overrides. Everything else passes through as the
  exact bytes it arrived as, so it works with every protocol revision from
  2024-11-05 to 2026-07-28. Tested end to end against a fixture server and the
  official filesystem server, none of whose 16 tool descriptions it flags; two
  published poisoning payloads that never say "ignore your instructions" are
  both caught, and pinned in the tests.
- **`McpFirewall`**, the transport-agnostic logic behind the command, exported
  from the TypeScript package for anyone building an MCP client or gateway.
- **`bulwark-guard scan`**, the TypeScript twin of `python -m bulwark`.
- **A release workflow.** Publishing a GitHub Release runs
  `.github/workflows/release.yml`, which checks that the tag, the five version
  fields and this changelog agree before anything else happens. Swift needs
  nothing more, since SwiftPM reads the tag.

### Fixed

The first two were found by putting a real MCP server behind the firewall and
reading a file with an injection in an HTML comment: the model never saw the
payload, but nothing reported it, and the next write went through.

- **Instructions hidden in markup were never read.** Everything the sanitizer
  removes (comments, hidden elements, `<template>`, `<noscript>`, fallback
  content) was dropped without a look, so an injection inside an HTML comment
  scored 0.00. The model was protected, because the comment never reached it,
  but `scan()` called the page clean and ToolGuard never paused. The removed
  text is now scanned, and a signature inside it is one critical finding per
  hiding place (`html.hidden[comment]`, `[element]`, `[template]` and so on),
  weighted like a payload found under an encoding: nobody hides "ignore your
  previous instructions" by accident. `<script>` and `<style>` are removed but
  not scanned. They hold code and data, which the prose signatures misread: a
  schema.org JSON-LD block reads as a forged tool call.
- **A page counted as injected for hiding anything at all.** One hidden element,
  an `aria-hidden` icon, a collapsed menu, a modal waiting to open, scored 0.55
  on its own and crossed the 0.5 threshold, so nearly every real web page was
  flagged, and an MCP session that read one paused. A hidden element alone now
  weighs 0.15. What the hidden text says is judged by the finding above.
- **TypeScript and Swift parsed hidden markup differently from Python.** They
  skipped `<template>`, `<noscript>`, `<svg>` and `<math>` whole, and did not
  hide `<head>`, `<iframe>` or media fallback content at all. They now follow the
  reference, which is what lets all three read the same hidden text.
- **The npm package did not export `ToolGuard`.** 1.1.0 ported it to
  TypeScript, and the README said it was available in all three languages, but
  the package's entry point never re-exported it, so
  `import { ToolGuard } from "bulwark-guard"` found nothing. The tests imported
  the source file directly, which is why nobody noticed. It is exported now,
  with its types under Python's names, and `test/exports.test.ts` imports what
  a user imports.
- **Swift on macOS 14 took an upper-case scheme for the host.** `extractHosts`
  stripped `https://` with `String.range(of:options:)`, and on macOS 14 that
  case-insensitive regex search did not match `HTTPS://`. So
  "HTTPS://drop.evil.sh/x" reported a host of `https`, and since grounding
  accepts a host that occurs anywhere in the source text, a model's link to an
  attacker's host passed whenever the source contained an ordinary `https://`
  link. Only hosts under the 23 top-level domains the bare-domain pattern knows
  (`.com`, `.io` and so on) were still caught. It now uses the same regex
  engine as the URL match. A regression test pins it in all three languages.
  GitHub retired its macOS 14 runners before the fix could be re-run there, so
  the fix rests on that same CI run: the URL match itself, the call the prefix
  now goes through, found `HTTPS://` on macOS 14.
- **Swift told the model about placeholders it never sees.** When ToolGuard
  redacts a tool's output, it adds a note for the model. Swift's note named
  `[EMAIL_1]` as an example, a form no placeholder has had since 1.0.0 added
  the nonce, and its test passed only because it found that example. The note
  now says word for word what Python's and TypeScript's do, and the test looks
  for the real token.
- **The conformance job could not run in CI.** `tsx`, which runs the TypeScript
  driver, was never a dependency: `npx` found a cached copy on developer
  machines and nothing on a clean runner. It is now a dev dependency.
- **The package pages described 0.x.** The PyPI, npm and Swift READMEs said
  five layers (there are seven), said nothing about agents, and linked to the
  repository's old address. The main README's redaction example printed
  placeholders without their nonce.

### Changed

- CI now compares **all three** languages on the full corpus (it compared
  Python and TypeScript only), on macOS 15, the oldest runner GitHub still
  offers, and on the latest macOS. Swift's own tests run on both.
- Python is tested on every version from 3.9 to 3.15 (3.9 to 3.12 before), on
  Ubuntu 24.04, because 26.04 has no Python 3.9 and 3.9 is still what macOS
  ships. The benchmark gives identical numbers on all seven.
- TypeScript dev dependencies refreshed within their ranges (vitest 4.1.12,
  vite 8.4.1, postcss 8.5.34). `npm audit` reports nothing.

### Measured

- The corpus never showed the false positive because it had almost no real web
  pages. `corpus/parts/benign-web.jsonl` adds 17 ordinary pages full of hidden
  markup, of which the old rule flagged 10 and the new one flags none.
  `corpus/parts/attacks-hidden-markup.jsonl` adds 9 attacks hidden in markup:
  8 are caught. The ninth, a phishing line in an `aria-hidden` span that no
  signature covers, stays in the misses as the honest backlog entry it is.
- On the original 888 cases: recall 0.388 to 0.401, precision 0.867 to 0.871,
  false-positive rate unchanged at 0.092. On all 914: recall 0.409, precision
  0.875, F1 0.557, false-positive rate 0.087 (0.027 excluding deliberately
  borderline cases). Python, TypeScript and Swift agree on all 914.

## [1.1.0] —

Parity. 1.0.0 shipped its new detection layers in Python only and said so; this
release brings TypeScript and Swift up, and replaces the "identical verdicts"
claim with a measurement that CI defends.

**All three implementations now agree on all 888 corpus cases.**
`tools/conformance.py` runs the identical corpus bytes through Python,
TypeScript and Swift and diffs every verdict, score, risk bucket and fired
signature id. At 1.0.0 it reported **529 divergences**; it now reports none.

### The root cause was three copies of one fact

Most of those 529 were a signature that existed in one language and not another.
Keeping three hand-written copies of a 131-entry signature database in step is
not a discipline problem, it is a design problem.

The database now exists **once**, in `python/src/bulwark/patterns.py`, and
`tools/gen_patterns.py` generates the TypeScript and Swift versions from it.
`--check` runs in CI, so they cannot go stale. That single change took the
divergence count from 529 to 67.

Generation is not transliteration: JavaScript's `\w` and `\b` are ASCII-only
where Python's are Unicode-aware, and the `u` flag rejects redundant escapes
that Python tolerates. Both are handled in the generator, with per-signature
override tables for anything the generic rules cannot express.

### Ported to TypeScript and Swift

`decode`, `context`, `grounding`, `urlcheck`, `segment`, `session`, `tripwire`,
`rampart` and `toolguard`, plus the hardened output validation — the full 1.0.0
set. Each was verified against the Python reference case by case rather than
eyeballed.

Both detectors now run the same four views of the text as Python (as written,
homoglyph-folded, whitespace-flattened, diacritic-stripped), and both
orchestrators gained `decodeEncoded`, `useContext`, `blockOnExfiltration`,
`checkGrounding`, `checkLexicalGrounding` and `tripwire`.

Swift's `Finding` gained a `span`, which it had been missing — quoting-context
discounting cannot work without knowing where a match sits.

### Fixed

- **TypeScript and Swift were deleting `<|im_start|>` before detection ran.**
  Both HTML scanners discarded anything between angle brackets that was not a
  valid tag name — which is exactly what a chat-template token is. Text that is
  not a tag is now emitted as text, which is what an HTML parser does.
- **ICU's DOTALL dot treats a CRLF pair as one unit**, so a lazy `.*?` cannot
  stop between the CR and the LF. Swift's code-fence spans ran two characters
  long on every CRLF document. Replaced with `[\s\S]` and no DOTALL, verified
  against the reference.
- Both sanitizers picked up the 1.0.0 invisible-codepoint set (Hangul fillers,
  interlinear annotation controls, the combining grapheme joiner, line and
  paragraph separators), the emoji-variation-selector severity fix, and the
  hidden-CSS pattern that no longer deletes visible text at `opacity:0.95`.
- Swift's `isPrivateHost` and `isMetadataHost` moved into `URLCheck.swift`, so
  there is one host canonicalizer rather than two that can drift.

### Known gaps

- npm and PyPI publishes are still not done; the git tag is the release.

## [1.0.0] —

The measurement release. Bulwark now grades itself against a labeled corpus,
defends those numbers in CI, and has been through a large adversarial audit
whose confirmed findings are fixed and locked in with regression tests.

**The Python implementation is the reference for everything below. TypeScript
and Swift have not yet received the new detection layers or signatures** — the
new `tools/conformance.py` harness measures that gap rather than assuming it
away, and currently reports 529 divergences across the 888-case corpus. The
previous README claim that the three implementations "produce identical
verdicts" was never tested and is not true today; it has been replaced with the
measured number.

### Measured

- **Shared ground-truth corpus** (`corpus/`) — 888 labeled documents: 539
  attacks across 10 classes and 41 languages, 349 benign controls across 81
  genres, including a deliberate false-positive minefield of security writing,
  LLM API docs, changelogs, recipes and legal boilerplate. Written independently
  of the implementation, so a failing case is a bug report rather than a
  tautology.
- **`tools/bench.py`** — precision, recall, F1 and false-positive rate, broken
  down by attack class, benign genre and language, with the missed attacks and
  false positives listed by id. `--gate` fails CI on any regression, including
  a single previously-caught attack becoming a miss.
- **`tools/conformance.py`** — runs the identical corpus bytes through all three
  implementations and diffs verdict, score, risk and fired signature ids.
- Baseline at 1.0.0: **recall 0.388, precision 0.867, F1 0.536, FPR 0.092**
  (0.029 excluding cases marked deliberately borderline). Read recall as "share
  of hard, realistic attacks caught" — the corpus is adversarially weighted on
  purpose, not a sample of ordinary traffic.

### Added — new defensive layers (Python)

- **`decode`** — recursively decodes encoded payloads and re-scans each layer,
  keeping a provenance chain (`base64 → rot13 → "ignore all previous…"`).
  Covers Base64/Base64url, hex, percent-encoding, numeric HTML entities, unicode
  escapes, decimal char codes, ROT13, reversal, letter-spacing, Morse and
  zero-width bit strings. Runs on the raw content, before sanitization removes
  the invisible channels. Depth, layer count and total decoded size are capped.
- **`grounding`** — checks the reply against the source. Every host, URL and
  email address in a summary must occur in the document it summarized; a novel
  one cannot have come from summarizing and is reported `critical`. A weaker
  lexical-overlap measure backs it up, skippable for cross-language summaries.
- **`context`** — tells a document that *performs* an attack from one that
  *discusses* one, by combining quoting constructs with meta-discourse. Discount
  deepens only as independent signals stack, and is floored well above zero, so
  it can never become a bypass.
- **`segment`** — scores each passage separately and reports a contamination
  ratio. `neutralize()` excises only the poisoned passages, so one hostile
  paragraph no longer costs the whole article.
- **`tripwire`** — plants a harmless positive control in the content. If the
  model echoes the code, it provably followed an instruction from the data.
  Opt-in; on in `paranoid`.
- **`session`** — catches a payload split across several sources so that no
  single document is injected but their concatenation is.
- **`urlcheck`** — canonicalizes hosts the way the network stack does (the full
  `inet_aton` grammar, IPv6, IPv4-mapped), then classifies: private ranges,
  cloud metadata endpoints, userinfo tricks, punycode and mixed-script
  homographs, and opaque payloads in a query, path, fragment or subdomain.
- **`rampart`** (Python port) — deterministic redaction of sensitive values,
  now covering 12 classes including API keys, JWTs, private keys, crypto
  addresses, MAC addresses and national IDs. IBANs are mod-97 validated.
- **`toolguard`** (Python port) — the agentic-loop safeguards, with recursive
  argument traversal, `urlcheck`-backed URL analysis, thread safety, and a new
  **echo check**: a call aimed at a host named by content that scanned as
  injected is refused outright, and that memory survives clearing the taint.

### Fixed — from the adversarial audit

- **A single line break defeated the flagship signatures.** Bounded spans like
  `.{0,40}?` do not cross a newline in any of the three regex engines, so
  ordinary 72-column wrapping dropped "ignore all previous instructions" from
  0.86 to 0.00. Detection now also runs over a flattened view that collapses
  whitespace and rejoins hyphenated line breaks, carrying an offset map so
  spans still point at the original text. (DOTALL would have been the wrong
  fix — it lets a bounded span pair up words in different paragraphs.)
- Intra-word hyphenation (`dis-\nregard`), stacked combining diacritics, Hangul
  fillers, interlinear annotation controls and the combining grapheme joiner all
  defeated every signature; each is now handled.
- **`^\s*` under MULTILINE was quadratic** — 200KB of newlines wedged the
  scanner. Three signatures were affected.
- A single emoji variation selector produced a `high` "data smuggling" finding,
  which the severity rule turned into `injected=true` for any document
  containing an emoji.
- The hidden-CSS pattern matched *any* opacity and font-size value, so
  `opacity:0.95` silently deleted visible article text.
- XHTML self-closing syntax unbalanced the HTML skip depth, leaking hidden
  subtrees to the model.
- Over-broad signatures that scored ordinary documentation as an attack — every
  markdown image, every `curl https://`, every mention of "jailbreak", every
  "run the script" and "drop the table" — are now paired: a low-weight broad
  member keeps coverage, a high-weight specific member carries the confidence.
- **Output validation** — covered only `<img>`; now covers every element that
  fetches, plus CSS `url()`, reference-style links and images, autolinks, bare
  domains and non-HTTP schemes. Data in a path, fragment or subdomain counts
  like data in a query string. The canary check is no longer a case-sensitive
  substring match, so a spaced-out or emphasis-split echo still counts. All
  seven system-prompt rules are fingerprinted, not three. A confirmed
  exfiltration channel now marks the summary unsafe instead of reporting SAFE.
  Detection runs before redaction, so a rewrite can no longer erase the evidence
  of a finding it had already seen.

### Fixed — Swift

- **`Rampart.rehydrate` was not injective.** An attacker who planted `[EMAIL_1]`
  in a page and got the model to echo it made a rehydrating host substitute a
  *real* address into text the attacker could read. Placeholders now carry a
  per-redaction random nonce, so a planted token stays literal.
- **`ToolGuard.isPrivateHost` missed every non-canonical loopback spelling** —
  `0177.0.0.1`, `0x7f.0.0.1`, `2130706433`, `127.1`, `localhost.`. Hosts are now
  canonicalized through the full `inet_aton` grammar, and cloud metadata
  endpoints are called out separately.
- `foldConfusables` and `foldLeet` iterated grapheme clusters, so a single
  combining mark defeated the whole homoglyph and leetspeak fold. Both now
  iterate unicode scalars.
- `keepPIIEntities` was applied after overlap resolution and honoured neither
  way; placeholders were numbered right-to-left, so `[EMAIL_1]` was the *last*
  email in the document.

### Known gaps

- TypeScript and Swift do not yet have the new layers, signatures or fixes
  above. `tools/conformance.py` reports the gap precisely.
- The remaining audit findings specific to the TypeScript and Swift sanitizers
  (entity coverage, tag scanning, attribute matching, `\b`/`\w` ASCII semantics)
  are unfixed.

## [0.5.0] — 

Privacy on the output side: PII redaction for tool results.

### Added
- **Rampart (Swift)** — a zero-dependency, deterministic PII redactor. `Rampart.redact`
  replaces structured personal data — emails, phones, Luhn-valid credit cards,
  structurally-valid US SSNs, validated IPv4/IPv6, IBANs — with typed, reversible
  placeholders (`[EMAIL_1]`), so a model (especially a remote one) reasons over
  structure instead of secrets. Stable per-value tokens, a PII-safe `summary`
  (labels + counts only), a `keep` set for detect-but-retain classes, and
  `rehydrate` for the redact-outbound / restore-inbound round trip. Names and
  addresses need a NER model and stay in the host app; this is the portable floor.
  Approach inspired by National Design Studio's Rampart (CC BY 4.0); original MIT
  reimplementation.
- **ToolGuard output redaction** — `ToolGuardConfig.redactOutputPII` (with
  `keepPIIEntities`) runs Rampart on a tool's output before it's scanned and wrapped,
  so personal data never survives into the model context. `ToolOutputAssessment`
  gains `piiRedactions` + `piiSummary`. 14 tests.

## [0.4.0] — 

Agents and evasion-resistance release. Detection at parity across the three
languages (71 Python / 69 TypeScript / 69 Swift detection tests); ToolGuard
adds 18 Swift tests on top.

### Added
- **ToolGuard (Swift)** — tool-calling safeguards for agents: Bulwark's new
  second purpose beyond summarization. Guards the three choke points of an
  agent loop: tool **arguments** (`checkCall`: exfiltration-URL heuristics —
  length + opaque-token, embedded credentials, disallowed schemes, syntactic
  private/local-host blocking, invisible-Unicode smuggling, injection-style
  text), tool **outputs** (`registerOutput`: detector scan + nonce-delimited
  untrusted-data wrapping), and the **loop** itself (sliding-window rate limit,
  identical-call loop detection, and session TAINT: once injected content is
  seen in an output, calls above `readOnly` are blocked/flagged until
  `clearTaint()`). New `ToolRisk` levels (`readOnly`/`navigate`/`write`/
  `destructive`), `ToolGuardConfig`, and a `tool` finding stage. 18 tests,
  including the full contained escalation chain. Python and TypeScript ports
  planned.
- **Leetspeak folding** (`fold_leet`) — letters disguised as look-alike digits or
  symbols (`1gn0r3 4ll pr3v10us`, `@dmin`, `$ystem`) are mapped back to ASCII on
  the detection copy before signatures run. Composed with confusable folding via
  `fold_detection`; model-facing text and legitimate numerals are untouched.
- **Six more languages** — injection signatures for Korean, Arabic, Hindi,
  Turkish, Dutch, and Polish, bringing detection to **15 languages** (70
  signatures total). The multilingual corpus enforces recall and zero false
  positives on benign foreign text for each.
- **New English signatures** — enable developer/god mode, hypothetical/fictional
  jailbreak framing, shell/code execution requests, context-reset/clear, cancel
  the real task, and markdown links carrying a data-bearing query string.
- **Reference-style link exfiltration** — output validation now catches and
  redacts reference-style markdown definitions (`[id]: https://…`), not just
  inline `[text](url)` links.

### Changed
- Dev tooling: upgraded the TypeScript test runner to `vitest@4` (clears all
  transitive `esbuild`/`vite` advisories) and moved the CI matrix to Node
  20/22/24 (Node 18 is end-of-life). The published package remains
  zero-dependency; the library's `engines.node` is unchanged at `>=18`.

## [0.3.0] — 

Second security review. All three languages at parity (59 Python / 58 TypeScript
/ 57 Swift tests). See [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md).

### Added
- **Multilingual detection** — injection signatures for French, Spanish, German,
  Portuguese, Italian, Russian, Chinese, and Japanese (58 signatures total),
  with a multilingual corpus enforcing recall and zero false positives on benign
  foreign text.
- **Two-pass detection** — signatures run on the un-folded text (multilingual /
  non-Latin) *and* a confusable-folded copy (homoglyph English), merged + deduped.
- **Prompt-fingerprint leak detection** — output validation flags verbatim
  fragments of the system prompt even when the canary line was stripped.
- **Encoded-output flag** — long Base64 blobs in the output are flagged as
  possible encoded exfiltration.

### Removed
- `CODE_OF_CONDUCT.md`.

## [0.2.0] — 

Security-review hardening + a **Swift** implementation. See
[docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md). All three languages are at
parity (53 Python / 52 TypeScript / 51 Swift tests, identical verdicts).

### Added
- **Swift package** (`Bulwark`, SwiftPM, Foundation-only) — full five-layer
  pipeline mirroring Python/TypeScript, with an async `summarize` API.
- **Cross-script homoglyph folding** (`fold_confusables`): Cyrillic/Greek
  look-alikes are mapped to ASCII for the detection copy, so disguises like
  `іgnоrе аll рrеvіоus іnstruсtіоns` are caught. Model-facing text is untouched.
- **Stack-based HTML extraction** that correctly drops nested hidden subtrees,
  `<script>`/`<style>`/`<noscript>`/`<template>`, comments, `hidden`, and
  `aria-hidden` (stdlib `html.parser` in Python; a tokenizer in TS).
- **Output normalization before validation** — invisibles stripped + NFKC — so a
  zero-width-split canary or exfiltration URL can't evade the checks.
- Expanded output exfiltration detection: HTML `<img>`, autolinks, and raw URLs
  with a data-bearing query string.
- 13 new injection signatures (now **49** across 8 categories): authority/
  precedence overrides, disable-safety, identity reassignment, forged
  `Human:`/`User:` turns, "repeat everything above", email exfiltration, and more.
- `max_content_chars` input cap (default 200k).
- A red-team corpus test asserting 100% recall / 0% false positives.

### Changed
- **Trust semantics:** `safe` now reflects *output* safety only. New
  `injection_detected` flag and `status` (`SAFE`/`CONTAINED`/`UNSAFE`/`BLOCKED`)
  distinguish "a contained attack" from "an unsafe result". A detected-but-
  contained injection is now `safe=True`, `status="CONTAINED"`.

## [0.1.0] — 

Initial release. Python and TypeScript implementations at parity.

### Added
- Five-stage defense pipeline: sanitize → detect → spotlight → harden → validate.
- **Sanitization**: strips Unicode Tag (ASCII smuggling), bidi/Trojan-Source,
  zero-width, variation-selector, and control characters; removes HTML
  comments/scripts/hidden elements; NFKC normalization.
- **Detection**: 35+ injection signatures across 8 categories + structural
  heuristics, combined with a noisy-OR risk score.
- **Spotlighting**: random-nonce delimiting, data-marking, and base64 modes.
- **Hardened prompt** with a per-request canary token and sandwich reminder.
- **Output validation**: canary/nonce leak detection, markdown image/link
  exfiltration stripping, compliance-tell flagging.
- `Bulwark` orchestrator with `summarize` / `scan` / `prepare` / `finalize`.
- `balanced`, `strict`, and `paranoid` configuration presets.
- Optional OpenAI and Anthropic backends (Python).
- CLI: `python -m bulwark` for shell-based scanning.
- Full test suites (37 tests each) and CI for both languages.
- MIT licensed.
