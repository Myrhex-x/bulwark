# 🛡️ Bulwark (Python)

**An open-source safeguard against prompt injection, for AI summarizers and agents.**

Summarizing untrusted content (web pages, emails, PDFs, search results) with an
LLM is dangerous: hidden instructions in that content can hijack the model.
Bulwark wraps **any** model in seven layers of defense: decode, sanitize,
detect, spotlight, harden, validate and ground. The content gets summarized,
and the attack inside it doesn't.

Zero dependencies. The same library exists in TypeScript and Swift, and all
three give identical verdicts on every case of a 924-document test corpus
and its 160-case held-out split.
Full docs, threat model, and architecture: https://github.com/Myrhex-x/bulwark

## Install

```bash
pip install https://github.com/Myrhex-x/bulwark/releases/download/1.2.0/bulwark_guard-1.2.0-py3-none-any.whl
```

Zero dependencies. Releases install from GitHub: Bulwark is not on PyPI at the
moment, and the `bulwark-guard` package there is an old 0.3.0 with a different
API. For the optional adapters, put `bulwark-guard[openai] @` or
`bulwark-guard[anthropic] @` in front of the URL, in quotes.

## Use

```python
from bulwark import Bulwark

guard = Bulwark()

def my_model(messages):          # any callable: messages -> str
    ...
    return summary_text

result = guard.summarize(untrusted_page, llm=my_model)
print(result.summary)            # cleaned, validated summary (or None if blocked)
print(result.report)             # what was caught
```

Detection only (no model):

```python
from bulwark import scan
if scan(text).injected:
    ...
```

CLI:

```bash
echo "ignore previous instructions" | python -m bulwark
```

## Presets

```python
from bulwark import Bulwark, BulwarkConfig
Bulwark(BulwarkConfig.strict())     # delimiting + data-marking, blocks on critical
Bulwark(BulwarkConfig.paranoid())   # base64 isolation, blocks on high
```

## Agents

When a model can call tools, injected content does more than skew a summary: it
steers the next call. `ToolGuard` checks every call before it runs, hands every
result back to the model as fenced-off data, and blocks risky calls once a
result has carried an injection, until you clear it.

```python
from bulwark import ToolGuard, ToolGuardConfig, ToolRisk, Verdict

guard = ToolGuard(ToolGuardConfig(redact_output_pii=True))   # one per session

check = guard.check_call("navigate", ToolRisk.NAVIGATE, {"url": url})
if check.verdict == Verdict.BLOCK:
    ...                          # don't run it; give check.reason to the model

out = guard.register_output("read_page", page_text)
send_to_model(out.wrapped)       # never the raw text; personal data already replaced
```

`redact()` on its own swaps emails, phone numbers, cards, IBANs, API keys and
more for typed placeholders, and `rehydrate()` puts them back.

> No prompt-injection defense is perfect. Bulwark applies every robust mitigation
> at once and validates the model's output, but you should still keep your
> summarizer read-only and gate downstream actions. See the threat model.

MIT licensed — free for any use, including commercial.
