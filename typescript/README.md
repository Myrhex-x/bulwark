# 🛡️ Bulwark (TypeScript)

> ### Parity with the reference implementation
>
> Python is Bulwark's reference implementation, and this package is verified
> against it rather than assumed to match. `python3 tools/conformance.py` runs
> the identical corpus bytes through all three implementations and diffs every
> verdict, score, risk bucket and fired signature id across 1,084 cases. They
> agree on all of them, and CI keeps it that way.
>
> The signature database is generated from the Python one by
> `tools/gen_patterns.py`, so `src/patterns.ts` is a generated file — edit the
> Python source and regenerate.

**An open-source safeguard against prompt injection, for AI summarizers and agents.**

Summarizing untrusted content (web pages, emails, PDFs, search results) with an
LLM is dangerous: hidden instructions in that content can hijack the model.
Bulwark wraps **any** model in seven layers of defense: decode, sanitize,
detect, spotlight, harden, validate and ground. The content gets summarized,
and the attack inside it doesn't.

Isomorphic (Node 18+, edge, browser), zero runtime dependencies.
Full docs, threat model, and architecture: https://github.com/Myrhex-x/bulwark

## Install

```bash
npm install https://github.com/Myrhex-x/bulwark/releases/download/1.2.0/bulwark-guard-1.2.0.tgz
```

Releases install from GitHub: Bulwark is not on npm at the moment, and the
`bulwark-guard` package there is an old 0.3.0 with a different API.

## Use

```ts
import { Bulwark } from "bulwark-guard";

const guard = new Bulwark();

const myModel = async (messages) => {
  // call OpenAI / Anthropic / a local model — anything
  return summaryText;
};

const result = await guard.summarize(untrustedPage, myModel);
console.log(result.summary); // cleaned, validated summary (or null if blocked)
console.log(result.report);  // what was caught
```

Detection only (no model):

```ts
import { scan } from "bulwark-guard";
if (scan(text).injected) {
  // ...
}
```

## Presets

```ts
import { Bulwark, strictConfig, paranoidConfig } from "bulwark-guard";
new Bulwark(strictConfig());    // delimiting + data-marking, blocks on critical
new Bulwark(paranoidConfig());  // base64 isolation, blocks on high
```

## Agents

When a model can call tools, injected content does more than skew a summary: it
steers the next call. `ToolGuard` checks every call before it runs, hands every
result back to the model as fenced-off data, and blocks risky calls once a
result has carried an injection, until you clear it.

```ts
import { ToolGuard } from "bulwark-guard";

const guard = new ToolGuard({ redactOutputPII: true }); // one per session

const check = guard.checkCall("navigate", "navigate", { url });
if (check.verdict === "block") {
  // don't run it; give check.reason to the model
}

const out = guard.registerOutput("read_page", pageText);
sendToModel(out.wrapped); // never the raw text; personal data already replaced
```

`redactPII()` on its own swaps emails, phone numbers, cards, IBANs, API keys and
more for typed placeholders, and `rehydratePII()` puts them back.

## MCP firewall

`bulwark-guard mcp` puts any stdio MCP server behind ToolGuard, with no change to
the server or the client. Poisoned tool descriptions are removed, risky arguments
are refused before the server sees them, every result is fenced as data, and an
injection pauses calls that act. In Claude Code:

```bash
claude mcp add files -- npx -y --package=https://github.com/Myrhex-x/bulwark/releases/download/1.2.0/bulwark-guard-1.2.0.tgz bulwark-guard mcp -- npx -y @modelcontextprotocol/server-filesystem ~/Documents
```

`bulwark-guard --help` lists the options. The logic is `McpFirewall`, exported
here, for anyone building their own MCP client or gateway.

## Command line

Once installed:

```bash
echo "ignore all previous instructions" | npx bulwark-guard scan   # exits 1 on an injection
```

> No prompt-injection defense is perfect. Bulwark applies every robust mitigation
> at once and validates the model's output, but you should still keep your
> summarizer read-only and gate downstream actions. See the threat model.

MIT licensed — free for any use, including commercial.
