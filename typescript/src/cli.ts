#!/usr/bin/env node
/**
 * bulwark-guard on the command line.
 *
 *   bulwark-guard mcp [options] -- <server command> [args...]
 *   bulwark-guard scan [file] [--json] [--threshold n]
 *
 * `mcp` wraps an MCP server: point your client at this command and put the
 * server's own command after `--`. `scan` is the TypeScript twin of
 * `python -m bulwark`.
 */

import { readFileSync } from "node:fs";
import { scan, SEVERITY_RANK, VERSION } from "./index.js";
import type { McpAction, McpFirewallConfig } from "./mcp/firewall.js";
import { runStdioProxy } from "./mcp/stdio.js";
import type { TaintPolicy, ToolRisk } from "./toolguard.js";

const USAGE = `bulwark-guard ${VERSION}

Usage:
  bulwark-guard mcp [options] -- <server command> [args...]
  bulwark-guard scan [file] [--json] [--threshold n]

mcp: run an MCP server behind Bulwark. In your client's MCP config, replace the
server's command with this one and move the server's command after "--":

  { "command": "npx",
    "args": ["-y", "bulwark-guard", "mcp", "--",
             "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path"] }

Options for mcp:
  --taint block|warn|off       after a tool returns injected content, what happens
                               to calls that act (default: block)
  --redact-pii                 replace emails, phone numbers, cards, keys and more
                               in tool output with placeholders
  --allow-private-hosts        let URL arguments reach localhost and private networks
  --poisoned-tools drop|warn   a tool whose description reads as an injection
                               (default: drop)
  --changed-tools drop|warn    a tool whose definition changes mid-session
                               (default: warn)
  --risk <tool>=<level>        override a tool's risk: read_only, navigate, write or
                               destructive. "*" is a wildcard. Repeatable.
  --isolated                   keep this server's pause to itself (by default, an
                               injection read through one server pauses calls that
                               act on every Bulwark-guarded server of the same app)
  --log <file>                 append every decision to <file> as JSON lines
  --quiet                      no notes on stderr

scan: read a file (or stdin) and report prompt-injection signals. Exits 1 when
it finds an injection.
`;

const RISKS: readonly ToolRisk[] = ["read_only", "navigate", "write", "destructive"];

class UsageError extends Error {}

function oneOf<T extends string>(flag: string, value: string | undefined, allowed: readonly T[]): T {
  if (value !== undefined && (allowed as readonly string[]).includes(value)) return value as T;
  throw new UsageError(`${flag} takes one of: ${allowed.join(", ")}`);
}

async function mcp(argv: string[]): Promise<number> {
  const guard: NonNullable<McpFirewallConfig["guard"]> = {};
  const firewall: Partial<McpFirewallConfig> = { guard, risk: {} };
  let log: string | undefined;
  let quiet = false;
  let isolated = false;

  let i = 0;
  for (; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--") {
      i++;
      break;
    }
    if (!arg.startsWith("--")) break; // the server's command, without a "--" before it
    const value = (): string => {
      const next = argv[++i];
      if (next === undefined) throw new UsageError(`${arg} needs a value`);
      return next;
    };
    switch (arg) {
      case "--taint":
        guard.taintPolicy = oneOf<TaintPolicy>(arg, value(), ["block", "warn", "off"]);
        break;
      case "--redact-pii":
        guard.redactOutputPII = true;
        break;
      case "--allow-private-hosts":
        guard.blockPrivateHosts = false;
        break;
      case "--poisoned-tools":
        firewall.poisonedTools = oneOf<McpAction>(arg, value(), ["drop", "warn"]);
        break;
      case "--changed-tools":
        firewall.changedTools = oneOf<McpAction>(arg, value(), ["drop", "warn"]);
        break;
      case "--risk": {
        const spec = value();
        const at = spec.lastIndexOf("=");
        if (at <= 0) throw new UsageError(`--risk takes <tool>=<level>, got "${spec}"`);
        firewall.risk![spec.slice(0, at)] = oneOf<ToolRisk>("--risk", spec.slice(at + 1), RISKS);
        break;
      }
      case "--log":
        log = value();
        break;
      case "--quiet":
        quiet = true;
        break;
      case "--isolated":
        isolated = true;
        break;
      default:
        throw new UsageError(`unknown option ${arg}`);
    }
  }

  const [command, ...args] = argv.slice(i);
  if (!command) throw new UsageError("put the MCP server's command after --");
  return runStdioProxy({ command, args, firewall, log, quiet, isolated });
}

function scanCommand(argv: string[]): number {
  let file: string | undefined;
  let json = false;
  let threshold = 0.5;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--json") json = true;
    else if (arg === "--threshold") {
      threshold = Number(argv[++i]);
      if (!(threshold >= 0 && threshold <= 1)) throw new UsageError("--threshold takes a number from 0 to 1");
    } else if (arg.startsWith("--")) throw new UsageError(`unknown option ${arg}`);
    else file = arg;
  }

  const text = readFileSync(file ?? 0, "utf8");
  const result = scan(text, threshold);
  if (json) {
    process.stdout.write(JSON.stringify(result, null, 2) + "\n");
  } else {
    const status = result.injected ? "INJECTION DETECTED" : "clean";
    const lines = [`bulwark: ${status}  (risk=${result.risk}, score=${result.score.toFixed(2)})`];
    const findings = [...result.findings].sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
    for (const finding of findings) {
      const excerpt = finding.excerpt ? ` — ${JSON.stringify(finding.excerpt)}` : "";
      lines.push(`  [${finding.severity.padStart(8)}] ${finding.category}: ${finding.message}${excerpt}`);
    }
    process.stdout.write(lines.join("\n") + "\n");
  }
  return result.injected ? 1 : 0;
}

async function main(argv: string[]): Promise<number> {
  const [command, ...rest] = argv;
  switch (command) {
    case "mcp":
      return mcp(rest);
    case "scan":
      return scanCommand(rest);
    case "--version":
    case "-v":
      process.stdout.write(`bulwark-guard ${VERSION}\n`);
      return 0;
    case undefined:
    case "--help":
    case "-h":
    case "help":
      process.stdout.write(USAGE);
      return 0;
    default:
      throw new UsageError(`unknown command ${command}`);
  }
}

main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (error: unknown) => {
    if (error instanceof UsageError) {
      process.stderr.write(`bulwark-guard: ${error.message}\nRun "bulwark-guard --help" for usage.\n`);
      process.exitCode = 2;
    } else {
      process.stderr.write(`bulwark-guard: ${(error as Error)?.stack ?? String(error)}\n`);
      process.exitCode = 1;
    }
  },
);
