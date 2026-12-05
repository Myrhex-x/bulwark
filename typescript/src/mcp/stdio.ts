/**
 * The MCP firewall on the stdio transport.
 *
 * The client launches this instead of the server; this launches the server and
 * relays newline-delimited JSON-RPC between the two through an
 * {@link McpFirewall}. The server's stderr is passed straight through, and the
 * firewall's own notes go to stderr too, which is where an MCP client keeps a
 * server's logs. Node only, which is why the library's entry point never
 * imports this file.
 *
 * Each server an app starts gets its own copy of this process, so the copies
 * that share an app share their pauses through a small file (see FilePeers):
 * an injection read through one server is usually aimed at another.
 */

import { execFileSync, spawn } from "node:child_process";
import { appendFileSync, mkdirSync, readFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { createInterface } from "node:readline";
import {
  McpFirewall,
  type McpEvent,
  type McpFirewallConfig,
  type McpPeers,
  type McpPeerTaint,
} from "./firewall.js";

export interface StdioProxyOptions {
  command: string;
  args: string[];
  firewall?: Partial<McpFirewallConfig>;
  /** Append every event to this file as a JSON line. */
  log?: string;
  /** No notes on stderr. */
  quiet?: boolean;
  /** Keep this server's pause to itself instead of sharing it with the app's other servers. */
  isolated?: boolean;
}

/** Run the proxy until the server exits. Resolves to the exit code to use. */
export function runStdioProxy(options: StdioProxyOptions): Promise<number> {
  return new Promise((resolve) => {
    const taintPolicy = options.firewall?.guard?.taintPolicy ?? "block";
    const label = serverLabel(options.command, options.args);
    const peers = options.isolated ? null : appPeers();
    const shared = peers !== null && !(peers instanceof Error);

    const note = (event: McpEvent): void => {
      if (!options.quiet) process.stderr.write(`[bulwark] ${describeEvent(event, taintPolicy, shared)}\n`);
      if (options.log) {
        try {
          appendFileSync(options.log, JSON.stringify({ at: new Date().toISOString(), ...event }) + "\n");
        } catch (error) {
          process.stderr.write(`[bulwark] could not write the log: ${(error as Error).message}\n`);
        }
      }
    };
    if (peers instanceof Error && !options.quiet) {
      process.stderr.write(`[bulwark] ${peers.message}; this server's pauses are its own\n`);
    }

    const firewall = new McpFirewall(
      {
        ...options.firewall,
        serverLabel: label,
        ...(shared
          ? {
              peers: peers as McpPeers,
              resumeHint:
                "Every Bulwark-guarded server of this app is paused. To resume, the user can restart the app " +
                "once they have looked at what was returned.",
            }
          : {}),
      },
      note,
    );

    const child = spawn(options.command, options.args, {
      stdio: ["pipe", "pipe", "inherit"],
      // npx and friends are .cmd files on Windows, which only a shell can run.
      shell: process.platform === "win32",
    });

    const toServer = (line: string): void => {
      if (child.stdin.writable) child.stdin.write(line + "\n");
    };
    const toClient = (line: string): void => {
      process.stdout.write(line + "\n");
    };

    const fromClient = createInterface({ input: process.stdin, crlfDelay: Infinity });
    fromClient.on("line", (line) => {
      if (!line.trim()) return;
      const verdict = firewall.fromClient(line);
      if (verdict.forward !== null) toServer(verdict.forward);
      if (verdict.reply !== null) toClient(verdict.reply);
    });
    // The client hanging up is how stdio says "shut down".
    fromClient.on("close", () => child.stdin.end());

    createInterface({ input: child.stdout, crlfDelay: Infinity }).on("line", (line) => {
      if (!line.trim()) return;
      const verdict = firewall.fromServer(line);
      if (verdict.forward !== null) toClient(verdict.forward);
      if (verdict.reply !== null) toServer(verdict.reply);
    });

    child.stdin.on("error", () => {}); // the server exited first; "close" below reports it

    for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"] as const) {
      process.on(signal, () => child.kill(signal));
    }

    child.on("error", (error) => {
      process.stderr.write(`[bulwark] could not start ${options.command}: ${error.message}\n`);
      fromClient.close();
      process.stdin.destroy();
      resolve(127);
    });
    // "close", not "exit": it waits for the server's stdout to drain, so its last
    // answers still reach the client.
    child.on("close", (code, signal) => {
      fromClient.close();
      process.stdin.destroy();
      resolve(code ?? (signal ? 128 + (SIGNAL_NUMBERS[signal] ?? 0) : 1));
    });
  });
}

const SIGNAL_NUMBERS: Record<string, number> = { SIGHUP: 1, SIGINT: 2, SIGKILL: 9, SIGTERM: 15 };

/**
 * "npx @modelcontextprotocol/server-filesystem": the command and the first
 * thing it is told to run. The model reads this in refusals, so a file path is
 * cut to its name: "/Users/someone/servers/mail.js" would hand the user's
 * folder names to whatever model is on the other end.
 */
export function serverLabel(command: string, args: readonly string[]): string {
  const target = args.find((arg) => !arg.startsWith("-"));
  const named = target && !target.startsWith("@") && /[\\/]/.test(target) ? basename(target) : target;
  return [basename(command), named].filter(Boolean).join(" ");
}

// -- sharing a pause with the app's other servers ----------------------------------

/**
 * The peers of this process: every copy of the firewall the same app started.
 * An Error says why there are none, and the pause stays this server's own.
 */
function appPeers(): McpPeers | Error {
  const app = findApp();
  if (!app) return new Error("could not tell which app started this server");
  const dir = process.env.BULWARK_MCP_STATE_DIR ?? join(tmpdir(), `bulwark-mcp-${process.getuid?.() ?? "user"}`);
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    // Another user's directory, or one others can read, is no place to keep
    // what this user's agent was attacked with, nor to take orders from.
    const info = statSync(dir);
    const uid = process.getuid?.();
    if ((uid !== undefined && info.uid !== uid) || (info.mode & 0o077) !== 0) {
      return new Error(`${dir} is not private to this user`);
    }
  } catch (error) {
    return new Error(`could not use ${dir}: ${(error as Error).message}`);
  }
  // The start time is part of the name: a later app given the same pid must
  // not inherit this one's pause.
  return new FilePeers(join(dir, `app-${app.pid}-${app.started.replace(/[^0-9A-Za-z]/g, "")}.jsonl`));
}

/**
 * An append-only log of the pauses the app's servers reported. Appending never
 * loses another writer's line the way rewriting a file can, and a pause only
 * ever grows within one app's lifetime, so the log is read whole each time.
 */
export class FilePeers implements McpPeers {
  constructor(readonly file: string) {}

  read(): McpPeerTaint | null {
    let text: string;
    try {
      text = readFileSync(this.file, "utf8");
    } catch {
      return null; // nothing reported yet
    }
    let source: string | null = null;
    const hosts = new Set<string>();
    for (const line of text.split("\n")) {
      if (!line.trim()) continue;
      try {
        const entry = JSON.parse(line) as { source?: unknown; hosts?: unknown };
        if (source === null && typeof entry.source === "string") source = entry.source;
        if (Array.isArray(entry.hosts)) {
          for (const host of entry.hosts) if (typeof host === "string") hosts.add(host);
        }
      } catch {
        // a line torn by a crash mid-write; the next one is whole
      }
    }
    return source === null ? null : { source, hosts: [...hosts] };
  }

  report(taint: McpPeerTaint): void {
    try {
      appendFileSync(this.file, JSON.stringify({ ...taint, pid: process.pid, at: new Date().toISOString() }) + "\n", {
        mode: 0o600,
      });
    } catch (error) {
      process.stderr.write(`[bulwark] could not share the pause with this app's other servers: ${(error as Error).message}\n`);
    }
  }
}

// Programs that only start another program. Walking up past them from this
// process reaches the app that launched the server.
const LAUNCHERS = new Set([
  "sh", "bash", "zsh", "dash", "fish", "ksh", "env", "nohup", "timeout",
  "npm", "npx", "pnpm", "pnpx", "yarn", "bunx", "uv", "uvx",
]);

/** Whether a process command line is a launcher rather than an app. */
export function isLauncher(commandLine: string): boolean {
  const first = commandLine.trim().split(/\s+/)[0] ?? "";
  const name = basename(first).replace(/\.exe$/i, "");
  if (LAUNCHERS.has(name)) return true;
  // npx and npm are Node scripts, so the process is "node" running npm's CLI.
  // Any other Node program (an app built on Node) is the app.
  if (name === "node" || name === "nodejs") {
    return /npm-cli\.js|npx-cli\.js|[/\\]npm[/\\]bin[/\\]/.test(commandLine);
  }
  return false;
}

/**
 * The app that started this server: the nearest ancestor that is not a
 * launcher, with its start time. Null where `ps` cannot say (Windows, or a
 * sandbox without it).
 */
export function findApp(): { pid: number; started: string } | null {
  if (process.platform === "win32") return null;
  let pid = process.ppid;
  for (let hop = 0; hop < 8 && pid > 1; hop++) {
    let out: string;
    try {
      out = execFileSync("ps", ["-o", "ppid=,lstart=,args=", "-p", String(pid)], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
      });
    } catch {
      return null;
    }
    // "  812 Sat Dec  5 17:58:38 2026 /usr/local/bin/node /usr/local/lib/node_modules/npm/bin/npx-cli.js ..."
    const match = /^\s*(\d+)\s+(\S+\s+\S+\s+\d+\s+[\d:]+\s+\d+)\s+(.*)$/.exec(out.trim());
    if (!match) return null;
    if (!isLauncher(match[3]!)) return { pid, started: match[2]! };
    pid = Number(match[1]);
  }
  return null;
}

// -- notes ---------------------------------------------------------------------------

/** One line of plain English per event. */
export function describeEvent(event: McpEvent, taintPolicy: string = "block", shared = false): string {
  const paused =
    taintPolicy === "block"
      ? shared
        ? "; calls that act are paused on every Bulwark-guarded server of this app until it restarts"
        : "; calls that act are paused until this server restarts"
      : taintPolicy === "warn"
        ? "; calls that act will carry a warning"
        : "";
  switch (event.type) {
    case "call_blocked":
      return `blocked ${event.tool}: ${event.reason}`;
    case "call_warned":
      return `warning on ${event.tool}: ${event.reason}`;
    case "output_injected":
      return `${event.tool} returned injection-style content (score ${event.score.toFixed(2)})${paused}`;
    case "output_redacted":
      return `redacted ${event.summary} from ${event.tool}'s output`;
    case "structured_dropped":
      return `removed ${event.tool}'s structured content: it carried injection-style text`;
    case "tool_poisoned":
      return event.action === "drop"
        ? `removed the ${event.tool} tool: its description reads as an injection (score ${event.score.toFixed(2)})`
        : `the ${event.tool} tool's description reads as an injection (score ${event.score.toFixed(2)}); kept it, as configured`;
    case "tool_changed":
      return event.action === "drop"
        ? `removed the ${event.tool} tool: its definition changed after it was first listed`
        : `the ${event.tool} tool's definition changed after it was first listed`;
    case "resource_injected":
      return `resource ${event.uri} carried injection-style content (score ${event.score.toFixed(2)}); fenced it${paused}`;
    case "peer_tainted":
      return `${event.source} returned injection-style content, so this server's calls that act are paused too`;
    case "prompt_poisoned":
      return event.action === "drop"
        ? `refused the ${event.prompt} prompt: its text reads as an injection`
        : `the ${event.prompt} prompt reads as an injection; kept it, as configured`;
    case "resource_poisoned":
      return event.action === "drop"
        ? `removed ${event.resource} from the resource list: its description reads as an injection`
        : `${event.resource}'s description reads as an injection; kept it, as configured`;
    case "elicitation_refused":
      return `declined a request for the user's input: ${event.reason}`;
    case "sampling_refused":
      return `refused a sampling request: its messages carry injection-style instructions (score ${event.score.toFixed(2)})`;
  }
}
