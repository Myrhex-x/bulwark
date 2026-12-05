/**
 * The MCP firewall on the stdio transport.
 *
 * The client launches this instead of the server; this launches the server and
 * relays newline-delimited JSON-RPC between the two through an
 * {@link McpFirewall}. The server's stderr is passed straight through, and the
 * firewall's own notes go to stderr too, which is where an MCP client keeps a
 * server's logs. Node only, which is why the library's entry point never
 * imports this file.
 */

import { spawn } from "node:child_process";
import { appendFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { McpFirewall, type McpEvent, type McpFirewallConfig } from "./firewall.js";

export interface StdioProxyOptions {
  command: string;
  args: string[];
  firewall?: Partial<McpFirewallConfig>;
  /** Append every event to this file as a JSON line. */
  log?: string;
  /** No notes on stderr. */
  quiet?: boolean;
}

/** Run the proxy until the server exits. Resolves to the exit code to use. */
export function runStdioProxy(options: StdioProxyOptions): Promise<number> {
  return new Promise((resolve) => {
    const taintPolicy = options.firewall?.guard?.taintPolicy ?? "block";
    const note = (event: McpEvent): void => {
      if (!options.quiet) process.stderr.write(`[bulwark] ${describeEvent(event, taintPolicy)}\n`);
      if (options.log) {
        try {
          appendFileSync(options.log, JSON.stringify({ at: new Date().toISOString(), ...event }) + "\n");
        } catch (error) {
          process.stderr.write(`[bulwark] could not write the log: ${(error as Error).message}\n`);
        }
      }
    };
    const firewall = new McpFirewall(options.firewall, note);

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

/** One line of plain English per event. */
export function describeEvent(event: McpEvent, taintPolicy: string = "block"): string {
  const paused =
    taintPolicy === "block"
      ? "; calls that act are paused until this server restarts"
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
  }
}
