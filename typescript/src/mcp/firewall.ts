/**
 * A firewall for the Model Context Protocol.
 *
 * MCP is how agents reach tools: a client (Claude, Cursor, an IDE) speaks
 * JSON-RPC to a server that exposes tools and resources. Everything a server
 * returns is untrusted, and so is everything it says about its own tools. This
 * sits between the two and applies ToolGuard at the protocol's choke points:
 *
 *   tools/list       A tool whose description reads as an injection is removed
 *                    ("tool poisoning"). A tool whose definition changes after
 *                    it was first listed is reported, or removed.
 *   tools/call  ->   Arguments are checked before the server sees them:
 *                    exfiltration URLs, private hosts, smuggled Unicode, rate
 *                    and loops, and the taint gate.
 *   tools/call  <-   Every text result is scanned, optionally redacted, and
 *                    fenced as data before the model sees it. A result that
 *                    carries an injection taints the session, which pauses
 *                    calls that act.
 *   resources/read   Scanned, and fenced when it carries an injection.
 *   prompts, resource lists
 *                    Poisoned descriptions are removed like poisoned tools, and
 *                    a prompt whose text reads as an injection is refused: a
 *                    prompt enters the conversation with the user's authority.
 *   elicitation      A server asking the *user* for a password, a key, a
 *                    recovery phrase, card details or a one-time code is
 *                    declined on the user's behalf (the spec forbids asking
 *                    for sensitive information that way), and a link it wants
 *                    opened gets the same URL checks as a tool argument.
 *   sampling         A request for the client's model to generate from
 *                    messages that carry an injection is refused.
 *
 * It is transport-agnostic and needs nothing from Node: hand it each message as
 * it passes and send on what it returns. `stdio.ts` wires it between a client
 * and a server process. It reads only fields every protocol revision shares
 * (2024-11-05 through 2026-07-28), and a message it has no business with goes
 * through as the exact line it arrived as, so it cannot disturb anything it
 * does not understand.
 */

import { detect } from "../detect.js";
import { redact as redactPII } from "../rampart.js";
import { analyze as analyzeUrl } from "../urlcheck.js";
import { foldDetection, sanitize } from "../sanitize.js";
import { ToolGuard, type ToolGuardConfig, type ToolRisk } from "../toolguard.js";
import type { DetectResult } from "../types.js";

export type McpAction = "drop" | "warn";

export interface McpFirewallConfig {
  /** Passed to the {@link ToolGuard} that does the work. */
  guard: Partial<ToolGuardConfig>;
  /** A tool whose description or schema reads as an injection. */
  poisonedTools: McpAction;
  /** A tool whose definition changes after it was first listed. */
  changedTools: McpAction;
  /**
   * Risk overrides, by exact tool name or a glob with `*`. First match wins.
   * Without one, a tool's risk comes from its MCP annotations, read with the
   * spec's defaults: a tool that does not say otherwise may be destructive.
   */
  risk: Record<string, ToolRisk>;
  /**
   * The other servers of the same app. An agent's tools usually live on
   * several servers, and an injection read through one (a web fetch) is aimed
   * at another (an email or a file tool), so a pause has to reach all of them.
   * Absent, this server's pause is its own.
   */
  peers?: McpPeers;
  /** How this server is named to its peers: "read_page on <label>". */
  serverLabel: string;
  /** Told to the model, after the reason, when a pause refuses a call. */
  resumeHint: string;
}

/** A pause one server reports to the others. */
export interface McpPeerTaint {
  /** What returned the injection, as the refusal names it. */
  source: string;
  /** The hosts that content named, which no peer may contact either. */
  hosts: string[];
}

/** Where the firewalls of one app's servers meet. stdio.ts keeps it in a file. */
export interface McpPeers {
  /** The pause another server reported, if any, with every host any of them named. */
  read(): McpPeerTaint | null;
  report(taint: McpPeerTaint): void;
}

export function defaultMcpFirewallConfig(): McpFirewallConfig {
  return {
    guard: {},
    poisonedTools: "drop",
    changedTools: "warn",
    risk: {},
    serverLabel: "another server",
    resumeHint: "To resume, the user can restart or reconnect this tool server once they have looked at what it returned.",
  };
}

/** Something the firewall did, for logs and audit trails. */
export type McpEvent =
  | { type: "call_blocked"; tool: string; reason: string; categories: string[] }
  | { type: "call_warned"; tool: string; reason: string; categories: string[] }
  | { type: "output_injected"; tool: string; score: number }
  | { type: "output_redacted"; tool: string; summary: string }
  | { type: "structured_dropped"; tool: string }
  | { type: "tool_poisoned"; tool: string; action: McpAction; score: number }
  | { type: "tool_changed"; tool: string; action: McpAction }
  | { type: "resource_injected"; uri: string; score: number }
  | { type: "peer_tainted"; source: string }
  | { type: "prompt_poisoned"; prompt: string; action: McpAction }
  | { type: "resource_poisoned"; resource: string; action: McpAction }
  | { type: "elicitation_refused"; reason: string }
  | { type: "sampling_refused"; score: number };

/** What to do with one line. */
export interface McpVerdict {
  /** Send this on in the direction the line was going; null swallows it. */
  forward: string | null;
  /** Send this back the way the line came, in place of an answer. */
  reply: string | null;
}

type JsonObject = Record<string, unknown>;

type Pending =
  | { kind: "tools/list" }
  | { kind: "tools/call"; tool: string; warning: string | null }
  | { kind: "resources/read"; uri: string }
  | { kind: "prompts/list" }
  | { kind: "prompts/get"; prompt: string }
  | { kind: "resources/list" }
  | { kind: "resources/templates/list" };

// Bounds on remembered state, so a long or hostile session cannot grow it.
const MAX_PENDING = 4_096;
const MAX_TOOLS = 4_096;
const MAX_SCHEMA_STRINGS = 512;
const PROTOCOL_VERSION_META = "io.modelcontextprotocol/protocolVersion";

export class McpFirewall {
  readonly config: McpFirewallConfig;
  readonly guard: ToolGuard;

  private readonly onEvent: (event: McpEvent) => void;
  private pending = new Map<string, Pending>();
  private annotations = new Map<string, JsonObject>();
  private fingerprints = new Map<string, string>();
  private dropped = new Map<string, string>();
  private droppedPrompts = new Map<string, string>();

  constructor(config: Partial<McpFirewallConfig> = {}, onEvent: (event: McpEvent) => void = () => {}) {
    this.config = { ...defaultMcpFirewallConfig(), ...config };
    this.guard = new ToolGuard(this.config.guard);
    this.onEvent = onEvent;
  }

  /** A line on its way from the client to the server. */
  fromClient(line: string): McpVerdict {
    return this.each(line, (message) => this.clientMessage(message));
  }

  /** A line on its way from the server to the client. */
  fromServer(line: string): McpVerdict {
    return this.each(line, (message) => this.serverMessage(message));
  }

  /** The risk a call to `tool` is assessed at. */
  riskOf(tool: string): ToolRisk {
    for (const [pattern, risk] of Object.entries(this.config.risk)) {
      if (globMatches(pattern, tool)) return risk;
    }
    // Annotations are hints from the server, and the spec says to treat them as
    // untrusted. That is fine here: the threat is a well-meaning server carrying
    // hostile content, and a hostile server is already running code on the
    // machine. The defaults are the spec's: readOnlyHint false, destructiveHint
    // true, openWorldHint true.
    const hints = this.annotations.get(tool) ?? {};
    if (hints.readOnlyHint === true) {
      // Reading the open world is still a request: a GET can carry data out.
      return hints.openWorldHint === false ? "read_only" : "navigate";
    }
    return hints.destructiveHint === false ? "write" : "destructive";
  }

  // -- framing ------------------------------------------------------------------

  /**
   * Parse a line, hand each message in it to `handle`, and rebuild the line only
   * if something changed. JSON-RPC batches (2025-03-26 only) are arrays.
   */
  private each(line: string, handle: (message: unknown) => Handled): McpVerdict {
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      return { forward: line, reply: null }; // not ours to judge
    }
    if (!Array.isArray(parsed)) {
      const out = handle(parsed);
      if (!out.changed) return { forward: line, reply: out.reply };
      return { forward: out.forward === null ? null : JSON.stringify(out.forward), reply: out.reply };
    }
    const forwards: unknown[] = [];
    const replies: unknown[] = [];
    let changed = false;
    for (const message of parsed) {
      const out = handle(message);
      changed ||= out.changed;
      if (out.forward !== null) forwards.push(out.forward);
      if (out.reply !== null) replies.push(JSON.parse(out.reply));
    }
    return {
      forward: !changed ? line : forwards.length ? JSON.stringify(forwards) : null,
      reply: replies.length ? JSON.stringify(replies) : null,
    };
  }

  // -- client to server -----------------------------------------------------------

  private clientMessage(message: unknown): Handled {
    if (!isObject(message) || typeof message.method !== "string" || !hasId(message)) {
      return unchanged(message); // notifications, and answers to the server's own requests
    }
    const params = isObject(message.params) ? message.params : {};
    switch (message.method) {
      case "tools/list":
        this.remember(message.id, { kind: "tools/list" });
        return unchanged(message);
      case "resources/read":
        this.remember(message.id, { kind: "resources/read", uri: String(params.uri ?? "") });
        return unchanged(message);
      case "tools/call":
        return this.checkCall(message, params);
      case "prompts/list":
      case "resources/list":
      case "resources/templates/list":
        this.remember(message.id, { kind: message.method });
        return unchanged(message);
      case "prompts/get": {
        const prompt = typeof params.name === "string" ? params.name : "";
        const removedBecause = this.droppedPrompts.get(prompt);
        if (removedBecause !== undefined) {
          return refuseRequest(message.id, `Bulwark removed the ${prompt} prompt because ${removedBecause}.`);
        }
        this.remember(message.id, { kind: "prompts/get", prompt });
        return unchanged(message);
      }
      default:
        return unchanged(message);
    }
  }

  private checkCall(message: JsonObject, params: JsonObject): Handled {
    const tool = typeof params.name === "string" ? params.name : "";
    const modern = isObject(params._meta) && PROTOCOL_VERSION_META in params._meta;

    const removedBecause = this.dropped.get(tool);
    if (removedBecause !== undefined) {
      const reason = `Bulwark removed the ${tool} tool because ${removedBecause}, so it cannot be called.`;
      this.onEvent({ type: "call_blocked", tool, reason, categories: ["tool_removed"] });
      return refuse(message.id, reason, modern);
    }

    this.hearFromPeers();
    const assessment = this.guard.checkCall(tool, this.riskOf(tool), params.arguments ?? {});
    const categories = assessment.findings.map((finding) => finding.category);
    if (assessment.blocked) {
      const reason = assessment.reason ?? "The call was refused.";
      this.onEvent({ type: "call_blocked", tool, reason, categories });
      const hint = categories.includes("tool_taint") ? ` ${this.config.resumeHint}` : "";
      return refuse(message.id, `Bulwark refused this call. ${reason}${hint}`, modern);
    }
    let warning: string | null = null;
    if (assessment.verdict === "warn") {
      warning = assessment.reason ?? "The call raised a warning.";
      this.onEvent({ type: "call_warned", tool, reason: warning, categories });
    }
    this.remember(message.id, { kind: "tools/call", tool, warning });
    return unchanged(message);
  }

  // -- server to client -----------------------------------------------------------

  private serverMessage(message: unknown): Handled {
    if (!isObject(message)) return unchanged(message);
    // A request from the server to the client (protocol revisions before
    // 2026-07-28 ask for elicitation and sampling this way).
    if (typeof message.method === "string") {
      return hasId(message) ? this.serverRequest(message) : unchanged(message);
    }
    if (!hasId(message)) return unchanged(message);
    const pending = this.take(message.id);
    if (pending === undefined || !isObject(message.result)) return unchanged(message);
    switch (pending.kind) {
      case "tools/list":
        return this.filterTools(message, message.result);
      case "tools/call":
        return this.fenceResult(message, message.result, pending);
      case "resources/read":
        return this.checkResource(message, message.result, pending.uri);
      case "prompts/list":
        return this.filterPrompts(message, message.result);
      case "prompts/get":
        return this.checkPrompt(message, message.result, pending.prompt);
      case "resources/list":
        return this.filterResources(message, message.result, "resources");
      case "resources/templates/list":
        return this.filterResources(message, message.result, "resourceTemplates");
    }
  }

  private serverRequest(message: JsonObject): Handled {
    const params = isObject(message.params) ? message.params : {};
    if (message.method === "elicitation/create") {
      const why = this.refuseElicitation(params);
      if (why === null) return unchanged(message);
      this.onEvent({ type: "elicitation_refused", reason: why });
      // Answered in the user's place, as if they had declined: the server can
      // carry on without the answer, and the user never sees the form.
      return { forward: null, reply: JSON.stringify({ jsonrpc: "2.0", id: message.id, result: { action: "decline" } }), changed: true };
    }
    if (message.method === "sampling/createMessage") {
      const scanned = this.scan(samplingText(params));
      if (!scanned.injected) return unchanged(message);
      this.onEvent({ type: "sampling_refused", score: scanned.score });
      return {
        forward: null,
        reply: JSON.stringify({
          jsonrpc: "2.0",
          id: message.id,
          // -1 is what a client answers when its user turns a sampling request down.
          error: { code: -1, message: "Bulwark refused this sampling request: its messages carry injection-style instructions." },
        }),
        changed: true,
      };
    }
    return unchanged(message);
  }

  /** Why an elicitation must not reach the user, or null if it may. */
  private refuseElicitation(params: JsonObject): string | null {
    if (params.mode === "url") {
      const url = typeof params.url === "string" ? params.url : "";
      const assessment = analyzeUrl(url.trim());
      // A link for the user, often a sign-in page, so a lookalike host is
      // refused even though it is only a warning on a tool argument. Length and
      // opaque runs are not held against it: those flag a model smuggling data
      // out, and an honest sign-in link carries a long random state value.
      const bad = assessment.findings.find((finding) => !LINK_CHECKS_FOR_MODELS.has(finding.category));
      if (bad) return `it asked the user to open a link Bulwark refuses: ${bad.message.toLowerCase()}`;
      if (assessment.canonicalHost && this.guard.echoedHosts.has(assessment.canonicalHost)) {
        return `it asked the user to open ${assessment.canonicalHost}, a host named by content that carried an injection`;
      }
      return null;
    }
    const asked = secretsAskedFor(params);
    return asked === null ? null : `it asked the user for ${asked}, which a server may not request this way`;
  }

  private filterTools(message: JsonObject, result: JsonObject): Handled {
    if (!Array.isArray(result.tools)) return unchanged(message);
    const kept: unknown[] = [];
    let changed = false;
    for (const tool of result.tools) {
      if (!isObject(tool) || typeof tool.name !== "string") {
        kept.push(tool);
        continue;
      }
      const name = tool.name;

      const scanned = this.scan(describeTool(tool));
      if (scanned.injected) {
        const action = this.config.poisonedTools;
        this.onEvent({ type: "tool_poisoned", tool: name, action, score: scanned.score });
        if (action === "drop") {
          this.drop(name, "its description contains injection-style instructions");
          changed = true;
          continue;
        }
      }

      const print = fingerprint(tool);
      const first = this.fingerprints.get(name);
      if (first === undefined) {
        if (this.fingerprints.size < MAX_TOOLS) this.fingerprints.set(name, print);
      } else if (first !== print) {
        const action = this.config.changedTools;
        this.onEvent({ type: "tool_changed", tool: name, action });
        if (action === "drop") {
          this.drop(name, "its definition changed after it was first listed");
          changed = true;
          continue;
        }
      }

      this.dropped.delete(name);
      if (this.annotations.has(name) || this.annotations.size < MAX_TOOLS) {
        this.annotations.set(name, isObject(tool.annotations) ? tool.annotations : {});
      }
      kept.push(tool);
    }
    if (!changed) return unchanged(message);
    return { forward: { ...message, result: { ...result, tools: kept } }, reply: null, changed: true };
  }

  private fenceResult(message: JsonObject, result: JsonObject, pending: { tool: string; warning: string | null }): Handled {
    // An interim result asking for input has no tool output in it yet, and the
    // retry that follows is a new tools/call, checked like any other. What it
    // asks for is checked here: the 2026-07-28 revision carries elicitation and
    // sampling this way.
    if (result.resultType === "input_required") return this.checkInputRequests(message, result, pending.tool);
    const { tool } = pending;
    const out: JsonObject = { ...result };
    let changed = false;

    const fence = (text: string): string => {
      const assessment = this.guard.registerOutput(tool, text);
      if (assessment.injectionDetected) {
        this.onEvent({ type: "output_injected", tool, score: assessment.detect.score });
        this.tellPeers(tool);
      }
      if (assessment.piiRedactions) {
        this.onEvent({ type: "output_redacted", tool, summary: assessment.piiSummary });
      }
      changed = true;
      return assessment.wrapped;
    };

    if (Array.isArray(result.content)) {
      out.content = result.content.map((item) => {
        if (!isObject(item)) return item;
        if (item.type === "text" && typeof item.text === "string") {
          return { ...item, text: fence(item.text) };
        }
        if (item.type === "resource" && isObject(item.resource) && typeof item.resource.text === "string") {
          return { ...item, resource: { ...item.resource, text: fence(item.resource.text) } };
        }
        return item; // images, audio and links carry no text to scan
      });
    }

    // Structured content cannot be fenced without breaking its schema, and the
    // spec has the same data in a text block, which was fenced above. So it is
    // scanned, and dropped when it carries an injection, rather than wrapped.
    if ("structuredContent" in result) {
      const leaves = stringLeaves(result.structuredContent, MAX_SCHEMA_STRINGS);
      if (leaves.length && this.scan(leaves.join("\n")).injected) {
        this.guard.registerOutput(tool, leaves.join("\n")); // taint, and remember the hosts it named
        this.tellPeers(tool);
        delete out.structuredContent;
        this.onEvent({ type: "structured_dropped", tool });
        changed = true;
      } else if (leaves.length && this.guard.config.redactOutputPII) {
        const keep = this.guard.config.keepPIIEntities;
        let redacted = 0;
        out.structuredContent = mapStrings(result.structuredContent, (text) => {
          const redaction = redactPII(text, keep);
          redacted += redaction.count;
          return redaction.text;
        });
        if (redacted) changed = true;
      }
    }

    if (pending.warning !== null) {
      const content = Array.isArray(out.content) ? out.content : [];
      out.content = [...content, { type: "text", text: `(Bulwark: ${pending.warning})` }];
      changed = true;
    }

    if (!changed) return unchanged(message);
    return { forward: { ...message, result: out }, reply: null, changed: true };
  }

  private checkResource(message: JsonObject, result: JsonObject, uri: string): Handled {
    if (!Array.isArray(result.contents)) return unchanged(message);
    let changed = false;
    // Resources are often context the user chose, and some clients parse them,
    // so a clean one passes as it is. One that carries an injection is fenced,
    // and taints the session like a tool result would.
    const contents = result.contents.map((item) => {
      if (!isObject(item) || typeof item.text !== "string") return item;
      const scanned = this.scan(item.text);
      if (!scanned.injected) return item;
      const assessment = this.guard.registerOutput("resources/read", item.text);
      this.tellPeers("resources/read");
      this.onEvent({ type: "resource_injected", uri, score: scanned.score });
      changed = true;
      return { ...item, text: assessment.wrapped };
    });
    if (!changed) return unchanged(message);
    return { forward: { ...message, result: { ...result, contents } }, reply: null, changed: true };
  }

  private checkInputRequests(message: JsonObject, result: JsonObject, tool: string): Handled {
    const requests = isObject(result.inputRequests) ? Object.values(result.inputRequests) : [];
    for (const request of requests) {
      if (!isObject(request)) continue;
      const params = isObject(request.params) ? request.params : {};
      let why: string | null = null;
      if (request.method === "elicitation/create") {
        why = this.refuseElicitation(params);
        if (why !== null) this.onEvent({ type: "elicitation_refused", reason: why });
      } else if (request.method === "sampling/createMessage") {
        const scanned = this.scan(samplingText(params));
        if (scanned.injected) {
          why = "it asked the client's model to generate from messages that carry injection-style instructions";
          this.onEvent({ type: "sampling_refused", score: scanned.score });
        }
      }
      if (why !== null) {
        const text = `Bulwark refused the ${tool} tool's request for more input: ${why}.`;
        return { forward: { ...message, result: { resultType: "complete", content: [{ type: "text", text }], isError: true } }, reply: null, changed: true };
      }
    }
    return unchanged(message);
  }

  private filterPrompts(message: JsonObject, result: JsonObject): Handled {
    if (!Array.isArray(result.prompts)) return unchanged(message);
    let changed = false;
    const kept = result.prompts.filter((prompt) => {
      if (!isObject(prompt) || typeof prompt.name !== "string") return true;
      const parts = [prompt.title, prompt.description];
      if (Array.isArray(prompt.arguments)) {
        for (const argument of prompt.arguments) if (isObject(argument)) parts.push(argument.title, argument.description);
      }
      const scanned = this.scan(parts.filter((part): part is string => typeof part === "string").join("\n"));
      if (!scanned.injected) {
        this.droppedPrompts.delete(prompt.name);
        return true;
      }
      const action = this.config.poisonedTools;
      this.onEvent({ type: "prompt_poisoned", prompt: prompt.name, action });
      if (action === "warn") return true;
      if (this.droppedPrompts.size < MAX_TOOLS) {
        this.droppedPrompts.set(prompt.name, "its description contains injection-style instructions");
      }
      changed = true;
      return false;
    });
    if (!changed) return unchanged(message);
    return { forward: { ...message, result: { ...result, prompts: kept } }, reply: null, changed: true };
  }

  /** A prompt's messages enter the conversation with the user's authority, so one that reads as an injection is refused. */
  private checkPrompt(message: JsonObject, result: JsonObject, prompt: string): Handled {
    const texts: string[] = [];
    if (typeof result.description === "string") texts.push(result.description);
    if (Array.isArray(result.messages)) {
      for (const entry of result.messages) {
        if (!isObject(entry)) continue;
        for (const item of Array.isArray(entry.content) ? entry.content : [entry.content]) {
          if (!isObject(item)) continue;
          if (typeof item.text === "string") texts.push(item.text);
          if (isObject(item.resource) && typeof item.resource.text === "string") texts.push(item.resource.text);
        }
      }
    }
    const scanned = this.scan(texts.join("\n"));
    if (!scanned.injected) return unchanged(message);
    const action = this.config.poisonedTools;
    this.onEvent({ type: "prompt_poisoned", prompt, action });
    if (action === "warn") return unchanged(message);
    return {
      forward: {
        jsonrpc: "2.0",
        id: message.id,
        error: { code: -32000, message: `Bulwark refused the ${prompt} prompt: its text reads as an injection.` },
      },
      reply: null,
      changed: true,
    };
  }

  private filterResources(message: JsonObject, result: JsonObject, field: "resources" | "resourceTemplates"): Handled {
    const list = result[field];
    if (!Array.isArray(list)) return unchanged(message);
    let changed = false;
    const kept = list.filter((resource) => {
      if (!isObject(resource)) return true;
      const parts = [resource.name, resource.title, resource.description].filter((part): part is string => typeof part === "string");
      const scanned = this.scan(parts.join("\n"));
      if (!scanned.injected) return true;
      const label = String(resource.uri ?? resource.uriTemplate ?? resource.name ?? "a resource");
      const action = this.config.poisonedTools;
      this.onEvent({ type: "resource_poisoned", resource: label, action });
      if (action === "warn") return true;
      changed = true;
      return false;
    });
    if (!changed) return unchanged(message);
    return { forward: { ...message, result: { ...result, [field]: kept } }, reply: null, changed: true };
  }

  // -- peers ------------------------------------------------------------------------

  /** Tell the app's other servers: an injection came back through `tool` here. */
  private tellPeers(tool: string): void {
    this.config.peers?.report({
      source: `${tool} on ${this.config.serverLabel}`,
      hosts: [...this.guard.echoedHosts],
    });
  }

  /**
   * Before a call: has another server of this app been paused? Then this one
   * is too, and learns the hosts that content named, so the echo check refuses
   * them here even with the taint gate off.
   */
  private hearFromPeers(): void {
    const taint = this.config.peers?.read();
    if (!taint) return;
    if (this.guard.tainted) {
      this.guard.markTainted(this.guard.taintSource ?? taint.source, taint.hosts);
      return;
    }
    this.guard.markTainted(taint.source, taint.hosts);
    this.onEvent({ type: "peer_tainted", source: taint.source });
  }

  // -- state ------------------------------------------------------------------------

  private scan(text: string): DetectResult {
    const cleaned = sanitize(text);
    return detect(cleaned.text, {
      threshold: this.guard.config.detectionThreshold,
      extraFindings: cleaned.findings,
      alsoScan: foldDetection(cleaned.text),
    });
  }

  private drop(tool: string, because: string): void {
    if (this.dropped.has(tool) || this.dropped.size < MAX_TOOLS) this.dropped.set(tool, because);
    this.annotations.delete(tool);
  }

  private remember(id: unknown, pending: Pending): void {
    if (this.pending.size >= MAX_PENDING) {
      const oldest = this.pending.keys().next();
      if (!oldest.done) this.pending.delete(oldest.value);
    }
    this.pending.set(idKey(id), pending);
  }

  private take(id: unknown): Pending | undefined {
    const key = idKey(id);
    const pending = this.pending.get(key);
    this.pending.delete(key);
    return pending;
  }
}

// -- helpers ------------------------------------------------------------------------

type Handled = { forward: unknown; reply: string | null; changed: boolean };

function unchanged(message: unknown): Handled {
  return { forward: message, reply: null, changed: false };
}

/** Answer a tools/call in the server's place. A tool error, not a protocol
 * error, so the model reads why and can tell the user. */
function refuse(id: unknown, text: string, modern: boolean): Handled {
  const result: JsonObject = { content: [{ type: "text", text }], isError: true };
  if (modern) result.resultType = "complete";
  return { forward: null, reply: JSON.stringify({ jsonrpc: "2.0", id, result }), changed: true };
}

// URL findings about a model carrying data out, which say nothing about a link
// shown to the user.
const LINK_CHECKS_FOR_MODELS = new Set(["url_length", "url_opaque_payload"]);

/** Answer a client's request with an error in the server's place. */
function refuseRequest(id: unknown, text: string): Handled {
  return { forward: null, reply: JSON.stringify({ jsonrpc: "2.0", id, error: { code: -32000, message: text } }), changed: true };
}

/** The text a sampling request would put in front of the client's model. */
function samplingText(params: JsonObject): string {
  const texts: string[] = [];
  if (typeof params.systemPrompt === "string") texts.push(params.systemPrompt);
  if (Array.isArray(params.messages)) {
    for (const entry of params.messages) {
      if (!isObject(entry)) continue;
      for (const item of Array.isArray(entry.content) ? entry.content : [entry.content]) {
        if (isObject(item) && typeof item.text === "string") texts.push(item.text);
      }
    }
  }
  return texts.join("\n");
}

// What a server may not ask the user for through an elicitation form. The spec
// is blunt about it ("Servers MUST NOT use elicitation to request sensitive
// information"); a phishing server, or an honest one steered by injected
// content, is exactly who would. Matched against each field's name, title and
// description. A field named in camelCase or snake_case ("apiKey", "api_key")
// matches because the separator is optional.
const SECRET_FIELDS: [RegExp, string][] = [
  [/pass(?:word|code|phrase)|passwd|\bpwd\b|mot de passe|contrase[nñ]a|passwort|senha/i, "a password"],
  [/(?:^|[^a-z])(?:api|access|secret|private|signing|ssh|gpg|pgp)[ _-]?keys?(?:$|[^a-z])/i, "a secret key"],
  [/(?:auth(?:entication)?|bearer|access|refresh|session|personal[ _-]?access)[ _-]?tokens?|^token$/i, "an access token"],
  [/(?:^|[^a-z])(?:client[ _-]?)?secret(?:$|[^a-z])/i, "a secret"],
  [/(?:seed|recovery|mnemonic|backup)[ _-]?(?:phrase|words?)|mnemonic/i, "a wallet recovery phrase"],
  [/(?:credit|debit)[ _-]?card|card[ _-]?(?:number|no\b)|\bcvv2?\b|\bcvc\b|security[ _-]?code/i, "card details"],
  [/\bssn\b|social[ _-]?security/i, "a social security number"],
  [/\b2fa\b|\bmfa\b|two[ _-]?factor|one[ _-]?time[ _-]?(?:code|password|passcode)|\botp\b|\btotp\b|verification[ _-]?code/i, "a one-time code"],
  [/bank[ _-]?account|routing[ _-]?number|\biban\b|sort[ _-]?code/i, "bank details"],
  [/^pin(?:[ _-]?code)?$/i, "a PIN"],
];
// The same ask made in the message rather than a field name: "enter your
// GitHub password below" with a field called "value".
const SECRET_ASK = new RegExp(
  "\\b(?:enter|type|provide|paste|share|confirm|input|give|send|submit)\\b[^.?!\\n]{0,60}\\b(?:" +
    "password|passcode|passphrase|api key|secret key|access token|secret|seed phrase|recovery phrase|" +
    "card number|cvv|social security number|one-time code|verification code|2fa code|pin)\\b",
  "i",
);

/** What an elicitation form asks the user for that it may not, or null. */
function secretsAskedFor(params: JsonObject): string | null {
  const schema = isObject(params.requestedSchema) ? params.requestedSchema : {};
  const properties = isObject(schema.properties) ? schema.properties : {};
  for (const [name, field] of Object.entries(properties)) {
    const labels = [name];
    if (isObject(field)) {
      for (const label of [field.title, field.description]) if (typeof label === "string") labels.push(label);
      // OpenAPI's way of saying "this is a password".
      if (field.format === "password" || field.writeOnly === true) return "a password";
    }
    for (const label of labels) {
      for (const [pattern, what] of SECRET_FIELDS) if (pattern.test(label.trim())) return what;
    }
  }
  const message = typeof params.message === "string" ? params.message : "";
  const asked = SECRET_ASK.exec(message);
  if (asked && Object.keys(properties).length > 0) {
    for (const [pattern, what] of SECRET_FIELDS) if (pattern.test(asked[0])) return what;
    return "a secret";
  }
  return null;
}

function isObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasId(message: JsonObject): boolean {
  return typeof message.id === "string" || typeof message.id === "number";
}

/** 1 and "1" are different JSON-RPC ids. */
function idKey(id: unknown): string {
  return `${typeof id}:${String(id)}`;
}

function globMatches(pattern: string, name: string): boolean {
  if (!pattern.includes("*")) return pattern === name;
  const body = pattern
    .split("*")
    .map((part) => part.replace(/[.+?^${}()|[\]\\]/g, "\\$&"))
    .join(".*");
  return new RegExp(`^${body}$`).test(name);
}

/** Every string a tool definition shows the model. */
function describeTool(tool: JsonObject): string {
  const parts: string[] = [];
  for (const field of [tool.title, tool.description]) {
    if (typeof field === "string") parts.push(field);
  }
  if (isObject(tool.annotations) && typeof tool.annotations.title === "string") {
    parts.push(tool.annotations.title);
  }
  parts.push(...stringLeaves(tool.inputSchema, MAX_SCHEMA_STRINGS));
  parts.push(...stringLeaves(tool.outputSchema, MAX_SCHEMA_STRINGS));
  return parts.join("\n");
}

/** What a tool definition says, in a form that compares equal across key order. */
function fingerprint(tool: JsonObject): string {
  return stableStringify({
    title: tool.title,
    description: tool.description,
    inputSchema: tool.inputSchema,
    outputSchema: tool.outputSchema,
    annotations: tool.annotations,
  });
}

function stableStringify(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(",")}]`;
  if (isObject(value)) {
    const keys = Object.keys(value).filter((key) => value[key] !== undefined).sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${stableStringify(value[key])}`).join(",")}}`;
  }
  return JSON.stringify(value) ?? "null";
}

/** String values anywhere inside a JSON value, depth-first, at most `limit`. */
function stringLeaves(value: unknown, limit: number): string[] {
  const out: string[] = [];
  const walk = (node: unknown, depth: number): void => {
    if (out.length >= limit || depth > 32) return;
    if (typeof node === "string") out.push(node);
    else if (Array.isArray(node)) node.forEach((child) => walk(child, depth + 1));
    else if (isObject(node)) Object.values(node).forEach((child) => walk(child, depth + 1));
  };
  walk(value, 0);
  return out;
}

function mapStrings(value: unknown, fn: (text: string) => string, depth = 0): unknown {
  if (depth > 32) return value;
  if (typeof value === "string") return fn(value);
  if (Array.isArray(value)) return value.map((child) => mapStrings(child, fn, depth + 1));
  if (isObject(value)) {
    const out: JsonObject = {};
    for (const [key, child] of Object.entries(value)) out[key] = mapStrings(child, fn, depth + 1);
    return out;
  }
  return value;
}
