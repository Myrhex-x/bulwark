/**
 * ToolGuard conformance driver — TypeScript.
 *
 * Plays tools/toolguard_scenarios.jsonl (on stdin) through a fresh ToolGuard
 * per scenario and writes one result per line, in the shape of
 * tools/drivers/toolguard_py.py, which tools/toolguard_conformance.py diffs it
 * against.
 */

import { createInterface } from "node:readline";
import { ToolGuard, type ToolGuardConfig, type ToolRisk } from "../../typescript/src/toolguard.js";

const BASE_TIME = 1_000;

// The scenarios name settings the way the reference does.
const SETTINGS: Record<string, keyof ToolGuardConfig> = {
  max_calls_per_minute: "maxCallsPerMinute",
  max_repeated_calls: "maxRepeatedCalls",
  allowed_url_schemes: "allowedUrlSchemes",
  block_url_credentials: "blockUrlCredentials",
  block_private_hosts: "blockPrivateHosts",
  max_url_length: "maxUrlLength",
  max_opaque_token_length: "maxOpaqueTokenLength",
  scan_arguments_for_injection: "scanArgumentsForInjection",
  max_argument_chars: "maxArgumentChars",
  taint_policy: "taintPolicy",
  detection_threshold: "detectionThreshold",
  block_echoed_hosts: "blockEchoedHosts",
  redact_output_pii: "redactOutputPII",
};

type Step = { op: string; tool?: string; risk?: ToolRisk; args?: unknown; at?: number; text?: string; source?: string; hosts?: string[] };
type Scenario = { id: string; config?: Record<string, unknown>; steps: Step[] };

/** Python's sort is by code point; JavaScript's default is by UTF-16 unit. */
function codePointSorted(values: Iterable<string>): string[] {
  return [...values].sort((a, b) => {
    const x = [...a], y = [...b];
    for (let i = 0; i < Math.min(x.length, y.length); i++) {
      const d = x[i]!.codePointAt(0)! - y[i]!.codePointAt(0)!;
      if (d) return d;
    }
    return x.length - y.length;
  });
}

function play(scenario: Scenario): unknown {
  const config: Partial<ToolGuardConfig> = {};
  for (const [name, value] of Object.entries(scenario.config ?? {})) {
    const key = SETTINGS[name];
    if (!key) throw new Error(`unknown setting ${name} in ${scenario.id}`);
    (config as Record<string, unknown>)[key] = value;
  }
  const guard = new ToolGuard(config);
  const steps = scenario.steps.map((step) => {
    const result: Record<string, unknown> = { op: step.op };
    switch (step.op) {
      case "call": {
        const assessment = guard.checkCall(step.tool!, step.risk!, step.args ?? {}, { now: BASE_TIME + (step.at ?? 0) });
        result.verdict = assessment.verdict;
        result.reason = assessment.reason;
        result.categories = codePointSorted(assessment.findings.map((f) => f.category));
        break;
      }
      case "output": {
        const output = guard.registerOutput(step.tool!, step.text!);
        result.injected = output.injectionDetected;
        result.pii = output.piiRedactions;
        result.summary = output.piiSummary;
        break;
      }
      case "clear":
        guard.clearTaint();
        break;
      case "mark":
        guard.markTainted(step.source!, step.hosts ?? []);
        break;
      case "reset":
        guard.reset();
        break;
      default:
        throw new Error(`unknown step ${step.op} in ${scenario.id}`);
    }
    result.tainted = guard.tainted;
    result.source = guard.taintSource;
    return result;
  });
  return { id: scenario.id, steps, echoed: codePointSorted(guard.echoedHosts) };
}

// Outside the package, tsx compiles this as CommonJS, which has no top-level await.
async function main(): Promise<void> {
  for await (const line of createInterface({ input: process.stdin, crlfDelay: Infinity })) {
    if (line.trim()) process.stdout.write(JSON.stringify(play(JSON.parse(line) as Scenario)) + "\n");
  }
}

void main();
