"""ToolGuard conformance driver — Python, the reference.

Reads tools/toolguard_scenarios.jsonl on stdin and plays each scenario through
a fresh ToolGuard, writing one result object per line. The TypeScript and Swift
drivers play the same scenarios and emit the same shape, so
``tools/toolguard_conformance.py`` can diff the three.

Each step is a call (verdict, reason, finding categories), an output (injected,
personal data redacted), or a change to the taint. After every step the taint
and its source are recorded, and after the last, every host the guard remembers.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "python" / "src"))

from bulwark.toolguard import TaintPolicy, ToolGuard, ToolGuardConfig, ToolRisk  # noqa: E402

RISKS = {
    "read_only": ToolRisk.READ_ONLY,
    "navigate": ToolRisk.NAVIGATE,
    "write": ToolRisk.WRITE,
    "destructive": ToolRisk.DESTRUCTIVE,
}
BASE_TIME = 1_000.0


def make_guard(config: dict) -> ToolGuard:
    options = dict(config)
    if "taint_policy" in options:
        options["taint_policy"] = TaintPolicy(options["taint_policy"])
    if "allowed_url_schemes" in options:
        options["allowed_url_schemes"] = tuple(options["allowed_url_schemes"])
    return ToolGuard(ToolGuardConfig(**options))


def play(scenario: dict) -> dict:
    guard = make_guard(scenario.get("config", {}))
    steps = []
    for step in scenario["steps"]:
        op = step["op"]
        result: dict = {"op": op}
        if op == "call":
            assessment = guard.check_call(
                step["tool"], RISKS[step["risk"]], step.get("args", {}),
                now=BASE_TIME + step.get("at", 0),
            )
            result.update(
                verdict=assessment.verdict.value,
                reason=assessment.reason,
                categories=sorted(f.category for f in assessment.findings),
            )
        elif op == "output":
            output = guard.register_output(step["tool"], step["text"])
            result.update(injected=output.injection_detected, pii=output.pii_redactions, summary=output.pii_summary)
        elif op == "clear":
            guard.clear_taint()
        elif op == "mark":
            guard.mark_tainted(step["source"], step.get("hosts", []))
        elif op == "reset":
            guard.reset()
        else:
            raise ValueError(f"unknown step {op!r} in {scenario['id']}")
        result.update(tainted=guard.tainted, source=guard.taint_source)
        steps.append(result)
    return {"id": scenario["id"], "steps": steps, "echoed": sorted(guard.echoed_hosts)}


def main() -> int:
    for line in sys.stdin:
        if line.strip():
            print(json.dumps(play(json.loads(line)), ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
