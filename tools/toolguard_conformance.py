"""Prove the three ToolGuards agree.

``tools/conformance.py`` holds detection to one answer in three languages.
This does the same for ToolGuard, the agent-loop safeguard, which it never
covered: until 1.2.x the Swift guard was still the original 0.4.0 one, with
flat arguments, its own URL checks and no echo check, and nothing noticed.

It plays tools/toolguard_scenarios.jsonl through Python (the reference),
TypeScript and Swift, and diffs every step: a call's verdict, reason and
finding categories; an output's verdict and redactions; the taint and its
source after each step; and the hosts each guard remembers at the end.

    python3 tools/toolguard_conformance.py
    python3 tools/toolguard_conformance.py --only py,ts
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict, List

REPO = Path(__file__).resolve().parents[1]
SCENARIOS = REPO / "tools" / "toolguard_scenarios.jsonl"


class DriverUnavailable(RuntimeError):
    pass


def _run(cmd: List[str], cwd: Path) -> Dict[str, dict]:
    with SCENARIOS.open("rb") as fh:
        proc = subprocess.run(cmd, cwd=cwd, stdin=fh, capture_output=True)
    if proc.returncode != 0:
        raise RuntimeError(f"driver failed: {' '.join(cmd)}\n{proc.stderr.decode('utf-8', 'replace')[-4000:]}")
    rows = [json.loads(line) for line in proc.stdout.decode("utf-8").splitlines() if line.strip()]
    return {row["id"]: row for row in rows}


def run_python() -> Dict[str, dict]:
    return _run([sys.executable, str(REPO / "tools/drivers/toolguard_py.py")], REPO)


def run_typescript() -> Dict[str, dict]:
    ts_dir = REPO / "typescript"
    if not (ts_dir / "node_modules").is_dir():
        raise DriverUnavailable("typescript/node_modules missing — run `npm ci` in typescript/")
    if shutil.which("npx") is None:
        raise DriverUnavailable("npx not found on PATH")
    return _run(["npx", "--no-install", "tsx", str(REPO / "tools/drivers/toolguard_ts.ts")], ts_dir)


def run_swift() -> Dict[str, dict]:
    if shutil.which("swift") is None:
        raise DriverUnavailable("swift not found on PATH")
    build = subprocess.run(["swift", "build", "-c", "release", "--product", "bulwark-conformance"],
                           cwd=REPO, capture_output=True)
    if build.returncode != 0:
        raise RuntimeError("swift build failed:\n" + build.stderr.decode("utf-8", "replace")[-4000:])
    return _run([str(REPO / ".build" / "release" / "bulwark-conformance"), "--toolguard"], REPO)


DRIVERS = {"py": ("Python", run_python), "ts": ("TypeScript", run_typescript), "swift": ("Swift", run_swift)}


def compare(reference: Dict[str, dict], other: Dict[str, dict], name: str) -> List[str]:
    """Every difference between the reference and one other language, one line each."""
    out: List[str] = []
    for sid, ref in reference.items():
        got = other.get(sid)
        if got is None:
            out.append(f"{sid}: missing from {name}")
            continue
        for index, (a, b) in enumerate(zip(ref["steps"], got["steps"])):
            for key in sorted(set(a) | set(b)):
                if a.get(key) != b.get(key):
                    out.append(f"{sid} step {index + 1} ({a.get('op')}) {key}: reference {a.get(key)!r}, {name} {b.get(key)!r}")
        if len(ref["steps"]) != len(got["steps"]):
            out.append(f"{sid}: {len(ref['steps'])} steps in the reference, {len(got['steps'])} in {name}")
        if ref["echoed"] != got["echoed"]:
            out.append(f"{sid} echoed hosts: reference {ref['echoed']}, {name} {got['echoed']}")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--only", default="py,ts,swift", help="comma-separated subset of py,ts,swift")
    ap.add_argument("--allow-missing", action="store_true", help="skip a language whose toolchain is unavailable")
    args = ap.parse_args()

    scenarios = sum(1 for line in SCENARIOS.open(encoding="utf-8") if line.strip())
    print("Bulwark ToolGuard conformance")
    print("=" * 60)
    results: Dict[str, Dict[str, dict]] = {}
    for key in [k.strip() for k in args.only.split(",") if k.strip()]:
        name, run = DRIVERS[key]
        try:
            results[key] = run()
        except DriverUnavailable as exc:
            if key == "py" or not args.allow_missing:
                print(f"{name} driver unavailable: {exc}", file=sys.stderr)
                return 2
            print(f"  (skipped {name}: {exc})")
            continue
        steps = sum(len(row["steps"]) for row in results[key].values())
        print(f"  {name:<12} {len(results[key])} scenarios, {steps} steps played")

    differences: List[str] = []
    for key, rows in results.items():
        if key != "py":
            differences += compare(results["py"], rows, DRIVERS[key][0])
    print()
    if not differences:
        print(f"  ✓ all implementations agree on every step of all {scenarios} scenarios")
        return 0
    print(f"  ✗ {len(differences)} difference(s):")
    for line in differences[:60]:
        print(f"    {line}")
    if len(differences) > 60:
        print(f"    … and {len(differences) - 60} more")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
