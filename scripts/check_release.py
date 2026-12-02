"""Check a manually reviewed native evidence manifest. Does not publish or certify safety."""
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "validation/native-results.template.json"


def problems(result):
    expected = json.loads(TEMPLATE.read_text())["gates"]
    failures = []
    if result.get("status") != "REVIEWED_PASS": failures.append("Native tests have not been independently reviewed")
    if not result.get("reviewer", "").strip(): failures.append("Reviewer missing")
    if re.fullmatch(r"[a-fA-F0-9]{64}", result.get("sourceSha256", "")) is None: failures.append("Source digest missing")
    if not {"arm64", "x86_64"}.issubset(set(result.get("platforms", []))): failures.append("Both architectures require native evidence")
    gates = result.get("gates", {})
    for key in expected:
        gate = gates.get(key, {})
        if gate.get("status") != "PASS" or not gate.get("evidence", "").strip(): failures.append(f"Open gate: {key}")
    return failures


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else TEMPLATE
    issues = problems(json.loads(target.read_text()))
    if issues:
        print("NOT READY FOR RELEASE\n" + "\n".join(issues)); sys.exit(1)
    print("Manifest complete. Verify evidence and source digest manually; this is not a network safety test.")
