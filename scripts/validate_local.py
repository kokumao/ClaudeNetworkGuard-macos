"""Execute available checks, preserve exact outcome, explicitly mark missing native verification."""
import datetime
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def main():
    output = ROOT / "validation"; output.mkdir(exist_ok=True)
    for path in (ROOT / "scripts").glob("*.py"):
        compile(path.read_text(encoding="utf-8"), str(path), "exec")
    commands = {
        "policy": ["node", "--test", "--test-reporter=tap", "Tests/policy.test.cjs"],
        "project": [sys.executable, "scripts/validate_project.py"],
        "releaseGate": [sys.executable, "scripts/check_release.py"],
    }
    results = {}
    for name, args in commands.items():
        run = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")
        log = run.stdout + run.stderr
        (output / (name + ".log")).write_text(log, encoding="utf-8")
        expected = 1 if name == "releaseGate" else 0
        item = {"status": "PASS" if run.returncode == expected else "FAIL", "exitCode": run.returncode}
        if name == "policy":
            for key in ["tests", "pass", "fail", "skipped"]:
                value = re.search(r"^# " + key + r" (\d+)$", log, re.MULTILINE)
                item[key] = int(value.group(1)) if value else None
            if item.get("tests", 0) in [None, 0] or item.get("fail") != 0 or item.get("skipped") != 0: item["status"] = "FAIL"
        if name == "releaseGate":
            item["meaning"] = "Correctly rejected the untested native template; this is NOT release approval"
            if not log.startswith("NOT READY FOR RELEASE\n") or "Open gate: provider_crash_independent_barrier" not in log:
                item["status"] = "FAIL"
        results[name] = item
    report = {"generatedAtUTC": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "executionPlatform": sys.platform, "checks": results,
        "swiftCompilation": "NOT_RUN", "xcodeBuild": "NOT_RUN", "swiftXCTest": "NOT_RUN",
        "ciExecution": "NOT_RUN", "systemExtensionActivation": "NOT_RUN", "nativeLeakTests": "NOT_RUN",
        "releaseReady": False,
        "nativeAcceptancePending": ["Persistent per-app rules during provider crash and boot", "VPN-bound DNS and no resolver fallback", "Signed activation, process coverage, sleep/wake and third-party VPN coexistence"]}
    (output / "local-validation.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if all(value["status"] == "PASS" for value in results.values()) else 1


if __name__ == "__main__": sys.exit(main())
