"""Bounded activation experiment on disposable GitHub-hosted Macs only.

Does not disable SIP/AMFI/Gatekeeper, install profiles, start VPNs or use an
Apple account. May temporarily enable system-extension developer mode on an
already SIP-disabled disposable runner. The production provider is unchanged;
only the copied host's executable is replaced with an activation harness.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "build/experimental-activation"
DESTINATION = Path("/Applications/ClaudeNetworkGuard-ActivationProbe.app")
EXTENSION_ID = "org.example.ClaudeNetworkGuard.Proxy"


def run(name, arguments, *, timeout=60, required=False):
    try:
        result = subprocess.run(arguments, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=timeout, check=False)
        code, output = result.returncode, result.stdout
    except subprocess.TimeoutExpired as error:
        code = 124
        output = error.stdout or b""
        if isinstance(output, bytes):
            output = output.decode("utf-8", errors="replace")
    (OUTPUT / (name + ".log")).write_text(output, encoding="utf-8")
    print(f"{name}: exit {code}", flush=True)
    if required and code != 0:
        raise RuntimeError(f"{name} failed with exit {code}; see its log")
    return {"exitCode": code, "output": output}


def main():
    if (platform.system() != "Darwin" or os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("CNG_RUNNER_ENVIRONMENT") != "github-hosted"):
        sys.exit("Refusing: this experiment is restricted to disposable GitHub-hosted macOS runners")
    OUTPUT.mkdir(parents=True, exist_ok=True)
    report = {
        "scope": "ad_hoc_signing_and_system_extension_activation_only",
        "appleDeveloperAccountUsed": False,
        "systemSecuritySettingsChanged": False,
        "hostExecutableReplacedWithTestHarness": True,
        "productionProviderSourcesChanged": False,
        "vpnProfileInstalled": False,
        "networkProtectionValidated": False,
        "networkLeakTests": "NOT_RUN",
        "bootAndCrashTests": "NOT_RUN",
        "activationOutcome": "NOT_RUN",
        "architecture": platform.machine(),
    }
    installed = False
    restore_developer_mode = False
    try:
        report["macOS"] = run("macos", ["sw_vers"])["output"].strip()
        report["sip"] = run("sip", ["csrutil", "status"])["output"].strip()
        developer_status = run("developer-mode-before", ["sudo", "systemextensionsctl", "developer"])
        report["extensionDeveloperModeBefore"] = developer_status["output"].strip()
        if os.environ.get("CNG_ENABLE_EXTENSION_DEVELOPER_MODE") == "1":
            if report["sip"] != "System Integrity Protection status: disabled.":
                raise RuntimeError("Refusing developer-mode change unless SIP is already fully disabled")
            mode = developer_status["output"].strip().lower()
            if developer_status["exitCode"] != 0 or not ("off" in mode or "disabled" in mode or "on" in mode or "enabled" in mode):
                raise RuntimeError("Cannot determine original extension developer mode; refusing to change it")
            was_off = "off" in mode or "disabled" in mode
            restore_developer_mode = was_off
            report["extensionDeveloperModeChangeAttempted"] = True
            report["systemSecuritySettingsChanged"] = "unknown_until_command_completes"
            enabled = run("developer-mode-enable", ["sudo", "systemextensionsctl", "developer", "on"])
            report["extensionDeveloperModeEnableExitCode"] = enabled["exitCode"]
            if enabled["exitCode"] != 0:
                raise RuntimeError(f"developer-mode-enable failed with exit {enabled['exitCode']}; state change is unconfirmed")
            report["systemSecuritySettingsChanged"] = was_off
            report["extensionDeveloperModeRequested"] = "on"
        run("extensions-before", ["systemextensionsctl", "list"])
        app = ROOT / "build/DerivedData/Build/Products/Release/ClaudeNetworkGuard.app"
        extension = app / "Contents/Library/SystemExtensions" / (EXTENSION_ID + ".systemextension")
        if not extension.is_dir():
            raise RuntimeError("Expected production provider bundle is missing")
        if list(app.rglob("*.provisionprofile")) or list(app.rglob("*.mobileprovision")):
            raise RuntimeError("Unexpected provisioning profile: not an account-free test")
        run("compile-harness", ["xcrun", "swiftc", "-parse-as-library", "-swift-version", "5",
            "-framework", "AppKit", "-framework", "SystemExtensions",
            str(ROOT / "scripts/experimental_activation_probe.swift"), "-o",
            str(app / "Contents/MacOS/ClaudeNetworkGuard")], timeout=120, required=True)
        run("sign-provider", ["codesign", "--force", "--sign", "-", "--timestamp=none",
            "--options", "runtime", "--entitlements", str(ROOT / "Config/Proxy.entitlements"),
            str(extension)], required=True)
        run("sign-host", ["codesign", "--force", "--sign", "-", "--timestamp=none",
            "--options", "runtime", "--entitlements", str(ROOT / "Config/App.entitlements"),
            str(app)], required=True)
        run("verify-signatures", ["codesign", "--verify", "--deep", "--strict", "--verbose=2",
                                  str(app)], required=True)
        report["adHocSignatureVerification"] = "PASS"
        run("provider-signature", ["codesign", "--display", "--verbose=4", str(extension)])
        run("host-signature", ["codesign", "--display", "--verbose=4", str(app)])
        if DESTINATION.exists():
            raise RuntimeError("Refusing to overwrite an existing application")
        shutil.copytree(app, DESTINATION, symlinks=True)
        installed = True
        executable = DESTINATION / "Contents/MacOS/ClaudeNetworkGuard"
        result = run("activation-process", [str(executable), "activate",
                     str(OUTPUT / "activation.json")], timeout=55)
        report["activationProcessExitCode"] = result["exitCode"]
        evidence = OUTPUT / "activation.json"
        if evidence.exists():
            report["activation"] = json.loads(evidence.read_text(encoding="utf-8"))
            report["activationOutcome"] = report["activation"]["outcome"]
        else:
            report["activationOutcome"] = "process_terminated_before_callback"
        status = run("extensions-after", ["systemextensionsctl", "list"])["output"]
        report["extensionListed"] = EXTENSION_ID in status
    except Exception as error:
        report["experimentError"] = str(error)
    finally:
        if installed:
            executable = DESTINATION / "Contents/MacOS/ClaudeNetworkGuard"
            run("deactivation-process", [str(executable), "deactivate",
                str(OUTPUT / "deactivation.json")], timeout=55)
            try:
                shutil.rmtree(DESTINATION)
            except OSError as error:
                report["applicationCleanupError"] = str(error)
        if restore_developer_mode:
            restored = run("developer-mode-restore", ["sudo", "systemextensionsctl", "developer", "off"], timeout=15)
            report["extensionDeveloperModeRestored"] = restored["exitCode"] == 0
        run("extensions-final", ["systemextensionsctl", "list"])
        run("system-log", ["sudo", "log", "show", "--last", "8m", "--style", "compact",
            "--predicate", '(process == "sysextd" OR process == "taskgated-helper" OR process == "amfid") AND (eventMessage CONTAINS[c] "ClaudeNetworkGuard")'], timeout=60)
        (OUTPUT / "result.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2), flush=True)
    return 0 if report["activationOutcome"] == "completed" and report.get("extensionListed") else 2


if __name__ == "__main__":
    sys.exit(main())
