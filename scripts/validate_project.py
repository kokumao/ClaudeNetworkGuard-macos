"""Static source/package checks. These are NOT native compilation or leak tests."""
import json
from pathlib import Path
import plistlib
import re
import sys
import xml.etree.ElementTree as ET
from generate_project import ROOT, PROJECT, openstep


def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate():
    graph = json.loads((PROJECT / "project-graph.json").read_text())
    require((PROJECT / "project.pbxproj").read_text(encoding="utf-8") == "// !$*UTF8*$!\n" + openstep(graph) + "\n", "Generated graph and project differ")
    objects = graph["objects"]
    require(graph["rootObject"] in objects, "Missing root project")
    targets = [v for v in objects.values() if v["isa"] == "PBXNativeTarget"]
    require(len(targets) == 2, "Expected app and system extension")
    counts = {}
    for path in (ROOT / "Config").iterdir():
        if path.suffix in [".plist", ".entitlements"]:
            with path.open("rb") as source:
                counts[path.name] = plistlib.load(source)
    require(counts["Proxy-Info.plist"]["NetworkExtension"]["NEProviderClasses"] == {
        "com.apple.networkextension.app-proxy": "$(PRODUCT_MODULE_NAME).ManagedAppProxy"}, "Incorrect provider entry point")
    require(counts["App.entitlements"]["com.apple.developer.system-extension.install"] is True, "Host missing system-extension entitlement")
    for name in ["App.entitlements", "Proxy.entitlements"]:
        require(counts[name]["com.apple.developer.networking.networkextension"] == ["app-proxy-provider-systemextension"], "Wrong Network Extension entitlement")
        require("com.apple.security.cs.disable-library-validation" not in counts[name], "Unexpected relaxed library validation")
    source_files = set()
    for ref, obj in objects.items():
        require(re.fullmatch(r"[A-F0-9]{24}", ref) is not None, "Invalid Xcode object ID")
        if obj["isa"] == "PBXFileReference" and obj.get("sourceTree") == "<group>":
            path = ROOT / obj["path"]
            require(path.is_file(), f"Missing source: {path}")
            if path.suffix == ".swift": source_files.add(path.resolve())
        if obj["isa"] == "PBXBuildFile": require(obj["fileRef"] in objects, "Dangling file reference")
        if obj["isa"] == "PBXNativeTarget":
            phases = [objects[p] for p in obj["buildPhases"]]
            resources = [objects[objects[b]["fileRef"]]["path"] for p in phases if p["isa"] == "PBXResourcesBuildPhase" for b in p["files"]]
            require(resources == ["Sources/GuardCore/Resources/guard-policy.js"], "Every target must embed the tested production policy")
            sources = [objects[objects[b]["fileRef"]]["path"] for p in phases if p["isa"] == "PBXSourcesBuildPhase" for b in p["files"]]
            require(sum(p.endswith("/main.swift") for p in sources) == 1, "Expected one executable entry point per target")
    require(source_files == {p.resolve() for p in (ROOT / "Sources").rglob("*.swift")}, "Swift source omitted from Xcode project")
    embed = [v for v in objects.values() if v["isa"] == "PBXCopyFilesBuildPhase"]
    require(len(embed) == 1 and embed[0]["dstPath"] == "$(CONTENTS_FOLDER_PATH)/Library/SystemExtensions", "Wrong extension embedding location")
    proxy = next(v for v in targets if v["productType"] == "com.apple.product-type.system-extension")
    for config in objects[proxy["buildConfigurationList"]]["buildConfigurations"]:
        settings = objects[config]["buildSettings"]
        require(settings["PRODUCT_NAME"] == settings["PRODUCT_BUNDLE_IDENTIFIER"], "System extension filename must match its bundle identifier")
    scheme = ET.parse(PROJECT / "xcshareddata/xcschemes/ClaudeNetworkGuard.xcscheme")
    for ref in scheme.findall(".//BuildableReference"):
        require(ref.attrib["BlueprintIdentifier"] in objects, "Scheme points to missing target")
    workflow = (ROOT / ".github/workflows/macos.yml").read_text()
    for value in ["macos-15-intel", "macos-15", "arm64", "x86_64", "swift test", "CODE_SIGNING_ALLOWED=NO", "UNSIGNED", "contents: read"]:
        require(value in workflow, f"CI missing {value}")
    require("pull_request_target:" not in workflow, "Do not run untrusted code with elevated workflow access")
    for path in ROOT.rglob("*"):
        if path.is_file() and not any(p in path.parts for p in [".git", ".build", "build", "__pycache__"]):
            require(path.suffix not in [".p12", ".key", ".mobileprovision", ".provisionprofile", ".mobileconfig"], "Signing secret or personal generated profile present")
    print(f"PASS: project graph, {len(source_files)} Swift files, plists/entitlements, embed, scheme, policy resources, CI matrix and signing-secret exclusions")


if __name__ == "__main__":
    try: validate()
    except (ValueError, KeyError) as error:
        sys.exit(f"FAIL: {error}")
