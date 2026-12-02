"""Deterministic Xcode project generator, Python 3 stdlib only. Run from any directory."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import plistlib
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
PROJECT = ROOT / "ClaudeNetworkGuard.xcodeproj"


def identifier(name):
    return hashlib.sha256(name.encode()).hexdigest()[:24].upper()


def openstep(value, depth=0):
    tab = "\t" * depth
    if isinstance(value, dict):
        return "{\n" + "".join("\t" * (depth + 1) + json.dumps(str(k)) + " = " + openstep(v, depth + 1) + ";\n"
                               for k, v in value.items()) + tab + "}"
    if isinstance(value, list):
        return "(\n" + "".join("\t" * (depth + 1) + openstep(v, depth + 1) + ",\n" for v in value) + tab + ")"
    if isinstance(value, int):
        return str(value)
    return json.dumps(str(value), ensure_ascii=True)


def generate():
    objects = {}
    def obj(key, isa, **fields):
        ref = identifier(key)
        objects[ref] = {"isa": isa, **fields}
        return ref

    core = [p.relative_to(ROOT).as_posix() for p in sorted((ROOT / "Sources/GuardCore").glob("*.swift"))]
    app = [p.relative_to(ROOT).as_posix() for p in sorted((ROOT / "Sources/App").glob("*.swift"))] + core
    proxy = [str(p.relative_to(ROOT)).replace("\\", "/") for p in sorted((ROOT / "Sources/Proxy").glob("*.swift"))] + core
    policy_path = "Sources/GuardCore/Resources/guard-policy.js"
    refs = {}
    for path in sorted(set(app + proxy + [policy_path])):
        refs[path] = obj("file:" + path, "PBXFileReference", path=path, sourceTree="<group>",
                         lastKnownFileType="sourcecode.swift" if path.endswith(".swift") else "sourcecode.javascript")
    app_product = obj("product:app", "PBXFileReference", explicitFileType="wrapper.application",
                      path="ClaudeNetworkGuard.app", sourceTree="BUILT_PRODUCTS_DIR", includeInIndex=0)
    proxy_product = obj("product:proxy", "PBXFileReference", explicitFileType="wrapper.system-extension",
                        path="$(CNG_BUNDLE_PREFIX).ClaudeNetworkGuard.Proxy.systemextension", sourceTree="BUILT_PRODUCTS_DIR", includeInIndex=0)
    products = obj("group:products", "PBXGroup", name="Products", sourceTree="<group>", children=[app_product, proxy_product])
    root_group = obj("group:root", "PBXGroup", sourceTree="<group>", children=list(refs.values()) + [products])
    signing = obj("file:signing", "PBXFileReference", path="Config/Base.xcconfig", sourceTree="<group>", lastKnownFileType="text.xcconfig")
    objects[root_group]["children"].append(signing)

    def configs(key, settings):
        refs = []
        for name in ["Debug", "Release"]:
            specific = {**settings, "SWIFT_OPTIMIZATION_LEVEL": "-Onone" if name == "Debug" else "-O"}
            refs.append(obj(key + ":" + name, "XCBuildConfiguration", name=name,
                            baseConfigurationReference=signing, buildSettings=specific))
        return obj(key + ":configs", "XCConfigurationList", buildConfigurations=refs,
                   defaultConfigurationIsVisible=0, defaultConfigurationName="Release")

    project_configs = configs("project", {"MACOSX_DEPLOYMENT_TARGET": "13.0", "SDKROOT": "macosx", "SWIFT_VERSION": "5.0",
        "CLANG_ENABLE_MODULES": "YES", "ENABLE_HARDENED_RUNTIME": "YES", "CODE_SIGN_STYLE": "Automatic",
        "CURRENT_PROJECT_VERSION": "2", "MARKETING_VERSION": "0.2.0"})
    def source_phase(target, files):
        builds = [obj("build:" + target + ":" + path, "PBXBuildFile", fileRef=refs[path]) for path in files]
        return obj("sources:" + target, "PBXSourcesBuildPhase", buildActionMask=2147483647, files=builds, runOnlyForDeploymentPostprocessing=0)

    def resources(target):
        build = obj("build:" + target + ":policy", "PBXBuildFile", fileRef=refs[policy_path])
        return obj("resources:" + target, "PBXResourcesBuildPhase", buildActionMask=2147483647, files=[build], runOnlyForDeploymentPostprocessing=0)

    def frameworks(target, names):
        builds = []
        for name in names:
            key = "framework:" + name
            ref = identifier(key)
            if ref not in objects:
                obj(key, "PBXFileReference", lastKnownFileType="wrapper.framework", name=name + ".framework",
                    path="System/Library/Frameworks/" + name + ".framework", sourceTree="SDKROOT")
                objects[root_group]["children"].append(ref)
            builds.append(obj("frameworkbuild:" + target + ":" + name, "PBXBuildFile", fileRef=ref))
        return obj("frameworks:" + target, "PBXFrameworksBuildPhase", buildActionMask=2147483647, files=builds, runOnlyForDeploymentPostprocessing=0)

    shared = ["Foundation", "NetworkExtension", "JavaScriptCore", "Security"]
    proxy_settings = {"PRODUCT_NAME": "$(CNG_BUNDLE_PREFIX).ClaudeNetworkGuard.Proxy", "PRODUCT_MODULE_NAME": "ClaudeNetworkGuardProxy",
        "PRODUCT_BUNDLE_IDENTIFIER": "$(CNG_BUNDLE_PREFIX).ClaudeNetworkGuard.Proxy", "INFOPLIST_FILE": "Config/Proxy-Info.plist",
        "CODE_SIGN_ENTITLEMENTS": "Config/Proxy.entitlements", "SKIP_INSTALL": "YES", "INSTALL_PATH": "$(LOCAL_LIBRARY_DIR)/SystemExtensions",
        "LD_RUNPATH_SEARCH_PATHS": ["$(inherited)", "@executable_path/../Frameworks"]}
    proxy_target = obj("target:proxy", "PBXNativeTarget", name="ClaudeNetworkGuardProxy", productName="ClaudeNetworkGuardProxy",
        productType="com.apple.product-type.system-extension", productReference=proxy_product,
        buildConfigurationList=configs("proxy", proxy_settings), dependencies=[], buildRules=[],
        buildPhases=[source_phase("proxy", proxy), frameworks("proxy", shared + ["Network", "Security"]), resources("proxy")])

    project_ref = identifier("project")
    dependency_proxy = obj("dependency:container", "PBXContainerItemProxy", containerPortal=project_ref,
        proxyType=1, remoteGlobalIDString=proxy_target, remoteInfo="ClaudeNetworkGuardProxy")
    dependency = obj("dependency:proxy", "PBXTargetDependency", target=proxy_target, targetProxy=dependency_proxy)
    embed_file = obj("embed:proxy", "PBXBuildFile", fileRef=proxy_product, settings={"ATTRIBUTES": ["CodeSignOnCopy", "RemoveHeadersOnCopy"]})
    embed = obj("phase:embed", "PBXCopyFilesBuildPhase", name="Embed System Extension", buildActionMask=2147483647,
        dstPath="$(CONTENTS_FOLDER_PATH)/Library/SystemExtensions", dstSubfolderSpec=16,
        files=[embed_file], runOnlyForDeploymentPostprocessing=0)
    app_settings = {"PRODUCT_NAME": "ClaudeNetworkGuard", "PRODUCT_MODULE_NAME": "ClaudeNetworkGuard",
        "PRODUCT_BUNDLE_IDENTIFIER": "$(CNG_BUNDLE_PREFIX).ClaudeNetworkGuard", "INFOPLIST_FILE": "Config/App-Info.plist",
        "CODE_SIGN_ENTITLEMENTS": "Config/App.entitlements", "LD_RUNPATH_SEARCH_PATHS": ["$(inherited)", "@executable_path/../Frameworks"]}
    app_target = obj("target:app", "PBXNativeTarget", name="ClaudeNetworkGuard", productName="ClaudeNetworkGuard",
        productType="com.apple.product-type.application", productReference=app_product,
        buildConfigurationList=configs("app", app_settings), dependencies=[dependency], buildRules=[],
        buildPhases=[source_phase("app", app), frameworks("app", shared + ["AppKit", "SystemExtensions"]), resources("app"), embed])
    obj("project", "PBXProject", attributes={"LastUpgradeCheck": "1600", "BuildIndependentTargetsInParallel": "YES"},
        buildConfigurationList=project_configs, compatibilityVersion="Xcode 14.0", developmentRegion="en", knownRegions=["en", "Base"],
        mainGroup=root_group, productRefGroup=products, projectDirPath="", projectRoot="", targets=[app_target, proxy_target])
    graph = {"archiveVersion": 1, "classes": {}, "objectVersion": 56, "objects": objects, "rootObject": project_ref}
    PROJECT.mkdir(exist_ok=True)
    (PROJECT / "project.pbxproj").write_text("// !$*UTF8*$!\n" + openstep(graph) + "\n", encoding="utf-8")
    # This JSON mirrors the generated graph for cross-platform validation, not Xcode input.
    (PROJECT / "project-graph.json").write_text(json.dumps(graph, indent=2) + "\n", encoding="utf-8")
    schemes = PROJECT / "xcshareddata/xcschemes"; schemes.mkdir(parents=True, exist_ok=True)
    scheme = ET.Element("Scheme", LastUpgradeVersion="1600", version="1.3")
    build = ET.SubElement(scheme, "BuildAction", parallelizeBuildables="YES", buildImplicitDependencies="YES")
    entries = ET.SubElement(build, "BuildActionEntries")
    entry = ET.SubElement(entries, "BuildActionEntry", **{k: "YES" for k in ["buildForTesting", "buildForRunning", "buildForProfiling", "buildForArchiving", "buildForAnalyzing"]})
    def reference(parent):
        ET.SubElement(parent, "BuildableReference", BuildableIdentifier="primary", BlueprintIdentifier=app_target,
            BuildableName="ClaudeNetworkGuard.app", BlueprintName="ClaudeNetworkGuard", ReferencedContainer="container:ClaudeNetworkGuard.xcodeproj")
    reference(entry)
    ET.SubElement(scheme, "TestAction", buildConfiguration="Debug", selectedDebuggerIdentifier="Xcode.DebuggerFoundation.Debugger.LLDB", selectedLauncherIdentifier="Xcode.IDEFoundation.Launcher.LLDB", shouldUseLaunchSchemeArgsEnv="YES")
    launch = ET.SubElement(scheme, "LaunchAction", buildConfiguration="Debug", selectedDebuggerIdentifier="Xcode.DebuggerFoundation.Debugger.LLDB", selectedLauncherIdentifier="Xcode.IDEFoundation.Launcher.LLDB", launchStyle="0", useCustomWorkingDirectory="NO", ignoresPersistentStateOnLaunch="NO", debugDocumentVersioning="YES", allowLocationSimulation="NO")
    reference(ET.SubElement(launch, "BuildableProductRunnable", runnableDebuggingMode="0"))
    profile = ET.SubElement(scheme, "ProfileAction", buildConfiguration="Release", shouldUseLaunchSchemeArgsEnv="YES", savedToolIdentifier="", useCustomWorkingDirectory="NO", debugDocumentVersioning="YES")
    reference(ET.SubElement(profile, "BuildableProductRunnable", runnableDebuggingMode="0"))
    ET.SubElement(scheme, "AnalyzeAction", buildConfiguration="Debug")
    ET.SubElement(scheme, "ArchiveAction", buildConfiguration="Release", revealArchiveInOrganizer="YES")
    ET.indent(scheme)
    ET.ElementTree(scheme).write(schemes / "ClaudeNetworkGuard.xcscheme", encoding="utf-8", xml_declaration=True)
    print("Generated ClaudeNetworkGuard.xcodeproj (app + system extension)")


if __name__ == "__main__":
    generate()
