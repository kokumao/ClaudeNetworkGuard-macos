import Foundation
import Security

enum CodeIdentity {
    static func read(_ url: URL) throws -> (identifier: String, requirement: String) {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code,
              SecStaticCodeCheckValidity(code, [], nil) == errSecSuccess else {
            throw GuardError.message("Нет действительной подписи: \(url.path)")
        }
        var fields: CFDictionary?, requirement: SecRequirement?, text: CFString?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &fields) == errSecSuccess,
              let identifier = (fields as? [String: Any])?[kSecCodeInfoIdentifier as String] as? String,
              SecCodeCopyDesignatedRequirement(code, [], &requirement) == errSecSuccess, let requirement,
              SecRequirementCopyString(requirement, [], &text) == errSecSuccess, let text else {
            throw GuardError.message("Не удалось определить подпись: \(url.path)")
        }
        return (identifier, text as String)
    }
}

struct CatalogResult {
    var targets = [ProfileTarget]()
    var toolHosts = [ProfileTarget]()
    var unresolved = [String]()
    var truncated = false
}

enum AppCatalog {
    /// Signature identifiers remain stable across paths and normal updates. The profile does
    /// not pin a binary's cdhash or narrow helper matches, so its children stay in the OS route.
    static func scan(policy: PolicyEngine, hostBundleID: String, extraPaths: [String] = [], includeDefaultRoots: Bool = true) -> CatalogResult {
        let fm = FileManager.default, home = fm.homeDirectoryForCurrentUser
        let defaults = ["/Applications", "/System/Applications", "/System/Library/CoreServices", "/usr/bin", "/usr/local/bin", "/opt/homebrew/bin",
                     "/opt/homebrew/Cellar", "/Library/Frameworks/Python.framework", "/Library/Application Support/Claude",
                     "/Library/Developer/CommandLineTools/usr/bin", "/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework",
                     "/opt/anaconda3", "/opt/miniconda3"]
            .map { URL(fileURLWithPath: $0) } +
            ["Applications", ".local/bin", ".bun/bin", ".pyenv/versions", ".nvm/versions/node", ".volta/tools/image/node",
             ".local/share/uv/python", ".local/share/mise/installs", ".asdf/installs", "miniconda3", "anaconda3", "miniforge3",
             ".claude", "Library/Application Support/Claude"].map { home.appendingPathComponent($0) }
        var roots = (includeDefaultRoots ? defaults : []) + extraPaths.map { URL(fileURLWithPath: $0) }
        if includeDefaultRoots {
            for directory in [URL(fileURLWithPath: "/Applications"), home.appendingPathComponent("Applications")] {
                for app in (try? fm.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)) ?? []
                    where app.pathExtension == "app" && app.lastPathComponent.lowercased().hasPrefix("xcode") {
                    roots.append(app.appendingPathComponent("Contents/Developer/usr/bin"))
                    roots.append(app.appendingPathComponent("Contents/Developer/Library/Frameworks/Python3.framework"))
                }
            }
        }
        var result = CatalogResult(), seen = Set<String>(), ids = Set<String>(), hostIDs = Set<String>(), examined = 0
        func inspect(_ original: URL, toolHost: Bool = false) {
            let url = original.resolvingSymlinksInPath()
            let identity: [String: Any] = ["resolved": true, "path": original.path]
            let protected = policy.classify(identity) == "protected"
            let isApp = original.pathExtension.lowercased() == "app"
            guard protected || isApp || toolHost, seen.insert(url.path).inserted else { return }
            if !isApp {
                guard fm.isExecutableFile(atPath: url.path),
                      let handle = try? FileHandle(forReadingFrom: url) else { return }
                let magic = (try? handle.read(upToCount: 4)) ?? Data(); try? handle.close()
                let signatures = [Data([0xcf,0xfa,0xed,0xfe]), Data([0xce,0xfa,0xed,0xfe]),
                                  Data([0xca,0xfe,0xba,0xbe]), Data([0xca,0xfe,0xba,0xbf]), Data([0xbe,0xba,0xfe,0xca])]
                // Shell scripts are covered by their responsible app/runtime rule, not a fake signature.
                guard signatures.contains(magic) else { return }
            }
            do {
                let code = try CodeIdentity.read(url)
                guard code.identifier != hostBundleID, code.identifier != hostBundleID + ".Proxy" else { return }
                _ = try PerAppProfile.identifierRequirement(code.identifier)
                let target = ProfileTarget(signingIdentifier: code.identifier, sourcePath: original.path)
                let signedTarget = policy.classify(["resolved": true, "path": original.path, "signingIdentifier": code.identifier]) == "protected"
                if protected || signedTarget {
                    if ids.insert(code.identifier).inserted { result.targets.append(target) }
                } else if hostIDs.insert(code.identifier).inserted { result.toolHosts.append(target) }
            } catch { if protected { result.unresolved.append(original.path) } }
        }
        if includeDefaultRoots {
            for path in ["/sbin/launchd", "/bin/zsh", "/bin/bash", "/bin/sh", "/usr/bin/env", "/usr/bin/login"] {
                inspect(URL(fileURLWithPath: path), toolHost: true)
            }
        }
        for path in extraPaths where !fm.fileExists(atPath: path) { result.unresolved.append(path) }
        for root in roots where fm.fileExists(atPath: root.path) {
            var directory: ObjCBool = false
            if fm.fileExists(atPath: root.path, isDirectory: &directory), !directory.boolValue { inspect(root); continue }
            if root.pathExtension.lowercased() == "app" { inspect(root) }
            guard let enumerator = fm.enumerator(at: root, includingPropertiesForKeys: [.isRegularFileKey, .isDirectoryKey], options: [], errorHandler: { url, _ in
                result.unresolved.append(url.path); return true
            }) else { result.unresolved.append(root.path); continue }
            for case let url as URL in enumerator {
                examined += 1
                if examined > 100_000 { result.truncated = true; break }
                let values = try? url.resourceValues(forKeys: [.isRegularFileKey, .isDirectoryKey])
                if values?.isDirectory == true, url.pathExtension.lowercased() == "app" {
                    inspect(url)
                    if policy.classify(["resolved": true, "path": url.path]) != "protected" { enumerator.skipDescendants() }
                } else if values?.isRegularFile == true || (try? url.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) == true { inspect(url) }
            }
            if result.truncated { break }
        }
        result.targets.sort { $0.signingIdentifier < $1.signingIdentifier }
        result.toolHosts = result.toolHosts.filter { !ids.contains($0.signingIdentifier) }.sorted { $0.signingIdentifier < $1.signingIdentifier }
        return result
    }
}
