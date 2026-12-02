import Foundation

public struct ProfileTarget: Codable {
    public let signingIdentifier: String
    public let sourcePath: String
    public init(signingIdentifier: String, sourcePath: String) {
        self.signingIdentifier = signingIdentifier; self.sourcePath = sourcePath
    }
}

/// Apple-supported persistent per-app routing, installed by the administrator in System Settings.
/// Direct targets include all helpers; additional launcher rules restrict only listed tools.
/// There are no domain exclusions or Disconnect rules. The OS owns the route, not a timer.
public enum PerAppProfile {
    public static func identifierRequirement(_ identifier: String) throws -> String {
        guard !identifier.isEmpty, identifier.utf8.count <= 512,
              !identifier.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) else {
            throw GuardError.message("Invalid signing identifier")
        }
        return "identifier \"" + identifier.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
    }
    public static func build(configuration: GuardConfiguration, targets: [ProfileTarget], toolHosts: [ProfileTarget] = [], hostBundleID: String,
                             providerRequirement: String, vpnUUID: UUID) throws -> Data {
        guard !targets.isEmpty, !providerRequirement.isEmpty,
              try PolicyEngine().call("validateConfiguration", [configuration.dictionary])["valid"] as? Bool == true else {
            throw GuardError.message("Cannot create an empty or invalid protection profile")
        }
        let providerID = hostBundleID + ".Proxy"
        let identifiers = Set(targets.map(\.signingIdentifier)).sorted()
        guard !identifiers.contains(hostBundleID), !identifiers.contains(providerID) else { throw GuardError.message("Provider recursion in app rules") }
        var mappings = try identifiers.map { identifier -> [String: Any] in
            ["Identifier": identifier, "SigningIdentifier": identifier,
             "DesignatedRequirement": try identifierRequirement(identifier), "VPNUUID": vpnUUID.uuidString]
        }
        let tools = try identifiers.map { ["SigningIdentifier": $0, "DesignatedRequirement": try identifierRequirement($0)] }
        for host in Set(toolHosts.map(\.signingIdentifier)).sorted() where !identifiers.contains(host) && host != hostBundleID && host != providerID {
            mappings.append(["Identifier": host, "SigningIdentifier": host,
                "DesignatedRequirement": try identifierRequirement(host), "VPNUUID": vpnUUID.uuidString, "MatchTools": tools])
        }
        func payload(_ type: String, _ suffix: String) -> [String: Any] {
            ["PayloadType": type, "PayloadVersion": 1, "PayloadUUID": UUID().uuidString,
             "PayloadIdentifier": hostBundleID + "." + suffix, "PayloadDisplayName": "ClaudeNetworkGuard"]
        }
        var vpn = payload("com.apple.vpn.managed.applayer", "vpn")
        vpn.merge(["VPNType": "VPN", "VPNSubType": hostBundleID, "VPNUUID": vpnUUID.uuidString,
            "UserDefinedName": "ClaudeNetworkGuard", "OnDemandMatchAppEnabled": true,
            "VPN": ["RemoteAddress": "127.0.0.1", "ProviderType": "app-proxy",
                    "ProviderBundleIdentifier": providerID, "ProviderDesignatedRequirement": providerRequirement,
                    "DisconnectOnIdle": 0, "OnDemandEnabled": 1,
                    "OnDemandRules": [["Action": "Connect"]]],
            "VendorConfig": ["configuration": String(decoding: try JSONEncoder().encode(configuration), as: UTF8.self),
                             "routingMode": "per-app", "developmentOptIn": true]]) { _, new in new }
        var mapping = payload("com.apple.vpn.managed.appmapping", "mapping")
        mapping["AppLayerVPNMapping"] = mappings
        var profile = payload("Configuration", "profile")
        profile["PayloadScope"] = "System"
        profile["PayloadDescription"] = "Обязательный путь через ClaudeNetworkGuard для выбранных программ. Без подключённого расширения их сеть запрещена."
        profile["PayloadContent"] = [vpn, mapping]
        return try PropertyListSerialization.data(fromPropertyList: profile, format: .xml, options: 0)
    }
}
