import Foundation
import XCTest
@testable import GuardCore

final class DNSAndProfileTests: XCTestCase {
    private func answer(_ query: Data, type: UInt16 = 1, bytes: [UInt8] = [8,8,8,8]) -> Data {
        var result = query
        result[2] = 0x81; result[3] = 0x80; result[6] = 0; result[7] = 1
        result.append(contentsOf: [0xc0,0x0c, UInt8(type >> 8),UInt8(type & 255),0,1,0,0,0,30, UInt8(bytes.count >> 8),UInt8(bytes.count & 255)])
        result.append(contentsOf: bytes); return result
    }
    func testDNSQueryAndIPv4Response() throws {
        let query = try DNSWire.query("Example.COM.", id: 0x1234)
        XCTAssertEqual(Array(query.prefix(6)), [0x12,0x34,1,0,0,1])
        XCTAssertEqual(try DNSWire.addresses(answer(query), matching: query), ["8.8.8.8"])
        let frame = try DNSWire.framed(query)
        XCTAssertEqual(Int(frame[0]) << 8 | Int(frame[1]), query.count)
        XCTAssertEqual(Data(frame.dropFirst(2)), query)
    }
    func testDNSIPv6Response() throws {
        let query = try DNSWire.query("example.com", id: 8, type: 28)
        let bytes: [UInt8] = [0x20,1,0x48,0x60,0x48,0x60,0,0,0,0,0,0,0,0,0x88,0x88]
        XCTAssertEqual(try DNSWire.addresses(answer(query, type: 28, bytes: bytes), matching: query), ["2001:4860:4860:0:0:0:0:8888"])
    }
    func testDNSRejectsPoisonedHeaderOrQuestion() throws {
        let query = try DNSWire.query("example.com", id: 9)
        for (index, value) in [(0,UInt8(10)), (2,UInt8(0x83)), (3,UInt8(0x83)), (5,UInt8(2)), (14,UInt8(122))] {
            var response = answer(query); response[index] = value
            XCTAssertThrowsError(try DNSWire.addresses(response, matching: query))
        }
    }
    func testDNSRejectsTruncationAndTrailingBytes() throws {
        let query = try DNSWire.query("example.com", id: 10), response = answer(query)
        for cut in [0,1,11,query.count, response.count - 1] {
            XCTAssertThrowsError(try DNSWire.addresses(Data(response.prefix(cut)), matching: query))
        }
        XCTAssertThrowsError(try DNSWire.addresses(response + Data([0]), matching: query))
        XCTAssertThrowsError(try DNSWire.framed(Data(repeating: 0, count: DNSWire.maxMessage + 1)))
    }
    func testDNSRejectsCompressionCyclesAndInvalidPointers() throws {
        let query = try DNSWire.query("example.com", id: 11)
        var cycle = answer(query)
        cycle[query.count] = 0xc0; cycle[query.count + 1] = UInt8(query.count)
        XCTAssertThrowsError(try DNSWire.addresses(cycle, matching: query))
        cycle[query.count] = 0xff; cycle[query.count + 1] = 0xff
        XCTAssertThrowsError(try DNSWire.addresses(cycle, matching: query))
    }
    func testDNSRejectsInvalidNames() {
        for name in ["", ".", "a..b", "evil\r\nHost:x", "a/b", String(repeating: "a", count: 64) + ".com", String(repeating: "a.", count: 128)] {
            XCTAssertThrowsError(try DNSWire.query(name, id: 12))
        }
    }
    func testDNSNoAnswersNeverInventsAnAddress() throws {
        let query = try DNSWire.query("example.com", id: 13)
        var response = query; response[2] = 0x81; response[3] = 0x80
        XCTAssertEqual(try DNSWire.addresses(response, matching: query), [])
    }
    private let targets = [ProfileTarget(signingIdentifier: "com.anthropic.claude", sourcePath: "/Applications/Claude.app"),
                           ProfileTarget(signingIdentifier: "node", sourcePath: "/opt/homebrew/bin/node")]
    private func profile(_ targets: [ProfileTarget]? = nil, hosts: [ProfileTarget] = []) throws -> [String: Any] {
        let config = GuardConfiguration(interfaceName: "utun7", expectedPublicIP: "8.8.8.8")
        let data = try PerAppProfile.build(configuration: config, targets: targets ?? self.targets, toolHosts: hosts,
            hostBundleID: "org.example.ClaudeNetworkGuard", providerRequirement: "identifier \"org.example.ClaudeNetworkGuard.Proxy\"",
            vpnUUID: UUID(uuidString: "6F91FD67-E917-4418-9E16-A6A54D4C7290")!)
        return try XCTUnwrap(try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])
    }
    func testPersistentProfileAndNoDisconnectBypass() throws {
        let value = try profile(), payloads = try XCTUnwrap(value["PayloadContent"] as? [[String: Any]])
        XCTAssertEqual(value["PayloadScope"] as? String, "System")
        XCTAssertEqual(payloads.count, 2)
        let vpn = payloads[0], settings = try XCTUnwrap(vpn["VPN"] as? [String: Any])
        XCTAssertEqual(vpn["PayloadType"] as? String, "com.apple.vpn.managed.applayer")
        XCTAssertEqual(vpn["OnDemandMatchAppEnabled"] as? Bool, true)
        XCTAssertEqual(settings["OnDemandEnabled"] as? Int, 1)
        XCTAssertEqual(settings["OnDemandRules"] as? [[String: String]], [["Action":"Connect"]])
        XCTAssertEqual(settings["ProviderType"] as? String, "app-proxy")
        XCTAssertNotNil(settings["ProviderDesignatedRequirement"])
        XCTAssertNil(vpn["ExcludedDomains"])
        XCTAssertNil(settings["IncludeAllNetworks"]) // Do not turn this into a whole-Mac VPN.
        let mappings = try XCTUnwrap(payloads[1]["AppLayerVPNMapping"] as? [[String: Any]])
        XCTAssertEqual(mappings.count, 2)
        for rule in mappings {
            XCTAssertEqual(rule["VPNUUID"] as? String, vpn["VPNUUID"] as? String)
            XCTAssertNil(rule["MatchTools"]); XCTAssertNil(rule["Path"])
            XCTAssertNil(rule["Domains"])
            XCTAssertEqual(rule["DesignatedRequirement"] as? String,
                           try PerAppProfile.identifierRequirement(try XCTUnwrap(rule["SigningIdentifier"] as? String)))
        }
    }
    func testResponsibleAppsOnlyMatchProtectedTools() throws {
        let value = try profile(hosts: [ProfileTarget(signingIdentifier: "com.apple.Terminal", sourcePath: "/System/Applications/Utilities/Terminal.app")])
        let payloads = try XCTUnwrap(value["PayloadContent"] as? [[String: Any]])
        let rules = try XCTUnwrap(payloads[1]["AppLayerVPNMapping"] as? [[String: Any]])
        let terminal = try XCTUnwrap(rules.first { $0["SigningIdentifier"] as? String == "com.apple.Terminal" })
        let tools = try XCTUnwrap(terminal["MatchTools"] as? [[String: String]])
        XCTAssertEqual(Set(tools.compactMap { $0["SigningIdentifier"] }), Set(targets.map(\.signingIdentifier)))
    }
    func testProfileDeduplicatesStableIdentities() throws {
        let value = try profile(targets + [ProfileTarget(signingIdentifier: "node", sourcePath: "/other/version/node")])
        let payloads = try XCTUnwrap(value["PayloadContent"] as? [[String: Any]])
        XCTAssertEqual((payloads[1]["AppLayerVPNMapping"] as? [[String: Any]])?.count, 2)
    }
    func testEmptyAndSelfReferencingProfilesRejected() throws {
        XCTAssertThrowsError(try profile([]))
        XCTAssertThrowsError(try profile([ProfileTarget(signingIdentifier: "org.example.ClaudeNetworkGuard.Proxy", sourcePath: "/tmp/provider")]))
        XCTAssertThrowsError(try PerAppProfile.identifierRequirement("node\nidentifier other"))
    }
    func testSigningRequirementEscapesQuotesAndBackslashes() throws {
        XCTAssertEqual(try PerAppProfile.identifierRequirement("a\"b\\c"), "identifier \"a\\\"b\\\\c\"")
    }
    func testCatalogReadsSignedExecutableAndResolvesAliases() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let link = directory.appendingPathComponent("node")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: URL(fileURLWithPath: "/usr/bin/true"))
        let result = AppCatalog.scan(policy: try PolicyEngine(), hostBundleID: "org.example.ClaudeNetworkGuard", extraPaths: [link.path], includeDefaultRoots: false)
        XCTAssertFalse(result.targets.isEmpty); XCTAssertTrue(result.unresolved.isEmpty)
        XCTAssertFalse(result.truncated)
    }
    func testCatalogDoesNotSilentlyIgnoreUnsignedRuntime() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("bun")
        try Data([0xcf,0xfa,0xed,0xfe,0,0,0,0]).write(to: file)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: file.path)
        let result = AppCatalog.scan(policy: try PolicyEngine(), hostBundleID: "org.example.ClaudeNetworkGuard", extraPaths: [file.path], includeDefaultRoots: false)
        XCTAssertTrue(result.targets.isEmpty); XCTAssertEqual(result.unresolved, [file.path])
    }
    func testCatalogDoesNotLoseProtectedAliasAfterUnrelatedPath() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let link = directory.appendingPathComponent("node")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: URL(fileURLWithPath: "/usr/bin/true"))
        let result = AppCatalog.scan(policy: try PolicyEngine(), hostBundleID: "org.example.ClaudeNetworkGuard",
            extraPaths: ["/usr/bin/true", link.path], includeDefaultRoots: false)
        XCTAssertEqual(result.targets.count, 1)
        XCTAssertTrue(result.unresolved.isEmpty)
    }
    func testCatalogRejectsMissingExplicitPath() throws {
        let missing = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString).path
        let result = AppCatalog.scan(policy: try PolicyEngine(), hostBundleID: "org.example.ClaudeNetworkGuard",
            extraPaths: [missing], includeDefaultRoots: false)
        XCTAssertEqual(result.unresolved, [missing])
        XCTAssertTrue(result.targets.isEmpty)
    }
}
