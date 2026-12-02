import XCTest
@testable import GuardCore

final class CoreTests: XCTestCase {
    func testRealJavaScriptCoreBridge() throws {
        let engine = try PolicyEngine()
        let config = GuardConfiguration(interfaceName: "utun7", expectedPublicIP: "8.8.8.8")
        XCTAssertEqual(engine.call("validateConfiguration", [config.dictionary])["valid"] as? Bool, true)
        let identity: [String: Any] = ["resolved": true, "path": "/opt/homebrew/bin/node"]
        XCTAssertEqual(engine.classify(identity), "protected")
        let state: [String: Any] = ["interfaceUp": true, "interfaceName": "utun7", "interfaceIndex": 17,
            "proofInterfaceName": "utun7", "proofInterfaceIndex": 17, "verifiedAt": 100,
            "countryVerifiedAt": 100, "publicIP": "8.8.8.8", "countryIP": "8.8.8.8", "country": "IE"]
        let args: [Any] = [config.dictionary, state, 101, ["transport": "tcp", "host": "example.com", "port": 443]]
        XCTAssertEqual(engine.call("decideMappedFlow", args)["route"] as? String, "vpn")
        var expired = args; expired[2] = 115
        XCTAssertEqual(engine.call("decideMappedFlow", expired)["route"] as? String, "deny")
        var russian = state; russian["country"] = "RU"
        XCTAssertEqual(engine.call("health", [config.dictionary, russian, 101])["allowed"] as? Bool, false)
    }
    func testPolicyFailureIsDeny() throws {
        XCTAssertEqual(try PolicyEngine().call("missingFunction", [])["route"] as? String, "deny")
    }
    func testBoundedHTTP() throws {
        let json = "{\"ip\":\"8.8.8.8\"}"
        let bytes = Data("HTTP/1.1 200 OK\r\nContent-Length: \(json.utf8.count)\r\n\r\n\(json)".utf8)
        XCTAssertEqual(try HTTPResponse.body(bytes), Data(json.utf8))
        let chunked = Data("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntest\r\n0\r\n\r\n".utf8)
        XCTAssertEqual(try HTTPResponse.body(chunked), Data("test".utf8))
    }
    func testRejectsUntrustedHTTPShapes() {
        for value in ["HTTP/1.1 301 Moved\r\n\r\n{}", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n{}",
                      "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
                      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n0\r\n\r\n",
                      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nno\r\n0\r\n\r\n",
                      "HTTP/1.1 200 OK\r\n\r\n" + String(repeating: "a", count: HTTPResponse.limit)] {
            XCTAssertThrowsError(try HTTPResponse.body(Data(value.utf8)))
        }
    }
}
