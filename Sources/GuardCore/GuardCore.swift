import Foundation
import JavaScriptCore

public struct GuardConfiguration: Codable {
    public var version = 2
    public var routingMode = "per-app"
    public var dnsServerIPv4 = "1.1.1.1"
    public var interfaceName: String
    public var expectedPublicIP: String
    public var leaseSeconds = 15
    public var probeSeconds = 5
    public var countryMaxAgeSeconds = 300
    public init(interfaceName: String, expectedPublicIP: String) {
        self.interfaceName = interfaceName
        self.expectedPublicIP = expectedPublicIP
    }
    public var dictionary: [String: Any] {
        (try? JSONSerialization.jsonObject(with: JSONEncoder().encode(self))) as? [String: Any] ?? [:]
    }
}

/// One lock owns the context; neither the policy nor its inputs may perform IO.
public final class PolicyEngine {
    private let lock = NSLock()
    private let context: JSContext
    public init() throws {
        guard let context = JSContext() else { throw GuardError.message("JavaScriptCore unavailable") }
        #if SWIFT_PACKAGE
        let bundle = Bundle.module
        #else
        let bundle = Bundle.main
        #endif
        guard let url = bundle.url(forResource: "guard-policy", withExtension: "js") else {
            throw GuardError.message("Production policy resource missing")
        }
        self.context = context
        context.evaluateScript(try String(contentsOf: url, encoding: .utf8))
        guard context.exception == nil, context.objectForKeyedSubscript("GuardPolicy")?.isObject == true else {
            throw GuardError.message("Production policy failed to load")
        }
    }
    public func call(_ function: String, _ arguments: [Any]) -> [String: Any] {
        lock.lock(); defer { lock.unlock() }
        context.exception = nil
        let result = context.objectForKeyedSubscript("GuardPolicy")?
            .invokeMethod(function, withArguments: arguments)?.toDictionary() as? [String: Any]
        guard context.exception == nil, let result else {
            return ["allowed": false, "route": "deny", "reason": "policy_failure", "valid": false]
        }
        return result
    }
    public func classify(_ identity: [String: Any]) -> String {
        lock.lock(); defer { lock.unlock() }
        context.exception = nil
        let value = context.objectForKeyedSubscript("GuardPolicy")?
            .invokeMethod("classifyIdentity", withArguments: [identity])?.toString()
        return context.exception == nil ? (value ?? "unknown") : "unknown"
    }
}

public enum GuardError: Error, LocalizedError {
    case message(String)
    public var errorDescription: String? { if case .message(let value) = self { return value }; return nil }
}
