import Foundation
import NetworkExtension
import Security

enum FlowIdentity {
    static func resolve(_ flow: NEAppProxyFlow) -> [String: Any] {
        // The audit token identifies this process instance. Never fall back to a recycled PID.
        guard let token = flow.metaData.sourceAppAuditToken, token.count == 32 else {
            return ["resolved": false]
        }
        let attributes = [kSecGuestAttributeAudit as String: token] as CFDictionary
        var code: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess,
              let code else { return ["resolved": false] }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode else {
            return ["resolved": false]
        }
        var information: CFDictionary?
        var url: CFURL?
        _ = SecCodeCopySigningInformation(staticCode, [], &information)
        let fields = information as? [String: Any]
        let executable = fields?[kSecCodeInfoMainExecutable as String] as? URL
        if executable == nil { _ = SecCodeCopyPath(staticCode, [], &url) }
        let location: URL
        if let executable { location = executable }
        else if let url { location = url as URL }
        else { return ["resolved": false] }
        return ["resolved": true, "path": location.resolvingSymlinksInPath().path,
                "signingIdentifier": flow.metaData.sourceAppSigningIdentifier]
    }
}
