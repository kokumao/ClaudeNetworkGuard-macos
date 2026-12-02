// Test-only host executable. It never creates a VPN profile or starts a provider.
import AppKit
import Foundation
import SystemExtensions

final class ActivationProbe: NSObject, OSSystemExtensionRequestDelegate {
    private let action: String
    private let report: URL
    private var finished = false
    private var events: [[String: String]] = []

    init(action: String, report: URL) {
        self.action = action
        self.report = report
    }

    private func finish(_ outcome: String, code: Int32, error: NSError? = nil) {
        guard !finished else { return }
        finished = true
        var result: [String: Any] = [
            "action": action, "outcome": outcome, "events": events,
            "hostBundleID": Bundle.main.bundleIdentifier ?? "missing",
            "networkProtectionTested": false,
            "timestamp": ISO8601DateFormatter().string(from: Date())
        ]
        if let error {
            result["errorDomain"] = error.domain
            result["errorCode"] = error.code
            result["errorDescription"] = error.localizedDescription
        }
        do {
            let data = try JSONSerialization.data(withJSONObject: result, options: [.prettyPrinted, .sortedKeys])
            try data.write(to: report, options: .atomic)
            print(String(decoding: data, as: UTF8.self))
        } catch { fputs("Cannot write activation evidence: \(error)\n", stderr) }
        exit(code)
    }

    func run() {
        guard let host = Bundle.main.bundleIdentifier, host == "org.example.ClaudeNetworkGuard" else {
            finish("invalid_test_host", code: 20); return
        }
        _ = NSApplication.shared
        NSApplication.shared.setActivationPolicy(.prohibited)
        let identifier = host + ".Proxy"
        let request = action == "activate"
            ? OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: identifier, queue: .main)
            : OSSystemExtensionRequest.deactivationRequest(forExtensionWithIdentifier: identifier, queue: .main)
        request.delegate = self
        Timer.scheduledTimer(withTimeInterval: 40, repeats: false) { [weak self] _ in
            self?.finish("timed_out", code: 12)
        }
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        events.append(["event": "needs_user_approval"])
        finish("needs_user_approval", code: 10)
    }

    func request(_ request: OSSystemExtensionRequest,
                 actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        // A fresh hosted runner should not have a previous installation of this test.
        events.append(["event": "unexpected_existing_extension"])
        return .cancel
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        switch result {
        case .completed: finish("completed", code: 0)
        case .willCompleteAfterReboot: finish("requires_reboot", code: 13)
        @unknown default: finish("unknown_result", code: 14)
        }
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        finish("rejected", code: 11, error: error as NSError)
    }
}

@main
struct ProbeMain {
    static func main() {
        let arguments = CommandLine.arguments
        guard arguments.count == 3, ["activate", "deactivate"].contains(arguments[1]) else {
            fputs("usage: test-host activate|deactivate report.json\n", stderr)
            exit(20)
        }
        let probe = ActivationProbe(action: arguments[1], report: URL(fileURLWithPath: arguments[2]))
        probe.run()
        withExtendedLifetime(probe) { RunLoop.main.run() }
    }
}
