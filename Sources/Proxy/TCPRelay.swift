import Foundation
import Network
import NetworkExtension

/// Opaque byte relay: no TLS interception. Every outgoing connection requires the selected utun.
final class TCPRelay: GuardRelay {
    let id = UUID()
    private let flow: NEAppProxyTCPFlow
    private var connection: NWConnection?
    private var resolver: BoundDNSClient?
    private let host: String
    private let port: Network.NWEndpoint.Port
    private let interface: NWInterface?
    private let dnsServer: String
    private let queue: DispatchQueue
    private let permitted: () -> Bool
    private let ended: (UUID) -> Void
    private var closed = false
    private var appEOF = false
    private var remoteEOF = false
    private var deadline: DispatchWorkItem?
    init(flow: NEAppProxyTCPFlow, host: String, port: Network.NWEndpoint.Port,
         interface: NWInterface?, dnsServer: String, queue: DispatchQueue,
         permitted: @escaping () -> Bool, ended: @escaping (UUID) -> Void) {
        self.flow = flow; self.queue = queue; self.permitted = permitted; self.ended = ended
        self.host = host; self.port = port; self.interface = interface; self.dnsServer = dnsServer
    }
    func start() {
        guard !closed else { return }
        let timeout = DispatchWorkItem { [weak self] in self?.cancel() }
        deadline = timeout
        queue.asyncAfter(deadline: .now() + 10, execute: timeout)
        if IPv4Address(host) != nil || IPv6Address(host) != nil { connect(host); return }
        guard let interface else { cancel(); return }
        let resolver = BoundDNSClient(queue: queue, server: dnsServer); self.resolver = resolver
        resolver.resolve(host, on: interface) { [weak self] response in
            guard let self, !self.closed, self.permitted() else { self?.cancel(); return }
            if case .success(let addresses) = response, let address = addresses.first { self.connect(address) }
            else { self.cancel() }
        }
    }
    private func connect(_ address: String) {
        guard !closed, permitted(), IPv4Address(address) != nil || IPv6Address(address) != nil else { cancel(); return }
        let parameters = NWParameters.tcp
        if let interface { parameters.requiredInterface = interface }
        let connection = NWConnection(host: Network.NWEndpoint.Host(address), port: port, using: parameters)
        self.connection = connection
        connection.stateUpdateHandler = { [weak self] state in
            guard let self, !self.closed else { return }
            switch state {
            case .ready:
                self.deadline?.cancel(); self.deadline = nil
                guard self.permitted() else { self.cancel(); return }
                self.flow.open(withLocalEndpoint: nil) { [weak self] error in
                    guard let self else { return }
                    self.queue.async {
                        if error != nil || !self.permitted() { self.cancel(); return }
                        self.readApp(); self.readRemote()
                    }
                }
            case .failed, .cancelled: self.cancel()
            default: break
            }
        }
        connection.start(queue: queue)
    }
    func cancel() {
        close(GuardError.message("ClaudeNetworkGuard closed the connection"))
    }
    private func close(_ error: Error?) {
        guard !closed else { return }; closed = true
        deadline?.cancel(); resolver?.cancel(); resolver = nil
        connection?.stateUpdateHandler = nil; connection?.cancel(); connection = nil
        flow.closeReadWithError(error); flow.closeWriteWithError(error)
        ended(id)
    }
    private func readApp() {
        guard !closed, permitted(), let connection else { cancel(); return }
        flow.readData { [weak self] data, error in
            guard let self else { return }
            self.queue.async {
                guard !self.closed, self.permitted(), error == nil else { self.cancel(); return }
                // A zero-length read is EOF; Objective-C may also represent it as nil.
                let data = data ?? Data()
                let eof = data.isEmpty
                connection.send(content: eof ? nil : data, contentContext: eof ? .finalMessage : .defaultMessage,
                                     isComplete: true, completion: .contentProcessed { [weak self] error in
                    guard let self else { return }
                    if error != nil { self.cancel() }
                    else if eof { self.appEOF = true; self.finishIfComplete() }
                    else { self.readApp() }
                })
            }
        }
    }
    private func readRemote() {
        guard !closed, permitted(), let connection else { cancel(); return }
        connection.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { [weak self] data, _, complete, error in
            guard let self, !self.closed else { return }
            guard self.permitted(), error == nil else { self.cancel(); return }
            let continuation = {
                if complete {
                    self.remoteEOF = true; self.flow.closeWriteWithError(nil); self.finishIfComplete()
                } else { self.readRemote() }
            }
            if let data, !data.isEmpty {
                self.flow.write(data) { [weak self] error in
                    guard let self else { return }
                    self.queue.async {
                        if error != nil || !self.permitted() { self.cancel() } else { continuation() }
                    }
                }
            } else { continuation() }
        }
    }
    private func finishIfComplete() { if appEOF && remoteEOF { close(nil) } }
}
