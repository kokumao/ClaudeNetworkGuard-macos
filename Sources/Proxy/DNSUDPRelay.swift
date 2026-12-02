import Foundation
import Network
import NetworkExtension

/// Only claimed DNS datagrams are forwarded, and only to a numeric resolver on the VPN.
final class DNSUDPRelay: GuardRelay {
    let id = UUID()
    private let flow: NEAppProxyUDPFlow
    private let interface: NWInterface
    private let server: String
    private let queue: DispatchQueue
    private let permitted: () -> Bool
    private let ended: (UUID) -> Void
    private var closed = false
    private var pending: [UUID: NWConnection] = [:]
    private var deadlines: [UUID: DispatchWorkItem] = [:]
    init(flow: NEAppProxyUDPFlow, interface: NWInterface, server: String, queue: DispatchQueue,
         permitted: @escaping () -> Bool, ended: @escaping (UUID) -> Void) {
        self.flow = flow; self.interface = interface; self.server = server; self.queue = queue
        self.permitted = permitted; self.ended = ended
    }
    func start() {
        guard !closed, permitted(), IPv4Address(server) != nil else { cancel(); return }
        flow.open(withLocalEndpoint: nil) { [weak self] error in
            guard let self else { return }
            self.queue.async { if error != nil || !self.permitted() { self.cancel() } else { self.read() } }
        }
    }
    func cancel() {
        guard !closed else { return }; closed = true
        deadlines.values.forEach { $0.cancel() }; deadlines.removeAll()
        pending.values.forEach { $0.stateUpdateHandler = nil; $0.cancel() }; pending.removeAll()
        let error = GuardError.message("VPN DNS unavailable")
        flow.closeReadWithError(error); flow.closeWriteWithError(error); ended(id)
    }
    private func read() {
        guard !closed, permitted() else { cancel(); return }
        flow.readDatagrams { [weak self] datagrams, endpoints, error in
            guard let self else { return }
            self.queue.async {
                guard !self.closed, self.permitted(), error == nil,
                      let datagrams, let endpoints, datagrams.count == endpoints.count,
                      !datagrams.isEmpty, datagrams.count + self.pending.count <= 128 else { self.cancel(); return }
                for (data, endpoint) in zip(datagrams, endpoints) {
                    guard let endpoint = endpoint as? NWHostEndpoint, endpoint.port == "53",
                          (12...DNSWire.maxMessage).contains(data.count), data[2] & 0x80 == 0 else { self.cancel(); return }
                    self.forward(data, source: endpoint)
                }
                self.read()
            }
        }
    }
    private func forward(_ data: Data, source: NWHostEndpoint) {
        guard permitted() else { cancel(); return }
        let key = UUID(), parameters = NWParameters.udp
        parameters.requiredInterface = interface
        let connection = NWConnection(host: Network.NWEndpoint.Host(server), port: 53, using: parameters)
        pending[key] = connection
        let timeout = DispatchWorkItem { [weak self] in self?.finish(key) }
        deadlines[key] = timeout; queue.asyncAfter(deadline: .now() + 4, execute: timeout)
        connection.stateUpdateHandler = { [weak self] state in
            guard let self, !self.closed, self.pending[key] != nil else { return }
            switch state {
            case .ready:
                guard self.permitted() else { self.cancel(); return }
                connection.send(content: data, completion: .contentProcessed { [weak self] error in
                    guard let self else { return }
                    if error != nil { self.finish(key); return }
                    connection.receiveMessage { [weak self] response, _, _, error in
                        guard let self, !self.closed, self.pending[key] != nil else { return }
                        guard self.permitted(), error == nil, let response,
                              (12...DNSWire.maxMessage).contains(response.count),
                              response[0] == data[0], response[1] == data[1], response[2] & 0x80 != 0 else {
                            self.finish(key); return
                        }
                        self.flow.writeDatagrams([response], sentBy: [source]) { [weak self] error in
                            guard let self else { return }
                            self.queue.async { if error != nil { self.cancel() } else { self.finish(key) } }
                        }
                    }
                })
            case .failed, .cancelled: self.finish(key)
            default: break
            }
        }
        connection.start(queue: queue)
    }
    private func finish(_ key: UUID) {
        deadlines.removeValue(forKey: key)?.cancel()
        let connection = pending.removeValue(forKey: key)
        connection?.stateUpdateHandler = nil; connection?.cancel()
    }
}
