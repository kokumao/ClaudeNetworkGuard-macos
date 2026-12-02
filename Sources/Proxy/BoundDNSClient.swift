import Foundation
import Network

/// No getaddrinfo/URLSession/NWConnection(hostname): bootstrap DNS is numeric and VPN-bound.
final class BoundDNSClient {
    private let queue: DispatchQueue
    private let server: String
    private var connection: NWConnection?
    private var deadline: DispatchWorkItem?
    private var completion: ((Result<[String], Error>) -> Void)?
    private var query = Data(), received = Data()
    private var hostname = ""
    private var interface: NWInterface?
    private var allowIPv6 = true
    private var queryType: UInt16 = 1
    init(queue: DispatchQueue, server: String) { self.queue = queue; self.server = server }
    func resolve(_ hostname: String, on interface: NWInterface, allowIPv6: Bool = true,
                 completion: @escaping (Result<[String], Error>) -> Void) {
        guard self.completion == nil else { completion(.failure(GuardError.message("DNS client busy"))); return }
        self.hostname = hostname; self.interface = interface; self.allowIPv6 = allowIPv6
        self.completion = completion
        begin(type: 1)
    }
    func cancel() { finish(.failure(GuardError.message("DNS cancelled"))) }
    private func begin(type: UInt16) {
        guard let interface, completion != nil, IPv4Address(server) != nil else {
            finish(.failure(GuardError.message("Numeric VPN DNS server required"))); return
        }
        do { query = try DNSWire.query(hostname, id: UInt16.random(in: 0...UInt16.max), type: type) }
        catch { finish(.failure(error)); return }
        queryType = type; received = Data()
        let parameters = NWParameters.tcp; parameters.requiredInterface = interface
        let connection = NWConnection(host: Network.NWEndpoint.Host(server), port: 53, using: parameters)
        self.connection = connection
        let timeout = DispatchWorkItem { [weak self] in self?.finish(.failure(GuardError.message("VPN DNS timeout"))) }
        deadline = timeout; queue.asyncAfter(deadline: .now() + 4, execute: timeout)
        connection.stateUpdateHandler = { [weak self] state in
            guard let self, self.completion != nil else { return }
            switch state {
            case .ready:
                do {
                    connection.send(content: try DNSWire.framed(self.query), completion: .contentProcessed { [weak self] error in
                        if let error { self?.finish(.failure(error)) } else { self?.read() }
                    })
                } catch { self.finish(.failure(error)) }
            case .failed(let error): self.finish(.failure(error))
            default: break
            }
        }
        connection.start(queue: queue)
    }
    private func read() {
        connection?.receive(minimumIncompleteLength: 1, maximumLength: 8192) { [weak self] data, _, complete, error in
            guard let self, self.completion != nil else { return }
            if let data { self.received.append(data) }
            if let error { self.finish(.failure(error)); return }
            guard self.received.count <= DNSWire.maxMessage + 2 else { self.finish(.failure(GuardError.message("Oversized DNS frame"))); return }
            if self.received.count >= 2 {
                let count = Int(self.received[0]) << 8 | Int(self.received[1])
                guard count >= 12 else { self.finish(.failure(GuardError.message("Invalid DNS frame"))); return }
                if self.received.count >= count + 2 {
                    do {
                        guard self.received.count == count + 2 else { throw GuardError.message("Unrequested DNS frames") }
                        let values = try DNSWire.addresses(Data(self.received.dropFirst(2)), matching: self.query)
                        if values.isEmpty && self.queryType == 1 && self.allowIPv6 {
                            self.disconnect(); self.begin(type: 28)
                        } else if values.isEmpty { self.finish(.failure(GuardError.message("DNS name has no address"))) }
                        else { self.finish(.success(values)) }
                    } catch { self.finish(.failure(error)) }
                    return
                }
            }
            if complete { self.finish(.failure(GuardError.message("Truncated DNS frame"))) } else { self.read() }
        }
    }
    private func disconnect() {
        deadline?.cancel(); deadline = nil
        connection?.stateUpdateHandler = nil; connection?.cancel(); connection = nil
    }
    private func finish(_ result: Result<[String], Error>) {
        guard let completion else { return }
        self.completion = nil; disconnect(); completion(result)
    }
}
