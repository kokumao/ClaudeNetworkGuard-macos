import Foundation
import Network
import Security

/// TLS certificate verification is Network.framework's default. No URLSession proxy or redirect.
final class HTTPSProbe {
    private let queue: DispatchQueue
    private var connection: NWConnection?
    private var deadline: DispatchWorkItem?
    private var result: ((Result<Data, Error>) -> Void)?
    private var buffer = Data()
    private var resolver: BoundDNSClient?
    init(queue: DispatchQueue) { self.queue = queue }
    func get(host: String, path: String, interface: NWInterface, dnsServer: String,
             completion: @escaping (Result<Data, Error>) -> Void) {
        result = completion
        let timeout = DispatchWorkItem { [weak self] in self?.finish(.failure(GuardError.message("Probe timeout"))) }
        deadline = timeout; queue.asyncAfter(deadline: .now() + 8, execute: timeout)
        let resolver = BoundDNSClient(queue: queue, server: dnsServer); self.resolver = resolver
        resolver.resolve(host, on: interface, allowIPv6: false) { [weak self] response in
            guard let self, self.result != nil else { return }
            switch response {
            case .success(let addresses):
                guard let address = addresses.first else { self.finish(.failure(GuardError.message("Probe DNS empty"))); return }
                self.connect(address: address, host: host, path: path, interface: interface)
            case .failure(let error): self.finish(.failure(error))
            }
        }
    }
    private func connect(address: String, host: String, path: String, interface: NWInterface) {
        guard IPv4Address(address) != nil else { finish(.failure(GuardError.message("Probe requires numeric IPv4"))); return }
        let tls = NWProtocolTLS.Options()
        // Verify the original hostname even though the connection endpoint is numeric.
        sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, host)
        let parameters = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        parameters.requiredInterface = interface
        let connection = NWConnection(host: NWEndpoint.Host(address), port: 443, using: parameters)
        self.connection = connection
        connection.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                let request = "GET \(path) HTTP/1.1\r\nHost: \(host)\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
                connection.send(content: Data(request.utf8), completion: .contentProcessed { [weak self] error in
                    if let error { self?.finish(.failure(error)) } else { self?.read() }
                })
            case .failed(let error): self.finish(.failure(error))
            default: break
            }
        }
        connection.start(queue: queue)
    }
    func cancel() { finish(.failure(GuardError.message("Probe cancelled"))) }
    private func read() {
        connection?.receive(minimumIncompleteLength: 1, maximumLength: 8192) { [weak self] data, _, complete, error in
            guard let self, self.result != nil else { return }
            if let data { self.buffer.append(data) }
            if self.buffer.count > HTTPResponse.limit {
                self.finish(.failure(GuardError.message("Probe too large")))
            } else if let error { self.finish(.failure(error))
            } else if complete {
                do { self.finish(.success(try HTTPResponse.body(self.buffer))) }
                catch { self.finish(.failure(error)) }
            } else { self.read() }
        }
    }
    private func finish(_ value: Result<Data, Error>) {
        guard let completion = result else { return }
        result = nil; deadline?.cancel(); deadline = nil
        resolver?.cancel(); resolver = nil
        connection?.stateUpdateHandler = nil; connection?.cancel(); connection = nil
        completion(value)
    }
}
