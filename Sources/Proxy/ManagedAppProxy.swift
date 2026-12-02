import Foundation
import Network
import NetworkExtension

final class ManagedAppProxy: NEAppProxyProvider {
    private let queue = DispatchQueue(label: "ClaudeNetworkGuard.provider")
    private let interfaces = Interfaces()
    private var policy: PolicyEngine?
    private var config: GuardConfiguration?
    private var state: [String: Any] = [:]
    private var signature: String?
    private var generation = UUID()
    private var timers = [DispatchSourceTimer]()
    private var probes = [HTTPSProbe]()
    private var relays: [UUID: GuardRelay] = [:]
    private var stopped = true
    private var denied: UInt64 = 0
    private var lastProbeError = "not_verified"

    override func startProxy(options: [String: Any]? = nil, completionHandler: @escaping (Error?) -> Void) {
        queue.async {
            do {
                let policy = try PolicyEngine()
                guard let dictionary = (self.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration,
                      let json = dictionary["configuration"] as? String else {
                    throw GuardError.message("Configuration missing")
                }
                let config = try JSONDecoder().decode(GuardConfiguration.self, from: Data(json.utf8))
                guard self.routingMethod == .sourceApplication else {
                    throw GuardError.message("Persistent per-app routing required; transparent routing is refused")
                }
                guard policy.call("validateConfiguration", [config.dictionary])["valid"] as? Bool == true else {
                    throw GuardError.message("Configuration rejected by policy")
                }
                // Deliberate opt-in: this source build has not passed the native release gates.
                guard dictionary["developmentOptIn"] as? Bool == true else {
                    throw GuardError.message("Development test opt-in required; see README")
                }
                self.policy = policy; self.config = config; self.stopped = false
                let settings = NETunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
                let dns = NEDNSSettings(servers: [config.dnsServerIPv4])
                dns.matchDomains = [""]; dns.matchDomainsNoSearch = true
                if #available(macOS 26.0, *) {
                    // This is the documented macOS 26 allowFailover property. Use its
                    // Objective-C accessor so older supported Xcode SDKs can build this target.
                    guard dns.responds(to: NSSelectorFromString("setAllowFailover:")) else {
                        throw GuardError.message("System DNS failover control unavailable")
                    }
                    dns.setValue(false, forKey: "allowFailover")
                }
                settings.dnsSettings = dns
                self.setTunnelNetworkSettings(settings) { error in
                    self.queue.async {
                        if let error { self.stopped = true; completionHandler(error); return }
                        self.interfaces.start(on: self.queue) { [weak self] in self?.interfaceChanged() }
                        self.every(0.25) { [weak self] in self?.tick() }
                        self.every(5) { [weak self] in self?.probe() }
                        completionHandler(nil)
                    }
                }
            } catch { completionHandler(error) }
        }
    }
    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        queue.async {
            self.stopped = true
            self.timers.forEach { $0.cancel() }; self.timers.removeAll()
            self.interfaces.stop(); self.invalidate("provider_stopped")
            completionHandler()
        }
    }
    override func sleep(completionHandler: @escaping () -> Void) {
        queue.async { self.invalidate("sleep"); completionHandler() }
    }
    override func wake() { queue.async { self.invalidate("wake"); self.interfaceChanged(); self.probe() } }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        return queue.sync {
            guard !stopped, relays.count < 1024, let policy, let config else {
                deny(flow); return true
            }
            refreshInterface()
            let boundName = flow.networkInterface.map { String(cString: nw_interface_get_name($0)) } ?? ""
            let generation = self.generation
            let permitted: () -> Bool = { [weak self] in
                guard let self, self.generation == generation else { return false }
                return self.healthy()
            }
            let ended: (UUID) -> Void = { [weak self] id in self?.relays.removeValue(forKey: id) }
            if let udp = flow as? NEAppProxyUDPFlow {
                let decision = policy.call("decideMappedFlow", [config.dictionary, state, ContinuousClock.seconds,
                    ["transport": "udp", "host": config.dnsServerIPv4, "port": 53,
                     "isBound": flow.isBound, "boundInterface": boundName]])
                guard decision["route"] as? String == "vpn_dns", let selected = interfaces.selected(config.interfaceName) else { deny(flow); return true }
                let relay = DNSUDPRelay(flow: udp, interface: selected.interface, server: config.dnsServerIPv4,
                                        queue: queue, permitted: permitted, ended: ended)
                relays[relay.id] = relay; queue.async { relay.start() }; return true
            }
            guard let tcp = flow as? NEAppProxyTCPFlow, let endpoint = tcp.remoteEndpoint as? NWHostEndpoint,
                  let number = UInt16(endpoint.port), let port = Network.NWEndpoint.Port(rawValue: number) else { deny(flow); return true }
            let decision = policy.call("decideMappedFlow", [config.dictionary, state, ContinuousClock.seconds,
                ["transport": "tcp", "host": endpoint.hostname, "port": Int(number),
                           "isBound": flow.isBound, "boundInterface": boundName]])
            let route = decision["route"] as? String
            guard route == "vpn" || route == "loopback" || route == "vpn_dns" else { deny(flow); return true }
            let selected = interfaces.selected(config.interfaceName)
            guard route == "loopback" || selected != nil else { deny(flow); return true }
            // A relay belongs to a single interface generation, including loopback relays.
            let relay = TCPRelay(flow: tcp, host: route == "vpn_dns" ? config.dnsServerIPv4 : endpoint.hostname,
                port: port, interface: route == "loopback" ? nil : selected?.interface,
                dnsServer: config.dnsServerIPv4, queue: queue, permitted: permitted, ended: ended)
            relays[relay.id] = relay
            queue.async { relay.start() }
            return true
        }
    }
    // Default UDP dispatch reaches handleNewFlow. DNSUDPRelay checks the actual destination
    // of every datagram; UDP/QUIC on other ports is consumed and closed before forwarding.
    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)? = nil) {
        queue.async {
            guard messageData == Data("status".utf8), let config = self.config else {
                completionHandler?(nil); return
            }
            self.refreshInterface()
            let result = self.policy?.call("health", [config.dictionary, self.state, ContinuousClock.seconds]) ?? [:]
            let payload: [String: Any] = ["developmentBuild": true,
                "state": result["allowed"] as? Bool == true ? "VPN_ONLY_DEVELOPMENT" : "BLOCKED",
                "reason": result["reason"] ?? "not_verified", "probeError": self.lastProbeError,
                "routingMode": "per-app", "dnsServer": config.dnsServerIPv4,
                "interface": config.interfaceName, "publicIP": self.state["publicIP"] ?? "",
                "country": self.state["country"] ?? "", "activeConnections": self.relays.count,
                "deniedFlows": self.denied, "nativeReleaseGatesPassed": false]
            completionHandler?(try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys]))
        }
    }
    private func deny(_ flow: NEAppProxyFlow) {
        denied &+= 1
        let error = GuardError.message("ClaudeNetworkGuard: blocked")
        flow.closeReadWithError(error); flow.closeWriteWithError(error)
    }
    private func healthy() -> Bool {
        refreshInterface()
        guard !stopped, let config, let policy else { return false }
        return policy.call("health", [config.dictionary, state, ContinuousClock.seconds])["allowed"] as? Bool == true
    }
    private func every(_ seconds: Double, _ action: @escaping () -> Void) {
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now(), repeating: seconds, leeway: .milliseconds(50))
        timer.setEventHandler(handler: action); timer.resume(); timers.append(timer)
    }
    private func refreshInterface() {
        guard let config else { return }
        let selected = interfaces.selected(config.interfaceName)
        if signature != selected?.signature {
            signature = selected?.signature; invalidate("interface_changed")
        }
        state["interfaceUp"] = selected != nil
        state["interfaceName"] = config.interfaceName
        state["interfaceIndex"] = selected?.index ?? 0
    }
    private func interfaceChanged() {
        // Even a same-name path update must acquire a new proof; no stale permits survive it.
        invalidate("path_changed"); refreshInterface(); probe()
    }
    private func invalidate(_ reason: String) {
        generation = UUID()
        state["verifiedAt"] = 0.0; state["countryVerifiedAt"] = 0.0
        lastProbeError = reason
        let running = probes; probes.removeAll(); running.forEach { $0.cancel() }
        let active = Array(relays.values); active.forEach { $0.cancel() }
    }
    private func tick() {
        if !healthy() {
            let active = Array(relays.values); active.forEach { $0.cancel() }
        }
    }
    private func probe() {
        guard !stopped, probes.isEmpty, let config else { return }
        refreshInterface()
        guard let selected = interfaces.selected(config.interfaceName) else { return }
        let generation = self.generation, startedAt = ContinuousClock.seconds
        let ipProbe = HTTPSProbe(queue: queue), countryProbe = HTTPSProbe(queue: queue)
        probes = [ipProbe, countryProbe]
        var responses: [String: Data] = [:], finished = 0, failed = false
        func received(_ key: String, _ result: Result<Data, Error>) {
            guard self.generation == generation, !self.stopped else { return }
            switch result {
            case .success(let data): responses[key] = data
            case .failure: failed = true
            }
            finished += 1
            guard finished == 2 else { return }
            self.probes.removeAll()
            guard !failed, self.interfaces.selected(config.interfaceName)?.signature == selected.signature,
                  let ipData = responses["ip"], let countryData = responses["country"],
                  let ipJSON = (try? JSONSerialization.jsonObject(with: ipData)) as? [String: Any],
                  let countryJSON = (try? JSONSerialization.jsonObject(with: countryData)) as? [String: Any],
                  let ip = ipJSON["ip"] as? String,
                  let countryIP = countryJSON["ip"] as? String, let country = countryJSON["country"] as? String else {
                self.invalidate("probe_failed"); return
            }
            self.state.merge(["publicIP": ip, "countryIP": countryIP, "country": country,
                "verifiedAt": startedAt, "countryVerifiedAt": startedAt,
                "proofInterfaceName": selected.name, "proofInterfaceIndex": selected.index]) { _, new in new }
            if self.healthy() { self.lastProbeError = "" }
            else { self.invalidate("proof_rejected") }
        }
        ipProbe.get(host: "api.ipify.org", path: "/?format=json", interface: selected.interface, dnsServer: config.dnsServerIPv4) { received("ip", $0) }
        countryProbe.get(host: "api.country.is", path: "/", interface: selected.interface, dnsServer: config.dnsServerIPv4) { received("country", $0) }
    }
}
