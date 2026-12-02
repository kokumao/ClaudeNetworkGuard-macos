import Foundation
import Network
import Darwin

enum ContinuousClock {
    static var seconds: Double {
        var info = mach_timebase_info_data_t()
        mach_timebase_info(&info)
        return Double(mach_continuous_time()) * Double(info.numer) / Double(info.denom) / 1_000_000_000
    }
}

struct VPNInterface {
    let interface: NWInterface
    let signature: String
    var name: String { interface.name }
    var index: Int { Int(interface.index) }
}

/// All access is confined to the provider queue. A path change invalidates every lease.
final class Interfaces {
    private let monitors = [NWPathMonitor(), NWPathMonitor(requiredInterfaceType: .other)]
    private var paths: [Int: [NWInterface]] = [:]
    func start(on queue: DispatchQueue, changed: @escaping () -> Void) {
        for (index, monitor) in monitors.enumerated() {
            monitor.pathUpdateHandler = { [weak self] path in
                self?.paths[index] = path.availableInterfaces
                changed()
            }
            monitor.start(queue: queue)
        }
    }
    func stop() { monitors.forEach { $0.cancel() }; paths.removeAll() }
    func selected(_ name: String) -> VPNInterface? {
        guard name.range(of: "^utun[0-9]+$", options: .regularExpression) != nil,
              let interface = paths.values.flatMap({ $0 }).first(where: { $0.name == name }),
              Int(if_nametoindex(name)) == interface.index else { return nil }
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0 else { return nil }
        defer { freeifaddrs(list) }
        var addresses = [String](), current = list
        while let entry = current {
            let item = entry.pointee
            if String(cString: item.ifa_name) == name,
               item.ifa_flags & UInt32(IFF_UP) != 0,
               let address = item.ifa_addr,
               address.pointee.sa_family == UInt8(AF_INET) || address.pointee.sa_family == UInt8(AF_INET6) {
                var buffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(address, socklen_t(address.pointee.sa_len), &buffer,
                               socklen_t(buffer.count), nil, 0, NI_NUMERICHOST) == 0 {
                    addresses.append(String(cString: buffer))
                }
            }
            current = item.ifa_next
        }
        guard !addresses.isEmpty else { return nil }
        return VPNInterface(interface: interface,
                            signature: "\(name):\(interface.index):\(addresses.sorted().joined(separator: ","))")
    }
}
