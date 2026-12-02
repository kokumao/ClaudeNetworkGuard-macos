import Foundation

/// Minimal bounded DNS codec. No resolver APIs or IO: both bootstrap and relay use this format.
public enum DNSWire {
    public static let maxMessage = 65_535
    public static func query(_ hostname: String, id: UInt16, type: UInt16 = 1) throws -> Data {
        let name = hostname.lowercased().hasSuffix(".") ? String(hostname.lowercased().dropLast()) : hostname.lowercased()
        guard !name.isEmpty, name.utf8.count <= 253, type == 1 || type == 28 else { throw GuardError.message("Invalid DNS query") }
        var result = Data([UInt8(id >> 8), UInt8(id & 255), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0])
        for label in name.split(separator: ".", omittingEmptySubsequences: false) {
            let bytes = Array(label.utf8)
            guard !bytes.isEmpty, bytes.count <= 63, bytes.allSatisfy({ (45...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || $0 == 95 }), !bytes.contains(46), !bytes.contains(47) else {
                throw GuardError.message("Invalid DNS label")
            }
            result.append(UInt8(bytes.count)); result.append(contentsOf: bytes)
        }
        result.append(contentsOf: [0, UInt8(type >> 8), UInt8(type & 255), 0, 1])
        return result
    }
    public static func framed(_ message: Data) throws -> Data {
        guard (12...maxMessage).contains(message.count) else { throw GuardError.message("Invalid DNS message size") }
        return Data([UInt8(message.count >> 8), UInt8(message.count & 255)]) + message
    }
    public static func addresses(_ message: Data, matching query: Data) throws -> [String] {
        let bytes = Array(message), wanted = Array(query)
        func word(_ offset: Int) throws -> Int {
            guard offset >= 0, offset + 2 <= bytes.count else { throw GuardError.message("Truncated DNS record") }
            return Int(bytes[offset]) << 8 | Int(bytes[offset + 1])
        }
        guard bytes.count >= 12, bytes.count <= maxMessage, wanted.count >= 17,
              bytes[0] == wanted[0], bytes[1] == wanted[1], bytes[2] & 0x80 != 0,
              bytes[2] & 0x7a == 0, bytes[3] & 0x0f == 0, try word(4) == 1 else {
            throw GuardError.message("Untrusted DNS response")
        }
        func nameEnd(_ beginning: Int) throws -> Int {
            var offset = beginning, visited = Set<Int>(), end: Int?, size = 0
            while true {
                guard offset < bytes.count, visited.insert(offset).inserted, visited.count <= 128 else { throw GuardError.message("Invalid DNS compression") }
                let length = Int(bytes[offset])
                if length == 0 { return end ?? (offset + 1) }
                if length & 0xc0 == 0xc0 {
                    guard offset + 1 < bytes.count else { throw GuardError.message("Truncated DNS pointer") }
                    if end == nil { end = offset + 2 }
                    offset = (length & 0x3f) << 8 | Int(bytes[offset + 1]); continue
                }
                guard length & 0xc0 == 0, length <= 63, offset + 1 + length <= bytes.count else { throw GuardError.message("Invalid DNS name") }
                size += length + 1
                guard size <= 254 else { throw GuardError.message("Oversized DNS name") }
                offset += length + 1
            }
        }
        let questionEnd = try nameEnd(12) + 4
        // Our query uses an uncompressed, canonical lower-case name. Require the exact question.
        guard questionEnd <= bytes.count, Array(bytes[12..<questionEnd]) == Array(wanted.dropFirst(12)) else {
            throw GuardError.message("DNS question mismatch")
        }
        let count = try word(6) + word(8) + word(10)
        guard count <= 4096 else { throw GuardError.message("Excessive DNS records") }
        var offset = questionEnd, values = [String]()
        let answerCount = try word(6)
        for index in 0..<count {
            offset = try nameEnd(offset)
            let type = try word(offset), family = try word(offset + 2), length = try word(offset + 8)
            offset += 10
            guard offset + length <= bytes.count else { throw GuardError.message("Truncated DNS data") }
            if index < answerCount && family == 1 {
                if type == 1 && length == 4 { values.append(bytes[offset..<(offset + 4)].map(String.init).joined(separator: ".")) }
                if type == 28 && length == 16 {
                    values.append(stride(from: offset, to: offset + 16, by: 2).map { String(Int(bytes[$0]) << 8 | Int(bytes[$0 + 1]), radix: 16) }.joined(separator: ":"))
                }
            }
            offset += length
        }
        guard offset == bytes.count else { throw GuardError.message("Trailing DNS bytes") }
        return Array(Set(values)).sorted()
    }
}
