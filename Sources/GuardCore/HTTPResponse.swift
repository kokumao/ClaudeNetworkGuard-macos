import Foundation

/// Bounded HTTP/1.x parsing for small HTTPS health responses, never application traffic.
public enum HTTPResponse {
    public static let limit = 32_768
    public static func body(_ response: Data) throws -> Data {
        guard response.count <= limit,
              let split = response.range(of: Data("\r\n\r\n".utf8)),
              let header = String(data: response[..<split.lowerBound], encoding: .ascii) else {
            throw GuardError.message("Invalid or oversized probe response")
        }
        let lines = header.components(separatedBy: "\r\n")
        guard let first = lines.first,
              first.range(of: "^HTTP/1\\.[01] 200(?: |$)", options: .regularExpression) != nil else {
            throw GuardError.message("Probe requires HTTP 200")
        }
        var fields: [String: String] = [:]
        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":") else { throw GuardError.message("Invalid header") }
            let key = line[..<colon].lowercased()
            guard fields[key] == nil else { throw GuardError.message("Duplicate header") }
            fields[key] = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
        }
        let bytes = Data(response[split.upperBound...])
        if let encoding = fields["transfer-encoding"] {
            guard encoding.lowercased() == "chunked", fields["content-length"] == nil else {
                throw GuardError.message("Ambiguous transfer encoding")
            }
            var remaining = bytes, result = Data()
            while let line = remaining.range(of: Data("\r\n".utf8)) {
                guard let countString = String(data: remaining[..<line.lowerBound], encoding: .ascii),
                      countString.range(of: "^[0-9a-fA-F]+$", options: .regularExpression) != nil,
                      let count = Int(countString, radix: 16), count <= limit else {
                    throw GuardError.message("Invalid chunk length")
                }
                remaining = Data(remaining[line.upperBound...])
                if count == 0 {
                    guard remaining == Data("\r\n".utf8) else { throw GuardError.message("Invalid chunk terminator") }
                    return result
                }
                guard remaining.count >= count + 2, remaining[count..<(count + 2)] == Data("\r\n".utf8) else {
                    throw GuardError.message("Truncated chunk")
                }
                result.append(remaining.prefix(count))
                guard result.count <= limit else { throw GuardError.message("Oversized body") }
                remaining = Data(remaining.dropFirst(count + 2))
            }
            throw GuardError.message("Incomplete chunks")
        }
        if let length = fields["content-length"] {
            guard length.range(of: "^[0-9]+$", options: .regularExpression) != nil,
                  let count = Int(length), count == bytes.count else {
                throw GuardError.message("Probe body length mismatch")
            }
        }
        return bytes
    }
}
