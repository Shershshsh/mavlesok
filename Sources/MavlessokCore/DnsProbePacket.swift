import Foundation

/// Errors thrown while encoding an outbound DNS A-record probe packet.
public enum DnsProbePacketError: Error, LocalizedError, Equatable, Hashable, Sendable {
    case emptyDomain
    case domainTooLong(Int)
    case emptyLabel
    case labelTooLong(String)
    case invalidLabelCharacters(String)

    public var errorDescription: String? {
        switch self {
        case .emptyDomain:
            return "Домен для DNS-пробы не может быть пустым."
        case .domainTooLong(let length):
            return "Домен для DNS-пробы превышает 253 байта (\(length))."
        case .emptyLabel:
            return "Домен для DNS-пробы содержит пустую метку."
        case .labelTooLong(let label):
            return "Метка домена для DNS-пробы превышает 63 байта: \(label)."
        case .invalidLabelCharacters(let label):
            return "Метка домена для DNS-пробы содержит недопустимые символы: \(label)."
        }
    }
}

/// Builds and validates raw RFC 1035 DNS A-query probe packets (`docs/03` §4.1).
public enum DnsProbePacket: Sendable {
    public static let maxDomainBytes = 253
    public static let maxLabelBytes = 63
    public static let headerByteCount = 12

    /// Builds a standard DNS A (IN) query packet for `domain` with transaction ID `id`.
    public static func buildAQuery(domain: String, id: UInt16) throws -> Data {
        let utf8Count = domain.utf8.count
        guard utf8Count > 0 else {
            throw DnsProbePacketError.emptyDomain
        }
        guard utf8Count <= maxDomainBytes else {
            throw DnsProbePacketError.domainTooLong(utf8Count)
        }

        let rawLabels = domain.split(separator: ".", omittingEmptySubsequences: false)
        var encodedLabels: [[UInt8]] = []
        encodedLabels.reserveCapacity(rawLabels.count)

        for rawLabel in rawLabels {
            let label = String(rawLabel)
            let labelBytes = Array(label.utf8)
            guard !labelBytes.isEmpty else {
                throw DnsProbePacketError.emptyLabel
            }
            guard labelBytes.count <= maxLabelBytes else {
                throw DnsProbePacketError.labelTooLong(label)
            }
            guard label.unicodeScalars.allSatisfy(isValidLabelScalar) else {
                throw DnsProbePacketError.invalidLabelCharacters(label)
            }
            encodedLabels.append(labelBytes)
        }

        var packet = Data()
        let qnameByteCount = encodedLabels.reduce(1) { $0 + 1 + $1.count }
        packet.reserveCapacity(headerByteCount + qnameByteCount + 4)

        // 12-byte DNS header: ID, 0x0100 (RD=1), QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
        packet.append(UInt8(id >> 8))
        packet.append(UInt8(id & 0xFF))
        packet.append(contentsOf: [0x01, 0x00])
        packet.append(contentsOf: [0x00, 0x01])
        packet.append(contentsOf: [0x00, 0x00])
        packet.append(contentsOf: [0x00, 0x00])
        packet.append(contentsOf: [0x00, 0x00])

        // QNAME labels terminated by 0x00 root label
        for labelBytes in encodedLabels {
            packet.append(UInt8(labelBytes.count))
            packet.append(contentsOf: labelBytes)
        }
        packet.append(0x00)

        // QTYPE = A (1), QCLASS = IN (1)
        packet.append(contentsOf: [0x00, 0x01, 0x00, 0x01])
        return packet
    }

    /// Validates a DNS probe answer per `docs/03` §4.1:
    /// length > `requestLength`, length >= 12, matching txID, QR=1 & TC=0, RCODE=0, and ANCOUNT > 0.
    public static func isValidResponse(_ answer: Data, expectedID: UInt16, requestLength: Int) -> Bool {
        guard requestLength >= 0, answer.count > requestLength, answer.count >= headerByteCount else {
            return false
        }

        let start = answer.startIndex
        let idHigh = answer[start]
        let idLow = answer[answer.index(start, offsetBy: 1)]
        let responseID = (UInt16(idHigh) << 8) | UInt16(idLow)
        guard responseID == expectedID else {
            return false
        }

        let flagsHigh = answer[answer.index(start, offsetBy: 2)]
        let flagsLow = answer[answer.index(start, offsetBy: 3)]
        // QR (0x80) must be 1 (response), TC (0x02) must be 0 (not truncated)
        guard (flagsHigh & 0x82) == 0x80 else {
            return false
        }
        // RCODE (low 4 bits) must be 0 (NOERROR)
        guard (flagsLow & 0x0F) == 0 else {
            return false
        }

        let anHigh = answer[answer.index(start, offsetBy: 6)]
        let anLow = answer[answer.index(start, offsetBy: 7)]
        let anCount = (UInt16(anHigh) << 8) | UInt16(anLow)
        return anCount > 0
    }

    private static func isValidLabelScalar(_ scalar: UnicodeScalar) -> Bool {
        switch scalar.value {
        case 0x61...0x7A, // a-z
             0x41...0x5A, // A-Z
             0x30...0x39, // 0-9
             0x2D,        // -
             0x5F:        // _
            return true
        default:
            return false
        }
    }
}
