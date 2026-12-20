import Foundation
import Security

public enum CryptographicTLSCertificateLoader {
    public enum Error: Swift.Error, LocalizedError {
        case failedToReadFile(String)
        case failedToParsePEM(String)
        case failedToCreateCertificate(String)

        public var errorDescription: String? {
            switch self {
            case .failedToReadFile(let path):
                return "Failed to read certificate file at \(path)"
            case .failedToParsePEM(let reason):
                return "Failed to parse PEM certificate: \(reason)"
            case .failedToCreateCertificate(let reason):
                return "Failed to create SecCertificate: \(reason)"
            }
        }
    }

    /// Every certificate in a file: a PEM file with one or more, or a single one as DER.
    ///
    /// A file of trusted roots holds two while one takes over from the other.
    public static func loadCertificates(at path: String) throws -> [SecCertificate] {
        let url = URL(fileURLWithPath: path)
        let data: Data
        do {
            data = try Data(contentsOf: url)
        } catch {
            throw Error.failedToReadFile(path)
        }
        return try loadCertificates(from: data)
    }

    /// Every certificate in `data`. One that can't be read fails them all: leaving it out would
    /// only show up later, as a server that isn't trusted.
    public static func loadCertificates(from data: Data) throws -> [SecCertificate] {
        let begin = "-----BEGIN CERTIFICATE-----"
        let end = "-----END CERTIFICATE-----"
        guard let text = String(data: data, encoding: .utf8), text.contains(begin) else {
            guard let certificate = SecCertificateCreateWithData(nil, data as CFData) else {
                throw Error.failedToCreateCertificate("SecCertificateCreateWithData returned nil (DER)")
            }
            return [certificate]
        }

        var certificates: [SecCertificate] = []
        var rest = text[...]
        while let start = rest.range(of: begin) {
            let position = certificates.count + 1
            guard let stop = rest.range(of: end, range: start.upperBound..<rest.endIndex) else {
                throw Error.failedToParsePEM("certificate \(position) has no end")
            }
            let body = rest[start.upperBound..<stop.lowerBound].filter { !$0.isWhitespace }
            guard let der = Data(base64Encoded: String(body)) else {
                throw Error.failedToParsePEM("certificate \(position) could not be base64 decoded")
            }
            guard let certificate = SecCertificateCreateWithData(nil, der as CFData) else {
                throw Error.failedToCreateCertificate("SecCertificateCreateWithData returned nil (PEM, certificate \(position))")
            }
            certificates.append(certificate)
            rest = rest[stop.upperBound...]
        }
        return certificates
    }
}
