import Certificates
import CryptoKit
import Cryptography
import Foundation
import IO
import Processes
import Readers
import Security
import TestFlows
import Writers
import X509

/// A root with a TLS server on this machine that serves a certificate under it, through an
/// issuing authority as real ones do.
private struct Side {
    let name: String
    let root: String
    let port = Int.random(in: 20_000..<40_000)
    let folder: URL

    init(_ name: String, in parent: URL) async throws {
        self.name = name
        folder = parent.appendingPathComponent(name, isDirectory: true)
        let start = Date(timeIntervalSince1970: Date().timeIntervalSince1970.rounded(.down) - 3600)
        let window = start..<start.addingTimeInterval(90 * 86_400)
        let authority = try CertificateAuthority.root(name: "\(name) root", key: .init(P256.Signing.PrivateKey()), validity: window)
        let issuing = try authority.issuing(
            name: "\(name) issuing", key: .init(P256.Signing.PrivateKey()), domains: [CertificateDomain("localhost")], validity: window
        )
        let key = P256.Signing.PrivateKey()
        let request = try CertificateRequest(
            pem: CertificateSigningRequest(
                version: .v1, subject: DistinguishedName { CommonName("localhost") }, privateKey: .init(key),
                attributes: .init(), signatureAlgorithm: .ecdsaWithSHA256
            ).serializeAsPEM().pemString
        )
        let issued = try issuing.issue(for: request, names: [CertificateName("localhost")], validity: window)
        root = try authority.certificate.serializeAsPEM().pemString + "\n"
        try FileWriter(folder.appendingPathComponent("chain.pem")).write(issued.chain())
        try FileWriter(folder.appendingPathComponent("key.pem")).write(key.pemRepresentation + "\n")
    }

    func serve() -> Task<Void, Never> {
        let arguments = [
            "s_server", "-accept", "\(port)", "-www", "-quiet",
            "-cert", folder.appendingPathComponent("chain.pem").path, "-cert_chain", folder.appendingPathComponent("chain.pem").path,
            "-key", folder.appendingPathComponent("key.pem").path,
        ]
        return Task {
            _ = try? await ProcessRunner().run(
                .init(executable: .path("/opt/homebrew/opt/openssl@3/bin/openssl"), arguments: arguments, timeout: .seconds(60))
            )
        }
    }

    func waitUntilServing() async throws {
        for _ in 0..<200 {
            let probe = try await ProcessRunner().run(
                .init(executable: .path("/usr/bin/nc"), arguments: ["-z", "127.0.0.1", "\(port)"], timeout: .seconds(5))
            )
            if probe.isSuccess { return }
            try await Task.sleep(for: .milliseconds(50))
        }
        try Expect.true(false, "\(name) never started")
    }

    /// The status through the session our services use, or why it was refused.
    func fetch() async -> String {
        do {
            let (_, response) = try await CryptographicCATrustedURLSession.data(
                for: URLRequest(url: URL(string: "https://localhost:\(port)/")!, timeoutInterval: 10),
                caCertificatePathSymbol: Self.symbol
            )
            return "\((response as? HTTPURLResponse)?.statusCode ?? 0)"
        } catch {
            return "refused"
        }
    }

    static let symbol = "T_CRYPTOGRAPHY_CA"
}

extension CryptographyFlowSuite {
    static var trustedRootsFlow: TestFlow {
        TestFlow("trusted-roots", tags: ["tls", "ca"]) {
            Step("servers under the old and the new root are trusted as their roots are in the file") {
                let folder = FileManager.default.temporaryDirectory.appendingPathComponent("t_cryptography-\(UUID().uuidString)", isDirectory: true)
                defer { try? FileSystem.default.remove(folder) }
                let old = try await Side("old", in: folder)
                let new = try await Side("new", in: folder)
                let servers = [old.serve(), new.serve()]
                defer { servers.forEach { $0.cancel() } }
                try await old.waitUntilServing()
                try await new.waitUntilServing()

                let file = folder.appendingPathComponent("roots.crt")
                setenv(Side.symbol, file.path, 1)
                for (roots, expected) in [
                    (old.root, ["200", "refused"]),
                    (old.root + new.root, ["200", "200"]),
                    ("# old\n" + old.root + "\n# new\n" + new.root, ["200", "200"]),
                    (new.root + old.root, ["200", "200"]),
                    (new.root, ["refused", "200"]),
                ] {
                    try FileWriter(file).write(roots, options: .overwriteWithoutBackup)
                    let count = try CryptographicTLSCertificateLoader.loadCertificates(at: file.path).count
                    try Expect.equal([await old.fetch(), await new.fetch()], expected, "\(count) root(s) in the file")
                }
            }

            Step("a file that isn't completely readable is refused, not half used") {
                let start = Date().addingTimeInterval(-3600)
                let root = try CertificateAuthority.root(
                    name: "Sample", key: .init(P256.Signing.PrivateKey()), validity: start..<start.addingTimeInterval(86_400)
                ).certificate
                let pem = try root.serializeAsPEM().pemString + "\n"
                func count(_ text: String) throws -> Int { try CryptographicTLSCertificateLoader.loadCertificates(from: Data(text.utf8)).count }
                try Expect.equal(try count(pem), 1, "one")
                try Expect.equal(try count(pem.replacingOccurrences(of: "\n", with: "\r\n") + pem), 2, "two, whatever the line ends")
                let der = SecCertificateCopyData(try SecCertificate.makeWithCertificate(root)) as Data
                try Expect.equal(try CryptographicTLSCertificateLoader.loadCertificates(from: der).count, 1, "DER")
                for bad in [
                    pem + pem.dropLast(40), pem + pem.replacingOccurrences(of: "MII", with: "!!!"),
                    pem + "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", "", "hello",
                ] {
                    try Expect.throwsError("refused") { _ = try count(String(bad)) }
                }
            }
        }
    }
}
