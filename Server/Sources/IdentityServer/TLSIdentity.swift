import Foundation
import Security

/// The server's certificate and key, held in memory only.
public struct TLSIdentity: Sendable {
    public struct Problem: Error, CustomStringConvertible {
        public let description: String
    }

    private let contents: Data
    private let passphrase: String

    /// Which of the certificates that `make setup` made. The app has a pin for each of them but the last one.
    public enum Name: String, Sendable {
        case inUse = "server", backup = "next", other = "other"
    }

    /// Reads the files that `make setup` made, and checks that they can be used.
    public init(folder: URL, name: Name = .inUse) throws {
        let file = folder.appending(path: "\(name.rawValue).p12"), word = folder.appending(path: "passphrase")
        guard let contents = try? Data(contentsOf: file), let passphrase = try? String(contentsOf: word, encoding: .utf8) else {
            throw Problem(description: "There is no \(name.rawValue).p12 with its passphrase in \(folder.path). Run `make setup` first.")
        }
        self.contents = contents
        self.passphrase = passphrase.trimmingCharacters(in: .newlines)
        _ = try identity()
    }

    func identity() throws -> sec_identity_t {
        var items: CFArray?
        // Without kSecImportToMemoryOnly, macOS would put the key into the login Keychain.
        let options = [kSecImportExportPassphrase: passphrase, kSecImportToMemoryOnly: true] as [CFString: Any]
        let status = SecPKCS12Import(contents as CFData, options as CFDictionary, &items)
        guard status == errSecSuccess, let found = (items as? [[String: Any]])?.first?[kSecImportItemIdentity as String] else {
            throw Problem(description: "The server's certificate can't be read (\(status)). Run `make setup` again.")
        }
        // Swift has no conditional cast to a Core Foundation type, so the type is checked before the cast.
        guard CFGetTypeID(found as CFTypeRef) == SecIdentityGetTypeID(),
              let identity = sec_identity_create(found as! SecIdentity) else {
            throw Problem(description: "The server's certificate has no key. Run `make setup` again.")
        }
        return identity
    }
}
