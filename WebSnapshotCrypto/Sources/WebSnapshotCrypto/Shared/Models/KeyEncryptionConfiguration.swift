import Foundation

public struct KeyEncryptionConfiguration: Codable, Equatable, Sendable {

    public enum Algorithm: String, Codable, Sendable {
        case aes256GCM = "AES-256-GCM"
    }

    public let algorithm: Algorithm

    public let keyID: UUID

    public let encryptedKEK: Data
}
