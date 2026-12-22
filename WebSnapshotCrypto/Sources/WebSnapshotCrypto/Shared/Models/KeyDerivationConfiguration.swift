import Foundation

public struct KeyDerivationConfiguration: Codable, Equatable, Sendable {

    public enum Algorithm: String, Codable, Sendable {
        case pbkdf2HMACSHA256 = "PBKDF2-HMAC-SHA256"
    }

    public let algorithm: Algorithm

    public let iterations: UInt32

    public let keySize: UInt16

    public let salt: Data
}
