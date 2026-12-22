import Foundation

public struct CryptoConfiguration: Codable, Equatable, Sendable {

    public static let fileName = "CryptoConfiguration.json"

    static let currentFormatVersion: UInt16 = 1

    public let formatVersion: UInt16

    public let cryptoLibraryID: UUID

    public let revision: UInt64

    public let keyDerivation: KeyDerivationConfiguration

    public let keyEncryption: KeyEncryptionConfiguration
}
