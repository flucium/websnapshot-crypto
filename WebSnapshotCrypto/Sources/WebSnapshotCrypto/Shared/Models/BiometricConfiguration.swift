import Foundation

public struct BiometricConfiguration: Codable, Equatable, Sendable {

    static let currentFormatVersion: UInt16 = 1

    public let formatVersion: UInt16

    public let revision: UInt64
    
    public let cryptoLibraryID: UUID

    public let keyID: UUID

    public let privateKeyRepresentation: Data

    public let encapsulatedKey: Data

    public let encryptedPasswordKey: Data
}
