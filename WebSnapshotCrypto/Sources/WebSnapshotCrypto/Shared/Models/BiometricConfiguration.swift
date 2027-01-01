import Foundation

public struct BiometricConfiguration: Codable, Equatable, Sendable {

    static let legacyFormatVersion: UInt16 = 1

    static let currentFormatVersion: UInt16 = 2

    // Algorithm:
    //  ML-KEM-1024
    //      HKDF
    //          SHA512
    //              AES-256-GCM
    public enum Algorithm: String, Codable, Sendable {
        case mlkem1024HKDFSHA512AES256GCM = "ML-KEM-1024/HKDF-SHA512/AES-256-GCM"
    }

    public let formatVersion: UInt16

    public let revision: UInt64
    
    public let cryptoLibraryID: UUID

    public let keyID: UUID

    public let privateKeyRepresentation: Data

    public let encapsulatedKey: Data

    public let encryptedPasswordKey: Data

    // Absent in the original P-256 format;
    //  required for v2.
    public let algorithm: Algorithm?

    public let recipientPublicKey: Data?

    init(formatVersion: UInt16, revision: UInt64, cryptoLibraryID: UUID, keyID: UUID, privateKeyRepresentation: Data, encapsulatedKey: Data, encryptedPasswordKey: Data, algorithm: Algorithm? = nil, recipientPublicKey: Data? = nil) {
        
        self.formatVersion = formatVersion
        
        self.revision = revision
        
        self.cryptoLibraryID = cryptoLibraryID
        
        self.keyID = keyID
        
        self.privateKeyRepresentation = privateKeyRepresentation
        
        self.encapsulatedKey = encapsulatedKey
        
        self.encryptedPasswordKey = encryptedPasswordKey
        
        self.algorithm = algorithm
        
        self.recipientPublicKey = recipientPublicKey
    }
}
