import Foundation

public struct WSPDFHeader: Equatable, Sendable {
    
    
    public static let purpose = KeyWrappingContext.Content.Purpose.pdf
    
    public static let formatVersion: UInt16 = 1

    public static let cipherSuite: UInt8 = 1

    public static let headerSize = 88
    
    public static let flags: UInt16 = 0

    public static let signedFormatVersion: UInt16 = 2

    public static let signedFlags: UInt16 = 1

    public static let signedHeaderSize = 152
    
    public static let signingKeyFingerprintSize = 64

    public static let signatureSize = 4627

    public let signingKeyFingerprint: Data?
    
    // Magic number
    static let magicNumber = Data(
        [0x57, 0x53, 0x50, 0x44, 0x46, 0x00, 0x00, 0x00]
    )

    
    public let cryptoLibraryID: UUID

    public let keyID: UUID

    public let fileID: UUID

    public let contentID: UUID

    public let version: UInt16
    
    public let encryptedPDFSize: UInt64

    public var isSigned: Bool {
        version == Self.signedFormatVersion
    }

    public var encodedSize: Int {
        isSigned ? Self.signedHeaderSize : Self.headerSize
    }
    
    
    
    init(cryptoLibraryID: UUID, keyID: UUID, fileID: UUID, contentID: UUID, encryptedPDFSize: UInt64, signingKeyFingerprint: Data? = nil) {
        
        self.version = signingKeyFingerprint == nil ? Self.formatVersion : Self.signedFormatVersion
        
        self.signingKeyFingerprint = signingKeyFingerprint
        
        self.cryptoLibraryID = cryptoLibraryID
        
        self.keyID = keyID
        
        self.fileID = fileID
        
        self.contentID = contentID
        
        self.encryptedPDFSize = encryptedPDFSize
    }

    // file id
    // content id
    // purpose
    var contentContext: KeyWrappingContext.Content {
        KeyWrappingContext.Content(fileID: fileID, contentID: contentID, purpose: Self.purpose)
    }
}
