import Foundation

public struct WSPDFHeader: Equatable, Sendable {

    static let magicNumber = Data([0x57, 0x53, 0x50, 0x44, 0x46, 0x00, 0x00, 0x00])

    public static let formatVersion: UInt16 = 1

    public static let headerSize = 88

    public static let cipherSuite: UInt8 = 1

    public static let purpose = KeyWrappingContext.Content.Purpose.pdf

    public static let flags: UInt16 = 0

    public let cryptoLibraryID: UUID

    public let keyID: UUID

    public let fileID: UUID

    public let contentID: UUID

    public let encryptedPDFSize: UInt64

    var contentContext: KeyWrappingContext.Content {
        KeyWrappingContext.Content(fileID: fileID, contentID: contentID, purpose: Self.purpose)
    }
}
