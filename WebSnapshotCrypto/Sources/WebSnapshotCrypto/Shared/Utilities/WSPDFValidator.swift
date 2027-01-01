import Foundation

enum WSPDFValidator {

    static let maximumPDFSize = 256 * 1024 * 1024

    static func validateFormat(version: UInt16, headerSize: UInt16, cipherSuite: UInt8, purpose: UInt8, flags: UInt16) throws {

        guard version == WSPDFHeader.formatVersion || version == WSPDFHeader.signedFormatVersion else {
            throw CryptoError.unsupportedWSPDFVersion
        }

        // Signed
        let signed = version == WSPDFHeader.signedFormatVersion
        
        guard headerSize == (signed ? WSPDFHeader.signedHeaderSize : WSPDFHeader.headerSize) else {
            throw CryptoError.invalidHeaderSize
        }

        guard cipherSuite == WSPDFHeader.cipherSuite else {
            throw CryptoError.unsupportedCipherSuite
        }

        guard purpose == WSPDFHeader.purpose.rawValue else {
            throw CryptoError.invalidKeyPurpose
        }

        // CryptoError: unsupportedFlags
        guard flags == (signed ? WSPDFHeader.signedFlags : WSPDFHeader.flags) else {
            throw CryptoError.unsupportedFlags
        }
    }

    static func validatePDFSize(_ size: UInt64) throws {

        guard size >= UInt64("%PDF-".utf8.count) else {
            throw CryptoError.invalidWSPDFSize
        }

        guard size <= UInt64(maximumPDFSize) else {
            throw CryptoError.wspdfTooLarge
        }
    }

    @available(macOS 10.15, iOS 13, tvOS 13, watchOS 6, *)
    static func validateSize(_ count: Int, header: WSPDFHeader) throws {

        // Overhead : WSPDFContainer
        let overhead = WSPDFContainer.overhead + header.encodedSize - WSPDFHeader.headerSize + (header.isSigned ? WSPDFHeader.signatureSize : 0)
        
        guard count >= overhead else {
            throw CryptoError.invalidWSPDFSize
        }

        let size = count - overhead

        guard size <= maximumPDFSize else {
            throw CryptoError.wspdfTooLarge
        }

        guard UInt64(size) == header.encryptedPDFSize else {
            throw CryptoError.invalidWSPDFSize
        }
    }

    static func validate(_ header: WSPDFHeader, using context: KeyWrappingContext, expectedFileID: UUID?, expectedContentID: UUID?) throws {

        guard header.cryptoLibraryID == context.cryptoLibraryID else {
            throw CryptoError.cryptoLibraryIDMismatch
        }

        guard header.keyID == context.keyID else {
            throw CryptoError.keyIDMismatch
        }

        if let expectedFileID, header.fileID != expectedFileID {
            throw CryptoError.fileIDMismatch
        }

        if let expectedContentID, header.contentID != expectedContentID {
            throw CryptoError.contentIDMismatch
        }
    }
}
