import Foundation

@available(macOS 10.15, iOS 13, tvOS 13, watchOS 6, *)
struct WSPDFContainer: Sendable {

    static let wrappedKeySize = 60

    static let authenticatedDataSize = WSPDFHeader.headerSize + wrappedKeySize

    static let overhead = authenticatedDataSize + 12 + 16

    let header: WSPDFHeader

    let wrappedKey: WrappedKey<ContentEncryptionKey>

    let data: Data
    
    // Authenticated
    var authenticatedData: Data {
        data.prefix(header.encodedSize + Self.wrappedKeySize)
    }

    // Encrypted
    var encryptedPDF: Data {
        data.dropFirst(header.encodedSize + Self.wrappedKeySize)
            .dropLast(header.isSigned ? WSPDFHeader.signatureSize : 0)
    }
}
