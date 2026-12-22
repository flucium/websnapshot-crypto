import Foundation

@available(macOS 10.15, iOS 13, tvOS 13, watchOS 6, *)
struct WSPDFContainer: Sendable {

    static let wrappedKeySize = 60

    static let authenticatedDataSize = WSPDFHeader.headerSize + wrappedKeySize

    static let overhead = authenticatedDataSize + 12 + 16

    let header: WSPDFHeader

    let wrappedKey: WrappedKey<ContentEncryptionKey>

    let data: Data

    var authenticatedData: Data {
        data.prefix(Self.authenticatedDataSize)
    }

    var encryptedPDF: Data {
        data.dropFirst(Self.authenticatedDataSize)
    }
}
