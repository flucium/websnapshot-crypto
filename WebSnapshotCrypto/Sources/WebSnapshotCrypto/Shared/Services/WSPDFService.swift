import Foundation

@available(macOS 10.15, iOS 13, tvOS 13, watchOS 6, *)
public enum WSPDFService {

    public static let maximumPDFSize = WSPDFValidator.maximumPDFSize

    public static func unverifiedHeader(from data: Data) throws -> WSPDFHeader {

        try WSPDFBinaryCodec.decode(data)
    }

    static func encrypt(using key: KeyEncryptionKey, _ pdf: Data, fileID: UUID) throws -> Data {

        try PDFValidator.validateHeader(pdf)

        try WSPDFValidator.validatePDFSize(UInt64(pdf.count))

        let contentKey = ContentEncryptionKey(fileID: fileID, purpose: WSPDFHeader.purpose)

        let header = WSPDFHeader(
            cryptoLibraryID: key.context.cryptoLibraryID,
            keyID: key.context.keyID,
            fileID: contentKey.context.fileID,
            contentID: contentKey.context.contentID,
            encryptedPDFSize: UInt64(pdf.count)
        )

        let wrappedKey = try KeyWrappingService.wrap(using: key, contentKey)

        var data = WSPDFBinaryCodec.encode(header)

        data.append(wrappedKey.combined)

        try Task.checkCancellation()

        let encryptedPDF = try PDFCryptor(contentKey: contentKey).encrypt(pdf, authenticating: data)

        try Task.checkCancellation()

        data.append(encryptedPDF)

        return data
    }

    static func decrypt(using key: KeyEncryptionKey, _ data: Data, expectedFileID: UUID? = nil, expectedContentID: UUID? = nil) throws -> Data {

        let container = try decode(data)

        try WSPDFValidator.validate(
            container.header,
            using: key.context,
            expectedFileID: expectedFileID,
            expectedContentID: expectedContentID
        )

        let contentKey = try KeyWrappingService.unwrap(using: key, container.wrappedKey, context: container.header.contentContext)

        try Task.checkCancellation()

        return try PDFCryptor(contentKey: contentKey).decrypt(container.encryptedPDF, authenticating: container.authenticatedData)
    }

    private static func decode(_ data: Data) throws -> WSPDFContainer {

        let header = try WSPDFBinaryCodec.decode(data)

        try WSPDFValidator.validateSize(data.count, header: header)

        let combined = data.dropFirst(WSPDFHeader.headerSize).prefix(WSPDFContainer.wrappedKeySize)

        let wrappedKey = try WrappedKey<ContentEncryptionKey>(combined: Data(combined))

        return WSPDFContainer(header: header, wrappedKey: wrappedKey, data: data)
    }
}
