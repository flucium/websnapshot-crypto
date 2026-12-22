import Foundation

enum WSPDFBinaryCodec {

    static func encode(_ header: WSPDFHeader) -> Data {

        var data = WSPDFHeader.magicNumber

        data.reserveCapacity(WSPDFHeader.headerSize)

        append(WSPDFHeader.formatVersion, to: &data)

        append(UInt16(WSPDFHeader.headerSize), to: &data)

        data.append(WSPDFHeader.cipherSuite)

        data.append(WSPDFHeader.purpose.rawValue)

        append(WSPDFHeader.flags, to: &data)

        append(header.cryptoLibraryID, to: &data)

        append(header.keyID, to: &data)

        append(header.fileID, to: &data)

        append(header.contentID, to: &data)

        append(header.encryptedPDFSize, to: &data)

        return data
    }

    static func decode(_ data: Data) throws -> WSPDFHeader {

        guard data.count >= WSPDFHeader.headerSize else {
            throw CryptoError.invalidWSPDFHeader
        }

        guard data.starts(with: WSPDFHeader.magicNumber) else {
            throw CryptoError.invalidMagicNumber
        }

        return try data.prefix(WSPDFHeader.headerSize).withUnsafeBytes { (bytes: UnsafeRawBufferPointer) in

            try WSPDFValidator.validateFormat(
                version: bytes.loadUnaligned(fromByteOffset: 8, as: UInt16.self).bigEndian,
                headerSize: bytes.loadUnaligned(fromByteOffset: 10, as: UInt16.self).bigEndian,
                cipherSuite: bytes[12],
                purpose: bytes[13],
                flags: bytes.loadUnaligned(fromByteOffset: 14, as: UInt16.self).bigEndian
            )

            let size = bytes.loadUnaligned(fromByteOffset: 80, as: UInt64.self).bigEndian

            try WSPDFValidator.validatePDFSize(size)

            return WSPDFHeader(
                cryptoLibraryID: UUID(uuid: bytes.loadUnaligned(fromByteOffset: 16, as: uuid_t.self)),
                keyID: UUID(uuid: bytes.loadUnaligned(fromByteOffset: 32, as: uuid_t.self)),
                fileID: UUID(uuid: bytes.loadUnaligned(fromByteOffset: 48, as: uuid_t.self)),
                contentID: UUID(uuid: bytes.loadUnaligned(fromByteOffset: 64, as: uuid_t.self)),
                encryptedPDFSize: size
            )
        }
    }

    private static func append<Value: FixedWidthInteger>(_ value: Value, to data: inout Data) {

        withUnsafeBytes(of: value.bigEndian) {
            data.append(contentsOf: $0)
        }
    }

    private static func append(_ value: UUID, to data: inout Data) {

        withUnsafeBytes(of: value.uuid) {
            data.append(contentsOf: $0)
        }
    }
}
