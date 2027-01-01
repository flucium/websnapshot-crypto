import Foundation

enum WSPDFBinaryCodec {

    static func encode(_ header: WSPDFHeader) -> Data {

        var data = WSPDFHeader.magicNumber

        data.reserveCapacity(header.encodedSize)

        append(header.version, to: &data)

        append(UInt16(header.encodedSize), to: &data)

        data.append(WSPDFHeader.cipherSuite)

        data.append(WSPDFHeader.purpose.rawValue)

        append(header.isSigned ? WSPDFHeader.signedFlags : WSPDFHeader.flags, to: &data)

        append(header.cryptoLibraryID, to: &data)

        append(header.keyID, to: &data)

        append(header.fileID, to: &data)

        append(header.contentID, to: &data)

        append(header.encryptedPDFSize, to: &data)

        if let fingerprint = header.signingKeyFingerprint { data.append(fingerprint) }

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

            let version = bytes.loadUnaligned(fromByteOffset: 8, as: UInt16.self).bigEndian
            
            // Format
            //  version
            //  header size
            //  cipher suite
            //  purpose
            //  flags
            try WSPDFValidator.validateFormat(
                version: version,
                headerSize: bytes.loadUnaligned(fromByteOffset: 10, as: UInt16.self).bigEndian,
                cipherSuite: bytes[12],
                purpose: bytes[13],
                flags: bytes.loadUnaligned(fromByteOffset: 14, as: UInt16.self).bigEndian
            )

            // Size
            let size = bytes.loadUnaligned(fromByteOffset: 80, as: UInt64.self).bigEndian

            // Validate PDF size
            try WSPDFValidator.validatePDFSize(size)

            let signed = version == WSPDFHeader.signedFormatVersion
            
            guard !signed || data.count >= WSPDFHeader.signedHeaderSize else {
                throw CryptoError.invalidWSPDFHeader
            }

            // WSPDF Header
            //  crypto library id
            //  key id
            //  file id
            //  content id
            //  encrypted pdf size
            //  signing key fingerprint ? ...
            return WSPDFHeader(
                cryptoLibraryID: UUID(uuid: bytes.loadUnaligned(fromByteOffset: 16, as: uuid_t.self)),
                keyID: UUID(uuid: bytes.loadUnaligned(fromByteOffset: 32, as: uuid_t.self)),
                fileID: UUID(uuid: bytes.loadUnaligned(fromByteOffset: 48, as: uuid_t.self)),
                contentID: UUID(uuid: bytes.loadUnaligned(fromByteOffset: 64, as: uuid_t.self)),
                encryptedPDFSize: size,
                signingKeyFingerprint: signed ? Data(data.dropFirst(WSPDFHeader.headerSize).prefix(WSPDFHeader.signingKeyFingerprintSize)) : nil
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
