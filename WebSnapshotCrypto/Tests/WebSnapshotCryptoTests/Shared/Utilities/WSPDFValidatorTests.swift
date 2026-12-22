import Foundation
import Testing
@testable import WebSnapshotCrypto

struct WSPDFValidatorTests {

    private let header = WSPDFHeader(
        cryptoLibraryID: UUID(),
        keyID: UUID(),
        fileID: UUID(),
        contentID: UUID(),
        encryptedPDFSize: 14
    )

    @Test func rejectsInvalidFormatFields() {

        let fields: [(Int, CryptoError)] = [
            (0, .invalidMagicNumber),
            (7, .invalidMagicNumber),
            (8, .unsupportedWSPDFVersion),
            (9, .unsupportedWSPDFVersion),
            (10, .invalidHeaderSize),
            (11, .invalidHeaderSize),
            (12, .unsupportedCipherSuite),
            (13, .invalidKeyPurpose),
            (14, .unsupportedFlags),
            (15, .unsupportedFlags)
        ]

        for (offset, error) in fields {

            var data = WSPDFBinaryCodec.encode(header)

            data[offset] ^= 1

            #expect(throws: error) {
                try WSPDFService.unverifiedHeader(from: data)
            }
        }
    }

    @Test func rejectsImpossibleAndOversizedLengthsBeforeAllocation() throws {

        var data = WSPDFBinaryCodec.encode(header)

        data.replaceSubrange(80..<88, with: repeatElement(UInt8.max, count: 8))

        #expect(throws: CryptoError.wspdfTooLarge) {
            try WSPDFBinaryCodec.decode(data)
        }

        data.replaceSubrange(80..<88, with: repeatElement(UInt8.zero, count: 8))

        #expect(throws: CryptoError.invalidWSPDFSize) {
            try WSPDFBinaryCodec.decode(data)
        }

        let limit = UInt64(WSPDFService.maximumPDFSize)

        try WSPDFValidator.validatePDFSize(limit)

        #expect(throws: CryptoError.wspdfTooLarge) {
            try WSPDFValidator.validatePDFSize(limit + 1)
        }

        #expect(throws: CryptoError.wspdfTooLarge) {
            try WSPDFValidator.validateSize(Int.max, header: header)
        }
    }

    @Test func requiresExactFileLength() throws {

        try WSPDFValidator.validateSize(190, header: header)

        for size in [0, 88, 147, 148, 160, 175, 176, 189, 191] {

            #expect(throws: CryptoError.invalidWSPDFSize) {
                try WSPDFValidator.validateSize(size, header: header)
            }
        }
    }
}
