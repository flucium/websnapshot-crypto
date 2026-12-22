import Foundation
import Testing
@testable import WebSnapshotCrypto

struct WSPDFBinaryCodecTests {

    @Test func versionOneUsesFixedOffsetsAndBigEndianIntegers() throws {

        let header = WSPDFHeader(
            cryptoLibraryID: try #require(UUID(uuidString: "00010203-0405-0607-0809-0A0B0C0D0E0F")),
            keyID: try #require(UUID(uuidString: "10111213-1415-1617-1819-1A1B1C1D1E1F")),
            fileID: try #require(UUID(uuidString: "20212223-2425-2627-2829-2A2B2C2D2E2F")),
            contentID: try #require(UUID(uuidString: "30313233-3435-3637-3839-3A3B3C3D3E3F")),
            encryptedPDFSize: 0x01020304
        )

        var expected = Data([
            0x57, 0x53, 0x50, 0x44, 0x46, 0x00, 0x00, 0x00,
            0x00, 0x01, 0x00, 0x58, 0x01, 0x01, 0x00, 0x00
        ])

        expected.append(contentsOf: 0..<64)
        expected.append(contentsOf: [0, 0, 0, 0, 1, 2, 3, 4])

        let data = WSPDFBinaryCodec.encode(header)

        #expect(data.count == 88)
        #expect(data == expected)
        #expect(try WSPDFBinaryCodec.decode(expected) == header)
    }

    @Test func readsOnlyTheHeaderFromAnUnalignedSlice() throws {

        let header = WSPDFHeader(
            cryptoLibraryID: UUID(),
            keyID: UUID(),
            fileID: UUID(),
            contentID: UUID(),
            encryptedPDFSize: 4096
        )

        var data = Data([1, 2, 3])

        data.append(WSPDFBinaryCodec.encode(header))
        data.append(contentsOf: [4, 5, 6])

        #expect(try WSPDFService.unverifiedHeader(from: data.dropFirst(3)) == header)
    }

    @Test func rejectsEveryIncompleteHeader() {

        let data = Data(repeating: 0, count: 88)

        for size in 0..<88 {

            #expect(throws: CryptoError.invalidWSPDFHeader) {
                try WSPDFBinaryCodec.decode(data.prefix(size))
            }
        }
    }
}
