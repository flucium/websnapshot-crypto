import CryptoKit
import Foundation
import Testing
@testable import WebSnapshotCrypto

struct WSPDFServiceTests {

    private let pdf = Data("%PDF-1.7\n%%EOF".utf8)

    private let key = KeyEncryptionKey(cryptoLibraryID: UUID())

    @Test func readsIndependentVersionOneFixture() throws {

        let context = KeyWrappingContext(
            cryptoLibraryID: try #require(UUID(uuidString: "00010203-0405-0607-0809-0A0B0C0D0E0F")),
            keyID: try #require(UUID(uuidString: "10111213-1415-1617-1819-1A1B1C1D1E1F"))
        )

        let kek = SymmetricKey(data: Data(64..<96))
        let cek = Data(96..<128)
        let wrappingNonce = try AES.GCM.Nonce(data: Data(128..<140))
        let pdfNonce = try AES.GCM.Nonce(data: Data(140..<152))

        var data = Data([
            0x57, 0x53, 0x50, 0x44, 0x46, 0x00, 0x00, 0x00,
            0x00, 0x01, 0x00, 0x58, 0x01, 0x01, 0x00, 0x00
        ])

        data.append(contentsOf: 0..<64)
        data.append(contentsOf: [0, 0, 0, 0, 0, 0, 0, 14])

        var wrappingData = Data("WebSnapshotCrypto/CEK/v1/AES-256-GCM".utf8)

        wrappingData.append(contentsOf: 0..<64)
        wrappingData.append(1)

        let wrapped = try AES.GCM.seal(cek, using: kek, nonce: wrappingNonce, authenticating: wrappingData)

        data.append(try #require(wrapped.combined))

        let sealed = try AES.GCM.seal(pdf, using: SymmetricKey(data: cek), nonce: pdfNonce, authenticating: data)

        data.append(try #require(sealed.combined))

        let fixtureKey = try KeyEncryptionKey(validating: kek, context: context)

        #expect(data.count == 190)
        #expect(try WSPDFService.decrypt(using: fixtureKey, data) == pdf)
    }

    @Test func preservesBinaryContentAndUsesFreshKeys() throws {

        let fileID = UUID()
        let original = pdf + Data(0...255)
        let first = try WSPDFService.encrypt(using: key, original, fileID: fileID)
        let second = try WSPDFService.encrypt(using: key, original, fileID: fileID)

        let header = try WSPDFService.unverifiedHeader(from: first.prefix(88))
        let next = try WSPDFService.unverifiedHeader(from: second)

        #expect(first.count == original.count + 176)
        #expect(header.cryptoLibraryID == key.context.cryptoLibraryID)
        #expect(header.keyID == key.context.keyID)
        #expect(header.fileID == fileID)
        #expect(header.contentID != next.contentID)
        #expect(header.encryptedPDFSize == UInt64(original.count))
        #expect(first[88..<148] != second[88..<148])

        let wrapped = try WrappedKey<ContentEncryptionKey>(combined: Data(first[88..<148]))
        let other = try WrappedKey<ContentEncryptionKey>(combined: Data(second[88..<148]))
        let cek = try KeyWrappingService.unwrap(using: key, wrapped, context: header.contentContext)
        let nextCEK = try KeyWrappingService.unwrap(using: key, other, context: next.contentContext)
        let differentKeys = cek.key != nextCEK.key

        #expect(differentKeys)

        let box = try AES.GCM.SealedBox(combined: first.dropFirst(148))

        #expect(box.ciphertext.count == original.count)
        #expect(try AES.GCM.open(box, using: cek.key, authenticating: first.prefix(148)) == original)

        let slice = (Data([0xff]) + first).dropFirst()

        #expect(try WSPDFService.decrypt(using: key, slice, expectedFileID: fileID, expectedContentID: header.contentID) == original)
        #expect(try WSPDFService.decrypt(using: key, second) == original)
    }

    @Test func rejectsInvalidInputAndMismatchedLengths() throws {

        #expect(throws: CryptoError.missingPDFHeader) {
            try WSPDFService.encrypt(using: key, Data("other".utf8), fileID: UUID())
        }

        let data = try WSPDFService.encrypt(using: key, pdf, fileID: UUID())

        for size in [88, 147, 148, 160, data.count - 1] {

            #expect(throws: CryptoError.invalidWSPDFSize) {
                try WSPDFService.decrypt(using: key, data.prefix(size))
            }
        }

        #expect(throws: CryptoError.invalidWSPDFSize) {
            try WSPDFService.decrypt(using: key, data + Data([0]))
        }

        var modified = data

        modified[87] ^= 1

        #expect(throws: CryptoError.invalidWSPDFSize) {
            try WSPDFService.decrypt(using: key, modified)
        }
    }

    @Test func checksLibraryKeyAndExpectedIdentities() throws {

        let data = try WSPDFService.encrypt(using: key, pdf, fileID: UUID())
        let otherLibrary = KeyEncryptionKey(cryptoLibraryID: UUID())
        let otherKey = KeyEncryptionKey(cryptoLibraryID: key.context.cryptoLibraryID)

        #expect(throws: CryptoError.cryptoLibraryIDMismatch) {
            try WSPDFService.decrypt(using: otherLibrary, data)
        }

        #expect(throws: CryptoError.keyIDMismatch) {
            try WSPDFService.decrypt(using: otherKey, data)
        }

        #expect(throws: CryptoError.fileIDMismatch) {
            try WSPDFService.decrypt(using: key, data, expectedFileID: UUID())
        }

        #expect(throws: CryptoError.contentIDMismatch) {
            try WSPDFService.decrypt(using: key, data, expectedContentID: UUID())
        }
    }

    @Test func rejectsTamperingAcrossBothSealedBoxes() throws {

        let data = try WSPDFService.encrypt(using: key, pdf, fileID: UUID())

        for offset in [48, 64, 88, 100, 132, 148, 160, data.count - 1] {

            var modified = data

            modified[offset] ^= 1

            #expect(throws: CryptoKitError.self) {
                try WSPDFService.decrypt(using: key, modified)
            }
        }
    }

    @Test func authenticatesTheExactWrappedKeyBytes() throws {

        var data = try WSPDFService.encrypt(using: key, pdf, fileID: UUID())

        let header = try WSPDFService.unverifiedHeader(from: data)
        let wrapped = try WrappedKey<ContentEncryptionKey>(combined: Data(data[88..<148]))
        let cek = try KeyWrappingService.unwrap(using: key, wrapped, context: header.contentContext)
        let rewrapped = try KeyWrappingService.wrap(using: key, cek)

        data.replaceSubrange(88..<148, with: rewrapped.combined)

        #expect(throws: CryptoKitError.self) {
            try WSPDFService.decrypt(using: key, data)
        }
    }
}
