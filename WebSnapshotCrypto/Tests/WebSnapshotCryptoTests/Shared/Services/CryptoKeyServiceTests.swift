import CryptoKit
import Foundation
import Testing
@testable import WebSnapshotCrypto

struct CryptoKeyServiceTests {
    @Test func generatesIndependentKeysAndIdentifiers() {
        let libraryID = UUID()
        let fileID = UUID()
        let firstKEK = KeyEncryptionKey(cryptoLibraryID: libraryID)
        let secondKEK = KeyEncryptionKey(cryptoLibraryID: libraryID)
        let firstCEK = ContentEncryptionKey(fileID: fileID, purpose: .pdf)
        let secondCEK = ContentEncryptionKey(fileID: fileID, purpose: .pdf)
        #expect(firstKEK.key.bitCount == 256)
        #expect(firstCEK.key.bitCount == 256)
        #expect(firstKEK.key != secondKEK.key)
        #expect(firstCEK.key != secondCEK.key)
        #expect(firstKEK.context.keyID != secondKEK.context.keyID)
        #expect(firstCEK.context.contentID != secondCEK.context.contentID)
    }

    @Test(arguments: [16, 24, 31, 33])
    func rejectsInvalidRestoredKeys(byteCount: Int) {
        let key = SymmetricKey(data: Data(repeating: 0, count: byteCount))
        let library = KeyWrappingContext(cryptoLibraryID: UUID(), keyID: UUID())
        let content = KeyWrappingContext.Content(fileID: UUID(), contentID: UUID(), purpose: .pdf)
        #expect(throws: CryptoError.invalidKeySize) {
            try KeyEncryptionKey(validating: key, context: library)
        }
        #expect(throws: CryptoError.invalidKeySize) {
            try ContentEncryptionKey(validating: key, context: content)
        }
    }

    @Test func generatesValid256BitKey() throws {
        let key = CryptoKeyService.generateKey()
        #expect(key.bitCount == 256)
        try CryptoKeyService.validate(key)
    }

    @Test func acceptsImported256BitKey() throws {
        let key = SymmetricKey(data: Data(repeating: 0, count: 32))
        try CryptoKeyService.validate(key)
    }
}
