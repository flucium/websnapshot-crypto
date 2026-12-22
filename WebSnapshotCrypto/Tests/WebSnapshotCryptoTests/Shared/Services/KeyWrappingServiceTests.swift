import CryptoKit
import Foundation
import Testing
@testable import WebSnapshotCrypto

struct KeyWrappingServiceTests {
    @Test func rewrappingKEKPreservesExistingContentKey() throws {
        let original = try PasswordKey("original", PDFCryptor.generateSalt())
        let replacement = try PasswordKey("replacement", PDFCryptor.generateSalt())
        let kek = KeyEncryptionKey(cryptoLibraryID: UUID())
        let cek = ContentEncryptionKey(fileID: UUID(), purpose: .pdf)
        let wrapped = try KeyWrappingService.wrap(kek, using: original, revision: 1)
        let content = try KeyWrappingService.wrap(using: kek, cek)

        let unlocked = try KeyWrappingService.unwrap(wrapped, using: original, context: kek.context, revision: 1)
        let updated = try KeyWrappingService.wrap(unlocked, using: replacement, revision: 2)
        let restored = try KeyWrappingService.unwrap(updated, using: replacement, context: kek.context, revision: 2)
        let restoredCEK = try KeyWrappingService.unwrap(using: restored, content, context: cek.context)
        #expect(restoredCEK.key == cek.key)
        #expect(restored.context == kek.context)
        try expectAuthenticationFailure {
            try KeyWrappingService.unwrap(updated, using: original, context: kek.context, revision: 2)
        }
    }

    @Test func rejectsWrongPasswordAndConfiguration() throws {
        let salt = PDFCryptor.generateSalt()
        let passwordKey = try PasswordKey("password", salt)
        let wrongPassword = try PasswordKey("wrong", salt)
        let kek = KeyEncryptionKey(cryptoLibraryID: UUID())
        let wrapped = try KeyWrappingService.wrap(kek, using: passwordKey, revision: 1)
        let context = kek.context

        try expectAuthenticationFailure {
            try KeyWrappingService.unwrap(wrapped, using: wrongPassword, context: context, revision: 1)
        }
        try expectAuthenticationFailure {
            try KeyWrappingService.unwrap(wrapped, using: passwordKey, context: context, revision: 2)
        }
        for changed in [
            KeyWrappingContext(cryptoLibraryID: UUID(), keyID: context.keyID),
            KeyWrappingContext(cryptoLibraryID: context.cryptoLibraryID, keyID: UUID())
        ] {
            try expectAuthenticationFailure {
                try KeyWrappingService.unwrap(wrapped, using: passwordKey, context: changed, revision: 1)
            }
        }
    }

    @Test func rejectsWrongKEKAndContentContext() throws {
        let kek = KeyEncryptionKey(cryptoLibraryID: UUID())
        let wrongKey = try KeyEncryptionKey(validating: CryptoKeyService.generateKey(), context: kek.context)
        let cek = ContentEncryptionKey(fileID: UUID(), purpose: .pdf)
        let wrapped = try KeyWrappingService.wrap(using: kek, cek)
        let context = cek.context

        try expectAuthenticationFailure {
            try KeyWrappingService.unwrap(using: wrongKey, wrapped, context: context)
        }
        for changed in [
            KeyWrappingContext.Content(fileID: UUID(), contentID: context.contentID, purpose: .pdf),
            KeyWrappingContext.Content(fileID: context.fileID, contentID: UUID(), purpose: .pdf),
            KeyWrappingContext.Content(fileID: context.fileID, contentID: context.contentID, purpose: .metadata)
        ] {
            try expectAuthenticationFailure {
                try KeyWrappingService.unwrap(using: kek, wrapped, context: changed)
            }
        }
    }

    @Test func rejectsReassignedKeyAndLibraryIdentifiers() throws {
        let kek = KeyEncryptionKey(cryptoLibraryID: UUID())
        let cek = ContentEncryptionKey(fileID: UUID(), purpose: .metadata)
        let wrapped = try KeyWrappingService.wrap(using: kek, cek)

        for changed in [
            KeyWrappingContext(cryptoLibraryID: UUID(), keyID: kek.context.keyID),
            KeyWrappingContext(cryptoLibraryID: kek.context.cryptoLibraryID, keyID: UUID())
        ] {
            let reassigned = try KeyEncryptionKey(validating: kek.key, context: changed)
            try expectAuthenticationFailure {
                try KeyWrappingService.unwrap(using: reassigned, wrapped, context: cek.context)
            }
        }
    }

    @Test func usesFreshNoncesAndRejectsTampering() throws {
        let passwordKey = try PasswordKey("password", PDFCryptor.generateSalt())
        let kek = KeyEncryptionKey(cryptoLibraryID: UUID())
        let cek = ContentEncryptionKey(fileID: UUID(), purpose: .thumbnail)
        let wrappedKEK = try KeyWrappingService.wrap(kek, using: passwordKey, revision: 1)
        let wrappedCEK = try KeyWrappingService.wrap(using: kek, cek)
        let secondKEK = try KeyWrappingService.wrap(kek, using: passwordKey, revision: 1)
        let secondCEK = try KeyWrappingService.wrap(using: kek, cek)
        #expect(wrappedKEK.combined.count == 60)
        #expect(wrappedCEK.combined.count == 60)
        #expect(wrappedKEK.combined.prefix(12) != secondKEK.combined.prefix(12))
        #expect(wrappedCEK.combined.prefix(12) != secondCEK.combined.prefix(12))

        for offset in [0, 12, 59] {
            var kekBytes = wrappedKEK.combined
            var cekBytes = wrappedCEK.combined
            kekBytes[offset] ^= 1
            cekBytes[offset] ^= 1
            let modifiedKEK = try WrappedKey<KeyEncryptionKey>(combined: kekBytes)
            let modifiedCEK = try WrappedKey<ContentEncryptionKey>(combined: cekBytes)
            try expectAuthenticationFailure {
                try KeyWrappingService.unwrap(modifiedKEK, using: passwordKey, context: kek.context, revision: 1)
            }
            try expectAuthenticationFailure {
                try KeyWrappingService.unwrap(using: kek, modifiedCEK, context: cek.context)
            }
        }
    }

    @Test(arguments: [0, 32, 59, 61])
    func rejectsMalformedWrappedKeys(byteCount: Int) {
        let bytes = Data(repeating: 0, count: byteCount)
        #expect(throws: CryptoError.invalidWrappedKeySize) {
            try WrappedKey<KeyEncryptionKey>(combined: bytes)
        }
        #expect(throws: CryptoError.invalidWrappedKeySize) {
            try WrappedKey<ContentEncryptionKey>(combined: bytes)
        }
    }

    private func expectAuthenticationFailure<Key>(_ operation: () throws -> Key) throws {
        let error = try #require(throws: CryptoKitError.self) {
            try operation()
        }
        guard case .authenticationFailure = error else {
            Issue.record("認証エラーを期待しましたが、別のエラーが発生しました。\(error)")
            return
        }
    }
}
