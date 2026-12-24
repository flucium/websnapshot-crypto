import CryptoKit
import Foundation
import Testing
@testable import WebSnapshotCrypto

struct CryptoConfigurationServiceTests {
    @Test func roundTripUsesOnlyConfigurationFields() throws {
        let password = "共通のパスワード🔑"
        let configuration = try CryptoConfigurationService.create(password: password)
        let data = try CryptoConfigurationService.encode(configuration)
        let restored = try CryptoConfigurationService.decode(data)
        let key = try CryptoConfigurationService.unlock(restored, password: password)

        #expect(restored == configuration)
        #expect(restored.formatVersion == 1)
        #expect(restored.revision == 1)
        #expect(restored.keyDerivation.iterations == 600_000)
        #expect(restored.keyDerivation.keySize == 256)
        #expect(restored.keyDerivation.salt.count == 16)
        #expect(restored.keyEncryption.encryptedKEK.count == 60)
        #expect(key.context.cryptoLibraryID == configuration.cryptoLibraryID)
        #expect(key.context.keyID == configuration.keyEncryption.keyID)

        let root = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let derivation = try #require(root["keyDerivation"] as? [String: Any])
        let encryption = try #require(root["keyEncryption"] as? [String: Any])
        #expect(Set(root.keys) == Set(["formatVersion", "cryptoLibraryID", "revision", "keyDerivation", "keyEncryption"]))
        #expect(Set(derivation.keys) == Set(["algorithm", "iterations", "keySize", "salt"]))
        #expect(Set(encryption.keys) == Set(["algorithm", "keyID", "encryptedKEK"]))
        #expect(derivation["algorithm"] as? String == "PBKDF2-HMAC-SHA256")
        #expect(encryption["algorithm"] as? String == "AES-256-GCM")
        #expect(derivation["salt"] as? String == configuration.keyDerivation.salt.base64EncodedString())
        #expect(encryption["encryptedKEK"] as? String == configuration.keyEncryption.encryptedKEK.base64EncodedString())
    }

    @Test func unlocksWithRestoredPasswordKey() throws {
        let configuration = try CryptoConfigurationService.create(password: "password")
        let salt = configuration.keyDerivation.salt
        let key = try PasswordKey("password", salt)
        let restored = try PasswordKey(validating: key.key, salt: salt)
        let expected = try CryptoConfigurationService.unlock(configuration, password: "password")
        let actual = try CryptoConfigurationService.unlock(configuration, using: restored)

        #expect(actual.key == expected.key)
        #expect(actual.context == expected.context)

        let mismatched = try PasswordKey(validating: key.key, salt: PDFCryptor.generateSalt())
        #expect(throws: CryptoError.invalidConfiguration) {
            try CryptoConfigurationService.unlock(configuration, using: mismatched)
        }

        let incorrect = try PasswordKey(validating: CryptoKeyService.generateKey(), salt: salt)
        try expectAuthenticationFailure {
            try CryptoConfigurationService.unlock(configuration, using: incorrect)
        }
    }

    @Test func changingPasswordPreservesWrappedContent() throws {
        let original = try CryptoConfigurationService.create(password: "original")
        let kek = try CryptoConfigurationService.unlock(original, password: "original")
        let cek = ContentEncryptionKey(fileID: UUID(), purpose: .pdf)
        let wrappedCEK = try KeyWrappingService.wrap(using: kek, cek)

        let updated = try CryptoConfigurationService.changePassword(original, currentPassword: "original", newPassword: "replacement")
        let data = try CryptoConfigurationService.encode(updated)
        let restored = try CryptoConfigurationService.decode(data)
        let restoredKEK = try CryptoConfigurationService.unlock(restored, password: "replacement")
        let restoredCEK = try KeyWrappingService.unwrap(using: restoredKEK, wrappedCEK, context: cek.context)

        #expect(restored.revision == 2)
        #expect(restoredKEK.context == kek.context)
        #expect(restoredCEK.key == cek.key)
        #expect(restored.keyDerivation.salt != original.keyDerivation.salt)
        #expect(restored.keyEncryption.encryptedKEK != original.keyEncryption.encryptedKEK)
        try expectAuthenticationFailure {
            try CryptoConfigurationService.unlock(restored, password: "original")
        }
    }

    @Test func refusesEmptyOrIncorrectPasswords() throws {
        #expect(throws: CryptoError.emptyPassword) {
            try CryptoConfigurationService.create(password: "")
        }

        let configuration = try CryptoConfigurationService.create(password: "original")
        #expect(throws: CryptoError.emptyPassword) {
            try CryptoConfigurationService.unlock(configuration, password: "")
        }
        #expect(throws: CryptoError.emptyPassword) {
            try CryptoConfigurationService.changePassword(configuration, currentPassword: "original", newPassword: "")
        }
        try expectAuthenticationFailure {
            try CryptoConfigurationService.changePassword(configuration, currentPassword: "wrong", newPassword: "replacement")
        }
    }

    @Test func authenticatesStoredConfiguration() throws {
        let configuration = try CryptoConfigurationService.create(password: "password")
        let data = try CryptoConfigurationService.encode(configuration)
        let root = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
        var derivation = try #require(root["keyDerivation"] as? [String: Any])
        var encryption = try #require(root["keyEncryption"] as? [String: Any])
        var salt = configuration.keyDerivation.salt
        var wrapped = configuration.keyEncryption.encryptedKEK
        salt[0] ^= 1
        wrapped[12] ^= 1

        func check(_ field: String, _ value: Any) throws {
            var changed = root
            changed[field] = value
            let bytes = try JSONSerialization.data(withJSONObject: changed)
            let decoded = try CryptoConfigurationService.decode(bytes)
            try expectAuthenticationFailure {
                try CryptoConfigurationService.unlock(decoded, password: "password")
            }
        }

        try check("cryptoLibraryID", UUID().uuidString)
        try check("revision", 2)
        derivation["salt"] = salt.base64EncodedString()
        try check("keyDerivation", derivation)
        encryption["encryptedKEK"] = wrapped.base64EncodedString()
        try check("keyEncryption", encryption)
        encryption["encryptedKEK"] = configuration.keyEncryption.encryptedKEK.base64EncodedString()
        encryption["keyID"] = UUID().uuidString
        try check("keyEncryption", encryption)
    }

    @Test func preventsRevisionOverflow() throws {
        let passwordKey = try PasswordKey("original", PDFCryptor.generateSalt())
        let kek = KeyEncryptionKey(cryptoLibraryID: UUID())
        let wrapped = try KeyWrappingService.wrap(kek, using: passwordKey, revision: .max)
        let configuration = CryptoConfiguration(
            formatVersion: 1,
            cryptoLibraryID: kek.context.cryptoLibraryID,
            revision: .max,
            keyDerivation: KeyDerivationConfiguration(algorithm: .pbkdf2HMACSHA256, iterations: 600_000, keySize: 256, salt: passwordKey.salt),
            keyEncryption: KeyEncryptionConfiguration(algorithm: .aes256GCM, keyID: kek.context.keyID, encryptedKEK: wrapped.combined)
        )

        #expect(throws: CryptoError.configurationRevisionOverflow) {
            try CryptoConfigurationService.changePassword(configuration, currentPassword: "original", newPassword: "replacement")
        }
    }

    private func expectAuthenticationFailure<Value>(_ operation: () throws -> Value) throws {
        let error = try #require(throws: CryptoKitError.self) {
            try operation()
        }
        guard case .authenticationFailure = error else {
            Issue.record("認証エラーを期待しましたが、別のエラーが発生しました。\(error)")
            return
        }
    }
}
