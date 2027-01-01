#if os(macOS)
import CryptoKit
import Foundation
import Testing
@testable import WebSnapshotCrypto

struct BiometricConfigurationServiceTests {

    private static let configuration = Result {
        try CryptoConfigurationService.create(password: "password")
    }

    @available(macOS 14, *)
    @Test func roundTripRestoresOriginalKey() async throws {
        let configuration = try Self.configuration.get()
        let provider = TestBiometricKeyProvider()
        let biometric = try await BiometricConfigurationService.create(configuration, password: "password", reason: "Register", using: provider)
        let data = try BiometricConfigurationService.encode(biometric)
        let restored = try BiometricConfigurationService.decode(data)
        let root = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])

        #expect(Set(root.keys) == Set(["formatVersion", "cryptoLibraryID", "keyID", "revision", "privateKeyRepresentation", "encapsulatedKey", "encryptedPasswordKey"]))
        #expect(restored == biometric)
        #expect(restored.formatVersion == 1)
        #expect(restored.cryptoLibraryID == configuration.cryptoLibraryID)
        #expect(restored.keyID == configuration.keyEncryption.keyID)
        #expect(restored.revision == configuration.revision)
        #expect(restored.encryptedPasswordKey.count == 48)

        let expected = try CryptoConfigurationService.unlock(configuration, password: "password")
        let actual = try await BiometricConfigurationService.unlock(configuration, using: restored, reason: "Unlock", provider: provider)
        #expect(actual.context == expected.context)
        #expect(actual.key == expected.key)
    }

    @available(macOS 14, *)
    @Test func rejectsEmptyAuthenticationReasons() async throws {
        let configuration = try Self.configuration.get()
        let biometric = try await BiometricConfigurationService.create(configuration, password: "password", reason: "Register", using: TestBiometricKeyProvider())
        let provider = TestBiometricKeyProvider {
            Issue.record("Unexpected authentication request")
        }

        await #expect(throws: CryptoError.invalidAuthenticationReason) {
            try await BiometricConfigurationService.create(configuration, password: "password", reason: "", using: provider)
        }

        await #expect(throws: CryptoError.invalidAuthenticationReason) {
            try await BiometricConfigurationService.unlock(configuration, using: biometric, reason: "  \n", provider: provider)
        }
    }

    @available(macOS 14, *)
    @Test func rejectsIncorrectPasswordBeforeAuthentication() async throws {
        let configuration = try Self.configuration.get()
        let provider = TestBiometricKeyProvider {
            Issue.record("Unexpected authentication request")
        }

        await #expect(throws: CryptoKitError.self) {
            try await BiometricConfigurationService.create(configuration, password: "incorrect", reason: "Register", using: provider)
        }
    }

    @available(macOS 14, *)
    @Test func rejectsInvalidRegistrationData() async throws {
        let configuration = try Self.configuration.get()
        let biometric = try await BiometricConfigurationService.create(configuration, password: "password", reason: "Register", using: TestBiometricKeyProvider())
        let data = try BiometricConfigurationService.encode(biometric)
        let root = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])

        func check(_ field: String, _ value: Any, error: CryptoError = .invalidBiometricConfiguration) throws {
            var changed = root
            changed[field] = value
            let bytes = try JSONSerialization.data(withJSONObject: changed)
            #expect(throws: error) {
                try BiometricConfigurationService.decode(bytes)
            }
        }

        try check("formatVersion", 3, error: .unsupportedBiometricConfigurationVersion)
        try check("formatVersion", 2)
        try check("revision", 0)
        try check("privateKeyRepresentation", "")
        try check("privateKeyRepresentation", Data(repeating: 1, count: 8193).base64EncodedString())
        try check("encapsulatedKey", Data(repeating: 0, count: 65).base64EncodedString())
        try check("encryptedPasswordKey", Data(repeating: 0, count: 47).base64EncodedString())

        for invalid in [Data(), Data("{}".utf8), Data(repeating: 0, count: 16385)] {
            #expect(throws: CryptoError.invalidBiometricConfiguration) {
                try BiometricConfigurationService.decode(invalid)
            }
        }
    }

    @available(macOS 14, *)
    @Test func rejectsMismatchedIdentitiesAndPasswordChangesBeforeAuthentication() async throws {
        let configuration = try Self.configuration.get()
        let biometric = try await BiometricConfigurationService.create(configuration, password: "password", reason: "Register", using: TestBiometricKeyProvider())
        let data = try BiometricConfigurationService.encode(biometric)
        let root = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let provider = TestBiometricKeyProvider {
            Issue.record("Unexpected authentication request")
        }

        for field in ["cryptoLibraryID", "keyID"] {
            var changed = root
            changed[field] = UUID().uuidString
            let bytes = try JSONSerialization.data(withJSONObject: changed)
            let other = try BiometricConfigurationService.decode(bytes)

            await #expect(throws: CryptoError.biometricConfigurationMismatch) {
                try await BiometricConfigurationService.unlock(configuration, using: other, reason: "Unlock", provider: provider)
            }
        }

        let updated = try CryptoConfigurationService.changePassword(configuration, currentPassword: "password", newPassword: "updated")
        await #expect(throws: CryptoError.biometricConfigurationMismatch) {
            try await BiometricConfigurationService.unlock(updated, using: biometric, reason: "Unlock", provider: provider)
        }
    }

    @available(macOS 14, *)
    @Test func authenticatesRegistrationAndEncryptionSettings() async throws {
        let configuration = try Self.configuration.get()
        let provider = TestBiometricKeyProvider()
        let biometric = try await BiometricConfigurationService.create(configuration, password: "password", reason: "Register", using: provider)
        let data = try BiometricConfigurationService.encode(biometric)
        let root = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])

        for field in ["privateKeyRepresentation", "encryptedPasswordKey"] {
            var changed = root
            let value = try #require(root[field] as? String)
            var bytes = try #require(Data(base64Encoded: value))
            bytes[0] ^= 1
            changed[field] = bytes.base64EncodedString()
            let encoded = try JSONSerialization.data(withJSONObject: changed)
            let other = try BiometricConfigurationService.decode(encoded)

            await #expect(throws: CryptoError.invalidBiometricConfiguration) {
                try await BiometricConfigurationService.unlock(configuration, using: other, reason: "Unlock", provider: provider)
            }
        }

        var encryptedKEK = configuration.keyEncryption.encryptedKEK
        encryptedKEK[0] ^= 1
        let changed = CryptoConfiguration(
            formatVersion: configuration.formatVersion,
            cryptoLibraryID: configuration.cryptoLibraryID,
            revision: configuration.revision,
            keyDerivation: configuration.keyDerivation,
            keyEncryption: KeyEncryptionConfiguration(algorithm: .aes256GCM, keyID: configuration.keyEncryption.keyID, encryptedKEK: encryptedKEK)
        )
        await #expect(throws: CryptoError.invalidBiometricConfiguration) {
            try await BiometricConfigurationService.unlock(changed, using: biometric, reason: "Unlock", provider: provider)
        }
    }
}
#endif
