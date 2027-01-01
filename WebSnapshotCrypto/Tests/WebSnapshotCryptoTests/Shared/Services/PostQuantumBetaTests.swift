#if os(macOS)
import Foundation
import CryptoKit
import Testing
@testable import WebSnapshotCrypto

@available(macOS 26, *)
private struct TestPQProvider: PQBiometricKeyProvider {
    let key: MLKEM1024.PrivateKey
    let authenticate: @Sendable () async throws -> Void

    init(authenticate: @escaping @Sendable () async throws -> Void = {}) throws {
        key = try MLKEM1024.PrivateKey()
        self.authenticate = authenticate
    }

    func generatePQKey() -> (publicKey: MLKEM1024.PublicKey, representation: Data) {
        (key.publicKey, key.publicKey.rawRepresentation)
    }

    func decapsulate(_ biometric: BiometricConfiguration, reason: String) async throws -> SymmetricKey {
        try await authenticate()
        guard key.publicKey.rawRepresentation == biometric.recipientPublicKey else {
            throw CryptoError.invalidBiometricConfiguration
        }
        return try key.decapsulate(biometric.encapsulatedKey)
    }
}

@available(macOS 26, *)
private struct TestSigner: WSPDFSigner {
    let key: MLDSA87.PrivateKey
    init() throws { key = try MLDSA87.PrivateKey() }
    var publicKey: MLDSA87.PublicKey { key.publicKey }
    func signature(for data: Data, context: Data) throws -> Data { try key.signature(for: data, context: context) }
}

struct PostQuantumBetaTests {
    private let pdf = Data("%PDF-1.7\n%%EOF".utf8)

    @Test func migratesLegacyBiometricWithoutChangingKEKOrExistingWSPDF() async throws {
        guard #available(macOS 26, *) else { return }
        let configuration = try CryptoConfigurationService.create(password: "password")
        let legacy = try await BiometricConfigurationService.create(configuration, password: "password", reason: "Register", using: TestBiometricKeyProvider())
        let expected = try CryptoConfigurationService.unlock(configuration, password: "password")
        let fileID = UUID()
        let oldFile = try WSPDFService.encrypt(using: expected, pdf, fileID: fileID)
        let provider = try TestPQProvider()
        let migrated = try await BiometricConfigurationService.migrate(configuration, from: legacy, password: "password", reason: "Migrate", using: provider)
        let restored = try BiometricConfigurationService.decode(BiometricConfigurationService.encode(migrated))
        #expect(restored == migrated)
        #expect(restored.formatVersion == 2)
        #expect(restored.algorithm == .mlkem1024HKDFSHA512AES256GCM)
        #expect(restored.privateKeyRepresentation.count > 0)
        #expect(restored.recipientPublicKey?.count == 1568)
        #expect(restored.encapsulatedKey.count == 1568)
        #expect(restored.encryptedPasswordKey.count == 60)
        #expect(restored.keyID == legacy.keyID)
        #expect(restored.revision == legacy.revision)
        let actual = try await PQBiometricConfigurationService.unlock(configuration, using: restored, reason: "Unlock", provider: provider)
        #expect(actual.context == expected.context)
        #expect(actual.key == expected.key)
        #expect(try WSPDFService.decrypt(using: actual, oldFile, expectedFileID: fileID) == pdf)

        await #expect(throws: CryptoError.unsupportedBiometricConfigurationVersion) {
            try await BiometricConfigurationService.unlock(configuration, using: legacy, reason: "Unlock", requirePostQuantum: true)
        }

        let session = CryptoSession()
        try await session.configure(configuration)
        try await session.unlock(biometricConfiguration: restored, reason: "Unlock", using: provider)
        let signer = try TestSigner()
        let signed = try await session.encryptSignedWSPDF(pdf, fileID: fileID, signer: signer)
        #expect(try await session.decryptSignedWSPDF(signed, trustedPublicKey: signer.publicKey.rawRepresentation) == pdf)
        await session.lock()
        await #expect(throws: CryptoError.sessionLocked) {
            try await session.encryptSignedWSPDF(pdf, fileID: fileID, signer: signer)
        }
    }

    @Test func rejectsMalformedOrTamperedPQRegistrationAndCancellation() async throws {
        guard #available(macOS 26, *) else { return }
        let configuration = try CryptoConfigurationService.create(password: "password")
        let provider = try TestPQProvider()
        let biometric = try await PQBiometricConfigurationService.create(configuration, password: "password", reason: "Register", using: provider)
        let encoded = try BiometricConfigurationService.encode(biometric)
        let root = try #require(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        for field in ["privateKeyRepresentation", "encapsulatedKey", "recipientPublicKey", "encryptedPasswordKey"] {
            var changed = root
            let value = try #require(root[field] as? String)
            var bytes = try #require(Data(base64Encoded: value))
            bytes[0] ^= 1
            changed[field] = bytes.base64EncodedString()
            let modified = try BiometricConfigurationService.decode(JSONSerialization.data(withJSONObject: changed))
            await #expect(throws: CryptoError.invalidBiometricConfiguration) {
                try await PQBiometricConfigurationService.unlock(configuration, using: modified, reason: "Unlock", provider: provider)
            }
        }
        for field in ["algorithm", "recipientPublicKey"] {
            var changed = root
            changed[field] = nil
            #expect(throws: CryptoError.invalidBiometricConfiguration) {
                try BiometricConfigurationService.decode(JSONSerialization.data(withJSONObject: changed))
            }
        }
        let other = try TestPQProvider()
        await #expect(throws: CryptoError.invalidBiometricConfiguration) {
            try await PQBiometricConfigurationService.unlock(configuration, using: biometric, reason: "Unlock", provider: other)
        }
        let updated = try CryptoConfigurationService.changePassword(configuration, currentPassword: "password", newPassword: "updated")
        await #expect(throws: CryptoError.biometricConfigurationMismatch) {
            try await PQBiometricConfigurationService.unlock(updated, using: biometric, reason: "Unlock", provider: provider)
        }
        let cancelled = try TestPQProvider { throw CryptoError.biometricAuthenticationCancelledByUser }
        await #expect(throws: CancellationError.self) {
            try await PQBiometricConfigurationService.create(configuration, password: "password", reason: "Register", using: cancelled)
        }
    }

    @Test func signedWSPDFRequiresTrustedKeyAndAuthenticatesEntireContainer() throws {
        guard #available(macOS 26, *) else { return }
        let kek = KeyEncryptionKey(cryptoLibraryID: UUID())
        let signer = try TestSigner()
        let publicKey = signer.publicKey.rawRepresentation
        let unrelatedKey = try TestSigner().publicKey.rawRepresentation
        let fileID = UUID()
        let signed = try WSPDFService.encryptSigned(using: kek, pdf, fileID: fileID, signer: signer)
        let header = try WSPDFService.verifySignedWSPDF(signed, trustedPublicKey: publicKey)
        #expect(header.version == 2)
        #expect(header.isSigned)
        #expect(header.encodedSize == 152)
        #expect(header.signingKeyFingerprint == Data(SHA512.hash(data: publicKey)))
        #expect(signed.count == pdf.count + 176 + 64 + 4627)
        #expect(try WSPDFService.decryptSigned(using: kek, signed, trustedPublicKey: publicKey, expectedFileID: fileID) == pdf)
        #expect(throws: CryptoError.signatureRequired) { try WSPDFService.decrypt(using: kek, signed) }
        #expect(throws: CryptoError.signingKeyMismatch) { try WSPDFService.verifySignedWSPDF(signed, trustedPublicKey: unrelatedKey) }
        #expect(throws: CryptoError.invalidWSPDFSize) { try WSPDFService.verifySignedWSPDF(signed.dropLast(), trustedPublicKey: publicKey) }
        #expect(throws: CryptoError.invalidWSPDFSize) { try WSPDFService.verifySignedWSPDF(signed + Data([0]), trustedPublicKey: publicKey) }
        for offset in [16, 32, 48, 64, 152, 211, 212, 240, signed.count - 1] {
            var tampered = signed
            tampered[offset] ^= 1
            #expect(throws: CryptoError.invalidSignature) { try WSPDFService.verifySignedWSPDF(tampered, trustedPublicKey: publicKey) }
        }
        var fingerprintChanged = signed
        fingerprintChanged[88] ^= 1
        #expect(throws: CryptoError.signingKeyMismatch) { try WSPDFService.verifySignedWSPDF(fingerprintChanged, trustedPublicKey: publicKey) }
        let unsigned = try WSPDFService.encrypt(using: kek, pdf, fileID: fileID)
        #expect(throws: CryptoError.signatureRequired) { try WSPDFService.verifySignedWSPDF(unsigned, trustedPublicKey: publicKey) }
        #expect(throws: CryptoError.signatureRequired) { try WSPDFService.decryptSigned(using: kek, unsigned, trustedPublicKey: publicKey) }
        var unaligned = Data([0, 1, 2])
        unaligned.append(signed)
        #expect(try WSPDFService.decryptSigned(using: kek, unaligned.dropFirst(3), trustedPublicKey: publicKey) == pdf)
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["WEBSNAPSHOT_TEST_SECURE_ENCLAVE_SIGNING"] == "1"))
    func secureEnclaveSigningKeyRoundTrip() async throws {
        guard #available(macOS 26, *) else { return }
        let key = try WSPDFSigningKey()
        let restored = try WSPDFSigningKey(dataRepresentation: key.dataRepresentation, trustedPublicKey: key.publicKeyRepresentation)
        let configuration = try CryptoConfigurationService.create(password: "password")
        let session = CryptoSession()
        try await session.configure(configuration)
        try await session.unlock(password: "password")
        let data = try await session.encryptSignedWSPDF(pdf, fileID: UUID(), signingKey: restored)
        #expect(try await session.decryptSignedWSPDF(data, trustedPublicKey: key.publicKeyRepresentation) == pdf)
        await session.lock()
    }
}
#endif
