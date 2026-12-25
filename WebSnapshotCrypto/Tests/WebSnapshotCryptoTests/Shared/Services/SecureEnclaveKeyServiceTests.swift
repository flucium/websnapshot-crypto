#if os(macOS)
import CryptoKit
import Foundation
import LocalAuthentication
import Security
import Testing
@testable import WebSnapshotCrypto

@available(macOS 14, *)
struct TestBiometricKeyProvider: BiometricKeyProvider {

    let key: P256.KeyAgreement.PrivateKey

    let authenticate: @Sendable () async throws -> Void

    init(key: P256.KeyAgreement.PrivateKey = .init(), authenticate: @escaping @Sendable () async throws -> Void = {}) {
        self.key = key
        self.authenticate = authenticate
    }

    func generateKey() -> (publicKey: P256.KeyAgreement.PublicKey, representation: Data) {
        (key.publicKey, key.publicKey.x963Representation)
    }

    func recipient(for configuration: BiometricConfiguration, reason: String) async throws -> HPKE.Recipient {
        try await authenticate()

        return try HPKE.Recipient(
            privateKey: key,
            ciphersuite: SecureEnclaveKeyService.cipherSuite,
            info: SecureEnclaveKeyService.info,
            encapsulatedKey: configuration.encapsulatedKey
        )
    }
}

struct SecureEnclaveKeyServiceTests {

    @available(macOS 14, *)
    @Test func distinguishesUserCancellationFromOtherInterruptions() {
        let userCancel = NSError(domain: LAError.errorDomain, code: LAError.Code.userCancel.rawValue)
        let secureEnclaveCancel = NSError(domain: NSOSStatusErrorDomain, code: Int(errSecUserCanceled))

        for error in [userCancel, secureEnclaveCancel] {
            #expect(SecureEnclaveKeyService.authenticationError(error) as? CryptoError == .biometricAuthenticationCancelledByUser)
        }

        for code in [LAError.Code.appCancel, .systemCancel] {
            let error = NSError(domain: LAError.errorDomain, code: code.rawValue)
            #expect(SecureEnclaveKeyService.authenticationError(error) is CancellationError)
        }
    }

    @available(macOS 14, *)
    @Test func taskCancellationTakesPrecedenceOverUserCancellation() async {
        let cancelled = await Task {
            withUnsafeCurrentTask { task in
                task?.cancel()
            }

            let error = NSError(domain: LAError.errorDomain, code: LAError.Code.userCancel.rawValue)
            return SecureEnclaveKeyService.authenticationError(error) is CancellationError
        }.value

        #expect(cancelled)
    }

    @available(macOS 14, *)
    @Test func cancellingTouchIDAbortsRegistration() async throws {
        let configuration = try CryptoConfigurationService.create(password: "password")
        let provider = TestBiometricKeyProvider {
            throw CryptoError.biometricAuthenticationCancelledByUser
        }

        await #expect(throws: CancellationError.self) {
            try await BiometricConfigurationService.create(configuration, password: "password", reason: "Register", using: provider)
        }
    }

    @available(macOS 14, *)
    @Test func registrationRequiresSuccessfulAuthentication() async throws {
        let configuration = try CryptoConfigurationService.create(password: "password")
        let provider = TestBiometricKeyProvider {
            throw CryptoError.biometryLockout
        }

        await #expect(throws: CryptoError.biometryLockout) {
            try await BiometricConfigurationService.create(configuration, password: "password", reason: "Register", using: provider)
        }
    }

    @available(macOS 14, *)
    @Test func rejectsRecipientWithDifferentKey() async throws {
        let configuration = try CryptoConfigurationService.create(password: "password")
        let provider = TestBiometricKeyProvider()
        let biometric = try await BiometricConfigurationService.create(configuration, password: "password", reason: "Register", using: provider)

        await #expect(throws: CryptoError.invalidBiometricConfiguration) {
            try await BiometricConfigurationService.unlock(configuration, using: biometric, reason: "Unlock", provider: TestBiometricKeyProvider())
        }
    }

    @available(macOS 14, *)
    @Test(.enabled(if: ProcessInfo.processInfo.environment["WEBSNAPSHOT_TEST_TOUCH_ID"] == "1"))
    func restoresSecureEnclaveKeyWithTouchID() async throws {
        try BiometricConfigurationService.checkAvailability()

        let configuration = try CryptoConfigurationService.create(password: "password")
        let biometric = try await BiometricConfigurationService.create(configuration, password: "password", reason: "Test Touch ID registration")
        let data = try BiometricConfigurationService.encode(biometric)
        let restored = try BiometricConfigurationService.decode(data)
        let session = CryptoSession()
        let pdf = Data("%PDF-1.7\n%%EOF".utf8)

        try await session.configure(configuration)
        try await session.unlock(password: "password")
        let encrypted = try await session.encryptWSPDF(pdf, fileID: UUID())
        await session.lock()

        try await session.unlock(biometricConfiguration: restored, reason: "Test encrypted PDF access")
        #expect(try await session.decryptWSPDF(encrypted) == pdf)
        await session.reset()
    }
}
#endif
