// ===
// macOS
// ===
#if os(macOS)
import Foundation
import CryptoKit
import LocalAuthentication
import Security

@available(macOS 14, *)
protocol BiometricKeyProvider: Sendable {

    func generateKey() throws -> (publicKey: P256.KeyAgreement.PublicKey, representation: Data)

    func recipient(for configuration: BiometricConfiguration, reason: String) async throws -> HPKE.Recipient
}

@available(macOS 14, *)
struct SecureEnclaveKeyService: BiometricKeyProvider {

    static let cipherSuite = HPKE.Ciphersuite.P256_SHA256_AES_GCM_256

    // WebSnapshotCrypto/PasswordKey/v1/HPKE-P256-SHA256-AES-256-GCM
    //  HPKE
    //  P256
    //  SHA256
    //  AES 256bit GCM mode
    static let info = Data("WebSnapshotCrypto/PasswordKey/v1/HPKE-P256-SHA256-AES-256-GCM".utf8)

    static func checkAvailability() throws {

        try checkAvailability(LAContext())
    }

    
    func generateKey() throws -> (publicKey: P256.KeyAgreement.PublicKey, representation: Data) {

        try Self.checkAvailability()

        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet], nil
        ) else {
            
            throw CryptoError.biometricKeyUnavailable
            
        }

        do {
            
            // SecureEnclave
            //  P256
            let key = try SecureEnclave.P256.KeyAgreement.PrivateKey( compactRepresentable: false, accessControl: access, authenticationContext: nil)

            return (key.publicKey, key.dataRepresentation)
            
        } catch {
            throw Self.authenticationError(error)
        }
    }

    func recipient(for configuration: BiometricConfiguration, reason: String) async throws -> HPKE.Recipient {

        let authentication = Authentication(reason: reason)

        defer {
            authentication.context.invalidate()
        }

        try Self.checkAvailability(authentication.context)

        return try await withTaskCancellationHandler {
            
            try Task.checkCancellation()

            do {
                
                // deviceOwnerAuthenticationWithBiometrics
                let authenticated = try await authentication.context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason )

                guard authenticated else {
                    throw CryptoError.biometricAuthenticationFailed
                }

                try Task.checkCancellation()

                // PrivateKey Key
                //  SecureEnclave
                //  P256
                let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation:configuration.privateKeyRepresentation, authenticationContext: authentication.context )

                // HPKE Recipient
                return try HPKE.Recipient(privateKey: key, ciphersuite: Self.cipherSuite, info: Self.info, encapsulatedKey: configuration.encapsulatedKey )
                
            } catch {
                throw Self.authenticationError(error)
            }
            
        } onCancel: {
            authentication.context.invalidate()
        }
    }

    private static func checkAvailability(_ context: LAContext) throws {

        guard SecureEnclave.isAvailable else {
            throw CryptoError.secureEnclaveUnavailable
        }

        var error: NSError?

        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else {
            
            if let error {
                throw authenticationError(error)
            }

            throw CryptoError.biometryUnavailable
        }

        guard context.biometryType == .touchID else {
            throw CryptoError.biometryUnavailable
        }
    }
    
    // ===
    // Authentication error
    // ===
    static func authenticationError(_ error: any Error) -> any Error {

        if Task.isCancelled || error is CancellationError {
            return CancellationError()
        }

        if let error = error as? CryptoError {
            return error
        }

        if let error = error as? LAError {
            
            switch error.code {
            
            // ===
            // Biometric authentication
            //  cancelled by user
            // ===
            case .userCancel:
                return CryptoError.biometricAuthenticationCancelledByUser

            case .appCancel, .systemCancel:
                return CancellationError()
            
            case .biometryNotEnrolled:
                return CryptoError.biometryNotEnrolled
            
            case .biometryLockout:
                return CryptoError.biometryLockout
            
            case .authenticationFailed, .userFallback:
                return CryptoError.biometricAuthenticationFailed
            
            default:
                return CryptoError.biometryUnavailable
            }
        }

        let status = error as NSError

        if status.domain == NSOSStatusErrorDomain {
            switch status.code {
            
                
            // ===
            // Biometric authentication
            //  cancelled by user
            // ===
            case Int(errSecUserCanceled):
                return CryptoError.biometricAuthenticationCancelledByUser
            
            case Int(errSecAuthFailed):
                return CryptoError.biometricAuthenticationFailed
            
            default:
                break
            
            }
        }

        return CryptoError.biometricKeyUnavailable
    }

    private final class Authentication: @unchecked Sendable {

        let context = LAContext()

        init(reason: String) {

            context.localizedReason = reason

            context.localizedFallbackTitle = ""
        }
    }
}

// ===
// macOS 26
// ===
@available(macOS 26, *)
extension SecureEnclaveKeyService: PQBiometricKeyProvider {
    
    func generatePQKey() throws -> (publicKey: MLKEM1024.PublicKey, representation: Data) {
        
        // check availability
        try Self.checkAvailability()
        
        // sec access control Create-with-flags
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet], nil) else {
            
            throw CryptoError.biometricKeyUnavailable
            
        }
        
        do {
            
            // Secure Enclave
            //  MLKEM1024
            //      Private key
            let key = try SecureEnclave.MLKEM1024.PrivateKey(accessControl: access)
        
            //  Key: public key
            //      data representation
            return (key.publicKey, key.dataRepresentation)
            
        } catch {
            throw Self.authenticationError(error)
        }
    }

    func decapsulate(_ biometric: BiometricConfiguration, reason: String) async throws -> SymmetricKey {
       
        // Authentication
        let authentication = Authentication(reason: reason)
       
        defer {
            // authentication:
            //  invalidate
            authentication.context.invalidate()
        }
        
        try Self.checkAvailability(authentication.context)
        
        return try await withTaskCancellationHandler {
        
            do {
            
                // Task:
                //  check cancellation
                try Task.checkCancellation()
                
                // authenticated (try await)
                let authenticated = try await authentication.context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason:reason)
                
                // Authenticated
                //  CryptoError: biometricAuthenticationFailed
                guard authenticated else {
                    throw CryptoError.biometricAuthenticationFailed
                }
                
                // Task:
                //  check cancellation
                try Task.checkCancellation()
                
                // Secure Enclave
                //  MLKEM1024
                //      private key
                let key = try SecureEnclave.MLKEM1024.PrivateKey(dataRepresentation: biometric.privateKeyRepresentation, authenticationContext: authentication.context)
                
                // From
                //  public key raw representation:
                //      CryptoError: invalidBiometricConfiguration
                guard key.publicKey.rawRepresentation == biometric.recipientPublicKey else {
                    throw CryptoError.invalidBiometricConfiguration
                }
                
                // Secret
                let secret = try key.decapsulate(biometric.encapsulatedKey)
                
                
                // Task:
                //  check cancellation
                try Task.checkCancellation()
                
                return secret
                
            } catch {
                throw Self.authenticationError(error)
            }
            
        } onCancel: {
        
            // Authentication
            //  invalidate
            authentication.context.invalidate()
        }
    }
}
#endif
