// ===
// macOS
// ===
#if os(macOS)
import Foundation
import CryptoKit

// ===
// macOS 26
// ===
@available(macOS 26, *)
protocol PQBiometricKeyProvider: Sendable {
    
    func generatePQKey() throws -> (publicKey: MLKEM1024.PublicKey, representation: Data)
    
    func decapsulate(_ biometric: BiometricConfiguration, reason: String) async throws -> SymmetricKey
}


// ===
// macOS 26
// ===
@available(macOS 26, *)
enum PQBiometricConfigurationService {
    
    // v2
    private static let domain = Data("WebSnapshotCrypto/PasswordKey/v2/ML-KEM-1024/HKDF-SHA512/AES-256-GCM".utf8)
    
    // v2
    private static let kdfInfo = Data("WebSnapshotCrypto/PasswordKey/v2/wrapping-key".utf8)

    @concurrent
    static func create(_ configuration: CryptoConfiguration, password: String, reason: String, using provider: any PQBiometricKeyProvider) async throws -> BiometricConfiguration {
        
        // Task
        //  check cancellation
        try Task.checkCancellation()
        
        try validateReason(reason)
        
        // Crypto configuration service
        try CryptoConfigurationService.validate(configuration)
        
        // password key
        let passwordKey = try PasswordKey(password, configuration.keyDerivation.salt)
        
        // expected key encryption key
        let expectedKEK = try CryptoConfigurationService.unlock(configuration, using: passwordKey)
        
        // Task
        //  check cancellation
        try Task.checkCancellation()
        
        // Generate PQ-Key
        let generated = try provider.generatePQKey()
        
        
        // Public key
        let publicKey = generated.publicKey.rawRepresentation
        
        // Public key
        //  result
        let result = try generated.publicKey.encapsulate()
        
        // Transcript
        //  publicKey
        let transcript = transcript(configuration, representation: generated.representation, publicKey: publicKey, encapsulated: result.encapsulated)
        
        // wrapping key
        let wrappingKey = deriveKey(result.sharedSecret, transcript: transcript)
        
        // Sealed
        //  AES GCM mode (256bit)
        let sealed = try passwordKey.key.withUnsafeBytes {
            try AES.GCM.seal($0, using: wrappingKey, authenticating: transcript)
        }
        
        guard let combined = sealed.combined else {
            throw CryptoError.combinedRepresentationUnavailable
        }
        
        // Biometric configuration
        //  format version
        //  revision
        //  crypto library id
        //  key id
        //  privateKey representation
        //  encapsulated key
        //  encrypted password key
        //  algorithm
        //  recipient public key
        let biometric =
        BiometricConfiguration(
            formatVersion: BiometricConfiguration.currentFormatVersion,
            revision: configuration.revision,
            cryptoLibraryID: configuration.cryptoLibraryID,
            keyID:configuration.keyEncryption.keyID,
            privateKeyRepresentation: generated.representation,
            encapsulatedKey: result.encapsulated,
            encryptedPasswordKey: combined,
            algorithm: .mlkem1024HKDFSHA512AES256GCM,
            recipientPublicKey: publicKey
        )
      
        do {
            
            let restored = try await unlock(configuration, using: biometric, reason: reason, provider: provider)
            
            guard restored.key == expectedKEK.key else {
                throw CryptoError.invalidBiometricConfiguration
            }
            
        } catch CryptoError.biometricAuthenticationCancelledByUser {
            
            throw CancellationError()
            
        }
        
        // Task
        //  check cancellation
        try Task.checkCancellation()
        
        return biometric
    }

    static func unlock(_ configuration: CryptoConfiguration, using biometric: BiometricConfiguration, reason: String, provider: any PQBiometricKeyProvider) async throws -> KeyEncryptionKey {
        
        
        // Task
        //  check cancellation
        try Task.checkCancellation()
        
        try validateReason(reason)
        
        try BiometricConfigurationService.validate(biometric, for: configuration)
        
        // Biometric configuration
        //  current format version
        //      Public key
        // MLKEM1024
        //  Public key
        guard biometric.formatVersion == BiometricConfiguration.currentFormatVersion, let publicKey = biometric.recipientPublicKey, (try? MLKEM1024.PublicKey(rawRepresentation: publicKey)) != nil else {
            
            throw CryptoError.invalidBiometricConfiguration
            
        }
        
        // Shared
        let shared = try await provider.decapsulate(biometric, reason: reason)
        
        
        // Task
        //  check cancellation
        try Task.checkCancellation()
        
        // Transcript
        //  Public key
        let transcript = transcript(configuration, representation: biometric.privateKeyRepresentation, publicKey: publicKey, encapsulated: biometric.encapsulatedKey)
        
        // Wrapping key
        let wrappingKey = deriveKey(shared, transcript: transcript)
        
        var bytes: Data
        
        do {
            
            // AES GCM mode (256bit)
            //  Open
            bytes = try AES.GCM.open(AES.GCM.SealedBox(combined: biometric.encryptedPasswordKey), using: wrappingKey, authenticating: transcript)
            
            
        } catch {
            throw CryptoError.invalidBiometricConfiguration
        }
        
        defer {
            bytes.resetBytes(in: bytes.startIndex..<bytes.endIndex)
        }
        
        // Password key
        let passwordKey = try PasswordKey(validating: SymmetricKey(data: bytes), salt: configuration.keyDerivation.salt)
        
        // Task
        //  check cancellation
        try Task.checkCancellation()
        
        return try CryptoConfigurationService.unlock(configuration, using: passwordKey)
    }

    // Derive key
    //  HKDF-SHA512
    private static func deriveKey(_ secret: SymmetricKey, transcript: Data) -> SymmetricKey {
        
        // HKDF
        //  SHA-512
        HKDF<SHA512>.deriveKey(inputKeyMaterial: secret, salt: Data(SHA512.hash(data: transcript)), info: kdfInfo, outputByteCount: 32)
        
    }
    

    // all variable length fields are length-prefixed; the domain names the
    //  complete suite. Bind the recipient key, ciphertext, and existing KEK
    //      record to both the KDF and authenticated encryption
    private static func transcript(_ configuration: CryptoConfiguration, representation: Data, publicKey: Data, encapsulated: Data) -> Data {
        
        // Key wrapping
        //  context
        let context = KeyWrappingContext(cryptoLibraryID: configuration.cryptoLibraryID, keyID: configuration.keyEncryption.keyID)
        
        
        // data <- domain
        var data = domain
        
        
        // context authenticated data
        //  configuration
        //      salt, key derivation.salt, iterations, revision
        //      encrypted-KEK
        //      representation
        //      publicKey
        //      encapsulated
        for field in [context.authenticatedData(salt: configuration.keyDerivation.salt, iterations: configuration.keyDerivation.iterations, revision: configuration.revision), configuration.keyEncryption.encryptedKEK, representation, publicKey, encapsulated] {
            
            withUnsafeBytes(of: UInt64(field.count).bigEndian) {
                data.append(contentsOf: $0)
            };
            
            data.append(field)
            
        }
        
        return data
    }

    // validate reason
    private static func validateReason(_ reason: String) throws {
        
        guard !reason.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
        
            throw CryptoError.invalidAuthenticationReason
        }
    }
}
#endif
