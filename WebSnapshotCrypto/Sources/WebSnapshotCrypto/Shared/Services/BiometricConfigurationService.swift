// ===
// macOS
// ===
#if os(macOS)
import Foundation
import CryptoKit


@available(macOS 14, *)
public enum BiometricConfigurationService {

    private static let maximumByteCount = 32 * 1024

    public static func checkAvailability() throws {
        
        // ===
        // macOS 26
        // ===
        guard #available(macOS 26, *) else {
            
            // CryptoError: postQuantumUnavailable
            throw CryptoError.postQuantumUnavailable
            
        }
        
        // Secure Enclave key service
        //  check-availability
        try SecureEnclaveKeyService.checkAvailability()
    }

    public static func checkLegacyAvailability() throws {
        
        try SecureEnclaveKeyService.checkAvailability()
        
    }

    public static func create(_ configuration: CryptoConfiguration, password: String, reason: String) async throws -> BiometricConfiguration {
        
        // ===
        // macOS 26
        // ===
        guard #available(macOS 26, *) else {
            throw CryptoError.postQuantumUnavailable
        }
        
        // PQ biometric configuration (service. create)
        //  configuration
        //  password
        //  reason
        //  SecureEnclaveKeyService(using)
        return try await PQBiometricConfigurationService.create(configuration, password: password, reason: reason, using: SecureEnclaveKeyService())
    }

    // Explicit legacy creation for supported older systems;
    //  never a fallback
    //      when ML-KEM registration fails
    public static func createLegacy(_ configuration: CryptoConfiguration, password: String, reason: String) async throws -> BiometricConfiguration {
        
        try await create( configuration, password: password, reason: reason, using: SecureEnclaveKeyService() )
    }

    // ===
    // macOS 26
    // ===
    @available(macOS 26, *)
    public static func migrate(_ configuration: CryptoConfiguration, from legacy: BiometricConfiguration, password: String, reason: String) async throws -> BiometricConfiguration {
        
        try await migrate( configuration, from: legacy, password: password, reason: reason, using: SecureEnclaveKeyService() )
        
    }

    // ===
    // macOS 26
    // ===
    @available(macOS 26, *)
    static func migrate(_ configuration: CryptoConfiguration, from legacy: BiometricConfiguration, password: String, reason: String, using provider: any PQBiometricKeyProvider) async throws -> BiometricConfiguration {
        
        try validate(legacy, for: configuration)
        
        guard legacy.formatVersion == BiometricConfiguration.legacyFormatVersion else {
            
            throw CryptoError.unsupportedBiometricConfigurationVersion
            
        }
        
        // The application replaces the old record only after this succeeds.
        return try await PQBiometricConfigurationService.create(configuration, password: password, reason: reason, using: provider)
    }
    
    public static func encode(_ biometric: BiometricConfiguration) throws -> Data {

        try validate(biometric)

        let encoder = JSONEncoder()

        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]

        let data = try encoder.encode(biometric)
        
        // Data count <= maximumByteCount
        //
        // NOT biometric format version == Biometric configuration (legacy format version)
        //
        // Data count
        //  <=
        // 16 * 1024
        guard data.count <= maximumByteCount, biometric.formatVersion != BiometricConfiguration.legacyFormatVersion || data.count <= 16 * 1024 else {
            
            throw CryptoError.invalidBiometricConfiguration
        }
        
        return data
    }

    public static func decode(_ data: Data) throws -> BiometricConfiguration {

        guard !data.isEmpty, data.count <= maximumByteCount else {
            
            throw CryptoError.invalidBiometricConfiguration
            
        }

        // BiometricConfiguration
        let biometric: BiometricConfiguration

        do {
            
            biometric = try JSONDecoder().decode(BiometricConfiguration.self, from: data)
            
        } catch is DecodingError {
            throw CryptoError.invalidBiometricConfiguration
        }

        try validate(biometric)

        guard biometric.formatVersion != BiometricConfiguration.legacyFormatVersion || data.count <= 16 * 1024 else {
            throw CryptoError.invalidBiometricConfiguration
        }

        return biometric
    }

    public static func validate(_ biometric: BiometricConfiguration) throws {

        guard biometric.formatVersion == BiometricConfiguration.legacyFormatVersion || biometric.formatVersion == BiometricConfiguration.currentFormatVersion else {
            
            throw CryptoError.unsupportedBiometricConfigurationVersion
        }

        if biometric.formatVersion == BiometricConfiguration.currentFormatVersion {
            
            // Biometric
            //  revision (> 0)
            //
            //  privateKey representation
            //
            //  privateKey representation count
            //          <=
            //      16 * 1024
            //
            //  algorithm
            //          ==
            //      mlkem1024HKDFSHA512AES256GCM
            //
            //  recipient public key count
            //          <=
            //      1568
            //
            //  encapsulated key count
            //          ==
            //      1568
            //
            //  encrypted password key count
            //          ==
            //      60
            guard
                biometric.revision > 0,
                !biometric.privateKeyRepresentation.isEmpty,
                biometric.privateKeyRepresentation.count <= 16 * 1024,
                biometric.algorithm == .mlkem1024HKDFSHA512AES256GCM,
                biometric.recipientPublicKey?.count == 1568,
                biometric.encapsulatedKey.count == 1568,
                biometric.encryptedPasswordKey.count == 60 else {
                
                // CryptoError: invalidBiometricConfiguration
                throw CryptoError.invalidBiometricConfiguration
            }
            
            return
        }
        
        
        guard
            biometric.revision > 0,
            biometric.algorithm == nil,
            biometric.recipientPublicKey == nil,
            !biometric.privateKeyRepresentation.isEmpty,
            biometric.privateKeyRepresentation.count <= 8 * 1024,
            biometric.encapsulatedKey.count == 65,
            biometric.encryptedPasswordKey.count == CryptoKeyService.keySize.bitCount / 8 + 16,
            ( try? P256.KeyAgreement.PublicKey(x963Representation: biometric.encapsulatedKey) ) != nil else {
            
            throw CryptoError.invalidBiometricConfiguration
        
        }
    }

    public static func validate(_ biometric: BiometricConfiguration, for configuration: CryptoConfiguration) throws {

        try CryptoConfigurationService.validate(configuration)

        try validate(biometric)

        guard
            biometric.cryptoLibraryID == configuration.cryptoLibraryID,
            biometric.keyID == configuration.keyEncryption.keyID,
            biometric.revision == configuration.revision else {
            
            throw CryptoError.biometricConfigurationMismatch
        
        }
    }

    static func unlock(_ configuration: CryptoConfiguration, using biometric: BiometricConfiguration, reason: String, requirePostQuantum: Bool = false) async throws -> KeyEncryptionKey {
        
        try validate(biometric, for: configuration)
        
        if biometric.formatVersion == BiometricConfiguration.currentFormatVersion {
            
            guard #available(macOS 26, *) else {
                throw CryptoError.postQuantumUnavailable
            }
        
            
            return try await PQBiometricConfigurationService.unlock(configuration, using: biometric, reason: reason, provider: SecureEnclaveKeyService())
            
        }
        
        guard !requirePostQuantum else {
            throw CryptoError.unsupportedBiometricConfigurationVersion
        }
        
        return try await unlock(configuration, using: biometric, reason: reason, provider: SecureEnclaveKeyService())
    }

    static func unlock(_ configuration: CryptoConfiguration, using biometric: BiometricConfiguration, reason: String, provider: any BiometricKeyProvider) async throws -> KeyEncryptionKey {

        try Task.checkCancellation()

        try validateReason(reason)

        try validate(biometric, for: configuration)

        guard biometric.formatVersion == BiometricConfiguration.legacyFormatVersion else {
            throw CryptoError.unsupportedBiometricConfigurationVersion
        }

        var recipient = try await provider.recipient(for: biometric, reason: reason)

        try Task.checkCancellation()

        let data = authenticatedData(configuration, biometric.privateKeyRepresentation)

        var bytes: Data

        do {
            
            bytes = try recipient.open(biometric.encryptedPasswordKey, authenticating: data)
            
        } catch {
            throw CryptoError.invalidBiometricConfiguration
        }

        defer {
            bytes.resetBytes(in: bytes.startIndex..<bytes.endIndex)
        }

        let passwordKey = try PasswordKey(validating: SymmetricKey(data: bytes), salt: configuration.keyDerivation.salt)

        return try CryptoConfigurationService.unlock(configuration, using: passwordKey)
    }


    @concurrent
    static func create(_ configuration: CryptoConfiguration, password: String, reason: String, using provider: any BiometricKeyProvider) async throws -> BiometricConfiguration {

        try Task.checkCancellation()

        try validateReason(reason)

        let biometric = try makeConfiguration(configuration, password: password, using: provider)

        do {
            
            _ = try await unlock(configuration, using: biometric, reason: reason, provider: provider)
            
        } catch CryptoError.biometricAuthenticationCancelledByUser {
            
            throw CancellationError()
        }

        try Task.checkCancellation()

        return biometric
    }

    private static func makeConfiguration(_ configuration: CryptoConfiguration, password: String, using provider: any BiometricKeyProvider) throws -> BiometricConfiguration {

        try CryptoConfigurationService.validate(configuration)

        let passwordKey = try PasswordKey(password, configuration.keyDerivation.salt)

        _ = try CryptoConfigurationService.unlock(configuration, using: passwordKey)

        try Task.checkCancellation()

        let key = try provider.generateKey()

        var sender = try HPKE.Sender(recipientKey: key.publicKey, ciphersuite: SecureEnclaveKeyService.cipherSuite, info: SecureEnclaveKeyService.info )

        let data = authenticatedData(configuration, key.representation)

        let encryptedPasswordKey = try passwordKey.key.withUnsafeBytes {
            try sender.seal($0, authenticating: data)
        }

        return BiometricConfiguration(
            formatVersion: BiometricConfiguration.legacyFormatVersion,
            revision: configuration.revision, cryptoLibraryID: configuration.cryptoLibraryID,
            keyID: configuration.keyEncryption.keyID,
            privateKeyRepresentation: key.representation,
            encapsulatedKey: sender.encapsulatedKey,
            encryptedPasswordKey: encryptedPasswordKey
        )

    }


   
    private static func validateReason(_ reason: String) throws {

        guard !reason.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw CryptoError.invalidAuthenticationReason
        }
    }

    private static func authenticatedData(_ configuration: CryptoConfiguration, _ representation: Data) -> Data {

        let context = KeyWrappingContext(cryptoLibraryID: configuration.cryptoLibraryID, keyID: configuration.keyEncryption.keyID)

        var data = context.authenticatedData( salt: configuration.keyDerivation.salt, iterations: configuration.keyDerivation.iterations, revision: configuration.revision )

        data.append(configuration.keyEncryption.encryptedKEK)

        data.append(representation)

        return data
    }
}
#endif
