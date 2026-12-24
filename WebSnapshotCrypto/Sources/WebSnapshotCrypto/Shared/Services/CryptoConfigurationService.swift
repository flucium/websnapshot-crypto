import Foundation
import CryptoKit

@available(macOS 10.15, iOS 13, tvOS 13, watchOS 6, *)
public enum CryptoConfigurationService {

    public static func create(password: String) throws -> CryptoConfiguration {

        let key = KeyEncryptionKey(cryptoLibraryID: UUID())

        return try makeConfiguration(for: key, password: password, revision: 1)
    }

    public static func encode(_ configuration: CryptoConfiguration) throws -> Data {

        try validate(configuration)

        let encoder = JSONEncoder()

        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]

        return try encoder.encode(configuration)
    }

    public static func decode(_ data: Data) throws -> CryptoConfiguration {

        try CryptoConfigurationValidator.validateSize(data)

        let configuration: CryptoConfiguration

        do {
            
            configuration = try JSONDecoder().decode(CryptoConfiguration.self, from: data)
            
        } catch is DecodingError {
            throw CryptoError.invalidConfiguration
        }

        try validate(configuration)

        return configuration
    }

    public static func validate(_ configuration: CryptoConfiguration) throws {

        _ = try CryptoConfigurationValidator.validatedKey(configuration)
    }

    // Unlock
    public static func unlock(_ configuration: CryptoConfiguration, password: String) throws -> KeyEncryptionKey {

        let wrappedKey = try CryptoConfigurationValidator.validatedKey(configuration)

        let passwordKey = try PasswordKey(password, configuration.keyDerivation.salt)

        return try unwrap(wrappedKey, configuration, using: passwordKey)
    }

    // Unlock
    static func unlock(_ configuration: CryptoConfiguration, using passwordKey: PasswordKey) throws -> KeyEncryptionKey {

        let wrappedKey = try CryptoConfigurationValidator.validatedKey(configuration)

        guard passwordKey.salt == configuration.keyDerivation.salt else {
            throw CryptoError.invalidConfiguration
        }

        return try unwrap(wrappedKey, configuration, using: passwordKey)
    }

    private static func unwrap(_ wrappedKey: WrappedKey<KeyEncryptionKey>, _ configuration: CryptoConfiguration, using passwordKey: PasswordKey) throws -> KeyEncryptionKey {

        let context = KeyWrappingContext(cryptoLibraryID: configuration.cryptoLibraryID, keyID: configuration.keyEncryption.keyID)

        return try KeyWrappingService.unwrap(wrappedKey, using: passwordKey, context: context, revision: configuration.revision)
    }

    // Change:
    //  password
    public static func changePassword(_ configuration: CryptoConfiguration, currentPassword: String, newPassword: String) throws -> CryptoConfiguration {

        guard !newPassword.isEmpty else {
            throw CryptoError.emptyPassword
        }

        let key = try unlock(configuration, password: currentPassword)

        guard configuration.revision < UInt64.max else {
            throw CryptoError.configurationRevisionOverflow
        }

        return try makeConfiguration(for: key, password: newPassword, revision: configuration.revision + 1)
    }

    private static func makeConfiguration(for key: KeyEncryptionKey, password: String, revision: UInt64) throws -> CryptoConfiguration {

        let passwordKey = try PasswordKey(password, KeyDerivationService.generateSalt())

        let wrappedKey = try KeyWrappingService.wrap(key, using: passwordKey, revision: revision)
        
        // Derivation
        let derivation = KeyDerivationConfiguration(
            algorithm: .pbkdf2HMACSHA256,
            iterations: KeyDerivationService.iterations,
            keySize: UInt16(CryptoKeyService.keySize.bitCount),
            salt: passwordKey.salt
        )

        // Esncryption
        let encryption = KeyEncryptionConfiguration(
            algorithm: .aes256GCM,
            keyID: key.context.keyID,
            encryptedKEK: wrappedKey.combined
        )

        return CryptoConfiguration(
            formatVersion: CryptoConfiguration.currentFormatVersion,
            cryptoLibraryID: key.context.cryptoLibraryID,
            revision: revision,
            keyDerivation: derivation,
            keyEncryption: encryption
        )
    }
}
