import Foundation
import CryptoKit

@available(macOS 10.15, iOS 13, tvOS 13, watchOS 6, *)
enum CryptoConfigurationValidator {

    private static let maximumByteCount = 16 * 1024

    static func validateSize(_ data: Data) throws {

        guard !data.isEmpty else {
            throw CryptoError.invalidConfiguration
        }

        guard data.count <= maximumByteCount else {
            throw CryptoError.configurationTooLarge
        }
    }

    static func validatedKey(_ configuration: CryptoConfiguration) throws -> WrappedKey<KeyEncryptionKey> {

        guard configuration.formatVersion == CryptoConfiguration.currentFormatVersion else {
            throw CryptoError.unsupportedConfigurationVersion
        }

        guard configuration.revision > 0 else {
            throw CryptoError.invalidConfigurationRevision
        }

        let derivation = configuration.keyDerivation

        guard derivation.iterations == KeyDerivationService.iterations else {
            throw CryptoError.invalidIterationCount
        }

        guard derivation.keySize == CryptoKeyService.keySize.bitCount else {
            throw CryptoError.invalidKeySize
        }

        try KeyDerivationService.validateSalt(derivation.salt)

        return try WrappedKey(combined: configuration.keyEncryption.encryptedKEK)
    }
}
