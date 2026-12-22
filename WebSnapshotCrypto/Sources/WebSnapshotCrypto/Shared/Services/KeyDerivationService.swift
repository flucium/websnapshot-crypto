import Foundation
import CryptoKit
import CommonCrypto
import Darwin

@available(macOS 10.15, iOS 13, tvOS 13, watchOS 6, *)
enum KeyDerivationService {

    // Salt size:
    //  128bit
    private static let saltSize = SymmetricKeySize.bits128

    static let iterations: UInt32 = 600_000

    // Salt generation
    //  size:
    //      128bit
    static func generateSalt() -> Data {

        SymmetricKey(size: saltSize).withUnsafeBytes {
            Data($0)
        }
    }

    // Key derivation
    static func deriveKey(from password: String, salt: Data) throws -> SymmetricKey {

        guard !password.isEmpty else {
            throw CryptoError.emptyPassword
        }

        try validateSalt(salt)

        return try pbkdf2SHA256(password, salt, iterations)
    }

    static func validateSalt(_ salt: Data) throws {

        guard salt.count == saltSize.bitCount / 8 else {
            throw CryptoError.invalidSaltSize
        }
    }

    // PBKDF2_SHA-256
    static func pbkdf2SHA256(_ password: String, _ salt: Data, _ iterations: UInt32) throws -> SymmetricKey {

        let passwordLength = password.utf8.count

        let keyLength = CryptoKeyService.keySize.bitCount / 8

        return try withUnsafeTemporaryAllocation(of: UInt8.self, capacity: keyLength) {
            buffer in

            guard let output = buffer.baseAddress else {
                throw CryptoError.keyDerivationFailed
            }

            defer {
                _ = memset_s(output, keyLength, 0, keyLength)
            }

            let status = password.withCString {
                passwordBytes in

                salt.withUnsafeBytes {
                    (saltBytes: UnsafeRawBufferPointer) in

                    CCKeyDerivationPBKDF(
                        
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        
                        // password bytes
                        passwordBytes,
                        
                        // password length
                        passwordLength,
                        
                        saltBytes.bindMemory(to: UInt8.self).baseAddress,
                        
                        saltBytes.count,
                        
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                        
                        iterations,
                        
                        output,
                        
                        // length
                        keyLength
                    )
                }
            }

            guard status == kCCSuccess else {
                throw CryptoError.keyDerivationFailed
            }

            return SymmetricKey(data: UnsafeRawBufferPointer(buffer))
        }
    }
}
