import CryptoKit

@available(macOS 10.15, iOS 13, tvOS 13, watchOS 6, *)
enum CryptoKeyService {

    // Key size:
    //  256bit
    static let keySize = SymmetricKeySize.bits256

    // Key generation
    //  size:
    //      256bit
    static func generateKey() -> SymmetricKey {
        SymmetricKey(size: keySize)
    }

    static func validate(_ key: SymmetricKey) throws {

        guard key.bitCount == keySize.bitCount else {
            throw CryptoError.invalidKeySize
        }
        
    }
}
