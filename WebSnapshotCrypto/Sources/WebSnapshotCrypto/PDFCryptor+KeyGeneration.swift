import Foundation
import CryptoKit

@available(macOS 10.15, iOS 13, tvOS 13, watchOS 6, *)
extension PDFCryptor {
    
    // Key generation
    //  from CryptoKeyService
    //      size:
    //          256bit
    public static func generateKey() -> SymmetricKey {
        CryptoKeyService.generateKey()
    }
    
    // Salt generation
    //  from KeyDerivationService
    //      size:
    //          128bit
    public static func generateSalt() -> Data {
        KeyDerivationService.generateSalt()
    }
}
