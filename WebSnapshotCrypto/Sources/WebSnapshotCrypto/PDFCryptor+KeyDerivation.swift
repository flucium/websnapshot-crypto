import Foundation
import CryptoKit

@available(macOS 10.15, iOS 13, tvOS 13, watchOS 6, *)
extension PDFCryptor {
    
    // Key derivation
    //  from KeyDerivationService
    public static func deriveKey(from password: String, salt: Data) throws -> SymmetricKey {
        try KeyDerivationService.deriveKey(from: password, salt: salt)
    }
}
