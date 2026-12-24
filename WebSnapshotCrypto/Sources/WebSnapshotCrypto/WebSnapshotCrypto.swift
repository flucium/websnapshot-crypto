// ---
// December 24, 2026
//  Xmas Eve
// ---


import Foundation
import CryptoKit



@available(macOS 10.15, iOS 13, tvOS 13, watchOS 6, *)
public struct PDFCryptor: Sendable {

    private let key: SymmetricKey
    
    public typealias Error = CryptoError

    
    // From
    //  symmetric key
    public init(key: SymmetricKey) throws {
        
        try CryptoKeyService.validate(key)
        
        self.key = key
    }

    //  content key
    public init(contentKey: ContentEncryptionKey) throws {

        guard contentKey.context.purpose == .pdf else {
            throw CryptoError.invalidKeyPurpose
        }

        try self.init(key: contentKey.key)
    }
    
    
    // ===
    // Encryption, Decryption
    // ===

    // Encryption
    public func encrypt(_ pdf: Data) throws -> Data {

        try encrypt(pdf, authenticating: Data())
    }

    func encrypt(_ pdf: Data, authenticating authenticatedData: Data) throws -> Data {

        try PDFValidator.validateHeader(pdf)

        let sealedBox = try AES.GCM.seal(pdf, using: key, authenticating: authenticatedData)
        
        guard let combined = sealedBox.combined else {
            throw CryptoError.combinedRepresentationUnavailable
        }
        
        return combined
    }

    // Decryption
    public func decrypt(_ encryptedPDF: Data) throws -> Data {

        try decrypt(encryptedPDF, authenticating: Data())
    }

    func decrypt(_ encryptedPDF: Data, authenticating authenticatedData: Data) throws -> Data {

        let sealedBox = try AES.GCM.SealedBox(combined: encryptedPDF)

        let pdf = try AES.GCM.open(sealedBox, using: key, authenticating: authenticatedData)
        
        try PDFValidator.validateHeader(pdf)
        
        return pdf
    }
}
