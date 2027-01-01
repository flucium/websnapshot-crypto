import Foundation
import CryptoKit

@available(macOS 10.15, iOS 13, tvOS 13, watchOS 6, *)
public enum WSPDFService {

    public static let maximumPDFSize = WSPDFValidator.maximumPDFSize

    public static func unverifiedHeader(from data: Data) throws -> WSPDFHeader {

        try WSPDFBinaryCodec.decode(data)
    }

    static func encrypt(using key: KeyEncryptionKey, _ pdf: Data, fileID: UUID) throws -> Data {
        try seal(using: key, pdf, fileID: fileID, signingKeyFingerprint: nil)
    }

    // Seal
    private static func seal(using key: KeyEncryptionKey, _ pdf: Data, fileID: UUID, signingKeyFingerprint: Data?) throws -> Data {

        // PDF: validator header
        try PDFValidator.validateHeader(pdf)

        // WSPDF: validate pdf size
        try WSPDFValidator.validatePDFSize( UInt64(pdf.count) )

        // Content key
        let contentKey = ContentEncryptionKey(fileID: fileID, purpose: WSPDFHeader.purpose)
        
        // Header
        //  crypto library id
        //  key id
        //  file id
        //  content id
        //  encrypted pdf size
        //  signing key [FINGERPRINT]
        let header = WSPDFHeader(
            cryptoLibraryID: key.context.cryptoLibraryID,
            keyID: key.context.keyID,
            fileID: contentKey.context.fileID,
            contentID: contentKey.context.contentID,
            encryptedPDFSize: UInt64(pdf.count),
            signingKeyFingerprint: signingKeyFingerprint
        )

        // Wrapped
        let wrappedKey = try KeyWrappingService.wrap(using: key, contentKey)

        // Data
        //  From: WSPDFBinaryCodec
        var data = WSPDFBinaryCodec.encode(header)

    
        data.append(wrappedKey.combined)

        // Task:
        //  check cancellation
        try Task.checkCancellation()

        // Encrypted PDF (PDFCryptor)
        let encryptedPDF = try PDFCryptor(contentKey: contentKey).encrypt(pdf, authenticating: data)

        // Task:
        //  check cancellation
        try Task.checkCancellation()

        data.append(encryptedPDF)

        return data
    }

    // Decrypt
    static func decrypt(using key: KeyEncryptionKey, _ data: Data, expectedFileID: UUID? = nil, expectedContentID: UUID? = nil) throws -> Data {

        let container = try decode(data)

        guard !container.header.isSigned else {
            throw CryptoError.signatureRequired
        }

        return try open(using: key, container, expectedFileID: expectedFileID, expectedContentID: expectedContentID)
    }
    
    // Open
    private static func open(using key: KeyEncryptionKey, _ container: WSPDFContainer, expectedFileID: UUID?, expectedContentID: UUID?) throws -> Data {

        // WSPDFValidator
        //  container header
        //  key context
        //  expected file id
        //  expected content id
        try WSPDFValidator.validate(
            container.header,
            using: key.context,
            expectedFileID: expectedFileID,
            expectedContentID: expectedContentID
        )

        // Content key
        let contentKey = try KeyWrappingService.unwrap(using: key, container.wrappedKey, context: container.header.contentContext)

        // Task:
        //  check cancellation
        try Task.checkCancellation()
        
        // PDFCrypto:
        //  Decrypt
        return try PDFCryptor(contentKey: contentKey).decrypt(container.encryptedPDF, authenticating: container.authenticatedData)
    }
    
    // Decode
    private static func decode(_ data: Data) throws -> WSPDFContainer {
        
        // Header
        //  From: WSPDFBinaryCodec (try)
        let header = try WSPDFBinaryCodec.decode(data)

        try WSPDFValidator.validateSize(data.count, header: header)

        // Combined
        let combined = data.dropFirst(header.encodedSize).prefix(WSPDFContainer.wrappedKeySize)
        
        // Wrapped key
        let wrappedKey = try WrappedKey<ContentEncryptionKey>(combined: Data(combined))

        return WSPDFContainer(header: header, wrappedKey: wrappedKey, data: data)
    }

    // the caller supplies a previously trusted raw ML-DSA-87 public key
    // a fingerprint in an untrusted container is not by itself a trust anchor
    @available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
    public static func verifySignedWSPDF(_ data: Data, trustedPublicKey: Data) throws -> WSPDFHeader {
        
        // Header
        let header = try WSPDFBinaryCodec.decode(data)
        
        // Header is signed
        //  CryptoError: signatureRequired
        guard header.isSigned else {
            throw CryptoError.signatureRequired
        }
        
        // WSPDFValidator
        //  validate size
        try WSPDFValidator.validateSize(data.count, header: header)
        
        // Trusted-publicKey
        //  count 2592
        // Public key
        //  MLDSA87 Public key (try?)
        // Header
        //  signing key [FINGERPRINT]
        // Hash digest: SHA-512
        guard trustedPublicKey.count == 2592,
                let publicKey = try? MLDSA87.PublicKey(rawRepresentation: trustedPublicKey), header.signingKeyFingerprint == Data(SHA512.hash(data: trustedPublicKey)) else {
            
            // CryptoError: signingKeyMismatch
            throw CryptoError.signingKeyMismatch
            
        }
        
        
        // Task:
        //  check cancellation
        try Task.checkCancellation()
        
        // Public key
        //  is valid signature
        guard publicKey.isValidSignature(data.suffix(WSPDFHeader.signatureSize), for: data.dropLast(WSPDFHeader.signatureSize), context: signatureContext) else {
            
            // CryptoError: invalidSignature
            throw CryptoError.invalidSignature
            
        }
        
        
        // Task:
        //  check cancellation
        try Task.checkCancellation()
        
        return header
    }

    // Signature-context
    // V2:
    //  ML-DSA-87
    private static let signatureContext = Data("WebSnapshotCrypto/WSPDF/v2/ML-DSA-87".utf8)
    
    // ===
    // macOS 26
    // ===
    @available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
    static func encryptSigned(using key: KeyEncryptionKey, _ pdf: Data, fileID: UUID, signer: any WSPDFSigner) throws -> Data {
        
        // Public key
        //  raw representation
        let publicKey = signer.publicKey.rawRepresentation
        
        // Data
        //  From: Seal(try)
        // Hash digest: SHA-512
        var data = try seal(using: key, pdf, fileID: fileID, signingKeyFingerprint: Data(SHA512.hash(data: publicKey)))
        
        
        // Task:
        //  check cancellation
        try Task.checkCancellation()
        
        // Signature
        let signature = try signer.signature(for: data, context: signatureContext)
        
        // Signature cout == WSPDFHeader signatureSize
        //  CryptoError: invalidSignature
        guard signature.count == WSPDFHeader.signatureSize else {
            throw CryptoError.invalidSignature
        }
        
        data.append(signature)
        
        // Do not return a container with an invalid signature,
        //  even if a signer failed
        _ = try verifySignedWSPDF(data, trustedPublicKey: publicKey)
        
        return data
    }

    // ===
    // macOS 26
    // ===
    
    // Decrypt:
    //  signed
    @available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
    static func decryptSigned(using key: KeyEncryptionKey, _ data: Data, trustedPublicKey: Data, expectedFileID: UUID? = nil, expectedContentID: UUID? = nil) throws -> Data {
        
        _ = try verifySignedWSPDF(data, trustedPublicKey: trustedPublicKey)
        
        return try open(using: key, decode(data), expectedFileID: expectedFileID, expectedContentID: expectedContentID)
    }
}
