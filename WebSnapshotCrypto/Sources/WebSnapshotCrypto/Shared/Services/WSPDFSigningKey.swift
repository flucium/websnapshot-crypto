import Foundation
import CryptoKit

// ===
// macOS 26
// ===
@available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
protocol WSPDFSigner: Sendable {
    
    var publicKey: MLDSA87.PublicKey {
        get
    }
    
    func signature(for data: Data, context: Data) throws -> Data
}

// ===
// macOS
// ===
#if os(macOS)
import Security

// device-bound signing key.
//  store the opaque key representation in protected
//      local storage (such as [Keychain]); distribute the public key separately
//
// signing is intentionally distinct
//  from the Biometric decryption key
// ===
// macOS 26
// ===
@available(macOS 26, *)
public struct WSPDFSigningKey: Sendable, WSPDFSigner {
    
    // Secure Enclave
    //  MLDSA87
    private let key: SecureEnclave.MLDSA87.PrivateKey

    // Public key representation
    //  [RAW] representation
    public var publicKeyRepresentation: Data {
        key.publicKey.rawRepresentation
    }
    
    public var dataRepresentation: Data {
        key.dataRepresentation
    }
    
    // MLDSA87
    //  Public key
    var publicKey: MLDSA87.PublicKey {
        key.publicKey
    }

    public init() throws {
        
        // Secure Enclave
        //  CryptoError: secureEnclaveUnavailable
        guard SecureEnclave.isAvailable else {
            throw CryptoError.secureEnclaveUnavailable
        }
        
        // sec access control create-with-flags
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage], nil) else {
            
            // CryptoError: biometricKeyUnavailable
            throw CryptoError.biometricKeyUnavailable
            
        }
        
        // Secure Enclave
        //  MLDSA87
        //      Private key(access control)
        key = try SecureEnclave.MLDSA87.PrivateKey(accessControl: access)
    }

    public init(dataRepresentation: Data, trustedPublicKey: Data) throws {
        
        // Secure Enclave
        //  CryptoError: secureEnclaveUnavailable
        guard SecureEnclave.isAvailable else {
            throw CryptoError.secureEnclaveUnavailable
        }
        
        // !dataRepresentation is empty
        //
        // ===
        // data representation - count
        //      <=
        //      [32 * 1024]
        // ==
        guard !dataRepresentation.isEmpty, dataRepresentation.count <= 32 * 1024 else {
            // CryptoError: signingKeyMismatch
            throw CryptoError.signingKeyMismatch
        }
        
        // Secure Enclave
        //  MLDSA87
        //      private key
        key = try SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: dataRepresentation)
        
        // public key
        guard key.publicKey.rawRepresentation == trustedPublicKey else {
            // CryptoError: signingKeyMismatch
            throw CryptoError.signingKeyMismatch
        }
    }
    
    // Signature
    func signature(for data: Data, context: Data) throws -> Data {
        
        try key.signature(for: data, context: context)
        
    }
}
#endif
