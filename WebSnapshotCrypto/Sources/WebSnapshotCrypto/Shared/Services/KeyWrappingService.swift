import Foundation
import CryptoKit

@available(macOS 10.15, iOS 13, tvOS 13, watchOS 6, *)
public enum KeyWrappingService {

    // ===
    // Key Wrap, Unwrap
    // ===

    // Key wrap
    //  kek, password-key,revision
    public static func wrap(_ key: KeyEncryptionKey, using passwordKey: PasswordKey, revision: UInt64) throws -> WrappedKey<KeyEncryptionKey> {

        let data = key.context.authenticatedData(salt: passwordKey.salt, iterations: KeyDerivationService.iterations, revision: revision)

        return try seal(key.key, using: passwordKey.key, authenticating: data)
    }

    // Key unwrap
    //  kek, password-key,context(KeyWrappingContext),revision
    public static func unwrap(_ wrappedKey: WrappedKey<KeyEncryptionKey>, using passwordKey: PasswordKey, context: KeyWrappingContext, revision: UInt64) throws -> KeyEncryptionKey {

        let data = context.authenticatedData(salt: passwordKey.salt, iterations: KeyDerivationService.iterations, revision: revision)

        let key = try open(wrappedKey, using: passwordKey.key, authenticating: data)

        return try KeyEncryptionKey(validating: key, context: context)
    }
    
    // Key wrap
    //  kek, cek
    public static func wrap( using keyEncryptionKey: KeyEncryptionKey, _ key: ContentEncryptionKey) throws -> WrappedKey<ContentEncryptionKey> {

        let data = keyEncryptionKey.context.authenticatedData(for: key.context)

        return try seal(key.key, using: keyEncryptionKey.key, authenticating: data)
    }

    // Key unwrap
    //  kek, cek(WrappedKey<ContentEncryptionKey>), context(KeyWrappingContext.Content)
    public static func unwrap(using keyEncryptionKey: KeyEncryptionKey, _ wrappedKey: WrappedKey<ContentEncryptionKey>, context: KeyWrappingContext.Content) throws -> ContentEncryptionKey {

        let data = keyEncryptionKey.context.authenticatedData(for: context)

        let key = try open(wrappedKey, using: keyEncryptionKey.key, authenticating: data)

        return try ContentEncryptionKey(validating: key, context: context)
    }
    
    // Encryption
    //  (Seal)
    private static func seal<Key>(_ key: SymmetricKey, using wrappingKey: SymmetricKey, authenticating data: Data) throws -> WrappedKey<Key> {

        let sealedBox = try key.withUnsafeBytes {
            try AES.GCM.seal($0, using: wrappingKey, authenticating: data)
        }

        guard let combined = sealedBox.combined else {
            throw CryptoError.combinedRepresentationUnavailable
        }

        return try WrappedKey(combined: combined)
    }

    // Decryption
    //  (Open)
    private static func open<Key>(_ wrappedKey: WrappedKey<Key>, using wrappingKey: SymmetricKey, authenticating data: Data) throws -> SymmetricKey {

        let sealedBox = try AES.GCM.SealedBox(combined: wrappedKey.combined)

        var bytes = try AES.GCM.open(sealedBox, using: wrappingKey, authenticating: data)

        defer {
            bytes.resetBytes(in: bytes.startIndex..<bytes.endIndex)
        }

        return SymmetricKey(data: bytes)
    }
}
