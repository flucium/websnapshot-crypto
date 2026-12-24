import Foundation
import CryptoKit

@available(macOS 10.15, iOS 13, tvOS 13, watchOS 6, *)
public struct PasswordKey: Sendable {

    let key: SymmetricKey

    public let salt: Data

    public init(_ password: String, _ salt: Data) throws {

        let key = try KeyDerivationService.deriveKey(from: password, salt: salt)

        try self.init(validating: key, salt: salt)
    }

    init(validating key: SymmetricKey, salt: Data) throws {

        try CryptoKeyService.validate(key)

        try KeyDerivationService.validateSalt(salt)

        self.key = key

        self.salt = salt
    }
}

@available(macOS 10.15, iOS 13, tvOS 13, watchOS 6, *)
public struct KeyEncryptionKey: Sendable {

    let key: SymmetricKey

    public let context: KeyWrappingContext

    public init(cryptoLibraryID: UUID) {

        key = CryptoKeyService.generateKey()

        context = KeyWrappingContext(cryptoLibraryID: cryptoLibraryID, keyID: UUID())
    }

    init(validating key: SymmetricKey, context: KeyWrappingContext) throws {

        try CryptoKeyService.validate(key)

        self.key = key

        self.context = context
    }
}

@available(macOS 10.15, iOS 13, tvOS 13, watchOS 6, *)
public struct ContentEncryptionKey: Sendable {

    let key: SymmetricKey

    public let context: KeyWrappingContext.Content

    public init(fileID: UUID, purpose: KeyWrappingContext.Content.Purpose) {

        key = CryptoKeyService.generateKey()

        context = KeyWrappingContext.Content(fileID: fileID, contentID: UUID(), purpose: purpose)
    }

    init(validating key: SymmetricKey, context: KeyWrappingContext.Content) throws {

        try CryptoKeyService.validate(key)

        self.key = key

        self.context = context
    }
}
