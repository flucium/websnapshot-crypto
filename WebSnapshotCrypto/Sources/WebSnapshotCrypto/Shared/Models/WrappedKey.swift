import Foundation
import CryptoKit

@available(macOS 10.15, iOS 13, tvOS 13, watchOS 6, *)
public struct WrappedKey<Key>: Sendable {

    public let combined: Data

    public init(combined: Data) throws {

        let nonceSize = 12

        let tagSize = 16

        let keySize = CryptoKeyService.keySize.bitCount / 8

        guard combined.count == nonceSize + keySize + tagSize else {
            throw CryptoError.invalidWrappedKeySize
        }

        self.combined = combined
    }
}
