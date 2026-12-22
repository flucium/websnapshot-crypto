import Foundation

public struct KeyWrappingContext: Equatable, Sendable {

    public struct Content: Equatable, Sendable {

        public enum Purpose: UInt8, Sendable {
            case pdf = 1

            case metadata = 2

            case thumbnail = 3
        }

        public let fileID: UUID

        public let contentID: UUID

        public let purpose: Purpose

        public init(fileID: UUID, contentID: UUID, purpose: Purpose) {

            self.fileID = fileID

            self.contentID = contentID

            self.purpose = purpose
        }
    }

    public let cryptoLibraryID: UUID

    public let keyID: UUID

    public init(cryptoLibraryID: UUID, keyID: UUID) {

        self.cryptoLibraryID = cryptoLibraryID

        self.keyID = keyID
    }

    func authenticatedData(salt: Data, iterations: UInt32, revision: UInt64) -> Data {

        var data = prefix("WebSnapshotCrypto/KEK/v1/AES-256-GCM/PBKDF2-HMAC-SHA256")

        withUnsafeBytes(of: revision.bigEndian) {
            data.append(contentsOf: $0)
        }

        withUnsafeBytes(of: iterations.bigEndian) {
            data.append(contentsOf: $0)
        }

        data.append(salt)

        return data
    }

    func authenticatedData(for content: Content) -> Data {

        var data = prefix("WebSnapshotCrypto/CEK/v1/AES-256-GCM")

        withUnsafeBytes(of: content.fileID.uuid) {
            data.append(contentsOf: $0)
        }

        withUnsafeBytes(of: content.contentID.uuid) {
            data.append(contentsOf: $0)
        }

        data.append(content.purpose.rawValue)

        return data
    }

    private func prefix(_ domain: String) -> Data {

        var data = Data(domain.utf8)

        withUnsafeBytes(of: cryptoLibraryID.uuid) {
            data.append(contentsOf: $0)
        }

        withUnsafeBytes(of: keyID.uuid) {
            data.append(contentsOf: $0)
        }

        return data
    }
}
