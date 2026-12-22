import Foundation

@available(macOS 10.15, iOS 13, tvOS 13, watchOS 6, *)
extension PDFCryptor {

    // Encrypted file extension
    public static let encryptedFileExtension = "wspdf"

    // Encrypted file name
    public static func encryptedFileName(for id: UUID) -> String {
        "\(id.uuidString).\(encryptedFileExtension)"
    }
}
