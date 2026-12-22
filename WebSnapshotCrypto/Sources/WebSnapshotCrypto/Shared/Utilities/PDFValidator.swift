import Foundation

enum PDFValidator {

    nonisolated static func validateHeader(_ data: Data) throws {

        guard data.starts(with: "%PDF-".utf8) else {
            throw CryptoError.missingPDFHeader
        }
        
    }
}
