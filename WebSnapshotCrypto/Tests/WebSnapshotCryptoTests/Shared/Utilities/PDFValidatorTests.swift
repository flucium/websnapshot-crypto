import Foundation
import Testing
@testable import WebSnapshotCrypto

struct PDFValidatorTests {
    @Test func acceptsPDFHeader() throws {
        try PDFValidator.validateHeader(Data("%PDF-1.7\n".utf8))
    }

    @Test(arguments: ["", "%PDF", "%pdf-1.7", " %PDF-1.7"])
    func rejectsMissingOrMisplacedPDFHeader(_ input: String) {
        #expect(throws: CryptoError.missingPDFHeader) {
            try PDFValidator.validateHeader(Data(input.utf8))
        }
    }
}
