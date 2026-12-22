import CryptoKit
import Foundation
import Testing
import WebSnapshotCrypto

struct CryptoErrorTests {
    @Test(arguments: [16, 24, 31, 33])
    func rejectsNon256BitKeys(byteCount: Int) {
        let key = SymmetricKey(data: Data(repeating: 0, count: byteCount))
        #expect(throws: CryptoError.invalidKeySize) {
            try PDFCryptor(key: key)
        }
    }

    @Test func checksPDFHeaderBeforeEncryptionAndAfterAuthentication() throws {
        let key = PDFCryptor.generateKey()
        let cryptor = try PDFCryptor(key: key)
        let text = Data("Example".utf8)
        #expect(throws: PDFCryptor.Error.missingPDFHeader) {
            try cryptor.encrypt(text)
        }
        let sealed = try AES.GCM.seal(text, using: key)
        let encrypted = try #require(sealed.combined)
        #expect(throws: PDFCryptor.Error.missingPDFHeader) {
            try cryptor.decrypt(encrypted)
        }
    }
}
