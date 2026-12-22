import CryptoKit
import Foundation
import Testing
@testable import WebSnapshotCrypto

struct KeyDerivationServiceTests {
    @Test func matchesRFC7914Section11First256Bits() throws {
        let key = try KeyDerivationService.pbkdf2SHA256("passwd", Data("salt".utf8), 1)
        let expected = Data([
            0x55, 0xac, 0x04, 0x6e, 0x56, 0xe3, 0x08, 0x9f,
            0xec, 0x16, 0x91, 0xc2, 0x25, 0x44, 0xb6, 0x05,
            0xf9, 0x41, 0x85, 0x21, 0x6d, 0xde, 0x04, 0x65,
            0xe6, 0x8b, 0x9d, 0x57, 0xc2, 0x0d, 0xac, 0xbc
        ])
        #expect(key == SymmetricKey(data: expected))
    }

    @Test func generatesRandom128BitSalt() {
        let salt = PDFCryptor.generateSalt()
        #expect(salt.count == 16)
        #expect(salt != PDFCryptor.generateSalt())
    }

    @Test func usesFullUTF8PasswordAndSalt() throws {
        let salt = Data(0..<16)
        let password = "テスト\0🔑"
        let key = try PDFCryptor.deriveKey(from: password, salt: salt)
        let differentPassword = try PDFCryptor.deriveKey(from: "テスト\0A", salt: salt)
        let differentSalt = try PDFCryptor.deriveKey(from: password, salt: Data(1...16))
        #expect(KeyDerivationService.iterations == 600_000)
        #expect(key.bitCount == 256)
        #expect(key != differentPassword)
        #expect(key != differentSalt)
    }

    @Test func rejectsEmptyPassword() {
        #expect(throws: CryptoError.emptyPassword) {
            try PDFCryptor.deriveKey(from: "", salt: PDFCryptor.generateSalt())
        }
    }

    @Test(arguments: [0, 15, 17])
    func rejectsInvalidSaltSize(byteCount: Int) {
        let salt = Data(repeating: 0, count: byteCount)
        #expect(throws: CryptoError.invalidSaltSize) {
            try PDFCryptor.deriveKey(from: "password", salt: salt)
        }
    }
}
