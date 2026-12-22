import CoreGraphics
import CryptoKit
import Foundation
import Testing
import WebSnapshotCrypto

struct PDFCryptorTests {
    @Test func roundTripWithWrappedKeys() throws {
        let pdf = try makePDF()
        let salt = PDFCryptor.generateSalt()
        let password = "暗号化テスト"
        let passwordKey = try PasswordKey(password, salt)
        let kek = KeyEncryptionKey(cryptoLibraryID: UUID())
        let cek = ContentEncryptionKey(fileID: UUID(), purpose: .pdf)

        let encrypted = try PDFCryptor(contentKey: cek).encrypt(pdf)
        let wrappedKEK = try KeyWrappingService.wrap(kek, using: passwordKey, revision: 1)
        let wrappedCEK = try KeyWrappingService.wrap(using: kek, cek)

        let storedKEK = try WrappedKey<KeyEncryptionKey>(combined: wrappedKEK.combined)
        let storedCEK = try WrappedKey<ContentEncryptionKey>(combined: wrappedCEK.combined)
        let derived = try PasswordKey(password, salt)
        let restoredKEK = try KeyWrappingService.unwrap(storedKEK, using: derived, context: kek.context, revision: 1)
        let restoredCEK = try KeyWrappingService.unwrap(using: restoredKEK, storedCEK, context: cek.context)
        let restored = try PDFCryptor(contentKey: restoredCEK).decrypt(encrypted)
        #expect(restored == pdf)
    }

    @Test(arguments: [KeyWrappingContext.Content.Purpose.metadata, .thumbnail])
    func rejectsNonPDFContentKey(purpose: KeyWrappingContext.Content.Purpose) {
        let key = ContentEncryptionKey(fileID: UUID(), purpose: purpose)
        #expect(throws: CryptoError.invalidKeyPurpose) {
            try PDFCryptor(contentKey: key)
        }
    }

    @Test func encryptedFileNameUsesWSPDFExtension() {
        let id = UUID()
        #expect(PDFCryptor.encryptedFileExtension == "wspdf")
        #expect(PDFCryptor.encryptedFileName(for: id) == "\(id.uuidString).wspdf")
    }

    @Test func roundTripWithRederivedKey() throws {
        let pdf = try makePDF()
        let salt = PDFCryptor.generateSalt()
        let password = "共通のパスワード🔑"
        let key = try PDFCryptor.deriveKey(from: password, salt: salt)
        let encrypted = try PDFCryptor(key: key).encrypt(pdf)
        let restoredKey = try PDFCryptor.deriveKey(from: password, salt: salt)
        let restored = try PDFCryptor(key: restoredKey).decrypt(encrypted)
        #expect(restored == pdf)
    }

    @Test func roundTripPreservesPDFBytes() throws {
        let pdf = try makePDF()
        let key = PDFCryptor.generateKey()
        #expect(key.bitCount == 256)

        let encrypted = try PDFCryptor(key: key).encrypt(pdf)
        #expect(encrypted != pdf)
        let restored = try PDFCryptor(key: key).decrypt(encrypted)
        #expect(restored == pdf)

        let box = try AES.GCM.SealedBox(combined: encrypted)
        let opened = try AES.GCM.open(box, using: key)
        #expect(opened == pdf)
    }

    @Test func repeatedEncryptionUsesDifferentNonces() throws {
        let cryptor = try PDFCryptor(key: PDFCryptor.generateKey())
        let pdf = try makePDF()
        let first = try AES.GCM.SealedBox(combined: cryptor.encrypt(pdf))
        let second = try AES.GCM.SealedBox(combined: cryptor.encrypt(pdf))
        #expect(Data(first.nonce) != Data(second.nonce))
    }

    @Test func rejectsWrongKey() throws {
        let sender = try PDFCryptor(key: PDFCryptor.generateKey())
        let receiver = try PDFCryptor(key: PDFCryptor.generateKey())
        let encrypted = try sender.encrypt(makePDF())
        try expectAuthenticationFailure(encrypted, using: receiver)
    }

    @Test func rejectsModifiedNonceCiphertextAndTag() throws {
        let cryptor = try PDFCryptor(key: PDFCryptor.generateKey())
        let encrypted = try cryptor.encrypt(makePDF())
        for offset in [0, encrypted.count / 2, encrypted.count - 1] {
            var modified = encrypted
            modified[offset] ^= 1
            try expectAuthenticationFailure(modified, using: cryptor)
        }
    }

    @Test func rejectsMalformedInput() throws {
        let cryptor = try PDFCryptor(key: PDFCryptor.generateKey())
        let encrypted = try cryptor.encrypt(makePDF())
        for input in [Data(), Data(encrypted.prefix(20)), Data(encrypted.dropLast())] {
            #expect(throws: CryptoKitError.self) {
                try cryptor.decrypt(input)
            }
        }
    }

    private func expectAuthenticationFailure(_ data: Data, using cryptor: PDFCryptor) throws {
        let error = try #require(throws: CryptoKitError.self) {
            try cryptor.decrypt(data)
        }
        guard case .authenticationFailure = error else {
            Issue.record("認証エラーを期待しましたが、別のエラーが発生しました。\(error)")
            return
        }
    }

    private func makePDF() throws -> Data {
        let data = NSMutableData()
        let consumer = try #require(CGDataConsumer(data: data as CFMutableData))
        var bounds = CGRect(x: 0, y: 0, width: 72, height: 72)
        let context = try #require(CGContext(consumer: consumer, mediaBox: &bounds, nil))
        context.beginPDFPage(nil)
        context.fill(bounds.insetBy(dx: 10, dy: 10))
        context.endPDFPage()
        context.closePDF()
        return data as Data
    }
}
