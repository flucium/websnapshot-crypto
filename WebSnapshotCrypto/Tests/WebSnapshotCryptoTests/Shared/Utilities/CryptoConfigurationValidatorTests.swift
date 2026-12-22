import Foundation
import Testing
import WebSnapshotCrypto

struct CryptoConfigurationValidatorTests {
    @Test func limitsInputBeforeDecoding() throws {
        let data = fixture()
        let padded = data + Data(repeating: 0x20, count: 16 * 1024 - data.count)
        let decoded = try CryptoConfigurationService.decode(padded)
        try CryptoConfigurationService.validate(decoded)

        #expect(throws: CryptoError.configurationTooLarge) {
            try CryptoConfigurationService.decode(padded + Data([0x20]))
        }
    }

    @Test func rejectsBrokenJSONAndUnsupportedAlgorithms() {
        for data in [
            Data(),
            Data("{".utf8),
            Data("{}".utf8),
            fixture(libraryID: "invalid"),
            fixture(keyID: "invalid"),
            fixture(kdf: "unknown"),
            fixture(cipher: "unknown"),
            fixture(salt: "invalid!"),
            fixture(encryptedKEK: "invalid!")
        ] {
            #expect(throws: CryptoError.invalidConfiguration) {
                try CryptoConfigurationService.decode(data)
            }
        }
    }

    @Test func rejectsInvalidVersionAndRevision() {
        #expect(throws: CryptoError.unsupportedConfigurationVersion) {
            try CryptoConfigurationService.decode(fixture(version: 2))
        }
        #expect(throws: CryptoError.invalidConfigurationRevision) {
            try CryptoConfigurationService.decode(fixture(revision: 0))
        }
    }

    @Test(arguments: [UInt32(0), 1, 599_999, 600_001, UInt32.max])
    func rejectsUnsupportedIterations(_ iterations: UInt32) throws {
        let data = fixture(iterations: iterations)
        #expect(throws: CryptoError.invalidIterationCount) {
            try CryptoConfigurationService.decode(data)
        }

        let configuration = try JSONDecoder().decode(CryptoConfiguration.self, from: data)
        #expect(throws: CryptoError.invalidIterationCount) {
            try CryptoConfigurationService.encode(configuration)
        }
        #expect(throws: CryptoError.invalidIterationCount) {
            try CryptoConfigurationService.unlock(configuration, password: "password")
        }
    }

    @Test func rejectsIncorrectKeyAndSaltSizes() {
        #expect(throws: CryptoError.invalidKeySize) {
            try CryptoConfigurationService.decode(fixture(keySize: 128))
        }
        for size in [15, 17] {
            let salt = Data(repeating: 0, count: size).base64EncodedString()
            #expect(throws: CryptoError.invalidSaltSize) {
                try CryptoConfigurationService.decode(fixture(salt: salt))
            }
        }
        for size in [59, 61] {
            let wrapped = Data(repeating: 0, count: size).base64EncodedString()
            #expect(throws: CryptoError.invalidWrappedKeySize) {
                try CryptoConfigurationService.decode(fixture(encryptedKEK: wrapped))
            }
        }
    }

    private func fixture(
        version: UInt16 = 1,
        libraryID: String = UUID().uuidString,
        revision: UInt64 = 1,
        kdf: String = "PBKDF2-HMAC-SHA256",
        iterations: UInt32 = 600_000,
        keySize: UInt16 = 256,
        salt: String = Data(repeating: 0, count: 16).base64EncodedString(),
        cipher: String = "AES-256-GCM",
        keyID: String = UUID().uuidString,
        encryptedKEK: String = Data(repeating: 0, count: 60).base64EncodedString()
    ) -> Data {
        Data("""
        {
            "formatVersion": \(version),
            "cryptoLibraryID": "\(libraryID)",
            "revision": \(revision),
            "keyDerivation": {
                "algorithm": "\(kdf)",
                "iterations": \(iterations),
                "keySize": \(keySize),
                "salt": "\(salt)"
            },
            "keyEncryption": {
                "algorithm": "\(cipher)",
                "keyID": "\(keyID)",
                "encryptedKEK": "\(encryptedKEK)"
            }
        }
        """.utf8)
    }
}
