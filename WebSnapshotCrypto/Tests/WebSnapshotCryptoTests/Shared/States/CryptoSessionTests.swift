import CryptoKit
import Foundation
import Testing
@testable import WebSnapshotCrypto

struct CryptoSessionTests {

    private let pdf = Data("%PDF-1.7\n%%EOF".utf8)

    private static let configuration = Result {
        try CryptoConfigurationService.create(password: "password")
    }

    @Test func requiresConfigurationAndUnlock() async throws {

        let session = CryptoSession()

        #expect(await session.state == .uninitialized)
        #expect(await session.sessionID == nil)

        await #expect(throws: CryptoError.sessionNotConfigured) {
            try await session.unlock(password: "password")
        }

        await session.lock()

        #expect(await session.state == .uninitialized)

        try await session.configure(Self.configuration.get())

        #expect(await session.state == .locked)
        #expect(await session.isLocked)

        await #expect(throws: CryptoError.sessionLocked) {
            try await session.encrypt(pdf, fileID: UUID())
        }
    }

    @Test func failedUnlockDoesNotRetainAccess() async throws {

        let session = CryptoSession()

        try await session.configure(Self.configuration.get())

        await #expect(throws: CryptoError.emptyPassword) {
            try await session.unlock(password: "")
        }

        await #expect(throws: CryptoKitError.self) {
            try await session.unlock(password: "incorrect")
        }

        #expect(await session.state == .locked)
        #expect(await session.sessionID == nil)

        try await session.unlock(password: "password")

        let sessionID = try #require(await session.sessionID)

        await #expect(throws: CryptoError.sessionAlreadyUnlocked) {
            try await session.unlock(password: "password")
        }

        #expect(await session.sessionID == sessionID)
        #expect(await session.isUnlocked)
    }

    @Test func relockingPreservesEncryptedPDFsAndRenewsSessionID() async throws {

        let session = CryptoSession()

        try await session.configure(Self.configuration.get())
        try await session.unlock(password: "password")

        let sessionID = try #require(await session.sessionID)
        let fileID = UUID()
        let first = try await session.encrypt(pdf, fileID: fileID)
        let second = try await session.encrypt(pdf, fileID: fileID)

        #expect(first.context.fileID == fileID)
        #expect(first.context.purpose == .pdf)
        #expect(first.context.contentID != second.context.contentID)
        #expect(first.wrappedKey.combined != second.wrappedKey.combined)
        #expect(first.data != pdf)
        #expect(first.data != second.data)

        await session.lock()
        await session.lock()

        #expect(await session.state == .locked)
        #expect(await session.sessionID == nil)

        await #expect(throws: CryptoError.sessionLocked) {
            try await session.decrypt(first)
        }

        try await session.unlock(password: "password")

        let nextSessionID = try #require(await session.sessionID)

        #expect(nextSessionID != sessionID)
        #expect(try await session.decrypt(first) == pdf)
        #expect(try await session.decrypt(second) == pdf)
    }

    @Test func verifiesPDFAndContentContext() async throws {

        let session = CryptoSession()

        try await session.configure(Self.configuration.get())
        try await session.unlock(password: "password")

        await #expect(throws: CryptoError.missingPDFHeader) {
            try await session.encrypt(Data(), fileID: UUID())
        }

        let encrypted = try await session.encrypt(pdf, fileID: UUID())
        let context = KeyWrappingContext.Content(fileID: UUID(), contentID: encrypted.context.contentID, purpose: .pdf)
        let reassigned = CryptoSession.EncryptedPDF(data: encrypted.data, wrappedKey: encrypted.wrappedKey, context: context)

        await #expect(throws: CryptoKitError.self) {
            try await session.decrypt(reassigned)
        }

        var data = encrypted.data
        data[data.startIndex] ^= 1

        let modified = CryptoSession.EncryptedPDF(data: data, wrappedKey: encrypted.wrappedKey, context: encrypted.context)

        await #expect(throws: CryptoKitError.self) {
            try await session.decrypt(modified)
        }

        #expect(try await session.decrypt(encrypted) == pdf)
    }

    @Test func changingPasswordRequiresUnlockWithNewConfiguration() async throws {

        let configuration = try Self.configuration.get()
        let session = CryptoSession()

        try await session.configure(configuration)
        try await session.unlock(password: "password")

        let encrypted = try await session.encrypt(pdf, fileID: UUID())
        let wspdf = try await session.encryptWSPDF(pdf, fileID: UUID())
        let updated = try CryptoConfigurationService.changePassword(configuration, currentPassword: "password", newPassword: "updated")

        try await session.configure(updated)

        #expect(await session.state == .locked)
        #expect(await session.sessionID == nil)

        await #expect(throws: CryptoKitError.self) {
            try await session.unlock(password: "password")
        }

        try await session.unlock(password: "updated")

        #expect(try await session.decrypt(encrypted) == pdf)
        #expect(try await session.decryptWSPDF(wspdf) == pdf)
    }

    @Test func switchingLibrariesAndResetInvalidateAccess() async throws {

        let session = CryptoSession()

        try await session.configure(Self.configuration.get())
        try await session.unlock(password: "password")

        let encrypted = try await session.encrypt(pdf, fileID: UUID())
        let other = try CryptoConfigurationService.create(password: "password")

        try await session.configure(other)
        try await session.unlock(password: "password")

        await #expect(throws: CryptoKitError.self) {
            try await session.decrypt(encrypted)
        }

        await session.reset()

        #expect(await session.state == .uninitialized)
        #expect(await session.sessionID == nil)

        await #expect(throws: CryptoError.sessionNotConfigured) {
            try await session.unlock(password: "password")
        }
    }

    @Test func invalidConfigurationClearsPreviousSession() async throws {

        let session = CryptoSession()
        let configuration = try Self.configuration.get()

        try await session.configure(configuration)
        try await session.unlock(password: "password")

        let invalid = CryptoConfiguration(
            formatVersion: configuration.formatVersion,
            cryptoLibraryID: configuration.cryptoLibraryID,
            revision: 0,
            keyDerivation: configuration.keyDerivation,
            keyEncryption: configuration.keyEncryption
        )

        await #expect(throws: CryptoError.invalidConfigurationRevision) {
            try await session.configure(invalid)
        }

        #expect(await session.state == .uninitialized)
        #expect(await session.sessionID == nil)
    }

    @Test func lockRejectsAnUnlockThatFinishesLate() async throws {

        let gate = CompletionGate()
        let session = CryptoSession(beforeCompletion: gate.pause)

        try await session.configure(Self.configuration.get())
        await gate.enable()

        let unlock = Task {
            try await session.unlock(password: "password")
        }

        #expect(await gate.nextEvent() == .paused)
        #expect(await session.state == .unlocking)
        #expect(await session.sessionID == nil)

        await #expect(throws: CryptoError.sessionBusy) {
            try await session.unlock(password: "password")
        }

        let lock = Task {
            await session.lock()
        }

        #expect(await gate.nextEvent() == .cancelled)
        #expect(await session.state == .locking)

        await gate.release()
        await lock.value

        await #expect(throws: CancellationError.self) {
            try await unlock.value
        }

        #expect(await session.state == .locked)
        #expect(await session.sessionID == nil)
    }

    @Test func lockWaitsForAllOperationsAndDiscardsTheirResults() async throws {

        let gate = CompletionGate()
        let session = CryptoSession(beforeCompletion: gate.pause)

        try await session.configure(Self.configuration.get())
        try await session.unlock(password: "password")

        let encrypted = try await session.encrypt(pdf, fileID: UUID())

        await gate.enable()

        let decryption = Task {
            try await session.decrypt(encrypted)
        }

        let encryption = Task {
            try await session.encrypt(pdf, fileID: UUID())
        }

        #expect(await gate.nextEvent() == .paused)
        #expect(await gate.nextEvent() == .paused)

        let lock = Task {
            await session.lock()
        }

        #expect(await gate.nextEvent() == .cancelled)
        #expect(await gate.nextEvent() == .cancelled)
        #expect(await session.state == .locking)
        #expect(await session.sessionID == nil)

        await #expect(throws: CryptoError.sessionLocked) {
            try await session.decrypt(encrypted)
        }

        await #expect(throws: CryptoError.sessionBusy) {
            try await session.unlock(password: "password")
        }

        await gate.release()
        await lock.value

        await #expect(throws: CancellationError.self) {
            try await decryption.value
        }

        await #expect(throws: CancellationError.self) {
            try await encryption.value
        }

        #expect(await session.state == .locked)

        try await session.unlock(password: "password")

        #expect(try await session.decrypt(encrypted) == pdf)
    }

    @Test func callerCancellationDiscardsUnlockAndDecryptionResults() async throws {

        let gate = CompletionGate()
        let session = CryptoSession(beforeCompletion: gate.pause)

        try await session.configure(Self.configuration.get())
        await gate.enable()

        let unlock = Task {
            try await session.unlock(password: "password")
        }

        #expect(await gate.nextEvent() == .paused)

        unlock.cancel()

        #expect(await gate.nextEvent() == .cancelled)

        await gate.release()

        await #expect(throws: CancellationError.self) {
            try await unlock.value
        }

        #expect(await session.state == .locked)
        #expect(await session.sessionID == nil)

        try await session.unlock(password: "password")

        let encrypted = try await session.encrypt(pdf, fileID: UUID())

        await gate.enable()

        let decryption = Task {
            try await session.decrypt(encrypted)
        }

        #expect(await gate.nextEvent() == .paused)

        decryption.cancel()

        #expect(await gate.nextEvent() == .cancelled)

        await gate.release()

        await #expect(throws: CancellationError.self) {
            try await decryption.value
        }

        #expect(await session.isUnlocked)
        #expect(try await session.decrypt(encrypted) == pdf)
    }

    @Test func lockingAndCancellationDiscardWSPDFResults() async throws {

        let gate = CompletionGate()
        let session = CryptoSession(beforeCompletion: gate.pause)

        try await session.configure(Self.configuration.get())

        await #expect(throws: CryptoError.sessionLocked) {
            try await session.encryptWSPDF(pdf, fileID: UUID())
        }

        try await session.unlock(password: "password")

        let fileID = UUID()
        let data = try await session.encryptWSPDF(pdf, fileID: fileID)
        let header = try WSPDFService.unverifiedHeader(from: data)

        #expect(try await session.decryptWSPDF(data, expectedFileID: fileID, expectedContentID: header.contentID) == pdf)

        await gate.enable()

        let encryption = Task {
            try await session.encryptWSPDF(pdf, fileID: fileID)
        }

        #expect(await gate.nextEvent() == .paused)

        encryption.cancel()

        #expect(await gate.nextEvent() == .cancelled)

        let decryption = Task {
            try await session.decryptWSPDF(data)
        }

        #expect(await gate.nextEvent() == .paused)

        let lock = Task {
            await session.lock()
        }

        #expect(await gate.nextEvent() == .cancelled)
        #expect(await session.state == .locking)

        await gate.release()
        await lock.value

        await #expect(throws: CancellationError.self) {
            try await encryption.value
        }

        await #expect(throws: CancellationError.self) {
            try await decryption.value
        }

        await #expect(throws: CryptoError.sessionLocked) {
            try await session.decryptWSPDF(data)
        }

        try await session.unlock(password: "password")

        await #expect(throws: CryptoError.fileIDMismatch) {
            try await session.decryptWSPDF(data, expectedFileID: UUID())
        }

        #expect(try await session.decryptWSPDF(data, expectedFileID: fileID) == pdf)
    }

    #if os(macOS)
    @available(macOS 14, *)
    @Test func passwordAndBiometricsOpenEachOthersPDFs() async throws {
        let configuration = try Self.configuration.get()
        let provider = TestBiometricKeyProvider()
        let biometric = try await BiometricConfigurationService.create(configuration, password: "password", reason: "Register", using: provider)
        let session = CryptoSession()
        let fileID = UUID()

        try await session.configure(configuration)
        try await session.unlock(password: "password")
        let originalID = try #require(await session.sessionID)
        let original = try await session.encryptWSPDF(pdf, fileID: fileID)
        await session.lock()

        try await session.unlock(biometricConfiguration: biometric, reason: "Unlock", using: provider)
        let biometricID = try #require(await session.sessionID)
        #expect(biometricID != originalID)
        #expect(try await session.decryptWSPDF(original, expectedFileID: fileID) == pdf)
        let encrypted = try await session.encryptWSPDF(pdf, fileID: fileID)

        await #expect(throws: CryptoError.sessionAlreadyUnlocked) {
            try await session.unlock(biometricConfiguration: biometric, reason: "Unlock", using: provider)
        }

        await session.lock()
        #expect(await session.sessionID == nil)
        try await session.unlock(password: "password")
        #expect(try await session.decryptWSPDF(encrypted, expectedFileID: fileID) == pdf)
    }

    @available(macOS 14, *)
    @Test func cancelledBiometricsAllowPasswordRetry() async throws {
        let configuration = try Self.configuration.get()
        let provider = TestBiometricKeyProvider()
        let biometric = try await BiometricConfigurationService.create(configuration, password: "password", reason: "Register", using: provider)
        let cancelled = TestBiometricKeyProvider(key: provider.key) {
            throw CancellationError()
        }
        let session = CryptoSession()

        await #expect(throws: CryptoError.sessionNotConfigured) {
            try await session.unlock(biometricConfiguration: biometric, reason: "Unlock", using: cancelled)
        }

        try await session.configure(configuration)
        await #expect(throws: CancellationError.self) {
            try await session.unlock(biometricConfiguration: biometric, reason: "Unlock", using: cancelled)
        }

        #expect(await session.state == .locked)
        #expect(await session.sessionID == nil)
        try await session.unlock(password: "password")
        #expect(await session.isUnlocked)
    }

    @available(macOS 14, *)
    @Test(arguments: [true, false])
    func discardsLateBiometricAuthentication(lockSession: Bool) async throws {
        let configuration = try Self.configuration.get()
        let provider = TestBiometricKeyProvider()
        let biometric = try await BiometricConfigurationService.create(configuration, password: "password", reason: "Register", using: provider)
        let gate = CompletionGate()
        let pending = TestBiometricKeyProvider(key: provider.key, authenticate: gate.pause)
        let session = CryptoSession()

        try await session.configure(configuration)
        await gate.enable()

        let unlock = Task {
            try await session.unlock(biometricConfiguration: biometric, reason: "Unlock", using: pending)
        }

        #expect(await gate.nextEvent() == .paused)
        #expect(await session.state == .unlocking)
        await #expect(throws: CryptoError.sessionBusy) {
            try await session.unlock(password: "password")
        }

        let lock = Task {
            if lockSession {
                await session.lock()
            } else {
                unlock.cancel()
            }
        }

        #expect(await gate.nextEvent() == .cancelled)
        await gate.release()
        await lock.value
        await #expect(throws: CancellationError.self) {
            try await unlock.value
        }

        #expect(await session.state == .locked)
        #expect(await session.sessionID == nil)
    }
    #endif

    private actor CompletionGate {

        enum Event: Sendable {
            case paused

            case cancelled
        }

        private var isEnabled = false

        private var pending: [CheckedContinuation<Void, Never>] = []

        private let events = AsyncStream<Event>.makeStream()

        func enable() {

            isEnabled = true
        }

        func pause() async {

            guard isEnabled else {
                return
            }

            await withTaskCancellationHandler {
                await withCheckedContinuation { continuation in

                    pending.append(continuation)
                    events.continuation.yield(.paused)
                }
            } onCancel: {
                self.events.continuation.yield(.cancelled)
            }
        }

        func nextEvent() async -> Event? {

            var iterator = events.stream.makeAsyncIterator()

            return await iterator.next()
        }

        func release() {

            isEnabled = false

            for continuation in pending {
                continuation.resume()
            }

            pending.removeAll()
        }
    }
}
