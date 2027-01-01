import Foundation

@available(macOS 10.15, iOS 13, tvOS 13, watchOS 6, *)
public actor CryptoSession {

    public struct EncryptedPDF: Sendable {

        public let data: Data

        public let wrappedKey: WrappedKey<ContentEncryptionKey>

        public let context: KeyWrappingContext.Content

        public init(data: Data, wrappedKey: WrappedKey<ContentEncryptionKey>, context: KeyWrappingContext.Content) {

            self.data = data
            
            self.wrappedKey = wrappedKey
            
            self.context = context
        }
    }

    private var configuration: CryptoConfiguration?

    private var keyEncryptionKey: KeyEncryptionKey?

    private var cancellations: [UUID: @Sendable () -> Void] = [:]

    private var lockWaiters: [CheckedContinuation<Void, Never>] = []

    private let beforeCompletion: (@Sendable () async -> Void)?
    
    public private(set) var state: CryptoSessionState = .uninitialized

    public private(set) var sessionID: UUID?

    public var isUnlocked: Bool {
        state == .unlocked
    }

    public var isLocked: Bool {
        !isUnlocked
    }

    public init() {

        beforeCompletion = nil
    }

    init(beforeCompletion: @escaping @Sendable () async -> Void) {

        self.beforeCompletion = beforeCompletion
    }

    public func configure(_ configuration: CryptoConfiguration) async throws {

        do {
            
            try CryptoConfigurationService.validate(configuration)
            
        } catch {
            await reset()
            
            throw error
        }

        self.configuration = configuration

        await lock()
    }

    public func unlock(password: String) async throws {

        try await unlock {
            configuration in
            
            try CryptoConfigurationService.unlock(configuration, password: password)
        }
    }
    
    // ===
    // macOS
    // ===
    //
    // ===
    // UNLOCK
    //  require [POST QUANTUM](bool)
    // ===
    #if os(macOS)
    @available(macOS 14, *)
    public func unlock(biometricConfiguration: BiometricConfiguration, reason: String, requirePostQuantum: Bool = false) async throws {
        
        try await unlock {
            configuration in
            
            // Biometric configuration (service)
            //  configuration
            //  biometric configuration(using)
            //  reason
            //  require post quantum
            try await BiometricConfigurationService.unlock(configuration, using: biometricConfiguration, reason: reason, requirePostQuantum: requirePostQuantum)
        }
    }
    
    
    // ===
    // UNLOCK
    //  any BiometricKeyProvider
    // ===
    @available(macOS 14, *)
    func unlock(biometricConfiguration: BiometricConfiguration, reason: String, using provider: any BiometricKeyProvider) async throws {

        try await unlock {
            configuration in
            
            try await BiometricConfigurationService.unlock(configuration, using: biometricConfiguration, reason: reason, provider: provider)
        }
        
    }
    
    // ===
    // macOS 26
    // ===
    //
    // ===
    // Provider: PQBiometricKeyProvider
    // ===
    @available(macOS 26, *)
    func unlock(biometricConfiguration: BiometricConfiguration, reason: String, using provider: any PQBiometricKeyProvider) async throws {
        
        try await unlock {
            configuration in
            
            // PQ biometric configuration (service)
            //  configuration
            //  biometric configuration(using)
            //  reason
            //  provider
            try await PQBiometricConfigurationService.unlock(configuration, using: biometricConfiguration, reason: reason, provider: provider)
        }
    }
    #endif

    private func unlock(using loadKey: @escaping @Sendable (CryptoConfiguration) async throws -> KeyEncryptionKey) async throws {

        guard let configuration else {
            throw CryptoError.sessionNotConfigured
        }

        guard state != .unlocked else {
            throw CryptoError.sessionAlreadyUnlocked
        }

        guard state == .locked else {
            throw CryptoError.sessionBusy
        }

        let operation = try start {
            try await loadKey(configuration)
        }

        state = .unlocking

        defer {

            if state == .unlocking {
                state = .locked
            }

            finish(operation.id)
        }

        let key = try await operation.value()

        guard state == .unlocking else {
            throw CancellationError()
        }

        try Task.checkCancellation()

        keyEncryptionKey = key
        
        sessionID = UUID()
        
        state = .unlocked
    }

    public func lock() async {

        keyEncryptionKey = nil
        
        sessionID = nil

        guard !cancellations.isEmpty else {
            
            state = configuration == nil ? .uninitialized : .locked
            
            return
        }

        state = .locking

        for cancel in cancellations.values {
            cancel()
        }

        await withCheckedContinuation { continuation in
            lockWaiters.append(continuation)
        }
    }

    public func reset() async {

        configuration = nil

        await lock()
    }

    public func encrypt(_ pdf: Data, fileID: UUID) async throws -> EncryptedPDF {

        try await withKey {
            key in

            let contentKey = ContentEncryptionKey(fileID: fileID, purpose: .pdf)

            let data = try PDFCryptor(contentKey: contentKey).encrypt(pdf)

            try Task.checkCancellation()

            let wrappedKey = try KeyWrappingService.wrap(using: key, contentKey)

            return EncryptedPDF(data: data, wrappedKey: wrappedKey, context: contentKey.context)
        }
    }

    public func decrypt(_ encryptedPDF: EncryptedPDF) async throws -> Data {

        try await withKey {
            key in

            let contentKey = try KeyWrappingService.unwrap(using: key, encryptedPDF.wrappedKey, context: encryptedPDF.context)

            try Task.checkCancellation()

            return try PDFCryptor(contentKey: contentKey).decrypt(encryptedPDF.data)
        }
    }

    public func encryptWSPDF(_ pdf: Data, fileID: UUID) async throws -> Data {

        try await withKey {
            key in

            try WSPDFService.encrypt(using: key, pdf, fileID: fileID)
        }
    }

    public func decryptWSPDF(_ data: Data, expectedFileID: UUID? = nil, expectedContentID: UUID? = nil) async throws -> Data {

        try await withKey {
            key in

            try WSPDFService.decrypt(using: key, data, expectedFileID: expectedFileID, expectedContentID: expectedContentID)
        }
    }

    // ===
    // macOS 26
    // ==
    #if os(macOS)
    @available(macOS 26, *)
    public func encryptSignedWSPDF(_ pdf: Data, fileID: UUID, signingKey: WSPDFSigningKey) async throws -> Data {
        
        // encrypt signed WSPDF (try await)
        try await encryptSignedWSPDF(pdf, fileID: fileID, signer: signingKey)
        
    }
    #endif

    
    // ===
    // macOS 26
    // ==
    @available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
    func encryptSignedWSPDF(_ pdf: Data, fileID: UUID, signer: any WSPDFSigner) async throws -> Data {
        try await withKey {
            key in
            
            try WSPDFService.encryptSigned(using: key, pdf, fileID: fileID, signer: signer)
        }
        
    }

    // ===
    // macOS 26
    // ==
    @available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
    public func decryptSignedWSPDF(_ data: Data, trustedPublicKey: Data, expectedFileID: UUID? = nil, expectedContentID: UUID? = nil) async throws -> Data {
        
        try await withKey {
            key in
        
            try WSPDFService.decryptSigned(using: key, data, trustedPublicKey: trustedPublicKey, expectedFileID: expectedFileID, expectedContentID: expectedContentID)
            
        }
        
    }

    private func withKey<Value: Sendable>(_ operation: @escaping @Sendable (KeyEncryptionKey) throws -> Value) async throws -> Value {

        guard let keyEncryptionKey, let sessionID, isUnlocked else {
            
            throw CryptoError.sessionLocked
            
        }

        let work = try start {
            
            try operation(keyEncryptionKey)
            
        }

        defer {
            finish(work.id)
        }

        let value = try await work.value()

        guard self.sessionID == sessionID, isUnlocked else {
            
            throw CancellationError()
            
        }

        try Task.checkCancellation()

        return value
    }

    private func start<Value: Sendable>(_ operation: @escaping @Sendable () async throws -> Value) throws -> Operation<Value> {

        try Task.checkCancellation()

        let task = Task.detached(priority: Task.currentPriority) { [beforeCompletion] in

            try Task.checkCancellation()

            let value = try await operation()

            await beforeCompletion?()

            try Task.checkCancellation()

            return value
        }

        let work = Operation(task: task)

        cancellations[work.id] = {
            task.cancel()
        }

        return work
    }

    private func finish(_ id: UUID) {

        cancellations[id] = nil

        guard state == .locking, cancellations.isEmpty else {
            return
        }

        state = configuration == nil ? .uninitialized : .locked

        let waiters = lockWaiters

        lockWaiters.removeAll()

        for waiter in waiters {
            
            waiter.resume()
            
        }
    }

    private struct Operation<Value: Sendable>: Sendable {

        let id = UUID()

        let task: Task<Value, Error>

        func value() async throws -> Value {

            try await withTaskCancellationHandler {
                
                try await task.value
                
            } onCancel: {
                task.cancel()
            }
        }
    }
}
