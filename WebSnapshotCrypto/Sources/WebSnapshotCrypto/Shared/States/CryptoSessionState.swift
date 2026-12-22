public enum CryptoSessionState: Equatable, Sendable {
    case uninitialized

    case locked

    case unlocking

    case unlocked

    case locking
}
