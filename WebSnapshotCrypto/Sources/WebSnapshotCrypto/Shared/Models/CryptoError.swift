public enum CryptoError: Error, Equatable, Sendable {
    case invalidKeySize

    case invalidKeyPurpose

    case invalidWrappedKeySize

    case emptyPassword

    case invalidSaltSize

    case keyDerivationFailed

    case invalidConfiguration

    case configurationTooLarge

    case unsupportedConfigurationVersion

    case invalidConfigurationRevision

    case configurationRevisionOverflow

    case invalidIterationCount

    case secureEnclaveUnavailable

    case biometryUnavailable

    case biometryNotEnrolled

    case biometryLockout

    case invalidAuthenticationReason

    case biometricAuthenticationFailed

    case biometricAuthenticationCancelledByUser

    case biometricKeyUnavailable

    case invalidBiometricConfiguration

    case unsupportedBiometricConfigurationVersion

    case biometricConfigurationMismatch

    case sessionNotConfigured

    case sessionLocked

    case sessionAlreadyUnlocked

    case sessionBusy

    case missingPDFHeader

    case invalidWSPDFHeader

    case invalidMagicNumber

    case unsupportedWSPDFVersion

    case invalidHeaderSize

    case unsupportedCipherSuite

    case unsupportedFlags

    case invalidWSPDFSize

    case wspdfTooLarge

    case cryptoLibraryIDMismatch

    case keyIDMismatch

    case fileIDMismatch

    case contentIDMismatch

    case combinedRepresentationUnavailable
    
    // Post quantum
    //  unavailable
    case postQuantumUnavailable
    
    case signatureRequired

    case invalidSignature

    case signingKeyMismatch
}
