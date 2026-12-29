/**
 * Typed verification errors
 *
 * Verification failures carry the Signature-Error code the server should
 * report, rather than leaving it to be recovered by matching on message text.
 */

import { SignatureErrorCode } from './types.js'

export interface SignatureVerificationErrorOptions {
    /** Covered components the server requires, for invalid_input. */
    requiredInput?: string[]
    /**
     * Algorithms the verifier accepts, for unsupported_algorithm. Sent as
     * Accept-Signature-Alg -- NOT as a Signature-Error member, since the
     * supported_algorithms member was removed in -08.
     */
    supportedAlgorithms?: string[]
    cause?: unknown
}

export class SignatureVerificationError extends Error {
    readonly code: SignatureErrorCode
    readonly requiredInput?: string[]
    readonly supportedAlgorithms?: string[]

    constructor(
        code: SignatureErrorCode,
        message: string,
        options: SignatureVerificationErrorOptions = {},
    ) {
        super(message, { cause: options.cause })
        this.name = 'SignatureVerificationError'
        this.code = code
        this.requiredInput = options.requiredInput
        this.supportedAlgorithms = options.supportedAlgorithms
    }
}

export interface KeyFetchErrorOptions {
    /** The document that could not be fetched. */
    url: string
    /** The HTTP status, when a response arrived. */
    status?: number
    /**
     * True when another attempt may succeed: the fetch timed out, failed
     * before a response arrived, or was answered 5xx or 429. False for a
     * failure the next attempt would repeat: a 4xx, a refused redirect, a
     * body that is not a JSON object or is too large.
     */
    transient: boolean
    /** Epoch ms from which the resolver will fetch the document again. */
    retryAt?: number
    cause?: unknown
}

/**
 * A key or metadata document could not be fetched. Thrown by a key resolver
 * for the fetch that failed and, inside the refetch floor, for every lookup
 * that meets the stored failure. A verifier can answer a transient one as
 * its own failure (503 with Retry-After) instead of as a bad signature.
 */
export class KeyFetchError extends Error {
    readonly url: string
    readonly status?: number
    readonly transient: boolean
    readonly retryAt?: number

    constructor(message: string, options: KeyFetchErrorOptions) {
        super(message, { cause: options.cause })
        this.name = 'KeyFetchError'
        this.url = options.url
        this.transient = options.transient
        if (options.status !== undefined) this.status = options.status
        if (options.retryAt !== undefined) this.retryAt = options.retryAt
    }
}

/**
 * True for a KeyFetchError, including one from another copy of this
 * package (a dependency resolved to a different version), where
 * `instanceof` is false.
 */
export function isKeyFetchError(error: unknown): error is KeyFetchError {
    if (error instanceof KeyFetchError) return true
    const e = error as Partial<KeyFetchError> | null
    return (
        typeof e === 'object' &&
        e !== null &&
        e.name === 'KeyFetchError' &&
        typeof e.url === 'string' &&
        typeof e.transient === 'boolean'
    )
}

/** The key material is malformed, or forbidden by the specification. */
export function invalidKey(message: string): SignatureVerificationError {
    return new SignatureVerificationError('invalid_key', message)
}

/**
 * The algorithm is well formed but this verifier will not use it -- either
 * unimplemented, or outside the accepted set.
 */
export function unsupportedAlgorithm(
    message: string,
    supportedAlgorithms?: string[],
): SignatureVerificationError {
    return new SignatureVerificationError('unsupported_algorithm', message, {
        supportedAlgorithms,
    })
}

/** The Signature-Key scheme is not one this implementation understands. */
export function unsupportedScheme(message: string): SignatureVerificationError {
    return new SignatureVerificationError('unsupported_scheme', message)
}

/** The assertion is malformed. */
export function invalidJwt(message: string): SignatureVerificationError {
    return new SignatureVerificationError('invalid_jwt', message)
}

/** The discovery metadata document has no issuer member. */
export function issuerMissing(message: string): SignatureVerificationError {
    return new SignatureVerificationError('issuer_missing', message)
}

/**
 * The metadata document's issuer does not match the identity it was fetched
 * under. Binds the document to that identity, so a document served under one
 * origin cannot point jwks_uri at another's keys.
 */
export function issuerMismatch(message: string): SignatureVerificationError {
    return new SignatureVerificationError('issuer_mismatch', message)
}

/** The assertion is well formed but no longer valid. */
export function expiredJwt(message: string): SignatureVerificationError {
    return new SignatureVerificationError('expired_jwt', message)
}

/**
 * The signature's `created`, or the assertion's `iat`, is further ahead of
 * this verifier's clock than it allows. Nothing is malformed or timed out:
 * two clocks disagree. A fresh signature or assertion from the same clock
 * carries the same skew, so the sender waits rather than refreshes; the
 * response `Date` header is this verifier's clock.
 */
export function clockSkew(message: string): SignatureVerificationError {
    return new SignatureVerificationError('clock_skew', message)
}

/** The covered components are missing something the verifier requires. */
export function invalidInput(
    message: string,
    requiredInput?: string[],
): SignatureVerificationError {
    return new SignatureVerificationError('invalid_input', message, {
        requiredInput,
    })
}
