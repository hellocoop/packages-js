/**
 * Type definitions for @hellocoop/httpsig
 */

import type { KeyFetchError } from './errors.js'
import type { InnerList } from './structured-fields.js'
import type { KeyResolver } from './key-resolver.js'

/**
 * Valid derived components from RFC 9421 Section 2.2
 */
export const VALID_DERIVED_COMPONENTS = [
    '@method',
    '@target-uri',
    '@authority',
    '@scheme',
    '@request-target',
    '@path',
    '@query',
    '@query-param',
    '@status',
] as const

/**
 * Default components for GET requests (no body)
 * Per AAuth HTTPSig profile (Section 10.3)
 */
export const DEFAULT_COMPONENTS_GET = [
    '@method',
    '@authority',
    '@path',
    'signature-key',
] as const

/**
 * Default components for requests with a body (POST, PUT, PATCH, etc.)
 * Per AAuth HTTPSig profile (Section 10.3)
 */
export const DEFAULT_COMPONENTS_BODY = [
    '@method',
    '@authority',
    '@path',
    'content-type',
    'signature-key',
] as const

export type SignatureKeyType =
    | { type: 'hwk' }
    | { type: 'jwt'; jwt: string }
    | { type: 'jkt_jwt'; jwt: string }
    | { type: 'jwks_uri'; id: string; kid: string; dwk: string }
// Note: x509 scheme support can be added in the future
// | { type: 'x509'; cert: string }
// Recommended implementation: use @peculiar/x509 for certificate parsing
// See: https://github.com/PeculiarVentures/x509

export interface HttpSigFetchOptions extends RequestInit {
    // Required: Key as JWK (private key with 'd' param, or public key without)
    signingKey: JsonWebKey

    // Required when signingKey is a public JWK (no 'd' param): CryptoKey handle for signing
    signingCryptoKey?: CryptoKey

    // Required: Signature-Key header configuration
    signatureKey: SignatureKeyType

    // Optional parameters
    label?: string // Signature label (default: 'sig')
    components?: string[] // Override default components

    /**
     * Content-Digest coverage for requests with a body, per the AAuth HTTPSig
     * profile (Section 10.3): a request carrying a body to a PS or AS
     * endpoint MUST cover `content-digest` (RFC 9530).
     *
     * - `'auto'` (default): cover `content-digest` when the body's exact
     *   bytes are available to hash here -- a string, Uint8Array,
     *   ArrayBuffer, or Buffer. A body whose bytes are produced by the fetch
     *   implementation (ReadableStream, FormData, Blob) is signed without it.
     * - `'require'`: like `'auto'`, but throw on a body that cannot be
     *   digested instead of silently dropping the component. PS and AS
     *   callers use this: refusing to sign beats sending a request the
     *   server must reject.
     * - `'omit'`: never auto-append `content-digest` (the pre-2.2 behavior).
     *   It is still covered when listed explicitly in `components`.
     */
    contentDigest?: 'auto' | 'require' | 'omit'

    // Testing mode
    dryRun?: boolean // Return headers without fetching (still returns Promise)

    // When true, fetch returns { response, sent } — letting callers inspect the
    // signed Headers that actually went on the wire (Signature, Signature-Input,
    // Signature-Key, Content-Type, Content-Digest, etc.) for logging/audit.
    returnSent?: boolean
}

/**
 * The signed request that was sent to the server. Returned when `returnSent: true`
 * is passed to fetch(), so callers can render the actual on-the-wire headers
 * instead of fabricating placeholders.
 */
export interface SentRequest {
    method: string
    url: string
    headers: Headers
    body?: BodyInit | null
}

/**
 * Result shape when fetch() is called with `returnSent: true`.
 */
export interface HttpSigFetchResultWithSent {
    response: Response
    sent: SentRequest
}

export interface VerifyRequest {
    method: string
    authority: string // Required: canonical authority to validate against (per AAuth Section 10.3.1)
    path: string // Request path (e.g., '/data')
    query?: string // Optional query string without leading '?' (e.g., 'foo=bar&baz=qux')
    headers: Headers | Record<string, string | string[]>
    body?: string | Buffer | Uint8Array
}

export interface VerifyOptions {
    // Timestamp validation
    // How far `created` (and a jkt-jwt `iat`) may be ahead of this
    // verifier's clock, and how old `created` may be, in seconds (default:
    // 60). Ahead of the clock by more than this is `clock_skew`; older is
    // `invalid_signature`. `exp` gets no tolerance.
    maxClockSkew?: number

    /**
     * Longest a fetched metadata document or JWKS is treated as fresh, in ms
     * (default: 3600000). A shorter `Cache-Control: max-age` on the response
     * is honored, down to the one-minute refetch floor. Ignored when
     * `keyResolver` is given -- set `maxTtlMs` on the resolver instead.
     */
    jwksCacheTtl?: number

    /**
     * Key discovery for the jwks_uri scheme. Create one with
     * `createKeyResolver()` to supply the cache store, the fetch, a timeout,
     * and an `onFetch` hook for logging, and share it across requests.
     * Defaults to a built-in resolver on a bounded in-memory store using
     * `globalThis.fetch`.
     */
    keyResolver?: KeyResolver

    /**
     * When a jwks_uri signature fails to verify, fetch the signer's keys
     * again (subject to the resolver's refetch floor) and verify once more if
     * the key under that `kid` changed. Covers a signer that replaced key
     * material without changing the `kid`. Default: false.
     */
    refreshOnVerifyFailure?: boolean

    /**
     * The algorithms this verifier accepts. A key whose `alg` falls outside
     * this set is rejected with `unsupported_algorithm`, and the set is
     * reported back on the result as `acceptSignatureAlg` so the caller can
     * send it in an Accept-Signature-Alg response header.
     *
     * Defaults to every algorithm this implementation can verify
     * (SUPPORTED_ALGORITHMS). Narrow it to decline algorithms by policy --
     * for example to accept Ed25519 only, or to refuse RSASSA-PKCS1-v1_5.
     */
    supportedAlgorithms?: SignatureAlgorithm[]

    /**
     * The smallest RSA modulus, in bits, this verifier accepts on any key it
     * verifies with (default: 2048). RFC 7518 Section 3.3 requires 2048 bits
     * or more for RS256 and PS256 and their larger-hash variants, so a value
     * below 2048 is refused with a TypeError. Raise it to require larger keys.
     * A smaller key fails with `invalid_key`.
     */
    minRsaModulusLength?: number

    /**
     * When true, a request with a body fails verification unless the
     * signature covers `content-digest` and `content-type` (and the digest
     * validates against the body). This is how a PS or AS endpoint, a
     * resource's authorization endpoint and any revocation endpoint enforce
     * the AAuth HTTPSig profile (Covered Components) -- without it the
     * digest is validated only when the signer chose to cover it, which
     * enforces nothing. For its other requests a resource declares what it
     * needs via `additional_signature_components` in resource metadata.
     */
    requireContentDigest?: boolean
}

// Note: the strictAAuth option was removed in 2.0. Covering `signature-key` is
// a requirement of the specification, not a profile choice -- an uncovered
// Signature-Key header admits the scheme-substitution and identity-
// substitution attacks -- so it is always enforced and cannot be disabled.

export interface VerificationResult {
    verified: boolean // Overall verification status
    label: string // Signature label used
    keyType: 'hwk' | 'jwt' | 'jkt_jwt' | 'jwks_uri'
    publicKey: JsonWebKey // Extracted public key
    thumbprint: string // JWK thumbprint (RFC 7638) - stable key identifier
    created: number // Signature timestamp

    // JWT-specific fields (if keyType === 'jwt')
    // Note: JWT is NOT validated - caller must validate issuer, expiration, etc.
    jwt?: {
        header: object
        payload: object
        raw: string // Raw JWT for caller to validate
    }

    // jkt-jwt-specific fields (if keyType === 'jkt_jwt')
    // JWT is fully validated: signature, iss thumbprint, exp/iat
    jkt_jwt?: {
        header: object
        payload: object
        raw: string // Raw JWT
        identityKey: JsonWebKey // Enclave/identity public key from JWT header jwk
        identityThumbprint: string // JWK Thumbprint URI (urn:jkt:<hash>:<thumbprint>)
    }

    // JWKS URI-specific fields (if keyType === 'jwks_uri')
    jwks_uri?: {
        id: string
        kid: string
        dwk: string
    }

    // Error information
    error?: string

    // Structured error for Signature-Error response header
    signatureError?: SignatureError

    /**
     * Present when verification failed because a key or metadata document
     * could not be fetched (jwks_uri scheme). When its `transient` is true
     * the signature was not judged at all: the verifier may answer 503 with
     * Retry-After from `retryAt` rather than a Signature-Error.
     */
    keyFetchError?: KeyFetchError

    /**
     * The algorithms this verifier accepts. Present when verification failed
     * with `unsupported_algorithm`. Send it in an Accept-Signature-Alg
     * response header -- not in Signature-Error, whose supported_algorithms
     * member was removed in -08.
     */
    acceptSignatureAlg?: string[]
}

export interface ParsedSignatureInput {
    /** The Dictionary key this signature is under. */
    label: string
    /** The covered component identifiers, unquoted. */
    components: string[]
    /**
     * The Inner List parameters, as Structured Field values: `created` is an
     * Integer, a quoted `keyid` is a string, a bare one is a `Token`.
     */
    params: {
        created: number
        [key: string]: any
    }
    /**
     * The parsed Inner List exactly as the signer sent it. Serializing this is
     * how `@signature-params` is reproduced for the signature base -- it is
     * covered by the signature, so every parameter must survive the round
     * trip, including ones this implementation does not act on.
     */
    signatureParams: InnerList
}

export interface ParsedSignatureKey {
    label: string
    type: 'hwk' | 'jwt' | 'jkt_jwt' | 'jwks_uri'
    value: HwkValue | JwtValue | JwksUriValue
}

export interface HwkValue {
    /** REQUIRED. A fully-specified JOSE algorithm identifier. */
    alg: string
    kty: string
    crv?: string
    x?: string
    y?: string
    n?: string
    e?: string
    /** AKP (ML-DSA) public key, RFC 9964. */
    pub?: string
}

export interface JwtValue {
    jwt: string
}

export interface JwksUriValue {
    id: string
    kid: string
    dwk: string
}

/**
 * Signature-Error error codes (draft-hardt-httpbis-signature-key Section 6.2)
 */
export type SignatureErrorCode =
    | 'unsupported_algorithm'
    | 'unsupported_scheme'
    | 'invalid_signature'
    | 'invalid_input'
    | 'invalid_request'
    | 'invalid_key'
    | 'unknown_key'
    | 'invalid_jwt'
    | 'expired_jwt'
    | 'revoked_jwt'
    | 'clock_skew'
    | 'issuer_missing'
    | 'issuer_mismatch'

/**
 * Parsed Signature-Error header
 *
 * The supported_algorithms member was removed in -08; a server states what
 * would have worked in Accept-Signature-Alg instead.
 */
export interface SignatureError {
    error: SignatureErrorCode
    required_input?: string[]
}

/**
 * Signature-Key schemes defined by the draft. Not all are implemented here.
 */
export type SignatureKeyScheme =
    | 'hwk'
    | 'jwt'
    | 'jkt-jwt'
    | 'jwks_uri'
    | 'jwks'
    | 'self-jwt'
    | 'x509'

/**
 * Parsed Accept-Signature header parameters
 *
 * The sigkey parameter was removed in -08. Use the Accept-Signature-Scheme
 * and Accept-Signature-Alg header fields.
 */
export interface AcceptSignatureParams {
    label: string
    components: string[]
    alg?: string
    tag?: string
}

/**
 * Fully-specified JOSE algorithm identifiers this implementation supports.
 */
export type SignatureAlgorithm =
    | 'Ed25519'
    | 'Ed448'
    | 'ES256'
    | 'ES384'
    | 'ES512'
    | 'PS256'
    | 'PS384'
    | 'PS512'
    | 'RS256'
    | 'RS384'
    | 'RS512'
    | 'ML-DSA-44'
    | 'ML-DSA-65'
    | 'ML-DSA-87'

/**
 * Algorithm parameters for signing
 */
export interface AlgorithmParams {
    name: string
    hash?: string
    namedCurve?: string
    modulusLength?: number
    publicExponent?: Uint8Array
    saltLength?: number
}
