/**
 * Cryptographic utilities for HTTP Message Signatures
 *
 * Algorithm determination follows draft-hardt-httpbis-signature-key-08,
 * Algorithm Determination: the signature algorithm is taken from the JWK `alg`
 * member, which must be a fully-specified identifier (RFC 9864). It is never
 * derived from `kty` and `crv` -- those underdetermine the algorithm for RSA
 * keys, which have no curve and leave both padding and hash free, and for EC
 * keys, whose curve does not fix the hash.
 */

import { AlgorithmParams } from '../types.js'
import { invalidKey, unsupportedAlgorithm } from '../errors.js'

interface AlgorithmSpec {
    /** The key type this algorithm requires. */
    kty: string
    /** The curve this algorithm requires, where the key type has one. */
    crv?: string
    /**
     * WebCrypto parameters. The same object is passed to importKey and to
     * sign/verify; each ignores the members it does not use.
     */
    params: AlgorithmParams
}

/**
 * Fully-specified JOSE algorithm identifiers this implementation supports.
 *
 * Note ES512 uses P-521, not a "P-512" curve.
 */
export const FULLY_SPECIFIED_ALGORITHMS: Readonly<
    Record<string, AlgorithmSpec>
> = {
    Ed25519: {
        kty: 'OKP',
        crv: 'Ed25519',
        params: { name: 'Ed25519' },
    },
    Ed448: {
        kty: 'OKP',
        crv: 'Ed448',
        params: { name: 'Ed448' },
    },
    ES256: {
        kty: 'EC',
        crv: 'P-256',
        params: { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' },
    },
    ES384: {
        kty: 'EC',
        crv: 'P-384',
        params: { name: 'ECDSA', namedCurve: 'P-384', hash: 'SHA-384' },
    },
    ES512: {
        kty: 'EC',
        crv: 'P-521',
        params: { name: 'ECDSA', namedCurve: 'P-521', hash: 'SHA-512' },
    },
    PS256: {
        kty: 'RSA',
        params: { name: 'RSA-PSS', hash: 'SHA-256', saltLength: 32 },
    },
    PS384: {
        kty: 'RSA',
        params: { name: 'RSA-PSS', hash: 'SHA-384', saltLength: 48 },
    },
    PS512: {
        kty: 'RSA',
        params: { name: 'RSA-PSS', hash: 'SHA-512', saltLength: 64 },
    },
    RS256: {
        kty: 'RSA',
        params: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    },
    RS384: {
        kty: 'RSA',
        params: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-384' },
    },
    RS512: {
        kty: 'RSA',
        params: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-512' },
    },
    // ML-DSA (FIPS 204) in JOSE, RFC 9964. AKP has no curve: the parameter
    // set is named by alg alone. Needs a runtime with WebCrypto ML-DSA: Node
    // 24.7 or later, or Cloudflare Workers with the
    // webcrypto_modern_algorithms compatibility flag. Elsewhere the import
    // fails and verification reports unsupported_algorithm.
    'ML-DSA-44': {
        kty: 'AKP',
        params: { name: 'ML-DSA-44' },
    },
    'ML-DSA-65': {
        kty: 'AKP',
        params: { name: 'ML-DSA-65' },
    },
    'ML-DSA-87': {
        kty: 'AKP',
        params: { name: 'ML-DSA-87' },
    },
}

/**
 * The smallest RSA modulus a verifier accepts by default, in bits. RFC 7518
 * Section 3.3: "A key of size 2048 bits or larger MUST be used".
 */
export const MIN_RSA_MODULUS_LENGTH = 2048

/**
 * Every algorithm this implementation can verify. A deployment accepting a
 * narrower set passes `supportedAlgorithms` to verify().
 */
export const SUPPORTED_ALGORITHMS: readonly string[] = Object.freeze(
    Object.keys(FULLY_SPECIFIED_ALGORITHMS),
)

/**
 * Identifiers that name a different signature algorithm depending on the key
 * they are used with. Deprecated by RFC 9864 and forbidden by the draft.
 */
export const POLYMORPHIC_ALGORITHMS: ReadonlySet<string> = new Set(['EdDSA'])

/**
 * Shared-secret algorithms. Every scheme here distributes a public key, and a
 * secret handed to the verifier proves nothing, so these are rejected rather
 * than merely unimplemented.
 */
export const SYMMETRIC_ALGORITHMS: ReadonlySet<string> = new Set([
    'HS256',
    'HS384',
    'HS512',
    'hmac-sha256',
])

/** Key members each key type requires. */
const REQUIRED_MEMBERS: Record<string, string[]> = {
    OKP: ['crv', 'x'],
    EC: ['crv', 'x', 'y'],
    RSA: ['n', 'e'],
    AKP: ['pub'],
}

/**
 * Determine the signature algorithm for a JWK, validating it in the process.
 *
 * Throws a SignatureVerificationError carrying the Signature-Error code the
 * verifier should report.
 */
export function determineAlgorithm(jwk: JsonWebKey): AlgorithmParams {
    if (!jwk || typeof jwk !== 'object') {
        throw invalidKey('JWK is not an object')
    }

    if (!jwk.kty) {
        throw invalidKey('JWK missing required member: kty')
    }

    // A shared secret cannot prove possession to a verifier that holds it.
    if (jwk.kty === 'oct') {
        throw invalidKey(
            'Symmetric keys are not permitted: kty "oct" names a shared secret',
        )
    }

    const alg = jwk.alg

    if (!alg) {
        throw invalidKey(
            'JWK missing required member: alg. The algorithm is taken from the key and is not derived from kty and crv',
        )
    }

    if (SYMMETRIC_ALGORITHMS.has(alg)) {
        throw invalidKey(
            `Symmetric algorithms are not permitted: "${alg}" names a shared secret`,
        )
    }

    if (POLYMORPHIC_ALGORITHMS.has(alg)) {
        throw invalidKey(
            `Polymorphic algorithm identifier "${alg}" is not permitted. Use a fully-specified identifier such as Ed25519 or Ed448 (RFC 9864)`,
        )
    }

    const spec = FULLY_SPECIFIED_ALGORITHMS[alg]
    if (!spec) {
        throw unsupportedAlgorithm(
            `Unsupported or not fully-specified algorithm: "${alg}"`,
        )
    }

    // The key-structure members are redundant with a fully-specified alg. Use
    // the redundancy as a check: a key that can be read two ways is rejected
    // rather than resolved in favour of either reading.
    if (jwk.kty !== spec.kty) {
        throw invalidKey(
            `JWK kty "${jwk.kty}" is inconsistent with alg "${alg}", which requires kty "${spec.kty}"`,
        )
    }

    if (spec.crv && jwk.crv !== spec.crv) {
        throw invalidKey(
            `JWK crv "${jwk.crv}" is inconsistent with alg "${alg}", which requires crv "${spec.crv}"`,
        )
    }

    for (const member of REQUIRED_MEMBERS[spec.kty] ?? []) {
        if (!(jwk as Record<string, unknown>)[member]) {
            throw invalidKey(
                `${spec.kty} JWK missing required member: ${member}`,
            )
        }
    }

    return spec.params
}

/**
 * Get algorithm parameters from a JWK.
 */
export function getAlgorithmFromJwk(jwk: JsonWebKey): AlgorithmParams {
    return determineAlgorithm(jwk)
}

/**
 * Validate a JWK, including that its algorithm is fully specified and
 * consistent with its key material.
 */
export function validateJwk(jwk: JsonWebKey): void {
    determineAlgorithm(jwk)
}

/**
 * WebCrypto implementations disagree on which JWK `alg` values they accept:
 * workerd rejects an Ed25519 import whose `alg` is the fully-specified
 * "Ed25519" the -08 wire format requires, expecting "EdDSA". The operation
 * is already resolved by determineAlgorithm, so drop the hint before import.
 *
 * An AKP key keeps it: Node and workerd both refuse to import an ML-DSA JWK
 * without `alg`, and determineAlgorithm has already checked it names the
 * parameter set being imported.
 */
function forImport(jwk: JsonWebKey): JsonWebKey {
    if (jwk.kty === 'AKP') return jwk
    const { alg: _alg, ...rest } = jwk
    return rest
}

/**
 * A runtime without the algorithm (ML-DSA before Node 24.7 or without the
 * Workers flag, Ed448 on Workers) throws NotSupportedError. That is a
 * capability statement, not a malformed key, so report unsupported_algorithm.
 */
async function importJwk(
    jwk: JsonWebKey,
    algorithm: AlgorithmParams,
    usage: KeyUsage,
): Promise<CryptoKey> {
    try {
        return await crypto.subtle.importKey(
            'jwk',
            forImport(jwk),
            algorithm,
            false,
            [usage],
        )
    } catch (error) {
        if ((error as { name?: string })?.name === 'NotSupportedError') {
            throw unsupportedAlgorithm(
                `Algorithm "${jwk.alg}" is not available in this runtime`,
            )
        }
        throw error
    }
}

/**
 * Check a minimum RSA modulus length option. Below the RFC 7518 floor is a
 * configuration error, not a verification failure.
 */
export function checkMinRsaModulusLength(value: number): number {
    if (!Number.isInteger(value) || value < MIN_RSA_MODULUS_LENGTH) {
        throw new TypeError(
            `minRsaModulusLength must be an integer of at least ${MIN_RSA_MODULUS_LENGTH} (RFC 7518 Section 3.3), got ${value}`,
        )
    }
    return value
}

/**
 * Import a JWK as a CryptoKey for signing
 */
export async function importPrivateKey(jwk: JsonWebKey): Promise<CryptoKey> {
    const algorithm = determineAlgorithm(jwk)
    return await importJwk(jwk, algorithm, 'sign')
}

export interface ImportPublicKeyOptions {
    /** Smallest RSA modulus accepted, in bits (default: 2048). */
    minRsaModulusLength?: number
}

/**
 * Import a JWK as a CryptoKey for verification.
 *
 * An RSA key whose modulus is shorter than `minRsaModulusLength` (default
 * 2048, RFC 7518 Section 3.3) is rejected with invalid_key.
 */
export async function importPublicKey(
    jwk: JsonWebKey,
    options: ImportPublicKeyOptions = {},
): Promise<CryptoKey> {
    const algorithm = determineAlgorithm(jwk)
    const key = await importJwk(jwk, algorithm, 'verify')

    if (jwk.kty === 'RSA') {
        const min = options.minRsaModulusLength ?? MIN_RSA_MODULUS_LENGTH
        const bits = (key.algorithm as RsaHashedKeyAlgorithm).modulusLength
        if (!(bits >= min)) {
            throw invalidKey(
                `RSA modulus is ${bits} bits; this verifier requires at least ${min} (RFC 7518 Section 3.3)`,
            )
        }
    }

    return key
}

/**
 * Whether a JWK carries private key material: `d` for OKP, EC and RSA,
 * `priv` for AKP (RFC 9964).
 */
export function hasPrivateKeyMaterial(jwk: JsonWebKey): boolean {
    return Boolean(jwk.d || (jwk as { priv?: string }).priv)
}

/**
 * Extract public JWK from private JWK
 */
export function getPublicJwk(privateJwk: JsonWebKey): JsonWebKey {
    const { d, p, q, dp, dq, qi, oth, ...rest } = privateJwk
    const { priv: _priv, ...publicJwk } = rest as JsonWebKey & {
        priv?: string
    }
    return publicJwk
}

/**
 * Sign data with a private key
 */
export async function sign(
    data: Uint8Array,
    privateKey: CryptoKey,
    algorithm: AlgorithmParams,
): Promise<Uint8Array> {
    const signature = await crypto.subtle.sign(
        algorithm,
        privateKey,
        data as BufferSource,
    )

    return new Uint8Array(signature)
}

/**
 * Verify signature with a public key
 */
export async function verify(
    data: Uint8Array,
    signature: Uint8Array,
    publicKey: CryptoKey,
    algorithm: AlgorithmParams,
): Promise<boolean> {
    return await crypto.subtle.verify(
        algorithm,
        publicKey,
        signature as BufferSource,
        data as BufferSource,
    )
}

/**
 * Algorithms generateKeyPair can produce.
 */
export type GeneratableAlgorithm =
    | 'Ed25519'
    | 'ES256'
    | 'ES384'
    | 'ES512'
    | 'ML-DSA-44'
    | 'ML-DSA-65'
    | 'ML-DSA-87'

/**
 * Options for key pair generation
 */
export interface GenerateKeyPairOptions {
    algorithm?: GeneratableAlgorithm // default: 'Ed25519'
    extractable?: boolean // default: true
}

/**
 * Generated key pair
 */
export interface KeyPair {
    privateKey: CryptoKey // CryptoKey handle for signing
    publicKey: JsonWebKey // Public key as JWK, carrying alg
}

/**
 * Generate a signing key pair.
 *
 * The exported public JWK carries `alg`, which WebCrypto does not set. Without
 * it the key cannot be conveyed by the hwk scheme.
 */
export async function generateKeyPair(
    options?: GenerateKeyPairOptions,
): Promise<KeyPair> {
    const algorithm = options?.algorithm ?? 'Ed25519'
    const extractable = options?.extractable ?? true

    const spec = FULLY_SPECIFIED_ALGORITHMS[algorithm]
    if (!spec) {
        throw new Error(`Unsupported algorithm: ${algorithm}`)
    }

    const genAlgorithm: AlgorithmIdentifier | EcKeyGenParams = spec.crv
        ? spec.params.name === 'ECDSA'
            ? { name: 'ECDSA', namedCurve: spec.crv }
            : { name: spec.params.name }
        : { name: spec.params.name }

    const keyPair = (await crypto.subtle.generateKey(
        genAlgorithm,
        extractable,
        ['sign', 'verify'],
    )) as CryptoKeyPair

    // Public key is always exportable
    const publicKey = await crypto.subtle.exportKey('jwk', keyPair.publicKey)

    // WebCrypto omits alg; the draft requires it.
    publicKey.alg = algorithm

    return {
        privateKey: keyPair.privateKey,
        publicKey,
    }
}
