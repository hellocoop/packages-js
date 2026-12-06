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

import type { AlgorithmParams, SignatureAlgorithm } from '../types.js'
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
}

/**
 * ML-DSA (FIPS 204) parameter sets, as JOSE registers them (RFC 9964): an
 * `AKP` key whose `alg` names the parameter set, with its public key in `pub`.
 * WebCrypto implements them only in some runtimes (Node.js 24.7 and later;
 * Cloudflare Workers with the `webcrypto_modern_algorithms` compatibility
 * flag), so each is used only where `isAlgorithmAvailable` finds it, and
 * declined as unsupported_algorithm elsewhere.
 */
export const ML_DSA_ALGORITHMS: Readonly<
    Record<string, AlgorithmSpec & { publicKeyBytes: number }>
> = {
    'ML-DSA-44': {
        kty: 'AKP',
        params: { name: 'ML-DSA-44' },
        publicKeyBytes: 1312,
    },
    'ML-DSA-65': {
        kty: 'AKP',
        params: { name: 'ML-DSA-65' },
        publicKeyBytes: 1952,
    },
    'ML-DSA-87': {
        kty: 'AKP',
        params: { name: 'ML-DSA-87' },
        publicKeyBytes: 2592,
    },
}

/**
 * Every algorithm this implementation can verify in any runtime. A deployment
 * accepting a narrower set passes `supportedAlgorithms` to verify(). The
 * ML-DSA parameter sets are left out: `availableAlgorithms()` adds the ones
 * this runtime implements.
 */
export const SUPPORTED_ALGORITHMS: readonly string[] = Object.freeze(
    Object.keys(FULLY_SPECIFIED_ALGORITHMS),
)

const availability = new Map<string, Promise<boolean>>()

/**
 * Whether this runtime's WebCrypto implements `alg`. The algorithms in
 * SUPPORTED_ALGORITHMS are assumed; an ML-DSA parameter set is tried once,
 * by generating a key, and the answer kept for the life of the process.
 */
export function isAlgorithmAvailable(alg: string): Promise<boolean> {
    if (FULLY_SPECIFIED_ALGORITHMS[alg]) return Promise.resolve(true)
    const spec = ML_DSA_ALGORITHMS[alg]
    if (!spec) return Promise.resolve(false)
    let answer = availability.get(alg)
    if (!answer) {
        answer = crypto.subtle
            .generateKey(spec.params, false, ['sign', 'verify'])
            .then(
                () => true,
                () => false,
            )
        availability.set(alg, answer)
    }
    return answer
}

/**
 * Every algorithm this implementation can verify in some runtime: the ones
 * `availableAlgorithms()` may return.
 */
export const ALL_ALGORITHMS: readonly string[] = Object.freeze([
    ...SUPPORTED_ALGORITHMS,
    ...Object.keys(ML_DSA_ALGORITHMS),
])

/**
 * Every algorithm this implementation can verify in this runtime:
 * SUPPORTED_ALGORITHMS and the ML-DSA parameter sets WebCrypto implements
 * here, ML-DSA-44 included. What verify() accepts by default is
 * `defaultAlgorithms()`.
 */
export async function availableAlgorithms(): Promise<string[]> {
    const mlDsa = Object.keys(ML_DSA_ALGORITHMS)
    const found = await Promise.all(mlDsa.map(isAlgorithmAvailable))
    return [...SUPPORTED_ALGORITHMS, ...mlDsa.filter((_, i) => found[i])]
}

/**
 * Algorithms implemented here that verify() accepts only when the caller names
 * them in `supportedAlgorithms`. ML-DSA-44 is NIST security category 2, below
 * what current guidance recommends (ML-DSA-65, or ML-DSA-87, which CNSA 2.0
 * requires), so a verifier opts in to it rather than accepting it unasked.
 */
export const OPT_IN_ALGORITHMS: ReadonlySet<string> = new Set(['ML-DSA-44'])

/**
 * What verify() accepts when `supportedAlgorithms` is not given, in any
 * runtime: every algorithm implemented here except OPT_IN_ALGORITHMS. An
 * ML-DSA parameter set is accepted only where `isAlgorithmAvailable` finds it;
 * `defaultAlgorithms()` gives the set for this runtime.
 */
export const DEFAULT_ALGORITHMS: readonly SignatureAlgorithm[] = Object.freeze(
    ALL_ALGORITHMS.filter(
        (alg) => !OPT_IN_ALGORITHMS.has(alg),
    ) as SignatureAlgorithm[],
)

/** What verify() accepts by default in this runtime: DEFAULT_ALGORITHMS it implements. */
export async function defaultAlgorithms(): Promise<SignatureAlgorithm[]> {
    const found = await Promise.all(
        DEFAULT_ALGORITHMS.map(isAlgorithmAvailable),
    )
    return DEFAULT_ALGORITHMS.filter((_, i) => found[i])
}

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

    const mlDsa = ML_DSA_ALGORITHMS[alg]
    if (mlDsa) {
        return determineMlDsa(jwk, alg, mlDsa)
    }

    // AKP covers several algorithms, so the key type alone names none. One
    // whose alg is not implemented here is declined; one whose alg is a
    // classical algorithm fails the kty check below.
    if (jwk.kty === 'AKP' && !FULLY_SPECIFIED_ALGORITHMS[alg]) {
        throw unsupportedAlgorithm(
            `Algorithm "${alg}" (kty "${jwk.kty}") is not implemented by this verifier`,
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
 * Validate an ML-DSA key (RFC 9964): kty "AKP", no curve, and a `pub` the
 * length its parameter set fixes.
 */
function determineMlDsa(
    jwk: JsonWebKey,
    alg: string,
    spec: (typeof ML_DSA_ALGORITHMS)[string],
): AlgorithmParams {
    if (jwk.kty !== spec.kty) {
        throw invalidKey(
            `JWK kty "${jwk.kty}" is inconsistent with alg "${alg}", which requires kty "${spec.kty}"`,
        )
    }
    if (jwk.crv !== undefined) {
        throw invalidKey(`AKP JWK must not carry crv (alg "${alg}")`)
    }
    const pub = (jwk as Record<string, unknown>).pub
    if (typeof pub !== 'string' || !pub) {
        throw invalidKey('AKP JWK missing required member: pub')
    }
    if (
        !/^[A-Za-z0-9_-]+$/.test(pub) ||
        base64urlLength(pub) !== spec.publicKeyBytes
    ) {
        throw invalidKey(
            `AKP JWK pub is not a ${spec.publicKeyBytes}-byte ${alg} public key`,
        )
    }
    return spec.params
}

/** The number of bytes an unpadded base64url string decodes to. */
function base64urlLength(value: string): number {
    return Math.floor((value.length * 3) / 4)
}

/** Decline an algorithm this runtime's WebCrypto does not implement. */
async function requireAvailable(jwk: JsonWebKey): Promise<void> {
    const alg = jwk.alg as string
    if (!(await isAlgorithmAvailable(alg))) {
        throw unsupportedAlgorithm(
            `Algorithm "${alg}" is not implemented by this runtime's WebCrypto`,
        )
    }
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
 */
function withoutAlg(jwk: JsonWebKey): JsonWebKey {
    // An AKP key's alg names its parameter set, and WebCrypto requires it.
    if (jwk.kty === 'AKP') return jwk
    const { alg: _alg, ...rest } = jwk
    return rest
}

/**
 * Import a JWK as a CryptoKey for signing
 */
export async function importPrivateKey(jwk: JsonWebKey): Promise<CryptoKey> {
    const algorithm = determineAlgorithm(jwk)
    await requireAvailable(jwk)

    return await crypto.subtle.importKey(
        'jwk',
        withoutAlg(jwk),
        algorithm,
        false,
        ['sign'],
    )
}

/**
 * Import a JWK as a CryptoKey for verification
 */
export async function importPublicKey(jwk: JsonWebKey): Promise<CryptoKey> {
    const algorithm = determineAlgorithm(jwk)
    await requireAvailable(jwk)

    return await crypto.subtle.importKey(
        'jwk',
        withoutAlg(jwk),
        algorithm,
        false,
        ['verify'],
    )
}

/**
 * Extract public JWK from private JWK
 */
export function getPublicJwk(privateJwk: JsonWebKey): JsonWebKey {
    // `priv` is an AKP key's private part (RFC 9964).
    const { d, p, q, dp, dq, qi, priv, ...publicJwk } =
        privateJwk as JsonWebKey & { priv?: string }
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

    const spec =
        FULLY_SPECIFIED_ALGORITHMS[algorithm] ?? ML_DSA_ALGORITHMS[algorithm]
    if (!spec) {
        throw new Error(`Unsupported algorithm: ${algorithm}`)
    }
    if (!(await isAlgorithmAvailable(algorithm))) {
        throw unsupportedAlgorithm(
            `Algorithm "${algorithm}" is not implemented by this runtime's WebCrypto`,
        )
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
