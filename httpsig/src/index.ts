/**
 * @hellocoop/httpsig
 * HTTP Message Signatures (RFC 9421) with Signature-Key header support
 */

export { fetch } from './fetch.js'
export { verify } from './verify.js'

export {
    expressVerify,
    fastifyVerify,
    nextJsVerify,
    nextJsPagesVerify,
} from './helpers.js'

export {
    generateSignatureErrorHeader,
    parseSignatureError,
    generateAcceptSignatureHeader,
    parseAcceptSignature,
    generateAcceptSignatureSchemeHeader,
    parseAcceptSignatureScheme,
    generateAcceptSignatureAlgHeader,
    parseAcceptSignatureAlg,
} from './utils/signature.js'

/**
 * RFC 8941 Structured Field Values.
 *
 * Exported so that consumers parsing neighbouring structured fields --
 * AAuth-Requirement is a Dictionary, AAuth-Capabilities a List of Tokens --
 * use the implementation this package already carries instead of hand-rolling
 * one. Hand-rolled 8941 fails on quoting, escaping and byte sequences every
 * time; a `;` inside a quoted `url` is enough to break a naive parameter
 * split.
 */
export {
    parseDictionary,
    parseList,
    parseItem,
    serializeDictionary,
    serializeList,
    serializeItem,
    serializeInnerList,
    serializeBareItem,
    serializeParameters,
    bareItemToString,
    isInnerList,
    isByteSequence,
    isValidTokenStr,
    isValidKeyStr,
    Token,
    ByteSequence,
    ParseError,
    SerializeError,
} from './structured-fields.js'

export type {
    Dictionary,
    List,
    Item,
    InnerList,
    Parameters,
    BareItem,
} from './structured-fields.js'

export {
    generateKeyPair,
    determineAlgorithm,
    SUPPORTED_ALGORITHMS,
    ML_DSA_ALGORITHMS,
    availableAlgorithms,
    isAlgorithmAvailable,
    DEFAULT_ALGORITHMS,
    defaultAlgorithms,
    OPT_IN_ALGORITHMS,
} from './utils/crypto.js'
export type {
    GenerateKeyPairOptions,
    GeneratableAlgorithm,
    KeyPair,
} from './utils/crypto.js'

export { SignatureVerificationError } from './errors.js'

/**
 * Key discovery: `{id}/.well-known/{dwk}` -> `jwks_uri` -> JWKS -> `kid`.
 *
 * `verify()` uses a resolver for the jwks_uri scheme. Exported so that a
 * caller authenticating the issuer of a jwt-scheme assertion performs the
 * same lookup through the same cache, under the same fetch policy.
 */
export {
    createKeyResolver,
    metadataUrlFor,
    DEFAULT_KEY_FETCH_TIMEOUT_MS,
    DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_MAX_TTL_MS,
    DEFAULT_MIN_REFETCH_INTERVAL_MS,
} from './key-resolver.js'
export type {
    KeyResolver,
    KeyResolverOptions,
    KeyLookupOptions,
    KeyQuery,
    KeyStore,
    KeyStoreEntry,
    KeyFetch,
    KeyFetchEvent,
    KeyFetchReason,
} from './key-resolver.js'
export { BoundedTtlCache } from './utils/cache.js'

export { calculateThumbprint } from './utils/thumbprint.js'

export type {
    HttpSigFetchOptions,
    HttpSigFetchResultWithSent,
    SentRequest,
    SignatureKeyType,
    VerifyRequest,
    VerifyOptions,
    VerificationResult,
    SignatureError,
    SignatureErrorCode,
    SignatureKeyScheme,
    SignatureAlgorithm,
    AcceptSignatureParams,
} from './types.js'

export {
    VALID_DERIVED_COMPONENTS,
    DEFAULT_COMPONENTS_GET,
    DEFAULT_COMPONENTS_BODY,
} from './types.js'
