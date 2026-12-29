# @hellocoop/httpsig

HTTP Message Signatures (RFC 9421) implementation with Signature-Key header support for Node.js and browsers.

## Overview

This package implements [RFC 9421 HTTP Message Signatures](https://datatracker.ietf.org/doc/html/rfc9421) with support for the [Signature-Key header proposal](https://github.com/DickHardt/signature-key), enabling cryptographic signing and verification of HTTP requests.

### Draft version

| Package line | Implements                             | npm dist-tag |
| ------------ | -------------------------------------- | ------------ |
| `2.x`        | `draft-hardt-httpbis-signature-key-08` | `latest`     |
| `1.x`        | `draft-hardt-httpbis-signature-key-05` | —            |

The draft is not yet adopted and `-08` is not backward compatible with `-05`.
`npm install @hellocoop/httpsig` gives you `2.x`. `1.x` continues on the
`1.x` branch. See [MIGRATING-2.0.md](./MIGRATING-2.0.md) for what changed.

**Key Features:**

- Zero dependencies
- TypeScript support with full type definitions
- Works in Node.js and modern browsers
- Three key distribution schemes: `hwk`, `jwt`, and `jwks_uri`
- Simple API: `fetch()` wrapper and `verify()` middleware helper
- Automatic signature generation and header management
- Built-in JWKS caching for performance

## Installation

```bash
npm install @hellocoop/httpsig
```

## Quick Start

### Signing Requests

```typescript
import { fetch } from '@hellocoop/httpsig'

// Make a signed GET request with inline public key (hwk)
const response = await fetch('https://api.example.com/data', {
    signingKey: privateKeyJwk, // JsonWebKey with private key
    signatureKey: { type: 'hwk' },
})

// Make a signed POST request
const response = await fetch('https://api.example.com/data', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ foo: 'bar' }),
    signingKey: privateKeyJwk,
    signatureKey: { type: 'hwk' },
})
```

### Verifying Requests

```typescript
import { verify } from '@hellocoop/httpsig'

// In Express middleware
app.use(async (req, res, next) => {
    try {
        // Parse URL to extract path and query
        const urlObj = new URL(
            req.originalUrl,
            `${req.protocol}://${req.hostname}`,
        )

        const result = await verify({
            method: req.method,
            authority: req.hostname,
            path: urlObj.pathname,
            query: urlObj.search ? urlObj.search.substring(1) : undefined,
            headers: req.headers,
            body: req.body,
        })

        if (result.verified) {
            req.signature = result
            next()
        } else {
            res.status(401).json({ error: 'Invalid signature' })
        }
    } catch (error) {
        res.status(401).json({ error: error.message })
    }
})
```

## API Reference

### `fetch(url, options)`

A drop-in replacement for the standard `fetch()` that automatically signs requests.

**Parameters:**

- `url` (string | URL): The URL to fetch
- `options` (HttpSigFetchOptions): Standard fetch options plus signing parameters

**HttpSigFetchOptions extends RequestInit:**

```typescript
interface HttpSigFetchOptions extends RequestInit {
    // Required: Private key as JWK
    signingKey: JsonWebKey

    // Required: Signature-Key header configuration
    signatureKey:
        | { type: 'hwk' }
        | { type: 'jwt'; jwt: string }
        | { type: 'jwks_uri'; id: string; kid: string; wellKnown: string }

    // Optional parameters
    label?: string // Signature label (default: 'sig')
    components?: string[] // Override default components

    // Content-Digest coverage for requests with a body (default: 'auto')
    // 'auto'    - cover content-digest when the body's exact bytes are
    //             available to hash (string, Uint8Array, ArrayBuffer, Buffer);
    //             streaming bodies (ReadableStream, FormData, Blob) are
    //             signed without it
    // 'require' - like 'auto', but throw on a body that cannot be digested
    // 'omit'    - never auto-append content-digest
    contentDigest?: 'auto' | 'require' | 'omit'

    // Testing mode
    dryRun?: boolean // Return headers without fetching (still returns Promise)
}
```

**Returns:**

- `Promise<Response>` - Standard fetch Response object
- If `dryRun: true`, returns `Promise<{ headers: Headers }>` with the headers that would be sent

**Example with hwk:**

```typescript
const response = await fetch('https://api.example.com/data', {
    signingKey: privateKeyJwk,
    signatureKey: { type: 'hwk' },
})
```

**Example with JWT:**

```typescript
const response = await fetch('https://api.example.com/data', {
    signingKey: privateKeyJwk,
    signatureKey: {
        type: 'jwt',
        jwt: 'eyJhbGciOiJFZERTQSIsInR5cCI6ImFnZW50K2p3dCJ9...',
    },
})
```

**Example with JWKS:**

```typescript
const response = await fetch('https://api.example.com/data', {
    signingKey: privateKeyJwk,
    signatureKey: {
        type: 'jwks_uri',
        id: 'https://agent.example',
        kid: 'key-1',
        wellKnown: 'agent-server', // Optional
    },
})
```

**Testing mode (dry run):**

```typescript
const { headers } = await fetch('https://api.example.com/data', {
    signingKey: privateKeyJwk,
    signatureKey: { type: 'hwk' },
    dryRun: true,
})

console.log(headers.get('Signature'))
console.log(headers.get('Signature-Input'))
console.log(headers.get('Signature-Key'))
```

**Overriding default components:**

```typescript
import {
    fetch,
    DEFAULT_COMPONENTS_GET,
    DEFAULT_COMPONENTS_BODY,
} from '@hellocoop/httpsig'

// Default components for requests without body (GET, DELETE):
// ['@method', '@authority', '@path', 'signature-key']

// Default components for requests with body (POST, PUT, PATCH):
// ['@method', '@authority', '@path', 'content-type', 'signature-key']

// Override defaults for RFC 9421 interoperability
const response = await fetch('https://api.example.com/data', {
    method: 'POST',
    headers: {
        date: new Date().toUTCString(),
        'content-type': 'application/json',
    },
    body: JSON.stringify({ foo: 'bar' }),
    signingKey: privateKeyJwk,
    signatureKey: { type: 'hwk' },
    // Override with different components
    components: [
        'date',
        '@method',
        '@path',
        '@authority',
        'content-type',
        'signature-key',
    ],
})

// To extend defaults, add new components
const components = [
    ...DEFAULT_COMPONENTS_BODY,
    'date', // Add date header to signature
    'authorization', // Add authorization header
]

// Note: Duplicates are automatically removed
```

### `verify(request, options?)`

Verifies HTTP Message Signatures on incoming requests.

**Parameters:**

- `request` (VerifyRequest): The request to verify
- `options?` (VerifyOptions): Optional verification configuration

**VerifyRequest:**

```typescript
interface VerifyRequest {
    method: string
    authority: string // Canonical authority (e.g., 'api.example.com')
    path: string // Request path (e.g., '/api/data')
    query?: string // Optional query string without leading '?' (e.g., 'foo=bar')
    headers: Headers | Record<string, string | string[]>
    body?: string | Buffer | Uint8Array
}
```

**Note**: The body must be raw bytes (string, Buffer, or Uint8Array), **NOT** a parsed object. If you include `content-digest` in your components, signature verification will fail with parsed JSON because the content-digest is computed over the exact bytes.

**VerifyOptions:**

```typescript
interface VerifyOptions {
    // Timestamp validation
    maxClockSkew?: number // Window for created / jkt-jwt iat (default: 60)

    // Longest a fetched metadata document or JWKS is treated as fresh, in ms
    // (default: 3600000). Ignored when keyResolver is given.
    jwksCacheTtl?: number

    // Key discovery for the jwks_uri scheme: cache store, fetch, timeout,
    // logging hook. See "Key resolver" below. Default: built-in, in memory.
    keyResolver?: KeyResolver

    // On a failed jwks_uri signature, fetch the signer's keys again and
    // verify once more if the key under that kid changed (default: false)
    refreshOnVerifyFailure?: boolean

    // Algorithms this verifier accepts (default: SUPPORTED_ALGORITHMS)
    supportedAlgorithms?: SignatureAlgorithm[]

    // Smallest RSA modulus accepted, in bits (default: 2048, the RFC 7518
    // Section 3.3 floor). A smaller key fails with invalid_key. A value
    // below 2048 throws a TypeError.
    minRsaModulusLength?: number

    // AAuth HTTPSig profile (Section 10.3) enforcement: when true, a request
    // with a body fails verification unless the signature covers
    // content-digest and content-type, and the digest validates against
    // the body
    requireContentDigest?: boolean
}
```

**Returns:** `Promise<VerificationResult>`

```typescript
interface VerificationResult {
    verified: boolean // Overall verification status
    label: string // Signature label used
    keyType: 'hwk' | 'jwt' | 'jwks_uri'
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

    // JWKS-specific fields (if keyType === 'jwks_uri')
    jwks_uri?: {
        id: string
        kid: string
        wellKnown: string
    }

    // Error information
    error?: string
}
```

**Example with Express:**

```typescript
import express from 'express'
import { expressVerify } from '@hellocoop/httpsig'

const app = express()

// IMPORTANT: Use express.raw() NOT express.json()!
app.use(express.raw({ type: 'application/json' }))

app.use(async (req, res, next) => {
    const result = await expressVerify(req)

    if (result.verified) {
        req.signature = result
        next()
    } else {
        res.status(401).json({ error: result.error })
    }
})
```

**Example with Fastify:**

```typescript
import Fastify from 'fastify'
import { fastifyVerify } from '@hellocoop/httpsig'

const fastify = Fastify({
    // Preserve raw body for signature verification
    preParsing: async (request, reply, payload) => {
        const chunks: Buffer[] = []
        for await (const chunk of payload) {
            chunks.push(chunk)
        }
        request.rawBody = Buffer.concat(chunks)
        return Buffer.concat(chunks)
    },
})

fastify.addHook('preHandler', async (request, reply) => {
    const result = await fastifyVerify(request)

    if (!result.verified) {
        reply.code(401).send({ error: result.error })
        return
    }

    request.signature = result
})
```

**Example with Next.js App Router:**

```typescript
import { nextJsVerify } from '@hellocoop/httpsig'

export async function POST(request: Request) {
    // IMPORTANT: Consume body BEFORE verification!
    const body = await request.text()

    const result = await nextJsVerify(request, body)

    if (!result.verified) {
        return Response.json({ error: result.error }, { status: 401 })
    }

    // Parse body after verification
    const data = JSON.parse(body)

    // ... handle request
}
```

**Example with JWT validation:**

```typescript
const result = await verify(request)

if (result.verified && result.keyType === 'jwt') {
    // Caller is responsible for validating the JWT
    const jwt = result.jwt

    // Decode and validate JWT claims
    const isValid = await validateJWT(jwt.raw, {
        trustedIssuers: ['https://auth.example.com'],
        // ... other validation logic
    })

    if (!isValid) {
        throw new Error('Invalid JWT')
    }
}
```

**Example using thumbprint for authorization:**

```typescript
// Store allowed public key thumbprints (e.g., from registration)
const ALLOWED_THUMBPRINTS = new Set([
    'NZQltk3VvFCjGIx8-UtxKBwkjRZ6O8kPKYNa3mRYFX8',
    'kOzFrbnFA0SWOSKmY76ok0Ke-soe9Ja41xzhlK9v8Yo',
])

app.use(async (req, res, next) => {
    const result = await expressVerify(req)

    if (!result.verified) {
        return res.status(401).json({ error: result.error })
    }

    // Use thumbprint as stable identifier for rate limiting, access control, etc.
    if (!ALLOWED_THUMBPRINTS.has(result.thumbprint)) {
        return res.status(403).json({
            error: 'Public key not authorized',
            thumbprint: result.thumbprint,
        })
    }

    // Store thumbprint for logging/auditing
    req.callerThumbprint = result.thumbprint
    next()
})
```

## Framework Integration Requirements

### Critical Requirements for `verify()`

When verifying HTTP Message Signatures, you **MUST** provide:

1. **Raw Body Bytes** - NOT parsed JSON objects
2. **Full URL** - NOT just the path

#### ❌ Common Mistakes

```typescript
// ❌ WRONG - body is parsed object
app.use(express.json())
app.use((req, res) => {
    verify({
        body: req.body, // This is { foo: "bar" }, not raw bytes!
    })
})

// ❌ WRONG - url is just the path
verify({
    url: req.url, // This is "/api/data", not "https://example.com/api/data"
})
```

#### ✅ Correct Approach

Use the framework-specific verify functions which handle these requirements automatically:

```typescript
import { expressVerify } from '@hellocoop/httpsig'

app.use(express.raw({ type: 'application/json' }))
app.use(async (req, res) => {
    const result = await expressVerify(req)
})
```

### Why These Requirements Matter

**Raw Body**: If you use the `content-digest` component, it is computed over the **exact bytes** of the body. If you parse JSON and re-serialize it:

- Whitespace might differ: `{"foo":"bar"}` vs `{"foo": "bar"}`
- Key order might change
- The digest won't match → verification fails

**Authority and Path**: The signature covers `@authority` and `@path`. Providing incorrect values will produce a different signature base → verification fails.

### Framework-Specific Verify Functions

The package provides framework-specific functions that handle URL construction and body handling automatically:

- `expressVerify(req, options?)` - Express.js
- `fastifyVerify(request, options?)` - Fastify
- `nextJsVerify(request, body?, options?)` - Next.js App Router
- `nextJsPagesVerify(req, body?, host?, options?)` - Next.js Pages Router

These functions call `verify()` internally after correctly transforming the request.

See examples in the [`verify()` documentation](#verify-request-options) above.

## Signature Components

### Default Components

By default, requests are signed with these components:

**Requests without a body (GET, DELETE):**

- `@method` - HTTP method
- `@authority` - Host authority
- `@path` - Request path
- `signature-key` - The Signature-Key header

```
Signature-Input: sig=("@method" "@authority" "@path" "signature-key");created=1730217600
```

**Requests with a body (POST, PUT, PATCH):**

- `@method` - HTTP method
- `@authority` - Host authority
- `@path` - Request path
- `content-type` - Content-Type header
- `signature-key` - The Signature-Key header

```
Signature-Input: sig=("@method" "@authority" "@path" "content-type" "signature-key");created=1730217600
```

**Query**

Per the AAuth HTTPSig profile (Covered Components), a request whose target
has a query MUST also cover `@query`, since `@path` excludes it. `fetch()`
appends `@query` to the covered components whenever the URL has a query, and
`verify()` rejects a request with a query whose signature does not cover it.

**Content-Digest (automatic since 2.2.0)**

Per the AAuth HTTPSig profile (Section 10.3), a request carrying a body to a
PS or AS endpoint MUST also cover `content-digest` (RFC 9530). `fetch()`
appends `content-digest` to the covered components automatically whenever the
body's exact bytes are available to hash — a string, Uint8Array, ArrayBuffer,
or Buffer. A body serialized by the fetch implementation (ReadableStream,
FormData, Blob) is signed without it; pass `contentDigest: 'require'` to
throw instead, or `contentDigest: 'omit'` to never auto-append. The header is
computed as:

```
Content-Digest: sha-256=:BASE64(SHA256(body)):
```

A verifier enforces coverage with `requireContentDigest: true`.

### Overriding Default Components

You can override the default components using the `components` parameter. The library exports helpful constants:

**Exported Constants:**

```typescript
import {
    VALID_DERIVED_COMPONENTS, // All valid RFC 9421 derived components
    DEFAULT_COMPONENTS_GET, // Default for GET requests
    DEFAULT_COMPONENTS_BODY, // Default for requests with body
} from '@hellocoop/httpsig'

// VALID_DERIVED_COMPONENTS contains:
// ['@method', '@target-uri', '@authority', '@scheme',
//  '@request-target', '@path', '@query', '@query-param', '@status']

// DEFAULT_COMPONENTS_GET contains:
// ['@method', '@authority', '@path', 'signature-key']

// DEFAULT_COMPONENTS_BODY contains:
// ['@method', '@authority', '@path', 'content-type', 'signature-key']
```

**Example - Custom components:**

```typescript
// Add the date header to the covered components
await fetch('https://api.example.com/data', {
    method: 'POST',
    headers: {
        date: new Date().toUTCString(),
        'content-type': 'application/json',
    },
    body: JSON.stringify({ data: 'value' }),
    signingKey: privateKeyJwk,
    signatureKey: { type: 'hwk' },
    components: [
        '@method',
        '@authority',
        '@path',
        'date', // Include date header
        'content-type',
        'signature-key',
        // content-digest is appended automatically for a digestible body
    ],
})
```

**Component Validation:**

- Derived components (starting with `@`) must be in `VALID_DERIVED_COMPONENTS`
- Header components must exist in the request headers
- Duplicate components are automatically removed
- Invalid components throw an error with a clear message

## Signature-Key Types

The Signature-Key header uses [RFC 8941 Structured Fields Dictionary format](https://www.rfc-editor.org/rfc/rfc8941.html) with exactly one dictionary member. The member key (label) is used to correlate the three signature headers: `Signature-Key`, `Signature-Input`, and `Signature`.

**Format:** `label=scheme;param1="value1";param2="value2"`

**Label Discovery:** During verification, the label is automatically discovered from the Signature-Key header (per AAuth spec). The same label must appear in both Signature-Input and Signature headers.

**AAuth Profile Requirement:** When `strictAAuth: true` (default), the `signature-key` component must be included in the covered components list.

### hwk (Header Web Key)

Inline public key in the header for pseudonymous verification.

```typescript
const response = await fetch(url, {
    signingKey: privateKeyJwk,
    signatureKey: { type: 'hwk' },
})
```

Generated headers (RFC 8941 Dictionary format):

```http
Signature-Key: sig=hwk;kty="OKP";crv="Ed25519";x="JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs"
```

An ML-DSA key (`kty="AKP"`) carries `alg` and `pub`. Its public key is 1,312
to 2,592 bytes, so the header is several kilobytes.

**Use cases:**

- Privacy-preserving agents
- Temporary or experimental access
- Rate limiting per key

### jwt (JWT Confirmation Key)

Public key embedded in a signed JWT using the `cnf.jwk` claim.

```typescript
const response = await fetch(url, {
    signingKey: privateKeyJwk,
    signatureKey: {
        type: 'jwt',
        jwt: agentToken, // JWT with cnf.jwk claim
    },
})
```

Generated headers (RFC 8941 Dictionary format):

```http
Signature-Key: sig=jwt;jwt="eyJhbGciOiJFZERTQSIsInR5cCI6ImFnZW50K2p3dCJ9..."
```

The JWT must contain:

```json
{
    "iss": "https://issuer.example",
    "sub": "instance-123",
    "exp": 1732210000,
    "cnf": {
        "jwk": {
            "kty": "OKP",
            "crv": "Ed25519",
            "x": "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs"
        }
    }
}
```

**Use cases:**

- Distributed services with ephemeral keys
- Delegation scenarios
- Short-lived credentials for horizontal scaling

#### The caller authenticates the JWT

This library does **not** verify the issuer's signature over the JWT, and
cannot: the issuer's keys live at `{iss}/.well-known/{dwk}`, and resolving
that is application-layer work. What it does is read `cnf.jwk` out of the
payload and verify the HTTP message signature against that key.

So a `verify()` that returns `verified: true` for a `jwt`-scheme request
establishes that whoever sent it holds the private half of the `cnf.jwk`
inside the JWT. It establishes nothing about who issued the JWT, and
nothing about any other claim in it.

**The caller MUST verify the issuer's signature over `result.jwt.raw`
before acting on any claim in `result.jwt.payload`, `exp` included.** In
AAuth that is `verifyToken` from `@aauth/resource`.

Because the payload is unauthenticated at this layer, no claim in it is
judged here beyond the structure needed to reach the key: `cnf.jwk` must be
present, and `exp` must be present and numeric. Whether the time `exp`
names has already passed is the caller's judgement, made after the
signature checks out. Contrast `jkt-jwt`, which carries its identity key in
the header and so verifies its own signature before reading any claim — it
does check `exp`, and reports `expired_jwt`.

A server that holds a revocation for a JWT that verifies and is unexpired
answers `revoked_jwt` (added in 2.5.0). The check is the caller's, after
`verifyToken`: this library never sees revocation state. It is a distinct
code because nothing about the assertion is malformed or timed out, so a
client told only `invalid_jwt` would have no reason not to present it again.

A signature whose `created`, or a `jkt-jwt` whose `iat`, is further ahead
of the verifier's clock than `maxClockSkew` answers `clock_skew` (added in
2.6.0). Nothing is malformed or timed out — two clocks disagree — and a
fresh signature or assertion from the same clock carries the same skew, so
a client reading `clock_skew` waits the difference out rather than
refreshing; the response `Date` header is the verifier's clock. A `created`
older than the window is a stale or replayed signature and stays
`invalid_signature`. `exp` on a `jkt-jwt` is judged with no tolerance
(changed in 2.6.0; it used to allow `maxClockSkew`): a sender refreshes
before expiry, the verifier does not allow for it.

> **Changed in 2.4.0.** Earlier versions checked `exp` and `iat` at this
> layer and returned `expired_jwt` for a stale one. Since the payload is
> not authenticated here, that check bounded honest callers only: anyone
> presenting a forged JWT could produce `expired_jwt` by writing a past
> `exp` into it, and a caller reading that code refreshes its token when it
> should be refusing a forgery. A caller that relied on this library to
> reject expired JWTs was relying on a check an attacker controlled, and
> must now check `exp` itself after verifying the issuer's signature.

### jwks_uri (JWKS URI Discovery)

Key discovery via HTTPS URLs with automatic caching.

```typescript
const response = await fetch(url, {
    signingKey: privateKeyJwk,
    signatureKey: {
        type: 'jwks_uri',
        id: 'https://agent.example',
        kid: 'key-1',
    },
})
```

Generated headers (RFC 8941 Dictionary format):

```http
Signature-Key: sig=jwks_uri;id="https://agent.example";kid="key-1"
```

With well-known metadata:

```typescript
const response = await fetch(url, {
    signingKey: privateKeyJwk,
    signatureKey: {
        type: 'jwks_uri',
        id: 'https://agent.example',
        kid: 'key-1',
        wellKnown: 'agent-server',
    },
})
```

Generated headers (RFC 8941 Dictionary format):

```http
Signature-Key: sig=jwks_uri;id="https://agent.example";kid="key-1";well-known="agent-server"
```

**Discovery process:**

1. If `well-known` present: fetch `{id}/.well-known/{well-known}`, extract `jwks_uri`, fetch JWKS
2. If `well-known` absent: fetch `{id}` directly as JWKS
3. Find key with matching `kid`
4. Cache JWKS with configurable TTL (default 1 hour)

**Use cases:**

- Identified services with stable HTTPS identity
- Search engine crawlers
- Services requiring explicit entity identification

## Supported Algorithms

The algorithm comes from the key's JWK `alg` member, which must be a
fully-specified JOSE identifier (RFC 9864). It is never derived from `kty` or
`crv`.

| `alg`                                                | `kty` | Notes                                                                                                         |
| ---------------------------------------------------- | ----- | ------------------------------------------------------------------------------------------------------------- |
| `Ed25519`, `Ed448`                                   | `OKP` | Cloudflare Workers has no Ed448                                                                               |
| `ES256`, `ES384`, `ES512`                            | `EC`  |                                                                                                               |
| `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512` | `RSA` | Modulus of at least 2048 bits (RFC 7518 Section 3.3); see `minRsaModulusLength`                               |
| `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`                | `AKP` | RFC 9964. Node 24.7 or later, or Cloudflare Workers with the `webcrypto_modern_algorithms` compatibility flag |

`SUPPORTED_ALGORITHMS` lists them all. Pass `supportedAlgorithms` to verify()
to accept fewer.

A runtime without an algorithm's WebCrypto support (ML-DSA on Node before
24.7, Ed448 on Workers) fails verification with `unsupported_algorithm` rather
than `invalid_key`. List only what your runtime verifies in
`supportedAlgorithms`, so Accept-Signature-Alg stays accurate.

The JWK thumbprint of an ML-DSA key is computed over `alg`, `kty` and `pub`
(RFC 9964).

## Structured Fields (RFC 8941)

Every header this package reads or writes is an RFC 8941 Structured Field, and
the parser and serializer that handle them are exported. Use them for
neighbouring fields rather than writing another parser — `AAuth-Requirement` is
a Dictionary, `AAuth-Capabilities` a List of Tokens, and hand-rolled 8941 fails
on the same three things every time: quoting, escaping, and byte sequences.

```ts
import {
    parseDictionary,
    serializeDictionary,
    Token,
    bareItemToString,
} from '@hellocoop/httpsig'

// A `;` inside a quoted string does not end the parameter list.
const dict = parseDictionary(
    'requirement=interaction; url="https://resource.example/i?a=1;b=2"; code="A1B2-C3D4"',
)

const [value, params] = dict.get('requirement') as Item
value instanceof Token // true — `interaction` is a Token, not a String
params.get('url') // 'https://resource.example/i?a=1;b=2'
params.get('code') // 'A1B2-C3D4'

serializeDictionary(
    new Map([
        [
            'requirement',
            [new Token('auth-token'), new Map([['resource-token', jwt]])],
        ],
    ]),
)
```

**Exported**

|             |                                                                                                                                             |
| ----------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| Parsing     | `parseDictionary`, `parseList`, `parseItem`, `ParseError`                                                                                   |
| Serializing | `serializeDictionary`, `serializeList`, `serializeItem`, `serializeInnerList`, `serializeBareItem`, `serializeParameters`, `SerializeError` |
| Values      | `Token`, `ByteSequence`                                                                                                                     |
| Guards      | `isInnerList`, `isByteSequence`, `isValidTokenStr`, `isValidKeyStr`                                                                         |
| Helper      | `bareItemToString` — reads a String or a Token, refuses anything else                                                                       |
| Types       | `Dictionary`, `List`, `Item`, `InnerList`, `Parameters`, `BareItem`                                                                         |

Shapes:

```
Dictionary  Map<string, Item | InnerList>
List        (Item | InnerList)[]
Item        [BareItem, Parameters]
InnerList   [Item[], Parameters]
Parameters  Map<string, BareItem>
BareItem    number | string | Token | ByteSequence | boolean
```

A `Token` is a bare word (`hwk`, `Ed25519`); a `string` is a quoted sf-string.
The distinction is load-bearing — `@signature-params` is covered by the
signature, so a parameter that arrives as a Token must go back out as a Token.

The implementation is vendored from
[`structured-headers`](https://github.com/evert/structured-header) v1.0.1 (MIT)
rather than taken as a dependency, because this package has zero runtime
dependencies by design. See `src/vendor/structured-headers/README.md`.

## Security Considerations

### Timestamp Validation

- Signatures must have a `created` timestamp
- `created` must be within 60 seconds of the verifier's clock (configurable via `maxClockSkew`): older is `invalid_signature`, further ahead is `clock_skew`
- Prevents replay attacks

### JWT Handling

When verifying `jwt` signature-key types:

- The JWT is decoded and the `cnf.jwk` claim is extracted
- The extracted public key is used to verify the HTTP signature
- **JWT validation is NOT performed** - the raw JWT is returned to the caller
- Caller is responsible for validating JWT signature, issuer, expiration, etc.

### Key resolver

For the `jwks_uri` scheme `verify()` fetches two documents: the signer's
metadata at `{id}/.well-known/{dwk}`, then the JWKS at its `jwks_uri`. A key
resolver does that lookup. By default `verify()` uses a built-in one on a
bounded in-memory store. Create your own to supply the store, the fetch, and
a logging hook, and share it across requests:

```typescript
import { createKeyResolver, verify } from '@hellocoop/httpsig'

const keyResolver = createKeyResolver({
    store, // where documents are cached (default: in memory, 100 entries)
    fetch: guardedFetch, // egress admission belongs here
    timeoutMs: 5000,
    onFetch: (event) => log.info(event, 'key discovery fetch'),
})

const result = await verify(request, { keyResolver })
```

**What the resolver enforces:**

- The metadata `issuer` must equal `id` (`issuer_missing`, `issuer_mismatch`)
- A URL is not fetched again within `minRefetchIntervalMs` (default 1 minute)
  of the previous attempt, successful or not. A failed fetch is stored, so a
  signer whose documents cannot be fetched is not retried on every request
- An unknown `kid` fetches the documents again once, subject to that floor,
  before failing with `unknown_key`
- `Cache-Control: max-age` is honored down to the floor and capped at
  `maxTtlMs` (default 1 hour), which is also the TTL when the header is absent
- Fetches time out (`timeoutMs`, default 5 s), refuse redirects, refuse
  non-HTTPS URLs (`requireHttps`), and refuse a body over `maxResponseBytes`
  (default 1 MiB)
- Concurrent lookups of one URL share one fetch

**Options:**

| Option                   | Default            | Meaning                                                              |
| ------------------------ | ------------------ | -------------------------------------------------------------------- |
| `store`                  | in-memory LRU      | `{ get(url), set(url, entry, ttlMs) }`, sync or async                |
| `fetch`                  | `globalThis.fetch` | Called with `redirect: 'manual'` and an abort signal; 3xx is refused |
| `timeoutMs`              | `5000`             | Fetch timeout, covering the body                                     |
| `maxResponseBytes`       | `1048576`          | Largest response body accepted                                       |
| `maxTtlMs`               | `3600000`          | Cap on freshness, and the TTL when no `max-age` is sent              |
| `minRefetchIntervalMs`   | `60000`            | The refetch floor                                                    |
| `staleIfErrorMs`         | `0`                | How long past its TTL a document may be used when the refetch fails  |
| `staleWhileRevalidateMs` | `0`                | How long past its TTL a document is served while refetched behind it |
| `waitUntil`              | none               | Receives the background refetch promise (Workers: `ctx.waitUntil`)   |
| `requireHttps`           | `true`             | Refuse any URL that is not `https:`                                  |
| `onFetch`                | none               | Called after every outbound fetch                                    |

**`onFetch` event:** `url`, `doc` (`metadata` or `jwks`), `id`, `dwk`, `kid`,
`reason` (`cold`, `expired`, `unknown_kid`, `verify_failed`), `ok`, `status`,
`duration_ms`, `error` (`timeout` on a timeout), `ttl_ms`, `served_stale`.

**Fetch failures.** A document that cannot be fetched fails the lookup with a
`KeyFetchError`: on the fetch that failed, and on every lookup inside the
refetch floor that meets the stored failure. Its members are `url`, `status`
(when a response arrived), `transient` and `retryAt` (epoch ms when the
resolver will fetch the document again). `transient` is true for a timeout, a
fetch that failed before a response arrived, and a 5xx or 429. It is false
for a 4xx, a refused redirect, and a body that is not a JSON object or is too
large. A failed issuer check stays a `SignatureVerificationError` with its
code.

When `verify()` fails on a fetch failure, the result carries it as
`keyFetchError`. A transient one means the signature was never checked. A
server can answer it as its own failure, 503 with `Retry-After`, instead of
a `Signature-Error`:

```typescript
const result = await verify(request, { keyResolver })
if (!result.verified && result.keyFetchError?.transient) {
    const retryAfter = Math.ceil(
        ((result.keyFetchError.retryAt ?? Date.now()) - Date.now()) / 1000,
    )
    return new Response(null, {
        status: 503,
        headers: { 'Retry-After': String(Math.max(1, retryAfter)) },
    })
}
```

`isKeyFetchError(error)` also recognizes one thrown by another copy of this
package, where `instanceof` does not.

**Supplying a store.** Entries are created by unauthenticated callers: the URL
comes from the request being verified. A store MUST bound how many entries it
holds. With a store shared across instances the refetch floor holds across
them too; with the in-memory default it holds per instance.

**Egress admission.** The resolver cannot see the network. Filtering private,
loopback and link-local addresses, and pinning the resolved address against
DNS rebinding, have to be done in the `fetch` you supply.

**Other lookups.** The resolver is also the lookup for the issuer of a
`jwt`-scheme assertion (`iss` + `dwk` + `kid`), which `verify()` leaves to the
caller. Use the same resolver so both share one cache:

```typescript
const key = await keyResolver.resolveKey({ id: iss, dwk, kid })
const jwks = await keyResolver.getJwks(iss, dwk)
const metadata = await keyResolver.getMetadata(iss, dwk)
```

`requireIssuer: false` skips the issuer check and `allowInlineJwks: true`
accepts a JWKS embedded in the metadata as `jwks`, for metadata formats that
differ from the `jwks_uri` scheme's.

### Key Validation

- All cryptographic material is validated before use
- JWK structure and parameters are verified
- Algorithm/key type mismatches are rejected
- RSA keys under 2048 bits are rejected (`minRsaModulusLength` raises the floor)

## Testing

The package includes a comprehensive test suite:

```bash
npm test
```

To run tests with coverage:

```bash
npm run test:coverage
```

## Examples

See the `examples/` directory for complete examples:

- `examples/basic-fetch.ts` - Simple GET and POST requests
- `examples/express-middleware.ts` - Express integration
- `examples/fastify-middleware.ts` - Fastify integration
- `examples/all-key-types.ts` - Using hwk, jwt, and jwks

## Standards Compliance

This implementation follows:

- [RFC 9421: HTTP Message Signatures](https://datatracker.ietf.org/doc/html/rfc9421)
- [RFC 9530: Digest Fields](https://datatracker.ietf.org/doc/html/rfc9530)
- [RFC 7515: JSON Web Signature (JWS)](https://datatracker.ietf.org/doc/html/rfc7515)
- [RFC 7517: JSON Web Key (JWK)](https://datatracker.ietf.org/doc/html/rfc7517)
- [RFC 7518: JSON Web Algorithms (JWA)](https://datatracker.ietf.org/doc/html/rfc7518)
- [RFC 9864: Fully-Specified Algorithms for JOSE and COSE](https://datatracker.ietf.org/doc/html/rfc9864)
- [RFC 9964](https://datatracker.ietf.org/doc/html/rfc9964) (ML-DSA in JOSE)
- [RFC 7800: Proof-of-Possession Key Semantics for JWTs](https://datatracker.ietf.org/doc/html/rfc7800)
- [Signature-Key Header Proposal](https://github.com/DickHardt/signature-key)

## License

MIT

## Contributing

Contributions are welcome! Please see [CONTRIBUTING.md](../../CONTRIBUTING.md) for details.
