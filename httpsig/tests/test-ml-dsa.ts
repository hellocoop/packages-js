/**
 * ML-DSA (FIPS 204) keys, RFC 9964
 *
 * An ML-DSA key is a JWK with kty "AKP". The parameter set is named by `alg`
 * alone (AKP has no curve), and the public key is the `pub` member; a private
 * JWK adds `priv`. The thumbprint members are alg, kty and pub. Node 24.7 and
 * later implement ML-DSA in WebCrypto; a runtime that does not declines the
 * algorithm rather than reporting a malformed key.
 */

import { test } from 'node:test'
import assert from 'node:assert'
import { createHash } from 'node:crypto'
import {
    fetch,
    verify,
    generateKeyPair,
    calculateThumbprint,
    SUPPORTED_ALGORITHMS,
} from '../src/index.js'
import { importPublicKey } from '../src/utils/crypto.js'
import { base64urlEncode } from '../src/utils/base64.js'
import type { SignatureKeyType } from '../src/types.js'

const ML_DSA = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] as const

async function mlDsaKeyPair(alg: string) {
    const keyPair = (await crypto.subtle.generateKey({ name: alg }, true, [
        'sign',
        'verify',
    ])) as CryptoKeyPair
    // WebCrypto exports alg, pub and (for the private key) priv.
    const privateJwk = await crypto.subtle.exportKey('jwk', keyPair.privateKey)
    const publicJwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey)
    return { privateJwk, publicJwk }
}

function headersOf(signed: { headers: Headers }): Record<string, string> {
    const headers: Record<string, string> = {}
    signed.headers.forEach((v, k) => {
        headers[k] = v
    })
    return headers
}

async function sign(
    signingKey: JsonWebKey,
    signatureKey: SignatureKeyType,
    extra: { signingCryptoKey?: CryptoKey } = {},
) {
    return (await fetch('https://api.example.com/data', {
        method: 'GET',
        signingKey,
        signatureKey,
        dryRun: true,
        ...extra,
    })) as { headers: Headers }
}

async function verifySigned(
    signed: { headers: Headers },
    options: Parameters<typeof verify>[1] = {},
) {
    return await verify(
        {
            method: 'GET',
            authority: 'api.example.com',
            path: '/data',
            headers: headersOf(signed),
        },
        options,
    )
}

test('ML-DSA algorithms are supported by default', () => {
    for (const alg of ML_DSA) {
        assert.ok(SUPPORTED_ALGORITHMS.includes(alg), alg)
    }
})

for (const alg of ML_DSA) {
    test(`hwk: ${alg} signs and verifies from a private JWK`, async () => {
        const { privateJwk } = await mlDsaKeyPair(alg)
        const priv = (privateJwk as { priv: string }).priv
        assert.ok(priv, 'exported private JWK carries priv')

        const signed = await sign(privateJwk, { type: 'hwk' })

        // The private key never reaches the wire.
        assert.ok(!signed.headers.get('signature-key')!.includes(priv))

        const result = await verifySigned(signed)
        assert.strictEqual(result.verified, true, result.error)
        assert.strictEqual(result.publicKey.alg, alg)
        assert.strictEqual(result.publicKey.kty, 'AKP')
        assert.strictEqual(
            (result.publicKey as { priv?: string }).priv,
            undefined,
        )
    })
}

test('generateKeyPair: ML-DSA-65 key signs through signingCryptoKey', async () => {
    const { privateKey, publicKey } = await generateKeyPair({
        algorithm: 'ML-DSA-65',
    })
    assert.strictEqual(publicKey.kty, 'AKP')
    assert.strictEqual(publicKey.alg, 'ML-DSA-65')

    const signed = await sign(
        publicKey,
        { type: 'hwk' },
        { signingCryptoKey: privateKey },
    )
    const result = await verifySigned(signed)
    assert.strictEqual(result.verified, true, result.error)
})

test('thumbprint: AKP uses alg, kty and pub (RFC 9964)', async () => {
    const { privateJwk, publicJwk } = await mlDsaKeyPair('ML-DSA-65')
    const pub = (publicJwk as { pub: string }).pub
    const expected = createHash('sha256')
        .update(JSON.stringify({ alg: 'ML-DSA-65', kty: 'AKP', pub }))
        .digest('base64url')

    assert.strictEqual(await calculateThumbprint(publicJwk), expected)

    const result = await verifySigned(await sign(privateJwk, { type: 'hwk' }))
    assert.strictEqual(result.thumbprint, expected)
})

test('thumbprint: an AKP key without alg has no thumbprint', async () => {
    const { publicJwk } = await mlDsaKeyPair('ML-DSA-65')
    const { alg: _alg, ...noAlg } = publicJwk
    await assert.rejects(calculateThumbprint(noAlg), /AKP key missing/)
})

test('jwt: an ML-DSA-65 cnf key verifies', async () => {
    const { privateJwk, publicJwk } = await mlDsaKeyPair('ML-DSA-65')
    const now = Math.floor(Date.now() / 1000)
    // The JWT itself is not validated by verify(); only its cnf.jwk is used.
    const jwt = [
        base64urlEncode(
            JSON.stringify({ alg: 'ML-DSA-65', typ: 'aa-agent+jwt' }),
        ),
        base64urlEncode(
            JSON.stringify({
                iss: 'https://issuer.example',
                sub: 'aauth:agent@issuer.example',
                iat: now,
                exp: now + 3600,
                cnf: { jwk: publicJwk },
            }),
        ),
        base64urlEncode('not-checked-here'),
    ].join('.')

    const result = await verifySigned(
        await sign(privateJwk, { type: 'jwt', jwt }),
    )
    assert.strictEqual(result.verified, true, result.error)
    assert.strictEqual(result.publicKey.alg, 'ML-DSA-65')
})

test('jwks_uri: an ML-DSA-65 key published in a JWKS verifies', async () => {
    const { privateJwk, publicJwk } = await mlDsaKeyPair('ML-DSA-65')
    const issuer = 'https://ml-dsa-issuer.example'
    const originalFetch = globalThis.fetch
    globalThis.fetch = (async (url: string | URL | Request) => {
        const u = typeof url === 'string' ? url : url.toString()
        if (u === `${issuer}/.well-known/test-metadata`) {
            return Response.json({ issuer, jwks_uri: `${issuer}/jwks.json` })
        }
        if (u === `${issuer}/jwks.json`) {
            return Response.json({
                keys: [{ ...publicJwk, kid: 'pq-1', use: 'sig' }],
            })
        }
        return new Response('not found', { status: 404 })
    }) as typeof globalThis.fetch

    try {
        const signed = await sign(privateJwk, {
            type: 'jwks_uri',
            id: issuer,
            kid: 'pq-1',
            dwk: 'test-metadata',
        })
        const result = await verifySigned(signed)
        assert.strictEqual(result.verified, true, result.error)
        assert.strictEqual(result.publicKey.alg, 'ML-DSA-65')
    } finally {
        globalThis.fetch = originalFetch
    }
})

test('a signature by a different ML-DSA-65 key does not verify', async () => {
    const signer = await mlDsaKeyPair('ML-DSA-65')
    const other = await mlDsaKeyPair('ML-DSA-65')
    const signed = await sign(signer.privateJwk, { type: 'hwk' })

    // Swap the inline public key for another of the same parameter set.
    const headers = headersOf(signed)
    headers['signature-key'] = headers['signature-key'].replace(
        (signer.publicJwk as { pub: string }).pub,
        (other.publicJwk as { pub: string }).pub,
    )
    const result = await verify({
        method: 'GET',
        authority: 'api.example.com',
        path: '/data',
        headers,
    })
    assert.strictEqual(result.verified, false)
})

test('invalid AKP keys are rejected as invalid_key', async () => {
    const { publicJwk } = await mlDsaKeyPair('ML-DSA-65')
    const { alg: _alg, ...noAlg } = publicJwk
    const cases: [string, JsonWebKey, RegExp][] = [
        ['no alg', noAlg, /missing required member: alg/],
        [
            'alg names another key type',
            { ...publicJwk, alg: 'Ed25519' },
            /kty "AKP" is inconsistent with alg "Ed25519"/,
        ],
        [
            'ML-DSA alg on an OKP key',
            { kty: 'OKP', crv: 'Ed25519', x: 'AAAA', alg: 'ML-DSA-65' },
            /kty "OKP" is inconsistent with alg "ML-DSA-65"/,
        ],
        [
            'no pub',
            { kty: 'AKP', alg: 'ML-DSA-65' } as JsonWebKey,
            /AKP JWK missing required member: pub/,
        ],
    ]
    for (const [label, jwk, message] of cases) {
        await assert.rejects(
            importPublicKey(jwk),
            (error: { code?: string; message: string }) => {
                assert.strictEqual(error.code, 'invalid_key', label)
                assert.match(error.message, message, label)
                return true
            },
        )
    }
})

test('an ML-DSA-65 alg on an ML-DSA-44 public key does not import', async () => {
    const { publicJwk } = await mlDsaKeyPair('ML-DSA-44')
    await assert.rejects(importPublicKey({ ...publicJwk, alg: 'ML-DSA-65' }))
})

test('importKey receives alg for AKP keys (Node and workerd require it)', async (t) => {
    const { privateJwk } = await mlDsaKeyPair('ML-DSA-65')
    const signed = await sign(privateJwk, { type: 'hwk' })

    const realImportKey = crypto.subtle.importKey.bind(crypto.subtle)
    const seenAlgs: (string | undefined)[] = []
    t.mock.method(crypto.subtle, 'importKey', ((
        format: 'jwk',
        keyData: JsonWebKey,
        ...rest: unknown[]
    ) => {
        seenAlgs.push(keyData.alg)
        return realImportKey(
            format,
            keyData,
            ...(rest as [AlgorithmIdentifier, boolean, KeyUsage[]]),
        )
    }) as typeof crypto.subtle.importKey)

    const result = await verifySigned(signed)
    assert.strictEqual(result.verified, true, result.error)
    assert.deepStrictEqual(seenAlgs, ['ML-DSA-65'])
})

test('a runtime without ML-DSA declines with unsupported_algorithm', async (t) => {
    const { privateJwk } = await mlDsaKeyPair('ML-DSA-65')
    const signed = await sign(privateJwk, { type: 'hwk' })

    // What Node before 24.7, or Workers without the
    // webcrypto_modern_algorithms flag, does.
    t.mock.method(crypto.subtle, 'importKey', (async () => {
        throw new DOMException(
            'Unrecognized algorithm name',
            'NotSupportedError',
        )
    }) as typeof crypto.subtle.importKey)

    const result = await verifySigned(signed)
    assert.strictEqual(result.verified, false)
    assert.strictEqual(result.signatureError?.error, 'unsupported_algorithm')
    assert.match(result.error!, /not available in this runtime/)
})

test('supportedAlgorithms without ML-DSA-65 declines it and says what would work', async () => {
    const { privateJwk } = await mlDsaKeyPair('ML-DSA-65')
    const signed = await sign(privateJwk, { type: 'hwk' })

    const result = await verifySigned(signed, {
        supportedAlgorithms: ['Ed25519', 'RS256'],
    })
    assert.strictEqual(result.verified, false)
    assert.strictEqual(result.signatureError?.error, 'unsupported_algorithm')
    assert.deepStrictEqual(result.acceptSignatureAlg, ['Ed25519', 'RS256'])
})
