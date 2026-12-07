/**
 * Minimum RSA modulus length
 *
 * RFC 7518 Section 3.3: "A key of size 2048 bits or larger MUST be used with
 * these algorithms." verify() rejects a smaller RSA key with invalid_key, on
 * every path that imports one: the hwk, jwt, jkt-jwt and jwks_uri schemes.
 * `minRsaModulusLength` raises the floor; lowering it below 2048 is a
 * configuration error.
 */

import { test } from 'node:test'
import assert from 'node:assert'
import { fetch, verify } from '../src/index.js'
import { importPublicKey, MIN_RSA_MODULUS_LENGTH } from '../src/utils/crypto.js'
import { base64urlEncode } from '../src/utils/base64.js'
import type { SignatureKeyType, VerifyOptions } from '../src/types.js'

const keyCache = new Map<
    string,
    { privateJwk: JsonWebKey; publicJwk: JsonWebKey }
>()

async function rsaKeyPair(bits: number, alg: 'RS256' | 'PS256' = 'RS256') {
    const cacheKey = `${alg}-${bits}`
    const cached = keyCache.get(cacheKey)
    if (cached) return cached
    const name = alg === 'PS256' ? 'RSA-PSS' : 'RSASSA-PKCS1-v1_5'
    const keyPair = (await crypto.subtle.generateKey(
        {
            name,
            modulusLength: bits,
            publicExponent: new Uint8Array([1, 0, 1]),
            hash: 'SHA-256',
        },
        true,
        ['sign', 'verify'],
    )) as CryptoKeyPair
    const privateJwk = {
        ...(await crypto.subtle.exportKey('jwk', keyPair.privateKey)),
        alg,
    }
    const publicJwk = {
        ...(await crypto.subtle.exportKey('jwk', keyPair.publicKey)),
        alg,
    }
    const pair = { privateJwk, publicJwk }
    keyCache.set(cacheKey, pair)
    return pair
}

async function signAndVerify(
    signingKey: JsonWebKey,
    signatureKey: SignatureKeyType = { type: 'hwk' },
    options: VerifyOptions = {},
) {
    const signed = (await fetch('https://api.example.com/data', {
        method: 'GET',
        signingKey,
        signatureKey,
        dryRun: true,
    })) as { headers: Headers }
    const headers: Record<string, string> = {}
    signed.headers.forEach((v, k) => {
        headers[k] = v
    })
    return await verify(
        { method: 'GET', authority: 'api.example.com', path: '/data', headers },
        options,
    )
}

function agentJwt(cnfJwk: JsonWebKey): string {
    const now = Math.floor(Date.now() / 1000)
    return [
        base64urlEncode(
            JSON.stringify({ alg: 'ML-DSA-65', typ: 'aa-agent+jwt' }),
        ),
        base64urlEncode(
            JSON.stringify({
                iss: 'https://issuer.example',
                sub: 'aauth:agent@issuer.example',
                iat: now,
                exp: now + 3600,
                cnf: { jwk: cnfJwk },
            }),
        ),
        base64urlEncode('not-checked-here'),
    ].join('.')
}

test('the default floor is 2048 bits', () => {
    assert.strictEqual(MIN_RSA_MODULUS_LENGTH, 2048)
})

test('hwk: RS256 with a 2048-bit key verifies', async () => {
    const { privateJwk } = await rsaKeyPair(2048)
    const result = await signAndVerify(privateJwk)
    assert.strictEqual(result.verified, true, result.error)
})

for (const alg of ['RS256', 'PS256'] as const) {
    test(`hwk: ${alg} with a 1024-bit key is invalid_key`, async () => {
        const { privateJwk } = await rsaKeyPair(1024, alg)
        const result = await signAndVerify(privateJwk)
        assert.strictEqual(result.verified, false)
        assert.strictEqual(result.signatureError?.error, 'invalid_key')
        assert.match(result.error!, /RSA modulus is 1024 bits/)
    })
}

test('jwt: an RS256 cnf key under 2048 bits is invalid_key', async () => {
    // AAuth agent tokens carry the agent's RS256 signing key in cnf.jwk.
    // jose checks the size of the key that signs the token, not of the key
    // inside it, so this check is the one that covers the cnf key.
    const small = await rsaKeyPair(1024)
    const smallResult = await signAndVerify(small.privateJwk, {
        type: 'jwt',
        jwt: agentJwt(small.publicJwk),
    })
    assert.strictEqual(smallResult.verified, false)
    assert.strictEqual(smallResult.signatureError?.error, 'invalid_key')

    const ok = await rsaKeyPair(2048)
    const okResult = await signAndVerify(ok.privateJwk, {
        type: 'jwt',
        jwt: agentJwt(ok.publicJwk),
    })
    assert.strictEqual(okResult.verified, true, okResult.error)
})

test('minRsaModulusLength raises the floor', async () => {
    const k2048 = await rsaKeyPair(2048)
    const below = await signAndVerify(
        k2048.privateJwk,
        { type: 'hwk' },
        {
            minRsaModulusLength: 3072,
        },
    )
    assert.strictEqual(below.verified, false)
    assert.strictEqual(below.signatureError?.error, 'invalid_key')

    const k3072 = await rsaKeyPair(3072)
    const atFloor = await signAndVerify(
        k3072.privateJwk,
        { type: 'hwk' },
        {
            minRsaModulusLength: 3072,
        },
    )
    assert.strictEqual(atFloor.verified, true, atFloor.error)
})

test('minRsaModulusLength below 2048, or not an integer, is a TypeError', async () => {
    const { privateJwk } = await rsaKeyPair(2048)
    for (const value of [1024, 2047, 2048.5, Number.NaN]) {
        await assert.rejects(
            signAndVerify(
                privateJwk,
                { type: 'hwk' },
                {
                    minRsaModulusLength: value,
                },
            ),
            TypeError,
            String(value),
        )
    }
})

test('minRsaModulusLength does not affect other key types', async () => {
    const keyPair = (await crypto.subtle.generateKey('Ed25519', true, [
        'sign',
        'verify',
    ])) as CryptoKeyPair
    const privateJwk = {
        ...(await crypto.subtle.exportKey('jwk', keyPair.privateKey)),
        alg: 'Ed25519',
    }
    const result = await signAndVerify(
        privateJwk,
        { type: 'hwk' },
        {
            minRsaModulusLength: 4096,
        },
    )
    assert.strictEqual(result.verified, true, result.error)
})

test('importPublicKey applies the 2048-bit floor by default', async () => {
    const { publicJwk } = await rsaKeyPair(1024)
    await assert.rejects(
        importPublicKey(publicJwk),
        (error: { code?: string }) => error.code === 'invalid_key',
    )
    await importPublicKey(publicJwk, { minRsaModulusLength: 2048 }).then(
        () => assert.fail('should reject'),
        () => undefined,
    )
    const ok = await rsaKeyPair(2048)
    await importPublicKey(ok.publicJwk)
})
