/**
 * ML-DSA-44, ML-DSA-65 and ML-DSA-87 (FIPS 204, JOSE per RFC 9964)
 *
 * RFC 9421 Section 3.3.7 lets a signature use any JWS algorithm, the key
 * naming it; RFC 9964 registers the ML-DSA parameter sets as JWS algorithms
 * on "AKP" keys. Where WebCrypto implements a parameter set (Node.js 24.7 and
 * later) it is signed and verified like any other algorithm; where it does
 * not, it is declined as unsupported_algorithm, as before. The tests that
 * need a parameter set skip on a runtime without it.
 */

import { test } from 'node:test'
import assert from 'node:assert'
import {
    fetch,
    verify,
    generateKeyPair,
    availableAlgorithms,
    isAlgorithmAvailable,
    createKeyResolver,
    calculateThumbprint,
    SUPPORTED_ALGORITHMS,
    DEFAULT_ALGORITHMS,
    OPT_IN_ALGORITHMS,
    defaultAlgorithms,
} from '../src/index.js'
import { determineAlgorithm } from '../src/utils/crypto.js'
import type { SignatureAlgorithm, SignatureKeyType } from '../src/types.js'

const PARAMETER_SETS = [
    // RFC 9964 Appendix A.1: the all-zero seed's keys, and their kids (thumbprints).
    {
        alg: 'ML-DSA-44',
        oid: 0x11,
        kid: 'T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o',
        pubBytes: 1312,
        sigBytes: 2420,
    },
    {
        alg: 'ML-DSA-65',
        oid: 0x12,
        kid: 'Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM',
        pubBytes: 1952,
        sigBytes: 3309,
    },
    {
        alg: 'ML-DSA-87',
        oid: 0x13,
        kid: 'tRn1JNIkgMsABVQBlXeDHxAIcclh-2IX0UdDEzPt5XU',
        pubBytes: 2592,
        sigBytes: 4627,
    },
] as const

/** The PKCS#8 of an ML-DSA key held as its 32-byte seed (RFC 9881). */
function seedPkcs8(oid: number, seed: Uint8Array): Uint8Array<ArrayBuffer> {
    return new Uint8Array([
        0x30,
        0x34,
        0x02,
        0x01,
        0x00,
        0x30,
        0x0b,
        0x06,
        0x09,
        0x60,
        0x86,
        0x48,
        0x01,
        0x65,
        0x03,
        0x04,
        0x03,
        oid,
        0x04,
        0x22,
        0x80,
        0x20,
        ...seed,
    ])
}

/** A private and public JWK for `alg`, from WebCrypto, each carrying alg. */
async function mlDsaKeyPair(alg: string) {
    const keyPair = (await crypto.subtle.generateKey({ name: alg }, true, [
        'sign',
        'verify',
    ])) as CryptoKeyPair
    const privateJwk = await crypto.subtle.exportKey('jwk', keyPair.privateKey)
    const publicJwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey)
    privateJwk.alg = alg
    publicJwk.alg = alg
    return { privateJwk, publicJwk }
}

/** Sign a GET (or a POST with `body`) and return it in verify()'s request shape. */
async function signed(
    privateJwk: JsonWebKey,
    signatureKey: SignatureKeyType,
    body?: string,
) {
    const result = (await fetch('https://api.example.com/data', {
        method: body === undefined ? 'GET' : 'POST',
        ...(body === undefined
            ? {}
            : {
                  body,
                  headers: { 'Content-Type': 'application/json' },
              }),
        signingKey: privateJwk,
        signatureKey,
        dryRun: true,
    })) as { headers: Headers }
    const headers: Record<string, string> = {}
    result.headers.forEach((v, k) => {
        headers[k] = v
    })
    return {
        method: body === undefined ? 'GET' : 'POST',
        authority: 'api.example.com',
        path: '/data',
        headers,
        ...(body === undefined ? {} : { body }),
    }
}

const b64url = (value: unknown) =>
    Buffer.from(JSON.stringify(value)).toString('base64url')

/** A jwt-scheme assertion carrying `jwk` in cnf. Its signature is not checked here. */
function assertion(jwk: JsonWebKey): string {
    const exp = Math.floor(Date.now() / 1000) + 300
    return `${b64url({ alg: 'Ed25519', typ: 'JWT' })}.${b64url({
        iss: 'https://issuer.example',
        exp,
        cnf: { jwk },
    })}.c2ln`
}

test('ML-DSA: availableAlgorithms() adds a parameter set only where WebCrypto has it', async () => {
    const available = await availableAlgorithms()
    for (const { alg } of PARAMETER_SETS) {
        assert.strictEqual(
            available.includes(alg),
            await isAlgorithmAvailable(alg),
        )
        // The runtime-independent list never names it.
        assert.ok(!SUPPORTED_ALGORITHMS.includes(alg))
    }
    assert.strictEqual(await isAlgorithmAvailable('SLH-DSA-SHA2-128s'), false)
})

test('ML-DSA: verify() accepts ML-DSA-65 and ML-DSA-87 by default, ML-DSA-44 only when named', async (t) => {
    assert.ok(!DEFAULT_ALGORITHMS.includes('ML-DSA-44'))
    assert.ok(DEFAULT_ALGORITHMS.includes('ML-DSA-65'))
    assert.ok(DEFAULT_ALGORITHMS.includes('ML-DSA-87'))
    const defaults = await defaultAlgorithms()
    assert.ok(!defaults.includes('ML-DSA-44'))
    for (const alg of ['ML-DSA-65', 'ML-DSA-87'] as const)
        assert.strictEqual(
            defaults.includes(alg),
            await isAlgorithmAvailable(alg),
        )
    if (!(await isAlgorithmAvailable('ML-DSA-44'))) {
        t.skip('ML-DSA-44 is not implemented by this runtime')
        return
    }
    // availableAlgorithms() is what the runtime implements, ML-DSA-44 included.
    assert.ok((await availableAlgorithms()).includes('ML-DSA-44'))
    const { privateJwk } = await mlDsaKeyPair('ML-DSA-44')
    const request = await signed(privateJwk, { type: 'hwk' })
    const refused = await verify(request)
    assert.strictEqual(refused.verified, false)
    assert.strictEqual(refused.signatureError?.error, 'unsupported_algorithm')
    assert.ok(!refused.acceptSignatureAlg?.includes('ML-DSA-44'))
    assert.deepStrictEqual(refused.acceptSignatureAlg, defaults)
    const opted = await verify(request, {
        supportedAlgorithms: [...DEFAULT_ALGORITHMS, 'ML-DSA-44'],
    })
    assert.strictEqual(opted.verified, true, opted.error)
    // Named, it is advertised when another algorithm is refused.
    const { privateJwk: pq87 } = await mlDsaKeyPair('ML-DSA-87')
    const other = await verify(await signed(pq87, { type: 'hwk' }), {
        supportedAlgorithms: ['Ed25519', 'ML-DSA-44'],
    })
    assert.deepStrictEqual(other.acceptSignatureAlg, ['Ed25519', 'ML-DSA-44'])
})

for (const set of PARAMETER_SETS) {
    const { alg } = set
    // ML-DSA-44 is opt-in: verified only when supportedAlgorithms names it.
    const accept = OPT_IN_ALGORITHMS.has(alg)
        ? {
              supportedAlgorithms: [
                  ...DEFAULT_ALGORITHMS,
                  alg as SignatureAlgorithm,
              ],
          }
        : {}

    test(`${alg}: signs and verifies with hwk, jwt and jwks_uri`, async (t) => {
        if (!(await isAlgorithmAvailable(alg))) {
            t.skip(`${alg} is not implemented by this runtime's WebCrypto`)
            return
        }
        const { privateJwk, publicJwk } = await mlDsaKeyPair(alg)

        // hwk: the AKP key's alg, kty and pub, and never priv.
        const hwk = await signed(privateJwk, { type: 'hwk' })
        assert.match(hwk.headers['signature-key'], /^sig=hwk;alg="ML-DSA-/)
        assert.ok(hwk.headers['signature-key'].includes(`pub="`))
        assert.ok(!hwk.headers['signature-key'].includes('priv'))
        const signature = /^sig=:(.+):$/.exec(hwk.headers['signature'])![1]
        assert.strictEqual(
            Buffer.from(signature, 'base64').length,
            set.sigBytes,
        )
        const viaHwk = await verify(hwk, accept)
        assert.strictEqual(viaHwk.verified, true, viaHwk.error)
        assert.strictEqual(
            viaHwk.thumbprint,
            await calculateThumbprint(publicJwk),
        )

        // jwt: the key in cnf.jwk.
        const viaJwt = await verify(
            await signed(privateJwk, {
                type: 'jwt',
                jwt: assertion(publicJwk),
            }),
            accept,
        )
        assert.strictEqual(viaJwt.verified, true, viaJwt.error)

        // jwks_uri: the key the issuer's JWKS names.
        const keyResolver = createKeyResolver({
            fetch: async (url) =>
                Response.json(
                    String(url).endsWith('/.well-known/aauth-agent.json')
                        ? {
                              issuer: 'https://agent.example',
                              jwks_uri: 'https://agent.example/jwks.json',
                          }
                        : { keys: [{ ...publicJwk, kid: 'pq-1' }] },
                ),
        })
        const viaJwks = await verify(
            await signed(privateJwk, {
                type: 'jwks_uri',
                id: 'https://agent.example',
                dwk: 'aauth-agent.json',
                kid: 'pq-1',
            }),
            { keyResolver, ...accept },
        )
        assert.strictEqual(viaJwks.verified, true, viaJwks.error)
    })

    test(`${alg}: refuses a tampered body`, async (t) => {
        if (!(await isAlgorithmAvailable(alg))) {
            t.skip(`${alg} is not implemented by this runtime's WebCrypto`)
            return
        }
        const { privateJwk } = await mlDsaKeyPair(alg)
        const request = await signed(privateJwk, { type: 'hwk' }, '{"a":1}')
        assert.strictEqual((await verify(request, accept)).verified, true)
        const tampered = await verify({ ...request, body: '{"a":2}' }, accept)
        assert.strictEqual(tampered.verified, false)
        // Same headers, another signature base: the signature itself fails.
        const moved = await verify({ ...request, path: '/other' }, accept)
        assert.strictEqual(moved.verified, false)
    })

    test(`${alg}: generateKeyPair() and the RFC 9964 thumbprint`, async (t) => {
        if (!(await isAlgorithmAvailable(alg))) {
            t.skip(`${alg} is not implemented by this runtime's WebCrypto`)
            return
        }
        const { publicKey } = await generateKeyPair({ algorithm: alg })
        assert.strictEqual(publicKey.kty, 'AKP')
        assert.strictEqual(publicKey.alg, alg)

        // RFC 9964 Appendix A.1: the all-zero seed's key has a known kid.
        const key = await crypto.subtle.importKey(
            'pkcs8',
            seedPkcs8(set.oid, new Uint8Array(32)),
            { name: alg },
            true,
            ['sign'],
        )
        const jwk = (await crypto.subtle.exportKey(
            'jwk',
            key,
        )) as JsonWebKey & {
            pub: string
        }
        assert.strictEqual(
            Buffer.from(jwk.pub, 'base64url').length,
            set.pubBytes,
        )
        assert.strictEqual(
            await calculateThumbprint({
                kty: 'AKP',
                alg,
                pub: jwk.pub,
            } as JsonWebKey),
            set.kid,
        )
    })

    test(`${alg}: supportedAlgorithms can decline it, and reports what it accepts`, async (t) => {
        if (!(await isAlgorithmAvailable(alg))) {
            t.skip(`${alg} is not implemented by this runtime's WebCrypto`)
            return
        }
        const { privateJwk } = await mlDsaKeyPair(alg)
        const request = await signed(privateJwk, { type: 'hwk' })
        const declined = await verify(request, {
            supportedAlgorithms: ['Ed25519'],
        })
        assert.strictEqual(declined.verified, false)
        assert.strictEqual(
            declined.signatureError?.error,
            'unsupported_algorithm',
        )
        assert.deepStrictEqual(declined.acceptSignatureAlg, ['Ed25519'])
        const accepted = await verify(request, {
            supportedAlgorithms: ['Ed25519', alg],
        })
        assert.strictEqual(accepted.verified, true, accepted.error)
    })
}

test('ML-DSA: a key whose alg and key material disagree is refused', async (t) => {
    const sets = PARAMETER_SETS.map((set) => set.alg)
    for (const alg of sets) {
        if (!(await isAlgorithmAvailable(alg))) {
            t.skip(`${alg} is not implemented by this runtime's WebCrypto`)
            return
        }
    }
    const pubs: Record<string, JsonWebKey> = {}
    for (const alg of sets) pubs[alg] = (await mlDsaKeyPair(alg)).publicJwk
    const invalid = (jwk: Record<string, unknown>, why: RegExp) =>
        assert.throws(
            () => determineAlgorithm(jwk as JsonWebKey),
            (err: Error & { code?: string }) =>
                err.code === 'invalid_key' && why.test(err.message),
        )
    // Each parameter set's public key labelled as each other one.
    for (const { alg: labelled, pubBytes } of PARAMETER_SETS) {
        for (const actual of sets) {
            if (actual === labelled) continue
            invalid(
                { ...pubs[actual], alg: labelled },
                new RegExp(`${pubBytes}-byte ${labelled}`),
            )
        }
    }
    const pub65 = pubs['ML-DSA-65']
    // alg bound to kty, both ways.
    invalid(
        { kty: 'OKP', crv: 'Ed25519', x: 'AAAA', alg: 'ML-DSA-65' },
        /kty "OKP"/,
    )
    invalid({ ...pub65, alg: 'Ed25519' }, /kty "AKP"/)
    // An AKP key carries no curve, and must carry pub.
    invalid({ ...pub65, crv: 'Ed25519' }, /must not carry crv/)
    invalid({ kty: 'AKP', alg: 'ML-DSA-65' }, /pub/)

    // On the wire: a request signed with an ML-DSA-65 key, presented as ML-DSA-87.
    const { privateJwk } = await mlDsaKeyPair('ML-DSA-65')
    const request = await signed(privateJwk, { type: 'hwk' })
    request.headers['signature-key'] = request.headers['signature-key'].replace(
        'alg="ML-DSA-65"',
        'alg="ML-DSA-87"',
    )
    const result = await verify(request)
    assert.strictEqual(result.verified, false)
    assert.strictEqual(result.signatureError?.error, 'invalid_key')
})

test('AKP algorithms other than ML-DSA are declined, not rejected', async () => {
    for (const alg of ['SLH-DSA-SHA2-128s', 'ML-DSA-99']) {
        assert.throws(
            () =>
                determineAlgorithm({
                    kty: 'AKP',
                    alg,
                    pub: 'AAAA',
                } as JsonWebKey),
            (err: Error & { code?: string }) =>
                err.code === 'unsupported_algorithm',
        )
    }
})
