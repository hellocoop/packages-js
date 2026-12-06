/**
 * An ML-DSA parameter set this runtime's WebCrypto lacks is declined as
 * unsupported_algorithm, never rejected as malformed. Availability is probed
 * once per process by generating a key, so this file, which node --test runs
 * in its own process, makes WebCrypto refuse ML-DSA-44 before anything probes.
 */

import { test } from 'node:test'
import assert from 'node:assert'

const subtle = crypto.subtle
const generateKey = subtle.generateKey.bind(subtle)
const lacking = (algorithm: unknown) =>
    (algorithm as { name?: string })?.name === 'ML-DSA-44'
subtle.generateKey = ((
    algorithm: AlgorithmIdentifier,
    extractable: boolean,
    usages: KeyUsage[],
) =>
    lacking(algorithm)
        ? Promise.reject(
              new DOMException('Unrecognized name', 'NotSupportedError'),
          )
        : generateKey(
              algorithm,
              extractable,
              usages,
          )) as typeof subtle.generateKey

const {
    fetch,
    verify,
    availableAlgorithms,
    isAlgorithmAvailable,
    generateKeyPair,
} = await import('../src/index.js')

/** A well-formed ML-DSA-44 public key: 1312 bytes. */
const pub = Buffer.alloc(1312, 1).toString('base64url')

test('an ML-DSA parameter set this runtime lacks is not available', async () => {
    assert.strictEqual(await isAlgorithmAvailable('ML-DSA-44'), false)
    assert.ok(!(await availableAlgorithms()).includes('ML-DSA-44'))
    await assert.rejects(generateKeyPair({ algorithm: 'ML-DSA-44' }))
})

test('verify() declines it as unsupported_algorithm, and does not advertise it', async () => {
    const created = Math.floor(Date.now() / 1000)
    const result = await verify({
        method: 'GET',
        authority: 'api.example.com',
        path: '/data',
        headers: {
            'signature-input': `sig=("@method" "@authority" "@path" "signature-key");created=${created}`,
            signature: 'sig=:AAAA:',
            'signature-key': `sig=hwk;kty="AKP";alg="ML-DSA-44";pub="${pub}"`,
        },
    })
    assert.strictEqual(result.verified, false)
    assert.strictEqual(result.signatureError?.error, 'unsupported_algorithm')
    assert.ok(!result.acceptSignatureAlg?.includes('ML-DSA-44'))

    // Named in supportedAlgorithms makes no difference: it cannot be verified.
    const named = await verify(
        {
            method: 'GET',
            authority: 'api.example.com',
            path: '/data',
            headers: {
                'signature-input': `sig=("@method" "@authority" "@path" "signature-key");created=${created}`,
                signature: 'sig=:AAAA:',
                'signature-key': `sig=hwk;kty="AKP";alg="ML-DSA-44";pub="${pub}"`,
            },
        },
        { supportedAlgorithms: ['Ed25519', 'ML-DSA-44'] },
    )
    assert.strictEqual(named.signatureError?.error, 'unsupported_algorithm')
    assert.deepStrictEqual(named.acceptSignatureAlg, ['Ed25519'])
})

test('fetch() declines to sign with it', async () => {
    await assert.rejects(
        fetch('https://api.example.com/data', {
            signingKey: {
                kty: 'AKP',
                alg: 'ML-DSA-44',
                pub,
                priv: Buffer.alloc(32).toString('base64url'),
            } as JsonWebKey,
            signatureKey: { type: 'hwk' },
            dryRun: true,
        }),
        (err: Error & { code?: string }) =>
            err.code === 'unsupported_algorithm',
    )
})
