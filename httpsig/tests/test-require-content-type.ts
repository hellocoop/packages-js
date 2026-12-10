/**
 * content-type coverage on a request with a body (AAuth Protocol 1.0,
 * "Covered Components" and "Token Revocation")
 *
 * "On a request carrying a body to a PS or AS endpoint, to a resource's
 * authorization endpoint, or to any revocation endpoint, the signature MUST
 * additionally cover:
 * - `content-digest`: The Content-Digest header value
 * - `content-type`: The Content-Type header value"
 *
 * "The signature MUST cover `content-digest` and `content-type` along with
 * the base components, at a resource's revocation endpoint as much as a PS's
 * or an AS's."
 *
 * requireContentDigest is how a verifier enforces this rule; today it checks
 * content-digest only. The tests sign with hwk for brevity; a real revocation
 * caller signs with jwks_uri, which does not change the coverage check.
 */

import { test } from 'node:test'
import assert from 'node:assert'
import { fetch, verify } from '../src/index.js'

async function generateEd25519KeyPair() {
    const keyPair = (await crypto.subtle.generateKey(
        { name: 'Ed25519' },
        true,
        ['sign', 'verify'],
    )) as CryptoKeyPair

    const privateJwk = await crypto.subtle.exportKey('jwk', keyPair.privateKey)

    // alg is REQUIRED on a JWK; WebCrypto does not set it.
    privateJwk.alg = 'Ed25519'

    return { privateJwk }
}

const body = JSON.stringify({ jti: 'auth-1', exp: 1796760000 })

test('requireContentDigest: control, a revocation request covering content-type verifies', async () => {
    const { privateJwk } = await generateEd25519KeyPair()

    // Default components for a body: @method @authority @path content-type
    // signature-key, plus content-digest.
    const { headers } = (await fetch('https://resource.example/aauth/revoke', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body,
        signingKey: privateJwk,
        signatureKey: { type: 'hwk' },
        dryRun: true,
    })) as { headers: Headers }

    const result = await verify(
        {
            method: 'POST',
            authority: 'resource.example',
            path: '/aauth/revoke',
            headers,
            body,
        },
        { requireContentDigest: true },
    )

    assert.strictEqual(result.verified, true, result.error)
})

test('requireContentDigest: fails when signature does not cover content-type', async () => {
    const { privateJwk } = await generateEd25519KeyPair()

    // content-digest is still added by contentDigest: 'auto'; content-type is
    // left out of the covered components.
    const { headers } = (await fetch('https://resource.example/aauth/revoke', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body,
        signingKey: privateJwk,
        signatureKey: { type: 'hwk' },
        components: ['@method', '@authority', '@path', 'signature-key'],
        dryRun: true,
    })) as { headers: Headers }

    const result = await verify(
        {
            method: 'POST',
            authority: 'resource.example',
            path: '/aauth/revoke',
            headers,
            body,
        },
        { requireContentDigest: true },
    )

    console.log('\nContent-type not covered test:')
    console.log('  Signature-Input:', headers.get('signature-input'))
    console.log('  Verified:', result.verified)
    console.log('  Error:', result.error)

    assert.strictEqual(result.verified, false)
    assert.strictEqual(result.signatureError?.error, 'invalid_input')
    assert.ok(
        result.signatureError?.required_input?.includes('content-type'),
        'required_input should name content-type',
    )
})
