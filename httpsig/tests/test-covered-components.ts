/**
 * Tests for base covered components (AAuth "Verification (Server)" step 2)
 */

import { test } from 'node:test'
import assert from 'node:assert'
import { fetch, verify } from '../src/index.js'

async function generateEd25519PrivateJwk(): Promise<JsonWebKey> {
    const keyPair = (await crypto.subtle.generateKey(
        { name: 'Ed25519' },
        true,
        ['sign', 'verify'],
    )) as CryptoKeyPair
    const privateJwk = (await crypto.subtle.exportKey(
        'jwk',
        keyPair.privateKey,
    )) as JsonWebKey
    // alg is REQUIRED on a JWK; WebCrypto does not set it.
    privateJwk.alg = 'Ed25519'
    return privateJwk
}

/**
 * Test: a valid signature whose only covered component is signature-key
 *
 * Nothing in the signature base binds the method, the host or the path, so
 * the same three headers verify against any request.
 */
test('Validation: signature covering only signature-key is rejected', async () => {
    const privateJwk = await generateEd25519PrivateJwk()

    const { headers } = (await fetch('https://api.example.com/data', {
        method: 'GET',
        signingKey: privateJwk,
        signatureKey: { type: 'hwk' },
        components: ['signature-key'],
        dryRun: true,
    })) as { headers: Headers }

    // Replayed against a different method, host and path.
    const result = await verify({
        method: 'DELETE',
        authority: 'other.example.com',
        path: '/admin',
        headers,
    })

    console.log('\nBase components not covered test:')
    console.log('  Signature-Input:', headers.get('signature-input'))
    console.log('  Verified:', result.verified)
    console.log('  Error:', result.error)

    assert.strictEqual(result.verified, false)
    assert.strictEqual(result.signatureError?.error, 'invalid_input')
    for (const component of ['@method', '@authority', '@path']) {
        assert.ok(
            result.signatureError?.required_input?.includes(component),
            `Should name ${component} as a required covered component`,
        )
    }
})
