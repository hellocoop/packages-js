/**
 * @query coverage (AAuth Protocol 1.0, "Covered Components")
 *
 * "When the request target has a query, the signature MUST also cover
 * `@query`."
 *
 * `@path` excludes the query, so a signature that covers only the base
 * components says nothing about it: the same headers verify for any query on
 * that path.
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

test('@query: control, a signature covering @query verifies for its own query only', async () => {
    const privateJwk = await generateEd25519PrivateJwk()

    const { headers } = (await fetch('https://api.example.com/items?page=1', {
        method: 'GET',
        signingKey: privateJwk,
        signatureKey: { type: 'hwk' },
        components: [
            '@method',
            '@authority',
            '@path',
            '@query',
            'signature-key',
        ],
        dryRun: true,
    })) as { headers: Headers }

    const same = await verify({
        method: 'GET',
        authority: 'api.example.com',
        path: '/items',
        query: 'page=1',
        headers,
    })
    assert.strictEqual(same.verified, true)

    const other = await verify({
        method: 'GET',
        authority: 'api.example.com',
        path: '/items',
        query: 'page=2',
        headers,
    })
    assert.strictEqual(other.verified, false)
})

test('@query: verify() rejects a request with a query whose signature does not cover @query', async () => {
    const privateJwk = await generateEd25519PrivateJwk()

    // Signed with the default components for a URL without a query.
    const { headers } = (await fetch('https://api.example.com/items', {
        method: 'GET',
        signingKey: privateJwk,
        signatureKey: { type: 'hwk' },
        dryRun: true,
    })) as { headers: Headers }

    // Presented with a query the signer never saw.
    const result = await verify({
        method: 'GET',
        authority: 'api.example.com',
        path: '/items',
        query: 'page=2',
        headers,
    })

    console.log('\n@query not covered test:')
    console.log('  Signature-Input:', headers.get('signature-input'))
    console.log('  Verified:', result.verified)
    console.log('  Error:', result.error)

    assert.strictEqual(result.verified, false)
    assert.strictEqual(result.signatureError?.error, 'invalid_input')
    assert.ok(
        result.signatureError?.required_input?.includes('@query'),
        'required_input should name @query',
    )
})

test('@query: fetch() covers @query by default when the URL has a query', async () => {
    const privateJwk = await generateEd25519PrivateJwk()

    const { headers } = (await fetch('https://api.example.com/items?page=1', {
        method: 'GET',
        signingKey: privateJwk,
        signatureKey: { type: 'hwk' },
        dryRun: true,
    })) as { headers: Headers }

    assert.ok(
        headers.get('signature-input')?.includes('"@query"'),
        `Signature-Input should cover @query: ${headers.get('signature-input')}`,
    )
})
