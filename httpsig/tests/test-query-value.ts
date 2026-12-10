/**
 * @query component value (RFC 9421, Section 2.2.7)
 *
 * "The component value is the entire normalized query string defined by
 * [URI], including the leading ? character."
 *
 *   "@query": ?param=value&foo=bar&baz=bat%2Dman
 *
 * Both tests rebuild the signature base by hand from the request and the
 * headers, and use WebCrypto directly, so the expected value comes from the
 * RFC and not from this library's own derivation of @query.
 */

import { test } from 'node:test'
import assert from 'node:assert'
import { fetch, verify } from '../src/index.js'

const url = 'https://api.example.com/items?page=1'
const components = ['@method', '@authority', '@path', '@query', 'signature-key']

async function signCoveringQuery() {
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

    const { headers } = (await fetch(url, {
        method: 'GET',
        signingKey: privateJwk,
        signatureKey: { type: 'hwk' },
        components,
        dryRun: true,
    })) as { headers: Headers }

    const signatureInput = headers.get('signature-input') ?? ''
    assert.ok(
        signatureInput.startsWith('sig='),
        `unexpected Signature-Input: ${signatureInput}`,
    )

    // The signature base for this request, with the given @query value.
    const base = (query: string) =>
        new TextEncoder().encode(
            [
                '"@method": GET',
                '"@authority": api.example.com',
                '"@path": /items',
                `"@query": ${query}`,
                `"signature-key": ${headers.get('signature-key')}`,
                `"@signature-params": ${signatureInput.slice('sig='.length)}`,
            ].join('\n'),
        )

    return { keyPair, headers, base }
}

test('@query: fetch() signs the value with its leading "?"', async () => {
    const { keyPair, headers, base } = await signCoveringQuery()

    const match = /^sig=:([A-Za-z0-9+/=]+):$/.exec(
        headers.get('signature') ?? '',
    )
    if (!match) {
        throw new Error(`unexpected Signature: ${headers.get('signature')}`)
    }
    const signature = Buffer.from(match[1], 'base64')

    const overRfcValue = await crypto.subtle.verify(
        { name: 'Ed25519' },
        keyPair.publicKey,
        signature,
        base('?page=1'),
    )
    const overBareValue = await crypto.subtle.verify(
        { name: 'Ed25519' },
        keyPair.publicKey,
        signature,
        base('page=1'),
    )

    console.log('\n@query value, signer:')
    console.log('  Signature-Input:', headers.get('signature-input'))
    console.log('  signature is over "@query": ?page=1 ->', overRfcValue)
    console.log('  signature is over "@query": page=1  ->', overBareValue)

    // One of the two has to match, or the base above is rebuilt wrongly.
    assert.ok(
        overRfcValue || overBareValue,
        'the rebuilt signature base matches neither form of @query',
    )
    assert.strictEqual(
        overRfcValue,
        true,
        'the signature base should carry "@query": ?page=1',
    )
})

test('@query: verify() accepts a signature over the value with its leading "?"', async () => {
    const { keyPair, headers, base } = await signCoveringQuery()

    // Sign again as an RFC 9421 signer would, over "@query": ?page=1.
    const signature = await crypto.subtle.sign(
        { name: 'Ed25519' },
        keyPair.privateKey,
        base('?page=1'),
    )
    headers.set(
        'signature',
        `sig=:${Buffer.from(signature).toString('base64')}:`,
    )

    const result = await verify({
        method: 'GET',
        authority: 'api.example.com',
        path: '/items',
        query: 'page=1',
        headers,
    })

    console.log('\n@query value, verifier:')
    console.log('  Verified:', result.verified)
    console.log('  Error:', result.error)

    assert.strictEqual(result.verified, true)
})
