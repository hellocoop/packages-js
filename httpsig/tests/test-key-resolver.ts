/**
 * Tests for the key resolver: store, fetch policy, and the onFetch hook.
 */

import { test } from 'node:test'
import assert from 'node:assert'
import {
    createKeyResolver,
    fetch as signedFetch,
    verify,
    SignatureVerificationError,
    KeyFetchError,
    isKeyFetchError,
} from '../src/index.js'
import type { KeyFetchEvent, KeyStore, KeyStoreEntry } from '../src/index.js'

const ID = 'https://signer.example'
const DWK = 'example-configuration'
const METADATA_URL = `${ID}/.well-known/${DWK}`
const JWKS_URL = `${ID}/jwks.json`

async function generateKey(kid: string) {
    const pair = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, [
        'sign',
        'verify',
    ])) as CryptoKeyPair
    const privateJwk = await crypto.subtle.exportKey('jwk', pair.privateKey)
    const publicJwk = await crypto.subtle.exportKey('jwk', pair.publicKey)
    privateJwk.alg = 'Ed25519'
    publicJwk.alg = 'Ed25519'
    return { privateJwk, publicJwk: { ...publicJwk, kid } as JsonWebKey }
}

interface Origin {
    metadata: unknown
    jwks: unknown
    metadataHeaders?: Record<string, string>
    jwksHeaders?: Record<string, string>
    metadataStatus?: number
    jwksStatus?: number
}

/** A fetch serving one signer's two documents, recording what was asked. */
function origin(state: Origin) {
    const calls: string[] = []
    const inits: (RequestInit | undefined)[] = []
    const fetch = async (url: string, init?: RequestInit) => {
        calls.push(url)
        inits.push(init)
        if (url === METADATA_URL) {
            return new Response(JSON.stringify(state.metadata), {
                status: state.metadataStatus ?? 200,
                headers: state.metadataHeaders,
            })
        }
        if (url === JWKS_URL) {
            return new Response(JSON.stringify(state.jwks), {
                status: state.jwksStatus ?? 200,
                headers: state.jwksHeaders,
            })
        }
        return new Response('not found', { status: 404 })
    }
    return { fetch, calls, inits, state }
}

const metadata = { issuer: ID, jwks_uri: JWKS_URL }

/** A store whose entries the test can read and rewrite. */
function mapStore() {
    const entries = new Map<string, KeyStoreEntry>()
    const store: KeyStore = {
        get: async (url) => entries.get(url),
        set: async (url, entry) => {
            entries.set(url, entry)
        },
    }
    return { store, entries }
}

test('resolves a key and serves the next lookup from the store', async () => {
    const { publicJwk } = await generateKey('key-1')
    const o = origin({ metadata, jwks: { keys: [publicJwk] } })
    const events: KeyFetchEvent[] = []
    const resolver = createKeyResolver({
        fetch: o.fetch,
        onFetch: (e) => events.push(e),
    })

    const key = await resolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-1' })
    assert.deepStrictEqual(key, publicJwk)
    assert.deepStrictEqual(o.calls, [METADATA_URL, JWKS_URL])

    await resolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-1' })
    assert.strictEqual(o.calls.length, 2, 'second lookup must not fetch')

    assert.deepStrictEqual(
        events.map((e) => [e.doc, e.reason, e.ok, e.status]),
        [
            ['metadata', 'cold', true, 200],
            ['jwks', 'cold', true, 200],
        ],
    )
    assert.strictEqual(events[0].id, ID)
    assert.strictEqual(events[0].dwk, DWK)
    assert.strictEqual(events[0].kid, 'key-1')
    assert.strictEqual(events[0].ttl_ms, 3_600_000)
    assert.ok(events[0].duration_ms >= 0)
})

test('fetches with redirect manual and an abort signal', async () => {
    // 'manual', not 'error': Cloudflare Workers rejects redirect 'error'.
    const { publicJwk } = await generateKey('key-1')
    const o = origin({ metadata, jwks: { keys: [publicJwk] } })
    const resolver = createKeyResolver({ fetch: o.fetch })

    await resolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-1' })
    assert.strictEqual(o.inits[0]?.redirect, 'manual')
    assert.ok(o.inits[0]?.signal instanceof AbortSignal)
})

test('refuses a redirect response', async () => {
    const events: KeyFetchEvent[] = []
    const fetch = async () =>
        new Response(null, {
            status: 302,
            headers: { location: 'https://elsewhere.example/doc' },
        })
    const resolver = createKeyResolver({
        fetch,
        onFetch: (e) => events.push(e),
    })

    await assert.rejects(
        resolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-1' }),
        /Refusing redirect from .*HTTP 302/,
    )
    assert.strictEqual(events.length, 1)
    assert.strictEqual(events[0].ok, false)
    assert.strictEqual(events[0].status, 302)
})

test('cancels the body of a refused response', async () => {
    // An unread body holds the connection open until GC on Node.
    for (const status of [302, 404]) {
        let cancelled = false
        const body = new ReadableStream({
            cancel() {
                cancelled = true
            },
        })
        const fetch = async () =>
            new Response(body, {
                status,
                headers: { location: 'https://elsewhere.example/doc' },
            })
        const resolver = createKeyResolver({ fetch })

        await assert.rejects(
            resolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-1' }),
            status === 302
                ? /Refusing redirect from .*HTTP 302 to https:\/\/elsewhere\.example\/doc/
                : /Failed to fetch .*HTTP 404/,
        )
        assert.strictEqual(cancelled, true, `body cancelled on ${status}`)
    }
})

test('refuses an opaque redirect (browser fetch with redirect manual)', async () => {
    const fetch = async () =>
        ({
            type: 'opaqueredirect',
            status: 0,
            ok: false,
            headers: new Headers(),
            body: null,
        }) as unknown as Response
    const resolver = createKeyResolver({ fetch })

    await assert.rejects(
        resolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-1' }),
        /Refusing redirect from .*HTTP 0/,
    )
})

test('unknown kid: refetches once and finds a rotated key', async () => {
    const first = await generateKey('key-1')
    const second = await generateKey('key-2')
    const o = origin({ metadata, jwks: { keys: [first.publicJwk] } })
    const events: KeyFetchEvent[] = []
    const resolver = createKeyResolver({
        fetch: o.fetch,
        minRefetchIntervalMs: 0,
        onFetch: (e) => events.push(e),
    })

    await resolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-1' })
    o.state.jwks = { keys: [first.publicJwk, second.publicJwk] }

    const key = await resolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-2' })
    assert.deepStrictEqual(key, second.publicJwk)
    assert.deepStrictEqual(
        events.slice(2).map((e) => [e.doc, e.reason]),
        [
            ['metadata', 'unknown_kid'],
            ['jwks', 'unknown_kid'],
        ],
    )
})

test('unknown kid: reports unknown_key when the refetch does not have it', async () => {
    const { publicJwk } = await generateKey('key-1')
    const o = origin({ metadata, jwks: { keys: [publicJwk] } })
    const resolver = createKeyResolver({
        fetch: o.fetch,
        minRefetchIntervalMs: 0,
    })

    await assert.rejects(
        resolver.resolveKey({ id: ID, dwk: DWK, kid: 'absent' }),
        (error: unknown) =>
            error instanceof SignatureVerificationError &&
            error.code === 'unknown_key',
    )
    // One cold pass, one refresh pass.
    assert.strictEqual(o.calls.length, 4)
})

test('refetch floor: an unknown kid inside the floor does not fetch again', async () => {
    const { publicJwk } = await generateKey('key-1')
    const o = origin({ metadata, jwks: { keys: [publicJwk] } })
    const resolver = createKeyResolver({ fetch: o.fetch })

    await resolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-1' })
    for (let i = 0; i < 5; i++) {
        await assert.rejects(
            resolver.resolveKey({ id: ID, dwk: DWK, kid: `bogus-${i}` }),
        )
    }
    assert.strictEqual(o.calls.length, 2, 'the floor must hold')
})

test('refetch floor: a failed fetch is not retried inside the floor', async () => {
    const o = origin({ metadata, jwks: { keys: [] }, metadataStatus: 503 })
    const events: KeyFetchEvent[] = []
    const resolver = createKeyResolver({
        fetch: o.fetch,
        onFetch: (e) => events.push(e),
    })

    await assert.rejects(
        resolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-1' }),
        /Failed to fetch/,
    )
    await assert.rejects(
        resolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-1' }),
        /Failed to fetch/,
    )
    assert.strictEqual(o.calls.length, 1)
    assert.strictEqual(events.length, 1)
    assert.strictEqual(events[0].ok, false)
    assert.strictEqual(events[0].status, 503)
})

test('a failed fetch is retried once the floor has passed', async () => {
    const { publicJwk } = await generateKey('key-1')
    const o = origin({
        metadata,
        jwks: { keys: [publicJwk] },
        metadataStatus: 503,
    })
    const resolver = createKeyResolver({
        fetch: o.fetch,
        minRefetchIntervalMs: 0,
    })

    await assert.rejects(
        resolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-1' }),
    )
    o.state.metadataStatus = 200
    const key = await resolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-1' })
    assert.deepStrictEqual(key, publicJwk)
})

test('Cache-Control max-age is honored down to the floor and capped', async () => {
    const { publicJwk } = await generateKey('key-1')
    const cases: [string | undefined, number][] = [
        [undefined, 3_600_000],
        ['max-age=120', 120_000],
        ['public, max-age=600', 600_000],
        ['max-age=31536000', 3_600_000],
        ['max-age=5', 60_000],
        ['max-age=0', 60_000],
        ['no-store', 60_000],
    ]
    for (const [header, expected] of cases) {
        const o = origin({
            metadata,
            jwks: { keys: [publicJwk] },
            metadataHeaders: header ? { 'cache-control': header } : undefined,
        })
        const events: KeyFetchEvent[] = []
        const resolver = createKeyResolver({
            fetch: o.fetch,
            onFetch: (e) => events.push(e),
        })
        await resolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-1' })
        assert.strictEqual(
            events[0].ttl_ms,
            expected,
            `Cache-Control: ${header}`,
        )
    }
})

test('an expired document is fetched again', async () => {
    const { publicJwk } = await generateKey('key-1')
    const o = origin({ metadata, jwks: { keys: [publicJwk] } })
    const { store, entries } = mapStore()
    const events: KeyFetchEvent[] = []
    const resolver = createKeyResolver({
        fetch: o.fetch,
        store,
        onFetch: (e) => events.push(e),
    })

    await resolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-1' })
    for (const entry of entries.values()) {
        entry.freshUntil = Date.now() - 1
        entry.attemptedAt = Date.now() - 120_000
    }
    await resolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-1' })

    assert.strictEqual(o.calls.length, 4)
    assert.deepStrictEqual(
        events.slice(2).map((e) => e.reason),
        ['expired', 'expired'],
    )
})

test('staleIfErrorMs: an expired document is used when the refetch fails', async () => {
    const { publicJwk } = await generateKey('key-1')
    const o = origin({ metadata, jwks: { keys: [publicJwk] } })
    const { store, entries } = mapStore()
    const events: KeyFetchEvent[] = []
    const resolver = createKeyResolver({
        fetch: o.fetch,
        store,
        staleIfErrorMs: 600_000,
        onFetch: (e) => events.push(e),
    })

    await resolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-1' })
    for (const entry of entries.values()) {
        entry.freshUntil = Date.now() - 1
        entry.attemptedAt = Date.now() - 120_000
    }
    o.state.metadataStatus = 503
    o.state.jwksStatus = 503

    const key = await resolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-1' })
    assert.deepStrictEqual(key, publicJwk)
    assert.deepStrictEqual(
        events.slice(2).map((e) => [e.ok, e.served_stale]),
        [
            [false, true],
            [false, true],
        ],
    )

    // The failed attempt holds the floor: no third round of fetches.
    await resolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-1' })
    assert.strictEqual(o.calls.length, 4)
})

test('without staleIfErrorMs an expired document is not used', async () => {
    const { publicJwk } = await generateKey('key-1')
    const o = origin({ metadata, jwks: { keys: [publicJwk] } })
    const { store, entries } = mapStore()
    const resolver = createKeyResolver({ fetch: o.fetch, store })

    await resolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-1' })
    for (const entry of entries.values()) {
        entry.freshUntil = Date.now() - 1
        entry.attemptedAt = Date.now() - 120_000
    }
    o.state.metadataStatus = 503

    await assert.rejects(
        resolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-1' }),
        /Failed to fetch/,
    )
})

test('staleWhileRevalidateMs: returns the expired document and refetches behind it', async () => {
    const first = await generateKey('key-1')
    const second = await generateKey('key-1')
    const o = origin({ metadata, jwks: { keys: [first.publicJwk] } })
    const { store, entries } = mapStore()
    const background: Promise<unknown>[] = []
    const resolver = createKeyResolver({
        fetch: o.fetch,
        store,
        staleWhileRevalidateMs: 600_000,
        waitUntil: (work) => background.push(work),
    })

    await resolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-1' })
    for (const entry of entries.values()) {
        entry.freshUntil = Date.now() - 1
        entry.attemptedAt = Date.now() - 120_000
    }
    o.state.jwks = { keys: [second.publicJwk] }

    const served = await resolver.resolveKey({
        id: ID,
        dwk: DWK,
        kid: 'key-1',
    })
    assert.deepStrictEqual(served, first.publicJwk)
    assert.strictEqual(background.length, 2)

    await Promise.all(background)
    const next = await resolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-1' })
    assert.deepStrictEqual(next, second.publicJwk)
})

test('timeout: a fetch that does not answer is abandoned', async () => {
    const events: KeyFetchEvent[] = []
    const resolver = createKeyResolver({
        timeoutMs: 20,
        fetch: (_url, init) =>
            new Promise<Response>((_resolve, reject) => {
                init?.signal?.addEventListener('abort', () =>
                    reject(init.signal?.reason),
                )
            }),
        onFetch: (e) => events.push(e),
    })

    await assert.rejects(
        resolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-1' }),
        /Timed out fetching/,
    )
    assert.strictEqual(events[0].error, 'timeout')
    assert.strictEqual(events[0].ok, false)
})

test('refuses a URL that is not https', async () => {
    const o = origin({ metadata, jwks: { keys: [] } })
    const resolver = createKeyResolver({ fetch: o.fetch })

    await assert.rejects(
        resolver.resolveKey({
            id: 'http://signer.example',
            dwk: DWK,
            kid: 'key-1',
        }),
        /HTTPS is required/,
    )
    assert.strictEqual(o.calls.length, 0)
})

test('refuses a jwks_uri that is not https', async () => {
    const o = origin({
        metadata: { issuer: ID, jwks_uri: 'http://169.254.169.254/keys' },
        jwks: { keys: [] },
    })
    const resolver = createKeyResolver({ fetch: o.fetch })

    await assert.rejects(
        resolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-1' }),
        /HTTPS is required/,
    )
    assert.deepStrictEqual(o.calls, [METADATA_URL])
})

test('refuses a response larger than maxResponseBytes', async () => {
    const o = origin({
        metadata: { issuer: ID, jwks_uri: JWKS_URL, pad: 'x'.repeat(4096) },
        jwks: { keys: [] },
    })
    const resolver = createKeyResolver({
        fetch: o.fetch,
        maxResponseBytes: 1024,
    })

    await assert.rejects(
        resolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-1' }),
        /exceeds 1024 bytes/,
    )
})

test('issuer mismatch keeps its code on every lookup, from one fetch', async () => {
    const o = origin({
        metadata: { issuer: 'https://other.example', jwks_uri: JWKS_URL },
        jwks: { keys: [] },
    })
    const resolver = createKeyResolver({ fetch: o.fetch })

    for (let i = 0; i < 2; i++) {
        await assert.rejects(
            resolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-1' }),
            (error: unknown) =>
                error instanceof SignatureVerificationError &&
                error.code === 'issuer_mismatch',
        )
    }
    assert.deepStrictEqual(o.calls, [METADATA_URL], 'fetched once')
})

test('a strict lookup that fails the issuer check does not block a lenient one', async () => {
    // httpsig verify() looks metadata up with requireIssuer: true;
    // @aauth/resource verifyToken() with requireIssuer: false. A failed
    // strict lookup must not store a failure the lenient one then hits.
    const { publicJwk } = await generateKey('key-1')
    const o = origin({
        metadata: { jwks_uri: JWKS_URL },
        jwks: { keys: [publicJwk] },
    })
    const events: KeyFetchEvent[] = []
    const resolver = createKeyResolver({
        fetch: o.fetch,
        onFetch: (e) => events.push(e),
    })

    await assert.rejects(
        resolver.getJwks(ID, DWK),
        (error: unknown) =>
            error instanceof SignatureVerificationError &&
            error.code === 'issuer_missing',
    )
    const jwks = await resolver.getJwks(ID, DWK, { requireIssuer: false })
    assert.deepStrictEqual(jwks.keys, [publicJwk])
    assert.deepStrictEqual(o.calls, [METADATA_URL, JWKS_URL])
    assert.deepStrictEqual(
        events.map((e) => [e.doc, e.ok]),
        [
            ['metadata', true],
            ['jwks', true],
        ],
    )
})

test('a metadata body that is not a JSON object is refused and not stored', async () => {
    const o = origin({ metadata: ['not', 'an', 'object'], jwks: { keys: [] } })
    const { store, entries } = mapStore()
    const resolver = createKeyResolver({ fetch: o.fetch, store })

    await assert.rejects(
        resolver.getMetadata(ID, DWK, { requireIssuer: false }),
        /is not a JSON object/,
    )
    assert.strictEqual(entries.get(METADATA_URL)?.body, null)
})

test('issuer missing is reported as issuer_missing', async () => {
    const o = origin({ metadata: { jwks_uri: JWKS_URL }, jwks: { keys: [] } })
    const resolver = createKeyResolver({ fetch: o.fetch })

    await assert.rejects(
        resolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-1' }),
        (error: unknown) =>
            error instanceof SignatureVerificationError &&
            error.code === 'issuer_missing',
    )
})

test('requireIssuer: false accepts a document with no issuer', async () => {
    const { publicJwk } = await generateKey('key-1')
    const o = origin({
        metadata: { jwks_uri: JWKS_URL },
        jwks: { keys: [publicJwk] },
    })
    const resolver = createKeyResolver({ fetch: o.fetch })

    const jwks = await resolver.getJwks(ID, DWK, { requireIssuer: false })
    assert.deepStrictEqual(jwks.keys, [publicJwk])
})

test('allowInlineJwks: uses a JWKS embedded in the metadata', async () => {
    const { publicJwk } = await generateKey('key-1')
    const o = origin({
        metadata: { issuer: ID, jwks: { keys: [publicJwk] } },
        jwks: { keys: [] },
    })
    const resolver = createKeyResolver({ fetch: o.fetch })

    const key = await resolver.resolveKey({
        id: ID,
        dwk: DWK,
        kid: 'key-1',
        allowInlineJwks: true,
    })
    assert.deepStrictEqual(key, publicJwk)
    assert.deepStrictEqual(o.calls, [METADATA_URL])
})

test('getMetadata returns the document', async () => {
    const o = origin({
        metadata: { ...metadata, name: 'Signer' },
        jwks: { keys: [] },
    })
    const resolver = createKeyResolver({ fetch: o.fetch })

    const doc = await resolver.getMetadata(ID, DWK)
    assert.strictEqual(doc.name, 'Signer')
})

test('concurrent lookups share one fetch per document', async () => {
    const { publicJwk } = await generateKey('key-1')
    const o = origin({ metadata, jwks: { keys: [publicJwk] } })
    const resolver = createKeyResolver({ fetch: o.fetch })

    await Promise.all(
        Array.from({ length: 10 }, () =>
            resolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-1' }),
        ),
    )
    assert.deepStrictEqual(o.calls, [METADATA_URL, JWKS_URL])
})

test('an onFetch hook that throws does not fail the lookup', async () => {
    const { publicJwk } = await generateKey('key-1')
    const o = origin({ metadata, jwks: { keys: [publicJwk] } })
    const resolver = createKeyResolver({
        fetch: o.fetch,
        onFetch: () => {
            throw new Error('logger is down')
        },
    })

    const key = await resolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-1' })
    assert.deepStrictEqual(key, publicJwk)
})

async function signedHeaders(privateJwk: JsonWebKey) {
    const result = (await signedFetch('https://api.example.com/data', {
        method: 'GET',
        signingKey: privateJwk,
        signatureKey: { type: 'jwks_uri', id: ID, dwk: DWK, kid: 'key-1' },
        dryRun: true,
    })) as { headers: Headers }
    return result.headers
}

test('verify: uses the keyResolver it is given', async () => {
    const { privateJwk, publicJwk } = await generateKey('key-1')
    const o = origin({ metadata, jwks: { keys: [publicJwk] } })
    const events: KeyFetchEvent[] = []
    const keyResolver = createKeyResolver({
        fetch: o.fetch,
        onFetch: (e) => events.push(e),
    })

    const result = await verify(
        {
            method: 'GET',
            path: '/data',
            authority: 'api.example.com',
            headers: await signedHeaders(privateJwk),
        },
        { keyResolver },
    )
    assert.strictEqual(result.verified, true)
    assert.strictEqual(result.keyType, 'jwks_uri')
    assert.strictEqual(events.length, 2)
})

test('verify: an unknown kid is reported as unknown_key', async () => {
    const { privateJwk } = await generateKey('key-1')
    const other = await generateKey('key-9')
    const o = origin({ metadata, jwks: { keys: [other.publicJwk] } })
    const keyResolver = createKeyResolver({ fetch: o.fetch })

    const result = await verify(
        {
            method: 'GET',
            path: '/data',
            authority: 'api.example.com',
            headers: await signedHeaders(privateJwk),
        },
        { keyResolver },
    )
    assert.strictEqual(result.verified, false)
    assert.deepStrictEqual(result.signatureError, { error: 'unknown_key' })
})

test('verify: refreshOnVerifyFailure picks up a key replaced under the same kid', async () => {
    const old = await generateKey('key-1')
    const current = await generateKey('key-1')
    const o = origin({ metadata, jwks: { keys: [old.publicJwk] } })
    const keyResolver = createKeyResolver({
        fetch: o.fetch,
        minRefetchIntervalMs: 0,
    })
    const request = async () => ({
        method: 'GET',
        path: '/data',
        authority: 'api.example.com',
        headers: await signedHeaders(current.privateJwk),
    })

    // Warm the store with the old key, then replace it at the origin.
    await keyResolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-1' })
    o.state.jwks = { keys: [current.publicJwk] }

    const without = await verify(await request(), { keyResolver })
    assert.strictEqual(without.verified, false)

    const withRefresh = await verify(await request(), {
        keyResolver,
        refreshOnVerifyFailure: true,
    })
    assert.strictEqual(withRefresh.verified, true)
    assert.deepStrictEqual(withRefresh.publicKey, current.publicJwk)
})

// KeyFetchError: a fetch failure says whether another attempt may succeed, on
// the fetch that failed and on every lookup the refetch floor answers from
// the stored failure.

/** The KeyFetchError a lookup rejects with. */
async function fetchFailure(promise: Promise<unknown>): Promise<KeyFetchError> {
    try {
        await promise
    } catch (error) {
        assert.ok(
            error instanceof KeyFetchError,
            `not a KeyFetchError: ${error}`,
        )
        return error
    }
    assert.fail('the lookup did not fail')
}

const lookup = (resolver: ReturnType<typeof createKeyResolver>) =>
    resolver.resolveKey({ id: ID, dwk: DWK, kid: 'key-1' })

test('KeyFetchError: a 503 is transient, inside the floor too', async () => {
    const o = origin({ metadata, jwks: { keys: [] }, metadataStatus: 503 })
    const resolver = createKeyResolver({ fetch: o.fetch })

    const before = Date.now()
    const first = await fetchFailure(lookup(resolver))
    assert.strictEqual(first.url, METADATA_URL)
    assert.strictEqual(first.status, 503)
    assert.strictEqual(first.transient, true)
    assert.match(first.message, /Failed to fetch .*: HTTP 503/)
    assert.ok(first.retryAt! >= before + 60_000)

    const held = await fetchFailure(lookup(resolver))
    assert.strictEqual(o.calls.length, 1)
    assert.strictEqual(held.status, 503)
    assert.strictEqual(held.transient, true)
    assert.strictEqual(held.retryAt, first.retryAt)
    assert.strictEqual(held.message, first.message)
})

test('KeyFetchError: 429 is transient; 404 is not', async () => {
    const limited = origin({
        metadata,
        jwks: { keys: [] },
        metadataStatus: 429,
    })
    const a = await fetchFailure(
        lookup(createKeyResolver({ fetch: limited.fetch })),
    )
    assert.strictEqual(a.transient, true)

    const missing = origin({
        metadata,
        jwks: { keys: [] },
        metadataStatus: 404,
    })
    const resolver = createKeyResolver({ fetch: missing.fetch })
    const b = await fetchFailure(lookup(resolver))
    assert.strictEqual(b.status, 404)
    assert.strictEqual(b.transient, false)
    const held = await fetchFailure(lookup(resolver))
    assert.strictEqual(held.transient, false)
    assert.strictEqual(held.status, 404)
})

test('KeyFetchError: a JWKS 502 behind good metadata is transient', async () => {
    const o = origin({ metadata, jwks: { keys: [] }, jwksStatus: 502 })
    const e = await fetchFailure(lookup(createKeyResolver({ fetch: o.fetch })))
    assert.strictEqual(e.url, JWKS_URL)
    assert.strictEqual(e.status, 502)
    assert.strictEqual(e.transient, true)
})

test('KeyFetchError: a timeout is transient, inside the floor too', async () => {
    const resolver = createKeyResolver({
        timeoutMs: 20,
        fetch: (_url, init) =>
            new Promise<Response>((_resolve, reject) => {
                init?.signal?.addEventListener('abort', () =>
                    reject(init.signal?.reason),
                )
            }),
    })
    const first = await fetchFailure(lookup(resolver))
    assert.strictEqual(first.transient, true)
    assert.strictEqual(first.status, undefined)
    assert.match(first.message, /Timed out fetching .* after 20ms/)
    assert.strictEqual((first.cause as Error).name, 'TimeoutError')

    const held = await fetchFailure(lookup(resolver))
    assert.strictEqual(held.transient, true)
    assert.match(held.message, /Timed out fetching/)
})

test('KeyFetchError: a fetch that rejects before a response is transient', async () => {
    const resolver = createKeyResolver({
        fetch: async () => {
            throw new TypeError('fetch failed')
        },
    })
    const e = await fetchFailure(lookup(resolver))
    assert.strictEqual(e.transient, true)
    assert.strictEqual(e.message, 'fetch failed')
    assert.ok(e.cause instanceof TypeError)
})

test('KeyFetchError: a body that is not JSON is not transient', async () => {
    const resolver = createKeyResolver({
        fetch: async () => new Response('<html>', { status: 200 }),
    })
    const e = await fetchFailure(lookup(resolver))
    assert.strictEqual(e.transient, false)
    assert.match(e.message, /is not JSON/)
})

test('KeyFetchError: a refused redirect is not transient', async () => {
    const resolver = createKeyResolver({
        fetch: async () =>
            new Response(null, {
                status: 302,
                headers: { location: 'https://elsewhere.example/' },
            }),
    })
    const e = await fetchFailure(lookup(resolver))
    assert.strictEqual(e.status, 302)
    assert.strictEqual(e.transient, false)
})

test('KeyFetchError: retryAt is the end of the floor the resolver holds', async () => {
    const o = origin({ metadata, jwks: { keys: [] }, metadataStatus: 503 })
    const resolver = createKeyResolver({
        fetch: o.fetch,
        minRefetchIntervalMs: 5_000,
    })
    const before = Date.now()
    const e = await fetchFailure(lookup(resolver))
    assert.ok(e.retryAt! >= before + 5_000 && e.retryAt! <= Date.now() + 5_000)
})

test('KeyFetchError: the classification is kept in the store entry', async () => {
    const o = origin({ metadata, jwks: { keys: [] }, metadataStatus: 503 })
    const { store, entries } = mapStore()
    await fetchFailure(lookup(createKeyResolver({ fetch: o.fetch, store })))
    const entry = entries.get(METADATA_URL)!
    assert.strictEqual(entry.body, null)
    assert.strictEqual(entry.errorStatus, 503)
    assert.strictEqual(entry.errorTransient, true)

    // A second resolver on the same store (another isolate) reads it back.
    const e = await fetchFailure(
        lookup(createKeyResolver({ fetch: o.fetch, store })),
    )
    assert.strictEqual(o.calls.length, 1)
    assert.strictEqual(e.transient, true)
    assert.strictEqual(e.status, 503)
})

test('KeyFetchError: issuer checks keep their Signature-Error code', async () => {
    const o = origin({
        metadata: { issuer: 'https://other.example', jwks_uri: JWKS_URL },
        jwks: { keys: [] },
    })
    await assert.rejects(
        lookup(createKeyResolver({ fetch: o.fetch })),
        (e: unknown) => {
            assert.ok(e instanceof SignatureVerificationError)
            assert.strictEqual(e.code, 'issuer_mismatch')
            return true
        },
    )
})

test('isKeyFetchError: recognizes one from another copy of the package', () => {
    const foreign = Object.assign(new Error('Failed to fetch'), {
        name: 'KeyFetchError',
        url: METADATA_URL,
        transient: true,
    })
    assert.strictEqual(isKeyFetchError(foreign), true)
    assert.strictEqual(isKeyFetchError(new Error('Failed to fetch')), false)
    assert.strictEqual(isKeyFetchError(undefined), false)
})

test('verify: a transient key fetch failure is reported as keyFetchError', async () => {
    const { privateJwk } = await generateKey('key-1')
    const o = origin({ metadata, jwks: { keys: [] }, metadataStatus: 503 })
    const result = await verify(
        {
            method: 'GET',
            path: '/data',
            authority: 'api.example.com',
            headers: await signedHeaders(privateJwk),
        },
        { keyResolver: createKeyResolver({ fetch: o.fetch }) },
    )
    assert.strictEqual(result.verified, false)
    assert.ok(result.keyFetchError instanceof KeyFetchError)
    assert.strictEqual(result.keyFetchError.transient, true)
    assert.strictEqual(result.keyFetchError.status, 503)
})

test('verify: a signature failure carries no keyFetchError', async () => {
    const { privateJwk } = await generateKey('key-1')
    const other = await generateKey('key-9')
    const o = origin({ metadata, jwks: { keys: [other.publicJwk] } })
    const result = await verify(
        {
            method: 'GET',
            path: '/data',
            authority: 'api.example.com',
            headers: await signedHeaders(privateJwk),
        },
        { keyResolver: createKeyResolver({ fetch: o.fetch }) },
    )
    assert.strictEqual(result.verified, false)
    assert.strictEqual(result.keyFetchError, undefined)
})
