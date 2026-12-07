/**
 * JWK Thumbprint calculation per RFC 7638
 * https://datatracker.ietf.org/doc/html/rfc7638
 */

import { sha256, sha512, base64urlEncode } from './base64.js'

/**
 * Calculate JWK thumbprint (RFC 7638)
 *
 * The thumbprint is a stable identifier for a public key, computed as:
 * 1. Extract required members in lexicographic order
 * 2. Create canonical JSON (no whitespace)
 * 3. SHA-256 hash
 * 4. Base64url encode
 *
 * @param jwk - The public key JWK
 * @param hashAlgorithm - Hash algorithm to use: 'SHA-256' (default) or 'SHA-512'
 * @returns Base64url-encoded hash of the canonical JWK
 */
export async function calculateThumbprint(
    jwk: JsonWebKey,
    hashAlgorithm: 'SHA-256' | 'SHA-512' = 'SHA-256',
): Promise<string> {
    // Extract required members based on key type, in lexicographic order
    let canonical: string

    switch (jwk.kty) {
        case 'OKP': {
            // Required: crv, kty, x (in lexicographic order)
            if (!jwk.crv || !jwk.x) {
                throw new Error('OKP key missing required fields (crv, x)')
            }
            canonical = JSON.stringify({
                crv: jwk.crv,
                kty: jwk.kty,
                x: jwk.x,
            })
            break
        }

        case 'EC': {
            // Required: crv, kty, x, y (in lexicographic order)
            if (!jwk.crv || !jwk.x || !jwk.y) {
                throw new Error('EC key missing required fields (crv, x, y)')
            }
            canonical = JSON.stringify({
                crv: jwk.crv,
                kty: jwk.kty,
                x: jwk.x,
                y: jwk.y,
            })
            break
        }

        case 'RSA': {
            // Required: e, kty, n (in lexicographic order)
            if (!jwk.e || !jwk.n) {
                throw new Error('RSA key missing required fields (e, n)')
            }
            canonical = JSON.stringify({
                e: jwk.e,
                kty: jwk.kty,
                n: jwk.n,
            })
            break
        }

        case 'AKP': {
            // Required: alg, kty, pub (in lexicographic order). RFC 9964:
            // the parameter set is part of the key's identity, so alg is a
            // thumbprint member.
            const { pub } = jwk as JsonWebKey & { pub?: string }
            if (!jwk.alg || !pub) {
                throw new Error('AKP key missing required fields (alg, pub)')
            }
            canonical = JSON.stringify({
                alg: jwk.alg,
                kty: jwk.kty,
                pub,
            })
            break
        }

        default:
            throw new Error(`Unsupported key type: ${jwk.kty}`)
    }

    // Hash and encode
    const hashFn = hashAlgorithm === 'SHA-512' ? sha512 : sha256
    const hash = await hashFn(canonical)
    return base64urlEncode(hash)
}
