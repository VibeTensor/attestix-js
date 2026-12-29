/**
 * Ed25519 signature verification (RFC 8032 / PureEdDSA), Node + browser
 * compatible, backed by the audited @noble/curves implementation.
 *
 * The policy is the one every Attestix SDK applies (shared vectors in
 * tests/vectors/ed25519-policy): strict RFC 8032, cofactorless, refusing
 * small-order or non-canonical A and R and S >= L.
 */

import { ed25519 } from '@noble/curves/ed25519.js';
import { sha512 } from '@noble/hashes/sha2.js';

const P = 2n ** 255n - 19n;
const L = 2n ** 252n + 27742317777372353535851937790883648493n;
const ORDER8_Y = 2707385501144840649318225287225658788936804267575313519463743609750303402022n;
// y of the 8 small-order points: 0 and p-1 (orders 4 and 2), 1 (the identity)
// and the order-8 pair. The x sign bit does not matter.
const SMALL_ORDER_Y = new Set([0n, 1n, P - 1n, ORDER8_Y, P - ORDER8_Y]);

function littleEndian(bytes: Uint8Array): bigint {
	let n = 0n;
	for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]);
	return n;
}

/**
 * Why an encoded Ed25519 point (a public key or a signature's R) must be
 * refused, or undefined. A small-order key signs for nobody, since anyone can
 * make signatures that verify under it, and a non-canonical encoding
 * (y >= p) aliases another point.
 */
export function ed25519PointProblem(encoded: Uint8Array): string | undefined {
	if (encoded.length !== 32) return 'Ed25519 point must be 32 bytes';
	const y = littleEndian(encoded) & ((1n << 255n) - 1n);
	if (y >= P) return 'non-canonical Ed25519 point encoding';
	if (SMALL_ORDER_Y.has(y)) return 'small-order Ed25519 point';
	return undefined;
}

/**
 * Verify an Ed25519 signature.
 *
 * @param signature 64-byte raw Ed25519 signature.
 * @param message   the exact bytes that were signed.
 * @param publicKey 32-byte raw Ed25519 public key.
 * @returns true iff the signature is valid; never throws on bad input - a
 *          malformed signature/key is treated as a failed verification.
 */
export function verifyEd25519(
	signature: Uint8Array,
	message: Uint8Array,
	publicKey: Uint8Array,
): boolean {
	try {
		if (signature.length !== 64 || publicKey.length !== 32) {
			return false;
		}
		const r = signature.subarray(0, 32);
		const s = littleEndian(signature.subarray(32));
		if (ed25519PointProblem(publicKey) || ed25519PointProblem(r) || s >= L) {
			return false;
		}
		if (!ed25519.verify(signature, message, publicKey, { zip215: false })) {
			return false;
		}
		// noble checks the cofactored equation. Also require the cofactorless
		// one, R = [S]B - [k]A, as ed25519-dalek verify_strict, Go and libsodium
		// do, so no Attestix SDK accepts a mixed-order signature another refuses.
		const hash = new Uint8Array(64 + message.length);
		hash.set(r, 0);
		hash.set(publicKey, 32);
		hash.set(message, 64);
		const k = littleEndian(sha512(hash)) % L;
		const A = ed25519.Point.fromBytes(publicKey);
		const expectedR = ed25519.Point.BASE.multiplyUnsafe(s).subtract(A.multiplyUnsafe(k));
		const got = expectedR.toBytes();
		return got.every((b, i) => b === r[i]);
	} catch {
		return false;
	}
}
