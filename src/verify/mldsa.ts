/**
 * FIPS 204 ML-DSA-65 verification and did:key decoding, matching the Python
 * engine's `attestix.auth.pqc` (spec/verify/v1.1). Pure ML-DSA, empty context.
 *
 *   did:key:z<base58btc(0x9124 || raw_pubkey_1952)>
 *
 * 0x91 0x24 is the unsigned varint of multicodec 0x1211 (mldsa-65-pub).
 */

import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { base58btcDecode } from './didkey.js';

/** Multicodec prefix for an ML-DSA-65 public key (varint of 0x1211). */
export const MLDSA65_MULTICODEC_PREFIX = new Uint8Array([0x91, 0x24]);

export const MLDSA65_PUBLIC_KEY_BYTES = 1952;
export const MLDSA65_SIGNATURE_BYTES = 3309;

/**
 * Extract the raw 1952-byte ML-DSA-65 public key from a did:key identifier.
 * Throws on any other format or multicodec prefix (including Ed25519 0xED01).
 */
export function mldsa65DidKeyToPublicKey(did: string): Uint8Array {
	if (!did.startsWith('did:key:z')) {
		throw new Error(`Invalid did:key format: ${did}`);
	}
	const decoded = base58btcDecode(did.slice('did:key:z'.length));
	if (
		decoded.length < 2 ||
		decoded[0] !== MLDSA65_MULTICODEC_PREFIX[0] ||
		decoded[1] !== MLDSA65_MULTICODEC_PREFIX[1]
	) {
		throw new Error('Not an ML-DSA-65 did:key (wrong multicodec prefix)');
	}
	const raw = decoded.slice(2);
	if (raw.length !== MLDSA65_PUBLIC_KEY_BYTES) {
		throw new Error(
			`Decoded ML-DSA-65 public key must be ${MLDSA65_PUBLIC_KEY_BYTES} bytes, got ${raw.length}`,
		);
	}
	return raw;
}

/**
 * Verify a pure ML-DSA-65 signature with an empty context string. Accepts both
 * deterministic and hedged signatures. Never throws; malformed input is false.
 */
export function verifyMlDsa65(
	signature: Uint8Array,
	message: Uint8Array,
	publicKey: Uint8Array,
): boolean {
	try {
		if (
			signature.length !== MLDSA65_SIGNATURE_BYTES ||
			publicKey.length !== MLDSA65_PUBLIC_KEY_BYTES
		) {
			return false;
		}
		return ml_dsa65.verify(signature, message, publicKey);
	} catch {
		return false;
	}
}
