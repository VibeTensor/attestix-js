import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { didKeyToPublicKey } from '../src/verify/didkey.js';
import { verifyCredential } from '../src/verify/credential.js';
import { verifyEd25519 } from '../src/verify/ed25519.js';

const __dirname = dirname(fileURLToPath(import.meta.url));

/**
 * Shared Ed25519 key and signature policy vectors, copied verbatim from the
 * foundation repo at `VibeTensor/attestix:spec/verify/ed25519-policy/` (see the
 * README.md next to vectors.json for format, sources and licences).
 */
interface Vector {
	id: string;
	kind: string;
	input: Record<string, string>;
	expected: Record<string, unknown>;
}

const suite = JSON.parse(
	readFileSync(join(__dirname, 'vectors', 'ed25519-policy', 'vectors.json'), 'utf-8'),
) as { now_reference: string; vector_count: number; vectors: Vector[] };

const hex = (s: string) => Uint8Array.from(Buffer.from(s, 'hex'));

describe('shared Ed25519 policy vectors', () => {
	it('loads the whole set', () => {
		expect(suite.vectors.length).toBe(suite.vector_count);
	});

	for (const v of suite.vectors) {
		it(`${v.id} (${v.kind})`, () => {
			switch (v.kind) {
				case 'verify_credential': {
					const result = verifyCredential(v.input, { now: Date.parse(suite.now_reference) });
					expect(result.checks.signature_valid).toBe(v.expected.signature_valid);
					expect(result.valid).toBe(v.expected.verify);
					break;
				}
				case 'did_key_refused':
					expect(() => didKeyToPublicKey(v.input.did)).toThrow(v.expected.reason as string);
					break;
				case 'did_key_decode':
					expect(Buffer.from(didKeyToPublicKey(v.input.did)).toString('hex')).toBe(
						v.expected.pubkey_raw_hex,
					);
					break;
				case 'ed25519_verify':
					expect(
						verifyEd25519(hex(v.input.sig_hex), hex(v.input.msg_hex), hex(v.input.pubkey_hex)),
					).toBe(v.expected.valid);
					break;
				default:
					throw new Error(`Unknown vector kind: ${v.kind}`);
			}
		});
	}
});
