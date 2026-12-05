import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { canonicalize } from '../src/verify/jcs.js';
import { base58btcEncode, didKeyToPublicKey } from '../src/verify/didkey.js';
import { verifyCredential } from '../src/verify/credential.js';
import { mldsa65DidKeyToPublicKey, MLDSA65_MULTICODEC_PREFIX } from '../src/verify/mldsa.js';

/**
 * The verifier is deliberately stricter than the Python reference (see
 * attestix spec/verify/v1.1/CONFORMANCE.md): every malformed proofValue must
 * return false, never throw and never be repaired by a lenient decoder.
 */
const __dirname = dirname(fileURLToPath(import.meta.url));
type Vc = Record<string, unknown> & { proof: Record<string, unknown> };
const doc = JSON.parse(
	readFileSync(join(__dirname, 'vectors', 'conformance', 'v1.1', 'vectors.json'), 'utf-8'),
) as { mldsa65_pubkey_raw_hex: string; vectors: { id: string; input: Vc }[] };
const vector = (id: string): Vc =>
	structuredClone(doc.vectors.find((v) => v.id === id)!.input);

const now = Date.parse('2026-06-01T00:00:00Z');
const mldsa65PublicKey = new Uint8Array(
	doc.mldsa65_pubkey_raw_hex.match(/../g)!.map((b) => parseInt(b, 16)),
);
const hybrid = vector('vc-hybrid-valid-001');
const [ED, PQ] = (hybrid.proof.proofValue as string).split('~');
const pure = vector('vc-mldsa65-valid-001');
const PURE = pure.proof.proofValue as string;

const URLSAFE = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

function hybridWith(proofValue: string): Vc {
	const vc = vector('vc-hybrid-valid-001');
	vc.proof.proofValue = proofValue;
	return vc;
}

function pureWith(proofValue: string): Vc {
	const vc = vector('vc-mldsa65-valid-001');
	vc.proof.proofValue = proofValue;
	return vc;
}

const verifyHybrid = (vc: unknown) => verifyCredential(vc, { now, mldsa65PublicKey }).valid;
const verifyPure = (vc: unknown) => verifyCredential(vc, { now }).valid;

describe('hybrid proofValue strictness', () => {
	it('accepts the canonical valid proof', () => {
		expect(ED).toHaveLength(88);
		expect(PQ).toHaveLength(4412);
		expect(verifyHybrid(hybrid)).toBe(true);
	});

	it.each([
		['trailing extra ~', `${ED}~${PQ}~`],
		['leading extra ~', `~${ED}~${PQ}`],
		['three halves', `${ED}~${PQ}~${PQ}`],
		['double separator', `${ED}~~${PQ}`],
		['empty ML-DSA half', `${ED}~`],
		['empty Ed25519 half', `~${PQ}`],
		['leading whitespace', ` ${ED}~${PQ}`],
		['trailing newline', `${ED}~${PQ}\n`],
		['space around separator', `${ED} ~ ${PQ}`],
		['newline inside ML-DSA half', `${ED}~${PQ.slice(0, 64)}\n${PQ.slice(64)}`],
		['unpadded Ed25519 half', `${ED.replace(/=+$/, '')}~${PQ}`],
		['over-padded Ed25519 half', `${ED}=~${PQ}`],
		['padded ML-DSA half', `${ED}~${PQ}==`],
		['truncated ML-DSA half', `${ED}~${PQ.slice(0, -1)}`],
		['extended ML-DSA half', `${ED}~${PQ}A`],
		['truncated Ed25519 half', `${ED.slice(1)}~${PQ}`],
		['standard base64 alphabet', `${ED.replace(/-/g, '+').replace(/_/g, '/')}~${PQ.replace(/-/g, '+').replace(/_/g, '/')}`],
		['swapped halves', `${PQ}~${ED}`],
		['no separator', `${ED}${PQ}`],
	])('rejects %s without throwing', (_name, proofValue) => {
		expect(verifyHybrid(hybridWith(proofValue))).toBe(false);
	});

	it('the standard-alphabet case actually changed both halves', () => {
		expect(/[-_]/.test(ED) && /[-_]/.test(PQ)).toBe(true);
	});

	it('rejects non-canonical trailing bits in the Ed25519 half', () => {
		// 64 bytes use 86 chars with 4 spare bits; a lenient decoder drops them
		// and would still verify, so a strict one must reject the variant.
		const last = URLSAFE.indexOf(ED[85]);
		expect(last & 0x0f).toBe(0);
		const tweaked = `${ED.slice(0, 85)}${URLSAFE[last | 1]}==`;
		expect(verifyHybrid(hybridWith(`${tweaked}~${PQ}`))).toBe(false);
	});

	it('fails closed when the ML-DSA key is missing or the wrong size', () => {
		expect(verifyCredential(hybrid, { now }).valid).toBe(false);
		expect(
			verifyCredential(hybrid, { now, mldsa65PublicKey: mldsa65PublicKey.slice(1) }).valid,
		).toBe(false);
	});

	it('rejects a hybrid credential relabelled as Ed25519-only when the ML-DSA key is supplied', () => {
		const downgraded = hybridWith(ED);
		delete downgraded.proof.cryptosuite;
		// v1 behaviour is unchanged: without the key it is a valid Ed25519 VC.
		expect(verifyPure(downgraded)).toBe(true);
		expect(verifyHybrid(downgraded)).toBe(false);
	});

	it('rejects a pure ML-DSA credential when a hybrid is required', () => {
		expect(verifyCredential(pure, { now, mldsa65PublicKey }).valid).toBe(false);
	});
});

describe('ML-DSA-65 proofValue strictness', () => {
	it('accepts the canonical valid proof', () => {
		expect(verifyPure(pure)).toBe(true);
	});

	it.each([
		['trailing newline', `${PURE}\n`],
		['leading space', ` ${PURE}`],
		['padding', `${PURE}==`],
		['truncated', PURE.slice(0, -4)],
		['extended', `${PURE}AAAA`],
		['standard base64 alphabet', PURE.replace(/-/g, '+').replace(/_/g, '/')],
		['hybrid-shaped value', `${ED}~${PURE}`],
		['empty', ''],
	])('rejects %s without throwing', (_name, proofValue) => {
		expect(verifyPure(pureWith(proofValue))).toBe(false);
	});

	it('does not fall back to Ed25519 or verify under a different suite label', () => {
		const relabelled = pureWith(PURE);
		relabelled.proof.cryptosuite = 'hybrid-ed25519-mldsa65-jcs-2026';
		expect(verifyHybrid(relabelled)).toBe(false);
		delete relabelled.proof.cryptosuite;
		expect(verifyPure(relabelled)).toBe(false);
	});

	it('accepts a hedged (randomized) signature from a fresh key', () => {
		const { publicKey, secretKey } = ml_dsa65.keygen();
		const prefixed = new Uint8Array(2 + publicKey.length);
		prefixed.set(MLDSA65_MULTICODEC_PREFIX, 0);
		prefixed.set(publicKey, 2);
		const did = `did:key:z${base58btcEncode(prefixed)}`;
		const vc = vector('vc-mldsa65-valid-001');
		vc.issuer = { id: did, name: 'VibeTensor' };
		vc.proof.verificationMethod = `${did}#z${base58btcEncode(prefixed)}`;
		const { proof: _p, credentialStatus: _s, ...payload } = vc;
		const sig = ml_dsa65.sign(canonicalize(payload as never), secretKey);
		vc.proof.proofValue = Buffer.from(sig).toString('base64url');
		expect(verifyPure(vc)).toBe(true);
	});
});

describe('ML-DSA-65 did:key', () => {
	it('rejects an Ed25519 did:key and the Ed25519 decoder rejects an ML-DSA one', () => {
		const edDid = (hybrid.issuer as { id: string }).id;
		const pqDid = (pure.issuer as { id: string }).id;
		expect(() => mldsa65DidKeyToPublicKey(edDid)).toThrow(/multicodec/);
		expect(() => didKeyToPublicKey(pqDid)).toThrow(/multicodec/);
		expect(mldsa65DidKeyToPublicKey(pqDid)).toHaveLength(1952);
	});
});
