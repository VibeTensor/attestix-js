import { generateKeyPairSync, sign } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { verifyCredential, verifyPresentation } from '../src/verify/credential.js';
import { publicKeyToDidKey } from '../src/verify/didkey.js';
import { canonicalize, type JsonValue } from '../src/verify/jcs.js';

/**
 * Revocation, validity-window and canonicalization-differential boundaries.
 * Every credential here carries a genuinely valid Ed25519 signature, so a
 * rejection proves the policy check (not the signature) did the work.
 */
const NOW = Date.parse('2026-06-01T00:00:00Z');
const ID = 'urn:uuid:c3c3c3c3-0000-4000-8000-000000000003';

function keyPair() {
	const key = generateKeyPairSync('ed25519');
	const did = publicKeyToDidKey(key.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32));
	const proof = (payload: Record<string, JsonValue>) => ({
		verificationMethod: `${did}#${did.slice(8)}`,
		proofValue: sign(null, canonicalize(payload), key.privateKey).toString('base64url'),
	});
	return { did, proof };
}

function signedVc(fields: Record<string, JsonValue> = {}, status?: Record<string, JsonValue>) {
	const { did, proof } = keyPair();
	const payload: Record<string, JsonValue> = {
		id: ID,
		type: ['VerifiableCredential'],
		issuer: { id: did },
		issuanceDate: '2026-01-01T00:00:00Z',
		credentialSubject: { id: 'synthetic' },
		...fields,
	};
	const vc: Record<string, unknown> = { ...payload, proof: proof(payload) };
	if (status) vc.credentialStatus = status;
	return vc;
}

describe('revocation is authoritative only via isRevoked', () => {
	const revokedIds = new Set([ID]);
	const isRevoked = (id: string) => revokedIds.has(id);

	it('reports that revocation was not checked when no source is given', () => {
		const r = verifyCredential(signedVc(), { now: NOW });
		expect(r.valid).toBe(true);
		expect(r.revocationChecked).toBe(false);
	});

	it('catches a revoked credential whose unsigned revoked flag was deleted', () => {
		const vc = signedVc({}, { revoked: true });
		expect(verifyCredential(vc, { now: NOW }).valid).toBe(false);
		delete vc.credentialStatus;
		// The signature still verifies: the flag was never signed.
		expect(verifyCredential(vc, { now: NOW }).valid).toBe(true);
		const r = verifyCredential(vc, { now: NOW, isRevoked });
		expect(r.valid).toBe(false);
		expect(r.checks.not_revoked).toBe(false);
		expect(r.revocationChecked).toBe(true);
		expect(r.reason).toBe('Credential revoked');
	});

	it('passes the signed credential id and accepts a not-revoked answer', () => {
		const seen: string[] = [];
		const r = verifyCredential(signedVc(), { now: NOW, isRevoked: (id) => (seen.push(id), false) });
		expect(seen).toEqual([ID]);
		expect(r.valid).toBe(true);
		expect(r.revocationChecked).toBe(true);
	});

	it('lets the embedded flag only make the result stricter', () => {
		const r = verifyCredential(signedVc({}, { revoked: true }), { now: NOW, isRevoked: () => false });
		expect(r.valid).toBe(false);
		expect(r.checks.not_revoked).toBe(false);
	});

	it.each([
		['throws', () => { throw new Error('status list offline'); }],
		['returns a Promise', async () => false],
		['returns a non-boolean', () => 'no'],
	])('fails closed when isRevoked %s', (_name, cb) => {
		const r = verifyCredential(signedVc(), { now: NOW, isRevoked: cb as never });
		expect(r.valid).toBe(false);
		expect(r.revocationChecked).toBe(false);
		expect(r.reason).toBe('Revocation status could not be checked');
	});

	it('fails closed when the credential has no id to look up', () => {
		const r = verifyCredential(signedVc({ id: null }), { now: NOW, isRevoked: () => false });
		expect(r.valid).toBe(false);
		expect(r.revocationChecked).toBe(false);
	});
});

describe('validity window', () => {
	it.each([
		['issuanceDate in the future', { issuanceDate: '2026-06-01T00:00:01Z' }, false],
		['validFrom in the future', { validFrom: '2026-07-01T00:00:00Z' }, false],
		['validFrom equal to now', { validFrom: '2026-06-01T00:00:00Z' }, true],
		['unparseable issuanceDate', { issuanceDate: 'yesterday' }, false],
		['non-string validFrom', { validFrom: 20260101 }, false],
	])('%s', (_name, fields, ok) => {
		const r = verifyCredential(signedVc(fields), { now: NOW });
		expect(r.checks.validity_started).toBe(ok);
		expect(r.valid).toBe(ok);
		if (!ok) expect(r.reason).toBe('Credential not yet valid');
	});

	it.each([
		['validUntil in the past', { validUntil: '2026-05-31T23:59:59Z' }, false],
		['validUntil equal to now', { validUntil: '2026-06-01T00:00:00Z' }, false],
		['validUntil in the future', { validUntil: '2027-01-01T00:00:00Z' }, true],
		['unparseable validUntil', { validUntil: 'never' }, false],
	])('%s', (_name, fields, ok) => {
		const r = verifyCredential(signedVc(fields), { now: NOW });
		expect(r.checks.not_expired).toBe(ok);
		expect(r.valid).toBe(ok);
	});

	it('rejects expirationDate and validUntil that disagree', () => {
		const r = verifyCredential(
			signedVc({ expirationDate: '2027-01-01T00:00:00Z', validUntil: '2030-01-01T00:00:00Z' }),
			{ now: NOW },
		);
		expect(r.valid).toBe(false);
		expect(r.checks.structure_valid).toBe(false);
		expect(r.reason).toBe('expirationDate and validUntil disagree');
	});

	it('accepts expirationDate and validUntil naming the same instant', () => {
		const vc = signedVc({ expirationDate: '2027-01-01T00:00:00Z', validUntil: '2027-01-01T00:00:00+00:00' });
		expect(verifyCredential(vc, { now: NOW }).valid).toBe(true);
	});

	it('checkExpiry: false skips the end of the window but never the start', () => {
		expect(verifyCredential(signedVc({ validUntil: '2020-01-01T00:00:00Z' }), { now: NOW, checkExpiry: false }).valid).toBe(true);
		expect(verifyCredential(signedVc({ validFrom: '2030-01-01T00:00:00Z' }), { now: NOW, checkExpiry: false }).valid).toBe(false);
	});
});

describe('canonicalization differential (NFC)', () => {
	it('accepts already-NFC non-ASCII text', () => {
		expect(verifyCredential(signedVc({ name: 'Caf\u00e9 \u65e5\u672c' }), { now: NOW }).valid).toBe(true);
	});

	it.each([
		['a decomposed string value', { name: 'Cafe\u0301' }],
		['a decomposed object key', { credentialSubject: { id: 'synthetic', 'nai\u0308ve': true } }],
	])('rejects %s even though the signature is valid', (_name, fields) => {
		const r = verifyCredential(signedVc(fields as Record<string, JsonValue>), { now: NOW });
		expect(r.valid).toBe(false);
		expect(r.checks.structure_valid).toBe(false);
	});

	it('rejects keys that collapse under NFC without throwing', () => {
		// Unsignable by construction (canonicalize refuses it), so reuse a real proof.
		const vc = signedVc();
		vc.credentialSubject = { id: 'synthetic', '\u00e9': 1, 'e\u0301': 2 };
		const r = verifyCredential(vc, { now: NOW });
		expect(r.valid).toBe(false);
		expect(r.checks.structure_valid).toBe(false);
	});

	it('rejects a presentation whose signed payload is not NFC', () => {
		const { did, proof } = keyPair();
		const payload: Record<string, JsonValue> = {
			type: ['VerifiablePresentation'],
			holder: did,
			note: 'cafe\u0301',
			verifiableCredential: [],
		};
		const vp = { ...payload, proof: proof(payload) };
		expect(verifyPresentation(vp).vpSignatureValid).toBe(false);
	});

	it('does not throw on pathologically deep input', () => {
		let deep: JsonValue = 'x';
		for (let i = 0; i < 100000; i++) deep = [deep];
		const r = verifyCredential({ type: ['VerifiableCredential'], deep }, { now: NOW });
		expect(r.valid).toBe(false);
	});
});
