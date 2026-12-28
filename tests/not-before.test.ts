import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { verifyCredential, verifyPresentation } from '../src/verify/credential.js';
import { decodeDelegationUnsafe, verifyDelegationChain } from '../src/verify/delegation.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const vectors: { id: string; input: Record<string, unknown> }[] = JSON.parse(
	readFileSync(join(__dirname, 'vectors', 'conformance', 'vectors.json'), 'utf-8'),
).vectors;
const vector = (id: string) => structuredClone(vectors.find((v) => v.id === id)!.input);

// vc-valid-001 and the vp-python-* credentials are issued at T; the delegation
// vector tokens have nbf = T.
const T = Date.parse('2026-01-01T00:00:00Z');
const iso = (ms: number) => new Date(ms).toISOString();

describe('credential not-before (issuanceDate / validFrom), 60 s tolerance', () => {
	it('accepts a credential issued 30 s ahead of the verifier clock', () => {
		const r = verifyCredential(vector('vc-valid-001'), { now: T - 30_000 });
		expect(r.checks.not_before).toBe(true);
		expect(r.valid).toBe(true);
	});

	it('rejects a credential issued 120 s ahead of the verifier clock', () => {
		const r = verifyCredential(vector('vc-valid-001'), { now: T - 120_000 });
		expect(r.checks.not_before).toBe(false);
		expect(r.valid).toBe(false);
		expect(r.reason).toBe('Credential is not yet valid (issuanceDate)');
	});

	it('checks validFrom too (30 s ahead accepted, 120 s ahead rejected)', () => {
		// Adding validFrom breaks the signature; only the time check is asserted.
		const vc = vector('vc-valid-001');
		vc.validFrom = iso(T + 30_000);
		expect(verifyCredential(vc, { now: T }).checks.not_before).toBe(true);
		vc.validFrom = iso(T + 120_000);
		expect(verifyCredential(vc, { now: T }).checks.not_before).toBe(false);
	});

	it('rejects a presentation whose embedded credential is not yet valid', () => {
		const input = vector('vp-python-valid-001');
		const opts = { trustedSigners: input.trusted_signers as string[] };
		expect(verifyPresentation(input.presentation, { ...opts, now: T - 30_000 }).valid).toBe(true);
		const r = verifyPresentation(input.presentation, { ...opts, now: T - 120_000 });
		expect(r.valid).toBe(false);
		expect(r.credentialResults[0].checks.not_before).toBe(false);
	});
});

describe('delegation nbf, 60 s default tolerance', () => {
	const input = vector('ucan-chain-valid-001');
	const chain = [input.token as string, input.parent_token as string];
	const trustedIssuers = [decodeDelegationUnsafe(chain[0]).iss];
	const nbf = T / 1000;

	it('accepts a token whose nbf is 30 s ahead', () => {
		expect(verifyDelegationChain(chain, { trustedIssuers, now: nbf - 30 }).valid).toBe(true);
	});

	it('rejects a token whose nbf is 120 s ahead', () => {
		const r = verifyDelegationChain(chain, { trustedIssuers, now: nbf - 120 });
		expect(r.valid).toBe(false);
		expect(r.reason).toBe('Token is not yet valid (nbf)');
	});
});
