import { describe, expect, it } from 'vitest';
import { generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { publicKeyToDidKey, verifyDelegationChain, verifyPresentation, canonicalize } from '../src/verify/index.js';

const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');

function signer(): { key: KeyObject; did: string } {
	const { privateKey, publicKey } = generateKeyPairSync('ed25519');
	const raw = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
	return { key: privateKey, did: publicKeyToDidKey(new Uint8Array(raw)) };
}

function mint(by: ReturnType<typeof signer>, claims: object): string {
	const input = `${enc({ alg: 'EdDSA', typ: 'JWT' })}.${enc({ iss: by.did, exp: 4e9, ...claims })}`;
	return `${input}.${sign(null, Buffer.from(input), by.key).toString('base64url')}`;
}

const server = signer();
const stranger = signer();
const root = mint(server, { jti: 'root', delegator: 'alice', aud: 'bob', att: ['read', 'write'], prf: [] });
const good = mint(server, { jti: 'good', delegator: 'bob', aud: 'carol', att: ['read'], prf: [root] });
const verify = (token: string | string[]) => verifyDelegationChain(token, { trustedIssuers: [server.did] });

describe('delegation chain trust', () => {
	it('accepts a chain from the trusted issuer', () => {
		expect(verify(good).valid).toBe(true);
		expect(verify([good, root]).valid).toBe(true);
	});

	it.each([undefined, {}, { trustedIssuers: [] }])('is never valid without trusted issuers: %j', (options) => {
		// Untyped callers can still omit it.
		expect(verifyDelegationChain(good, options as never).valid).toBe(false);
	});

	it.each([
		['a self-signed root', mint(stranger, { jti: 'a', delegator: 'x', aud: 'y', att: ['*'], prf: [] })],
		['a child signed by a stranger over a genuine parent', mint(stranger, { jti: 'b', delegator: 'bob', aud: 'y', att: ['read'], prf: [root] })],
		['a delegator that is not the parent audience', mint(server, { jti: 'c', delegator: 'mallory', aud: 'y', att: ['read'], prf: [root] })],
		['a missing delegator', mint(server, { jti: 'd', aud: 'y', att: ['read'], prf: [root] })],
	])('rejects %s', (_name, token) => {
		expect(verify(token).valid).toBe(false);
	});

	it('rejects an array whose parent is not in the child proof chain', () => {
		const unlinked = mint(server, { jti: 'e', delegator: 'bob', aud: 'y', att: ['read'], prf: [] });
		expect(verify([unlinked, root]).valid).toBe(false);
	});
});

describe('chain vectors shared with the other SDKs', () => {
	const doc = JSON.parse(readFileSync(new URL('./vectors/chain-links.json', import.meta.url), 'utf-8'));
	const options = { trustedIssuers: [doc.issuer], now: doc.now };

	it.each(doc.cases)('$name', ({ chain, reason }) => {
		const result = verifyDelegationChain([...chain].reverse(), options);
		expect(result.valid).toBe(reason === null);
		if (reason) expect(result.reason).toContain(reason);
	});

	it.each(doc.malformed)('$name', ({ chain, valid }) => {
		expect(verifyDelegationChain(chain.at(-1), options).valid).toBe(valid);
		expect(verifyDelegationChain([...chain].reverse(), options).valid).toBe(valid);
	});
});

it('does not accept a presentation that contains no credentials', () => {
	const vp = { type: ['VerifiablePresentation'], holder: server.did, verifiableCredential: [] };
	const proofValue = sign(null, canonicalize(vp), server.key).toString('base64url');
	const result = verifyPresentation({ ...vp, proof: { proofValue } });
	expect(result.vpSignatureValid).toBe(true);
	expect(result.valid).toBe(false);
});
