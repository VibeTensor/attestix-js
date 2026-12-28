/**
 * Offline verification of Attestix UCAN-style delegation chains.
 *
 * Delegations are EdDSA-signed JWTs (see SPEC.md §7). A token is a compact JWS:
 *   base64url(header) "." base64url(payload) "." base64url(signature)
 * The signature is Ed25519 over the ASCII signing input
 * `b64url(header).b64url(payload)`, verified with the `iss` did:key's public
 * key. The proof chain lives in the `prf` claim (a list of parent JWT strings).
 *
 * This reproduces `DelegationService.verify_delegation` (recursive prf
 * verification + cycle detection + expiry) AND the capability-attenuation rule
 * that the Python engine enforces at creation time
 * (`create_delegation`): a child's `att` must be a subset of every parent's
 * `att`. An offline verifier re-checks attenuation because it cannot trust that
 * the creation-time guard ran.
 */

import { base64urlDecode } from './base64url.js';
import { didKeyToPublicKey } from './didkey.js';
import { verifyEd25519 } from './ed25519.js';

export interface DelegationClaims {
	iss: string;
	aud?: string;
	sub?: string;
	delegator?: string;
	iat?: number;
	nbf?: number;
	exp?: number;
	jti?: string;
	att: string[];
	prf: string[];
	typ?: string;
	[key: string]: unknown;
}

export interface DelegationLinkResult {
	jti?: string;
	issuer: string;
	delegator?: string;
	audience?: string;
	capabilities: string[];
	signatureValid: boolean;
	expired: boolean;
	notYetValid: boolean;
}

export interface VerifyDelegationResult {
	valid: boolean;
	reason?: string;
	/** Per-link results, leaf first (matching the order the chain is walked). */
	links: DelegationLinkResult[];
	/** The capabilities held by the leaf (effective granted set). */
	capabilities: string[];
}

/**
 * Seconds a not-before time (`nbf`, a credential's issuanceDate / validFrom) may
 * lie ahead of the verifier clock, so modest clock drift does not reject fresh
 * tokens. `exp` / `expirationDate` get no tolerance.
 */
export const CLOCK_TOLERANCE_SECONDS = 60;

export interface VerifyDelegationOptions {
	/**
	 * did:key(s) of the Attestix server(s) you trust, obtained out of band.
	 * Every link must be signed by one of them. Without it nothing is valid.
	 */
	trustedIssuers: string[];
	/** Override "now" in unix seconds. Defaults to current time. */
	now?: number;
	/**
	 * Clock skew tolerance in seconds for exp (default 0) and nbf (default
	 * CLOCK_TOLERANCE_SECONDS).
	 */
	clockToleranceSeconds?: number;
}

interface DecodedToken {
	claims: DelegationClaims;
	signingInput: Uint8Array;
	signature: Uint8Array;
}

function decodeJwt(token: string): DecodedToken {
	const parts = token.split('.');
	if (parts.length !== 3) {
		throw new Error('Malformed JWT (expected 3 dot-separated segments)');
	}
	const [h, p, s] = parts;
	const payloadJson = new TextDecoder().decode(base64urlDecode(p));
	const claims = JSON.parse(payloadJson) as DelegationClaims;
	if (!Array.isArray(claims.att)) claims.att = [];
	if (!Array.isArray(claims.prf)) claims.prf = [];
	// JWS signing input is the ASCII bytes of "header.payload" exactly as
	// transmitted (no re-encoding of header/payload).
	const signingInput = new TextEncoder().encode(`${h}.${p}`);
	const signature = base64urlDecode(s);
	return { claims, signingInput, signature };
}

/** The nesting that every Attestix SDK reads in a token. */
const MAX_DEPTH = 127;

/** Whether an object in this (already parsed) JSON text repeats a key. Throws when it nests too deeply. */
function hasRepeatedKey(json: string): boolean {
	const open: Set<string>[] = [];
	for (const [part, name] of json.matchAll(/("(?:[^"\\]|\\.)*")\s*:|"(?:[^"\\]|\\.)*"|[{}[\]]/g)) {
		if (part === '{' || part === '[') {
			if (open.push(new Set()) > MAX_DEPTH) throw new Error('nested too deeply');
		} else if (part === '}' || part === ']') open.pop();
		else if (name) {
			const keys = open[open.length - 1];
			const key = JSON.parse(name) as string;
			if (keys.has(key)) return true;
			keys.add(key);
		}
	}
	return false;
}

/** Throw unless the token is EdDSA and its known claims have the right types. */
function assertWellFormed(token: string): void {
	const [header, claims] = token.split('.').slice(0, 2).map((part) => {
		const json = new TextDecoder().decode(base64urlDecode(part));
		const value = JSON.parse(json) as Record<string, unknown> | null;
		if (typeof value !== 'object' || value === null || Array.isArray(value)) {
			throw new Error('not a JSON object');
		}
		if (hasRepeatedKey(json)) throw new Error('repeated key');
		return value;
	});
	if (header.alg !== 'EdDSA') throw new Error('alg is not EdDSA');
	for (const name of ['iss', 'aud', 'sub', 'delegator', 'jti']) {
		if (name in claims && typeof claims[name] !== 'string') {
			throw new Error(`${name} is not a string`);
		}
	}
	for (const name of ['exp', 'nbf', 'iat']) {
		if (name in claims && !Number.isFinite(claims[name])) {
			throw new Error(`${name} is not a number`);
		}
	}
	for (const name of ['att', 'prf']) {
		const value = claims[name];
		if (name in claims && !(Array.isArray(value) && value.every((v) => typeof v === 'string'))) {
			throw new Error(`${name} is not a list of strings`);
		}
	}
}

function isSubset(child: string[], parent: string[]): boolean {
	const parentSet = new Set(parent);
	return child.every((c) => parentSet.has(c));
}

/**
 * Verify a delegation token and its full proof chain.
 *
 * @param token Either a single leaf JWT string (its `prf` chain is walked
 *   internally) or an array of JWT strings ordered leaf..root, in which each
 *   token must be listed in the `prf` of the one before it.
 * @param options `trustedIssuers` is required.
 */
export function verifyDelegationChain(
	token: string | string[],
	options: VerifyDelegationOptions,
): VerifyDelegationResult {
	const now = options?.now ?? Math.floor(Date.now() / 1000);
	const tol = options?.clockToleranceSeconds;
	const links: DelegationLinkResult[] = [];

	const fail = (reason: string): VerifyDelegationResult => ({
		valid: false,
		reason,
		links,
		capabilities: [],
	});

	const trusted = options?.trustedIssuers;
	if (!Array.isArray(trusted) || trusted.length === 0) {
		return fail('trustedIssuers is required: a token cannot vouch for its own signer');
	}

	const tokens = Array.isArray(token) ? token : [token];
	if (tokens.length === 0) {
		return fail('Empty delegation chain');
	}
	// An explicit array must be the leaf's own proof chain, not merely a set of
	// tokens that each verify alone. The walk below then checks every link.
	for (let i = 0; i < tokens.length - 1; i++) {
		let proofs: string[];
		try {
			proofs = decodeJwt(tokens[i]).claims.prf;
		} catch (e) {
			return fail(`Malformed token in chain: ${(e as Error).message}`);
		}
		if (!proofs.includes(tokens[i + 1])) {
			return fail('Broken chain: a listed parent is not in the child proof chain');
		}
	}

	// Walk the leaf's prf chain recursively.
	const seen = new Set<string>();
	const result = verifyRecursive(tokens[0], now, tol, trusted, seen, links, null);
	if (!result.ok) {
		return fail(result.reason ?? 'Verification failed');
	}
	return { valid: true, links, capabilities: links[0]?.capabilities ?? [] };
}

interface RecursiveResult {
	ok: boolean;
	reason?: string;
	att?: string[];
}

function verifyRecursive(
	token: string,
	now: number,
	tol: number | undefined,
	trusted: string[],
	seen: Set<string>,
	links: DelegationLinkResult[],
	child: DelegationClaims | null,
): RecursiveResult {
	let decoded: DecodedToken;
	try {
		decoded = decodeJwt(token);
		assertWellFormed(token);
	} catch (e) {
		return { ok: false, reason: `Malformed token: ${(e as Error).message}` };
	}

	const link = verifySingle(decoded, now, tol);
	links.push(link);

	if (link.jti) {
		if (seen.has(link.jti)) {
			return { ok: false, reason: 'Cycle detected in delegation proof chain' };
		}
		seen.add(link.jti);
	}
	if (!trusted.includes(link.issuer)) {
		return { ok: false, reason: 'Token issuer is not trusted' };
	}
	if (!link.signatureValid) {
		return { ok: false, reason: 'Invalid token signature' };
	}
	if (link.expired) {
		return { ok: false, reason: 'Token has expired' };
	}
	if (link.notYetValid) {
		return { ok: false, reason: 'Token is not yet valid (nbf)' };
	}

	const att = decoded.claims.att;
	// Continuity: only the agent that received this grant may delegate it on.
	if (child !== null && (!child.delegator || child.delegator !== decoded.claims.aud)) {
		return {
			ok: false,
			reason: "Broken chain: delegator is not the parent's audience",
		};
	}
	// Attenuation: this link is the parent of `child`; child must be subset.
	if (child !== null && !isSubset(child.att, att)) {
		return {
			ok: false,
			reason: 'Capability escalation: child att is not a subset of parent att',
		};
	}

	// Recurse into every parent in prf.
	for (const parentToken of decoded.claims.prf) {
		if (typeof parentToken !== 'string' || !parentToken) {
			return { ok: false, reason: 'Malformed parent token in proof chain' };
		}
		const parentResult = verifyRecursive(
			parentToken,
			now,
			tol,
			trusted,
			seen,
			links,
			decoded.claims,
		);
		if (!parentResult.ok) {
			return {
				ok: false,
				reason: `Invalid parent in proof chain: ${parentResult.reason}`,
			};
		}
	}

	return { ok: true, att };
}

function verifySingle(
	decoded: DecodedToken,
	now: number,
	tol: number | undefined,
): DelegationLinkResult {
	const c = decoded.claims;
	let signatureValid = false;
	try {
		const pub = didKeyToPublicKey(c.iss);
		signatureValid = verifyEd25519(
			decoded.signature,
			decoded.signingInput,
			pub,
		);
	} catch {
		signatureValid = false;
	}

	const expired = typeof c.exp === 'number' ? c.exp + (tol ?? 0) < now : false;
	const notYetValid = typeof c.nbf === 'number' ? c.nbf - (tol ?? CLOCK_TOLERANCE_SECONDS) > now : false;

	const link: DelegationLinkResult = {
		issuer: c.iss,
		capabilities: c.att,
		signatureValid,
		expired,
		notYetValid,
	};
	if (c.jti !== undefined) link.jti = c.jti;
	if (c.delegator !== undefined) link.delegator = c.delegator;
	if (c.aud !== undefined) link.audience = c.aud;
	return link;
}

/** Decode a delegation JWT's claims WITHOUT verifying the signature. */
export function decodeDelegationUnsafe(token: string): DelegationClaims {
	return decodeJwt(token).claims;
}
