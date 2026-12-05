/**
 * Offline verification of Attestix W3C Verifiable Credentials and Verifiable
 * Presentations. Reproduces the Python engine's signing rules (see SPEC.md
 * section 5/section 6): the signature covers the credential object with `proof` and
 * `credentialStatus` removed, canonicalized via the JCS rules, verified with
 * the issuer's did:key Ed25519 public key. Proofs whose `cryptosuite` is
 * `mldsa65-jcs-2026` or `hybrid-ed25519-mldsa65-jcs-2026` are verified per
 * attestix spec/verify/v1.1 instead.
 */

import { canonicalize, type JsonValue } from './jcs.js';
import { base64urlDecode, base64urlDecodeStrict } from './base64url.js';
import { didKeyToPublicKey, didFromVerificationMethod } from './didkey.js';
import { verifyEd25519 } from './ed25519.js';
import {
	mldsa65DidKeyToPublicKey,
	verifyMlDsa65,
	MLDSA65_SIGNATURE_BYTES,
} from './mldsa.js';

/** Per-check booleans mirroring the Python verifier's `checks` object. */
export interface CredentialChecks {
	structure_valid: boolean;
	signature_valid: boolean;
	/** expirationDate and validUntil, when present, are after `now`. */
	not_expired: boolean;
	/** issuanceDate and validFrom, when present, are at or before `now`. */
	validity_started: boolean;
	/**
	 * False if the embedded (unsigned) status says revoked or `isRevoked` says
	 * revoked or fails. True does NOT establish non-revocation unless
	 * `revocationChecked` is also true.
	 */
	not_revoked: boolean;
}

export interface VerifyCredentialResult {
	valid: boolean;
	reason?: string;
	checks: CredentialChecks;
	/** True only if `options.isRevoked` was consulted for this credential's id. */
	revocationChecked: boolean;
	issuer?: string;
	subject?: string;
	type?: string[];
}

export interface VerifyCredentialOptions {
	/** Override "now" for expiry checks (ms epoch). Defaults to Date.now(). */
	now?: number;
	/** If false, skip the expirationDate and validUntil checks. Default true. */
	checkExpiry?: boolean;
	/**
	 * Authoritative revocation source, called with the signed credential `id`;
	 * return true if revoked. `credentialStatus` is outside the signed bytes, so
	 * without this an attacker can simply delete an embedded revoked flag. A
	 * throw, a non-boolean return (including a Promise) or a missing `id` fails
	 * closed.
	 */
	isRevoked?: (credentialId: string) => boolean;
	/**
	 * Raw 1952-byte ML-DSA-65 public key for `hybrid-ed25519-mldsa65-jcs-2026`
	 * proofs. Attestix has no hybrid key-binding format yet, so the caller must
	 * obtain this key from a trusted source. When set, ONLY hybrid proofs are
	 * accepted, so a hybrid credential cannot be downgraded to Ed25519 alone.
	 */
	mldsa65PublicKey?: Uint8Array;
}

/** Cryptosuite for pure FIPS 204 ML-DSA-65 proofs (issuer is an ML-DSA did:key). */
export const SUITE_MLDSA65 = 'mldsa65-jcs-2026';
/** Cryptosuite for Ed25519 + ML-DSA-65 proofs: `<ed25519>~<mldsa65>`. */
export const SUITE_HYBRID = 'hybrid-ed25519-mldsa65-jcs-2026';

type JsonObject = { [key: string]: JsonValue };

/** Fields excluded from the credential signature (Python MUTABLE_FIELDS). */
const VC_MUTABLE_FIELDS = ['proof', 'credentialStatus'];

function isObject(v: unknown): v is JsonObject {
	return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function stripFields(obj: JsonObject, fields: string[]): JsonObject {
	const out: JsonObject = {};
	for (const k of Object.keys(obj)) {
		if (!fields.includes(k)) out[k] = obj[k];
	}
	return out;
}

/**
 * True if any string or object key would change under the canonicalizer's NFC
 * normalization. Such a credential's signed bytes differ from what a consumer
 * reads, and two distinct keys can only collapse into one if one is not NFC.
 */
function hasUnnormalizedText(value: JsonValue): boolean {
	if (typeof value === 'string') return value !== value.normalize('NFC');
	if (Array.isArray(value)) return value.some(hasUnnormalizedText);
	if (isObject(value)) {
		return Object.keys(value).some(
			(k) => k !== k.normalize('NFC') || hasUnnormalizedText(value[k]),
		);
	}
	return false;
}

/** Parse a signed date field; absent is undefined, anything unparseable is NaN. */
function dateField(obj: JsonObject, key: string): number | undefined {
	if (!Object.prototype.hasOwnProperty.call(obj, key)) return undefined;
	const v = obj[key];
	return typeof v === 'string' ? Date.parse(v) : NaN;
}

/**
 * Check `proofValue` over `message` for the proof's cryptosuite. A missing or
 * unrecognised cryptosuite takes the v1 Ed25519 path unchanged. May throw on
 * malformed DIDs; the caller treats a throw as an invalid signature.
 */
function verifyProofValue(
	suite: JsonValue | undefined,
	proofValue: string,
	message: Uint8Array,
	issuerDid: string,
	mldsa65PublicKey: Uint8Array | undefined,
): boolean {
	if (suite === SUITE_HYBRID) {
		if (!mldsa65PublicKey) return false;
		const halves = proofValue.split('~');
		if (halves.length !== 2) return false;
		const edSig = base64urlDecodeStrict(halves[0], 64, true);
		const pqSig = base64urlDecodeStrict(halves[1], MLDSA65_SIGNATURE_BYTES, false);
		if (!edSig || !pqSig) return false;
		// Both halves sign the same bytes; never accept one alone (anti-stripping).
		return (
			verifyEd25519(edSig, message, didKeyToPublicKey(issuerDid)) &&
			verifyMlDsa65(pqSig, message, mldsa65PublicKey)
		);
	}
	// A caller that supplies the ML-DSA key expects a hybrid proof. The proof
	// object is unsigned, so without this an attacker could relabel a hybrid
	// credential as plain Ed25519 and drop the post-quantum half.
	if (mldsa65PublicKey) return false;
	if (suite === SUITE_MLDSA65) {
		const sig = base64urlDecodeStrict(proofValue, MLDSA65_SIGNATURE_BYTES, false);
		return sig !== null && verifyMlDsa65(sig, message, mldsa65DidKeyToPublicKey(issuerDid));
	}
	return verifyEd25519(base64urlDecode(proofValue), message, didKeyToPublicKey(issuerDid));
}

/**
 * Verify a single VC's proof (Ed25519, ML-DSA-65 or hybrid), structure, expiry, and embedded
 * revocation status - without contacting the Attestix API.
 */
export function verifyCredential(
	credential: unknown,
	options: VerifyCredentialOptions = {},
): VerifyCredentialResult {
	const checks: CredentialChecks = {
		structure_valid: false,
		signature_valid: false,
		not_expired: false,
		validity_started: false,
		not_revoked: true,
	};
	const fail = (reason: string): VerifyCredentialResult => ({
		valid: false,
		reason,
		checks,
		revocationChecked: false,
	});

	if (!isObject(credential)) {
		return fail('Credential is not an object');
	}

	const type = credential.type;
	const types = Array.isArray(type) ? (type as string[]) : [];
	if (!types.includes('VerifiableCredential')) {
		return fail('Not a VerifiableCredential');
	}
	try {
		if (hasUnnormalizedText(stripFields(credential, VC_MUTABLE_FIELDS))) {
			return fail('Credential contains text that is not NFC-normalized');
		}
	} catch {
		return fail('Credential is too deeply nested');
	}
	const expiration = dateField(credential, 'expirationDate');
	const validUntil = dateField(credential, 'validUntil');
	// NaN !== NaN, so two unparseable values also count as a conflict.
	if (expiration !== undefined && validUntil !== undefined && expiration !== validUntil) {
		return fail('expirationDate and validUntil disagree');
	}
	checks.structure_valid = true;

	// Revocation. The embedded status is unsigned: it may only make the result
	// stricter. Only `isRevoked` can establish that a credential is not revoked.
	const status = credential.credentialStatus;
	if (isObject(status) && status.revoked === true) {
		checks.not_revoked = false;
	}
	let revocationChecked = false;
	let revocationError = false;
	if (options.isRevoked) {
		try {
			const id = credential.id;
			if (typeof id !== 'string' || !id) throw new Error('Credential has no id');
			const revoked: unknown = options.isRevoked(id);
			if (typeof revoked !== 'boolean') throw new Error('isRevoked must return a boolean');
			if (revoked) checks.not_revoked = false;
			revocationChecked = true;
		} catch {
			checks.not_revoked = false;
			revocationError = true;
		}
	}

	// Validity window. Present but unparseable dates fail closed.
	const now = options.now ?? Date.now();
	const ends = options.checkExpiry !== false ? [expiration, validUntil] : [];
	checks.not_expired = ends.every(
		(t) => t === undefined || (Number.isFinite(t) && Number.isFinite(now) && now < t),
	);
	checks.validity_started = [dateField(credential, 'issuanceDate'), dateField(credential, 'validFrom')]
		.every((t) => t === undefined || (Number.isFinite(t) && Number.isFinite(now) && t <= now));

	// Signature.
	const proof = credential.proof;
	let issuer: string | undefined;
	if (isObject(proof) && typeof proof.proofValue === 'string') {
		const vm =
			typeof proof.verificationMethod === 'string'
				? proof.verificationMethod
				: '';
		const issuerDid = typeof credential.issuer === 'string'
			? credential.issuer
			: isObject(credential.issuer) && typeof credential.issuer.id === 'string'
				? credential.issuer.id
				: '';
		issuer = issuerDid;
		try {
			if (Object.prototype.hasOwnProperty.call(proof, 'verificationMethod') && !vm) {
				throw new Error('Invalid verification method');
			}
			// The unsigned proof metadata cannot replace the claimed issuer's key.
			if (vm && didFromVerificationMethod(vm) !== issuerDid) {
				throw new Error('Verification method does not match issuer');
			}
			const payload = stripFields(credential, VC_MUTABLE_FIELDS);
			const message = canonicalize(payload);
			checks.signature_valid = verifyProofValue(
				proof.cryptosuite,
				proof.proofValue,
				message,
				issuerDid,
				options.mldsa65PublicKey,
			);
		} catch {
			checks.signature_valid = false;
		}
	}

	const subjectId =
		isObject(credential.credentialSubject) &&
		typeof (credential.credentialSubject as JsonObject).id === 'string'
			? ((credential.credentialSubject as JsonObject).id as string)
			: undefined;

	const valid =
		checks.structure_valid &&
		checks.signature_valid &&
		checks.not_expired &&
		checks.validity_started &&
		checks.not_revoked;

	const result: VerifyCredentialResult = {
		valid,
		checks,
		revocationChecked,
		type: types,
	};
	if (issuer !== undefined) result.issuer = issuer;
	if (subjectId !== undefined) result.subject = subjectId;
	if (!valid) {
		result.reason = !checks.signature_valid
			? 'Invalid signature'
			: !checks.not_expired
				? 'Credential expired'
				: !checks.validity_started
					? 'Credential not yet valid'
					: revocationError
						? 'Revocation status could not be checked'
						: !checks.not_revoked
							? 'Credential revoked'
							: 'Verification failed';
	}
	return result;
}

export interface VerifyPresentationResult {
	valid: boolean;
	reason?: string;
	holder?: string;
	vpSignatureValid: boolean;
	credentialCount: number;
	credentialResults: VerifyCredentialResult[];
}

/**
 * Verify a Verifiable Presentation: the holder's proof (signed payload is the
 * VP minus `proof` only) plus every embedded credential.
 */
export function verifyPresentation(
	presentation: unknown,
	options: VerifyCredentialOptions = {},
): VerifyPresentationResult {
	const empty: VerifyPresentationResult = {
		valid: false,
		vpSignatureValid: false,
		credentialCount: 0,
		credentialResults: [],
	};

	if (!isObject(presentation)) {
		return { ...empty, reason: 'Presentation is not an object' };
	}
	const types = Array.isArray(presentation.type)
		? (presentation.type as string[])
		: [];
	if (!types.includes('VerifiablePresentation')) {
		return { ...empty, reason: 'Not a VerifiablePresentation' };
	}

	const holder =
		typeof presentation.holder === 'string'
			? presentation.holder
			: undefined;

	// VP proof: signed payload excludes only `proof`.
	let vpSignatureValid = false;
	const proof = presentation.proof;
	if (isObject(proof) && typeof proof.proofValue === 'string') {
		const vm =
			typeof proof.verificationMethod === 'string'
				? proof.verificationMethod
				: '';
		try {
			if (Object.prototype.hasOwnProperty.call(proof, 'verificationMethod') && !vm) {
				throw new Error('Invalid verification method');
			}
			if (!holder || (vm && didFromVerificationMethod(vm) !== holder)) {
				throw new Error('Verification method does not match holder');
			}
			const payload = stripFields(presentation, ['proof']);
			if (hasUnnormalizedText(payload)) {
				throw new Error('Presentation contains text that is not NFC-normalized');
			}
			const message = canonicalize(payload);
			const sig = base64urlDecode(proof.proofValue);
			const pub = didKeyToPublicKey(holder);
			vpSignatureValid = verifyEd25519(sig, message, pub);
		} catch {
			vpSignatureValid = false;
		}
	}

	const creds = Array.isArray(presentation.verifiableCredential)
		? presentation.verifiableCredential
		: [];
	const credentialResults = creds.map((c) => verifyCredential(c, options));

	const credsValid = credentialResults.every((r) => r.valid);
	const valid = vpSignatureValid && credsValid;

	const result: VerifyPresentationResult = {
		valid,
		vpSignatureValid,
		credentialCount: creds.length,
		credentialResults,
	};
	if (holder !== undefined) result.holder = holder;
	if (!valid) {
		result.reason = !vpSignatureValid
			? 'Invalid presentation signature'
			: 'One or more embedded credentials failed verification';
	}
	return result;
}
