/**
 * Offline verification of Attestix W3C Verifiable Credentials and Verifiable
 * Presentations. Reproduces the Python engine's signing rules (see SPEC.md
 * section 5/section 6): the signature covers the credential object with `proof` and
 * `credentialStatus` removed, canonicalized via the JCS rules, verified with
 * the issuer's did:key Ed25519 public key.
 */

import { canonicalize, type JsonValue } from './jcs.js';
import { base64urlDecode } from './base64url.js';
import { didKeyToPublicKey, didFromVerificationMethod } from './didkey.js';
import { verifyEd25519 } from './ed25519.js';
import { CLOCK_TOLERANCE_SECONDS } from './delegation.js';

/** Per-check booleans mirroring the Python verifier's `checks` object. */
export interface CredentialChecks {
	structure_valid: boolean;
	signature_valid: boolean;
	not_expired: boolean;
	/**
	 * issuanceDate and validFrom, where present, are no more than
	 * CLOCK_TOLERANCE_SECONDS after "now".
	 */
	not_before: boolean;
	/** Revocation cannot be confirmed offline; true unless embedded status says revoked. */
	not_revoked: boolean;
}

export interface VerifyCredentialResult {
	valid: boolean;
	reason?: string;
	checks: CredentialChecks;
	issuer?: string;
	subject?: string;
	type?: string[];
}

export interface VerifyCredentialOptions {
	/** Override "now" for expiry checks (ms epoch). Defaults to Date.now(). */
	now?: number;
	/** If false, skip the expirationDate check. Default true. */
	checkExpiry?: boolean;
	/**
	 * Presentations only: the DIDs allowed to sign a presentation. The Python
	 * service signs with its server did:key and sets `holder` to the agent id,
	 * so pass that server DID here to accept its presentations. When set, the
	 * signer must be one of these DIDs (list the holder too to also accept
	 * holder self-signatures), and a signer other than the holder may present
	 * only credentials whose subject is the holder. Default: unset, and only the
	 * holder's own did:key can sign.
	 */
	trustedSigners?: string[];
}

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
 * Verify a single VC's Ed25519 proof, structure, expiry, and embedded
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
		not_before: false,
		not_revoked: true,
	};

	if (!isObject(credential)) {
		return { valid: false, reason: 'Credential is not an object', checks };
	}

	const type = credential.type;
	const types = Array.isArray(type) ? (type as string[]) : [];
	if (!types.includes('VerifiableCredential')) {
		return { valid: false, reason: 'Not a VerifiableCredential', checks };
	}
	checks.structure_valid = true;

	// Embedded revocation status (offline can only read what's present).
	const status = credential.credentialStatus;
	if (isObject(status) && status.revoked === true) {
		checks.not_revoked = false;
	}

	const now = options.now ?? Date.now();

	// Expiry.
	const checkExpiry = options.checkExpiry !== false;
	const expStr = credential.expirationDate;
	if (checkExpiry && Object.prototype.hasOwnProperty.call(credential, 'expirationDate')) {
		const exp = typeof expStr === 'string' ? Date.parse(expStr) : NaN;
		checks.not_expired = Number.isFinite(exp) && Number.isFinite(now) && now < exp;
	} else {
		checks.not_expired = true;
	}

	// Not before: the same rule as a delegation nbf. A missing date passes; a
	// present one that does not parse fails, like expirationDate.
	let notBeforeField: string | undefined;
	for (const field of ['issuanceDate', 'validFrom']) {
		if (!Object.prototype.hasOwnProperty.call(credential, field)) continue;
		const raw = credential[field];
		const t = typeof raw === 'string' ? Date.parse(raw) : NaN;
		if (!(Number.isFinite(t) && Number.isFinite(now) && t <= now + CLOCK_TOLERANCE_SECONDS * 1000)) {
			notBeforeField = field;
			break;
		}
	}
	checks.not_before = notBeforeField === undefined;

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
			const sig = base64urlDecode(proof.proofValue);
			const pub = didKeyToPublicKey(issuerDid);
			checks.signature_valid = verifyEd25519(sig, message, pub);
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
		checks.not_before &&
		checks.not_revoked;

	const result: VerifyCredentialResult = {
		valid,
		checks,
		type: types,
	};
	if (issuer !== undefined) result.issuer = issuer;
	if (subjectId !== undefined) result.subject = subjectId;
	if (!valid) {
		result.reason = !checks.signature_valid
			? 'Invalid signature'
			: !checks.not_expired
				? 'Credential expired'
				: !checks.not_before
					? `Credential is not yet valid (${notBeforeField})`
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
	let signer: string | undefined;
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
			// Without trustedSigners the holder signs for itself; with it, only a
			// listed signer may sign. The unsigned verificationMethod alone never
			// picks a key.
			signer = vm ? didFromVerificationMethod(vm) : holder;
			const trusted = options.trustedSigners;
			if (!holder || (Array.isArray(trusted) ? !trusted.includes(signer!) : signer !== holder)) {
				throw new Error('Verification method does not match holder');
			}
			const payload = stripFields(presentation, ['proof']);
			const message = canonicalize(payload);
			const sig = base64urlDecode(proof.proofValue);
			const pub = didKeyToPublicKey(signer!);
			vpSignatureValid = verifyEd25519(sig, message, pub);
		} catch {
			vpSignatureValid = false;
		}
	}

	const creds = Array.isArray(presentation.verifiableCredential)
		? presentation.verifiableCredential
		: [];
	const credentialResults = creds.map((c) => verifyCredential(c, options));

	// Nothing to check is not a pass.
	const credsValid = creds.length > 0 && credentialResults.every((r) => r.valid);
	// A signer acting for the holder may only present the holder's credentials.
	const subjectsMatch =
		signer === holder || credentialResults.every((r) => r.subject === holder);
	const valid = vpSignatureValid && credsValid && subjectsMatch;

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
			: creds.length === 0
				? 'Presentation contains no credentials'
				: !credsValid
					? 'One or more embedded credentials failed verification'
					: 'Credential subject does not match holder';
	}
	return result;
}
