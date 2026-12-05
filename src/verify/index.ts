/**
 * Offline, cross-engine verification of Attestix artifacts.
 *
 * These functions verify Ed25519-signed W3C Verifiable Credentials /
 * Presentations and UCAN-style delegation chains produced by the Python
 * Attestix engine - entirely offline (no API call), in Node or the browser.
 * Canonicalization, did:key codec, and signed-field sets are byte-compatible
 * with the Python engine (see SPEC.md).
 */

export {
	canonicalize,
	canonicalizeToString,
	JcsUnsupportedValueError,
	type JsonValue,
} from './jcs.js';

export { base64urlDecode, base64urlDecodeStrict } from './base64url.js';

export {
	publicKeyToDidKey,
	didKeyToPublicKey,
	didFromVerificationMethod,
	base58btcEncode,
	base58btcDecode,
	ED25519_MULTICODEC_PREFIX,
} from './didkey.js';

export { verifyEd25519 } from './ed25519.js';

export {
	verifyMlDsa65,
	mldsa65DidKeyToPublicKey,
	MLDSA65_MULTICODEC_PREFIX,
	MLDSA65_PUBLIC_KEY_BYTES,
	MLDSA65_SIGNATURE_BYTES,
} from './mldsa.js';

export {
	verifyCredential,
	verifyPresentation,
	SUITE_MLDSA65,
	SUITE_HYBRID,
	type CredentialChecks,
	type VerifyCredentialResult,
	type VerifyCredentialOptions,
	type VerifyPresentationResult,
} from './credential.js';

export {
	verifyDelegationChain,
	decodeDelegationUnsafe,
	type DelegationClaims,
	type DelegationLinkResult,
	type VerifyDelegationResult,
	type VerifyDelegationOptions,
} from './delegation.js';
