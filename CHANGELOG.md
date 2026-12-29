# Changelog

All notable changes to the `attestix` npm package are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.2] - RELEASE_DATE

### Security

- Ed25519 verification now follows the strict policy shared by all Attestix SDKs, and `didKeyToPublicKey` refuses small-order and non-canonical keys.

## [0.5.1] - 2026-12-28

### Fixed

- `verifyPresentation` verifies presentations made by the Python package when
  the caller passes the Attestix server DID as `trustedSigners`. The proof's
  `verificationMethod` must then name that DID and every credential subject
  must be the holder. With the option set, only a listed DID can sign; a
  holder self-signature passes only if the holder is listed. Without the
  option nothing changes: only the holder's own `did:key` can sign.
- Export `parseCanonicalJson`, which keeps integers above 2^53 - 1 exact. It
  no longer needs JSON.parse reviver source text, so it also works on Node 20
  (V8 11.3), where it used to throw and the canon-001 conformance vector failed.
- `verifyCredential` and `verifyPresentation` reject a credential whose
  `issuanceDate` or `validFrom` is more than 60 s ahead of `now` (new
  `checks.not_before`). Before, such a credential was accepted.
- `verifyDelegationChain` accepts an `nbf` up to 60 s ahead of `now`
  (`CLOCK_TOLERANCE_SECONDS`), so small clock drift no longer rejects fresh
  tokens. `exp` keeps no tolerance; an explicit `clockToleranceSeconds` still
  applies to both.

### Documentation

- SPEC: document `trustedSigners` for presentations.
- README: the large-integer limit of `JSON.parse` and the Node 20.19.0 minimum.

## [0.5.0] - 2026-12-27

### Security

- **Breaking:** `verifyDelegationChain` requires `trustedIssuers`, the did:key(s)
  of the Attestix servers you trust. Before, a chain signed by any key could
  return `valid: true`. Calls without it now return `valid: false`.
- Reject a delegation whose delegator is not the audience of its parent, and an
  explicit token array that is not the leaf's own proof chain.
- Reject delegation tokens whose header is not EdDSA, that repeat a JSON key,
  that nest JSON more than 127 levels deep, or whose claims have the wrong type. Before, a `prf` or `exp` of the wrong type was
  ignored.
- `verifyPresentation` no longer accepts a presentation without credentials.

## [0.4.2] - 2026-10-12

Includes the verification fixes merged after 0.4.1. Historical entries below
describe their original releases.

### Fixed

- Bind credential keys to the signed issuer and presentation keys to the signed
  holder; reject conflicting or malformed proof method metadata.
- Fail present malformed expiry and reject NFC-key collisions, unsafe number
  integers, and unsupported canonical numeric forms.
- Require Node 20.19.0 or later; update Vitest to 4.1.11 and the source-map-js
  override to >=1.2.2.

### Documentation

- Clarify offline revocation, presentation challenge/replay policy, the token
  array versus recursive delegation paths, and source versus registry versions.
- Correction to the 0.4.1 precision note: parseCanonicalJson is an internal
  helper, not a package-root export. Source-context support is runtime dependent;
  unavailable context rejects oversized integer tokens instead of rounding.
- Conformance claims cover represented vectors and supported canonical values,
  not arbitrary float interoperability across every engine.

## [0.4.1] - 2026-06-16

### Fixed
- Canonicalize integers beyond 2^53 via BigInt. The canonicalizer previously
  accepted only `number`, so large integers lost precision before serialization
  and the JS verifier could reject a signature the Python/Go/Rust/Java/R ports
  accept. `JsonValue` now includes `bigint` (serialized as its exact decimal),
  and `parseCanonicalJson()` preserves out-of-safe-range integers as BigInt.
  The `canon-001` conformance test now asserts the true reference bytes.

### Docs
- Removed em/en-dashes from README/CHANGELOG/SPEC prose; synced stale Attestix
  core version references; added CODE_OF_CONDUCT.

### Notes
- The bare `attestix` package is now published on npm (0.4.1). The scoped
  `@vibetensor/attestix` is deprecated; prefer `attestix` in new code. This
  supersedes the 0.4.0 "Publishing is not yet done" note below.

## [0.4.0] - 2026-05-30

Version alignment to the Attestix 0.4.0 release line: the JS/TS engine now
shares its name and version with the Python `attestix` 0.4.0 stable release on
PyPI and the other verifier ports (Go, Rust, Java, R), so the story is "same
name, same version, same conformance suite, every ecosystem."

### Changed

- Bumped `0.2.0` to `0.4.0` to match the Attestix 0.4.0 release across all engines.
- `description` now states that the package verifies credentials and delegation
  chains issued by **Attestix 0.4.0** and conforms to the shared `spec/verify/v1`
  vectors.

### Added

- **Shared cross-language conformance vectors.** `tests/conformance.test.ts`
  loads the authoritative `vectors.json` from the foundation repo
  (`VibeTensor/attestix:spec/verify/v1`, attestix 0.4.0) and drives every kind
  through the public API (`canonicalize`, `didKeyToPublicKey`,
  `verifyCredential`, and `verifyDelegationChain`). This is the **same** suite the
  Go / Rust / Java / R ports must reproduce byte-for-byte, so the npm engine is
  now on the identical conformance contract. The vectors are vendored at
  `tests/vectors/conformance/vectors.json`.
  - Note: the `canon-001` vector includes `9007199254740993` (2^53 + 1), which a
    JS `number` cannot represent exactly; the test accounts for that known
    runtime limitation and still asserts the rest byte-for-byte.

### Notes

- This release was staged for publish via GitHub Release (OIDC trusted
  publishing, `.github/workflows/publish.yml`). Superseded by 0.4.1: the bare
  `attestix` name is now published on npm and the scoped `@vibetensor/attestix`
  is deprecated.

## [0.2.0]

### Added

- Offline, cross-engine verification of Attestix Ed25519-signed W3C Verifiable
  Credentials / Presentations and UCAN-style delegation chains (`verifyCredential`,
  `verifyPresentation`, `verifyDelegationChain`) plus the lower-level
  `canonicalize`, `did:key` codec, and raw `verifyEd25519` primitives. No network
  access; one small audited dependency (`@noble/curves`). Tracks the cross-engine
  interop work in [attestix#7](https://github.com/VibeTensor/attestix/issues/7).
- Claimed the bare `attestix` name on npm (renamed from `@vibetensor/attestix`).

## [0.1.0]

### Added

- Initial REST client (`AttestixClient`) for the Attestix API: identity,
  credentials, compliance, reputation, provenance, delegation, DID, and
  blockchain anchoring, with typed errors and automatic retry/backoff.
