# Attestix JavaScript verification contract

This document describes the offline implementation currently present in main.
The [shared v1 vectors](tests/vectors/conformance/vectors.json) are the
compatibility reference, not a claim of support for every JSON value or policy.

## Ed25519 and did:key

The verifier uses @noble/curves Ed25519 with 32-byte public keys and 64-byte
signatures. A key identifier is `did:key:z` followed by base58btc of the
multicodec bytes `0xed 0x01` and the raw public key. The verifier rejects invalid
key encodings. It does not fetch a DID document or perform arbitrary DID-method
resolution.

## Canonical JSON

The signing form is JCS-style, not strict RFC 8785:

- NFC-normalize string values and object keys.
- Reject distinct object keys that collide after normalization.
- Sort normalized keys by Unicode code point, recursively.
- Use compact JSON separators and UTF-8 output. Escape quotes, backslashes,
  and control characters; non-ASCII text is emitted as UTF-8.
- Emit safe integer `number` values and exact `bigint` values as decimal
  integers. Whole-valued safe floats serialize as integers.
- Reject unsafe integer `number` values, signed zero, non-finite numbers, and
  floats whose JavaScript representation requires exponent notation.

Other finite non-integer decimal values are accepted, but general Python
float-format equivalence is not established. Prefer integer/string fields
for signed data. The vectors cover the simple decimal `1.5`.

`canonicalize(value)` returns UTF-8 bytes; `canonicalizeToString(value)` returns
the same serialization as a string. Unsupported values throw
`JcsUnsupportedValueError`. Do not treat canonicalization errors as success.

Precision must be preserved before canonicalization. Ordinary `JSON.parse`
can already round integer tokens beyond Number.MAX_SAFE_INTEGER. The exported
`parseCanonicalJson` helper in [src/verify/jcs.ts](src/verify/jcs.ts) keeps such
integer literals exact as bigint on every supported runtime; it does not need
JSON.parse reviver source text, which Node 20 lacks. An unsafe number that is not
a plain integer literal (for example `1e20`) is rejected. Otherwise supply a
precision-preserving parsed value containing bigint; do not silently round
oversized JSON integer tokens.

Collision rejection applies to keys retained in the parsed object. It does not
promise rejection of identical duplicate raw JSON names before parsing.

## Credential proofs

The signed payload excludes only top-level `proof` and `credentialStatus`.
The key comes from signed `issuer` (string) or `issuer.id`. If
`proof.verificationMethod` is present, it must be a nonempty string and its
DID before `#` must equal that issuer. Unsigned proof metadata cannot substitute
a different key. Ed25519 verifies `proof.proofValue` over the canonical bytes.

The decoder accepts padded/unpadded base64url and both standard/url-safe
alphabets; Attestix VC wire proofs use padded base64url.

`verifyCredential` returns structured checks and `valid`. The verdict requires
structure, signature, expiry, not-before, and embedded status. Structure requires a type
array containing VerifiableCredential; this is not complete schema validation.

Absent expirationDate passes expiry. A present malformed date fails it. A valid
expiry requires `now < expiry`, with `now` in milliseconds since epoch;
non-finite `now` fails when checking a present expiry. `checkExpiry: false`
intentionally disables this check. A local revoked boolean fails status; absent
status does not establish current revocation state. There is no live status lookup.

Not-before: issuanceDate and validFrom, each where present, must be no more than
`CLOCK_TOLERANCE_SECONDS` (60) seconds after `now`; otherwise `not_before` is
false and the reason is `Credential is not yet valid (<field>)`. An absent date
passes; a present malformed one fails. `checkExpiry: false` does not skip this
check. Embedded presentation credentials are checked the same way.

## Presentation proofs

The signed VP excludes only top-level `proof`. Without `trustedSigners` its key
comes from signed `holder`, and present method metadata must identify that
holder.

`trustedSigners` (array of did:key DIDs) changes who may sign. The Python
service signs presentations with its server did:key and sets `holder` to the
agent id; pass that server DID, obtained out of band, to verify them. When the
option is set, the signer named by `proof.verificationMethod` (or the holder if
absent) must be in the list, otherwise the signature check fails; a holder
self-signature passes only if the holder DID is listed. An empty list accepts no
signer. When the signer is not the holder, every embedded credential subject
must be the holder. Every embedded
credential is verified with the credential options. The result requires the
holder signature and all included credential results.

Challenge/domain expectations, freshness, and replay policy are application
checks; this function does not validate them. A presentation without credentials
is not valid.

## Delegation tokens

A token is compact JWS `base64url(header).base64url(payload).base64url(signature)`.
Signatures cover the literal first two segments joined by a dot, not canonical
JSON. Only EdDSA is accepted, using the token's `iss` did:key, which must be one
of the caller's `trustedIssuers`. Without trusted issuers no chain is valid.

A single leaf token invokes recursive `prf` verification: signature checks,
numeric exp/nbf checks, repeated-jti detection, child capability subset against
each referenced parent, and a check that the child's delegator is the parent's
audience. An array is ordered leaf..root; each entry must list the next one in
its `prf`, and the leaf is then verified in the same way.

Delegation time options are Unix seconds. Numeric exp is considered expired
when `exp + tolerance < now`; numeric nbf is not yet valid when
`nbf - tolerance > now`. `clockToleranceSeconds` defaults to 0 for exp and to
`CLOCK_TOLERANCE_SECONDS` (60) for nbf, so a token is rejected only when its nbf
is more than 60 s ahead of the verifier clock. A missing exp does not expire. A token is refused when
its header or payload repeats a key or nests more than 127 levels deep, when exp, nbf or iat is not a finite number,
when iss, aud, sub, delegator or jti is not a string, or when att or prf is not a
list of strings. No iat, audience, or live-revocation policy is enforced. Apply required
claims and trust policy before authorization. `decodeDelegationUnsafe` only
decodes claims and is not a verification result.

## Compatibility evidence

[conformance.test.ts](tests/conformance.test.ts) exercises the vendored shared
vectors. [security-boundaries.test.ts](tests/security-boundaries.test.ts) and
[readiness-boundaries.test.ts](tests/readiness-boundaries.test.ts) cover issuer,
holder, malformed metadata/expiry, NFC collisions, and unsafe numeric inputs.
These describe tested cases and do not announce a new published package version.
