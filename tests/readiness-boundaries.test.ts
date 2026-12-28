import { generateKeyPairSync, sign } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { verifyCredential, verifyPresentation } from '../src/verify/credential.js';
import { publicKeyToDidKey } from '../src/verify/didkey.js';
import { canonicalize, canonicalizeToString, JcsUnsupportedValueError, parseCanonicalJson, type JsonValue } from '../src/verify/jcs.js';

function signed(kind: 'credential' | 'presentation', impersonate = false, expiry?: JsonValue) {
 const attacker = generateKeyPairSync('ed25519');
 const victim = generateKeyPairSync('ed25519');
 const did = publicKeyToDidKey(attacker.publicKey.export({format:'der',type:'spki'}).subarray(-32));
 const victimDid = publicKeyToDidKey(victim.publicKey.export({format:'der',type:'spki'}).subarray(-32));
 const claimed = impersonate ? victimDid : did;
 const payload: Record<string, JsonValue> = kind === 'credential'
  ? {type:['VerifiableCredential'], issuer:{id:claimed}, credentialSubject:{id:'synthetic'}}
  : {type:['VerifiablePresentation'], holder:claimed, verifiableCredential:[signed('credential')]};
 if (expiry !== undefined) payload.expirationDate = expiry;
 return {...payload, proof:{verificationMethod:`${did}#${did.slice(8)}`, proofValue:sign(null,canonicalize(payload),attacker.privateKey).toString('base64url')}};
}

describe('readiness verifier boundaries', () => {
 it('rejects malformed credential key metadata', () => {
  const credential = signed('credential');
  expect(verifyCredential({...credential, proof:{...credential.proof, verificationMethod:123}}).valid).toBe(false);
 });
 it('rejects malformed presentation key metadata', () => {
  const presentation = signed('presentation');
  expect(verifyPresentation({...presentation, proof:{...presentation.proof, verificationMethod:123}}).valid).toBe(false);
 });
 it('accepts the holder signature', () => expect(verifyPresentation(signed('presentation')).valid).toBe(true));
 it('rejects a signature impersonating a different holder', () => expect(verifyPresentation(signed('presentation', true)).valid).toBe(false));
 it('with trustedSigners set, rejects a holder self-signature unless the holder is listed', () => {
  const presentation = signed('presentation');
  const other = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
  expect(verifyPresentation(presentation, {trustedSigners:[other]}).valid).toBe(false);
  expect(verifyPresentation(presentation, {trustedSigners:[]}).valid).toBe(false);
  expect(verifyPresentation(presentation, {trustedSigners:[other, presentation.holder as string]}).valid).toBe(true);
 });
 it.each([null,false,123,'','invalid-date'])('rejects malformed expiry %s', (expiry) => expect(verifyCredential(signed('credential',false,expiry)).valid).toBe(false));
 it('rejects an invalid verification time', () => expect(verifyCredential(signed('credential',false,'2030-01-01T00:00:00Z'),{now:NaN}).valid).toBe(false));
 it('rejects normalized key collisions', () => expect(() => canonicalize({'\u00e9':1,'e\u0301':2})).toThrow());
 it('sorts normalized object keys', () => expect(canonicalizeToString({'\u212b':1,Z:2})).toBe('{"Z":2,"\u00c5":1}'));
 it('rejects unsafe rounded integers', () => expect(() => canonicalize(Number.MAX_SAFE_INTEGER+1)).toThrow());
 it('preserves parsed integer precision', () =>
  expect(canonicalizeToString(parseCanonicalJson('9007199254740993'))).toBe('9007199254740993'));
 // Node 20 (V8 11.3) passes no reviver context; simulate it on newer runtimes.
 it('preserves integer precision on engines without integer source access', () => {
  const original = JSON.parse;
  const spy = vi.spyOn(JSON, 'parse').mockImplementation((text, reviver) =>
   original(text, reviver ? (key, value) => reviver(key, value) : undefined));
  try {
   const text = '{"a":[-18446744073709551617,9007199254740993,1],"s":"9007199254740993","t":"x\\"9007199254740993"}';
   expect(canonicalizeToString(parseCanonicalJson(text)))
    .toBe('{"a":[-18446744073709551617,9007199254740993,1],"s":"9007199254740993","t":"x\\"9007199254740993"}');
   expect(() => parseCanonicalJson('1e20')).toThrow(JcsUnsupportedValueError);
   expect(() => parseCanonicalJson('[1')).toThrow(SyntaxError);
  } finally { spy.mockRestore(); }
 });
});
