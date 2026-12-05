/**
 * base64url decoding that accepts both the url-safe (`-_`) and standard
 * (`+/`) alphabets, with or without `=` padding. The Python engine emits
 * url-safe WITH padding (base64.urlsafe_b64encode); JWS emits url-safe
 * WITHOUT padding. Both are accepted.
 */

const STD_ALPHABET =
	'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

const DECODE = (() => {
	const table = new Int16Array(128).fill(-1);
	for (let i = 0; i < STD_ALPHABET.length; i++) {
		table[STD_ALPHABET.charCodeAt(i)] = i;
	}
	// url-safe aliases
	table['-'.charCodeAt(0)] = 62;
	table['_'.charCodeAt(0)] = 63;
	return table;
})();

export function base64urlDecode(input: string): Uint8Array {
	// Strip surrounding whitespace, then trailing padding, without a regex
	// (/=+$/ is polynomial on inputs like "===...=x").
	const trimmed = input.trim();
	let end = trimmed.length;
	while (end > 0 && trimmed.charCodeAt(end - 1) === 61) {
		end--;
	}
	const s = trimmed.slice(0, end);
	const len = s.length;
	const outLen = Math.floor((len * 6) / 8);
	const out = new Uint8Array(outLen);
	let buffer = 0;
	let bits = 0;
	let pos = 0;
	for (let i = 0; i < len; i++) {
		const c = s.charCodeAt(i);
		const val = c < 128 ? DECODE[c] : -1;
		if (val === -1) {
			throw new Error(`Invalid base64url character at index ${i}`);
		}
		buffer = (buffer << 6) | val;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			out[pos++] = (buffer >> bits) & 0xff;
		}
	}
	return out;
}

const URLSAFE_BODY = /^[A-Za-z0-9_-]*$/;

/**
 * Strict url-safe base64 decode of exactly `byteLength` bytes, used by the
 * post-quantum suites. Unlike {@link base64urlDecode} it rejects whitespace,
 * the standard `+/` alphabet, wrong lengths, missing or extra `=` padding and
 * non-zero trailing bits, so every signature has exactly one accepted string.
 * Returns null instead of throwing.
 */
export function base64urlDecodeStrict(
	input: string,
	byteLength: number,
	padded: boolean,
): Uint8Array | null {
	const chars = Math.ceil((byteLength * 8) / 6);
	const pad = padded ? (4 - (chars % 4)) % 4 : 0;
	if (input.length !== chars + pad) return null;
	const body = input.slice(0, chars);
	if (!URLSAFE_BODY.test(body) || input.slice(chars) !== '='.repeat(pad)) {
		return null;
	}
	const slack = chars * 6 - byteLength * 8;
	if (slack > 0 && (DECODE[body.charCodeAt(chars - 1)] & ((1 << slack) - 1)) !== 0) {
		return null;
	}
	return base64urlDecode(body);
}
