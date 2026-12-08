import { generateKeyPairSync } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { validatePublicAttestationKey } from './AttestationRequestValidation';

const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' });
const publicKey = ec.publicKey.export({ format: 'jwk' });

describe('validatePublicAttestationKey', () => {
	it.each([true, false, 'invalid'])('strips optional JWK metadata including ext=%s', (ext) => {
		expect(validatePublicAttestationKey({ ...publicKey, alg: 'ES256', ext, certification: 'fake', kid: 'client-key' })).toEqual(publicKey);
	});
	it('strips extra fields from other key formats', () => {
		expect(validatePublicAttestationKey({ ...publicKey, k: 'unexpected', p: 'unexpected' })).toEqual(publicKey);
	});
	it.each(['P-384', 'P-521', 'secp256k1'])('rejects EC curve %s', (namedCurve) => {
		const key = generateKeyPairSync('ec', { namedCurve }).publicKey.export({ format: 'jwk' });
		expect(() => validatePublicAttestationKey(key)).toThrow('Expected a P-256 public signing JWK');
	});
	it('rejects RSA and Edwards public signing keys', () => {
		const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ format: 'jwk' });
		const ed = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' });
		expect(() => validatePublicAttestationKey(rsa)).toThrow('Expected a P-256 public signing JWK');
		expect(() => validatePublicAttestationKey(ed)).toThrow('Expected a P-256 public signing JWK');
	});
	it.each([
		null,
		[],
		'key',
		{},
		{ kty: 'oct', k: 'secret' },
		ec.privateKey.export({ format: 'jwk' }),
		{ ...publicKey, x: 'x' },
		{ ...publicKey, x: publicKey.x + '=' },
		{ ...publicKey, x: Buffer.alloc(32).toString('base64url'), y: Buffer.alloc(32).toString('base64url') },
		{ ...publicKey, crv: 'toString' },
		{ ...publicKey, crv: undefined },
	])('rejects invalid, private or incompatible key %#', (key) => {
		expect(() => validatePublicAttestationKey(key)).toThrow();
	});
	it('rejects a null private-key field', () => {
		expect(() => validatePublicAttestationKey({ ...publicKey, d: null })).toThrow('Private key material is forbidden');
	});
	it('treats an undefined private-key field as absent', () => {
		expect(validatePublicAttestationKey({ ...publicKey, d: undefined })).toEqual(publicKey);
	});
	it('rejects key agreement keys even when Node can import them', () => {
		const key = generateKeyPairSync('x25519').publicKey.export({ format: 'jwk' });
		expect(() => validatePublicAttestationKey(key)).toThrow('Expected a P-256 public signing JWK');
	});
	it('normalizes non-canonical P-256 coordinates with nonzero base64url padding bits', () => {
		const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
		const x = publicKey.x!;
		const lastChar = alphabet.indexOf(x.slice(-1));
		expect(validatePublicAttestationKey({ ...publicKey, x: x.slice(0, -1) + alphabet[lastChar + 1] })).toEqual(publicKey);
	});
});

describe('advisory JWK metadata', () => {
	it.each([
		{ alg: 123, use: 123, key_ops: 'verify' },
		{ alg: 'ES256\n', use: 'enc', key_ops: ['sign'] },
		{ alg: 'ES384', use: 'sig', key_ops: ['verify'] },
		{ alg: 'https://example.org/custom-alg' },
	])('strips malformed or incompatible advisory metadata (%j)', (metadata) => {
		expect(validatePublicAttestationKey({ ...publicKey, ...metadata })).toEqual(publicKey);
	});
});
