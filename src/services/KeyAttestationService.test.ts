import { generateKeyPairSync } from 'node:crypto';
import { describe, expect, expectTypeOf, it, vi } from 'vitest';

const log = vi.hoisted(() => ({ warn: vi.fn() }));
vi.mock('../logger', () => ({ logger: { child: () => log } }));
import { AttestationRequestValidationError } from './AttestationRequestValidation';
import { buildKeyAttestationPayload } from './KeyAttestationService';
import { OpenID4VCIProfile } from './walletProviderAttestation/OpenID4VCIProfile';

const { parseKeyAttestationRequest } = OpenID4VCIProfile;
import type { AttackPotentialResistance, KeyAttestationOptions } from './walletProviderAttestation/types';
import type { WeBuildKeyAttestationOptions } from './walletProviderAttestation/WeBuildProfile';

const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' });
const publicKey = ec.publicKey.export({ format: 'jwk' });
const keys = [publicKey];

describe('buildKeyAttestationPayload', () => {
	it('includes only attested keys by default', () => {
		expect(buildKeyAttestationPayload(keys)).toEqual({ attested_keys: keys });
	});

	it('includes the issuer nonce when supplied', () => {
		expect(buildKeyAttestationPayload(keys, 'issuer-nonce')).toEqual({
			attested_keys: keys,
			nonce: 'issuer-nonce',
		});
	});

	it('includes only explicitly configured provider claims', () => {
		const options: KeyAttestationOptions = {
			key_storage: ['iso_18045_basic'],
			user_authentication: ['iso_18045_basic'],
			certification: 'https://example.org/certification',
			status: { status_list: { idx: 1, uri: 'https://example.org/status' } },
		};
		expect(buildKeyAttestationPayload(keys, 'nonce', options)).toEqual({
			attested_keys: keys,
			nonce: 'nonce',
			...options,
		});
	});

	it.each<AttackPotentialResistance>(['iso_18045_high', 'iso_18045_moderate', 'iso_18045_enhanced-basic', 'iso_18045_basic'])(
		'preserves the configured resistance value %s for both claims',
		(value) => {
			expect(
				buildKeyAttestationPayload(keys, undefined, {
					key_storage: [value],
					user_authentication: [value],
				}),
			).toEqual({ attested_keys: keys, key_storage: [value], user_authentication: [value] });
		},
	);

	// Both option types require non-empty arrays of OID4VCI resistance values.
	type ResistanceValues = [AttackPotentialResistance, ...AttackPotentialResistance[]] | undefined;
	expectTypeOf<KeyAttestationOptions['key_storage']>().toEqualTypeOf<ResistanceValues>();
	expectTypeOf<KeyAttestationOptions['user_authentication']>().toEqualTypeOf<ResistanceValues>();

	it('includes WEBUILD status together with base claims', () => {
		const options: WeBuildKeyAttestationOptions = {
			key_storage: ['iso_18045_basic'],
			key_storage_status: {
				status: { status_list: { idx: 1, uri: 'https://example.org/status' } },
				exp: 2000000000,
			},
		};
		expect(buildKeyAttestationPayload(keys, 'nonce', options)).toEqual({
			attested_keys: keys,
			nonce: 'nonce',
			...options,
		});
	});

	it('rejects an empty set of attested keys', () => {
		expect(() => buildKeyAttestationPayload([])).toThrow('at least one key');
	});
});

describe('parseKeyAttestationRequest', () => {
	it.each([undefined, null, [], 'body', {}, { jwks: [] }])('rejects missing key arrays %#', (body) => {
		expect(() => parseKeyAttestationRequest(body)).toThrow(AttestationRequestValidationError);
	});
	it('requires a nonce for key attestations', () => {
		expect(() => parseKeyAttestationRequest({ jwks: [publicKey] })).toThrow('openid4vci.nonce');
	});
	it('returns sanitized keys and the nonce', () => {
		expect(parseKeyAttestationRequest({ jwks: [{ ...publicKey, certification: 'fake' }], openid4vci: { nonce: 'nonce' } })).toEqual({
			keys: [publicKey],
			nonce: 'nonce',
		});
	});
	it('omits alg and ext from attested keys', () => {
		const key = { ...publicKey, alg: 'ES256', ext: false };
		const { keys, nonce } = parseKeyAttestationRequest({ jwks: [key], openid4vci: { nonce: 'nonce' } });
		expect(buildKeyAttestationPayload(keys, nonce)).toEqual({ attested_keys: [publicKey], nonce: 'nonce' });
	});
});

describe('key validation logging', () => {
	it('logs the validation reason without submitted keys or nonce', () => {
		log.warn.mockClear();
		expect(() =>
			parseKeyAttestationRequest({
				jwks: [{ ...publicKey, d: 'private-key-secret' }],
				openid4vci: { nonce: 'nonce-secret' },
			}),
		).toThrow(AttestationRequestValidationError);
		expect(log.warn).toHaveBeenCalledExactlyOnceWith({ err: expect.any(Error) }, 'Invalid key attestation request');
		const error = log.warn.mock.calls[0][0].err;
		expect(error.message).toBe('Private key material is forbidden');
		expect(JSON.stringify({ ...error, message: error.message, stack: error.stack })).not.toMatch(/private-key-secret|nonce-secret/);
	});

	it('does not forward arbitrary properties on caught errors', () => {
		log.warn.mockClear();
		const key = {
			get kty() {
				throw Object.assign(new Error('Invalid key'), { key: 'secret' });
			},
		};
		expect(() => parseKeyAttestationRequest({ jwks: [key], openid4vci: { nonce: 'nonce' } })).toThrow(AttestationRequestValidationError);
		expect(log.warn.mock.calls[0][0].err).not.toHaveProperty('key');
	});
});
