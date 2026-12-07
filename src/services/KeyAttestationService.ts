import type { JWK, JWTPayload } from 'jose';
import type { KeyAttestationOptions } from './walletProviderAttestation/types';

/** iat and exp (required for JWT proofs) are added by the attestation signer. */
export function buildKeyAttestationPayload<T extends KeyAttestationOptions = KeyAttestationOptions>(
	keys: JWK[],
	nonce?: string,
	options?: T,
): JWTPayload {
	if (keys.length === 0) {
		throw new Error('Key attestations require at least one key');
	}
	return {
		...(options as KeyAttestationOptions | undefined),
		attested_keys: keys,
		...(nonce === undefined ? {} : { nonce }),
	};
}
