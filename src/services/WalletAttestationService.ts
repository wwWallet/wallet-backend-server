import type { JWK, JWTPayload } from 'jose';

import type { WalletAttestationOptions } from './walletProviderAttestation/types';

/** The signer adds iat and exp; optional claims cannot replace the subject or key binding. */
export function buildWalletAttestationPayload<T extends WalletAttestationOptions = WalletAttestationOptions>(
	key: JWK,
	clientId: string,
	options?: T,
): JWTPayload {
	return {
		...(options as WalletAttestationOptions | undefined),
		sub: clientId,
		cnf: { jwk: key },
	};
}
