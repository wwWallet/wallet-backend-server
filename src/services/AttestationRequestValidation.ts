import { createPublicKey } from 'node:crypto';
import type { JWK } from 'jose';
import { z } from 'zod';
import { logger } from '../logger';

const log = logger.child({ module: 'AttestationRequestValidation' });

const publicP256JwkSchema = z.object({
	kty: z.literal('EC'),
	crv: z.literal('P-256'),
	x: z.string().length(43),
	y: z.string().length(43),
	d: z.never({ invalid_type_error: 'Private key material is forbidden' }).optional(),
});

/** Validate and sanitize public signing-key material for an attestation. */
export function validatePublicAttestationKey(value: unknown): JWK {
	const parsed = publicP256JwkSchema.safeParse(value);
	if (!parsed.success) {
		const privateKeyIssue = parsed.error.issues.find((issue) => issue.path[0] === 'd');
		throw new Error(privateKeyIssue?.message ?? 'Expected a P-256 public signing JWK');
	}
	try {
		return createPublicKey({ key: parsed.data, format: 'jwk' }).export({ format: 'jwk' });
	} catch {
		throw new Error('Invalid public JWK material');
	}
}

/** Validation errors are safe to return without exposing submitted key material. */
export class AttestationRequestValidationError extends Error {
	constructor(readonly response: { error: string; message: string }) {
		super(response.message);
	}
}

const nonEmptyJwksSchema = z.array(z.unknown()).nonempty();
const nonBlankString = z.string().refine((value) => value.trim().length > 0);

const keyAttestationRequestSchema = z.object({
	jwks: nonEmptyJwksSchema,
	openid4vci: z.object({ nonce: z.string().min(1) }),
});

export const walletAttestationRequestSchema = z.object({
	jwks: nonEmptyJwksSchema.length(1),
	openid4vci: z.object({
		client_id: nonBlankString,
		authorization_server: nonBlankString.optional(),
	}),
});

const invalidJwks = {
	error: 'INVALID_JWKS',
	message: "'jwks' JSON body parameter is missing or not type of 'array' or array is empty",
};

const invalidWalletKey = {
	error: 'INVALID_JWK',
	message: "'jwks' must contain exactly one valid P-256 public signing JWK",
};

export function parseKeyAttestationRequest(body: unknown): { keys: JWK[]; nonce: string } {
	const parsed = keyAttestationRequestSchema.safeParse(body);
	if (!parsed.success) {
		throw new AttestationRequestValidationError(
			parsed.error.issues[0]?.path[0] === 'openid4vci'
				? {
						error: 'INVALID_OPENID4VCI_NONCE_VALUE',
						message: "'openid4vci.nonce' must be a non-empty string",
					}
				: invalidJwks,
		);
	}
	const {
		jwks,
		openid4vci: { nonce },
	} = parsed.data;
	try {
		return { keys: jwks.map(validatePublicAttestationKey), nonce };
	} catch (err) {
		const validationError = new Error(err instanceof Error ? err.message : 'Unknown key validation error');
		log.warn({ err: validationError }, 'Invalid key attestation request');
		throw new AttestationRequestValidationError({
			error: 'INVALID_JWKS',
			message: 'Every key must be a valid P-256 public signing JWK',
		});
	}
}

export function parseWalletAttestationRequest(
	body: unknown,
	schema: z.ZodType<z.output<typeof walletAttestationRequestSchema>, z.ZodTypeDef, unknown>,
): { key: JWK; clientId: string; authorizationServer?: string } {
	const parsed = schema.safeParse(body);
	if (!parsed.success) {
		const issue = parsed.error.issues[0];
		if (issue?.path[0] !== 'openid4vci') {
			throw new AttestationRequestValidationError(issue?.code === 'too_big' ? invalidWalletKey : invalidJwks);
		}
		throw new AttestationRequestValidationError(
			issue.path[1] === 'authorization_server'
				? {
						error: 'INVALID_OPENID4VCI_AUTHORIZATION_SERVER',
						message: "'openid4vci.authorization_server' must be a non-empty string",
					}
				: {
						error: 'INVALID_OPENID4VCI_CLIENT_ID',
						message: "'openid4vci.client_id' must be a non-empty string",
					},
		);
	}
	const {
		jwks,
		openid4vci: { client_id, authorization_server },
	} = parsed.data;
	try {
		return { key: validatePublicAttestationKey(jwks[0]), clientId: client_id, authorizationServer: authorization_server };
	} catch {
		throw new AttestationRequestValidationError(invalidWalletKey);
	}
}
