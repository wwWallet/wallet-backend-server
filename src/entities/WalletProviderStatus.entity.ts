import { createHmac, randomInt, randomUUID } from 'node:crypto';
import { config } from '../../config';
import { ShardCache } from '../status/ShardCache';
import { StatusListPermutationCache } from '../status/StatusListPermutationCache';
import { encodeStatusList } from '../services/StatusListService';
import type { EncodedStatusList } from '../services/StatusListService';
import {
	STATUS_CAPACITY,
	STATUS_MAX_SHARD,
	isStatusSlotCollision,
	isSupportedStatusListId,
	statusListId,
	utcWeekStart,
} from '../status/allocator';
import { Column, Entity, EntityManager, Index, PrimaryColumn, QueryFailedError, Repository } from 'typeorm';
import { Result, Ok, Err } from 'ts-results';
import AppDataSource from '../AppDataSource';
import { logger } from '../logger';
import { UserEntity, UserId } from './user.entity';

const log = logger.child({ module: 'WalletProviderStatus' });

export type StatusType = 'wa' | 'ka';

export type WalletProviderStatusReference = {
	id: string;
	idx: number;
	listId: string;
	maintenanceExpiresAt: number;
};

export const STATUS_MAINTENANCE_SECONDS = 32 * 24 * 60 * 60;
export const STATUS_TOKEN_SECONDS = 60;

export enum WalletProviderStatusErr {
	WALLET_REVOKED = 'WALLET_REVOKED',
	NOT_EXISTS = 'NOT_EXISTS',
	DB_ERR = 'DB_ERR',
	BUSY = 'BUSY',
}

@Entity({ name: 'wallet_provider_status_list_entry' })
@Index('status_slot', ['listId', 'idx'], { unique: true })
@Index('status_allocation_position', ['listId', 'allocationPosition'], { unique: true })
@Index('status_account', ['accountId'])
@Index('status_discovery', ['type', 'periodStart', 'shard'])
export class WalletProviderStatusListEntryEntity {
	@PrimaryColumn({ type: 'varchar', length: 36 })
	id!: string;

	@Column({ type: 'varchar', length: 36 })
	accountId!: string;

	@Column({ type: 'varchar', length: 2 })
	type!: StatusType;

	@Column({ type: 'varchar', length: 43, charset: 'ascii', collation: 'ascii_bin' })
	listId!: string;

	@Column({ type: 'date' })
	periodStart!: string;

	@Column({ type: 'int', unsigned: true })
	shard!: number;

	@Column({ type: 'int', unsigned: true })
	idx!: number;

	@Column({ type: 'int', unsigned: true })
	allocationPosition!: number;

	@Column({ type: 'int', unsigned: true })
	maintenanceExp!: number;

	@Column({ type: 'boolean', default: false })
	revoked!: boolean;
}

const walletProviderStatusListEntryRepository: Repository<WalletProviderStatusListEntryEntity> =
	AppDataSource.getRepository(WalletProviderStatusListEntryEntity);

const shardCache = new ShardCache(async (type, periodStart) => {
	const latest = await walletProviderStatusListEntryRepository.findOne({
		select: { shard: true },
		where: { type, periodStart },
		order: { shard: 'DESC' },
	});
	return latest?.shard ?? 0;
});
const permutations = new StatusListPermutationCache(STATUS_CAPACITY, 4);
const MAX_SHARDS_PER_ATTEMPT = 10;
const MAX_ATTEMPTS = 5;
const RETRYABLE_TRANSACTION_ERRORS = ['ER_CHECKREAD', 'ER_LOCK_DEADLOCK', 'ER_LOCK_WAIT_TIMEOUT'];

/** Account-wide revocation group; entries and slots are never recycled. */
async function runStatusTransaction<T>(
	operation: (manager: EntityManager) => Promise<Result<T, WalletProviderStatusErr>>,
	allocation?: { discoverShard: () => Promise<void> },
): Promise<Result<T, WalletProviderStatusErr>> {
	for (let attempt = 1; ; attempt++) {
		try {
			await allocation?.discoverShard();
			// Reads use current committed state; row locks serialize allocation and revocation.
			return await AppDataSource.manager.transaction('READ COMMITTED', async (manager) => {
				const result = await operation(manager);
				if (result.err) {
					throw result;
				}
				return result;
			});
		} catch (error) {
			if (error instanceof Err) {
				return error;
			}
			const code = error instanceof QueryFailedError ? error.driverError.code : undefined;
			const slotCollision = allocation !== undefined && isStatusSlotCollision(error);
			const retryable = slotCollision || RETRYABLE_TRANSACTION_ERRORS.includes(code);

			if (retryable && attempt < MAX_ATTEMPTS) {
				// Back off before rerunning the whole transaction.
				await new Promise((resolve) => setTimeout(resolve, 10 * attempt + randomInt(20)));
				continue;
			}

			if (slotCollision) {
				return Err(WalletProviderStatusErr.BUSY);
			}
			log.error({ code }, 'Database error during status transaction');
			return Err(WalletProviderStatusErr.DB_ERR);
		}
	}
}

function lockStatusAccount(manager: EntityManager, accountId: string): Promise<UserEntity | null> {
	return manager.findOne(UserEntity, {
		select: { uuid: true, isRevoked: true },
		where: { uuid: UserId.fromId(accountId) },
		loadEagerRelations: false,
		lock: { mode: 'pessimistic_write' },
	});
}

export async function allocateWalletProviderStatus(
	accountId: string,
	type: StatusType,
): Promise<Result<WalletProviderStatusReference, WalletProviderStatusErr>> {
	const periodStart = utcWeekStart(new Date());
	let committedShard = 0;
	let startingShard = 0;
	let refreshShard = false;
	const result = await runStatusTransaction(
		async (manager) => {
			const account = await lockStatusAccount(manager, accountId);
			if (!account || account.isRevoked) {
				return Err(WalletProviderStatusErr.WALLET_REVOKED);
			}

			let shard = startingShard;
			for (let examined = 0; examined < MAX_SHARDS_PER_ATTEMPT; examined++, shard++) {
				const listId = statusListId(type, periodStart, shard);
				const latest = await manager.findOne(WalletProviderStatusListEntryEntity, {
					select: { allocationPosition: true },
					where: { listId },
					order: { allocationPosition: 'DESC' },
				});
				const allocationPosition = (latest?.allocationPosition ?? -1) + 1;
				if (allocationPosition >= STATUS_CAPACITY) {
					if (shard === STATUS_MAX_SHARD) return Err(WalletProviderStatusErr.BUSY);
					continue;
				}

				const shuffledIndices = await permutations.get(listId, () =>
					createHmac('sha256', config.appSecret).update(`wallet-provider-status:seed:${listId}`).digest(),
				);
				const reference = {
					id: randomUUID(),
					idx: shuffledIndices[allocationPosition],
					listId,
					maintenanceExpiresAt: Math.floor(Date.now() / 1000) + STATUS_MAINTENANCE_SECONDS,
				};
				await manager.insert(WalletProviderStatusListEntryEntity, {
					id: reference.id,
					idx: reference.idx,
					allocationPosition,
					listId,
					maintenanceExp: reference.maintenanceExpiresAt,
					accountId,
					type,
					periodStart,
					shard,
				});
				committedShard = shard;
				return Ok(reference);
			}

			// A process may have missed many rollovers. The next attempt starts from
			// committed discovery instead of scanning arbitrarily many full lists.
			refreshShard = true;
			return Err(WalletProviderStatusErr.BUSY);
		},
		{
			discoverShard: async () => {
				startingShard = await shardCache.get(type, periodStart);
			},
		},
	);
	if (result.ok) {
		shardCache.remember(type, periodStart, committedShard);
	} else if (refreshShard) {
		try {
			await shardCache.get(type, periodStart, true);
		} catch (error) {
			log.error({ code: error instanceof QueryFailedError ? error.driverError.code : undefined }, 'Database error refreshing status shard');
			return Err(WalletProviderStatusErr.DB_ERR);
		}
	}
	return result;
}

export async function revokeWalletProviderStatusesForAccount(accountId: string): Promise<Result<void, WalletProviderStatusErr>> {
	return runStatusTransaction(async (manager) => {
		await revokeWalletProviderStatusesForAccountInTransaction(manager, accountId);
		return Ok(undefined);
	});
}

/** Use the caller's transaction so deletion and revocation commit or roll back together. */
export async function revokeWalletProviderStatusesForAccountInTransaction(manager: EntityManager, accountId: string): Promise<void> {
	await lockStatusAccount(manager, accountId);
	await manager.update(UserEntity, { uuid: UserId.fromId(accountId) }, { isRevoked: true });
	await manager.update(WalletProviderStatusListEntryEntity, { accountId }, { revoked: true });
}

export async function getWalletProviderStatusList(listId: string): Promise<Result<EncodedStatusList, WalletProviderStatusErr>> {
	try {
		if (!isSupportedStatusListId(listId)) {
			return Err(WalletProviderStatusErr.NOT_EXISTS);
		}
		// A single joined read keeps user revocation and entry state consistent.
		const entries = await walletProviderStatusListEntryRepository
			.createQueryBuilder('entry')
			.leftJoin(UserEntity, 'account', 'account.uuid = entry.accountId')
			.select('entry.idx', 'idx')
			.addSelect('entry.revoked', 'revoked')
			.addSelect('entry.maintenanceExp', 'maintenanceExp')
			.addSelect('account.isRevoked', 'userRevoked')
			.where('entry.listId = :listId', { listId })
			.getRawMany<{
				idx: number;
				revoked: number;
				maintenanceExp: number;
				userRevoked: number | null;
			}>();
		if (entries.length === 0) {
			return Err(WalletProviderStatusErr.NOT_EXISTS);
		}
		const now = Math.floor(Date.now() / 1000);
		const validIndices = entries
			.filter((entry) => entry.userRevoked === 0 && entry.revoked === 0 && entry.maintenanceExp > now)
			.map((entry) => entry.idx);
		return Ok(encodeStatusList(STATUS_CAPACITY, validIndices));
	} catch (error) {
		log.error(
			{
				code: error instanceof QueryFailedError ? error.driverError.code : undefined,
			},
			'Database error publishing status list',
		);
		return Err(WalletProviderStatusErr.DB_ERR);
	}
}
