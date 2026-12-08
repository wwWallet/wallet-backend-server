import 'reflect-metadata';
import { inflateSync } from 'node:zlib';
import { DataSource, QueryFailedError } from 'typeorm';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({ transaction: vi.fn(), repository: { createQueryBuilder: vi.fn(), findOne: vi.fn() } }));
vi.mock('../AppDataSource', () => ({
	default: { manager: { transaction: mocks.transaction }, getRepository: () => mocks.repository },
}));
vi.mock('../../config', () => ({ config: { appSecret: 'synthetic-status-test-secret' } }));
vi.mock('../logger', () => ({ logger: { child: () => ({ error: vi.fn() }) } }));

import {
	allocateWalletProviderStatus,
	getWalletProviderStatusList,
	revokeWalletProviderStatusesForAccount,
	WalletProviderStatusListEntryEntity,
	WalletProviderStatusErr,
} from './WalletProviderStatus.entity';
import { STATUS_CAPACITY, STATUS_MAX_SHARD, statusListId, utcWeekStart } from '../status/allocator';
import { UserEntity, UserId, WebauthnCredentialEntity } from './user.entity';

const accountId = 'test-account';
const listId = statusListId('wa', '2026-11-02', 0);

let testWeek = 0;
beforeEach(() => {
	vi.useFakeTimers({ toFake: ['Date'] });
	vi.setSystemTime(new Date(Date.UTC(2030, 0, 7 + 7 * testWeek++)));
	vi.clearAllMocks();
	mocks.repository.findOne.mockResolvedValue(null);
});

afterEach(() => vi.useRealTimers());

describe('user-backed status allocation and revocation', () => {
	function setup(user: { isRevoked: boolean } | null) {
		const entries: { listId: string; idx: number; shard: number; allocationPosition: number }[] = [];
		let pending = [...entries];
		const findAccount = vi.fn().mockResolvedValue(user);
		const findLatest = vi.fn(
			async ({ where }: { where: { listId: string } }) =>
				pending.filter((entry) => entry.listId === where.listId).sort((a, b) => b.allocationPosition - a.allocationPosition)[0] ?? null,
		);
		const manager = {
			findOne: vi.fn((entity, options) => (entity === UserEntity ? findAccount() : findLatest(options))),
			insert: vi.fn(async (_entity, entry: (typeof entries)[number]) => {
				pending.push(entry);
			}),
			update: vi.fn().mockResolvedValue({}),
		};
		function transaction(commit = true) {
			return async (_isolation: string, operation: (transactionManager: typeof manager) => Promise<unknown>) => {
				pending = [...entries];
				const result = await operation(manager);
				if (!commit) throw failure('ER_UNKNOWN_ERROR');
				entries.splice(0, entries.length, ...pending);
				return result;
			};
		}
		mocks.transaction.mockImplementation(transaction());
		return { manager, entries, transaction, findLatest, findAccount };
	}

	function failure(code: string, sqlMessage?: string) {
		return new QueryFailedError('INSERT', [], Object.assign(new Error(), { code, sqlMessage }));
	}

	it.each([null, { isRevoked: true }])('rejects allocation for missing/revoked users: %j', async (user) => {
		const { manager, findLatest } = setup(user);
		const result = await allocateWalletProviderStatus(accountId, 'wa');
		expect(result.err && result.val).toBe(WalletProviderStatusErr.WALLET_REVOKED);
		expect(manager.findOne).toHaveBeenCalledExactlyOnceWith(UserEntity, {
			where: { uuid: UserId.fromId(accountId) },
			select: { uuid: true, isRevoked: true },
			loadEagerRelations: false,
			lock: { mode: 'pessimistic_write' },
		});
		expect(findLatest).not.toHaveBeenCalled();
		expect(manager.insert).not.toHaveBeenCalled();
		expect(manager.update).not.toHaveBeenCalled();
	});

	it.each(['wa', 'ka'] as const)('locks an active user and writes an allocation for %s', async (type) => {
		const { manager, findLatest } = setup({ isRevoked: false });
		const periodStart = utcWeekStart(new Date());
		const result = await allocateWalletProviderStatus(accountId, type);
		if (!result.ok) throw new Error('Expected allocation');
		expect(manager.insert).toHaveBeenCalledWith(
			WalletProviderStatusListEntryEntity,
			expect.objectContaining({ accountId, type, periodStart, allocationPosition: 0, idx: result.val.idx, listId: result.val.listId }),
		);
		expect(manager.findOne.mock.invocationCallOrder[0]).toBeLessThan(findLatest.mock.invocationCallOrder[0]);
		expect(findLatest).toHaveBeenCalledWith({
			select: { allocationPosition: true },
			where: { listId: result.val.listId },
			order: { allocationPosition: 'DESC' },
		});
		expect(result.val).not.toHaveProperty('allocationPosition');
		expect(result.val.listId).toBe(statusListId(type, periodStart, 0));
	});

	it('gives the next account a distinct index in the same list', async () => {
		setup({ isRevoked: false });
		const first = await allocateWalletProviderStatus(accountId, 'wa');
		const second = await allocateWalletProviderStatus('another-account', 'wa');
		if (!first.ok || !second.ok) throw new Error('Expected allocations');
		expect(second.val.listId).toBe(first.val.listId);
		expect(second.val.idx).not.toBe(first.val.idx);
	});

	it('starts at the discovered shard and caches a committed rollover when the shard fills', async () => {
		const { manager, findLatest } = setup({ isRevoked: false });
		mocks.repository.findOne.mockResolvedValue({ shard: 8 });
		findLatest.mockResolvedValueOnce({ listId, idx: 0, shard: 8, allocationPosition: STATUS_CAPACITY - 1 });
		expect((await allocateWalletProviderStatus(accountId, 'wa')).ok).toBe(true);
		expect((await allocateWalletProviderStatus('another-account', 'wa')).ok).toBe(true);
		expect(manager.insert.mock.calls.map((call) => call[1].shard)).toEqual([9, 9]);
		expect(findLatest).toHaveBeenCalledTimes(3);
		expect(mocks.repository.findOne).toHaveBeenCalledTimes(1);
	});

	it('returns BUSY when the final shard is exhausted', async () => {
		const { manager, findLatest } = setup({ isRevoked: false });
		mocks.repository.findOne.mockResolvedValue({ shard: STATUS_MAX_SHARD });
		findLatest.mockResolvedValue({ listId, idx: 0, shard: STATUS_MAX_SHARD, allocationPosition: STATUS_CAPACITY - 1 });
		expect((await allocateWalletProviderStatus(accountId, 'wa')).val).toBe(WalletProviderStatusErr.BUSY);
		expect(manager.insert).not.toHaveBeenCalled();
	});

	it('reuses the same permutation position after a failed transaction', async () => {
		const { manager, transaction } = setup({ isRevoked: false });
		mocks.transaction.mockImplementationOnce(transaction(false));
		expect((await allocateWalletProviderStatus(accountId, 'wa')).val).toBe(WalletProviderStatusErr.DB_ERR);
		expect((await allocateWalletProviderStatus(accountId, 'wa')).ok).toBe(true);
		expect(manager.insert.mock.calls[0][1].idx).toBe(manager.insert.mock.calls[1][1].idx);
	});

	it.each(['status_slot', 'status_allocation_position'])('retries a %s collision using the latest committed position', async (key) => {
		const { manager, entries } = setup({ isRevoked: false });
		manager.insert.mockImplementationOnce(async (_entity, entry) => {
			entries.push(entry);
			throw failure('ER_DUP_ENTRY', `Duplicate entry 'value' for key '${key}'`);
		});
		expect((await allocateWalletProviderStatus(accountId, 'wa')).ok).toBe(true);
		expect(mocks.transaction).toHaveBeenCalledTimes(2);
		expect(entries[0].listId).toBe(entries[1].listId);
		expect(entries[0].idx).not.toBe(entries[1].idx);
		expect(entries.map((entry) => entry.allocationPosition)).toEqual([0, 1]);
	});

	it('does not retry unrelated duplicate keys', async () => {
		const { manager } = setup({ isRevoked: false });
		manager.insert.mockRejectedValueOnce(failure('ER_DUP_ENTRY', "Duplicate entry 'value' for key 'PRIMARY'"));
		expect((await allocateWalletProviderStatus(accountId, 'wa')).val).toBe(WalletProviderStatusErr.DB_ERR);
		expect(mocks.transaction).toHaveBeenCalledTimes(1);
	});

	it('bounds deadlock and timeout retries to five whole transactions', async () => {
		const { findLatest } = setup({ isRevoked: false });
		findLatest.mockRejectedValue(failure('ER_LOCK_WAIT_TIMEOUT'));
		expect((await allocateWalletProviderStatus(accountId, 'wa')).val).toBe(WalletProviderStatusErr.DB_ERR);
		expect(mocks.transaction).toHaveBeenCalledTimes(5);
	});

	it('rechecks revocation after a deadlock', async () => {
		const { manager, findLatest, findAccount } = setup({ isRevoked: false });
		findLatest.mockRejectedValueOnce(failure('ER_LOCK_DEADLOCK'));
		findAccount.mockResolvedValueOnce({ isRevoked: false }).mockResolvedValueOnce({ isRevoked: true });
		expect((await allocateWalletProviderStatus(accountId, 'wa')).val).toBe(WalletProviderStatusErr.WALLET_REVOKED);
		expect(findAccount).toHaveBeenCalledTimes(2);
		expect(manager.insert).not.toHaveBeenCalled();
	});

	it('keeps the captured period when a transaction retry crosses Monday', async () => {
		const { manager } = setup({ isRevoked: false });
		vi.setSystemTime(new Date('2026-11-08T23:59:59Z'));
		const before = utcWeekStart(new Date());
		manager.insert.mockImplementationOnce(async () => {
			vi.setSystemTime(new Date('2026-11-09T00:00:01Z'));
			throw failure('ER_LOCK_DEADLOCK');
		});
		expect((await allocateWalletProviderStatus(accountId, 'wa')).ok).toBe(true);
		expect(manager.insert.mock.calls.every((call) => call[1].periodStart === before)).toBe(true);
	});

	it.each([null, { isRevoked: false }])('revokes existing entries even if the user is missing: %j', async (user) => {
		const { manager } = setup(user);
		const result = await revokeWalletProviderStatusesForAccount(accountId);
		expect(result.ok).toBe(true);
		expect(manager.update.mock.calls).toEqual([
			[UserEntity, { uuid: UserId.fromId(accountId) }, { isRevoked: true }],
			[WalletProviderStatusListEntryEntity, { accountId }, { revoked: true }],
		]);
		expect(manager.findOne.mock.invocationCallOrder[0]).toBeLessThan(manager.update.mock.invocationCallOrder[0]);
	});
});

describe('status lists', () => {
	it('revokes missing/revoked users and expired/revoked entries while preserving active entries', async () => {
		const now = Math.floor(Date.now() / 1000);
		const query = {
			leftJoin: vi.fn().mockReturnThis(),
			select: vi.fn().mockReturnThis(),
			addSelect: vi.fn().mockReturnThis(),
			where: vi.fn().mockReturnThis(),
			getRawMany: vi.fn().mockResolvedValue([
				{ idx: 0, revoked: 0, maintenanceExp: now + 60, userRevoked: 0 },
				{ idx: 1, revoked: 0, maintenanceExp: now + 60, userRevoked: null },
				{ idx: 2, revoked: 0, maintenanceExp: now + 60, userRevoked: 1 },
				{ idx: 3, revoked: 1, maintenanceExp: now + 60, userRevoked: 0 },
				{ idx: 4, revoked: 0, maintenanceExp: now - 60, userRevoked: 0 },
			]),
		};
		mocks.repository.createQueryBuilder.mockReturnValue(query);
		const result = await getWalletProviderStatusList(listId);
		expect(result.ok).toBe(true);
		if (!result.ok) throw new Error('Expected status list');
		const bytes = inflateSync(Buffer.from(result.val.lst, 'base64url'));
		expect(bytes[0]).toBe(0xfe);
		expect(bytes[1]).toBe(0xff);
		expect(query.leftJoin).toHaveBeenCalledWith(UserEntity, 'account', 'account.uuid = entry.accountId');
	});

	it('preserves one-bit wire encoding at byte boundaries and the last position', async () => {
		const now = Math.floor(Date.now() / 1000);
		const query = {
			leftJoin: vi.fn().mockReturnThis(),
			select: vi.fn().mockReturnThis(),
			addSelect: vi.fn().mockReturnThis(),
			where: vi.fn().mockReturnThis(),
			getRawMany: vi
				.fn()
				.mockResolvedValue([0, 7, 8, 131071].map((idx) => ({ idx, revoked: 0, maintenanceExp: now + 60, userRevoked: 0 }))),
		};
		mocks.repository.createQueryBuilder.mockReturnValue(query);
		const result = await getWalletProviderStatusList(listId);
		if (!result.ok) throw new Error('Expected status list');
		const expected = Buffer.alloc(16384, 0xff);
		expected[0] = 0x7e;
		expected[1] = 0xfe;
		expected[16383] = 0x7f;
		expect(inflateSync(Buffer.from(result.val.lst, 'base64url'))).toEqual(expected);
	});

	it('publishes an existing list with no eligible entries as entirely invalid', async () => {
		const now = Math.floor(Date.now() / 1000);
		const query = {
			leftJoin: vi.fn().mockReturnThis(),
			select: vi.fn().mockReturnThis(),
			addSelect: vi.fn().mockReturnThis(),
			where: vi.fn().mockReturnThis(),
			getRawMany: vi.fn().mockResolvedValue([
				{ idx: 0, revoked: 0, maintenanceExp: now, userRevoked: 0 },
				{ idx: 7, revoked: 1, maintenanceExp: now + 60, userRevoked: 0 },
				{ idx: 8, revoked: 0, maintenanceExp: now + 60, userRevoked: null },
				{ idx: 131071, revoked: 0, maintenanceExp: now + 60, userRevoked: 1 },
			]),
		};
		mocks.repository.createQueryBuilder.mockReturnValue(query);
		const result = await getWalletProviderStatusList(listId);
		if (!result.ok) throw new Error('Expected status list');
		expect(result.val.bits).toBe(1);
		// Decode with native zlib and inspect bytes independently of OWF.
		expect(inflateSync(Buffer.from(result.val.lst, 'base64url'))).toEqual(Buffer.alloc(16384, 0xff));
	});

	it.each([-1, 0.5, 131072])('fails publication for invalid eligible index %s', async (idx) => {
		const query = {
			leftJoin: vi.fn().mockReturnThis(),
			select: vi.fn().mockReturnThis(),
			addSelect: vi.fn().mockReturnThis(),
			where: vi.fn().mockReturnThis(),
			getRawMany: vi.fn().mockResolvedValue([{ idx, revoked: 0, maintenanceExp: Math.floor(Date.now() / 1000) + 60, userRevoked: 0 }]),
		};
		mocks.repository.createQueryBuilder.mockReturnValue(query);
		expect((await getWalletProviderStatusList(listId)).val).toBe(WalletProviderStatusErr.DB_ERR);
	});

	it('returns NOT_EXISTS when no entries exist', async () => {
		const query = {
			leftJoin: vi.fn().mockReturnThis(),
			select: vi.fn().mockReturnThis(),
			addSelect: vi.fn().mockReturnThis(),
			where: vi.fn().mockReturnThis(),
			getRawMany: vi.fn().mockResolvedValue([]),
		};
		mocks.repository.createQueryBuilder.mockReturnValue(query);
		expect((await getWalletProviderStatusList(listId)).val).toBe(WalletProviderStatusErr.NOT_EXISTS);
	});

	it('generates the join against the indexed database user identifier', async () => {
		const source = new DataSource({
			type: 'mysql',
			database: 'status_test',
			entities: [UserEntity, WebauthnCredentialEntity, WalletProviderStatusListEntryEntity],
		});
		// Build real MySQL metadata/query SQL without opening a database connection.
		await (source as unknown as { buildMetadatas(): Promise<void> }).buildMetadatas();
		const builder = source.getRepository(WalletProviderStatusListEntryEntity).createQueryBuilder('entry');
		mocks.repository.createQueryBuilder.mockReturnValue(builder);
		vi.spyOn(builder, 'getRawMany').mockResolvedValue([]);
		await getWalletProviderStatusList(listId);
		expect(builder.getSql()).toContain('`account`.`webauthnUserHandle` = `entry`.`accountId`');
		const user = source.getMetadata(UserEntity);
		expect(user.indices.some((index) => index.isUnique && index.columns.some((column) => column.propertyName === 'uuid'))).toBe(true);
		const entry = source.getMetadata(WalletProviderStatusListEntryEntity);
		expect(entry.foreignKeys).toHaveLength(0);
		expect(entry.indices.some((index) => index.columns.some((column) => column.propertyName === 'accountId'))).toBe(true);
	});
});
