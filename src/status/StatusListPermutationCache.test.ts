import { describe, expect, it, vi } from 'vitest';
import { StatusListPermutationCache } from './StatusListPermutationCache';

describe('status list permutation cache', () => {
	it('shares in-flight calculations and rebuilds the same order after eviction', async () => {
		const cache = new StatusListPermutationCache(32, 1);
		const seed = vi.fn(() => Buffer.alloc(32, 21));
		const first = cache.get('first', seed);
		expect(cache.get('first', seed)).toBe(first);
		expect(seed).toHaveBeenCalledTimes(1);
		const order = await first;
		expect(new Set(order).size).toBe(32);
		await cache.get('second', () => Buffer.alloc(32, 42));
		const rebuilt = cache.get('first', seed);
		expect(rebuilt).not.toBe(first);
		expect(await rebuilt).toEqual(order);
		expect(seed).toHaveBeenCalledTimes(2);
	});
});
