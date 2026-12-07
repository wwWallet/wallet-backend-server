import { createHash } from 'node:crypto';
import { createStatusListIndexAllocator } from '@owf/token-status-list';

export class StatusListPermutationCache {
	private readonly orders = new Map<string, Promise<Readonly<Uint32Array>>>();

	constructor(
		private readonly length: number,
		private readonly maxLists: number,
	) {}

	get(listId: string, seed: () => Uint8Array): Promise<Readonly<Uint32Array>> {
		const cached = this.orders.get(listId);
		if (cached) this.orders.delete(listId);
		const order = cached ?? this.build(seed());
		this.orders.set(listId, order);
		if (this.orders.size > this.maxLists) {
			const oldest = this.orders.keys().next();
			if (!oldest.done) this.orders.delete(oldest.value);
		}
		if (!cached) {
			void order.catch(() => {
				if (this.orders.get(listId) === order) this.orders.delete(listId);
			});
		}
		return order;
	}

	private async build(seed: Uint8Array): Promise<Readonly<Uint32Array>> {
		const allocator = await createStatusListIndexAllocator(
			{ length: this.length, seed },
			{
				hasher: (data) =>
					createHash('sha256')
						.update(typeof data === 'string' ? data : Buffer.from(data))
						.digest(),
			},
		);
		return Uint32Array.from({ length: this.length }, () => allocator.next());
	}
}
