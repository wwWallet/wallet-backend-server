import { StatusList, StatusType } from '@owf/token-status-list';

export type EncodedStatusList = {
	bits: 1;
	lst: string;
};

/** Encode a one-bit list with unallocated positions and padding marked invalid. */
export function encodeStatusList(capacity: number, validIndices: Iterable<number>): EncodedStatusList {
	if (!Number.isSafeInteger(capacity) || capacity <= 0) {
		throw new RangeError('Invalid status list capacity');
	}

	const paddedCapacity = Math.ceil(capacity / 8) * 8;
	const list = new StatusList(new Array<number>(paddedCapacity).fill(StatusType.Invalid), 1);
	for (const idx of validIndices) {
		if (!Number.isInteger(idx) || idx < 0 || idx >= capacity) {
			throw new RangeError('Invalid status list index');
		}
		list.setStatus(idx, StatusType.Valid);
	}
	return { bits: 1, lst: Buffer.from(list.compressStatusListToBytes()).toString('base64url') };
}
