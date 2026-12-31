import type { DescEnum } from '@bufbuild/protobuf';
import * as _ from 'lodash-es';

import type { FieldConditionFn } from '#lib/types/components/form.svelte';
import {
	type KeyType,
	KeyTypeSchema
} from '#proto/otpki/common/core/key/v1/key_pb';
import {
	type SignatureAlgorithm,
	SignatureAlgorithmSchema
} from '#proto/otpki/common/x509/v1/x509_pb';

import { getCachedData, RESET_TO_DEFAULT } from './form-conditions';
import { checkPathInObj, getEnumOptions } from './protobuf-forms';

// Surprisingly the most efficient way to do this
// Tried mapping everything, this file got way too complicated, this is better
function family(memberName: string): string {
	if (memberName.startsWith('ECDSA')) return 'ECDSA';
	if (memberName.includes('RSA')) return 'RSA';
	return memberName
		.split('_')
		.filter((word) => word !== 'PURE' && word !== 'WITH')
		.join('');
}

function indexEnum<T extends number>(schema: DescEnum) {
	const numbers = new Set<number>();
	const byName = new Map<string, T>();
	const families = new Map<T, string>();
	const byFamily = new Map<string, T[]>();
	for (const { name, localName, number } of schema.values) {
		numbers.add(number);
		byName.set(name, number as T);
		byName.set(localName, number as T);
		if (!number) continue;
		const fam = family(localName);
		families.set(number as T, fam);
		byFamily.set(fam, [...(byFamily.get(fam) ?? []), number as T]);
	}
	return {
		byFamily,
		options: getEnumOptions(schema),
		// Accepts numbers, proto names and TS member names
		coerce(value: unknown): T | undefined {
			if (typeof value === 'string') return byName.get(value);
			if (typeof value === 'number' || typeof value === 'bigint') {
				return numbers.has(Number(value)) ? (Number(value) as T) : undefined;
			}
			return undefined;
		},
		familyOf(value: unknown): string | undefined {
			const num = this.coerce(value);
			return num === undefined ? undefined : families.get(num);
		}
	};
}

const keyTypes = indexEnum<KeyType>(KeyTypeSchema);
const sigAlgos = indexEnum<SignatureAlgorithm>(SignatureAlgorithmSchema);

for (const v of SignatureAlgorithmSchema.values) {
	if (v.number && !keyTypes.byFamily.has(family(v.localName))) {
		console.warn(`No key type maps to ${v.name}`);
	}
}

// Union across one or many key types
function allowedSignatureAlgorithms(
	keyTypeValues: unknown
): SignatureAlgorithm[] {
	return _.uniq(
		_.castArray(keyTypeValues ?? []).flatMap((kt) => {
			const fam = keyTypes.familyOf(kt);
			return fam ? (sigAlgos.byFamily.get(fam) ?? []) : [];
		})
	);
}

// Filtered on the full option set so labels stay stable
function filterOptions<T extends number>(
	index: {
		options: Record<string, string>;
		coerce: (value: unknown) => T | undefined;
	},
	allowed: readonly T[]
): Record<string, string> {
	const set = new Set<T | undefined>(allowed);
	return _.pickBy(index.options, (protoName) =>
		set.has(index.coerce(protoName))
	);
}

function restrictSignatureAlgorithm(
	allowed: SignatureAlgorithm[],
	fieldValue: unknown
) {
	const current = sigAlgos.coerce(fieldValue);
	const stale = !!current && !allowed.includes(current);
	return {
		options: filterOptions(sigAlgos, allowed),
		...(stale ? { value: RESET_TO_DEFAULT } : {})
	};
}

export const keyAlgorithmConditions = {
	// Scope signature algorithm options to in form key types
	signatureAlgorithmForKeyTypes(keyTypesField: string): FieldConditionFn {
		const fn: FieldConditionFn = (data, fieldValue) => {
			const selected = _.castArray(
				checkPathInObj(data, keyTypesField) ?? []
			).filter(Boolean);
			if (selected.length === 0) return {};
			return restrictSignatureAlgorithm(
				allowedSignatureAlgorithms(selected),
				fieldValue
			);
		};
		fn.deps = [keyTypesField];
		return fn;
	},

	// Scope signature algorithm options by a foreign key record
	signatureAlgorithmForKeyRecord(
		sourceField: string,
		keyTypeField: string = 'keyType'
	): FieldConditionFn {
		return (data, fieldValue, queryClient, fieldOptions) => {
			const ids = _.castArray(checkPathInObj(data, sourceField) ?? [])
				.filter(Boolean)
				.map(_.toString);
			if (ids.length === 0) return {};
			const records = getCachedData(
				queryClient,
				fieldOptions,
				sourceField
			).filter((record) => ids.includes(_.toString(_.get(record, 'id'))));
			// Cold cache stays unrestricted rather than guessing
			if (records.length === 0) return {};
			const allowed = allowedSignatureAlgorithms(
				records.map((record) => _.get(record, keyTypeField))
			);
			if (allowed.length === 0) return {};
			return {
				...restrictSignatureAlgorithm(allowed, fieldValue),
				foreign: true
			};
		};
	}
};
