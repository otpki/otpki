import type { DescField, DescMessage } from '@bufbuild/protobuf';
import {
	type Duration,
	type Timestamp,
	timestampMs
} from '@bufbuild/protobuf/wkt';
import type { Component } from 'svelte';

import ArrayCell from '#lib/components/table/ArrayCell.svelte';
import BooleanCell from '#lib/components/table/BooleanCell.svelte';
import CompoundKeyCell from '#lib/components/table/CompoundKeyCell.svelte';
import ForeignKeyCell from '#lib/components/table/ForeignKeyCell.svelte';
import UUIDCell from '#lib/components/table/UUIDCell.svelte';
import {
	type CellRenderer,
	type ColumnConfig,
	type ColumnOptions,
	COMPOUND_ROW_KEY
} from '#lib/types/components/table.svelte';

import { goZeroTime, noExpirationTime } from './formatters';
import { formatFieldLabel } from './protobuf-forms';

export function generateColumnsFromSchema<T extends DescMessage>(
	schema: T,
	options: ColumnOptions = {}
): ColumnConfig[] {
	// NOTE: Leave include default undefined, otherwise we can't tell an intentional empty array from one not provided
	const {
		exclude = [],
		include,
		hide,
		labelMap = {},
		customRenderers = {},
		positions = {},
		foreignKeys = {},
		groups = {},
		compoundKeys
	} = options;
	const columns: ColumnConfig[] = [];
	const fields = schema.fields;
	const groupOf = new Map<string, string>();
	for (const [label, members] of Object.entries(groups)) {
		for (const member of members) {
			groupOf.set(member, label);
		}
	}

	const compoundIdKey = compoundKeys?.idKey ?? 'id';
	const compoundNameKey = compoundKeys?.nameKey;
	const compoundFallbackNameKeys = compoundKeys?.fallbackNameKeys ?? [];

	for (const field of fields) {
		const fieldName = field.name;
		const jsonName = field.jsonName || field.localName || fieldName; // Once we get the message, we should be using json-form here on out

		// Relabel header if in label map
		const displayName = labelMap?.[jsonName]
			? labelMap[jsonName]
			: formatFieldLabel(fieldName); // Human readable formatting for table header

		// Skip if excluded
		if (exclude.includes(jsonName)) {
			continue;
		}

		// Skip if include list is provided and field is not included
		if (include && !include.includes(jsonName)) {
			continue;
		}

		const column: ColumnConfig = {
			key: jsonName,
			accessorKey: jsonName,
			header: displayName,
			enableSorting: false,
			startHidden: hide?.includes(jsonName),
			sortKey: fieldName, // Column name w/ PaginationRequest.sort
			position: positions[jsonName],
			fieldDescriptor: field
		};

		const groupLabel = groupOf.get(jsonName);
		if (groupLabel) {
			column.group = groupLabel;
		}

		// Check for foreign keys map
		if (foreignKeys[jsonName]) {
			column.cell = (value: unknown) => ({
				component: ForeignKeyCell as unknown as Component<
					Record<string, unknown>
				>,
				props: { value, mapping: foreignKeys[jsonName] }
			});
		} else if (customRenderers[jsonName]) {
			// Custom renderer check
			column.cell = customRenderers[jsonName];
		} else {
			// Default renderer
			column.cell = getDefaultRenderer(field);
		}

		columns.push(column);
	}

	// Positions in groups obj's array determine order
	for (const members of Object.values(groups)) {
		const slots = columns.flatMap((col, i) =>
			members.includes(col.key) ? [i] : []
		);
		const ordered = members.flatMap(
			(member) => columns.find((col) => col.key === member) ?? []
		);
		slots.forEach((slot, i) => {
			const col = ordered[i];
			if (col) columns[slot] = col;
		});
	}

	// Inject compound row identity col
	if (compoundKeys && compoundNameKey) {
		const nameField = fields.find(
			(f) => (f.jsonName || f.localName || f.name) === compoundNameKey
		);
		const idField = fields.find(
			(f) => (f.jsonName || f.localName || f.name) === compoundIdKey
		);
		const fallbackHeader = labelMap[compoundNameKey]
			? labelMap[compoundNameKey]
			: nameField
				? formatFieldLabel(nameField.name)
				: 'Identity';
		const compoundHeader = compoundKeys.header ?? fallbackHeader;
		const compoundSubHeader = labelMap[compoundIdKey]
			? labelMap[compoundIdKey]
			: idField
				? formatFieldLabel(idField.name)
				: formatFieldLabel(compoundIdKey);

		// Tap into custom renderer for the compound cell contents if configured
		const nameRenderer: CellRenderer | undefined =
			customRenderers[compoundNameKey] ??
			(nameField ? getDefaultRenderer(nameField) : undefined);

		columns.push({
			key: COMPOUND_ROW_KEY,
			header: compoundHeader,
			subHeader: compoundSubHeader,
			accessorKey: compoundNameKey,
			enableSorting: false,
			startHidden: false,
			sortKey: nameField?.name ?? compoundNameKey,
			position: compoundKeys.position ?? 0,
			fieldDescriptor: nameField,
			cell: (_value, row) => {
				const r = (row ?? {}) as Record<string, unknown>;
				const rawName = [compoundNameKey, ...compoundFallbackNameKeys]
					.map((key) => r[key])
					.find(
						(value) =>
							value !== null && value !== undefined && String(value) !== ''
					);
				let name: unknown = rawName;
				if (
					nameRenderer &&
					rawName !== null &&
					rawName !== undefined &&
					rawName !== ''
				) {
					const rendered = nameRenderer(rawName, row);
					if (typeof rendered === 'string') {
						name = rendered;
					}
				}
				return {
					component: CompoundKeyCell as unknown as Component<
						Record<string, unknown>
					>,
					props: { id: r[compoundIdKey], name }
				};
			}
		});
	}

	return columns;
}

export function parseProtoTime(value: unknown) {
	const ts = value as Timestamp;
	const protoTime = timestampMs(ts);
	if (protoTime === goZeroTime) return '-'; // - for unset
	if (protoTime === noExpirationTime) return 'No Expiration';
	return new Date(Number(ts.seconds) * 1000).toUTCString();
}

export function parseProtoDuration(value: unknown) {
	const dts = value as Duration;
	const totalSeconds = Number(dts.seconds);
	const days = Math.floor(totalSeconds / 86400);
	const hours = Math.floor((totalSeconds % 86400) / 3600);
	const minutes = Math.floor((totalSeconds % 3600) / 60);
	const seconds = totalSeconds % 60;
	const parts: string[] = [];
	if (days > 0) parts.push(`${days} day${days !== 1 ? 's' : ''}`);
	if (hours > 0) parts.push(`${hours} hour${hours !== 1 ? 's' : ''}`);
	if (minutes > 0) parts.push(`${minutes} minute${minutes !== 1 ? 's' : ''}`);
	if (seconds > 0 || parts.length === 0)
		parts.push(`${seconds} second${seconds !== 1 ? 's' : ''}`);

	return parts.join(', ');
}

// Bool cell renderer
export function parseBoolToCell(value: unknown) {
	return {
		component: BooleanCell as unknown as Component<Record<string, unknown>>,
		props: { value: Boolean(value) }
	};
}

export function parseListToArrayCell(field: DescField, value: unknown) {
	return {
		component: ArrayCell as Component,
		props: {
			items: value,
			maxDisplay: 2,
			formatter: (item: unknown) => {
				// Format individual array items based on the list's element type
				if (
					field.fieldKind === 'list' &&
					field.listKind === 'enum' &&
					field.enum
				) {
					const ev = field.enum.value[item as number];
					return ev?.localName ?? ev?.name ?? 'Invalid';
				}
				if (typeof item === 'string' && item.length > 20) {
					return `${item.substring(0, 20)}...`;
				}
				// Objects in arrays
				if (typeof item === 'object' && item !== null) {
					const typeName = (item as { $typeName?: string }).$typeName;
					return typeName ? typeName.split('.').pop() || 'Object' : '{...}';
				}
				return String(item);
			},
			// Tooltip on hover, to show pretty structure of the object.
			// NOTE: $typeName isnt useful, but is still included for now.
			// Also bigint cant be serialized in stringify
			tooltip: (item: unknown) =>
				typeof item === 'object' && item !== null
					? JSON.stringify(
							item,
							(_, v) => (typeof v === 'bigint' ? v.toString() : v),
							2
						)
					: null
		}
	};
}

// Reasonable default renderer
// It stringifies, parses enums, truncates, or replaces it with "-" when undefined/null.
function getDefaultRenderer(field: DescField): CellRenderer {
	return (value: unknown) => {
		if (value === null || value === undefined || value === '') {
			return '-';
		}

		// Use UUIDCell for 'id' fields
		if (field.name === 'id' && typeof value === 'string') {
			return {
				component: UUIDCell as unknown as Component<Record<string, unknown>>,
				props: { value }
			};
		}

		// Handle arrays/lists
		if (field.fieldKind === 'list' && Array.isArray(value)) {
			return parseListToArrayCell(field, value);
		}

		if (field.fieldKind === 'scalar' && typeof value === 'boolean') {
			return parseBoolToCell(value);
		}

		if (field.fieldKind === 'enum' && typeof value === 'number') {
			const ev = field.enum.value[value];
			return ev?.localName ?? ev?.name ?? 'Invalid';
		}

		if (field.fieldKind === 'message') {
			const typeName = (value as { $typeName?: string })?.$typeName;
			if (typeName === 'google.protobuf.Timestamp')
				return parseProtoTime(value);
			if (typeName === 'google.protobuf.Duration')
				return parseProtoDuration(value);
		}

		if (typeof value === 'string' && value.length > 50) {
			return `${value.substring(0, 50)}...`;
		}
		return String(value);
	};
}
