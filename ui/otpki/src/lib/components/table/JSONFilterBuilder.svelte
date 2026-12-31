<script lang="ts">
	import type { DescField, DescMessage } from '@bufbuild/protobuf';
	import { ChevronDownIcon, PlusIcon, XIcon } from '@lucide/svelte';
	import _ from 'lodash';

	import Combobox from '#lib/components/form/Combobox.svelte';
	import { Button } from '#lib/components/shadcn/ui/button';
	import { Input } from '#lib/components/shadcn/ui/input';
	import * as Select from '#lib/components/shadcn/ui/select';
	import {
		type DerivedFieldType,
		deriveFieldType,
		formatFieldLabel,
		getEnumOptions
	} from '#lib/utils/protobuf-forms';
	import { cn } from '#lib/utils/shadcn';

	interface FieldCondition {
		id: string;
		path: string;
		fieldType: DerivedFieldType;
		operator: string;
		value: string;
		enumOptions?: Record<string, string>;
	}

	interface FieldSchema {
		name: string;
		path: string;
		fieldType: DerivedFieldType;
		enumOptions?: Record<string, string>;
		children?: FieldSchema[];
	}

	interface Props {
		fieldDescriptor: DescField;
		onQueryChange: (jsonPath: string) => void;
		placeholder?: string;
	}

	let {
		fieldDescriptor,
		onQueryChange,
		placeholder = 'Value...'
	}: Props = $props();

	const ANY_FIELD = '__any__';

	const fieldSchema = $derived(extractSchema(fieldDescriptor));
	const flattenedFields = $derived(flattenSchema(fieldSchema));
	const stringFields = $derived(
		flattenedFields.filter((f) => f.fieldType === 'string')
	);

	// Add "All Values" as first option if string fields exist
	const selectableFields = $derived<FieldSchema[]>(
		stringFields.length > 0
			? [
					{ name: 'All Values', path: ANY_FIELD, fieldType: 'string' },
					...flattenedFields
				]
			: flattenedFields
	);

	let conditions = $state<FieldCondition[]>([]);
	let prevDescriptor: DescField | null = null;

	$effect(() => {
		if (prevDescriptor !== null && prevDescriptor !== fieldDescriptor) {
			conditions = [];
			onQueryChange('');
		}
		prevDescriptor = fieldDescriptor;
	});

	function extractSchema(field: DescField, parentPath = ''): FieldSchema[] {
		const schemas: FieldSchema[] = [];
		const buildPath = (name: string) =>
			parentPath ? `${parentPath}.${name}` : name;

		if (field.fieldKind === 'list') {
			if (field.listKind === 'message' && field.message) {
				return extractMessageSchema(field.message, parentPath);
			} else if (field.listKind === 'enum' && field.enum) {
				schemas.push({
					name: field.name,
					path: buildPath(field.name),
					fieldType: 'enum',
					enumOptions: getEnumOptions(field.enum)
				});
			} else {
				schemas.push({
					name: field.name,
					path: buildPath(field.name),
					fieldType: deriveFieldType(field)
				});
			}
		} else if (field.fieldKind === 'message' && field.message) {
			const children = extractMessageSchema(
				field.message,
				buildPath(field.name)
			);
			if (children.length > 0) {
				schemas.push({
					name: field.name,
					path: buildPath(field.name),
					fieldType: 'unknown',
					children
				});
			}
		} else if (field.fieldKind === 'enum' && field.enum) {
			schemas.push({
				name: field.name,
				path: buildPath(field.name),
				fieldType: 'enum',
				enumOptions: getEnumOptions(field.enum)
			});
		} else {
			schemas.push({
				name: field.name,
				path: buildPath(field.name),
				fieldType: deriveFieldType(field)
			});
		}
		return schemas;
	}

	function extractMessageSchema(
		message: DescMessage,
		parentPath = ''
	): FieldSchema[] {
		const schemas: FieldSchema[] = [];
		for (const field of message.fields) {
			const fieldPath = parentPath ? `${parentPath}.${field.name}` : field.name;
			if (field.fieldKind === 'message' && field.message) {
				const typeName = field.message.typeName;
				if (typeName.includes('Timestamp')) {
					schemas.push({
						name: field.name,
						path: fieldPath,
						fieldType: 'timestamp'
					});
				} else if (typeName.includes('Duration')) {
					schemas.push({
						name: field.name,
						path: fieldPath,
						fieldType: 'duration'
					});
				} else {
					const children = extractMessageSchema(field.message, fieldPath);
					schemas.push({
						name: field.name,
						path: fieldPath,
						fieldType: 'unknown',
						children
					});
				}
			} else if (field.fieldKind === 'enum' && field.enum) {
				schemas.push({
					name: field.name,
					path: fieldPath,
					fieldType: 'enum',
					enumOptions: getEnumOptions(field.enum)
				});
			} else {
				schemas.push({
					name: field.name,
					path: fieldPath,
					fieldType: deriveFieldType(field)
				});
			}
		}
		return schemas;
	}

	function flattenSchema(
		schemas: FieldSchema[],
		result: FieldSchema[] = []
	): FieldSchema[] {
		for (const schema of schemas) {
			if (schema.children?.length) flattenSchema(schema.children, result);
			else if (schema.fieldType !== 'unknown') result.push(schema);
		}
		return result;
	}

	function getOperatorsForType(
		fieldType: DerivedFieldType
	): { label: string; value: string }[] {
		switch (fieldType) {
			case 'string':
				return [
					{ label: 'Contains', value: 'contains' },
					{ label: 'Equals', value: 'equals' },
					{ label: 'Starts With', value: 'startsWith' },
					{ label: 'Ends With', value: 'endsWith' }
				];
			case 'int':
			case 'double':
				return [
					{ label: 'Equals', value: 'equals' },
					{ label: '>', value: 'gt' },
					{ label: '>=', value: 'gte' },
					{ label: '<', value: 'lt' },
					{ label: '<=', value: 'lte' }
				];
			case 'enum':
				return [
					{ label: 'Equals', value: 'equals' },
					{ label: 'Not Equals', value: 'notEquals' }
				];
			case 'bool':
				return [{ label: 'Equals', value: 'equals' }];
			default:
				return [
					{ label: 'Contains', value: 'contains' },
					{ label: 'Equals', value: 'equals' }
				];
		}
	}

	function getField(path: string): FieldSchema | undefined {
		return selectableFields.find((f) => f.path === path);
	}

	function addCondition() {
		const first = selectableFields[0];
		if (!first) return;
		conditions = [
			...conditions,
			{
				id: crypto.randomUUID(),
				path: first.path,
				fieldType: first.fieldType,
				operator: getOperatorsForType(first.fieldType)[0]?.value || 'contains',
				value: '',
				enumOptions: first.enumOptions
			}
		];
	}

	function removeCondition(id: string) {
		conditions = conditions.filter((c) => c.id !== id);
		emitQueryChange();
	}

	function updateConditionField(id: string, path: string) {
		const field = getField(path);
		if (!field) return;
		conditions = conditions.map((c) =>
			c.id !== id
				? c
				: {
						...c,
						path,
						fieldType: field.fieldType,
						operator:
							getOperatorsForType(field.fieldType)[0]?.value || 'equals',
						value: '',
						enumOptions: field.enumOptions
					}
		);
		emitQueryChange();
	}

	function updateConditionOperator(id: string, operator: string) {
		conditions = conditions.map((c) => (c.id === id ? { ...c, operator } : c));
		emitQueryChange();
	}

	function updateConditionValue(id: string, value: string) {
		conditions = conditions.map((c) => (c.id === id ? { ...c, value } : c));
		debouncedEmitQueryChange();
	}

	function buildJsonPath(): string {
		const valid = conditions.filter((c) => c.value.trim() !== '');
		if (valid.length === 0) return '';

		const parts = valid
			.map((c) => {
				const escaped = escapeRegex(c.value);

				// "All Values" searches all string fields with OR
				if (c.path === ANY_FIELD) {
					if (stringFields.length === 0) return '';
					const orParts = stringFields.map(
						(f) => `@.${f.path} like_regex ".*${escaped}.*" flag "i"`
					);
					return orParts.length === 1
						? orParts[0]
						: `(${orParts.join(' || ')})`;
				}

				const fp = `@.${c.path}`;

				if (c.fieldType === 'enum') {
					const num = c.enumOptions
						? Object.entries(c.enumOptions).findIndex(
								([_, v]) => v === c.value
							) + 1
						: c.value;
					return c.operator === 'notEquals'
						? `${fp} != ${num}`
						: `${fp} == ${num}`;
				}
				if (c.fieldType === 'int' || c.fieldType === 'double') {
					const ops: Record<string, string> = {
						gt: '>',
						gte: '>=',
						lt: '<',
						lte: '<='
					};
					return `${fp} ${ops[c.operator] || '=='} ${c.value}`;
				}
				if (c.fieldType === 'bool') return `${fp} == ${c.value}`;

				if (c.operator === 'equals') return `${fp} == "${escaped}"`;
				if (c.operator === 'startsWith')
					return `${fp} like_regex "^${escaped}.*" flag "i"`;
				if (c.operator === 'endsWith')
					return `${fp} like_regex ".*${escaped}$" flag "i"`;
				return `${fp} like_regex ".*${escaped}.*" flag "i"`;
			})
			.filter(Boolean);

		if (parts.length === 0) return '';

		const isArray =
			fieldDescriptor.fieldKind === 'list' &&
			fieldDescriptor.listKind === 'message';
		return isArray
			? `$[*] ? (${parts.join(' && ')})`
			: `$ ? (${parts.join(' && ')})`;
	}

	function escapeRegex(value: string): string {
		return value
			.replace(/\\/g, '\\\\\\\\') // literal backslash
			.replace(/"/g, '\\"') // JSON string delim
			.replace(/[.?+*[\](){}|^$]/g, '\\\\$&'); // meta
	}

	function emitQueryChange() {
		onQueryChange(buildJsonPath());
	}

	const debouncedEmitQueryChange = _.debounce(emitQueryChange, 300);

	function renderEnumOptions(opts: Record<string, string> | undefined) {
		if (!opts) return [];
		return Object.entries(opts)
			.filter(([k]) => !k.toLowerCase().includes('unspecified'))
			.map(([label, value]) => ({ label, value }));
	}
</script>

<div class="flex flex-col gap-2">
	{#each conditions as condition (condition.id)}
		{@const field = getField(condition.path)}
		<div class="flex flex-wrap items-center gap-2">
			<Select.Root
				type="single"
				value={condition.path}
				onValueChange={(v) => v && updateConditionField(condition.id, v)}
			>
				<Select.Trigger class="h-9 w-40"
					><span class="truncate"
						>{formatFieldLabel(field?.name ?? condition.path)}</span
					></Select.Trigger
				>
				<Select.Content>
					{#each selectableFields as f (f.path)}
						<Select.Item value={f.path} label={formatFieldLabel(f.name)}
							>{formatFieldLabel(f.name)}</Select.Item
						>
					{/each}
				</Select.Content>
			</Select.Root>

			<Select.Root
				type="single"
				value={condition.operator}
				onValueChange={(v) => v && updateConditionOperator(condition.id, v)}
			>
				<Select.Trigger class="h-9 w-32"
					><span class="truncate"
						>{getOperatorsForType(condition.fieldType).find(
							(o) => o.value === condition.operator
						)?.label || condition.operator}</span
					></Select.Trigger
				>
				<Select.Content>
					{#each getOperatorsForType(condition.fieldType) as op (op.value)}
						<Select.Item value={op.value} label={op.label}
							>{op.label}</Select.Item
						>
					{/each}
				</Select.Content>
			</Select.Root>

			{#if condition.fieldType === 'enum' && condition.enumOptions}
				<div class="w-44">
					<Combobox
						options={renderEnumOptions(condition.enumOptions)}
						value={condition.value || undefined}
						onSelectItem={(v: string) => updateConditionValue(condition.id, v)}
						onDeselectItem={() => updateConditionValue(condition.id, '')}
						selectHelpText="Select..."
						searchHelpText="Search..."
					>
						{#snippet triggerBtn()}
							<div
								class="flex h-9 w-full items-center justify-between gap-2 rounded-md border border-input bg-transparent px-3 text-sm shadow-xs dark:bg-input/30 dark:hover:bg-input/50"
							>
								<span
									class={cn(
										!condition.value
											? 'text-muted-foreground'
											: 'text-foreground',
										'min-w-0 truncate'
									)}
								>
									{condition.value
										? Object.entries(condition.enumOptions || {}).find(
												([_, v]) => v === condition.value
											)?.[0] || condition.value
										: 'Select...'}
								</span>
								<ChevronDownIcon class="size-4 shrink-0 opacity-50" />
							</div>
						{/snippet}
					</Combobox>
				</div>
			{:else if condition.fieldType === 'bool'}
				<Select.Root
					type="single"
					value={condition.value}
					onValueChange={(v) => v && updateConditionValue(condition.id, v)}
				>
					<Select.Trigger class="h-9 w-24"
						><span class="truncate capitalize"
							>{condition.value || 'Select...'}</span
						></Select.Trigger
					>
					<Select.Content>
						<Select.Item value="true" label="True">True</Select.Item>
						<Select.Item value="false" label="False">False</Select.Item>
					</Select.Content>
				</Select.Root>
			{:else if condition.fieldType === 'int' || condition.fieldType === 'double'}
				<Input
					type="number"
					step={condition.fieldType === 'double' ? 'any' : '1'}
					class="h-9 w-32 bg-transparent"
					value={condition.value}
					oninput={(e) =>
						updateConditionValue(condition.id, e.currentTarget.value)}
					{placeholder}
				/>
			{:else}
				<Input
					type="text"
					class="h-9 w-44 bg-transparent"
					value={condition.value}
					oninput={(e) =>
						updateConditionValue(condition.id, e.currentTarget.value)}
					{placeholder}
				/>
			{/if}

			<Button
				variant="ghost"
				size="icon"
				class="h-7 w-7"
				onclick={() => removeCondition(condition.id)}
				><XIcon class="h-4 w-4" /></Button
			>
		</div>
	{/each}

	{#if selectableFields.length > 0}
		<Button variant="outline" size="sm" class="w-fit" onclick={addCondition}
			><PlusIcon class="mr-1 h-3 w-3" />Add Condition</Button
		>
	{:else}
		<span class="text-sm text-muted-foreground">No filterable fields</span>
	{/if}
</div>
