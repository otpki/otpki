<script lang="ts">
	import {
		ChevronRight,
		CircleAlert,
		FileInput,
		LoaderCircle,
		ShieldCheck
	} from '@lucide/svelte';
	import { isEqual } from 'lodash-es';
	import { untrack } from 'svelte';
	import type { SuperForm } from 'sveltekit-superforms';

	import CSRDetails from '#lib/components/pki/CSRDetails.svelte';
	import { Badge } from '#lib/components/shadcn/ui/badge';
	import type { FileUploadFieldConfig } from '#lib/types/components/form.svelte';
	import {
		attributes,
		type CsrAttr,
		mergeAttributes
	} from '#lib/utils/csr-attributes';
	import { parseCSRDer, type ParsedCSR } from '#lib/utils/csr-parser';
	import { useConditionEvaluator } from '#lib/utils/form-conditions';
	import { normalizePKCS10 } from '#lib/utils/pkcs10';

	import FileTextUploadField from './FileTextUploadField.svelte';

	interface Props {
		value?: File | File[] | undefined;
		config?: FileUploadFieldConfig;
		onchange?(value: File | File[] | undefined): void;
		textEntryPlaceholder?: string;
		disabled?: boolean;
		id?: string;
		form?: SuperForm<Record<string, unknown>>;
		fieldError?: unknown;
		showPopulateButton?: boolean;
	}

	let {
		value = $bindable(),
		config = {},
		onchange = () => {},
		textEntryPlaceholder,
		disabled,
		id,
		form,
		fieldError,
		showPopulateButton = false
	}: Props = $props();

	const evaluator = useConditionEvaluator();

	let parsedCSR = $state<ParsedCSR | null>(null);
	let parseError = $state<string | null>(null);
	let isParsing = $state(false);
	let showDetails = $state(false);
	let lastParsedFile: File | null = null;
	const attributeFields = [
		'subjectDnAttributes',
		'subjectAlternativeNameAttributes'
	] as const;
	const policies = $derived(
		attributeFields.map(
			(field) => evaluator?.result(`providerConfig.${field}`)?.props
		)
	);
	let previousDefaults: ParsedCSR['endEntityDefaults'] | undefined;
	let previousPolicies: typeof policies | undefined;
	const populated: Partial<
		Record<
			(typeof attributeFields)[number],
			{ original: CsrAttr[]; applied: CsrAttr[] }
		>
	> = {};

	async function parseFile(file: File) {
		isParsing = true;
		parseError = null;
		try {
			const bytes = new Uint8Array(await file.arrayBuffer());
			const result = await normalizePKCS10(bytes);
			if (file !== lastParsedFile) return;
			if (result.isValid && result.derBytes) {
				const parsed = await parseCSRDer(result.derBytes);
				if (file === lastParsedFile) parsedCSR = parsed;
			} else {
				parsedCSR = null;
				parseError = result.error || 'Invalid PKCS#10 CSR';
			}
		} catch (e) {
			if (file !== lastParsedFile) return;
			parsedCSR = null;
			parseError = e instanceof Error ? e.message : 'Failed to parse CSR';
		} finally {
			if (file === lastParsedFile) isParsing = false;
		}
	}

	$effect(() => {
		if (value instanceof File) {
			if (value !== lastParsedFile) {
				lastParsedFile = value;
				parseFile(value);
			}
		} else if (!value) {
			parsedCSR = null;
			parseError = null;
			lastParsedFile = null;
			isParsing = false;
		}
	});

	$effect(() => {
		if (!showPopulateButton || !form) return;
		const defaults = parsedCSR?.endEntityDefaults;
		const requestChanged = !isEqual(defaults, previousDefaults);
		if (!requestChanged && isEqual(policies, previousPolicies)) return;
		previousDefaults = defaults;
		previousPolicies = policies;
		if (defaults || Object.keys(populated).length)
			untrack(() => populateFromCSR(requestChanged));
	});

	function populateFromCSR(includeIdentity: boolean) {
		if (!form?.form) return;
		const { providerConfig, email, displayName } =
			parsedCSR?.endEntityDefaults ?? {};
		form.form.update((data: Record<string, unknown>) => {
			const config = { ...(data.providerConfig as Record<string, unknown>) };
			for (const [index, field] of attributeFields.entries()) {
				const current = attributes(config[field]);
				const previous = populated[field];
				// Roll back only rows that still hold the value copied from the CSR.
				const original = previous
					? current.flatMap((row, i) => {
							if (!isEqual(row, previous.applied[i])) return [row];
							return previous.original[i] ? [previous.original[i]] : [];
						})
					: current;
				const applied = mergeAttributes(
					original,
					providerConfig?.[field],
					policies[index]
				);
				if (!isEqual(applied, original))
					populated[field] = { original, applied };
				else delete populated[field];
				if (!isEqual(applied, current)) config[field] = applied;
			}
			return {
				...data,
				...(includeIdentity && email && !data.email && { email }),
				...(includeIdentity &&
					displayName &&
					!data.displayName && { displayName }),
				providerConfig: config
			};
		});
	}

	const csrSummary = $derived.by(() => {
		if (!parsedCSR) return [];
		const parts: string[] = [];
		if (parsedCSR.subject.commonName)
			parts.push(`CN: ${parsedCSR.subject.commonName}`);
		if (parsedCSR.subject.organization?.length)
			parts.push(`O: ${parsedCSR.subject.organization[0]}`);
		const sanExt = parsedCSR.extensions.find((e) => e.oid === '2.5.29.17');
		const sanCount = Array.isArray(sanExt?.value) ? sanExt.value.length : 0;
		if (sanCount > 0) parts.push(`${sanCount} SAN${sanCount > 1 ? 's' : ''}`);
		parts.push(
			parsedCSR.publicKey.algorithm +
				(parsedCSR.publicKey.keySize ? ` ${parsedCSR.publicKey.keySize}` : '') +
				(parsedCSR.publicKey.curve ? ` ${parsedCSR.publicKey.curve}` : '')
		);
		return parts;
	});
</script>

<FileTextUploadField
	bind:value
	{config}
	{onchange}
	{textEntryPlaceholder}
	{disabled}
	{id}
/>

{#if fieldError}
	<div class="mt-1 text-sm text-destructive">
		{fieldError}
	</div>
{/if}

{#if isParsing}
	<div class="mt-3 flex items-center gap-2 text-sm text-muted-foreground">
		<LoaderCircle class="h-4 w-4 animate-spin" />
		Parsing CSR...
	</div>
{/if}

{#if parseError && !isParsing}
	<div
		class="mt-3 rounded-md border border-destructive/50 bg-destructive/5 p-3"
	>
		<div class="flex items-center gap-2 text-sm text-destructive">
			<CircleAlert class="h-4 w-4 shrink-0" />
			{parseError}
		</div>
	</div>
{/if}

{#if parsedCSR && !isParsing}
	<div class="mt-3 space-y-2 rounded-md border bg-muted/30 p-3">
		<div class="flex flex-wrap items-center gap-2">
			<ShieldCheck
				class="h-4 w-4 shrink-0 text-green-600 dark:text-green-500"
			/>
			<span class="text-sm font-medium">Valid PKCS#10 CSR</span>
			{#each csrSummary as part (part)}
				<Badge variant="secondary" class="text-xs">{part}</Badge>
			{/each}
		</div>

		<div class="flex items-center gap-3">
			<button
				type="button"
				class="flex cursor-pointer items-center gap-1 text-xs text-muted-foreground transition-colors hover:text-foreground"
				onclick={() => (showDetails = !showDetails)}
			>
				<ChevronRight
					class={`h-3 w-3 transition-transform duration-200 ${showDetails ? 'rotate-90' : ''}`}
				/>
				{showDetails ? 'Hide' : 'View'} Details
			</button>
			{#if showPopulateButton && form?.form}
				<span class="cursor-default text-xs text-muted-foreground"> | </span>
				<button
					type="button"
					class="flex cursor-pointer items-center gap-1 text-xs text-muted-foreground transition-colors hover:text-foreground"
					onclick={() => populateFromCSR(true)}
				>
					<FileInput class="h-3 w-3" />
					Populate Fields
				</button>
			{/if}
		</div>

		{#if showDetails}
			<div class="rounded-md border bg-background p-3">
				<CSRDetails csr={parsedCSR} />
			</div>
		{/if}
	</div>
{/if}
