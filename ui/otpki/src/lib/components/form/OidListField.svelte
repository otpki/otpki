<script lang="ts">
	import { ListPlus, ListX, Plus, X } from '@lucide/svelte';

	import { Badge } from '#lib/components/shadcn/ui/badge';
	import { Button } from '#lib/components/shadcn/ui/button';
	import * as Card from '#lib/components/shadcn/ui/card';
	import { Input } from '#lib/components/shadcn/ui/input';
	import { Label } from '#lib/components/shadcn/ui/label';
	import { cn } from '#lib/utils/shadcn';

	interface Props {
		value?: string[];
		onchange?: (value: string[]) => void;
		id?: string;
		disabled?: boolean;
		required?: boolean;
		label?: string;
		fieldError?: string;
		showModeIndicator?: boolean;
		isAllowlist?: boolean;
	}

	let {
		value = $bindable(),
		onchange,
		id = 'oid-list',
		disabled = false,
		required = false,
		label = 'OID List',
		fieldError,
		showModeIndicator = true,
		isAllowlist = false
	}: Props = $props();

	// OID validation regex
	const OID_REGEX = /^([0-2])((\.0)|(\.([1-9][0-9]*)))*$/;

	let newOid = $state('');
	let newOidError = $state<string | null>(null);

	function validateOid(oid: string): boolean {
		if (!oid) {
			newOidError = 'OID cannot be empty';
			return false;
		}
		if (!OID_REGEX.test(oid)) {
			newOidError = 'Invalid OID format (e.g., 1.2.3.4)';
			return false;
		}
		if (value?.includes(oid)) {
			newOidError = 'OID already exists in the list';
			return false;
		}
		newOidError = null;
		return true;
	}

	function addOid() {
		if (validateOid(newOid)) {
			const newValue = [...(value || []), newOid];
			value = newValue;
			onchange?.(newValue);
			newOid = '';
			newOidError = null;
		}
	}

	function removeOid(oid: string) {
		const newValue = (value || []).filter((o) => o !== oid);
		value = newValue;
		onchange?.(newValue);
	}

	function handleKeyPress(event: KeyboardEvent) {
		if (event.key === 'Enter') {
			event.preventDefault();
			addOid();
		}
	}
</script>

<Card.Root
	class={cn(
		'w-full',
		fieldError && 'border-destructive',
		disabled && 'opacity-60'
	)}
>
	<Card.Header class="pb-3">
		<div class="flex items-center justify-between">
			<div class="flex items-center gap-2">
				<Label for={id} class="text-sm font-medium">
					{label}
					{#if required}
						<span class="ml-0.5 text-destructive">*</span>
					{/if}
				</Label>
				{#if showModeIndicator}
					<Badge
						variant={isAllowlist ? 'default' : 'secondary'}
						class="flex items-center gap-1"
					>
						{#if isAllowlist}
							<ListPlus class="h-3 w-3" />
							<span>Allowlist Mode</span>
						{:else}
							<ListX class="h-3 w-3" />
							<span>Denylist Mode</span>
						{/if}
					</Badge>
				{/if}
			</div>
		</div>
		{#if showModeIndicator}
			<p class="mt-1 text-xs text-muted-foreground">
				{#if isAllowlist}
					Only OIDs in this list will be allowed for CSR extension override
				{:else}
					All extensions are allowed EXCEPT those in this list
				{/if}
			</p>
		{/if}
	</Card.Header>

	<Card.Content class="space-y-3">
		<!-- For adding new OIDs -->
		<div class="flex gap-2">
			<div class="flex-1">
				<Input
					type="text"
					bind:value={newOid}
					placeholder="Enter OID (e.g., 1.2.3.4)"
					{disabled}
					onkeypress={handleKeyPress}
					class={cn(
						'flex-1',
						newOidError && 'border-destructive focus:ring-destructive',
						disabled && 'cursor-not-allowed bg-muted/50'
					)}
				/>
				{#if newOidError}
					<p class="mt-1 text-xs text-destructive">{newOidError}</p>
				{/if}
			</div>
			<Button
				type="button"
				variant="outline"
				size="icon"
				onclick={addOid}
				{disabled}
			>
				<Plus class="h-4 w-4" />
			</Button>
		</div>

		<!-- List of OIDs -->
		{#if value && value.length > 0}
			<div class="space-y-2">
				{#each value as oid, i (i)}
					<div
						class={cn(
							'flex items-center justify-between rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 transition-colors dark:border-slate-700 dark:bg-slate-950/20',
							isAllowlist
								? 'border-green-200 dark:border-green-900'
								: 'border-blue-200 dark:border-blue-900',
							disabled && 'opacity-60'
						)}
					>
						<div class="flex items-center gap-2">
							{#if isAllowlist}
								<ListPlus class="h-4 w-4 text-green-600 dark:text-green-400" />
							{:else}
								<ListX class="h-4 w-4 text-blue-600 dark:text-blue-400" />
							{/if}
							<code class="font-mono text-sm">{oid}</code>
						</div>
						<Button
							type="button"
							variant="ghost"
							size="icon"
							class="h-6 w-6 hover:bg-destructive/10 hover:text-destructive"
							onclick={() => removeOid(oid)}
							{disabled}
						>
							<X class="h-3 w-3" />
						</Button>
					</div>
				{/each}
			</div>
		{:else}
			<div class="py-6 text-center text-sm text-muted-foreground">
				No OIDs added yet
			</div>
		{/if}

		{#if fieldError}
			<p class="text-xs text-destructive">{fieldError}</p>
		{/if}
	</Card.Content>
</Card.Root>
