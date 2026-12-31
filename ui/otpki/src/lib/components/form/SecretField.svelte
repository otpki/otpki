<script lang="ts">
	import { Eye, EyeOff, LockKeyhole, PenLine, X } from '@lucide/svelte';
	import { onMount, untrack } from 'svelte';
	import type { HTMLInputAttributes } from 'svelte/elements';

	import { Button } from '#lib/components/shadcn/ui/button';
	import { Input } from '#lib/components/shadcn/ui/input';
	import { cn } from '#lib/utils/shadcn';

	interface Props extends Pick<
		HTMLInputAttributes,
		'name' | 'aria-describedby' | 'aria-invalid' | 'aria-required'
	> {
		value?: string;
		onchange?: (value: string | undefined) => void;
		id?: string;
		placeholder?: string;
		disabled?: boolean;
		readonly?: boolean;
		alwaysEditable?: boolean;
		prefix?: string;
		class?: string;
		fieldError?: string;
	}

	let {
		value = $bindable(),
		onchange,
		id,
		placeholder = 'Enter new value',
		disabled = false,
		readonly = false,
		alwaysEditable = false,
		prefix,
		class: className,
		fieldError,
		...inputProps
	}: Props = $props();

	// Capture initial value once for edit/cancel behavior. If the caller does not
	// round-trip secrets, it should keep the field editable and omit empty values
	// on submit rather than forcing a fake "existing value" state.
	const initialValue = untrack(() => value);
	const hasExistingValue = !alwaysEditable && !!initialValue;

	let inputEl = $state<HTMLElement>();
	// Render a bare input until the surrounding form can be checked in the browser.
	let hasParentForm = $state(true);

	onMount(() => {
		hasParentForm = !!inputEl?.closest('form');
	});

	let editing = $state(!hasExistingValue);
	let showPassword = $state(false);
	$effect(() => {
		if (!value) showPassword = false;
	});

	function startEditing() {
		editing = true;
		value = '';
		onchange?.('');
	}

	function cancelEditing() {
		editing = false;
		showPassword = false;
		value = initialValue;
		onchange?.(initialValue);
	}
</script>

{#if !editing && hasExistingValue}
	<div class={cn('flex items-center gap-2', className)}>
		<div
			class={cn(
				'flex h-9 flex-1 items-center gap-2 rounded-md border border-input bg-muted/30 px-3 text-sm text-muted-foreground select-none',
				disabled && 'cursor-not-allowed opacity-50'
			)}
		>
			<LockKeyhole class="h-3.5 w-3.5 shrink-0" />
			<span>Password set</span>
		</div>
		{#if !disabled && !readonly}
			<Button
				variant="outline"
				size="sm"
				onclick={startEditing}
				class="h-9 gap-1.5 px-3"
			>
				<PenLine class="h-3.5 w-3.5" />
			</Button>
		{/if}
	</div>
{:else}
	<div class={cn('flex items-center gap-1.5', className)}>
		<div class="relative flex-1">
			{#if prefix}
				<span
					class="pointer-events-none absolute top-1/2 left-3 -translate-y-1/2 rounded-sm bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground"
				>
					{prefix}
				</span>
			{/if}
			{#snippet passwordInput()}
				<Input
					{...inputProps}
					{id}
					type={showPassword ? 'text' : 'password'}
					autocomplete="off"
					bind:value
					{disabled}
					{readonly}
					{placeholder}
					oninput={() => onchange?.(value)}
					class={cn(
						'pr-9 transition-all focus:ring-2 focus:ring-primary/20',
						prefix ? 'pl-14 font-mono' : '',
						fieldError ? 'border-destructive focus:ring-destructive/20' : '',
						disabled && 'cursor-not-allowed bg-muted/50'
					)}
				/>
			{/snippet}

			<span bind:this={inputEl} style="display:contents">
				{#if hasParentForm}
					{@render passwordInput()}
				{:else}
					<form onsubmit={(e) => e.preventDefault()}>
						{@render passwordInput()}
					</form>
				{/if}
			</span>
			{#if value}
				<button
					type="button"
					aria-label={showPassword ? 'Hide secret' : 'Show secret'}
					class="absolute top-1/2 right-2 -translate-y-1/2 text-muted-foreground transition-colors hover:text-foreground"
					onclick={() => (showPassword = !showPassword)}
				>
					{#if showPassword}
						<EyeOff class="h-4 w-4" />
					{:else}
						<Eye class="h-4 w-4" />
					{/if}
				</button>
			{/if}
		</div>
		{#if editing && hasExistingValue}
			<Button
				variant="ghost"
				size="icon"
				onclick={cancelEditing}
				class="h-9 w-9 shrink-0"
				title="Cancel"
			>
				<X class="h-4 w-4" />
			</Button>
		{/if}
	</div>
{/if}
