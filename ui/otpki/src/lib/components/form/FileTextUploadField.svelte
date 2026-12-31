<script lang="ts">
	import { FileText, Upload } from '@lucide/svelte';
	import { cn } from 'tailwind-variants';

	import FileUploadField from '#lib/components/form/FileUploadField.svelte';
	import { Button } from '#lib/components/shadcn/ui/button';
	import { Textarea } from '#lib/components/shadcn/ui/textarea';
	import type { FileUploadFieldConfig } from '#lib/types/components/form.svelte';

	interface Props {
		value: File | File[] | undefined;
		config: FileUploadFieldConfig;
		onchange(value: File | File[] | undefined): void;
		id?: string;
		disabled?: boolean;
		class?: string;
		placeholder?: string;
		textEntryPlaceholder?: string;
		allowTextEntry?: boolean;
	}

	let {
		value = $bindable(),
		config,
		onchange,
		id,
		disabled = false,
		class: className = '',
		placeholder,
		textEntryPlaceholder = 'Enter file content here...',
		allowTextEntry = true
	}: Props = $props();

	let inputMode = $state<'file' | 'text'>('file');
	let textContent = $state<string>('');
	let errorMessage = $state<string | null>(null);

	// Update text content when value changes (for text mode)
	$effect(() => {
		if (
			inputMode === 'text' &&
			value &&
			!Array.isArray(value) &&
			value instanceof File
		) {
			// Read file content to populate textarea
			const reader = new FileReader();
			reader.onload = (e) => {
				textContent = (e.target?.result as string) || '';
			};
			reader.readAsText(value);
		} else if (inputMode === 'file') {
			textContent = '';
		}
	});

	// Handle text input changes - create File object on the fly
	function handleTextChange() {
		errorMessage = null;

		if (!textContent.trim()) {
			value = undefined;
			onchange(undefined);
			return;
		}

		try {
			// Create a File object from the text content
			const filename = generateFilename();
			const file = new File([textContent], filename, { type: 'text/plain' });

			if (config.multiple) {
				value = [file];
				onchange([file]);
			} else {
				value = file;
				onchange(file);
			}
		} catch (err) {
			errorMessage = `Failed to process text content: ${err instanceof Error ? err.message : 'Unknown error'}`;
		}
	}

	function generateFilename(): string {
		const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
		const preview = textContent
			.trim()
			.substring(0, 20)
			.replace(/[^a-zA-Z0-9]/g, '_');
		return `${preview}_${timestamp}.txt`;
	}

	function switchToFileMode() {
		inputMode = 'file';
		textContent = '';
		errorMessage = null;
		value = undefined;
		onchange(undefined);
	}

	function switchToTextMode() {
		inputMode = 'text';
		errorMessage = null;
		value = undefined;
		onchange(undefined);
	}

	function handleFileChange(fileValue: File | File[] | undefined) {
		value = fileValue;
		onchange(fileValue);
	}
</script>

<div class="pt-4">
	{#if errorMessage && errorMessage.length > 0}
		<div class="mb-2 rounded-md bg-destructive/10 p-2 text-xs text-destructive">
			{errorMessage}
		</div>
	{/if}

	<!-- Mode Toggle -->
	{#if allowTextEntry}
		<div class="mb-3 flex rounded-lg border p-1">
			<Button
				type="button"
				variant={inputMode === 'file' ? 'default' : 'ghost'}
				size="sm"
				class={cn('flex-1', inputMode === 'file' && 'shadow-sm')}
				onclick={switchToFileMode}
				{disabled}
			>
				<Upload class="mr-2 h-4 w-4" />
				Upload File
			</Button>
			<Button
				type="button"
				variant={inputMode === 'text' ? 'default' : 'ghost'}
				size="sm"
				class={cn('flex-1', inputMode === 'text' && 'shadow-sm')}
				onclick={switchToTextMode}
				{disabled}
			>
				<FileText class="mr-2 h-4 w-4" />
				Enter Text
			</Button>
		</div>
	{/if}

	<!-- File Upload Mode -->
	{#if inputMode === 'file'}
		<FileUploadField
			{value}
			{config}
			onchange={handleFileChange}
			{id}
			{disabled}
			class={className}
			{placeholder}
		/>
	{:else if inputMode === 'text'}
		<!-- Text Entry Mode -->
		<div class="space-y-3">
			<Textarea
				bind:value={textContent}
				placeholder={textEntryPlaceholder}
				{disabled}
				rows={8}
				class="resize-y"
				oninput={handleTextChange}
			/>
		</div>
	{/if}
</div>
