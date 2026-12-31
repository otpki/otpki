<script lang="ts">
	import { File as FileIcon, X } from '@lucide/svelte';

	import { Button } from '#lib/components/shadcn/ui/button';
	import { Input } from '#lib/components/shadcn/ui/input';
	import type { FileUploadFieldConfig } from '#lib/types/components/form.svelte';
	import { cn } from '#lib/utils/shadcn';

	interface Props {
		value: File | File[] | undefined;
		config: FileUploadFieldConfig;
		onchange(value: File | File[] | undefined): void;
		id?: string;
		disabled?: boolean;
		class?: string;
		placeholder?: string;
	}

	let {
		value = $bindable(),
		config,
		onchange,
		id,
		disabled = false,
		class: className = '',
		placeholder
	}: Props = $props();

	let uploadedFiles = $state<Array<{ name: string; size: number }>>([]);
	let errorMessage = $state<string | null>(null);

	// Update uploaded files when value changes
	$effect(() => {
		if (!value) {
			uploadedFiles = [];
		} else if (Array.isArray(value)) {
			uploadedFiles = value.map((file) => ({
				name: file.name,
				size: file.size
			}));
		} else if (value instanceof File) {
			uploadedFiles = [{ name: value.name, size: value.size }];
		}
	});

	function handleFiles(files: FileList | null) {
		if (!files?.length) return;

		errorMessage = null;

		try {
			if (config.multiple) {
				const fileArray = Array.from(files);
				uploadedFiles = fileArray.map((file) => ({
					name: file.name,
					size: file.size
				}));
				onchange(fileArray);
			} else {
				const file = files[0];
				uploadedFiles = [{ name: file.name, size: file.size }];
				onchange(file);
			}
		} catch (err) {
			errorMessage = `Failed to read file: ${err instanceof Error ? err.message : 'Unknown error'}`;
			uploadedFiles = [];
			onchange(undefined);
		}
	}

	function removeFile(index: number) {
		errorMessage = null;
		if (config.multiple && Array.isArray(value)) {
			const newValue = [...value];
			newValue.splice(index, 1);
			uploadedFiles = uploadedFiles.filter((_, i) => i !== index);
			onchange(newValue.length > 0 ? newValue : undefined);
		} else {
			uploadedFiles = [];
			onchange(undefined);
		}
	}

	function formatFileSize(bytes: number): string {
		if (bytes < 1024) return bytes + ' B';
		if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
		return (bytes / (1024 * 1024)).toFixed(1) + ' MB';
	}
</script>

<div class={cn('pt-4', className)}>
	{#if errorMessage && errorMessage.length > 0}
		<div class="mb-2 rounded-md bg-destructive/10 p-2 text-xs text-destructive">
			{errorMessage}
		</div>
	{/if}
	{#if uploadedFiles.length === 0}
		<Input
			{id}
			type="file"
			{disabled}
			{placeholder}
			multiple={config.multiple}
			accept={config.accept}
			onchange={(e) => handleFiles(e.currentTarget.files)}
			class={cn(
				'h-full cursor-pointer px-0 py-0 file:mr-4 file:h-9 file:cursor-pointer file:rounded-l-md file:border-0 file:border-r file:border-input file:bg-muted file:px-3 file:py-1 file:text-sm file:font-medium file:text-foreground',
				!disabled && 'hover:file:bg-muted/80',
				disabled && 'cursor-not-allowed opacity-60 file:cursor-not-allowed'
			)}
		/>
		{#if config.accept || config.readAs === 'text' || config.multiple || config.maxSize}
			<p class="mt-1 text-xs text-muted-foreground">
				{#if config.maxSize}
					Max size: {formatFileSize(config.maxSize)}
				{/if}
				{#if config.accept}
					{#if config.maxSize}•
					{/if}
					{config.accept}
				{:else if config.readAs === 'text'}
					{#if config.maxSize}•
					{/if}
					Text files only
				{/if}
				{#if config.multiple}
					{#if config.accept || config.readAs === 'text' || config.maxSize}•
					{/if}
					Multiple files allowed
				{/if}
			</p>
		{/if}
	{:else}
		<div class="space-y-2">
			{#each uploadedFiles as file, index (index)}
				<div
					class="flex items-center justify-between gap-2 rounded-md border bg-muted/50 px-3 py-2"
				>
					<div class="flex min-w-0 flex-1 items-center space-x-3">
						<FileIcon class="h-4 w-4 shrink-0 text-muted-foreground" />
						<div class="min-w-0 text-sm">
							<p class="truncate font-medium">{file.name}</p>
							<p class="text-xs text-muted-foreground">
								{formatFileSize(file.size)}
							</p>
						</div>
					</div>
					<Button
						type="button"
						variant="ghost"
						size="icon"
						class="h-8 w-8 shrink-0"
						onclick={() => removeFile(index)}
						{disabled}
					>
						<X class="h-4 w-4" />
					</Button>
				</div>
			{/each}
			{#if config.multiple}
				<Input
					type="file"
					{disabled}
					multiple={config.multiple}
					accept={config.accept}
					onchange={(e) => handleFiles(e.currentTarget.files)}
					class="cursor-pointer"
					placeholder="Add more files..."
				/>
			{/if}
		</div>
	{/if}
</div>
