<script lang="ts">
	import { File as FileIcon } from '@lucide/svelte';

	import { Input } from '#lib/components/shadcn/ui/input';
	import { Label } from '#lib/components/shadcn/ui/label';

	interface Artifact {
		format: string;
		data: Uint8Array;
	}

	interface Props {
		value?: Artifact[];
		label?: string;
		description?: string;
		disabled?: boolean;
		required?: boolean;
		fieldError?: string;
	}

	let {
		value = $bindable([]),
		label = 'CA certificate chain',
		description = 'Upload the CA certificate first, then its issuer certificates. Use one certificate per file.',
		disabled = false,
		required = false,
		fieldError
	}: Props = $props();

	let filenames = $state<string[]>([]);
	let error = $state('');

	async function readCertificates(files: FileList | null) {
		if (!files?.length) {
			value = [];
			filenames = [];
			return;
		}

		try {
			const selected = Array.from(files);
			const artifacts = await Promise.all(
				selected.map(async (file) => {
					const bytes = new Uint8Array(await file.arrayBuffer());
					const text = new TextDecoder().decode(bytes);
					const isPem = text.includes('-----BEGIN CERTIFICATE-----');
					if (
						isPem &&
						(text.match(/-----BEGIN CERTIFICATE-----/g) ?? []).length !== 1
					) {
						throw new Error('Upload each PEM certificate as a separate file.');
					}
					return {
						format: isPem ? 'x509-pem' : 'x509-der',
						data: bytes
					};
				})
			);
			value = artifacts;
			filenames = selected.map((file) => file.name);
			error = '';
		} catch (cause) {
			value = [];
			filenames = [];
			error =
				cause instanceof Error
					? cause.message
					: 'Could not read certificate files.';
		}
	}
</script>

<div class="grid gap-2">
	<Label>{label}{required ? ' *' : ''}</Label>
	<Input
		type="file"
		multiple
		accept=".pem,.crt,.cer,.der"
		{disabled}
		required={required && value.length === 0}
		onchange={(event) => readCertificates(event.currentTarget.files)}
	/>
	{#if filenames.length > 0}
		<ul class="space-y-1 text-sm text-muted-foreground">
			{#each filenames as filename (filename)}
				<li class="flex items-center gap-2">
					<FileIcon class="size-4" />{filename}
				</li>
			{/each}
		</ul>
	{/if}
	{#if description}
		<p class="text-xs text-muted-foreground">{description}</p>
	{/if}
	{#if error || fieldError}
		<p class="text-sm text-destructive">{error || fieldError}</p>
	{/if}
</div>
