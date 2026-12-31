<script lang="ts">
	import { CircleAlert, LoaderCircle, ShieldCheck } from '@lucide/svelte';
	import { get } from 'svelte/store';
	import type { SuperForm } from 'sveltekit-superforms';

	import { Badge } from '#lib/components/shadcn/ui/badge';
	import type { FileUploadFieldConfig } from '#lib/types/components/form.svelte';

	import CSRUploadField from './CSRUploadField.svelte';
	import FileTextUploadField from './FileTextUploadField.svelte';

	interface Props {
		value?: File | File[] | undefined;
		config?: FileUploadFieldConfig;
		onchange?(value: File | File[] | undefined): void;
		form?: SuperForm<Record<string, unknown>>;
		fieldError?: unknown;
		disabled?: boolean;
		id?: string;
	}

	let {
		value = $bindable(),
		config = {},
		onchange = () => {},
		form,
		fieldError,
		disabled,
		id
	}: Props = $props();

	// providerId is written into form data when an end entity profile is picked
	let formData = $state<Record<string, unknown>>({});
	$effect(() => {
		if (!form?.form) return;
		formData = get(form.form);
		const unsubscribe = form.form.subscribe(
			(v: Record<string, unknown>) => (formData = v)
		);
		return unsubscribe;
	});

	const providerId = $derived(String(formData.providerId ?? 'x509'));

	const requestMeta = $derived.by(() => {
		switch (providerId) {
			case 'ssh':
				return {
					label: 'SSH Public Key',
					description:
						'Upload or paste an OpenSSH public key to be certified (e.g. ssh-ed25519 AAAA… comment).',
					placeholder:
						'Paste an OpenSSH public key here (authorized_keys format)...'
				};
			case 'cvc':
				return {
					label: 'CVC Certificate Request',
					description:
						'Upload or paste a CVC certificate request (PEM or DER).',
					placeholder: 'Paste CVC certificate request content here...'
				};
			default:
				return {
					label: 'Certificate Signing Request',
					description:
						'Upload or paste a PKCS#10 certificate signing request (PEM or DER).',
					placeholder: 'Paste PKCS#10 CSR content here (PEM or DER)...'
				};
		}
	});

	// OpenSSH public key sanity check (authorized_keys line, must not be a cert)
	let sshText = $state('');
	let sshError = $state<string | null>(null);
	let sshParsing = $state(false);
	let sshCheckedFile: File | null = null;

	const SSH_KEY_RE =
		/^(ssh-(rsa|dss|ed25519)|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com|rsa-sha2-(256|512))$/;

	$effect(() => {
		if (providerId !== 'ssh' || !(value instanceof File) || value.size === 0) {
			sshText = '';
			sshError = null;
			sshCheckedFile = null;
			return;
		}
		if (value === sshCheckedFile) return;
		sshCheckedFile = value;
		sshParsing = true;
		sshError = null;
		value
			.text()
			.then((text) => {
				sshText = text;
				sshError = validateAuthorizedKey(text);
			})
			.catch(() => {
				sshError = 'Failed to read the public key content';
			})
			.finally(() => {
				sshParsing = false;
			});
	});

	function validateAuthorizedKey(text: string): string | null {
		const trimmed = text.trim();
		if (!trimmed) return 'An OpenSSH public key is required';
		const parts = trimmed.split(/\s+/);
		const algo = parts[0] ?? '';
		if (algo.includes('-cert-')) {
			return 'Expected an uncertified public key, got an SSH certificate';
		}
		if (!SSH_KEY_RE.test(algo)) {
			return `Unrecognized key type "${algo}" — expected an authorized_keys line like "ssh-ed25519 AAAA… comment"`;
		}
		const body = parts[1] ?? '';
		if (!body || !/^[A-Za-z0-9+/=]+$/.test(body)) {
			return 'The key material is missing or not valid base64';
		}
		return null;
	}

	const sshSummary = $derived.by(() => {
		if (sshError || !sshText.trim()) return [];
		const parts = sshText.trim().split(/\s+/);
		const out = [parts[0]];
		const comment = parts.slice(2).join(' ');
		if (comment) out.push(comment);
		return out;
	});
</script>

{#if providerId === 'ssh' || providerId === 'cvc'}
	<div class="space-y-2">
		<div>
			<span class="text-sm font-medium text-foreground"
				>{requestMeta.label}</span
			>
			<p class="text-sm text-muted-foreground">
				{requestMeta.description}
			</p>
		</div>
		<FileTextUploadField
			bind:value
			{config}
			{onchange}
			{disabled}
			{id}
			textEntryPlaceholder={requestMeta.placeholder}
		/>

		{#if fieldError}
			<div class="mt-1 text-sm text-destructive">
				{fieldError}
			</div>
		{/if}

		{#if sshParsing}
			<div class="mt-3 flex items-center gap-2 text-sm text-muted-foreground">
				<LoaderCircle class="h-4 w-4 animate-spin" />
				Checking public key...
			</div>
		{/if}

		{#if sshError && !sshParsing}
			<div
				class="mt-3 rounded-md border border-destructive/50 bg-destructive/5 p-3"
			>
				<div class="flex items-center gap-2 text-sm text-destructive">
					<CircleAlert class="h-4 w-4 shrink-0" />
					{sshError}
				</div>
			</div>
		{/if}

		{#if !sshError && !sshParsing && sshSummary.length > 0}
			<div class="mt-3 space-y-2 rounded-md border bg-muted/30 p-3">
				<div class="flex flex-wrap items-center gap-2">
					<ShieldCheck
						class="h-4 w-4 shrink-0 text-green-600 dark:text-green-500"
					/>
					<span class="text-sm font-medium">Valid OpenSSH public key</span>
					{#each sshSummary as part (part)}
						<Badge variant="secondary" class="text-xs">{part}</Badge>
					{/each}
				</div>
			</div>
		{/if}
	</div>
{:else}
	<CSRUploadField
		bind:value
		{config}
		{onchange}
		{form}
		{fieldError}
		{disabled}
		{id}
		textEntryPlaceholder={requestMeta.placeholder}
		showPopulateButton
	/>
{/if}
