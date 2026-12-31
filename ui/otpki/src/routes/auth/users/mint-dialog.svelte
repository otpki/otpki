<script lang="ts">
	import { CopyIcon, DownloadIcon } from '@lucide/svelte';
	import { toast } from 'svelte-sonner';

	import QueryField from '#lib/components/form/QueryField.svelte';
	import SecretField from '#lib/components/form/SecretField.svelte';
	import { Button } from '#lib/components/shadcn/ui/button';
	import * as Dialog from '#lib/components/shadcn/ui/dialog';
	import { Input } from '#lib/components/shadcn/ui/input';
	import { Label } from '#lib/components/shadcn/ui/label';
	import { createMutation } from '#lib/pki-query';
	import type { QueryFieldConfig } from '#lib/types/components/form.svelte';
	import { triggerDownload } from '#lib/utils/cert-download';
	import { sanitizeFilename } from '#lib/utils/formatters';
	import {
		ClientCertificateIssuerSchema,
		type User
	} from '#proto/otpki/common/auth/v1/auth_pb';
	import { GetIssuerListRequestSchema } from '#proto/otpki/public/auth/client_cert/v1/client_cert_pb';
	import {
		getIssuerList,
		mintClientCertificate
	} from '#proto/otpki/public/auth/client_cert/v1/client_cert-ClientCertificateService_connectquery';
	import { resolve } from '$app/paths';

	interface Props {
		open: boolean;
		user: User;
	}

	let { open = $bindable(false), user }: Props = $props();

	let commonName = $state('');
	let validityDays = $state('90');
	let pkcs12Password = $state('');
	let issuerId = $state<string | undefined>(undefined);
	let generatedPassword = $state('');

	const issuerQueryConfig: QueryFieldConfig = {
		method: getIssuerList,
		requestSchema: GetIssuerListRequestSchema,
		listItemSchema: ClientCertificateIssuerSchema,
		valueField: 'id',
		labelField: 'name',
		displayFields: ['id', 'name', 'notAfter'],
		searchFields: ['id', 'name'],
		pageSize: 10,
		createUrl: resolve('auth/issuers'),
		itemName: 'Issuer'
	};

	$effect(() => {
		if (open) {
			commonName = user.username ?? '';
			validityDays = '90';
			pkcs12Password = '';
			issuerId = undefined;
			generatedPassword = '';
		}
	});

	const mintMutation = createMutation(mintClientCertificate, {
		onSuccess: (response) => {
			const baseName = sanitizeFilename(
				commonName || user.username || 'client-certificate'
			);

			triggerDownload(
				new Uint8Array(response.pkcs12Bundle),
				`${baseName}.p12`,
				'application/x-pkcs12'
			);
			generatedPassword = response.pkcs12Password;
			if (generatedPassword) {
				toast.success('Client certificate minted', {
					description:
						'The PKCS#12 bundle was generated with a random password — copy it now, it will not be shown again.'
				});
			} else {
				toast.success('Client certificate minted', {
					description: `Downloaded ${baseName}.p12`
				});
				open = false;
			}
		},
		onError: (error) => {
			toast.error('Mint failed', {
				description: `Failed to mint client certificate: ${error instanceof Error ? error.message : 'Unknown error'}`
			});
		}
	});

	const handleMint = () => {
		const days = Number.parseInt(validityDays, 10);
		mintMutation.mutate({
			userId: user.id,
			commonName,
			validity:
				Number.isFinite(days) && days > 0
					? { seconds: BigInt(days * 86400) }
					: undefined,
			pkcs12Password,
			issuerId
		});
	};

	const copyPassword = () => {
		navigator.clipboard.writeText(generatedPassword);
		toast.success('Copied to clipboard');
	};
</script>

<Dialog.Root bind:open>
	<Dialog.Content class="sm:max-w-md">
		<Dialog.Header>
			<Dialog.Title>Mint Client Certificate</Dialog.Title>
			<Dialog.Description>
				Issue an administrative client certificate for {user.username}. The
				bundle is downloaded immediately and is never stored by OTPKI. The
				certificate's Common Name must map to the user at the OIDC provider's
				X.509 authenticator.
			</Dialog.Description>
		</Dialog.Header>

		{#if generatedPassword}
			<div class="grid gap-2 py-2">
				<Label for="generated-mint-password">Bundle password</Label>
				<div class="flex items-center gap-2">
					<SecretField
						id="generated-mint-password"
						readonly
						alwaysEditable
						value={generatedPassword}
						class="min-w-0 flex-1 font-mono"
					/>
					<Button
						variant="outline"
						size="icon"
						aria-label="Copy bundle password"
						onclick={copyPassword}
					>
						<CopyIcon class="size-4" />
					</Button>
				</div>
				<p class="text-sm text-muted-foreground">
					This password protects the downloaded .p12 bundle and cannot be
					recovered.
				</p>
			</div>

			<Dialog.Footer
				><Button onclick={() => (open = false)}>Done</Button></Dialog.Footer
			>
		{:else}
			<div class="grid gap-4 py-2">
				<div class="grid gap-2">
					<Label for="mint-cn">Common Name</Label>
					<Input
						id="mint-cn"
						bind:value={commonName}
						placeholder={user.username}
					/>
				</div>
				<div class="grid gap-2">
					<Label for="mint-validity">Validity (days)</Label>
					<Input
						id="mint-validity"
						type="number"
						min="1"
						max="365"
						bind:value={validityDays}
					/>
				</div>
				<div class="grid gap-2">
					<Label>Issuer</Label>
					<QueryField
						bind:value={issuerId}
						config={issuerQueryConfig}
						placeholder="Default issuer"
					/>
				</div>
				<div class="grid gap-2">
					<Label for="mint-password">PKCS#12 password (optional)</Label>
					<SecretField
						id="mint-password"
						bind:value={pkcs12Password}
						placeholder="Leave empty to generate"
					/>
				</div>
			</div>
			<Dialog.Footer>
				<Button variant="outline" onclick={() => (open = false)}>Cancel</Button>
				<Button
					onclick={handleMint}
					disabled={mintMutation.isPending || !commonName}
				>
					<DownloadIcon class="mr-2 size-4" />
					{mintMutation.isPending ? 'Minting...' : 'Mint & Download'}
				</Button>
			</Dialog.Footer>
		{/if}
	</Dialog.Content>
</Dialog.Root>
