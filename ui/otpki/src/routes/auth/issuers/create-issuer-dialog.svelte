<script lang="ts">
	import { toast } from 'svelte-sonner';

	import QueryField from '#lib/components/form/QueryField.svelte';
	import { Button } from '#lib/components/shadcn/ui/button';
	import * as Dialog from '#lib/components/shadcn/ui/dialog';
	import { Input } from '#lib/components/shadcn/ui/input';
	import { Label } from '#lib/components/shadcn/ui/label';
	import { keyEntity } from '#lib/entities';
	import { createMutation, useQueryClient } from '#lib/pki-query';
	import type { QueryFieldConfig } from '#lib/types/components/form.svelte';
	import { downloadIssuerCa } from '#lib/utils/cert-download';
	import {
		createIssuer,
		getIssuer
	} from '#proto/otpki/public/auth/client_cert/v1/client_cert-ClientCertificateService_connectquery';
	import { resolve } from '$app/paths';

	interface Props {
		open: boolean;
	}

	let { open = $bindable(false) }: Props = $props();

	const queryClient = useQueryClient();

	let issuerName = $state('');
	let keyId = $state('');

	const keyQueryConfig: QueryFieldConfig = {
		...keyEntity.list!,
		displayFields: ['id', 'name', 'description'],
		searchFields: ['id', 'name'],
		pageSize: 10,
		createUrl: resolve('keys/keys/create'),
		itemName: 'Key'
	};

	$effect(() => {
		if (open) {
			issuerName = '';
			keyId = '';
		}
	});

	const downloadMutation = createMutation(getIssuer, {
		onSuccess: (response) => downloadIssuerCa(response.issuer)
	});

	const issuerMutation = createMutation(createIssuer, {
		onSuccess: (response) => {
			toast.success('Issuer created', {
				description: `Import ${response.issuer?.name ?? 'the issuer'}'s CA certificate into your OIDC provider's X.509 truststore.`
			});
			queryClient.invalidateQueries({
				predicate: (query) => {
					if (query.queryKey.length !== 2) return false;
					const queryData = query.queryKey[1] as Record<string, unknown>;

					return (
						query.queryKey[0] === 'connect-query' &&
						queryData['methodName'] === 'GetIssuerList'
					);
				}
			});
			if (response.issuer) {
				downloadMutation.mutate({ id: response.issuer.id });
			}
			open = false;
		},
		onError: (error) => {
			toast.error('Create failed', {
				description: `Failed to create issuer: ${error instanceof Error ? error.message : 'Unknown error'}`
			});
		}
	});

	const handleCreate = () => {
		issuerMutation.mutate({ name: issuerName, keyId });
	};
</script>

<Dialog.Root bind:open>
	<Dialog.Content class="sm:max-w-md">
		<Dialog.Header>
			<Dialog.Title>Create Certificate Issuer</Dialog.Title>
			<Dialog.Description>
				Register a CA that signs administrative user client certificates. The
				issuer is self-signed from the selected signing key — import its CA
				certificate into the OIDC provider's X.509 truststore.
			</Dialog.Description>
		</Dialog.Header>
		<div class="grid gap-4 py-2">
			<div class="grid gap-2">
				<Label for="issuer-name">Name</Label>
				<Input
					id="issuer-name"
					bind:value={issuerName}
					placeholder="client-cert-issuer"
				/>
			</div>
			<div class="grid gap-2">
				<Label>Signing key</Label>
				<QueryField
					bind:value={keyId}
					config={keyQueryConfig}
					placeholder="Select a key"
				/>
			</div>
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (open = false)}>Cancel</Button>
			<Button
				onclick={handleCreate}
				disabled={issuerMutation.isPending || !issuerName || !keyId}
			>
				{issuerMutation.isPending ? 'Creating...' : 'Create'}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>
