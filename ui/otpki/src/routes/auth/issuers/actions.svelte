<script lang="ts">
	import { CircleX, DownloadIcon, EllipsisIcon } from '@lucide/svelte';
	import { toast } from 'svelte-sonner';

	import { Button } from '#lib/components/shadcn/ui/button';
	import * as DropdownMenu from '#lib/components/shadcn/ui/dropdown-menu';
	import { createMutation, useQueryClient } from '#lib/pki-query';
	import { getAuthContext } from '#lib/stores/auth.svelte';
	import { downloadIssuerCa } from '#lib/utils/cert-download';
	import type { ClientCertificateIssuer } from '#proto/otpki/common/auth/v1/auth_pb';
	import { Action, Resource } from '#proto/otpki/common/auth/v1/auth_pb';
	import {
		deleteIssuer,
		getIssuer
	} from '#proto/otpki/public/auth/client_cert/v1/client_cert-ClientCertificateService_connectquery';

	let { data }: { data: ClientCertificateIssuer } = $props();

	const auth = getAuthContext();
	const queryClient = useQueryClient();

	const downloadMutation = createMutation(getIssuer, {
		onSuccess: (response) => downloadIssuerCa(response.issuer),
		onError: (error) => {
			toast.error('Download failed', {
				description: `Failed to load issuer CA: ${error instanceof Error ? error.message : 'Unknown error'}`
			});
		}
	});

	const deleteMutation = createMutation(deleteIssuer, {
		onSuccess: () => {
			toast.success('Issuer deleted', {
				description: 'The issuer has been successfully deleted.'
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
		},
		onError: (error) => {
			toast.error('Deletion failed', {
				description: `Failed to delete issuer: ${error instanceof Error ? error.message : 'Unknown error'}`
			});
		}
	});

	const handleDelete = () => {
		deleteMutation.mutate({ id: data.id });
	};
</script>

<DropdownMenu.Root>
	<DropdownMenu.Trigger>
		{#snippet child({ props })}
			<Button
				{...props}
				variant="ghost"
				size="icon"
				class="relative -my-2 size-6 h-6 min-h-0 w-6 min-w-0 p-0"
			>
				<span class="sr-only">Open menu</span>
				<EllipsisIcon class="size-4" />
			</Button>
		{/snippet}
	</DropdownMenu.Trigger>
	<DropdownMenu.Content align="end">
		<DropdownMenu.Group>
			<DropdownMenu.Label>Actions</DropdownMenu.Label>
			<DropdownMenu.Separator />
			{#if auth.can(Resource.USER_CLIENT_CERTIFICATE, Action.READ)}
				<DropdownMenu.Item
					onclick={() => downloadMutation.mutate({ id: data.id })}
					disabled={downloadMutation.isPending}
				>
					<DownloadIcon class="mr-2 size-4" />
					{downloadMutation.isPending ? 'Loading...' : 'Download CA'}
				</DropdownMenu.Item>
			{/if}
			{#if auth.can(Resource.USER_CLIENT_CERTIFICATE, Action.DELETE)}
				<DropdownMenu.Separator />
				<DropdownMenu.Item
					onclick={handleDelete}
					class="!hover:text-red-600 text-red-600 data-highlighted:text-red-600"
					disabled={deleteMutation.isPending}
				>
					<CircleX class="mr-2 size-4" />
					{deleteMutation.isPending ? 'Deleting...' : 'Delete Issuer'}
				</DropdownMenu.Item>
			{/if}
		</DropdownMenu.Group>
	</DropdownMenu.Content>
</DropdownMenu.Root>
