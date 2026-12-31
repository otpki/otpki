<script lang="ts">
	import { CircleX, EllipsisIcon, SquarePen } from '@lucide/svelte';
	import { toast } from 'svelte-sonner';

	import { Button } from '#lib/components/shadcn/ui/button';
	import * as DropdownMenu from '#lib/components/shadcn/ui/dropdown-menu';
	import { createMutation, useQueryClient } from '#lib/pki-query';
	import { getAuthContext } from '#lib/stores/auth.svelte';
	import {
		Action,
		type OIDCProvider,
		Resource
	} from '#proto/otpki/common/auth/v1/auth_pb';
	import { deleteOIDCProvider } from '#proto/otpki/public/auth/oidc_provider/v1/oidc_provider-OIDCProviderService_connectquery';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';

	let { data }: { data: OIDCProvider } = $props();

	const auth = getAuthContext();
	const queryClient = useQueryClient();

	const deleteMutation = createMutation(deleteOIDCProvider, {
		onSuccess: () => {
			toast.success('OIDC Provider deleted', {
				description: 'The OIDC provider has been successfully deleted.'
			});
			queryClient.invalidateQueries({
				predicate: (query) => {
					if (query.queryKey.length !== 2) return false;
					const queryData = query.queryKey[1] as Record<string, unknown>;

					return (
						query.queryKey[0] === 'connect-query' &&
						queryData['methodName'] === 'GetOIDCProviderList'
					);
				}
			});
		},
		onError: (error) => {
			toast.error('Deletion failed', {
				description: `Failed to delete: ${error instanceof Error ? error.message : 'Unknown error'}`
			});
		}
	});

	const handleDelete = () => {
		deleteMutation.mutate({
			id: data.id
		});
	};

	const handleEdit = () => {
		goto(resolve(`auth/providers/${data.id}/edit`));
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
			{#if auth.can(Resource.OIDC_PROVIDER, Action.UPDATE)}
				<DropdownMenu.Item onclick={handleEdit}>
					<SquarePen class="mr-2 size-4" />
					Edit Provider
				</DropdownMenu.Item>
			{/if}
			{#if auth.can(Resource.OIDC_PROVIDER, Action.DELETE)}
				{#if auth.can(Resource.OIDC_PROVIDER, Action.UPDATE)}
					<DropdownMenu.Separator />
				{/if}
				<DropdownMenu.Item
					onclick={handleDelete}
					class="!hover:text-red-600 text-red-600 data-highlighted:text-red-600"
					disabled={deleteMutation.isPending}
				>
					<CircleX class="mr-2 size-4" />
					{deleteMutation.isPending ? 'Deleting...' : 'Delete'}
				</DropdownMenu.Item>
			{/if}
		</DropdownMenu.Group>
	</DropdownMenu.Content>
</DropdownMenu.Root>
