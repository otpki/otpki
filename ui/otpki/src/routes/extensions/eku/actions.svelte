<script lang="ts">
	import { CircleX, EllipsisIcon, SquarePen } from '@lucide/svelte';
	import { toast } from 'svelte-sonner';

	import { Button } from '#lib/components/shadcn/ui/button';
	import * as DropdownMenu from '#lib/components/shadcn/ui/dropdown-menu';
	import ActionsMenu from '#lib/components/table/ActionsMenu.svelte';
	import SnapshotActions from '#lib/components/table/SnapshotActions.svelte';
	import { createMutation, useQueryClient } from '#lib/pki-query';
	import { getAuthContext } from '#lib/stores/auth.svelte';
	import type { TableView } from '#lib/types/components/table.svelte';
	import { Action, Resource } from '#proto/otpki/common/auth/v1/auth_pb';
	import type { CustomExtKeyUsage } from '#proto/otpki/common/core/extended_key_usage/v1/extended_key_usage_pb';
	import { deleteCustomExtKeyUsage } from '#proto/otpki/public/issuance/extended_key_usage/v1/extended_key_usage-ExtendedKeyUsageService_connectquery';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';

	let {
		data,
		view,
		snapshotSelected = $bindable()
	}: {
		data?: CustomExtKeyUsage;
		view?: TableView;
		snapshotSelected?: (() => void) | undefined;
	} = $props();

	const auth = getAuthContext();
	const queryClient = useQueryClient();

	const canSnapshot = $derived(
		auth.can(Resource.EXTENDED_KEY_USAGE, Action.READ) ||
			auth.can(Resource.EXTENDED_KEY_USAGE, Action.CREATE)
	);

	let snapshotOpen = $state(false);
	let snapshotScoped = $state(false);
	$effect(() => {
		snapshotSelected =
			view?.selection && canSnapshot
				? () => {
						snapshotScoped = true;
						snapshotOpen = true;
					}
				: undefined;
	});

	const deleteMutation = createMutation(deleteCustomExtKeyUsage, {
		onSuccess: () => {
			toast.success('EKU deleted', {
				description:
					'The custom extended key usage has been successfully deleted.'
			});
			// Invalidate queries to refresh the table data
			queryClient.invalidateQueries({
				predicate: (query) => {
					if (query.queryKey.length !== 2) return false;
					const queryData = query.queryKey[1] as { [key: string]: unknown };

					return (
						query.queryKey[0] === 'connect-query' &&
						queryData['methodName'] === 'GetCustomExtKeyUsageList'
					);
				}
			});
		},
		onError: (error) => {
			toast.error('Deletion failed', {
				description: `Failed to delete EKU: ${error.message}`
			});
		}
	});

	const handleDelete = () => {
		deleteMutation.mutate({
			id: data!.id
		});
	};

	const handleEdit = () => {
		goto(resolve(`extensions/eku/${data!.id}/edit`));
	};
</script>

{#if view}
	<ActionsMenu
		items={[
			...(auth.can(Resource.EXTENDED_KEY_USAGE, Action.CREATE)
				? [{ label: 'Create EKU', href: 'eku/create' }]
				: []),
			...(canSnapshot
				? [
						{
							label: 'Snapshot All',
							onclick: () => {
								snapshotScoped = false;
								snapshotOpen = true;
							}
						}
					]
				: [])
		]}
	/>
	<SnapshotActions
		bind:open={snapshotOpen}
		bind:scoped={snapshotScoped}
		{...view}
		resource={Resource.EXTENDED_KEY_USAGE}
		label="Extended Key Usages"
	/>
{:else if data}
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
				<DropdownMenu.Label>EKU Actions</DropdownMenu.Label>
				<DropdownMenu.Separator />
				{#if auth.can(Resource.EXTENDED_KEY_USAGE, Action.UPDATE)}
					<DropdownMenu.Item onclick={handleEdit}>
						<SquarePen class="mr-2 size-4" />
						Edit EKU
					</DropdownMenu.Item>
				{/if}
				{#if auth.can(Resource.EXTENDED_KEY_USAGE, Action.DELETE)}
					{#if auth.can(Resource.EXTENDED_KEY_USAGE, Action.UPDATE)}
						<DropdownMenu.Separator />
					{/if}
					<DropdownMenu.Item
						onclick={handleDelete}
						class="!hover:text-red-600 text-red-600 data-highlighted:text-red-600"
						disabled={deleteMutation.isPending}
					>
						<CircleX class="mr-2 size-4" />
						{deleteMutation.isPending ? 'Deleting...' : 'Delete EKU'}
					</DropdownMenu.Item>
				{/if}
			</DropdownMenu.Group>
		</DropdownMenu.Content>
	</DropdownMenu.Root>
{/if}
