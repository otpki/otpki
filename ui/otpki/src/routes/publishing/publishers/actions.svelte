<script lang="ts">
	import { CircleX, Copy, EllipsisIcon, SquarePen } from '@lucide/svelte';
	import { toast } from 'svelte-sonner';

	import { Button } from '#lib/components/shadcn/ui/button';
	import * as DropdownMenu from '#lib/components/shadcn/ui/dropdown-menu';
	import ActionsMenu from '#lib/components/table/ActionsMenu.svelte';
	import SnapshotActions from '#lib/components/table/SnapshotActions.svelte';
	import { createMutation, useQueryClient } from '#lib/pki-query';
	import { getAuthContext } from '#lib/stores/auth.svelte';
	import type { TableView } from '#lib/types/components/table.svelte';
	import { Action, Resource } from '#proto/otpki/common/auth/v1/auth_pb';
	import type { Publisher } from '#proto/otpki/common/core/publisher/v1/publisher_pb';
	import { deletePublisher } from '#proto/otpki/public/issuance/publisher/v1/publisher-PublisherService_connectquery';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';

	let {
		data,
		view,
		snapshotSelected = $bindable()
	}: {
		data?: Publisher;
		view?: TableView;
		snapshotSelected?: (() => void) | undefined;
	} = $props();

	const auth = getAuthContext();
	const queryClient = useQueryClient();

	const canSnapshot = $derived(
		auth.can(Resource.PUBLISHER, Action.READ) ||
			auth.can(Resource.PUBLISHER, Action.CREATE)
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

	const deleteMutation = createMutation(deletePublisher, {
		onSuccess: () => {
			toast.success('Publisher deleted', {
				description: 'The publisher has been successfully deleted.'
			});
			queryClient.invalidateQueries({
				predicate: (query) => {
					if (query.queryKey.length !== 2) return false;
					const queryData = query.queryKey[1] as { [key: string]: unknown };

					return (
						query.queryKey[0] === 'connect-query' &&
						queryData['methodName'] === 'GetPublisherList'
					);
				}
			});
		},
		onError: (error) => {
			toast.error('Deletion failed', {
				description: `Failed to delete publisher: ${error.message}`
			});
		}
	});

	const handleEdit = () => {
		goto(resolve(`publishing/publishers/${data!.id}/edit`));
	};

	const handleClone = () => {
		goto(resolve(`publishing/publishers/create?from=${data!.id}`));
	};

	const handleDelete = () => {
		deleteMutation.mutate({ id: data!.id });
	};
</script>

{#if view}
	<ActionsMenu
		items={[
			...(auth.can(Resource.PUBLISHER, Action.CREATE)
				? [
						{
							label: 'Create',
							href: resolve('publishing/publishers/create')
						}
					]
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
		resource={Resource.PUBLISHER}
		label="Publishers"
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
				<DropdownMenu.Label>Publisher Actions</DropdownMenu.Label>
				<DropdownMenu.Separator />
				{#if auth.can(Resource.PUBLISHER, Action.UPDATE)}
					<DropdownMenu.Item onclick={handleEdit}>
						<SquarePen class="mr-2 size-4" />
						Edit Publisher
					</DropdownMenu.Item>
				{/if}
				{#if auth.can(Resource.PUBLISHER, Action.CREATE)}
					<DropdownMenu.Item onclick={handleClone}>
						<Copy class="mr-2 size-4" />
						Clone as Template
					</DropdownMenu.Item>
				{/if}
				{#if auth.can(Resource.PUBLISHER, Action.DELETE)}
					{#if auth.can(Resource.PUBLISHER, Action.UPDATE) || auth.can(Resource.PUBLISHER, Action.CREATE)}
						<DropdownMenu.Separator />
					{/if}
					<DropdownMenu.Item
						onclick={handleDelete}
						class="!hover:text-red-600 text-red-600 data-highlighted:text-red-600"
						disabled={deleteMutation.isPending}
					>
						<CircleX class="mr-2 size-4" />
						{deleteMutation.isPending ? 'Deleting...' : 'Delete Publisher'}
					</DropdownMenu.Item>
				{/if}
			</DropdownMenu.Group>
		</DropdownMenu.Content>
	</DropdownMenu.Root>
{/if}
