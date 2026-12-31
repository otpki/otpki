<script lang="ts">
	import { type Message, toJson } from '@bufbuild/protobuf';
	import { Code, ConnectError } from '@connectrpc/connect';
	import {
		FilePenLine,
		FileText,
		Info,
		type LucideIcon,
		ShieldCheck,
		SquarePen,
		Users
	} from '@lucide/svelte';
	import { toast } from 'svelte-sonner';

	import { registry } from '#gen/registry';
	import * as Alert from '#lib/components/shadcn/ui/alert';
	import { Button } from '#lib/components/shadcn/ui/button';
	import { Skeleton } from '#lib/components/shadcn/ui/skeleton';
	import {
		rawPendingDisplay,
		unpackWorkItemPendingData
	} from '#lib/components/workitem/pendingData';
	import WorkItemPendingDataForm from '#lib/components/workitem/WorkItemPendingDataForm.svelte';
	import {
		getWorkItemEditor,
		getWorkItemResourceView
	} from '#lib/components/workitem/workItemRegistry';
	import {
		callUnaryMethod,
		createMutation,
		createQuery,
		useQueryClient
	} from '#lib/pki-query';
	import { getTransport } from '#lib/pki-query/transport';
	import { pluginRegistry } from '#lib/plugins/compiled';
	import { parseProtoTime } from '#lib/utils/protobuf-columns';
	import { formatFieldLabel } from '#lib/utils/protobuf-forms';
	import {
		type WorkItem,
		WorkItemStatus
	} from '#proto/otpki/common/auth/v1/auth_pb';
	import { getApprovalProfile } from '#proto/otpki/public/auth/approval_profile/v1/approval_profile-ApprovalProfileService_connectquery';
	import {
		approveWorkItem,
		getWorkItem,
		isCurrentUserValidApprover,
		rejectWorkItem
	} from '#proto/otpki/public/auth/work_item/v1/work_item-WorkItemService_connectquery';

	interface Props {
		item: WorkItem;
		onClose?: () => void;
	}

	function overflowHint(node: HTMLElement) {
		function update() {
			node.classList.toggle(
				'is-overflowing',
				node.scrollWidth > node.clientWidth
			);
		}
		const observer = new ResizeObserver(update);
		observer.observe(node);
		update();
		return { destroy: () => observer.disconnect() };
	}

	let { item, onClose }: Props = $props();

	const resourceView = $derived(getWorkItemResourceView(item.resourceType));

	const resourceMeta = $derived(
		resourceView ?? {
			label: pluginRegistry.permissions.labelFor(item.resourceType),
			detailsLabel: 'Resource Details',
			workItemLabel: 'Work Item'
		}
	);

	const queryClient = useQueryClient();
	let resourceResponse = $state<Message | null>(null);
	let resourceLoading = $state(false);
	let resourceMissing = $state(false);
	let canApprove = $state(false);
	let editing = $state(false);

	// Row snapshots from the list go stale, always refetch
	const itemQuery = $derived(createQuery(getWorkItem, { id: item.id }));
	const displayItem = $derived(itemQuery.data?.workItem ?? item);

	const pendingPayload = $derived(
		unpackWorkItemPendingData(displayItem.pendingData)
	);
	const pendingMessage = $derived(pendingPayload?.message ?? null);
	const editor = $derived(
		pendingMessage ? getWorkItemEditor(pendingMessage, displayItem) : undefined
	);
	const pendingJson = $derived(
		pendingMessage
			? (editor?.display?.(pendingMessage, displayItem) ??
					rawPendingDisplay(pendingMessage))
			: null
	);
	const canEditWorkItem = $derived(
		canApprove &&
			(displayItem.status === WorkItemStatus.PENDING ||
				displayItem.status === WorkItemStatus.FAILED) &&
			!!editor &&
			editor.isEditable
	);

	const resourceExists = $derived(
		resourceView?.resourceExists?.(pendingMessage, displayItem) ?? true
	);

	function handleEditSuccess() {
		editing = false;
	}

	const approvalProfileQuery = $derived(
		item.approvalProfileId
			? createQuery(getApprovalProfile, { id: item.approvalProfileId })
			: undefined
	);

	const approvalProfile = $derived(approvalProfileQuery?.data?.approvalProfile);

	const resourceJson = $derived.by(() => {
		if (!resourceResponse || !resourceView) return null;
		const fields = resourceResponse as unknown as Record<
			string,
			Message | undefined
		>;
		const data = fields[resourceView.dataKey];
		if (!data) return null;
		return toJson(resourceView.schema, data, { registry }) as Record<
			string,
			unknown
		>;
	});

	function invalidateWorkItems() {
		queryClient.invalidateQueries({
			predicate: (query) => {
				if (query.queryKey.length !== 2) return false;
				const queryData = query.queryKey[1] as Record<string, unknown>;
				return (
					query.queryKey[0] === 'connect-query' &&
					queryData['methodName'] === 'GetWorkItemList'
				);
			}
		});
	}

	function invalidateResource() {
		if (!resourceView) return;
		const methodNames = new Set([
			resourceView.method.name,
			resourceView.listMethodName
		]);
		queryClient.invalidateQueries({
			predicate: (query) => {
				if (query.queryKey.length !== 2) return false;
				const queryData = query.queryKey[1] as Record<string, unknown>;
				return (
					query.queryKey[0] === 'connect-query' &&
					methodNames.has(queryData['methodName'] as string)
				);
			}
		});
	}

	const approveMutation = createMutation(approveWorkItem, {
		onSuccess: () => {
			toast.success(`${resourceMeta.workItemLabel} approved`);
			invalidateWorkItems();
			invalidateResource();
			onClose?.();
		},
		onError: (error: ConnectError) => {
			toast.error(
				`Failed to approve ${resourceMeta.workItemLabel.toLowerCase()}`,
				{
					description: error.message
				}
			);
			// The apply step may have failed after approval; the item is then
			// marked FAILED, which the list and this panel must reflect.
			itemQuery?.refetch();
			invalidateWorkItems();
		}
	});

	const rejectMutation = createMutation(rejectWorkItem, {
		onSuccess: () => {
			toast.success(`${resourceMeta.workItemLabel} rejected`);
			invalidateWorkItems();
			invalidateResource();
			onClose?.();
		},
		onError: (error: ConnectError) => {
			toast.error(
				`Failed to reject ${resourceMeta.workItemLabel.toLowerCase()}`,
				{
					description: error.message
				}
			);
		}
	});

	async function loadResource() {
		resourceResponse = null;
		resourceLoading = true;
		resourceMissing = false;
		canApprove = false;
		editing = false;

		const transport = getTransport();
		if (resourceView && resourceExists) {
			try {
				resourceResponse = await callUnaryMethod(
					transport,
					resourceView.method,
					{
						[resourceView.idField]: item.resourceId
					}
				);
			} catch (e) {
				// Amended pending creates carry a mask before the resource exists
				if (e instanceof ConnectError && e.code === Code.NotFound) {
					resourceMissing = true;
				} else {
					toast.error(`Failed to load ${resourceMeta.label.toLowerCase()}`, {
						description: e instanceof Error ? e.message : String(e)
					});
				}
			}
		}
		resourceLoading = false;

		if (
			(item.status === WorkItemStatus.PENDING ||
				item.status === WorkItemStatus.FAILED) &&
			item.approvalProfileId
		) {
			try {
				const res = await callUnaryMethod(
					transport,
					isCurrentUserValidApprover,
					{
						approvalProfileId: item.approvalProfileId
					}
				);
				canApprove = res.isValid;
			} catch {
				canApprove = false;
			}
		}
	}

	$effect(() => {
		loadResource();
	});
</script>

{#snippet renderFields(obj: Record<string, unknown>, indent: number)}
	{@const entries = Object.entries(obj).filter(([, v]) => v != null)}
	{@const scalars = entries.filter(([, v]) => typeof v !== 'object')}
	{@const arrays = entries.filter(([, v]) => Array.isArray(v))}
	{@const objects = entries.filter(
		([, v]) => typeof v === 'object' && !Array.isArray(v)
	)}
	{#each [...scalars, ...arrays, ...objects] as [key, value] (key)}
		{@const label = formatFieldLabel(
			key.replace(/([A-Z])/g, '_$1').toLowerCase()
		)}
		{#if Array.isArray(value)}
			{#if value.length > 0 && typeof value[0] === 'object'}
				<div class="mt-2 rounded-md border bg-muted/30 p-3">
					<div class="mb-1 text-sm font-medium">{label}</div>
					{#each value as item, i (i)}
						<div class="mt-1 rounded-md border bg-background p-2">
							{@render renderFields(item, indent + 1)}
						</div>
					{/each}
				</div>
			{:else}
				<div class="flex items-center gap-2 text-sm">
					<span class="shrink-0 py-0.5 text-muted-foreground">{label}</span>
					<span
						class="min-w-4 flex-1 self-end border-b border-dotted border-border/50"
					></span>
					<div
						use:overflowHint
						class="min-w-0 overflow-x-auto py-0.5 text-right text-foreground [&.is-overflowing]:rounded-sm [&.is-overflowing]:bg-muted/30 [&.is-overflowing]:px-1.5 [&.is-overflowing]:shadow-[inset_-8px_0_6px_-6px_var(--color-border)]"
					>
						<span class="whitespace-nowrap">{value.join(', ')}</span>
					</div>
				</div>
			{/if}
		{:else if typeof value === 'object' && value !== null}
			<div class="mt-2 rounded-md border bg-muted/30 p-3">
				<div class="mb-1 text-sm font-medium">{label}</div>
				{@render renderFields(value as Record<string, unknown>, indent + 1)}
			</div>
		{:else}
			<div class="flex items-center gap-2 text-sm">
				<span class="shrink-0 py-0.5 text-muted-foreground">{label}</span>
				<span
					class="min-w-4 flex-1 self-end border-b border-dotted border-border/50"
				></span>
				<div
					use:overflowHint
					class="min-w-0 overflow-x-auto py-0.5 text-right text-foreground [&.is-overflowing]:rounded-sm [&.is-overflowing]:bg-muted/30 [&.is-overflowing]:px-1.5 [&.is-overflowing]:shadow-[inset_-8px_0_6px_-6px_var(--color-border)]"
				>
					<span class="whitespace-nowrap">{String(value)}</span>
				</div>
			</div>
		{/if}
	{/each}
{/snippet}

{#snippet sectionHeader(Icon: LucideIcon, title: string)}
	<div class="flex items-center gap-2 border-b bg-muted/20 px-4 py-3">
		<Icon class="size-4 shrink-0 text-muted-foreground" />
		<h3
			class="min-w-0 truncate text-sm leading-none font-semibold tracking-tight"
		>
			{title}
		</h3>
	</div>
{/snippet}

<div class="flex h-full flex-col">
	<div class="border-b p-4 pr-12">
		<h2 class="text-lg font-semibold">
			{resourceMeta.workItemLabel} #{item.id.toString()}
		</h2>
		{#if item.description}
			<p class="mt-1 text-sm text-muted-foreground">{item.description}</p>
		{/if}
	</div>

	{#if editing && pendingMessage}
		<div class="min-h-0 flex-1 overflow-y-auto">
			<div class="p-4">
				<WorkItemPendingDataForm
					item={displayItem}
					onSuccess={handleEditSuccess}
					onCancel={() => (editing = false)}
				/>
			</div>
		</div>
	{:else}
		<div class="min-h-0 flex-1 overflow-y-auto">
			<div class="flex min-h-full flex-col">
				<div class="space-y-4 p-4">
					<!-- Apply failure -->
					{#if displayItem.status === WorkItemStatus.FAILED}
						<Alert.Root variant="destructive">
							<Alert.Title>Approval failed to apply</Alert.Title>
							<Alert.Description>
								{displayItem.statusReason ||
									'Applying the approved changes failed.'}
								{#if canEditWorkItem}
									Edit the pending changes to fix the failure, then approve
									again. If the failure was transient, approve again to retry.
								{/if}
							</Alert.Description>
						</Alert.Root>
					{/if}

					<!-- Pending Changes -->
					{#if pendingJson}
						<section
							class="overflow-hidden rounded-xl border bg-card shadow-sm"
						>
							{@render sectionHeader(FilePenLine, 'Pending Changes')}
							<div class="space-y-1 p-4">
								{@render renderFields(pendingJson, 0)}
							</div>
						</section>
					{/if}

					<!-- Resource Details -->
					<section class="overflow-hidden rounded-xl border bg-card shadow-sm">
						{@render sectionHeader(FileText, resourceMeta.detailsLabel)}
						<div class="p-4">
							{#if resourceLoading}
								<div class="space-y-2">
									{#each Array(4), i (i)}
										<div class="flex justify-between">
											<Skeleton class="h-4 w-24" />
											<Skeleton class="h-4 w-32" />
										</div>
									{/each}
								</div>
							{:else if resourceJson}
								<div class="space-y-1">
									{@render renderFields(resourceJson, 0)}
								</div>
							{:else if !resourceExists || resourceMissing}
								<p class="text-sm text-muted-foreground">
									This {resourceMeta.label.toLowerCase()} does not exist yet. It will
									be created when the request is approved.
								</p>
							{:else}
								<p class="text-sm text-muted-foreground">
									No resource data available
								</p>
							{/if}
						</div>
					</section>

					<!-- Approval Profile -->
					{#if approvalProfile}
						<section
							class="overflow-hidden rounded-xl border bg-card shadow-sm"
						>
							{@render sectionHeader(ShieldCheck, 'Approval Profile')}
							<div class="space-y-1 p-4">
								<div class="flex justify-between gap-2 text-sm">
									<span class="text-muted-foreground">Name</span>
									<span class="text-right text-foreground"
										>{approvalProfile.name}</span
									>
								</div>
								{#if approvalProfile.description}
									<div class="flex justify-between gap-2 text-sm">
										<span class="text-muted-foreground">Description</span>
										<span class="text-right text-foreground"
											>{approvalProfile.description}</span
										>
									</div>
								{/if}
								<div class="flex justify-between gap-2 text-sm">
									<span class="text-muted-foreground">Progress</span>
									<span class="text-foreground">
										{displayItem.approvals?.length ?? 0} / {approvalProfile.numApprovalsRequired}
									</span>
								</div>
							</div>
						</section>
					{:else if approvalProfileQuery?.isPending}
						<Skeleton class="h-24 w-full rounded-xl" />
					{/if}

					<!-- Work Item Details -->
					<section class="overflow-hidden rounded-xl border bg-card shadow-sm">
						{@render sectionHeader(Info, 'Work Item Details')}
						<div class="space-y-1 p-4">
							<div class="flex items-center justify-between gap-2 text-sm">
								<span class="text-muted-foreground">Status</span>
								{WorkItemStatus[displayItem.status]}
							</div>
							<div class="flex items-center justify-between gap-2 text-sm">
								<span class="text-muted-foreground">Type</span>
								{resourceMeta.workItemLabel}
							</div>
							<div class="flex items-center justify-between gap-2 text-sm">
								<span class="text-muted-foreground">Target</span>
								{resourceMeta.label}
							</div>
							{#if item.createdAt}
								<div class="flex justify-between gap-2 text-sm">
									<span class="text-muted-foreground">Created</span>
									<span class="text-right text-foreground"
										>{parseProtoTime(item.createdAt)}</span
									>
								</div>
							{/if}
						</div>
					</section>

					<!-- Approvals -->
					{#if displayItem.approvals && displayItem.approvals.length > 0}
						<section
							class="overflow-hidden rounded-xl border bg-card shadow-sm"
						>
							{@render sectionHeader(Users, 'Approvals')}
							<div class="space-y-2 p-4">
								{#each displayItem.approvals as approval (approval.userId)}
									<div class="flex items-center justify-between gap-2 text-sm">
										<span class="font-medium">{approval.username}</span>
										{#if approval.createdAt}
											<span class="text-muted-foreground"
												>{parseProtoTime(approval.createdAt)}</span
											>
										{/if}
									</div>
								{/each}
							</div>
						</section>
					{/if}
				</div>

				{#if canApprove}
					<div
						class="sticky bottom-0 z-10 mt-auto border-t bg-background/95 p-4 backdrop-blur supports-backdrop-filter:bg-background/75"
					>
						<div class="flex flex-wrap justify-end gap-2">
							{#if canEditWorkItem}
								<Button
									variant="outline"
									class="mr-auto px-4 has-[>svg]:px-4"
									onclick={() => (editing = true)}
									disabled={rejectMutation.isPending ||
										approveMutation.isPending}
								>
									<SquarePen class="size-4" />
									Edit
								</Button>
							{/if}
							<Button
								variant="destructive"
								onclick={() => rejectMutation.mutate({ id: item.id })}
								disabled={rejectMutation.isPending || approveMutation.isPending}
							>
								{rejectMutation.isPending ? 'Rejecting...' : 'Deny'}
							</Button>
							<Button
								variant="default"
								class="bg-green-600 text-white hover:bg-green-700"
								onclick={() => approveMutation.mutate({ id: item.id })}
								disabled={approveMutation.isPending || rejectMutation.isPending}
							>
								{#if approveMutation.isPending}
									{displayItem.status === WorkItemStatus.FAILED
										? 'Retrying...'
										: 'Approving...'}
								{:else}
									{displayItem.status === WorkItemStatus.FAILED
										? 'Retry'
										: 'Approve'}
								{/if}
							</Button>
						</div>
					</div>
				{/if}
			</div>
		</div>
	{/if}
</div>
