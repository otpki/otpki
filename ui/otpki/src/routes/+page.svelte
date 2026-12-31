<script lang="ts">
	import { WandSparkles } from '@lucide/svelte';

	import DataPanel from '#lib/components/panel/DataPanel.svelte';
	import DashboardMetrics from '#lib/components/pki/DashboardMetrics.svelte';
	import TaskQueues from '#lib/components/pki/TaskQueues.svelte';
	import { buttonVariants } from '#lib/components/shadcn/ui/button';
	import WorkItemsList from '#lib/components/table/WorkItemsList.svelte';
	import WorkItemInfo from '#lib/components/workitem/WorkItemInfo.svelte';
	import { getAuthContext } from '#lib/stores/auth.svelte';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import { getInstanceContext } from '#lib/stores/instance.svelte';
	import { findNavRequirements } from '#lib/types/navigation/navbar';
	import { Resource, type WorkItem } from '#proto/otpki/common/auth/v1/auth_pb';
	import { resolve } from '$app/paths';

	const instance = getInstanceContext();
	const auth = getAuthContext();

	// Without the issuance service the dashboard is reduced to just the
	// end-entity work items (the enrollment-service feature set).
	const issuanceEnabled = instance.enabled('issuance');

	// Same gate the sidebar applies to the Setup Wizard nav item.
	const canOpenWizard = $derived(
		findNavRequirements('/setup')?.some(([r, a]) => auth.can(r, a)) ?? true
	);

	setHeaderTitle(issuanceEnabled ? 'Dashboard' : 'Work Items');

	let isPanelOpen = $state(true);

	// Work items
	let workItemsCount = $state(0);
	let selectedItem = $state<WorkItem | null>(null);
	let isDetailOpen = $derived(selectedItem !== null);
</script>

<!-- Page-level right panel for WorkItemInfo -->
<DataPanel
	bind:isOpen={isDetailOpen}
	class="min-h-0 flex-1"
	collapsible={true}
	side="right"
	defaultSize={60}
	minSize={20}
	maxSize={70}
	panelScrollable={false}
	onClose={() => (selectedItem = null)}
>
	{#if issuanceEnabled}
		<!-- Main content: dashboard + bottom work items panel -->
		<DataPanel
			bind:isOpen={isPanelOpen}
			class="min-h-0 flex-1"
			collapsible={true}
			side="bottom"
			defaultSize={workItemsCount > 0 ? 30 : 10}
			minSize={10}
			maxSize={94}
			showHandle={true}
			alwaysShowHandle={true}
			panelScrollable={false}
		>
			{#snippet customHandle()}
				<div
					class="group relative z-10 flex cursor-ns-resize items-center gap-2 rounded-t-lg border border-b-0 bg-background px-4 py-2 shadow-sm transition-all select-none hover:bg-accent/50 hover:shadow-md"
				>
					<div class="absolute inset-x-0 top-1 flex justify-center">
						<div
							class="h-1 w-12 rounded-full bg-border transition-colors group-hover:bg-muted-foreground/30"
						></div>
					</div>
					<span class="mt-1 text-sm font-medium">Work Items</span>
					{#if workItemsCount > 0}
						<span
							class="mt-1 flex h-5 min-w-5 items-center justify-center rounded-full bg-primary px-1.5 text-xs font-semibold text-primary-foreground transition-transform group-hover:scale-110"
						>
							{workItemsCount}
						</span>
					{/if}
				</div>
			{/snippet}

			<!-- Charts Section -->
			<div class="h-full overflow-y-auto">
				<div
					class="mx-4 mt-4 flex items-center justify-between gap-4 rounded-lg border bg-card px-4 py-3"
				>
					<div class="flex items-center gap-3">
						<WandSparkles class="h-5 w-5 text-muted-foreground" />
						<div>
							<div class="text-sm font-medium">Set up a new PKI</div>
							<div class="text-xs text-muted-foreground">
								Step-by-step wizard: keys, certificate authorities, and
								enrollment profiles.
							</div>
						</div>
					</div>
					{#if canOpenWizard}
						<a
							href={resolve('setup')}
							class={buttonVariants({ variant: 'outline', size: 'sm' })}
							>Open wizard</a
						>
					{/if}
				</div>
				<div class="grid gap-4 p-4 pb-12 lg:h-full lg:min-h-144 lg:grid-cols-3">
					<DashboardMetrics class="min-h-0 lg:col-span-2" />
					<TaskQueues class="max-h-128 min-h-0 lg:max-h-none" />
				</div>
			</div>

			<!-- Work Items List Panel -->
			{#snippet panel()}
				<div class="flex h-full flex-col">
					<div class="border-b px-6 py-4">
						<h3 class="text-lg font-semibold">Work Items</h3>
						<p class="text-sm text-muted-foreground">
							Review and manage approval requests
						</p>
					</div>
					<div class="min-h-0 flex-1">
						<WorkItemsList
							onCountChange={(count) => (workItemsCount = count)}
							onSelect={(item) => (selectedItem = item)}
							selectedId={selectedItem?.id}
						/>
					</div>
				</div>
			{/snippet}
		</DataPanel>
	{:else}
		<!-- Enrollment-service home: end-entity work items only -->
		<div class="flex h-full flex-col">
			<div class="border-b px-6 py-4">
				<h3 class="text-lg font-semibold">Work Items</h3>
				<p class="text-sm text-muted-foreground">
					Review and manage approval requests
				</p>
			</div>
			<div class="min-h-0 flex-1">
				<WorkItemsList
					resourceTypes={[Resource.END_ENTITY]}
					onSelect={(item) => (selectedItem = item)}
					selectedId={selectedItem?.id}
				/>
			</div>
		</div>
	{/if}

	<!-- Work Item Detail Side Panel -->
	{#snippet panel()}
		{#if selectedItem}
			<WorkItemInfo item={selectedItem} onClose={() => (selectedItem = null)} />
		{/if}
	{/snippet}
</DataPanel>
