<script lang="ts">
	import type { MessageInitShape } from '@bufbuild/protobuf';
	import { create, fromJsonString, toJsonString } from '@bufbuild/protobuf';
	import {
		Camera,
		CircleAlert,
		Download,
		LoaderCircle,
		Upload
	} from '@lucide/svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { toast } from 'svelte-sonner';

	import { registry } from '#gen/registry';
	import FileUploadField from '#lib/components/form/FileUploadField.svelte';
	import * as Alert from '#lib/components/shadcn/ui/alert';
	import { Button } from '#lib/components/shadcn/ui/button';
	import * as Tabs from '#lib/components/shadcn/ui/tabs';
	import ImportResultSummary from '#lib/components/snapshot/ImportResultSummary.svelte';
	import ModelChecklist, {
		type ModelChecklistItem
	} from '#lib/components/snapshot/ModelChecklist.svelte';
	import ModelSummary from '#lib/components/snapshot/ModelSummary.svelte';
	import RestoreOptions from '#lib/components/snapshot/RestoreOptions.svelte';
	import {
		callUnaryMethod,
		createMutation,
		getTransport,
		paginationRequest,
		useQueryClient
	} from '#lib/pki-query';
	import { getAuthContext } from '#lib/stores/auth.svelte';
	import {
		type ConflictStrategyKey,
		countModels,
		type ExportModel,
		exportModels,
		filterExportData,
		strategyForKey
	} from '#lib/utils/export-data';
	import { Action } from '#proto/otpki/common/auth/v1/auth_pb';
	import {
		type ExportData,
		ExportDataSchema,
		ExportPaginationSchema,
		ImportOptionsSchema,
		type ImportResult
	} from '#proto/otpki/common/core/importer/v1/importer_pb';
	import {
		exportData,
		importData
	} from '#proto/otpki/public/importer/v1/importer-ImporterService_connectquery';

	const auth = getAuthContext();
	const transport = getTransport();
	const queryClient = useQueryClient();

	const models = exportModels();
	const resourceByKey = new Map(models.map((m) => [m.key, m.resource]));

	const exportItems = $derived<ModelChecklistItem[]>(
		models.map((m) => ({
			key: m.key,
			label: m.label,
			disabled: m.resource !== undefined && !auth.can(m.resource, Action.READ)
		}))
	);
	const enabledExportKeys = $derived(
		new Set(exportItems.filter((i) => !i.disabled).map((i) => i.key))
	);
	const exportSelected = new SvelteSet<string>();

	const canBackup = $derived(exportItems.some((i) => !i.disabled));
	const canRestore = $derived(
		models.some(
			(m) => m.resource === undefined || auth.can(m.resource, Action.CREATE)
		)
	);

	let activeTab = $state('backup');
	$effect(() => {
		if (activeTab === 'backup' && !canBackup) activeTab = 'restore';
		else if (activeTab === 'restore' && !canRestore) activeTab = 'backup';
	});

	// Default to everything selected once permissions resolve
	let selectionReady = $state(false);
	$effect(() => {
		if (selectionReady || auth.loading) return;
		for (const item of exportItems) {
			if (!item.disabled) exportSelected.add(item.key);
		}
		selectionReady = true;
	});

	function selectAllExport() {
		for (const item of exportItems) {
			if (!item.disabled) exportSelected.add(item.key);
		}
	}

	let isBackingUp = $state(false);
	let backupError = $state<string | undefined>(undefined);
	let backupData = $state<ExportData | undefined>(undefined);
	let backupCounts = $state<ExportModel[]>([]);
	let snapshotJson = $state<string | undefined>(undefined);

	const backupTotal = $derived(
		backupCounts.reduce((sum, m) => sum + m.count, 0)
	);
	const snapshotSizeLabel = $derived.by(() => {
		const bytes = snapshotJson?.length ?? 0;
		if (bytes < 1024) return `${bytes} B`;
		if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`;
		if (bytes < 1073741824) return `${(bytes / 1048576).toFixed(1)} MB`;
		return `${(bytes / 1073741824).toFixed(1)} GB`;
	});

	async function handleSnapshot() {
		const keys = [...exportSelected].filter((k) => enabledExportKeys.has(k));
		if (keys.length === 0 || isBackingUp) return;
		isBackingUp = true;
		backupError = undefined;
		backupData = undefined;
		backupCounts = [];
		snapshotJson = undefined;
		try {
			const pagination: Record<
				string,
				ReturnType<typeof paginationRequest>
			> = {};
			for (const key of keys) {
				pagination[key] = paginationRequest({});
			}
			const response = await callUnaryMethod(transport, exportData, {
				exportPagination: create(
					ExportPaginationSchema,
					pagination as MessageInitShape<typeof ExportPaginationSchema>
				)
			});
			for (const model of countModels(
				response.data ?? create(ExportDataSchema)
			)) {
				backupCounts = [...backupCounts, model];
			}
			backupData = response.data;
			snapshotJson = backupData
				? toJsonString(ExportDataSchema, backupData, {
						prettySpaces: 2,
						registry
					})
				: undefined;
		} catch (error) {
			backupError = `Failed to create snapshot: ${error instanceof Error ? error.message : String(error)}`;
		} finally {
			isBackingUp = false;
		}
	}

	function cancelBackup() {
		backupError = undefined;
		backupData = undefined;
		backupCounts = [];
		snapshotJson = undefined;
	}

	function downloadSnapshot(json: string) {
		const stamp = new Date().toISOString().slice(0, 19).replaceAll(':', '-');
		const url = URL.createObjectURL(
			new Blob([json], { type: 'application/json' })
		);
		const anchor = document.createElement('a');
		anchor.href = url;
		anchor.download = `otpki-snapshot-${stamp}.json`;
		anchor.click();
		URL.revokeObjectURL(url);
	}

	let restoreFile = $state<File | undefined>(undefined);
	let parsedRestore = $state<ExportData | undefined>(undefined);
	let parseError = $state<string | undefined>(undefined);
	let conflictStrategy = $state<ConflictStrategyKey>('error');
	let dryRun = $state(false);
	let importResult = $state<ImportResult | undefined>(undefined);

	const restoreCounts = $derived(
		parsedRestore ? countModels(parsedRestore) : []
	);
	const restoreItems = $derived<ModelChecklistItem[]>(
		restoreCounts.map((m) => {
			const resource = resourceByKey.get(m.key);
			return {
				key: m.key,
				label: m.label,
				count: m.count,
				disabled: resource !== undefined && !auth.can(resource, Action.CREATE)
			};
		})
	);
	const restoreSelected = new SvelteSet<string>();
	const selectedRestoreTotal = $derived(
		restoreItems
			.filter((i) => restoreSelected.has(i.key))
			.reduce((sum, i) => sum + (i.count ?? 0), 0)
	);
	const applied = $derived(!!importResult && !importResult.dryRun);

	async function handleFileChange(file: File | undefined) {
		restoreFile = file;
		parsedRestore = undefined;
		parseError = undefined;
		importResult = undefined;
		restoreSelected.clear();
		if (!file) return;
		try {
			await auth.ready;
			const parsed = fromJsonString(ExportDataSchema, await file.text(), {
				ignoreUnknownFields: true,
				registry
			});
			parsedRestore = parsed;
			for (const m of countModels(parsed)) {
				const resource = resourceByKey.get(m.key);
				if (resource === undefined || auth.can(resource, Action.CREATE)) {
					restoreSelected.add(m.key);
				}
			}
		} catch (error) {
			parseError = `Not a valid snapshot file: ${error instanceof Error ? error.message : String(error)}`;
		}
	}

	const restoreMutation = createMutation(importData, {
		onSuccess: (response) => {
			importResult = response.result;
			if (dryRun) {
				toast.success('Dry run complete', {
					description: 'No changes were made.'
				});
				return;
			}
			toast.success('Restore complete', {
				description: 'The snapshot has been successfully restored.'
			});
			queryClient.invalidateQueries({
				predicate: (query) => query.queryKey[0] === 'connect-query'
			});
		},
		onError: (error) => {
			toast.error(dryRun ? 'Dry run failed' : 'Restore failed', {
				description: error.message
			});
		}
	});

	function handleRestore() {
		if (!parsedRestore) return;
		const enabled = new Set(
			restoreItems.filter((i) => !i.disabled).map((i) => i.key)
		);
		const keep = new Set([...restoreSelected].filter((k) => enabled.has(k)));
		importResult = undefined;
		restoreMutation.mutate({
			data: filterExportData(parsedRestore, keep),
			options: create(ImportOptionsSchema, {
				conflictStrategy: strategyForKey(conflictStrategy),
				dryRun
			})
		});
	}

	function resetRestore() {
		restoreFile = undefined;
		parsedRestore = undefined;
		parseError = undefined;
		importResult = undefined;
		restoreSelected.clear();
		conflictStrategy = 'error';
		dryRun = false;
	}
</script>

<Tabs.Root bind:value={activeTab} class="gap-4">
	<Tabs.List class="grid w-full grid-cols-2">
		<Tabs.Trigger value="backup" disabled={!canBackup}>
			<Download class="size-4" />
			Backup
		</Tabs.Trigger>
		<Tabs.Trigger value="restore" disabled={!canRestore}>
			<Upload class="size-4" />
			Restore
		</Tabs.Trigger>
	</Tabs.List>

	<Tabs.Content value="backup" class="space-y-4">
		<p class="text-sm text-muted-foreground">
			Create a snapshot of the selected data as a JSON file.
		</p>
		{#if backupError}
			<Alert.Root variant="destructive">
				<CircleAlert class="size-4" />
				<Alert.Title>Snapshot failed</Alert.Title>
				<Alert.Description>{backupError}</Alert.Description>
			</Alert.Root>
		{/if}
		{#if isBackingUp}
			<div class="flex items-center gap-2 text-sm text-muted-foreground">
				<LoaderCircle class="size-4 animate-spin" />
				Capturing snapshot...
			</div>
			{#if backupCounts.length > 0}
				<ModelSummary
					title="Captured so far"
					models={backupCounts}
					total={backupTotal}
				/>
			{/if}
		{:else if backupData}
			{#if backupCounts.length > 0}
				<ModelSummary
					title="This snapshot contains"
					models={backupCounts}
					total={backupTotal}
				/>
			{:else}
				<Alert.Root variant="destructive">
					<CircleAlert class="size-4" />
					<Alert.Title>Nothing to snapshot</Alert.Title>
					<Alert.Description>
						The selected models contain no records to export.
					</Alert.Description>
				</Alert.Root>
			{/if}
		{:else}
			<div class="space-y-2">
				<div class="flex items-center justify-between">
					<span class="block text-sm font-medium">Data to include</span>
					<div class="flex gap-1">
						<Button
							variant="ghost"
							size="sm"
							class="h-7 px-2 text-xs"
							onclick={selectAllExport}
						>
							Select all
						</Button>
						<Button
							variant="ghost"
							size="sm"
							class="h-7 px-2 text-xs"
							onclick={() => exportSelected.clear()}
						>
							Select none
						</Button>
					</div>
				</div>
				<div class="rounded-md border px-3 py-1.5">
					<ModelChecklist items={exportItems} selected={exportSelected} />
				</div>
				<p class="text-xs text-muted-foreground">
					Only the selected models are exported. Records that reference data you
					leave out may not be restorable on another system.
				</p>
			</div>
		{/if}

		<div class="flex justify-end gap-2">
			{#if backupData}
				<Button variant="outline" onclick={cancelBackup}>Back</Button>
				{#if backupCounts.length > 0}
					<Button
						onclick={() => snapshotJson && downloadSnapshot(snapshotJson)}
						disabled={!snapshotJson}
					>
						<Download class="size-4" />
						Download Snapshot ({snapshotSizeLabel})
					</Button>
				{/if}
			{:else}
				<Button
					onclick={handleSnapshot}
					disabled={!canBackup || exportSelected.size === 0 || isBackingUp}
				>
					{#if isBackingUp}
						<LoaderCircle class="size-4 animate-spin" />
						Backing up...
					{:else}
						<Camera class="size-4" />
						Start Backup
					{/if}
				</Button>
			{/if}
		</div>
	</Tabs.Content>

	<Tabs.Content value="restore" class="space-y-4">
		{#if applied && importResult}
			<ImportResultSummary result={importResult} />
			<div class="flex justify-end">
				<Button onclick={resetRestore}>Restore Another</Button>
			</div>
		{:else}
			<p class="text-sm text-muted-foreground">
				Restore data from a snapshot file.
			</p>
			<FileUploadField
				class="pt-0"
				value={restoreFile}
				config={{ accept: '.json,application/json', readAs: 'text' }}
				onchange={handleFileChange}
			/>
			{#if parseError}
				<Alert.Root variant="destructive">
					<CircleAlert class="size-4" />
					<Alert.Title>Invalid snapshot file</Alert.Title>
					<Alert.Description>{parseError}</Alert.Description>
				</Alert.Root>
			{:else if parsedRestore}
				{#if restoreCounts.length > 0}
					<div class="space-y-2">
						<span class="block text-sm font-medium">Data to restore</span>
						<div class="rounded-md border px-3 py-1.5">
							<ModelChecklist items={restoreItems} selected={restoreSelected} />
						</div>
					</div>
				{:else}
					<Alert.Root variant="destructive">
						<CircleAlert class="size-4" />
						<Alert.Title>Empty snapshot</Alert.Title>
						<Alert.Description>
							The snapshot contains no records to restore.
						</Alert.Description>
					</Alert.Root>
				{/if}
			{/if}

			{#if parsedRestore && restoreCounts.length > 0}
				<RestoreOptions bind:strategy={conflictStrategy} bind:dryRun />
			{/if}

			{#if importResult}
				<ImportResultSummary result={importResult} />
			{/if}

			<div class="flex justify-end gap-2">
				<Button
					onclick={handleRestore}
					disabled={!parsedRestore ||
						selectedRestoreTotal === 0 ||
						restoreMutation.isPending}
				>
					{#if restoreMutation.isPending}
						<LoaderCircle class="size-4 animate-spin" />
						{dryRun ? 'Simulating...' : 'Restoring...'}
					{:else}
						<Upload class="size-4" />
						{dryRun ? 'Simulate dry run' : 'Restore'}
					{/if}
				</Button>
			</div>
		{/if}
	</Tabs.Content>
</Tabs.Root>
