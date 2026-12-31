<script lang="ts">
	import EnumBadge from '#lib/components/badges/EnumBadge.svelte';
	import { Checkbox } from '#lib/components/shadcn/ui/checkbox';
	import { EndEntityStatus } from '#proto/otpki/common/core/end_entity/v1/end_entity_pb';

	interface Props {
		value?: number | string;
		label?: string;
		description?: string;
		disabled?: boolean;
		id?: string;
	}

	let {
		value = $bindable(),
		label = 'Enrollment Access',
		description = '',
		disabled = false,
		id = 'end-entity-enrollment-access'
	}: Props = $props();

	let initialStatus = $state<EndEntityStatus | null>(null);

	function normalizeStatus(status: unknown): EndEntityStatus {
		if (typeof status === 'number') {
			return status as EndEntityStatus;
		}

		if (typeof status === 'string') {
			const enumKey = status.replace(/^END_ENTITY_STATUS_/, '');
			const enumValue =
				EndEntityStatus[enumKey as keyof typeof EndEntityStatus];
			if (typeof enumValue === 'number') {
				return enumValue as EndEntityStatus;
			}
		}

		return EndEntityStatus.UNSPECIFIED;
	}

	$effect(() => {
		if (initialStatus === null) {
			initialStatus = normalizeStatus(value);
		}
	});

	const savedStatus = $derived(initialStatus ?? normalizeStatus(value));
	const pendingStatus = $derived(normalizeStatus(value));
	const canStageStatusReset = $derived(
		savedStatus === EndEntityStatus.GENERATED
	);
	const resetChecked = $derived(
		canStageStatusReset && pendingStatus === EndEntityStatus.NEW
	);
	const savedStatusName = $derived(
		EndEntityStatus[savedStatus] ?? 'UNSPECIFIED'
	);
	const pendingStatusName = $derived(
		EndEntityStatus[pendingStatus] ?? 'UNSPECIFIED'
	);

	function handleCheckedChange(checked: boolean) {
		value = checked ? EndEntityStatus.NEW : savedStatus;
	}
</script>

<div class="space-y-4 px-4">
	<div class="space-y-2">
		<div class="flex flex-wrap items-center gap-2">
			<h4 class="text-sm font-semibold text-foreground">{label}</h4>
			<EnumBadge name={savedStatusName} value={savedStatus} />
		</div>
		{#if description}
			<p class="text-sm text-muted-foreground">{description}</p>
		{/if}
	</div>

	{#if canStageStatusReset}
		<div class="space-y-3 rounded-md border border-border/70 bg-muted/30 p-4">
			<div class="flex items-start gap-3">
				<Checkbox
					{id}
					checked={resetChecked}
					{disabled}
					onCheckedChange={(checked) => handleCheckedChange(Boolean(checked))}
				/>
				<div class="space-y-1">
					<label for={id} class="text-sm font-medium text-foreground">
						Set status to NEW upon Update
					</label>
					<p class="text-sm text-muted-foreground">
						Use this to allow another enrollment attempt for an end entity
						currently in GENERATED status.
					</p>
				</div>
			</div>

			{#if resetChecked}
				<div class="flex flex-wrap items-center gap-2 text-sm">
					<span class="text-muted-foreground">Pending update:</span>
					<EnumBadge name={pendingStatusName} value={pendingStatus} />
					<span class="text-muted-foreground">
						This change is only saved after you click Update End Entity.
					</span>
				</div>
			{/if}
		</div>
	{:else}
		<p class="text-sm text-muted-foreground">
			No status change is needed here unless the saved status is GENERATED. End
			entities in NEW or FAILED can already enroll.
		</p>
	{/if}
</div>
