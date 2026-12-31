<script lang="ts">
	import { ChevronDownIcon } from '@lucide/svelte';

	import { Button } from '#lib/components/shadcn/ui/button';
	import * as Dialog from '#lib/components/shadcn/ui/dialog';
	import { getEnumOptions } from '#lib/utils/protobuf-forms';
	import { cn } from '#lib/utils/shadcn';
	import {
		RevocationReasonCode,
		RevocationReasonCodeSchema
	} from '#proto/otpki/common/x509/v1/x509_pb';

	import Combobox from '../form/Combobox.svelte';

	interface Props {
		open: boolean;
		onConfirm: (reasonCode: RevocationReasonCode) => void;
		onCancel: () => void;
		isPending?: boolean;
		title?: string;
		description?: string;
		confirmButtonText?: string;
	}

	let {
		open = $bindable(false),
		onConfirm,
		onCancel,
		isPending = false,
		title = 'Revoke Certificate',
		description = 'Select a reason for revoking this certificate. This action cannot be undone.',
		confirmButtonText = 'Revoke Certificate'
	}: Props = $props();

	let selectedReasonValue = $state<string | undefined>(undefined);

	const enumOptions = getEnumOptions(RevocationReasonCodeSchema);

	function renderEnumOptions(options: Record<string, string>) {
		return Object.entries(options)
			.filter(
				([k]) => !k.toLowerCase().includes('unspecified') && isNaN(Number(k))
			)
			.map(([label, value]) => ({
				label,
				value
			}));
	}

	const revocationReasonOptions = renderEnumOptions(enumOptions);

	// Get display label for selection
	const selectedLabel = $derived(
		selectedReasonValue
			? Object.entries(enumOptions).find(
					([_, v]) => v === selectedReasonValue
				)?.[0]
			: undefined
	);

	function handleConfirm() {
		if (selectedReasonValue) {
			// Look up enum number from schema
			const enumVal = RevocationReasonCodeSchema.values.find(
				(v) => v.name === selectedReasonValue
			);
			if (enumVal) {
				onConfirm(enumVal.number as RevocationReasonCode);
			}
		}
	}

	function handleCancel() {
		selectedReasonValue = undefined;
		onCancel();
	}

	function handleOpenChange(isOpen: boolean) {
		if (!isOpen) {
			handleCancel();
		}
	}
</script>

<Dialog.Root bind:open onOpenChange={handleOpenChange}>
	<Dialog.Content class="sm:max-w-md">
		<Dialog.Header>
			<Dialog.Title>{title}</Dialog.Title>
			<Dialog.Description>
				{description}
			</Dialog.Description>
		</Dialog.Header>
		<div class="grid gap-4 py-4">
			<Combobox
				options={revocationReasonOptions}
				value={selectedReasonValue}
				onSelectItem={(value: string) => {
					selectedReasonValue = value;
				}}
				onDeselectItem={() => {
					selectedReasonValue = undefined;
				}}
				selectHelpText="Select reason..."
				searchHelpText="Search reasons..."
				emptyHelpText="No reasons found."
			>
				{#snippet triggerBtn()}
					<div
						class="flex h-9 w-full items-center justify-between gap-2 rounded-md border border-input bg-transparent px-3 text-sm shadow-xs dark:bg-input/30 dark:hover:bg-input/50"
					>
						<span
							class={cn(
								!selectedLabel ? 'text-muted-foreground' : 'text-foreground',
								'min-w-0 truncate'
							)}
						>
							{selectedLabel || 'Select reason...'}
						</span>
						<ChevronDownIcon class="size-4 shrink-0 opacity-50" />
					</div>
				{/snippet}
			</Combobox>
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={handleCancel} disabled={isPending}>
				Cancel
			</Button>
			<Button
				variant="destructive"
				onclick={handleConfirm}
				disabled={!selectedReasonValue || isPending}
			>
				{isPending ? 'Revoking...' : confirmButtonText}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>
