<script lang="ts">
	import MutationForm from '#lib/components/form/MutationForm.svelte';
	import { unpackWorkItemPendingData } from '#lib/components/workitem/pendingData';
	import { getWorkItemEditor } from '#lib/components/workitem/workItemRegistry';
	import type { WorkItem } from '#proto/otpki/common/auth/v1/auth_pb';
	import { UpdateWorkItemPendingDataRequestSchema } from '#proto/otpki/public/auth/work_item/v1/work_item_pb';
	import { updateWorkItemPendingData } from '#proto/otpki/public/auth/work_item/v1/work_item-WorkItemService_connectquery';

	interface Props {
		item: WorkItem;
		onSuccess?: () => void;
		onCancel?: () => void;
	}

	let { item, onSuccess, onCancel }: Props = $props();

	const payload = $derived(
		unpackWorkItemPendingData(item.pendingData)?.message ?? null
	);
	const editor = $derived(
		payload ? getWorkItemEditor(payload, item) : undefined
	);
</script>

{#if payload && editor}
	{#if editor.component}
		<editor.component
			{item}
			{payload}
			onSuccess={onSuccess ?? (() => {})}
			onCancel={onCancel ?? (() => {})}
			{...editor.componentProps ?? {}}
		/>
	{:else if editor.formFieldSchema && editor.zodSchema && editor.repack}
		<MutationForm
			method={updateWorkItemPendingData}
			requestSchema={UpdateWorkItemPendingDataRequestSchema}
			formFieldSchema={editor.formFieldSchema}
			zodSchema={editor.zodSchema}
			fieldOptions={editor.fieldOptions?.(payload, item)}
			initialValues={editor.initialValues?.(payload, item)}
			transformFormData={async (formData, changedPaths) => ({
				id: item.id,
				pendingData: editor.repack!(payload, formData, changedPaths)
			})}
			title="Edit Pending Changes"
			description="Saving resets existing approvals. All required approvers must re-approve the amended content."
			submitLabel="Save Changes"
			successMessage="Pending changes updated"
			successDescription="Approvals were reset for re-review."
			invalidateQueries={['GetWorkItemList', 'GetWorkItem']}
			onSuccess={() => onSuccess?.()}
			{onCancel}
			class="my-0 max-w-none shadow-none hover:shadow-none"
		/>
	{:else}
		<p class="text-sm text-muted-foreground">
			This work item cannot be edited in the UI.
		</p>
	{/if}
{/if}
