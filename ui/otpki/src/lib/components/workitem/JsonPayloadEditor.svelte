<script lang="ts">
	import { create, type Message } from '@bufbuild/protobuf';
	import { toast } from 'svelte-sonner';
	import { defaults, superForm } from 'sveltekit-superforms';
	import { zod4Client as zodClient } from 'sveltekit-superforms/adapters';

	import { Button } from '#lib/components/shadcn/ui/button';
	import { Checkbox } from '#lib/components/shadcn/ui/checkbox';
	import { Input } from '#lib/components/shadcn/ui/input';
	import { Label } from '#lib/components/shadcn/ui/label';
	import {
		type JsonFieldConfig,
		type JsonPayloadEditorConfig
	} from '#lib/components/workitem/pendingData';
	import { createMutation, useQueryClient } from '#lib/pki-query';
	import type { WorkItem } from '#proto/otpki/common/auth/v1/auth_pb';
	import { UpdateWorkItemPendingDataRequestSchema } from '#proto/otpki/public/auth/work_item/v1/work_item_pb';
	import { updateWorkItemPendingData } from '#proto/otpki/public/auth/work_item/v1/work_item-WorkItemService_connectquery';

	interface Props {
		item: WorkItem;
		payload: Message;
		onSuccess: () => void;
		onCancel: () => void;
		config: JsonPayloadEditorConfig;
	}

	let { item, payload, onSuccess, onCancel, config }: Props = $props();

	const queryClient = useQueryClient();
	const mutation = createMutation(updateWorkItemPendingData, {
		onSuccess: () => {
			queryClient.invalidateQueries({ queryKey: ['GetWorkItem'] });
			queryClient.invalidateQueries({ queryKey: ['GetWorkItemList'] });
			toast.success('Pending changes updated');
			onSuccess();
		},
		onError: (error: Error) => {
			toast.error('Failed to update pending changes', {
				description: error.message
			});
		}
	});

	function parsePayloadJson(message: Message): Record<string, unknown> | null {
		const data = (message as { value?: Uint8Array }).value;
		if (!data?.length) return null;
		try {
			return JSON.parse(new TextDecoder().decode(data)) as Record<
				string,
				unknown
			>;
		} catch {
			return null;
		}
	}

	const originalJson = $derived(
		config.display(parsePayloadJson(payload) ?? {})
	);
	const initialValues = $derived(config.initialData(originalJson));

	const form = superForm(defaults(initialValues, zodClient(config.schema)), {
		SPA: true,
		dataType: 'json',
		resetForm: false,
		validators: zodClient(config.schema),
		onUpdate: async ({ form: f, cancel }) => {
			cancel();
			if (f.valid) {
				const nextData = config.repack(f.data, originalJson);
				const message = create(UpdateWorkItemPendingDataRequestSchema, {
					id: item.id,
					pendingData: nextData
				});
				mutation.mutate(message);
			}
		}
	});

	const { form: formData, enhance, errors: formErrors } = form;

	function updateValue(key: string, raw: unknown) {
		const field = config.fields.find((f) => f.key === key);
		if (!field) return;
		formData.update((data) => ({ ...data, [key]: raw ?? '' }));
	}

	function isVisible(field: JsonFieldConfig): boolean {
		if (!field.showWhen) return true;
		return field.showWhen($formData);
	}
</script>

<div class="space-y-4">
	<h3 class="text-lg font-semibold">{config.title}</h3>
	<p class="text-sm text-muted-foreground">
		Saving resets existing approvals. All required approvers must re-approve the
		amended content.
	</p>

	<form method="POST" use:enhance class="space-y-4">
		{#each config.fields as field (field.key)}
			{#if isVisible(field)}
				<div class="space-y-1.5">
					<Label for={`json-field-${field.key}`}>{field.label}</Label>
					{#if field.description}
						<p class="text-xs text-muted-foreground">{field.description}</p>
					{/if}
					{#if field.type === 'boolean'}
						<Checkbox
							id={`json-field-${field.key}`}
							checked={Boolean($formData[field.key])}
							onCheckedChange={(checked) =>
								updateValue(field.key, Boolean(checked))}
						/>
					{:else if field.type === 'datetime'}
						<Input
							id={`json-field-${field.key}`}
							type="text"
							value={($formData[field.key] ?? '') as string}
							placeholder="RFC 3339, e.g. 2025-01-01T00:00:00Z"
							oninput={(e) => updateValue(field.key, e.currentTarget.value)}
						/>
					{:else}
						<Input
							id={`json-field-${field.key}`}
							type="text"
							value={($formData[field.key] ?? '') as string}
							oninput={(e) => updateValue(field.key, e.currentTarget.value)}
						/>
					{/if}
					{#if $formErrors && $formErrors[field.key]}
						<p class="text-xs text-destructive">{$formErrors[field.key]}</p>
					{/if}
				</div>
			{/if}
		{/each}

		<div class="flex justify-end gap-2 pt-2">
			<Button type="button" variant="outline" onclick={onCancel}>Cancel</Button>
			<Button type="submit" disabled={mutation.isPending}>
				{mutation.isPending ? 'Saving...' : 'Save Changes'}
			</Button>
		</div>
	</form>
</div>
