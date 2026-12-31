<script lang="ts">
	import BaseForm from '#lib/components/form/BaseForm.svelte';
	import { approvalProfileEntity } from '#lib/entities';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import type { ApprovalProfile } from '#proto/otpki/common/auth/v1/auth_pb';

	interface Props {
		mode: 'create' | 'update';
		initialValues?: ApprovalProfile;
	}

	let { mode, initialValues }: Props = $props();

	setHeaderTitle('Approval Profiles');

	const entity = approvalProfileEntity;
	const fieldOptions = $derived(entity.buildFieldOptions({ mode }));
	const zodSchema = $derived(entity.zodSchema(mode));
</script>

<BaseForm
	{mode}
	entityName={entity.entityName}
	entityNameShort={entity.entityNameShort}
	listRoute={entity.listRoute}
	formFieldSchema={entity.formFieldSchema}
	{zodSchema}
	createMethod={entity.createMethod}
	createRequestSchema={entity.createRequestSchema}
	updateMethod={entity.updateMethod}
	updateRequestSchema={entity.updateRequestSchema}
	getMethod={entity.getMethod}
	dataExtractor={entity.dataExtractor}
	{initialValues}
	{fieldOptions}
	invalidateQueries={entity.invalidateQueries}
	descriptions={{
		create:
			'Create a new approval profile to define approval requirements for enrollment and issuance workflows',
		update: 'Update the approval profile settings'
	}}
/>
