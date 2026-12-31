<script lang="ts">
	import { certificateAuthorityEntity } from '#lib/entities';
	import { BaseForm } from '#lib/forms';

	interface Props {
		mode: 'create' | 'update';
	}

	let { mode }: Props = $props();

	const entity = certificateAuthorityEntity;
	const fieldOptions = $derived(entity.buildFieldOptions({ mode }));
	const zodSchema = $derived(entity.zodSchema(mode));
	const initialValues = $derived(
		mode === 'create' ? entity.createInitialValues : undefined
	);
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
	transformFormData={entity.transformFormData}
	{fieldOptions}
	{initialValues}
	invalidateQueries={entity.invalidateQueries}
	descriptions={{
		create: 'Create a new certificate authority.',
		update: 'Update the certificate authority settings.'
	}}
	submitLabels={{
		create: 'Create Certificate Authority',
		update: 'Update Certificate Authority'
	}}
/>
