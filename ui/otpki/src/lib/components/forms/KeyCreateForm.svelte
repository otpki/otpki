<script lang="ts">
	import BaseForm from '#lib/components/form/BaseForm.svelte';
	import { keyEntity } from '#lib/entities';
	import { setHeaderTitle } from '#lib/stores/header.svelte';

	setHeaderTitle('Create Key');
</script>

<BaseForm
	mode="create"
	entityName={keyEntity.entityName}
	entityNameShort={keyEntity.entityNameShort}
	listRoute={keyEntity.listRoute}
	formFieldSchema={keyEntity.formFieldSchema}
	zodSchema={keyEntity.zodSchema('create')}
	createMethod={keyEntity.createMethod}
	createRequestSchema={keyEntity.createRequestSchema}
	fieldOptions={keyEntity.buildFieldOptions({ mode: 'create' })}
	invalidateQueries={keyEntity.invalidateQueries}
	descriptions={{
		create: 'Create a new key.'
	}}
	submitLabels={{
		create: 'Create Key'
	}}
/>
