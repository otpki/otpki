<script lang="ts">
	import CloneableForm from '#lib/components/form/CloneableForm.svelte';
	import EndEntityForm from '#lib/components/forms/EndEntityForm.svelte';
	import { getEndEntity } from '#proto/otpki/public/issuance/end_entity/v1/end_entity-EndEntityService_connectquery';
</script>

<CloneableForm
	form={EndEntityForm}
	getMethod={getEndEntity}
	dataExtractor={(res) => res.endEntity}
	entityName="end entity"
	nameField="loginId"
	omitFields={['password', 'passwordClear']}
/>
