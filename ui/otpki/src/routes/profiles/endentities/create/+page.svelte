<script lang="ts">
	import CloneableForm from '#lib/components/form/CloneableForm.svelte';
	import EndEntityProfileForm from '#lib/components/forms/EndEntityProfileForm.svelte';
	import { getEndEntityProfile } from '#proto/otpki/public/issuance/end_entity_profile/v1/end_entity_profile-EndEntityProfileService_connectquery';
</script>

<CloneableForm
	form={EndEntityProfileForm}
	getMethod={getEndEntityProfile}
	dataExtractor={(res) => res.profile}
	entityName="profile"
/>
