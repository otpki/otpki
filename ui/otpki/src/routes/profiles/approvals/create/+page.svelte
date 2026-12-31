<script lang="ts">
	import CloneableForm from '#lib/components/form/CloneableForm.svelte';
	import ApprovalProfileForm from '#lib/components/forms/ApprovalProfileForm.svelte';
	import { getApprovalProfile } from '#proto/otpki/public/auth/approval_profile/v1/approval_profile-ApprovalProfileService_connectquery';
</script>

<CloneableForm
	form={ApprovalProfileForm}
	getMethod={getApprovalProfile}
	dataExtractor={(res) => res.approvalProfile}
	entityName="profile"
/>
