<script lang="ts">
	import CloneableForm from '#lib/components/form/CloneableForm.svelte';
	import CertificateProfileForm from '#lib/components/forms/CertificateProfileForm.svelte';
	import { getCertificateProfile } from '#proto/otpki/public/issuance/certificate_profile/v1/certificate_profile-CertificateProfileService_connectquery';
</script>

<CloneableForm
	form={CertificateProfileForm}
	getMethod={getCertificateProfile}
	dataExtractor={(res) => res.profile}
	entityName="profile"
/>
