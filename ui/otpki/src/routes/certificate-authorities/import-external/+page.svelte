<script lang="ts">
	import CertificateChainUploadField from '#lib/components/form/CertificateChainUploadField.svelte';
	import MutationForm from '#lib/components/form/MutationForm.svelte';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import type { FormOptions } from '#lib/types/components/form.svelte';
	import { externalCertificateAuthorityImportSchema } from '#lib/types/schemas/caFormSchema';
	import { CertificateAuthorityIssuer } from '#proto/otpki/common/core/certificate_authority/v1/certificate_authority_pb';
	import { CertificateProfileSchema } from '#proto/otpki/common/core/certificate_profile/v1/certificate_profile_pb';
	import { ImportCertificateAuthorityRequestSchema } from '#proto/otpki/public/issuance/certificate_authority/v1/certificate_authority_pb';
	import { importCertificateAuthority } from '#proto/otpki/public/issuance/certificate_authority/v1/certificate_authority-CertificateAuthorityService_connectquery';
	import { GetCertificateProfileListRequestSchema } from '#proto/otpki/public/issuance/certificate_profile/v1/certificate_profile_pb';
	import { getCertificateProfileList } from '#proto/otpki/public/issuance/certificate_profile/v1/certificate_profile-CertificateProfileService_connectquery';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';

	setHeaderTitle('Import External CA');

	const fieldOptions: FormOptions = {
		exclude: [
			'keyConfig',
			'keyFormat',
			'keyMaterial',
			'password',
			'certificateAuthority.id',
			'certificateAuthority.status',
			'certificateAuthority.createdAt',
			'certificateAuthority.updatedAt',
			'certificateAuthority.providerId',
			'certificateAuthority.providerConfig',
			'certificateAuthority.issuer',
			'certificateAuthority.issuerCertificateAuthorityId',
			'certificateAuthority.certificateChain',
			'certificateAuthority.keyId',
			'certificateAuthority.alternativeKeyId',
			'certificateAuthority.renewedCertificates',
			'certificateAuthority.rolloverCertificateChain',
			'certificateAuthority.linkCertificates',
			'certificateAuthority.rolloverKeyId',
			'certificateAuthority.rolloverAlternativeKeyId',
			'certificateAuthority.revokedAt',
			'certificateAuthority.revocationReason',
			'certificateAuthority.ephemeralEndEntity',
			'certificateAuthority.ephemeralCertificate',
			'certificateAuthority.leaveEndEntityUnfinished',
			'certificateAuthority.addEditEndEntityApprovalProfileId',
			'certificateAuthority.revocationApprovalProfileId',
			'certificateAuthority.caActivationApprovalProfileId',
			'certificateAuthority.keyRecoveryApprovalProfileId',
			'certificateAuthority.publisherIds'
		],
		fieldGroups: [
			{
				id: 'basic',
				label: 'External CA',
				fields: [
					'certificateAuthority.name',
					'certificateAuthority.description'
				],
				collapsible: false
			},
			{
				id: 'profile',
				label: 'Certificate Profile',
				fields: ['certificateAuthority.certificateProfileId'],
				collapsible: false
			},
			{
				id: 'chain',
				label: 'CA Certificate Chain',
				fields: ['certificateChain'],
				collapsible: false
			}
		],
		labelMap: {
			'certificateAuthority.name': 'Name',
			'certificateAuthority.description': 'Description',
			'certificateAuthority.certificateProfileId': 'Certificate Profile',
			certificateChain: 'CA certificate chain'
		},
		fieldConfigs: {
			'certificateAuthority.certificateProfileId': {
				required: true,
				description:
					'Required for the CA record. OTPKI reads subject and SAN settings from the uploaded certificate.'
			},
			certificateChain: {
				required: true,
				description:
					'Upload the CA certificate first, then its issuer certificates.'
			}
		},
		queryFields: {
			'certificateAuthority.certificateProfileId': {
				method: getCertificateProfileList,
				requestSchema: GetCertificateProfileListRequestSchema,
				listItemSchema: CertificateProfileSchema,
				valueField: 'id',
				labelField: 'name',
				displayFields: ['id', 'name', 'description'],
				searchFields: ['id', 'name'],
				pageSize: 10,
				createUrl: resolve('profiles/certificates/create'),
				itemName: 'X.509 Certificate Profile'
			}
		},
		componentMap: {
			certificateChain: { component: CertificateChainUploadField }
		}
	};

	const initialValues = {
		certificateAuthority: {
			providerId: 'x509',
			issuer: CertificateAuthorityIssuer.EXTERNAL_CA
		}
	};
</script>

<div class="container mx-auto px-6 py-6">
	<div class="mb-6">
		<h1 class="text-3xl font-bold">Import External CA</h1>
		<p class="mt-2 text-muted-foreground">
			Upload the public CA certificate chain. OTPKI derives X.509 subject and
			SAN settings from the certificate. No private key is needed.
		</p>
	</div>

	<MutationForm
		title="External CA"
		description="The CA certificate must be first, followed by issuer certificates."
		method={importCertificateAuthority}
		requestSchema={ImportCertificateAuthorityRequestSchema}
		formFieldSchema={ImportCertificateAuthorityRequestSchema}
		zodSchema={externalCertificateAuthorityImportSchema}
		{fieldOptions}
		{initialValues}
		invalidateQueries={['GetCertificateAuthorityList']}
		onSuccess={() => goto(resolve('certificate-authorities'))}
		submitLabel="Import External CA"
		editMode={false}
	/>
</div>
