import type { WizardContext, WizardDefinition } from '#lib/types/wizard';
import { CertificateAuthorityIssuer } from '#proto/otpki/common/core/certificate_authority/v1/certificate_authority_pb';
import { CertificateProfilePurpose } from '#proto/otpki/common/core/certificate_profile/v1/certificate_profile_pb';

// True while the user chose a dedicated issuing CA at the issuing-choice step
const separateIssuingCa = (ctx: WizardContext): boolean =>
	ctx['issuing-choice']?.choiceId === 'separate';

// The CA that should issue end-entity certificates in this run
const issuingCaId = (ctx: WizardContext): string | undefined =>
	ctx['issuing-ca']?.entityId ?? ctx['root-ca']?.entityId;

// Field names are shared by cert profiles and CAs, so one wiring shape
// covers both: attach the approval profile to enrollment/revocation and the
// publisher to issued-cert events, when the user created them earlier.
const dependencyRefs = (ctx: WizardContext) => {
	const approvalId = ctx['approval-profile']?.entityId;
	const publisherId = ctx['publisher']?.entityId;
	return {
		addEditEndEntityApprovalProfileId: approvalId,
		revocationApprovalProfileId: approvalId,
		publisherIds: publisherId ? [publisherId] : undefined
	};
};

// Bootstraps a full PKI: key storage, signing keys, approval/publishing
// resources, a root CA, an optional issuing CA, and the profiles needed to
// enroll end-entity certificates. Every entity step reuses its descriptor
// (schemas, RPCs, field options) from #lib/entities, so proto/API changes
// flow through automatically.
export const newPkiWizard: WizardDefinition = {
	id: 'new-pki',
	title: 'Set up a new PKI',
	description:
		'Guided setup for a certificate authority hierarchy and the profiles needed to issue certificates.',
	steps: [
		{
			id: 'welcome',
			kind: 'info',
			title: 'Welcome',
			paragraphs: [
				'This wizard walks through building a working PKI: key storage, signing keys, a root certificate authority, an optional issuing CA, and the profiles used to enroll certificates.',
				'Each step can create a new resource or reuse one that already exists — so you can resume a partial setup or attach new pieces to a PKI you already run.',
				'Progress is saved as you go; you can leave and pick up where you left off, or jump between steps using the list on the left.'
			]
		},
		{
			id: 'key-storage-config',
			kind: 'entity',
			entity: 'keyStorageConfig',
			allowExisting: true,
			optional: true,
			title: 'Key storage config',
			description:
				'Where private keys are generated and stored — software crypto, an HSM, or a cloud KMS. Keys created in this wizard will use it.'
		},
		{
			id: 'ca-key',
			kind: 'entity',
			entity: 'key',
			allowExisting: true,
			title: 'CA signing key',
			description:
				'The private key your root CA uses to sign certificates. Pick an existing key or create a new one.',
			initialValues: (ctx) => ({
				keyStorageConfigId: ctx['key-storage-config']?.entityId
			})
		},
		{
			id: 'approval-profile',
			kind: 'entity',
			entity: 'approvalProfile',
			allowExisting: true,
			optional: true,
			title: 'Approval profile',
			description:
				'Optional. Defines who must approve enrollment, edit, and revocation requests before they are applied.'
		},
		{
			id: 'publisher',
			kind: 'entity',
			entity: 'publisher',
			allowExisting: true,
			optional: true,
			title: 'Publisher',
			description:
				'Optional. Publishes issued certificates, CRLs, and credentials to an external system.'
		},
		{
			id: 'ca-profile',
			kind: 'entity',
			entity: 'certificateProfile',
			allowExisting: true,
			title: 'CA certificate profile',
			description:
				'Shapes certificates for certificate authorities — used for the root CA below.',
			initialValues: (ctx) => ({
				purpose: CertificateProfilePurpose.ROOT_CA,
				...dependencyRefs(ctx)
			})
		},
		{
			id: 'root-ca',
			kind: 'entity',
			entity: 'certificateAuthority',
			allowExisting: true,
			title: 'Root certificate authority',
			description:
				'The self-signed trust anchor of your PKI. Defaults to the key and profile from the previous steps.',
			initialValues: (ctx) => ({
				issuer: CertificateAuthorityIssuer.SELF_SIGNED,
				keyId: ctx['ca-key']?.entityId,
				certificateProfileId: ctx['ca-profile']?.entityId,
				...dependencyRefs(ctx)
			})
		},
		{
			id: 'issuing-choice',
			kind: 'choice',
			title: 'Issuing CA',
			description:
				'End-entity certificates can be issued directly by the root CA, or by a dedicated issuing CA signed by the root.',
			defaultOption: 'separate',
			options: [
				{
					id: 'separate',
					label: 'Create a separate issuing CA',
					description:
						'Recommended. The root CA stays offline-ish and day-to-day issuance happens under the intermediate.'
				},
				{
					id: 'root',
					label: 'Issue directly from the root CA',
					description:
						'Simpler setup. The root CA signs end-entity certificates itself.'
				}
			]
		},
		{
			id: 'issuing-key',
			kind: 'entity',
			entity: 'key',
			allowExisting: true,
			requires: separateIssuingCa,
			title: 'Issuing CA key',
			description: 'The private key your issuing CA uses to sign certificates.',
			initialValues: (ctx) => ({
				keyStorageConfigId: ctx['key-storage-config']?.entityId
			})
		},
		{
			id: 'issuing-profile',
			kind: 'entity',
			entity: 'certificateProfile',
			allowExisting: true,
			requires: separateIssuingCa,
			title: 'Issuing CA certificate profile',
			description: 'Shapes the certificate for the issuing (subordinate) CA.',
			initialValues: (ctx) => ({
				purpose: CertificateProfilePurpose.SUB_CA,
				...dependencyRefs(ctx)
			})
		},
		{
			id: 'issuing-ca',
			kind: 'entity',
			entity: 'certificateAuthority',
			allowExisting: true,
			requires: separateIssuingCa,
			title: 'Issuing certificate authority',
			description:
				'Signed by your root CA. Issues the day-to-day end-entity certificates.',
			initialValues: (ctx) => ({
				issuer: CertificateAuthorityIssuer.MANAGED_CA,
				issuerCertificateAuthorityId: ctx['root-ca']?.entityId,
				keyId: ctx['issuing-key']?.entityId,
				certificateProfileId: ctx['issuing-profile']?.entityId,
				...dependencyRefs(ctx)
			})
		},
		{
			id: 'ee-cert-profile',
			kind: 'entity',
			entity: 'certificateProfile',
			allowExisting: true,
			title: 'End-entity certificate profile',
			description:
				'Shapes the certificates your services receive — e.g. TLS server certificates.',
			initialValues: (ctx) => ({
				purpose: CertificateProfilePurpose.END_ENTITY,
				...dependencyRefs(ctx)
			})
		},
		{
			id: 'ee-profile',
			kind: 'entity',
			entity: 'endEntityProfile',
			allowExisting: true,
			title: 'End entity profile',
			description:
				'Controls how certificate holders enroll — defaults to the resources created above.',
			initialValues: (ctx) => {
				const profileId = ctx['ee-cert-profile']?.entityId;
				const caId = issuingCaId(ctx);
				const publisherId = ctx['publisher']?.entityId;
				return {
					availableCertificateProfileIds: profileId ? [profileId] : undefined,
					defaultCertificateProfileId: profileId,
					availableCertificateAuthorityIds: caId ? [caId] : undefined,
					defaultCertificateAuthorityId: caId,
					availablePublisherIds: publisherId ? [publisherId] : undefined
				};
			}
		},
		{
			id: 'review',
			kind: 'review',
			title: 'Review your PKI'
		}
	]
};
