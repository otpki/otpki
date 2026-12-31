<script lang="ts">
	import type { DescMessage, DescMethodUnary } from '@bufbuild/protobuf';

	import MutationForm from '#lib/components/form/MutationForm.svelte';
	import ProviderTabs from '#lib/components/pki/ProviderTabs.svelte';
	import { pluginRegistry } from '#lib/plugins/compiled';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import type {
		FormFieldConfig,
		FormOptions,
		QueryFieldConfig
	} from '#lib/types/components/form.svelte';
	import { importBundleFormSchema } from '#lib/types/schemas/caFormSchema';
	import { conditions, RESET_TO_DEFAULT } from '#lib/utils/form-conditions';
	import { keyAlgorithmConditions } from '#lib/utils/key-algorithms';
	import { joinSanAttributeValues } from '#lib/utils/x509-ca';
	import { ApprovalProfileSchema } from '#proto/otpki/common/auth/v1/auth_pb';
	import {
		CertificateAuthorityIssuer,
		CertificateAuthoritySchema
	} from '#proto/otpki/common/core/certificate_authority/v1/certificate_authority_pb';
	import { CertificateProfileSchema } from '#proto/otpki/common/core/certificate_profile/v1/certificate_profile_pb';
	import { KeySchema } from '#proto/otpki/common/core/key/v1/key_pb';
	import { KeyStorageConfigSchema } from '#proto/otpki/common/core/key_storage_config/v1/key_storage_config_pb';
	import { PublisherSchema } from '#proto/otpki/common/core/publisher/v1/publisher_pb';
	import { GetApprovalProfileListRequestSchema } from '#proto/otpki/public/auth/approval_profile/v1/approval_profile_pb';
	import { getApprovalProfileList } from '#proto/otpki/public/auth/approval_profile/v1/approval_profile-ApprovalProfileService_connectquery';
	import { ImportCertificateAuthorityBundleRequestSchema } from '#proto/otpki/public/issuance/certificate_authority/v1/certificate_authority_pb';
	import { GetCertificateAuthorityListRequestSchema } from '#proto/otpki/public/issuance/certificate_authority/v1/certificate_authority_pb';
	import { importCertificateAuthorityBundle } from '#proto/otpki/public/issuance/certificate_authority/v1/certificate_authority-CertificateAuthorityService_connectquery';
	import { getCertificateAuthorityList } from '#proto/otpki/public/issuance/certificate_authority/v1/certificate_authority-CertificateAuthorityService_connectquery';
	import { GetCertificateProfileListRequestSchema } from '#proto/otpki/public/issuance/certificate_profile/v1/certificate_profile_pb';
	import { getCertificateProfileList } from '#proto/otpki/public/issuance/certificate_profile/v1/certificate_profile-CertificateProfileService_connectquery';
	import { GetKeyListRequestSchema } from '#proto/otpki/public/issuance/key/v1/key_pb';
	import { getKeyList } from '#proto/otpki/public/issuance/key/v1/key-KeyService_connectquery';
	import { GetKeyStorageConfigListRequestSchema } from '#proto/otpki/public/issuance/key_storage_config/v1/key_storage_config_pb';
	import { getKeyStorageConfigList } from '#proto/otpki/public/issuance/key_storage_config/v1/key_storage_config-KeyStorageConfigService_connectquery';
	import { GetPublisherListRequestSchema } from '#proto/otpki/public/issuance/publisher/v1/publisher_pb';
	import { getPublisherList } from '#proto/otpki/public/issuance/publisher/v1/publisher-PublisherService_connectquery';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';

	setHeaderTitle('Certificate Authorities');

	const providerOptions = $derived(
		pluginRegistry.certificateAuthorityProviders.options()
	);
	const mergedProviderOptions = $derived(
		pluginRegistry.certificateAuthorityProviders.mergedConfigOptions()
	);

	const createBaseQuery = (
		method: DescMethodUnary,
		requestSchema: DescMessage,
		listItemSchema: DescMessage,
		createUrl?: string,
		itemName?: string
	) => ({
		method,
		requestSchema,
		listItemSchema,
		valueField: 'id',
		labelField: 'name',
		displayFields: ['id', 'name', 'description'],
		searchFields: ['id', 'name'],
		pageSize: 10,
		createUrl,
		itemName
	});

	function prefixProviderOptions(
		prefix: string,
		opts: ReturnType<
			typeof pluginRegistry.certificateAuthorityProviders.mergedConfigOptions
		>
	): Partial<FormOptions> {
		const prefixKey = (k: string) =>
			k.startsWith('providerConfig.') ? `${prefix}.${k}` : k;
		const labelMap = Object.fromEntries(
			Object.entries(opts.labelMap).map(([k, v]) => [prefixKey(k), v])
		) as Record<string, string>;
		const fieldConfigs = Object.fromEntries(
			Object.entries(opts.fieldConfigs).map(([k, v]) => [prefixKey(k), v])
		) as Record<string, Partial<FormFieldConfig>>;
		const queryFields = Object.fromEntries(
			Object.entries(opts.queryFields).map(([k, v]) => [prefixKey(k), v])
		) as Record<string, QueryFieldConfig>;
		const templateFields = Object.fromEntries(
			Object.entries(opts.templateFields).map(([k, v]) => [prefixKey(k), v])
		) as Record<string, (string | Record<string, string[] | undefined>)[]>;

		return { labelMap, fieldConfigs, queryFields, templateFields };
	}

	const prefixedProviderOptions = $derived(
		prefixProviderOptions(
			'certificateAuthority.providerConfig',
			mergedProviderOptions
		)
	);

	const prefixedKeyDriverOptions = $derived.by(() => {
		const opts = pluginRegistry.keyDrivers.mergedImportOptions();
		const prefixKey = (k: string) =>
			k.startsWith('keyConfigData.') ? `keyConfig.${k}` : k;
		const prefixed = <T,>(o: Record<string, T>) =>
			Object.fromEntries(
				Object.entries(o).map(([k, v]) => [prefixKey(k), v])
			) as Record<string, T>;

		return {
			labelMap: prefixed(opts.labelMap),
			fieldConfigs: prefixed(opts.fieldConfigs),
			queryFields: prefixed(opts.queryFields),
			fileUploadFields: prefixed(opts.fileUploadFields)
		};
	});

	const baseFieldOptions: FormOptions = {
		exclude: [
			'certificateAuthority.id',
			'certificateAuthority.status',
			'certificateAuthority.createdAt',
			'certificateAuthority.updatedAt',
			'certificateAuthority.certificateChain',
			'certificateAuthority.renewedCertificates',
			'certificateAuthority.rolloverCertificateChain',
			'certificateAuthority.linkCertificates',
			'certificateAuthority.rolloverKeyId',
			'certificateAuthority.rolloverAlternativeKeyId',
			'certificateAuthority.revokedAt',
			'certificateAuthority.revocationReason',
			'keyConfig.keyType'
		],
		fieldGroups: [
			{
				id: 'basic',
				label: 'Certificate Authority',
				fields: [
					'certificateAuthority.name',
					'certificateAuthority.description',
					'certificateAuthority.providerId'
				],
				collapsible: false
			},
			{
				id: 'issuance',
				label: 'Issuance Configuration',
				fields: [
					'certificateAuthority.issuer',
					'certificateAuthority.issuerCertificateAuthorityId',
					'certificateAuthority.certificateProfileId'
				],
				collapsible: false
			},
			{
				id: 'provider',
				label: 'Provider Configuration',
				fields: ['certificateAuthority.providerConfig'],
				collapsible: false
			},
			{
				id: 'bundle',
				label: 'Bundle',
				fields: ['format', 'data', 'password'],
				collapsible: false
			}
		],
		labelMap: {
			'certificateAuthority.name': 'Name',
			'certificateAuthority.description': 'Description',
			'certificateAuthority.providerId': 'Provider Type',
			'certificateAuthority.issuer': 'Issuer Mode',
			'certificateAuthority.issuerCertificateAuthorityId': 'Parent CA',
			'certificateAuthority.certificateProfileId': 'Certificate Profile',
			'certificateAuthority.providerConfig': 'Provider Configuration',
			format: 'Bundle Format',
			data: 'Bundle File',
			password: 'Bundle Password',
			keyConfig: 'Key Configuration',
			'keyConfig.keyStorageConfigId': 'Key Storage Config',
			'keyConfig.keyDriverType': 'Key Driver Type',
			'keyConfig.keyConfigData': 'Import Key Configuration'
		},
		fieldConfigs: {
			'certificateAuthority.providerId': {
				required: true,
				defaultValue: 'x509'
			},
			'certificateAuthority.issuer': {
				defaultValue: 'CERTIFICATE_AUTHORITY_ISSUER_EXTERNAL_CA'
			},
			'certificateAuthority.issuerCertificateAuthorityId': {
				defaultValue: undefined
			},
			'certificateAuthority.certificateProfileId': {
				required: true
			},
			'certificateAuthority.keyId': {
				defaultValue: undefined
			},
			'certificateAuthority.alternativeKeyId': {
				defaultValue: undefined
			},
			format: {
				type: 'select',
				required: true,
				description: 'The format of the uploaded bundle.',
				defaultValue: 'pem-bundle',
				options: {
					'PEM bundle': 'pem-bundle',
					PKCS12: 'pkcs12',
					'Provider native': 'provider-native'
				}
			},
			data: {
				required: true,
				description:
					'PKCS12 (.p12/.pfx), PEM bundle, or provider-native bundle.'
			},
			password: {
				type: 'secret' as const,
				description: 'Password for encrypted bundles.'
			},
			keyConfig: {
				description:
					'Storage settings for the private key contained in the bundle.'
			},
			'keyConfig.keyConfigData': {
				description:
					'Configuration for importing the key based on the selected storage driver.'
			}
		},
		fileUploadFields: {
			data: {
				multiple: false,
				accept: '.p12,.pfx,.pem,.p7b,.p7c,.der',
				readAs: 'bytes'
			}
		},
		queryFields: {
			'certificateAuthority.certificateProfileId': createBaseQuery(
				getCertificateProfileList,
				GetCertificateProfileListRequestSchema,
				CertificateProfileSchema,
				resolve('profiles/certificates/create'),
				'Certificate Profile'
			),
			'certificateAuthority.issuerCertificateAuthorityId': {
				method: getCertificateAuthorityList,
				requestSchema: GetCertificateAuthorityListRequestSchema,
				listItemSchema: CertificateAuthoritySchema,
				valueField: 'id',
				labelField: 'name',
				displayFields: ['id', 'name', 'description'],
				searchFields: ['id', 'name'],
				pageSize: 10,
				createUrl: resolve('certificate-authorities/create'),
				itemName: 'CA'
			},
			'certificateAuthority.addEditEndEntityApprovalProfileId': createBaseQuery(
				getApprovalProfileList,
				GetApprovalProfileListRequestSchema,
				ApprovalProfileSchema,
				resolve('profiles/approvals/create'),
				'Approval Profile'
			),
			'certificateAuthority.revocationApprovalProfileId': createBaseQuery(
				getApprovalProfileList,
				GetApprovalProfileListRequestSchema,
				ApprovalProfileSchema,
				resolve('profiles/approvals/create'),
				'Approval Profile'
			),
			'certificateAuthority.caActivationApprovalProfileId': createBaseQuery(
				getApprovalProfileList,
				GetApprovalProfileListRequestSchema,
				ApprovalProfileSchema,
				resolve('profiles/approvals/create'),
				'Approval Profile'
			),
			'certificateAuthority.publisherIds': createBaseQuery(
				getPublisherList,
				GetPublisherListRequestSchema,
				PublisherSchema,
				resolve('publishing/publishers/create'),
				'Publisher'
			),
			'keyConfig.keyStorageConfigId': {
				method: getKeyStorageConfigList,
				requestSchema: GetKeyStorageConfigListRequestSchema,
				listItemSchema: KeyStorageConfigSchema,
				valueField: 'id',
				labelField: 'name',
				displayFields: ['id', 'name', 'keyDriverType'],
				searchFields: ['id', 'name'],
				pageSize: 10,
				createUrl: resolve('keys/keystorageconfig/create'),
				itemName: 'Key Storage Config'
			},
			'certificateAuthority.keyId': createBaseQuery(
				getKeyList,
				GetKeyListRequestSchema,
				KeySchema,
				resolve('keys/create'),
				'Key'
			),
			'certificateAuthority.alternativeKeyId': createBaseQuery(
				getKeyList,
				GetKeyListRequestSchema,
				KeySchema,
				resolve('keys/create'),
				'Key'
			)
		},
		conditionsMap: {
			'certificateAuthority.issuerCertificateAuthorityId': (data) => {
				const ca = data.certificateAuthority as
					Record<string, unknown> | undefined;
				const managed =
					typeof ca?.issuer === 'string' &&
					ca.issuer.toString().endsWith('MANAGED_CA');
				return {
					visible: managed,
					required: managed,
					value: managed ? undefined : RESET_TO_DEFAULT
				};
			},
			'*.oid': conditions.anyVisible(
				conditions.showWhen('*.attributeType', 'SUBJECT_DN_ATTR_TYPE_OID'),
				conditions.showWhen('*.attributeType', 'SAN_ATTR_TYPE_OID')
			),
			'*.attributeValue': conditions.switchOn('*.attributeType', {
				SAN_ATTR_TYPE_HW_MODULE: {
					description:
						'Hardware module name in <OID>;<hex string> format (e.g. 1.3.6.1.4.1.52332.2;000D6FFFFE20C01C).',
					placeholder: '1.3.6.1.4.1.52332.2;000D6FFFFE20C01C'
				}
			}),
			'certificateAuthority.providerConfig.signatureAlgorithm':
				keyAlgorithmConditions.signatureAlgorithmForKeyRecord(
					'certificateAuthority.keyId'
				),
			'certificateAuthority.providerConfig.alternativeSignatureAlgorithm':
				keyAlgorithmConditions.signatureAlgorithmForKeyRecord(
					'certificateAuthority.alternativeKeyId'
				),
			'keyConfig.keyDriverType': conditions.anyOr(
				conditions.set({ visible: false }),
				conditions.applyForeignDefaults({
					sourceField: 'keyConfig.keyStorageConfigId',
					defaultValueField: 'keyDriverType',
					modifiableField: '!name'
				})
			)
		},
		componentMap: {
			'certificateAuthority.providerId': {
				component: ProviderTabs,
				props: { options: providerOptions }
			}
		},
		anyFields: {
			'certificateAuthority.providerConfig': (
				formData: Record<string, unknown>
			) => {
				const ca = formData.certificateAuthority as
					Record<string, unknown> | undefined;
				const schemas =
					pluginRegistry.certificateAuthorityProviders.configSchemas(
						ca?.providerId
					);
				// This form renders every provider field unconditionally — drop
				// form-only presentation controls (e.g. the CRL generation toggle)
				// so they don't appear inert.
				if (!schemas?.fieldOptions?.extraFields?.length) return schemas;
				return {
					...schemas,
					fieldOptions: {
						...schemas.fieldOptions,
						extraFields: undefined
					}
				};
			},
			'keyConfig.keyConfigData': (formData: Record<string, unknown>) => {
				const keyConfig = formData.keyConfig as
					Record<string, unknown> | undefined;
				return pluginRegistry.keyDrivers.importSchemas(
					keyConfig?.keyDriverType
				);
			}
		}
	};

	const fieldOptions = $derived({
		...baseFieldOptions,
		labelMap: {
			...baseFieldOptions.labelMap,
			...prefixedProviderOptions.labelMap,
			...prefixedKeyDriverOptions.labelMap
		},
		fieldConfigs: {
			...baseFieldOptions.fieldConfigs,
			...prefixedProviderOptions.fieldConfigs,
			...prefixedKeyDriverOptions.fieldConfigs
		},
		queryFields: {
			...baseFieldOptions.queryFields,
			...prefixedProviderOptions.queryFields,
			...prefixedKeyDriverOptions.queryFields
		},
		templateFields: {
			...baseFieldOptions.templateFields,
			...prefixedProviderOptions.templateFields
		},
		fileUploadFields: {
			...baseFieldOptions.fileUploadFields,
			...prefixedKeyDriverOptions.fileUploadFields
		}
	});

	const initialValues = $derived({
		certificateAuthority: {
			providerId: 'x509',
			issuer: CertificateAuthorityIssuer.EXTERNAL_CA
		},
		format: 'pem-bundle'
	});

	function joinHwModuleSanValues(
		formData: Record<string, unknown>
	): Record<string, unknown> {
		const ca = formData.certificateAuthority as
			Record<string, unknown> | undefined;
		if (ca?.providerConfig) {
			joinSanAttributeValues(ca.providerConfig as Record<string, unknown>);
		}
		return formData;
	}
</script>

<div class="container mx-auto px-6 py-6">
	<div class="mb-6">
		<h1 class="text-3xl font-bold">Import Certificate Authority Bundle</h1>
		<p class="mt-2 text-muted-foreground">
			Import a certificate authority from a PKCS12, PEM, or provider-native
			bundle.
		</p>
	</div>

	<MutationForm
		title="Import CA Bundle"
		description="Provide the CA details and upload a bundle containing the CA certificate and private key."
		method={importCertificateAuthorityBundle}
		requestSchema={ImportCertificateAuthorityBundleRequestSchema}
		formFieldSchema={ImportCertificateAuthorityBundleRequestSchema}
		zodSchema={importBundleFormSchema}
		{fieldOptions}
		invalidateQueries={['GetCertificateAuthorityList']}
		onSuccess={() => goto(resolve('certificate-authorities'))}
		submitLabel="Import CA Bundle"
		{initialValues}
		editMode={false}
		transformFormData={joinHwModuleSanValues}
	/>
</div>
