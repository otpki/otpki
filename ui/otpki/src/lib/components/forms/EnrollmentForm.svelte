<script lang="ts">
	import { toJson } from '@bufbuild/protobuf';
	import { get } from 'svelte/store';
	import { toast } from 'svelte-sonner';
	import type { SuperForm } from 'sveltekit-superforms';

	import { registry } from '#gen/registry';
	import BaseForm from '#lib/components/form/BaseForm.svelte';
	import SigningRequestField from '#lib/components/form/SigningRequestField.svelte';
	import { buildEndEntityFieldOptions } from '#lib/components/forms/endEntityFieldOptions';
	import {
		buildEndEntityOverlay,
		EE_OVERLAY_EXCLUDE,
		isFieldLockedByCondition
	} from '#lib/components/forms/endEntityOverlay';
	import { Checkbox } from '#lib/components/shadcn/ui/checkbox';
	import * as Tabs from '#lib/components/shadcn/ui/tabs';
	import { createQuery, useQueryClient } from '#lib/pki-query';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import type {
		FieldConditionFn,
		FormFieldConfig,
		FormOptions
	} from '#lib/types/components/form.svelte';
	import {
		existingEndEntityEnrollmentFormSchema,
		manualEnrollmentFormSchema
	} from '#lib/types/schemas/enrollmentFormSchema';
	import {
		downloadCertificateChain,
		downloadKeystore
	} from '#lib/utils/cert-download';
	import { conditions, RESET_TO_DEFAULT } from '#lib/utils/form-conditions';
	import { sanitizeFilename } from '#lib/utils/formatters';
	import { pkcs10FieldTransform } from '#lib/utils/pkcs10';
	import {
		EndEntitySchema,
		EndEntityStatus
	} from '#proto/otpki/common/core/end_entity/v1/end_entity_pb';
	import {
		type EnrollmentResponse,
		KeystoreFormat
	} from '#proto/otpki/common/core/enroller/v1/enroller_pb';
	import { KeyType } from '#proto/otpki/common/core/key/v1/key_pb';
	import { EnrollRequestSchema } from '#proto/otpki/public/enrollment/enroller/v1/enroller_pb';
	import { enroll } from '#proto/otpki/public/enrollment/enroller/v1/enroller-EnrollerService_connectquery';
	import { GetEndEntityListRequestSchema } from '#proto/otpki/public/issuance/end_entity/v1/end_entity_pb';
	import {
		getEndEntity,
		getEndEntityList
	} from '#proto/otpki/public/issuance/end_entity/v1/end_entity-EndEntityService_connectquery';
	import { getEndEntityProfile } from '#proto/otpki/public/issuance/end_entity_profile/v1/end_entity_profile-EndEntityProfileService_connectquery';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';

	setHeaderTitle('Manual Enrollment');

	let form = $state<SuperForm<Record<string, unknown>> | undefined>();
	let existingForm = $state<SuperForm<Record<string, unknown>> | undefined>();
	let formData = $state<Record<string, unknown>>({});
	let existingFormData = $state<Record<string, unknown>>({});
	let enrollmentTarget = $state<'new' | 'existing'>('new');
	let downloadImmediatelyIssuedCertificate = $state(false);

	const queryClient = useQueryClient();

	$effect(() => {
		if (!form) {
			formData = {};
			return;
		}
		formData = get(form.form);
		const unsubscribe = form.form.subscribe((value) => {
			formData = value;
		});
		return unsubscribe;
	});

	$effect(() => {
		if (!existingForm) {
			existingFormData = {};
			return;
		}
		existingFormData = get(existingForm.form);
		const unsubscribe = existingForm.form.subscribe((value) => {
			existingFormData = value;
		});
		return unsubscribe;
	});

	const endEntityProfileId = $derived(
		formData.endEntityProfileId as string | undefined
	);
	const endEntityProfileQuery = $derived(
		endEntityProfileId
			? createQuery(
					getEndEntityProfile,
					{ id: endEntityProfileId },
					{ enabled: !!endEntityProfileId, staleTime: 0 }
				)
			: undefined
	);
	const endEntityProfile = $derived(endEntityProfileQuery?.data?.profile);

	$effect(() => {
		if (!form || !endEntityProfile?.providerId) return;
		const current = formData;
		if (current.providerId !== endEntityProfile.providerId) {
			form.form.update((data) => ({
				...data,
				providerId: endEntityProfile.providerId
			}));
		}
	});

	// The picked end entity determines the provider for existing-entity enrollment
	const existingEndEntityId = $derived(
		existingFormData.endEntityId as string | undefined
	);
	const existingEndEntityQuery = $derived(
		existingEndEntityId
			? createQuery(
					getEndEntity,
					{ id: existingEndEntityId },
					{ enabled: !!existingEndEntityId, staleTime: 0 }
				)
			: undefined
	);
	const existingProviderId = $derived(
		existingEndEntityQuery?.data?.endEntity?.providerId as string | undefined
	);
	const existingEndEntity = $derived(existingEndEntityQuery?.data?.endEntity);

	$effect(() => {
		if (!existingForm || !existingProviderId) return;
		if (existingFormData.providerId !== existingProviderId) {
			existingForm.form.update((data) => ({
				...data,
				providerId: existingProviderId
			}));
		}
	});

	// Populate the collapsed end entity groups from the selected end entity.
	// Guarded by populatedFor so a query refetch does not clobber edits the
	// user has already made.
	let eeFieldsPopulatedFor = $state<string | undefined>();
	$effect(() => {
		const ee = existingEndEntity;
		if (!existingForm || !ee || eeFieldsPopulatedFor === ee.id) return;
		eeFieldsPopulatedFor = ee.id;
		const eeJson = toJson(EndEntitySchema, ee, { registry }) as Record<
			string,
			unknown
		>;
		const patch: Record<string, unknown> = {};
		for (const field of EndEntitySchema.fields) {
			const key = field.jsonName || field.name;
			if (EE_OVERLAY_EXCLUDE.has(key)) continue;
			if (key in eeJson) patch[key] = eeJson[key];
		}
		existingForm.form.update((data) => ({ ...data, ...patch }));
	});

	// Builds the provider-specific request artifact. SSH enrolls a bare OpenSSH
	// public key, CVC a CVC request (PEM or DER), everything else a PKCS#10 CSR.
	async function buildRequestArtifact(
		providerId: string,
		file: File | undefined
	): Promise<{ format: string; data: Uint8Array } | undefined> {
		if (!(file instanceof File) || file.size === 0) return undefined;

		if (providerId === 'ssh') {
			return {
				format: 'openssh-public-key',
				data: new Uint8Array(await file.arrayBuffer())
			};
		}

		if (providerId === 'cvc') {
			const data = new Uint8Array(await file.arrayBuffer());
			const text = new TextDecoder().decode(data).trimStart();
			return {
				format: text.startsWith('-----BEGIN')
					? 'cvc-request-pem'
					: 'cvc-request-der',
				data
			};
		}

		const der = await pkcs10FieldTransform(file);
		if (!der) {
			throw new Error('Failed to process the certificate signing request');
		}
		return { format: 'pkcs10-der', data: der };
	}

	// Server-side key generation and key recovery share the keystore options.
	// Every backend-supported key type; enum numeric ordering groups entries
	// by family (RSA 1xxx, ECDSA 2xxx, EdDSA/PQ 3xxx-4xxx).
	const KEY_TYPE_OPTIONS = Object.fromEntries(
		Object.values(KeyType)
			.filter(
				(v): v is number => typeof v === 'number' && v !== KeyType.UNSPECIFIED
			)
			.sort((a, b) => a - b)
			.map((v) => [KeyType[v].replace(/_/g, ' '), `KEY_TYPE_${KeyType[v]}`])
	);
	const KEYSTORE_FORMAT_OPTIONS = {
		'PKCS#12': 'KEYSTORE_FORMAT_PKCS12',
		PEM: 'KEYSTORE_FORMAT_PEM'
	};

	const serverKeygenFields: FormFieldConfig[] = [
		{
			name: 'serverKeyGeneration',
			type: 'checkbox' as const,
			label: 'Generate Key On Server',
			description:
				'Generate the key pair on the server and download it as a keystore. When a request artifact is supplied its subject is preserved.'
		},
		{
			name: 'serverKeyType',
			type: 'select' as const,
			label: 'Key Type',
			options: KEY_TYPE_OPTIONS,
			defaultValue: 'KEY_TYPE_ECDSA_P256'
		},
		{
			name: 'keystoreFormat',
			type: 'select' as const,
			label: 'Keystore Format',
			options: KEYSTORE_FORMAT_OPTIONS,
			defaultValue: 'KEYSTORE_FORMAT_PKCS12'
		},
		{
			name: 'keystorePassword',
			type: 'secret' as const,
			label: 'Keystore Password',
			description:
				'Protects the downloaded keystore. The end entity password is used when left empty.'
		}
	];

	const serverKeygenGroup = {
		id: 'serverKeygen',
		label: 'Server-Side Key Generation',
		description:
			'Generate the key pair on the server and download a keystore containing the private key and certificate.',
		fields: [
			'serverKeyGeneration',
			'serverKeyType',
			'keystoreFormat',
			'keystorePassword'
		],
		collapsible: true,
		defaultExpanded: false
	};

	const keygenConditions: Record<string, FieldConditionFn> = {
		serverKeyType: conditions.showWhen('serverKeyGeneration', true),
		keystoreFormat: conditions.showWhen('serverKeyGeneration', true),
		keystorePassword: conditions.showWhen('serverKeyGeneration', true)
	};

	// protoc-gen-es emits unprefixed enum members (KeystoreFormat.PEM), so the
	// proto JSON names stored by the selects need their prefix stripped.
	function keystoreRequest(data: Record<string, unknown>) {
		const format = (data.keystoreFormat as string)?.replace(
			/^KEYSTORE_FORMAT_/,
			''
		);
		return {
			keystoreFormat:
				KeystoreFormat[format as keyof typeof KeystoreFormat] ??
				KeystoreFormat.PKCS12,
			keystorePassword: (data.keystorePassword as string) ?? ''
		};
	}

	function serverKeyGenerationRequest(data: Record<string, unknown>) {
		const keyType = (data.serverKeyType as string)?.replace(/^KEY_TYPE_/, '');
		return {
			keyType: KeyType[keyType as keyof typeof KeyType] ?? KeyType.ECDSA_P256,
			...keystoreRequest(data)
		};
	}

	// Recovery mode: a KEY_RECOVERY end entity claims archived key material
	// instead of a certificate. The request artifact is hidden; keystore fields
	// stay visible so the claimant can pick the download format.
	const eeKeyRecoveryCondition: FieldConditionFn = (
		data,
		fieldValue,
		queryClient,
		fieldOptions
	) =>
		conditions.checkForeignField(
			'endEntityId',
			'status',
			'END_ENTITY_STATUS_KEY_RECOVERY'
		)(data, fieldValue, queryClient, fieldOptions);

	// The request artifact is unnecessary when the server generates the key
	// (it synthesizes the request) or when the EE claims archived key material.
	const requestDataCondition: FieldConditionFn = (
		data,
		fieldValue,
		queryClient,
		fieldOptions
	) => {
		if (
			data.serverKeyGeneration === true ||
			eeKeyRecoveryCondition(data, fieldValue, queryClient, fieldOptions)
				?.visible
		) {
			return { visible: false, required: false, value: RESET_TO_DEFAULT };
		}
		return {};
	};

	const baseFieldOptions = buildEndEntityFieldOptions('create');
	const fieldOptions: FormOptions = {
		...baseFieldOptions,
		exclude: [
			...(baseFieldOptions.exclude ?? []),
			'status',
			'remainingRequests'
		],
		extraFields: [
			...(baseFieldOptions.extraFields ?? []),
			{
				name: 'requestData',
				type: 'custom' as const,
				label: 'Certificate Request',
				custom: {
					component: SigningRequestField
				}
			},
			...serverKeygenFields
		],
		conditionsMap: {
			...(baseFieldOptions.conditionsMap ?? {}),
			...keygenConditions,
			requestData: requestDataCondition
		},
		fieldGroups: [
			// The request artifact first: an uploaded CSR can populate the
			// end-entity fields below it.
			{
				id: 'csr',
				label: 'Certificate Request',
				description:
					'Upload a certificate request to populate the end entity fields. Leave empty to create the end entity without issuing a certificate.',
				fields: ['requestData'],
				collapsible: false,
				defaultExpanded: true
			},
			serverKeygenGroup,
			...(baseFieldOptions.fieldGroups ?? [])
		]
	};

	const keystoreFieldCondition: FieldConditionFn = (
		data,
		fieldValue,
		queryClient,
		fieldOptions
	) => {
		if (
			eeKeyRecoveryCondition(data, fieldValue, queryClient, fieldOptions)
				?.visible
		) {
			return { visible: true };
		}
		return conditions.showWhen('serverKeyGeneration', true)(
			data,
			fieldValue,
			queryClient,
			fieldOptions
		);
	};

	const eeUpdateOptions = buildEndEntityFieldOptions('update');
	const existingFieldOptions: FormOptions = {
		...eeUpdateOptions,
		exclude: [
			...(eeUpdateOptions.exclude ?? []),
			'loginId',
			'password',
			'status',
			'remainingRequests'
		],
		labelMap: {
			...eeUpdateOptions.labelMap,
			endEntityId: 'End Entity'
		},
		queryFields: {
			...eeUpdateOptions.queryFields,
			endEntityId: {
				method: getEndEntityList,
				requestSchema: GetEndEntityListRequestSchema,
				listItemSchema: EndEntitySchema,
				valueField: 'id',
				labelField: 'displayName',
				displayFields: ['id', 'displayName', 'loginId', 'providerId'],
				searchFields: ['id', 'displayName', 'loginId'],
				pageSize: 10,
				createUrl: resolve('endentities/create'),
				itemName: 'End Entity'
			}
		},
		extraFields: [
			{
				name: 'endEntityId',
				type: 'text' as const,
				label: 'End Entity',
				required: true,
				description: 'The existing end entity to issue a certificate for.'
			},
			{
				name: 'password',
				type: 'secret' as const,
				label: 'End Entity Password',
				description: 'Required when the end entity has a password set.'
			},
			{
				name: 'requestData',
				type: 'custom' as const,
				label: 'Certificate Request',
				required: true,
				custom: {
					component: SigningRequestField
				}
			},
			...serverKeygenFields
		],
		conditionsMap: {
			...(eeUpdateOptions.conditionsMap ?? {}),
			requestData: requestDataCondition,
			serverKeyType: conditions.showWhen('serverKeyGeneration', true),
			keystoreFormat: keystoreFieldCondition,
			keystorePassword: keystoreFieldCondition
		},
		fieldGroups: [
			{
				id: 'end_entity',
				label: 'End Entity',
				fields: ['endEntityId', 'password'],
				collapsible: false
			},
			{
				id: 'request',
				label: 'Certificate Request',
				description:
					'The request artifact to certify for the selected end entity. Optional when generating the key on the server; hidden when the end entity is marked for key recovery.',
				fields: ['requestData'],
				collapsible: false,
				defaultExpanded: true
			},
			serverKeygenGroup,
			// The editable end entity surface collapses by default so
			// re-enrollment stays focused on the request artifact.
			...(eeUpdateOptions.fieldGroups ?? []).map((group) => ({
				...group,
				fields: group.fields.filter((f) => !EE_OVERLAY_EXCLUDE.has(f)),
				collapsible: true,
				defaultExpanded: false
			}))
		]
	};

	const invalidateQueries = {
		create: [
			'GetEndEntityList',
			'GetEndEntity',
			'GetCertificateList',
			'GetWorkItemList'
		]
	};

	const initialValues = {
		providerId: 'x509'
	};

	const transformFormData = async (
		transformedValues: Record<string, unknown>
	) => {
		if (!form) {
			throw new Error('Form is not initialized');
		}

		const current = get(form.form);
		const endEntity = { ...transformedValues };

		// Remove form-only fields that are not part of the EndEntity message
		delete endEntity.requestData;
		delete endEntity.serverKeyGeneration;
		delete endEntity.serverKeyType;
		delete endEntity.keystoreFormat;
		delete endEntity.keystorePassword;
		delete endEntity.passwordClear;
		delete endEntity.remainingRequests;
		delete endEntity.createdAt;
		delete endEntity.updatedAt;
		delete endEntity.id;

		if (!endEntity.providerId) {
			endEntity.providerId = 'x509';
		}

		if (typeof endEntity.loginId === 'string') {
			endEntity.loginId = endEntity.loginId.trim();
			if (endEntity.loginId === '') {
				delete endEntity.loginId;
			}
		}

		if (
			endEntity.status === 0 ||
			endEntity.status === 'END_ENTITY_STATUS_UNSPECIFIED'
		) {
			delete endEntity.status;
		}

		const request = await buildRequestArtifact(
			String(endEntity.providerId),
			current.requestData as File | undefined
		);

		const enrollment: Record<string, unknown> = {};
		if (request) {
			enrollment.request = request;
		}
		if (current.serverKeyGeneration === true) {
			enrollment.serverKeyGeneration = serverKeyGenerationRequest(current);
		}

		return {
			enrollment,
			endEntity
		};
	};

	const transformExistingFormData = async (
		transformedValues: Record<string, unknown>
	) => {
		if (!existingForm) {
			throw new Error('Form is not initialized');
		}

		const current = get(existingForm.form);
		const endEntityId = current.endEntityId as string | undefined;
		if (!endEntityId) {
			throw new Error('Select an end entity to enroll');
		}
		if (!existingProviderId) {
			throw new Error(
				'Could not determine the provider of the selected end entity'
			);
		}

		// A KEY_RECOVERY end entity claims archived key material instead of a
		// certificate; no request artifact is needed.
		if (existingEndEntity?.status === EndEntityStatus.KEY_RECOVERY) {
			return {
				enrollment: { endEntityId, keyRecovery: keystoreRequest(current) },
				password: (current.password as string) ?? ''
			};
		}

		const request = await buildRequestArtifact(
			existingProviderId,
			current.requestData as File | undefined
		);
		if (!request && current.serverKeyGeneration !== true) {
			throw new Error(
				'A certificate request is required for the selected provider'
			);
		}

		const enrollment: Record<string, unknown> = { endEntityId };
		if (request) {
			enrollment.request = request;
		}
		if (current.serverKeyGeneration === true) {
			enrollment.serverKeyGeneration = serverKeyGenerationRequest(current);
		}

		const result: Record<string, unknown> = {
			enrollment,
			password: (current.password as string) ?? ''
		};

		// EE fields that differ from the saved values go in an update overlay
		const ee = existingEndEntity;
		if (ee) {
			// fields the profile hides, disables, or force fills cant hold
			// user edits, skip them so evaluator noise stays out of the mask
			const isLocked = (key: string) =>
				isFieldLockedByCondition(
					existingFieldOptions.conditionsMap,
					key,
					current,
					queryClient,
					existingFieldOptions
				);
			const { overlay, maskPaths } = buildEndEntityOverlay(
				ee,
				transformedValues,
				isLocked
			);
			if (maskPaths.length) {
				result.endEntity = overlay;
				result.endEntityUpdateMask = { paths: maskPaths };
			}
		}

		return result;
	};

	/* eslint-disable svelte/no-navigation-without-resolve -- resolve() is used but the rule cannot always track it inside this callback */
	function handleEnrollmentSuccess(data: Record<string, unknown>) {
		const response = data.enrollment as EnrollmentResponse | undefined;
		const certificate = response?.certificate;
		const endEntity = response?.endEntity;
		const requestId = response?.requestId;
		const keystore = response?.keystore;

		if (keystore?.data?.length) {
			const baseName = sanitizeFilename(
				endEntity?.loginId || endEntity?.displayName || 'keystore'
			);
			downloadKeystore(keystore, baseName);
			toast.success('Keystore downloaded', {
				description:
					'The private key and certificate were downloaded as a keystore.'
			});
			if (certificate?.id) {
				goto(
					`${resolve('certificates')}?col=id&op=EQUALS&val=${encodeURIComponent(certificate.id)}`
				);

				return;
			}
			goto(resolve('endentities'));
			return;
		}

		if (!certificate?.certificateChain?.length) {
			if (
				requestId ||
				endEntity?.status === EndEntityStatus.WAITING_FOR_APPROVAL
			) {
				const description =
					endEntity?.status === EndEntityStatus.WAITING_FOR_APPROVAL
						? 'Issuance was deferred pending approval.'
						: 'Issuance was deferred. Enrollment requires further action before a certificate can be issued.';
				toast.warning('Certificate not issued immediately', {
					description: requestId
						? `${description} Reference ID: ${requestId}`
						: description,
					duration: 10000
				});
				if (requestId) {
					goto(
						`${resolve('enrollment/status')}?requestId=${encodeURIComponent(requestId)}`
					);

					return;
				}
			} else {
				toast.success('End entity created', {
					description:
						'No request was submitted. Enroll again against this end entity to issue a certificate.'
				});
			}
			goto(resolve('endentities'));
			return;
		}

		const baseName = sanitizeFilename(
			endEntity?.loginId ||
				endEntity?.displayName ||
				certificate.id ||
				'certificate'
		);

		if (downloadImmediatelyIssuedCertificate) {
			downloadCertificateChain(certificate.certificateChain, baseName);
			toast.success('Certificate issued', {
				description: 'The certificate was issued and downloaded.'
			});
		} else {
			toast.success('Certificate issued', {
				description: 'The certificate was issued immediately.'
			});
		}

		if (certificate.id) {
			goto(
				`${resolve('certificates')}?col=id&op=EQUALS&val=${encodeURIComponent(certificate.id)}`
			);

			return;
		}

		if (requestId) {
			goto(
				`${resolve('enrollment/status')}?requestId=${encodeURIComponent(requestId)}`
			);

			return;
		}

		goto(resolve('certificates'));
	}
	/* eslint-enable svelte/no-navigation-without-resolve */
</script>

{#snippet downloadToggle()}
	<div class="flex items-center gap-2">
		<label
			for="download-issued-certificate"
			class="text-sm font-medium text-foreground"
		>
			Download On Issuance
		</label>
		<Checkbox
			id="download-issued-certificate"
			checked={downloadImmediatelyIssuedCertificate}
			onCheckedChange={(checked) =>
				(downloadImmediatelyIssuedCertificate = Boolean(checked))}
		/>
	</div>
{/snippet}

<div class="mx-auto mt-8 max-w-4xl">
	<div class="mb-2 flex justify-end">
		<a
			href={resolve('enrollment/status')}
			class="text-sm text-muted-foreground underline-offset-4 hover:underline"
		>
			Check a submitted request's status
		</a>
	</div>
	<Tabs.Root
		value={enrollmentTarget}
		onValueChange={(value: string) => {
			if (value === 'new' || value === 'existing') enrollmentTarget = value;
		}}
	>
		<Tabs.List class="grid h-11 w-full grid-cols-2">
			<Tabs.Trigger value="new" class="text-sm">New End Entity</Tabs.Trigger>
			<Tabs.Trigger value="existing" class="text-sm"
				>Existing End Entity</Tabs.Trigger
			>
		</Tabs.List>
	</Tabs.Root>
</div>

{#if enrollmentTarget === 'new'}
	<BaseForm
		mode="create"
		entityName="Enrollment"
		entityNameShort="Enrollment"
		listRoute="/enrollment"
		formFieldSchema={EndEntitySchema}
		zodSchema={manualEnrollmentFormSchema}
		createMethod={enroll}
		createRequestSchema={EnrollRequestSchema}
		{fieldOptions}
		{transformFormData}
		{invalidateQueries}
		{initialValues}
		bind:form
		descriptions={{
			create:
				'Create an end entity and submit a certificate request for enrollment.'
		}}
		submitLabels={{
			create: 'Enroll'
		}}
		footerActions={downloadToggle}
		onSuccess={handleEnrollmentSuccess}
	/>
{:else}
	<BaseForm
		mode="create"
		entityName="Enrollment"
		entityNameShort="Enrollment"
		listRoute="/enrollment"
		formFieldSchema={EndEntitySchema}
		zodSchema={existingEndEntityEnrollmentFormSchema}
		createMethod={enroll}
		createRequestSchema={EnrollRequestSchema}
		fieldOptions={existingFieldOptions}
		transformFormData={transformExistingFormData}
		{invalidateQueries}
		bind:form={existingForm}
		descriptions={{
			create: 'Issue a certificate for an existing end entity.'
		}}
		submitLabels={{
			create: 'Enroll'
		}}
		footerActions={downloadToggle}
		onSuccess={handleEnrollmentSuccess}
	/>
{/if}
