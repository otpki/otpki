<script
	lang="ts"
	generics="T extends DescMessage, CreateReq extends DescMessage, UpdateReq extends DescMessage, GetReq extends DescMessage, GetRes extends DescMessage"
>
	import type {
		DescMessage,
		DescMethodUnary,
		Message,
		MessageInitShape,
		MessageShape
	} from '@bufbuild/protobuf';
	import type { Snippet } from 'svelte';
	import { toast } from 'svelte-sonner';
	import type { SuperForm } from 'sveltekit-superforms';
	import type { ZodValidationSchema } from 'sveltekit-superforms/adapters';

	import MutationForm from '#lib/components/form/MutationForm.svelte';
	import SkeletonPlaceholder from '#lib/components/table/SkeletonPlaceholder.svelte';
	import { createQuery } from '#lib/pki-query';
	import type { FormOptions } from '#lib/types/components/form.svelte';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';

	interface Props {
		form?: SuperForm<Record<string, unknown>, unknown>;
		// Creation form or update form
		mode: 'create' | 'update';

		// The "data model"
		entityName: string; // ie: "Extended Key Usage", "Certificate Profile", etc.
		entityNameShort?: string; // ie: "EKU", "Profile" - for toasts + messages
		listRoute: string; // ie: "/extensions/eku"

		// Schema generics from pb
		formFieldSchema: T;
		zodSchema: ZodValidationSchema;

		// Create method + schema
		createMethod?: DescMethodUnary<CreateReq, DescMessage>;
		createRequestSchema?: CreateReq;

		// Update method + Get method (for pre-pop) + schemas
		updateMethod?: DescMethodUnary<UpdateReq, DescMessage>;
		updateRequestSchema?: UpdateReq;
		getMethod?: DescMethodUnary<GetReq, GetRes>;

		// What are we pulling from the Get method resp for update forms (for populating form data)
		dataExtractor?: (
			response: MessageShape<GetRes>
		) => Message | Message<string> | undefined;
		idExtractor?: () => string; // Defaults to page.params.id
		getRequest?: (id: string) => MessageInitShape<GetReq>; // Defaults to { id }

		// Query invalidation
		invalidateQueries?: {
			create?: string[];
			update?: string[];
		};

		// A server-derived reason that prevents editing this record.
		editBlocked?: (response: MessageShape<GetRes>) => string | undefined;

		// Form configs
		fieldOptions?: FormOptions;
		useTransformedUpdateMask?: boolean;
		transformFormData?: (
			formData: Record<string, unknown>,
			changedPaths?: string[]
		) => Record<string, unknown> | Promise<Record<string, unknown>>;

		// Seed values for a create form (e.g. cloning an existing entity as a template)
		initialValues?: Record<string, unknown>;

		// UI misc. stuff
		titles?: {
			create?: string;
			update?: string;
		};
		descriptions?: {
			create?: string;
			update?: string;
		};
		submitLabels?: {
			create?: string;
			update?: string;
		};
		successMessages?: {
			create?: string;
			update?: string;
		};

		// Callbacks
		onSuccess?: (data: Record<string, unknown>) => void;
		onError?: (error: Error) => void;

		// Loading
		loadingText?: string;
		errorPrefix?: string;
		noDataText?: string;

		showWarning?: (formData: Record<string, unknown>) => string;

		// Footer actions rendered next to form submit button
		footerActions?: Snippet<
			[
				{
					formData: Record<string, unknown>;
					getTransformedFormData: () => Promise<Record<string, unknown>>;
				}
			]
		>;
	}

	let {
		form = $bindable(),
		mode,
		entityName,
		entityNameShort = entityName,
		listRoute,
		formFieldSchema,
		zodSchema,
		createMethod,
		createRequestSchema,
		updateMethod,
		updateRequestSchema,
		getMethod,
		dataExtractor,
		editBlocked,
		idExtractor = () => page.params.id || '',
		getRequest = (id: string) =>
			({ id }) as unknown as MessageInitShape<GetReq>,
		invalidateQueries = {},
		fieldOptions = {},
		useTransformedUpdateMask = false,
		transformFormData,
		initialValues: createInitialValues,
		titles = {},
		descriptions = {},
		submitLabels = {},
		successMessages = {},
		onSuccess,
		onError,
		loadingText = `Loading ${entityNameShort}...`,
		errorPrefix = `Failed to load ${entityNameShort}:`,
		noDataText = `No ${entityNameShort} data found`,
		footerActions,
		showWarning
	}: Props = $props();

	// Computed ui text
	const title = $derived(
		mode === 'create'
			? titles.create || `Create ${entityName}`
			: titles.update || `Edit ${entityName}`
	);

	const description = $derived(
		mode === 'create'
			? descriptions.create || `Create a new ${entityName.toLowerCase()}`
			: descriptions.update || `Update the ${entityName.toLowerCase()} settings`
	);

	const submitLabel = $derived(
		mode === 'create'
			? submitLabels.create || 'Create'
			: submitLabels.update || 'Update'
	);

	const method = $derived(
		(mode === 'create' ? createMethod : updateMethod) as DescMethodUnary<
			DescMessage,
			DescMessage
		>
	);

	const requestSchema = $derived(
		(mode === 'create'
			? createRequestSchema
			: updateRequestSchema) as DescMessage
	);

	const queries = $derived(
		mode === 'create'
			? invalidateQueries.create || []
			: invalidateQueries.update || []
	);

	// Update mode prefetching (the get method call)
	const entityId = $derived(mode === 'update' ? idExtractor() : null);
	const dataQuery = $derived.by(() => {
		if (mode === 'update' && getMethod && entityId) {
			return createQuery(getMethod, getRequest(entityId), {
				enabled: !!entityId,
				staleTime: 0 // No cache on populating an edit/update form
			});
		}
		return null;
	});

	const updateInitialValues = $derived.by(() => {
		if (mode === 'update' && dataQuery?.data) {
			return dataExtractor ? dataExtractor(dataQuery.data) : dataQuery.data;
		}
		return undefined;
	});

	// Default on success
	function handleSuccess(data: Record<string, unknown>) {
		// Deferred approvals show their own toast from MutationForm; claiming
		// success here would be wrong since nothing was applied yet.
		if (mode === 'update' && !data?.workItemId) {
			const message = successMessages.update || `${entityNameShort} updated`;
			const description = `The ${entityName.toLowerCase()} has been successfully updated.`;
			toast.success(message, { description });
		}

		if (onSuccess) {
			onSuccess(data);
		} else {
			// navigate to the list route
			goto(resolve(listRoute));
		}
	}
</script>

{#if mode === 'update' && dataQuery}
	{#if dataQuery.isPending || (dataQuery.isRefetching && dataQuery.isStale)}
		<div class="flex items-center justify-center p-8">
			<SkeletonPlaceholder text={loadingText} />
		</div>
	{:else if dataQuery.error}
		<div class="p-4 text-red-600">
			{errorPrefix}
			{dataQuery.error.message}
		</div>
	{:else if dataQuery?.data && editBlocked?.(dataQuery.data)}
		<div class="rounded-lg border p-6" role="status">
			{editBlocked(dataQuery.data)}
		</div>
	{:else if dataQuery?.data}
		<MutationForm
			bind:form
			{title}
			{description}
			{method}
			{requestSchema}
			{zodSchema}
			{formFieldSchema}
			{fieldOptions}
			initialValues={updateInitialValues}
			editMode
			invalidateQueries={queries}
			onSuccess={handleSuccess}
			{onError}
			{submitLabel}
			{transformFormData}
			{useTransformedUpdateMask}
			{footerActions}
			{showWarning}
		/>
	{:else}
		<div class="p-4 text-gray-600">
			{noDataText}
		</div>
	{/if}
{:else if mode === 'create'}
	<MutationForm
		bind:form
		{title}
		{description}
		{method}
		{requestSchema}
		{zodSchema}
		{formFieldSchema}
		{fieldOptions}
		initialValues={createInitialValues}
		editMode={false}
		invalidateQueries={queries}
		onSuccess={handleSuccess}
		{onError}
		{submitLabel}
		{transformFormData}
		{useTransformedUpdateMask}
		{footerActions}
		{showWarning}
	/>
{/if}
