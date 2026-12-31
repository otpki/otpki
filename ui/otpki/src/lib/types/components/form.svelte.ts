import type {
	DescField,
	DescMessage,
	DescMethodUnary,
	Message
} from '@bufbuild/protobuf';
import type { Component } from 'svelte';
import type * as z from 'zod/v4';

import type { CreateQueryOptions, QueryClient } from '#lib/pki-query';
import type {
	Filter,
	PaginationRequest,
	PaginationResponse
} from '#proto/otpki/pgprotopaginate/v1/query_pb';

export interface AnySchemas {
	formSchema: DescMessage;
	zodSchema?: z.ZodType;
	// Field options scoped to this Any variant — merged over the form's
	// options when generating/looking up nested fields so plugins sharing
	// field paths (e.g. configData.port) don't collide
	fieldOptions?: FormOptions;
}

export interface FieldActionConfig {
	label: string;
	action: (formData: Record<string, unknown>) => void;
}

export interface FieldConditionResult {
	visible?: boolean;
	disabled?: boolean;
	required?: boolean;
	label?: string;
	description?: string;
	placeholder?: string;
	options?: Record<string, unknown>; // For selects/enums
	value?: unknown;
	defaultValue?: unknown;
	validate?: (value: unknown) => string | undefined; // Return error message if invalid
	props?: Record<string, unknown>; // For everything else
	foreign?: boolean; // Cached foreign, dont force on edit forms
}

export type FieldConditionFn = ((
	data: Record<string, unknown>,
	fieldValue: unknown,
	queryClient?: QueryClient,
	field?: FormOptions
) => FieldConditionResult | undefined) & {
	deps?: string[]; // paths the condition reads, lets the evaluator skip unchanged re-runs
};

export interface FormFieldConfig {
	name: string;
	label?: string;
	type:
		| 'text'
		| 'email'
		| 'number'
		| 'textarea'
		| 'select'
		| 'checkbox'
		| 'switch'
		| 'array'
		| 'duration'
		| 'date'
		| 'timestamp'
		| 'secret'
		| 'custom';
	child?: FormFieldConfig; // For array types (parent is the array "group")
	description?: string;
	placeholder?: string;
	required?: boolean;
	visible?: boolean;
	disabled?: boolean;
	defaultValue?: unknown; // Default value for form fields
	defaultItemValue?: unknown; // Default value for new items in array fields with message types
	options?: Record<string, unknown>; // For select/radio fields
	rows?: number; // For textarea
	checkboxLabel?: string; // Label next to checkbox
	switchLabel?: string; // Label next to switch
	custom?: ComponentMapConfig; // For custom field types
	width?: 'full' | 'half' | 'third' | 'quarter'; // Field width for flexbox layout
	indented?: boolean; // Visually nest an option beneath its controlling field
	advanced?: boolean; // Hidden unless the form's "advanced options" toggle is on
	fieldDescriptor?: DescField;
	fieldOptions?: FormOptions; // Store options for nested field generation
	props?: Record<string, unknown>;
}

export type QueryFieldColumnRenderer = (
	value: unknown,
	row: unknown
) =>
	| string
	| {
			component: Component<Record<string, unknown>>;
			props: Record<string, unknown>;
	  };

export interface QueryFieldConfig {
	// A lot of these derived from the query data table
	method: DescMethodUnary; // Fetch method
	requestSchema: DescMessage; // Request schema
	listItemSchema: DescMessage; // Item schema
	filters?: Filter[]; // Filters for the query, ie: pre-filter a profile list to only ee-profiles
	valueField: string; // Path to the field in foreign table to use as value
	labelField?: string; // Path to the field in foreign table to display as label on closed input (post-selection)
	displayFields?: string[]; // Fields to display in the table (defaults to valueField and labelField)
	searchFields?: (string | Record<string, unknown>)[]; // Fields to search in the foreign table (server-side)
	pageSize?: number; // Page size for pagination
	customRenderers?: Record<string, QueryFieldColumnRenderer>; // to modify the displayed value of a column
	createUrl?: string; // URL to create a new item
	itemName?: string; // Human-readable name for items (like "CSR")
	buildRequest?: (
		pagination: PaginationRequest,
		filters: Filter[],
		formData?: Record<string, unknown>
	) => Message; // Request builder for non-standard list rpc
	extractData?: (response: unknown) => {
		data: unknown[];
		pagination?: PaginationResponse;
	}; // Response extractor for non-standard list responses
	queryOptions?: CreateQueryOptions<DescMessage>; // TanStack query options (staleness, refetch, retry) merged over app defaults
	refreshButton?: boolean; // Show an always-visible refresh button beside the trigger
}

export interface FileUploadFieldConfig {
	multiple?: boolean; // For file inputs - allow multiple files
	accept?: string; // For file inputs - accepted file types
	readAs?: 'text' | 'bytes'; // How to read the file content (default: bytes)
	maxSize?: number; // Maximum file size in bytes
}

export interface ComponentMapConfig {
	component: unknown;
	props?: Record<string, unknown>;
}

export interface FieldGroup {
	id: string; // Unique identifier for the group
	label?: string; // Display label for the group, no header when empty
	description?: string; // Optional description for the group
	fields: string[]; // Array of field paths/names that belong to this group
	icon?: string; // Optional icon identifier for the group
	collapsible?: boolean; // Whether the group can be collapsed
	defaultExpanded?: boolean; // Default expanded state if collapsible
	advanced?: boolean; // Whole group hidden unless the "advanced options" toggle is on
	exclusiveGroups?: string[][]; // Mutually exclusive field "sets"
}

export interface FormOptions {
	validationMethod?: 'auto' | 'oninput' | 'onblur' | 'onsubmit' | 'submit-only';
	exclude?: string[]; // Fields to exclude
	include?: string[]; // Fields to include (if set, only these fields are shown)
	fieldConfigs?: Record<string, Partial<FormFieldConfig>>; // Override specific field configs
	extraFields?: FormFieldConfig[]; // Inject custom fields that are not generated from schema
	fieldOrder?: string[]; // Custom field order
	fieldGroups?: FieldGroup[]; // Define field groups for organization (ordered by array index)
	showDescriptions?: boolean; // Show field descriptions globally
	hideLabelOnNesting?: boolean; // Hide labels on nested fields
	compactMode?: boolean; // Reduce spacing between fields
	nestedCardStyle?: 'default' | 'subtle' | 'ghost'; // Style for nested field cards
	fieldSpacing?: 'tight' | 'normal' | 'relaxed'; // Spacing between fields
	labelPosition?: 'top' | 'side'; // Label positioning
	requiredIndicator?: boolean; // Show * for required fields
	errorPosition?: 'inline' | 'bottom'; // Error message positioning
	skipLabels?: string[]; // Array of field name to skip labels for
	queryFields?: Record<string, QueryFieldConfig>; // Query configurations for fields that reference other entities
	anyFields?: Record<
		string,
		(formData: Record<string, unknown>) => DescMessage | AnySchemas | undefined
	>; // Resolver functions for google.protobuf.Any fields + Zod
	fileUploadFields?: Record<string, FileUploadFieldConfig>;
	templateFields?: Record<
		string,
		(string | Record<string, string[] | undefined>)[]
	>;
	labelMap?: Record<string, string>; // Map of field paths to custom labels (e.g., 'template.endEntityId': 'End Entity')
	fieldActions?: Record<string, FieldActionConfig>; // creates an action button besides a field
	shownOptionalFields?: string[];
	conditionsMap?: Record<string, FieldConditionFn>; // Condition function that return what to do with the field
	componentMap?: Record<string, ComponentMapConfig>; // Map field paths to custom components
	schema?: DescMessage; // Form field schema gets applied here so we can access inside reactive side effects
	editMode?: boolean; // Do we need to populate the form values prior to running conditions
}
