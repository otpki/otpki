import type { DescMessage, DescMethodUnary } from '@bufbuild/protobuf';
import * as _ from 'lodash-es';

import type {
	AnySchemas,
	FieldConditionFn,
	FieldGroup,
	FileUploadFieldConfig,
	FormFieldConfig,
	FormOptions,
	QueryFieldConfig
} from '#lib/types/components/form.svelte';
import {
	DEFAULT_NAV_SERVICES,
	type UIService
} from '#lib/types/navigation/navbar';
import { type Action, Resource } from '#proto/otpki/common/auth/v1/auth_pb';

const PLUGIN_ID_PATTERN = /^[a-z][a-z0-9._-]*$/;

// Lookup maps a plugin contribution can provide for its Any variant's
// nested fields
interface OptionContribution {
	exclude?: FormOptions['exclude'];
	labelMap?: FormOptions['labelMap'];
	fieldConfigs?: FormOptions['fieldConfigs'];
	fieldGroups?: FormOptions['fieldGroups'];
	fieldOrder?: FormOptions['fieldOrder'];
	queryFields?: FormOptions['queryFields'];
	fileUploadFields?: FormOptions['fileUploadFields'];
	templateFields?: FormOptions['templateFields'];
	conditionsMap?: FormOptions['conditionsMap'];
	shownOptionalFields?: FormOptions['shownOptionalFields'];
	// Form-only fields injected into the Any variant's field list — for
	// presentation controls with no proto field (e.g. an opt-in toggle).
	// `name` is the leaf name under the Any field's path.
	extraFields?: FormOptions['extraFields'];
}

// Same-named nested paths collide across plugins — a variant's own options
// merge over the form's when generating/looking up nested fields
function contributionFieldOptions(
	contribution: OptionContribution | undefined
): FormOptions {
	return {
		exclude: contribution?.exclude,
		labelMap: contribution?.labelMap,
		fieldConfigs: contribution?.fieldConfigs,
		fieldGroups: contribution?.fieldGroups,
		fieldOrder: contribution?.fieldOrder,
		queryFields: contribution?.queryFields,
		fileUploadFields: contribution?.fileUploadFields,
		templateFields: contribution?.templateFields,
		conditionsMap: contribution?.conditionsMap,
		shownOptionalFields: contribution?.shownOptionalFields,
		extraFields: contribution?.extraFields
	};
}

function withFieldOptions(
	schemas: AnySchemas | undefined,
	contribution: OptionContribution | undefined
): AnySchemas | undefined {
	if (!schemas) return undefined;
	return { ...schemas, fieldOptions: contributionFieldOptions(contribution) };
}

// Same-named nested paths collide across plugins — dispatch each condition
// to the plugin matching the form's selected type (data[typeField])
function dispatchConditionsMap(
	entries: Iterable<
		readonly [string, Record<string, FieldConditionFn> | undefined]
	>,
	typeField: string
): Record<string, FieldConditionFn> {
	const byPath = new Map<string, Map<string, FieldConditionFn>>();
	for (const [pluginId, conditionsMap] of entries) {
		for (const [path, fn] of Object.entries(conditionsMap ?? {})) {
			let byPlugin = byPath.get(path);
			if (!byPlugin) {
				byPlugin = new Map();
				byPath.set(path, byPlugin);
			}
			byPlugin.set(pluginId, fn);
		}
	}
	const dispatched: Record<string, FieldConditionFn> = {};
	for (const [path, byPlugin] of byPath) {
		const fns = [...byPlugin.values()];
		const deps = fns.every((fn) => fn.deps)
			? _.uniq([typeField, ...fns.flatMap((fn) => fn.deps!)])
			: undefined;
		dispatched[path] = Object.assign(
			(
				data: Record<string, unknown>,
				value: unknown,
				queryClient?: Parameters<FieldConditionFn>[2],
				field?: Parameters<FieldConditionFn>[3]
			) =>
				byPlugin.get(_.get(data, typeField) as string)?.(
					data,
					value,
					queryClient,
					field
				),
			{ deps }
		);
	}
	return dispatched;
}

export interface KeyDriverFormContribution {
	schemas: AnySchemas;
	labelMap?: Record<string, string>;
	fieldConfigs?: Record<string, Partial<FormFieldConfig>>;
	fieldOrder?: FormOptions['fieldOrder'];
	queryFields?: Record<string, QueryFieldConfig>;
	fileUploadFields?: Record<string, FileUploadFieldConfig>;
	conditionsMap?: Record<string, FieldConditionFn>;
	shownOptionalFields?: string[];
}

export interface CertificateAuthorityProviderFormContribution {
	schemas: AnySchemas;
	/** Field paths relative to the provider config. */
	exclude?: FormOptions['exclude'];
	labelMap?: Record<string, string>;
	fieldConfigs?: Record<string, Partial<FormFieldConfig>>;
	fieldGroups?: FieldGroup[];
	extraFields?: FormFieldConfig[];
	queryFields?: Record<string, QueryFieldConfig>;
	fileUploadFields?: Record<string, FileUploadFieldConfig>;
	conditionsMap?: Record<string, FieldConditionFn>;
	templateFields?: Record<
		string,
		(string | Record<string, string[] | undefined>)[]
	>;
}

export interface KeyDriverUIPlugin {
	/** Stable compile-time plugin ID, for example awskms. */
	id: string;
	label: string;
	config?: KeyDriverFormContribution;
	createKey?: KeyDriverFormContribution;
	importKey?: KeyDriverFormContribution;
}

export interface MergedKeyDriverFormOptions {
	labelMap: Record<string, string>;
	fieldConfigs: Record<string, Partial<FormFieldConfig>>;
	queryFields: Record<string, QueryFieldConfig>;
	fileUploadFields: Record<string, FileUploadFieldConfig>;
	conditionsMap: Record<string, FieldConditionFn>;
}

export interface CertificateAuthorityProviderUIPlugin {
	id: string;
	label: string;
	config: CertificateAuthorityProviderFormContribution;
	certificateProfile?: CertificateAuthorityProviderFormContribution;
	endEntityProfile?: CertificateAuthorityProviderFormContribution;
	endEntity?: CertificateAuthorityProviderFormContribution;
}

export interface MergedCertificateAuthorityProviderFormOptions {
	labelMap: Record<string, string>;
	fieldConfigs: Record<string, Partial<FormFieldConfig>>;
	queryFields: Record<string, QueryFieldConfig>;
	fileUploadFields: Record<string, FileUploadFieldConfig>;
	conditionsMap: Record<string, FieldConditionFn>;
	templateFields: Record<
		string,
		(string | Record<string, string[] | undefined>)[]
	>;
}

export class KeyDriverRegistry {
	readonly #plugins = new Map<string, KeyDriverUIPlugin>();

	register(plugin: KeyDriverUIPlugin): void {
		if (!PLUGIN_ID_PATTERN.test(plugin.id)) {
			throw new Error(
				`Key driver plugin ID ${JSON.stringify(plugin.id)} must match ${PLUGIN_ID_PATTERN}`
			);
		}
		if (!plugin.label)
			throw new Error(`Key driver ${plugin.id} requires a label`);
		if (this.#plugins.has(plugin.id)) {
			throw new Error(
				`Key driver UI plugin ${plugin.id} is already registered`
			);
		}
		this.#plugins.set(plugin.id, plugin);
	}

	get(id: unknown): KeyDriverUIPlugin | undefined {
		return typeof id === 'string' ? this.#plugins.get(id) : undefined;
	}

	configSchemas(id: unknown): AnySchemas | undefined {
		const plugin = this.get(id);
		return withFieldOptions(plugin?.config?.schemas, plugin?.config);
	}

	importSchemas(id: unknown): AnySchemas | undefined {
		const plugin = this.get(id);
		return withFieldOptions(plugin?.importKey?.schemas, plugin?.importKey);
	}

	createKeySchemas(id: unknown): AnySchemas | undefined {
		const plugin = this.get(id);
		return withFieldOptions(plugin?.createKey?.schemas, plugin?.createKey);
	}

	labelFor(id: unknown): string {
		const normalized = typeof id === 'string' ? id : String(id ?? '');
		return this.#plugins.get(normalized)?.label ?? normalized;
	}

	options(): Record<string, string> {
		return Object.fromEntries(
			[...this.#plugins.values()].map((plugin) => [plugin.label, plugin.id])
		);
	}

	mergedConfigOptions(): MergedKeyDriverFormOptions {
		return this.#mergeContribution((p) => p.config);
	}

	mergedImportOptions(): MergedKeyDriverFormOptions {
		return this.#mergeContribution((p) => p.importKey);
	}

	mergedCreateKeyOptions(): MergedKeyDriverFormOptions {
		return this.#mergeContribution((p) => p.createKey);
	}

	#mergeContribution(
		getter: (p: KeyDriverUIPlugin) => KeyDriverFormContribution | undefined
	): MergedKeyDriverFormOptions {
		const merged: MergedKeyDriverFormOptions = {
			labelMap: {},
			fieldConfigs: {},
			queryFields: {},
			fileUploadFields: {},
			conditionsMap: {}
		};
		for (const plugin of this.#plugins.values()) {
			const contribution = getter(plugin);
			if (!contribution) continue;
			Object.assign(merged.labelMap, contribution.labelMap);
			Object.assign(merged.fieldConfigs, contribution.fieldConfigs);
			Object.assign(merged.queryFields, contribution.queryFields);
			Object.assign(merged.fileUploadFields, contribution.fileUploadFields);
			Object.assign(
				merged.conditionsMap,
				dispatchConditionsMap(
					[[plugin.id, contribution.conditionsMap]],
					'keyDriverType'
				)
			);
		}
		return merged;
	}
}

export class CertificateAuthorityProviderRegistry {
	readonly #plugins = new Map<string, CertificateAuthorityProviderUIPlugin>();

	register(plugin: CertificateAuthorityProviderUIPlugin): void {
		if (!PLUGIN_ID_PATTERN.test(plugin.id)) {
			throw new Error(
				`Certificate authority provider ID ${JSON.stringify(plugin.id)} must match ${PLUGIN_ID_PATTERN}`
			);
		}
		if (!plugin.label) {
			throw new Error(
				`Certificate authority provider ${plugin.id} requires a label`
			);
		}
		if (!plugin.config?.schemas?.formSchema) {
			throw new Error(
				`Certificate authority provider ${plugin.id} requires a config schema`
			);
		}
		if (this.#plugins.has(plugin.id)) {
			throw new Error(
				`Certificate authority provider UI plugin ${plugin.id} is already registered`
			);
		}
		this.#plugins.set(plugin.id, plugin);
	}

	get(id: unknown): CertificateAuthorityProviderUIPlugin | undefined {
		return typeof id === 'string' ? this.#plugins.get(id) : undefined;
	}

	configSchemas(id: unknown): AnySchemas | undefined {
		const plugin = this.get(id);
		return withFieldOptions(plugin?.config?.schemas, plugin?.config);
	}

	certificateProfileConfigSchemas(id: unknown): AnySchemas | undefined {
		const plugin = this.get(id);
		return withFieldOptions(
			plugin?.certificateProfile?.schemas,
			plugin?.certificateProfile
		);
	}

	endEntityProfileConfigSchemas(id: unknown): AnySchemas | undefined {
		const plugin = this.get(id);
		return withFieldOptions(
			plugin?.endEntityProfile?.schemas,
			plugin?.endEntityProfile
		);
	}

	endEntityConfigSchemas(id: unknown): AnySchemas | undefined {
		const plugin = this.get(id);
		return withFieldOptions(plugin?.endEntity?.schemas, plugin?.endEntity);
	}

	labelFor(id: unknown): string {
		const normalized = typeof id === 'string' ? id : String(id ?? '');
		return this.#plugins.get(normalized)?.label ?? normalized;
	}

	options(): Record<string, string> {
		return Object.fromEntries(
			[...this.#plugins.values()].map((plugin) => [plugin.label, plugin.id])
		);
	}

	mergedConfigOptions(
		typeField = 'providerId'
	): MergedCertificateAuthorityProviderFormOptions {
		return this.#mergeContribution((p) => p.config, typeField);
	}

	mergedCertificateProfileOptions(
		typeField = 'providerId'
	): MergedCertificateAuthorityProviderFormOptions {
		return this.#mergeContribution((p) => p.certificateProfile, typeField);
	}

	mergedEndEntityProfileOptions(
		typeField = 'providerId'
	): MergedCertificateAuthorityProviderFormOptions {
		return this.#mergeContribution((p) => p.endEntityProfile, typeField);
	}

	mergedEndEntityOptions(
		typeField = 'providerId'
	): MergedCertificateAuthorityProviderFormOptions {
		return this.#mergeContribution((p) => p.endEntity, typeField);
	}

	#mergeContribution(
		getter: (
			p: CertificateAuthorityProviderUIPlugin
		) => CertificateAuthorityProviderFormContribution | undefined,
		typeField: string
	): MergedCertificateAuthorityProviderFormOptions {
		const merged: MergedCertificateAuthorityProviderFormOptions = {
			labelMap: {},
			fieldConfigs: {},
			queryFields: {},
			fileUploadFields: {},
			conditionsMap: {},
			templateFields: {}
		};
		const plugins = [...this.#plugins.values()];
		for (const plugin of plugins) {
			const contribution = getter(plugin);
			if (!contribution) continue;
			Object.assign(merged.labelMap, contribution.labelMap);
			Object.assign(merged.fieldConfigs, contribution.fieldConfigs);
			Object.assign(merged.queryFields, contribution.queryFields);
			Object.assign(merged.fileUploadFields, contribution.fileUploadFields);
			Object.assign(merged.templateFields, contribution.templateFields);
		}
		merged.conditionsMap = dispatchConditionsMap(
			plugins.map((p) => [p.id, getter(p)?.conditionsMap] as const),
			typeField
		);
		return merged;
	}
}

export interface PublisherFormContribution {
	schemas: AnySchemas;
	labelMap?: Record<string, string>;
	fieldConfigs?: Record<string, Partial<FormFieldConfig>>;
	queryFields?: Record<string, QueryFieldConfig>;
	fileUploadFields?: Record<string, FileUploadFieldConfig>;
	conditionsMap?: Record<string, FieldConditionFn>;
	templateFields?: Record<
		string,
		(string | Record<string, string[] | undefined>)[]
	>;
}

export interface MergedPublisherFormOptions {
	labelMap: Record<string, string>;
	fieldConfigs: Record<string, Partial<FormFieldConfig>>;
	queryFields: Record<string, QueryFieldConfig>;
	fileUploadFields: Record<string, FileUploadFieldConfig>;
	conditionsMap: Record<string, FieldConditionFn>;
	templateFields: Record<
		string,
		(string | Record<string, string[] | undefined>)[]
	>;
}

export interface PublisherUIPlugin {
	id: string;
	label: string;
	config: PublisherFormContribution;
}

export class PublisherRegistry {
	readonly #plugins = new Map<string, PublisherUIPlugin>();

	hasPlugins(): boolean {
		return this.#plugins.size > 0;
	}

	register(plugin: PublisherUIPlugin): void {
		if (!PLUGIN_ID_PATTERN.test(plugin.id)) {
			throw new Error(
				`Publisher plugin ID ${JSON.stringify(plugin.id)} must match ${PLUGIN_ID_PATTERN}`
			);
		}
		if (!plugin.label) {
			throw new Error(`Publisher plugin ${plugin.id} requires a label`);
		}
		if (!plugin.config?.schemas?.formSchema) {
			throw new Error(`Publisher plugin ${plugin.id} requires a config schema`);
		}
		if (this.#plugins.has(plugin.id)) {
			throw new Error(`Publisher UI plugin ${plugin.id} is already registered`);
		}
		this.#plugins.set(plugin.id, plugin);
	}

	get(id: unknown): PublisherUIPlugin | undefined {
		return typeof id === 'string' ? this.#plugins.get(id) : undefined;
	}

	configSchemas(id: unknown): AnySchemas | undefined {
		const plugin = this.get(id);
		return withFieldOptions(plugin?.config?.schemas, plugin?.config);
	}

	labelFor(id: unknown): string {
		const normalized = typeof id === 'string' ? id : String(id ?? '');
		return this.#plugins.get(normalized)?.label ?? normalized;
	}

	options(): Record<string, string> {
		return Object.fromEntries(
			[...this.#plugins.values()].map((plugin) => [plugin.label, plugin.id])
		);
	}

	mergedConfigOptions(typeField = 'publisherType'): MergedPublisherFormOptions {
		const merged: MergedPublisherFormOptions = {
			labelMap: {},
			fieldConfigs: {},
			queryFields: {},
			fileUploadFields: {},
			conditionsMap: {},
			templateFields: {}
		};
		const plugins = [...this.#plugins.values()];
		for (const plugin of plugins) {
			const contribution = plugin.config;
			if (!contribution) continue;
			Object.assign(merged.labelMap, contribution.labelMap);
			Object.assign(merged.fieldConfigs, contribution.fieldConfigs);
			Object.assign(merged.queryFields, contribution.queryFields);
			Object.assign(merged.fileUploadFields, contribution.fileUploadFields);
			Object.assign(merged.templateFields, contribution.templateFields);
		}
		merged.conditionsMap = dispatchConditionsMap(
			plugins.map((p) => [p.id, p.config?.conditionsMap] as const),
			typeField
		);
		return merged;
	}
}

export interface PermissionObjectQueryContribution {
	method: DescMethodUnary;
	requestSchema: DescMessage;
	listItemSchema: DescMessage;
	displayField: string;
	getDisplayValue?: (item: Record<string, unknown>) => string;
}

export interface PermissionResourceUIContribution {
	resource: Resource;
	label: string;
	objectQuery?: PermissionObjectQueryContribution;
	/** Additional actions added to named built-in permission presets. */
	presets?: Record<string, Action[]>;
}

export class PermissionRegistry {
	readonly #resources = new Map<number, PermissionResourceUIContribution>();

	register(contribution: PermissionResourceUIContribution): void {
		const resource = Number(contribution.resource);
		if (!Number.isInteger(resource) || resource === 0) {
			throw new Error(
				`Permission resource ${resource} must be a non-zero integer`
			);
		}
		if (!contribution.label.trim()) {
			throw new Error(`Permission resource ${resource} requires a label`);
		}
		if (this.#resources.has(resource)) {
			throw new Error(
				`Permission resource ${resource} is already registered in the UI`
			);
		}
		for (const [templateID, actions] of Object.entries(
			contribution.presets ?? {}
		)) {
			for (const action of actions) {
				if (!Number.isInteger(Number(action)) || action === 0) {
					throw new Error(
						`Permission preset ${templateID} contains invalid action ${Number(action)}`
					);
				}
			}
		}
		this.#resources.set(resource, {
			...contribution,
			presets: contribution.presets
				? Object.fromEntries(
						Object.entries(contribution.presets).map(([id, actions]) => [
							id,
							[...actions]
						])
					)
				: undefined
		});
	}

	labelFor(resource: Resource): string {
		const pluginLabel = this.#resources.get(Number(resource))?.label;
		if (pluginLabel) return pluginLabel;

		const coreName = Resource[resource];
		if (!coreName || coreName === 'UNSPECIFIED') {
			return resource === Resource.UNSPECIFIED
				? 'All Resources'
				: `Resource ${Number(resource)}`;
		}
		return coreName
			.replace(/_/g, ' ')
			.toLowerCase()
			.replace(/\b\w/g, (character) => character.toUpperCase());
	}

	objectQuery(
		resource: Resource
	): PermissionObjectQueryContribution | undefined {
		return this.#resources.get(Number(resource))?.objectQuery;
	}

	presetPermissions(templateID: string): Array<[Resource, Action]> {
		const permissions: Array<[Resource, Action]> = [];
		for (const contribution of this.#resources.values()) {
			for (const action of contribution.presets?.[templateID] ?? []) {
				permissions.push([contribution.resource, action]);
			}
		}
		return permissions;
	}
}

export interface NavigationContribution {
	id: string;
	label: string;
	href: string;
	parentGroup: string;
	requires?: Array<[Resource, Action]>;
	services?: readonly UIService[];
}

export class NavigationRegistry {
	readonly #items = new Map<string, NavigationContribution>();

	register(item: NavigationContribution): void {
		if (!PLUGIN_ID_PATTERN.test(item.id)) {
			throw new Error(
				`Navigation plugin ID ${JSON.stringify(item.id)} must match ${PLUGIN_ID_PATTERN}`
			);
		}
		if (this.#items.has(item.id)) {
			throw new Error(
				`Navigation contribution ${item.id} is already registered`
			);
		}
		this.#items.set(item.id, item);
	}

	values(): readonly NavigationContribution[] {
		return [...this.#items.values()];
	}

	requirementsForPath(pathname: string): Array<[Resource, Action]> | null {
		return this.#matchForPath(pathname)?.requires ?? null;
	}

	// Plugin routes default to issuance-only unless the contribution declares
	// otherwise; unmatched paths return null (not service-gated).
	servicesForPath(pathname: string): readonly UIService[] | null {
		const match = this.#matchForPath(pathname);
		return match ? (match.services ?? DEFAULT_NAV_SERVICES) : null;
	}

	#matchForPath(pathname: string): NavigationContribution | undefined {
		let best: NavigationContribution | undefined;
		for (const item of this.#items.values()) {
			const matches =
				pathname === item.href || pathname.startsWith(item.href + '/');
			if (matches && (!best || item.href.length > best.href.length))
				best = item;
		}
		return best;
	}
}

export class PluginRegistry {
	readonly keyDrivers = new KeyDriverRegistry();
	readonly certificateAuthorityProviders =
		new CertificateAuthorityProviderRegistry();
	readonly publishers = new PublisherRegistry();
	readonly permissions = new PermissionRegistry();
	readonly navigation = new NavigationRegistry();
}
