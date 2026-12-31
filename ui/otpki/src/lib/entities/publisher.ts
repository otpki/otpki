import type { Message } from '@bufbuild/protobuf';

import ProviderTabs from '#lib/components/pki/ProviderTabs.svelte';
import { pluginRegistry } from '#lib/plugins/compiled';
import { publisherFormSchema } from '#lib/types/schemas/publisherFormSchema';
import { conditions } from '#lib/utils/form-conditions';
import { PublisherSchema } from '#proto/otpki/common/core/publisher/v1/publisher_pb';
import {
	CreatePublisherRequestSchema,
	GetPublisherListRequestSchema,
	UpdatePublisherRequestSchema
} from '#proto/otpki/public/issuance/publisher/v1/publisher_pb';
import {
	createPublisher,
	getPublisher,
	getPublisherList,
	updatePublisher
} from '#proto/otpki/public/issuance/publisher/v1/publisher-PublisherService_connectquery';
import { resolve } from '$app/paths';

import type { EntityDescriptor } from './types';

export const publisherEntity: EntityDescriptor = {
	key: 'publisher',
	entityName: 'Publisher',
	entityNameShort: 'Publisher',
	listRoute: '/publishing/publishers',
	editRoute: (id) => resolve('/publishing/publishers/[id]/edit', { id }),

	formFieldSchema: PublisherSchema,
	zodSchema: () => publisherFormSchema,

	createMethod: createPublisher,
	createRequestSchema: CreatePublisherRequestSchema,
	updateMethod: updatePublisher,
	updateRequestSchema: UpdatePublisherRequestSchema,
	getMethod: getPublisher,

	dataExtractor: (res) => (res as { publisher: Message }).publisher,

	invalidateQueries: {
		create: ['GetPublisherList'],
		update: ['GetPublisherList', 'GetPublisher']
	},

	createInitialValues: { publisherType: 'http' },

	buildFieldOptions: ({ mode }) => {
		const providerOptions = pluginRegistry.publishers.options();
		const mergedPublisherOptions =
			pluginRegistry.publishers.mergedConfigOptions();
		return {
			exclude: ['id', 'createdAt', 'updatedAt'],
			fieldGroups: [
				{
					id: 'basic',
					label: 'Basic Settings',
					description: 'Core publisher configuration',
					fields: ['name', 'description', 'publisherType'],
					collapsible: false
				},
				{
					id: 'config',
					label: 'Publisher Configuration',
					description: 'Provider-specific delivery settings',
					fields: ['configData'],
					collapsible: false
				}
			],
			labelMap: {
				...mergedPublisherOptions.labelMap,
				publisherType: 'Publisher Type',
				configData: 'Configuration'
			},
			fieldConfigs: {
				...mergedPublisherOptions.fieldConfigs,
				publisherType: {
					disabled: mode === 'update',
					description: 'Publisher type cannot be changed after creation.'
				}
			},
			queryFields: mergedPublisherOptions.queryFields,
			templateFields: mergedPublisherOptions.templateFields,
			anyFields: {
				configData: (formData: Record<string, unknown>) =>
					pluginRegistry.publishers.configSchemas(
						formData.publisherType as string
					)
			},
			conditionsMap: {
				...mergedPublisherOptions.conditionsMap,
				configData: conditions.showWhen('publisherType', true)
			},
			componentMap: {
				publisherType: {
					component: ProviderTabs,
					props: { options: providerOptions }
				}
			}
		};
	},

	list: {
		method: getPublisherList,
		requestSchema: GetPublisherListRequestSchema,
		listItemSchema: PublisherSchema,
		valueField: 'id',
		labelField: 'name',
		descriptionField: 'description'
	},

	resultId: (data) => (data as { id?: string }).id
};
