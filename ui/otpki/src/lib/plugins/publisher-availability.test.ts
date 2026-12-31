import { afterEach, describe, expect, it, vi } from 'vitest';

import { buildEndEntityFieldOptions } from '#lib/components/forms/endEntityFieldOptions';
import { certificateAuthorityEntity } from '#lib/entities/certificateAuthority';
import { certificateProfileEntity } from '#lib/entities/certificateProfile';
import { endEntityProfileEntity } from '#lib/entities/endEntityProfile';
import { pluginRegistry } from '#lib/plugins/compiled';
import { items } from '#lib/types/navigation/navbar';

import { load as loadPublishing } from '../../routes/publishing/+layout';

afterEach(() => vi.restoreAllMocks());

describe.each([false, true])('publisher availability: %s', (available) => {
	it('shows publishing navigation only when plugins are available', () => {
		vi.spyOn(pluginRegistry.publishers, 'hasPlugins').mockReturnValue(
			available
		);
		const publishing = items.find((item) => item.title === 'Publishing');
		expect(publishing?.visible?.({ plugins: pluginRegistry })).toBe(available);
	});

	it('allows publishing routes only when plugins are available', () => {
		vi.spyOn(pluginRegistry.publishers, 'hasPlugins').mockReturnValue(
			available
		);
		const visit = () =>
			loadPublishing({} as Parameters<typeof loadPublishing>[0]);
		if (available) {
			expect(visit).not.toThrow();
		} else {
			expect(visit).toThrow(expect.objectContaining({ status: 404 }));
		}
	});

	it.each(['create', 'update'] as const)(
		'%s forms offer publisher fields only when plugins are available',
		(mode) => {
			vi.spyOn(pluginRegistry.publishers, 'hasPlugins').mockReturnValue(
				available
			);
			const forms = [
				[
					certificateAuthorityEntity.buildFieldOptions({ mode }),
					'publisherIds'
				],
				[certificateProfileEntity.buildFieldOptions({ mode }), 'publisherIds'],
				[
					endEntityProfileEntity.buildFieldOptions({ mode }),
					'availablePublisherIds'
				],
				[buildEndEntityFieldOptions(mode), 'publisherIds']
			] as const;
			for (const [options, field] of forms) {
				expect(options.exclude?.includes(field) ?? false).toBe(!available);
			}
		}
	);
});
