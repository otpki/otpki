import { create } from '@bufbuild/protobuf';
import { anyPack } from '@bufbuild/protobuf/wkt';
import { createRouterTransport } from '@connectrpc/connect';
import { mount, unmount } from 'svelte';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { page } from 'vitest/browser';

import {
	CertificateProfileConfigSchema,
	EndEntityProfileConfigSchema
} from '#lib/gen/plugin-libs/x509/gen/otpki/public/plugin/certificate_authority/x509/v1/x509_pb';
import { CertificateProfilePurpose } from '#proto/otpki/common/core/certificate_profile/v1/certificate_profile_pb';
import {
	SANAttrType,
	SubjectDNAttrType
} from '#proto/otpki/common/x509/v1/x509_pb';
import { CertificateProfileService } from '#proto/otpki/public/issuance/certificate_profile/v1/certificate_profile_pb';
import { EndEntityService } from '#proto/otpki/public/issuance/end_entity/v1/end_entity_pb';
import { EndEntityProfileService } from '#proto/otpki/public/issuance/end_entity_profile/v1/end_entity_profile_pb';

import EnrollmentHarness from './testing/EnrollmentHarness.svelte';

const csr = `-----BEGIN CERTIFICATE REQUEST-----
MIIBVzCB/gIBADBWMRkwFwYDVQQDDBBjc3IuZXhhbXBsZS50ZXN0MRkwFwYDVQQK
DBBDU1IgT3JnYW5pemF0aW9uMREwDwYDVQQLDAhDU1IgVW5pdDELMAkGA1UEBhMC
REUwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQ3odqvM7yAb2beE0ERpUxEXNvJ
V5frux1ScnhD8Bd4sFP4qXZWoSJq7Vg9gVko4Zy7LWEyC8xmurfch261HiiBoEYw
RAYJKoZIhvcNAQkOMTcwNTAzBgNVHREELDAqghBjc3IuZXhhbXBsZS50ZXN0ghZh
bHRlcm5hdGUuZXhhbXBsZS50ZXN0MAoGCCqGSM49BAMCA0gAMEUCIQCv+ihbs9f4
LPxaOZA1Zm777f+h9brEvDAm7z1f4JpB5QIgevOzUe1+lbnqVVBjzf/JsyXmZl0b
BxVzLQm0tyfFFCM=
-----END CERTIFICATE REQUEST-----`;

const profile = {
	id: '70000000-0000-7000-8000-000000000001',
	name: 'Enrollment profile',
	providerId: 'x509',
	providerConfig: anyPack(
		EndEntityProfileConfigSchema,
		create(EndEntityProfileConfigSchema, {
			subjectDnAttributes: [
				{
					attributeType: SubjectDNAttrType.SUBJECT_DN_ATTR_TYPE_COMMON_NAME,
					required: true,
					modifiable: true
				},
				{
					attributeType: SubjectDNAttrType.SUBJECT_DN_ATTR_TYPE_ORGANIZATION,
					attributeValue: 'Fixed organization',
					required: true
				},
				{
					attributeType:
						SubjectDNAttrType.SUBJECT_DN_ATTR_TYPE_ORGANIZATIONAL_UNIT,
					modifiable: true
				},
				{
					attributeType: SubjectDNAttrType.SUBJECT_DN_ATTR_TYPE_COUNTRY,
					attributeValue: 'US'
				}
			],
			subjectAlternativeNameAttributes: [
				{ attributeType: SANAttrType.SAN_ATTR_TYPE_DNS_NAME, modifiable: true },
				{ attributeType: SANAttrType.SAN_ATTR_TYPE_DNS_NAME, modifiable: true }
			]
		})
	)
};

const certificateProfiles = [
	{ name: 'CSR overrides', override: true, blockSan: false },
	{ name: 'Profile values', override: false, blockSan: false },
	{ name: 'Subject override only', override: true, blockSan: true }
].map(({ name, override, blockSan }, index) => ({
	id: `70000000-0000-7000-8000-00000000000${index + 2}`,
	name,
	providerId: 'x509',
	purpose: CertificateProfilePurpose.END_ENTITY,
	providerConfig: anyPack(
		CertificateProfileConfigSchema,
		create(CertificateProfileConfigSchema, {
			allowCsrSubjectDnOverride: override,
			allowCsrExtensionOverride: override,
			useSubjectAlternativeName: true,
			oidList: blockSan ? ['2.5.29.17'] : []
		})
	)
}));

vi.mock('#lib/pki-query/transport', () => ({
	getTransport: () => transport
}));

const transport = createRouterTransport((router) => {
	const endEntity = {
		id: '70000000-0000-7000-8000-000000000010',
		displayName: 'Saved end entity',
		providerId: 'x509',
		endEntityProfileId: profile.id,
		certificateProfileId: certificateProfiles[0].id
	};
	router.service(EndEntityService, {
		getEndEntity: () => ({ endEntity }),
		getEndEntityList: () => ({ data: [endEntity] })
	});
	router.service(EndEntityProfileService, {
		getEndEntityProfile: () => ({ profile }),
		getEndEntityProfileList: () => ({ data: [profile] })
	});
	router.service(CertificateProfileService, {
		getCertificateProfileList: () => ({ data: certificateProfiles })
	});
});

let cleanup: () => Promise<void>;

beforeEach(() => {
	const app = mount(EnrollmentHarness, { target: document.body });
	cleanup = () => unmount(app);
});

afterEach(() => cleanup());

const attribute = (kind: string, index: number) =>
	page
		.getByRole('textbox', { name: 'Attribute Value', exact: true })
		.nth(index + (kind === 'subjectDnAttributes' ? 0 : 4));
const dn = (index: number) => attribute('subjectDnAttributes', index);

async function uploadRequest() {
	await page.getByRole('button', { name: 'Enter Text' }).click();
	await page
		.getByPlaceholder('Paste PKCS#10 CSR content here (PEM or DER)...')
		.fill(csr);
	await expect.element(page.getByText('Valid PKCS#10 CSR')).toBeVisible();
}

async function selectProfile(label: string, option: string) {
	await page.getByLabelText(label, { exact: true }).click();
	await page.getByRole('cell', { name: option, exact: true }).click();
}

it('populates an uploaded CSR when the profiles are selected afterward', async () => {
	await uploadRequest();
	await selectProfile('End Entity Profile', 'Enrollment profile');
	await selectProfile('Certificate Profile', 'CSR overrides');
	await expect.element(dn(0)).toHaveValue('csr.example.test');
	await expect.element(dn(1)).toHaveValue('Fixed organization');
	await expect.element(dn(2)).toHaveValue('CSR Unit');
	await expect.element(dn(3)).toHaveValue('US');
	await expect
		.element(attribute('subjectAlternativeNameAttributes', 0))
		.toHaveValue('csr.example.test');
	await expect
		.element(attribute('subjectAlternativeNameAttributes', 1))
		.toHaveValue('alternate.example.test');
});

it('loads the saved entity’s profile rules with the profile pickers collapsed', async () => {
	await page.getByRole('tab', { name: 'Existing End Entity' }).click();
	await selectProfile('End Entity', 'Saved end entity');
	await uploadRequest();
	await page.getByRole('button', { name: /Provider Configuration/ }).click();
	await expect.element(dn(0)).toHaveValue('csr.example.test');
});

it('applies certificate profile changes and shows each slot’s required and editable state', async () => {
	await selectProfile('End Entity Profile', 'Enrollment profile');
	await selectProfile('Certificate Profile', 'Profile values');
	await uploadRequest();
	await expect.element(dn(0)).toHaveValue('');
	await expect.element(dn(1)).toHaveValue('Fixed organization');
	await expect.element(dn(2)).toHaveValue('');
	await expect.element(dn(3)).toHaveValue('US');
	await expect.element(dn(0)).toBeEnabled();
	await expect.element(dn(1)).toBeDisabled();
	await expect.element(dn(2)).toBeEnabled();
	await expect.element(dn(3)).toBeDisabled();
	await expect.element(dn(0)).toHaveAttribute('aria-required', 'true');
	await expect.element(dn(1)).toHaveAttribute('aria-required', 'true');
	await expect.element(dn(2)).not.toHaveAttribute('aria-required');
	await expect.element(dn(3)).not.toHaveAttribute('aria-required');
	await dn(0).fill('manual.example.test');
	await selectProfile('Certificate Profile', 'CSR overrides');
	await expect.element(dn(0)).toHaveValue('csr.example.test');
	await expect
		.element(attribute('subjectAlternativeNameAttributes', 0))
		.toHaveValue('csr.example.test');
	await selectProfile('Certificate Profile', 'Subject override only');
	await expect.element(dn(0)).toHaveValue('csr.example.test');
	await expect
		.element(attribute('subjectAlternativeNameAttributes', 0))
		.toHaveValue('');
	await selectProfile('Certificate Profile', 'Profile values');
	await expect.element(dn(0)).toHaveValue('manual.example.test');
	await expect
		.element(attribute('subjectAlternativeNameAttributes', 0))
		.toHaveValue('');
});
