import { derToPem, sanitizeFilename } from '#lib/utils/formatters';
import type { ClientCertificateIssuer } from '#proto/otpki/common/auth/v1/auth_pb';
import type { CertificateAuthorityArtifact } from '#proto/otpki/common/core/certificate_authority/v1/certificate_authority_pb';

function artifactBytes(data: Uint8Array | string | undefined): Uint8Array {
	if (!data) return new Uint8Array();
	if (typeof data === 'string') {
		const bin = atob(data);
		const bytes = new Uint8Array(bin.length);
		for (let i = 0; i < bin.length; i++) {
			bytes[i] = bin.charCodeAt(i);
		}
		return bytes;
	}
	return data;
}

export function triggerDownload(
	content: string | Uint8Array,
	filename: string,
	type = 'application/octet-stream'
) {
	const blob = new Blob(
		[
			typeof content === 'string'
				? new TextEncoder().encode(content)
				: (content as BlobPart)
		],
		{ type }
	);
	const url = URL.createObjectURL(blob);
	const a = document.createElement('a');
	a.href = url;
	a.download = filename;
	document.body.appendChild(a);
	a.click();
	document.body.removeChild(a);
	URL.revokeObjectURL(url);
}

// The leaf artifact's format decides the downloadable output: OpenSSH writes
// a *-cert.pub authorized_keys line, CVC a .cvc blob, everything else PEM.
export function downloadCertificateChain(
	chain: CertificateAuthorityArtifact[],
	baseName: string
) {
	const leaf = chain[0];
	switch (leaf.format) {
		case 'openssh-certificate': {
			const line = new TextDecoder().decode(artifactBytes(leaf.data)).trim();
			triggerDownload(line + '\n', `${baseName}-cert.pub`, 'text/plain');
			return;
		}
		case 'cvc-der':
			triggerDownload(artifactBytes(leaf.data), `${baseName}.cvc`);
			return;
		case 'cvc-pem': {
			triggerDownload(
				new TextDecoder().decode(artifactBytes(leaf.data)),
				`${baseName}.cvc`,
				'application/x-pem-file'
			);
			return;
		}
		default: {
			const pems = chain
				.map((artifact) => {
					const bytes = artifactBytes(artifact.data);
					if (!bytes.length) return '';
					return artifact.format === 'x509-pem'
						? new TextDecoder().decode(bytes)
						: derToPem(bytes, 'CERTIFICATE');
				})
				.filter(Boolean);
			triggerDownload(
				pems.join(''),
				pems.length > 1 ? `${baseName}_chain.pem` : `${baseName}.pem`,
				'application/x-pem-file'
			);
		}
	}
}

// downloadIssuerCa writes a client certificate issuer's PEM CA certificate
// for import into the OIDC provider's X.509 truststore.
export function downloadIssuerCa(
	issuer: ClientCertificateIssuer | undefined,
	baseName = 'client-cert-issuer'
) {
	if (!issuer?.certificatePem) return;
	triggerDownload(
		issuer.certificatePem,
		`${sanitizeFilename(issuer.name || baseName)}-ca.pem`,
		'application/x-pem-file'
	);
}

// downloadKeystore writes a server-returned keystore artifact: PKCS#12 bytes
// download as .p12, PEM bundles as .pem.
export function downloadKeystore(
	keystore: CertificateAuthorityArtifact | undefined,
	baseName: string
) {
	if (!keystore) return;
	const bytes = artifactBytes(keystore.data);
	if (!bytes.length) return;
	if (keystore.format === 'pkcs12') {
		triggerDownload(bytes, `${baseName}.p12`, 'application/x-pkcs12');
		return;
	}
	triggerDownload(
		new TextDecoder().decode(bytes),
		`${baseName}.pem`,
		'application/x-pem-file'
	);
}
