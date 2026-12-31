import { asset } from '$app/paths';

import type { RequestHandler } from './$types';

const manifest = {
	name: 'OT PKI App',
	short_name: 'OTPKI',
	start_url: '/',
	display: 'standalone',
	background_color: '#ffffff',
	theme_color: '#547FAB',
	icons: [
		{
			src: asset('favicon-16x16.png'),
			sizes: '16x16',
			type: 'image/png'
		},
		{
			src: asset('favicon-32x32.png'),
			sizes: '32x32',
			type: 'image/png'
		},
		{
			src: asset('android-chrome-192x192.png'),
			sizes: '192x192',
			type: 'image/png'
		},
		{
			src: asset('android-chrome-512x512.png'),
			sizes: '512x512',
			type: 'image/png'
		}
	]
};

export const GET: RequestHandler = async () => {
	return new Response(JSON.stringify(manifest), {
		headers: {
			'content-type': 'application/manifest+json'
		}
	});
};

export const prerender = true;
