import {
	BookOpenIcon,
	BracesIcon,
	ClipboardCheckIcon,
	Component,
	DatabaseBackupIcon,
	ExternalLinkIcon,
	FileTextIcon,
	HouseIcon,
	KeyIcon,
	LockIcon,
	LogsIcon,
	NetworkIcon,
	SendIcon,
	ShieldIcon,
	UserIcon,
	WandSparklesIcon
} from '@lucide/svelte';

import type { PluginRegistry } from '#lib/plugins/registry';
import { Action, Resource } from '#proto/otpki/common/auth/v1/auth_pb';
import { resolve } from '$app/paths';
import type { Path, RouteId, RouteParams } from '$app/types';

// from svelte-kit (but wasnt exported so we made our own)
export type ResolveArgs<T extends RouteId | Path> = T extends RouteId
	? RouteParams<T> extends Record<string, never>
		? [route: T]
		: [route: T, params: RouteParams<T>]
	: [route: T];

// Services an instance can run. Each enabled service unlocks its feature set:
// issuance unlocks everything, enrollment unlocks its subset, validation
// unlocks nothing (a validation-only instance doesn't serve the UI at all).
export type UIService = 'issuance' | 'enrollment' | 'validation';

// Nav entries without an explicit services list are issuance-only.
export const DEFAULT_NAV_SERVICES: readonly UIService[] = ['issuance'];

export type NavItemData = {
	title?: string;
	url?: ResolveArgs<RouteId | Path>;
	icon?: typeof Component;
	component?: unknown;
	requires?: Array<[Resource, Action]>;
	services?: readonly UIService[];
	visible?: (context: { plugins: PluginRegistry }) => boolean;
};
export type NavItem = NavItemData & {
	children?: NavItemData[];
};
// Nav items - Used for both desktop and mobile layout
export const items: NavItem[] = [
	{
		title: 'Home',
		url: ['/'],
		icon: HouseIcon,
		services: ['issuance', 'enrollment'],
		requires: [
			[Resource.WORK_ITEM, Action.READ],
			[Resource.CERTIFICATE, Action.READ],
			[Resource.TASKLOG, Action.READ]
		]
	},
	{
		title: 'Setup Wizard',
		url: ['/setup'],
		icon: WandSparklesIcon,
		requires: [[Resource.CERTIFICATE_AUTHORITY, Action.READ]]
	},
	{
		title: 'Certificate Authorities',
		url: ['/certificate-authorities'],
		icon: ShieldIcon,
		requires: [[Resource.CERTIFICATE_AUTHORITY, Action.READ]]
	},
	{
		title: 'End Entities',
		url: ['/endentities'],
		icon: NetworkIcon,
		requires: [[Resource.END_ENTITY, Action.READ]]
	},
	{
		title: 'Certificates',
		url: ['/certificates'],
		icon: FileTextIcon,
		requires: [[Resource.CERTIFICATE, Action.READ]]
	},
	{
		title: 'Enrollment',
		icon: ClipboardCheckIcon,
		children: [
			{
				title: 'Enroll',
				url: ['/enrollment'],
				services: ['enrollment'],
				requires: [[Resource.END_ENTITY, Action.ENROLL]]
			},
			{
				title: 'Request Status',
				url: ['/enrollment/status'],
				services: ['enrollment'],
				requires: [[Resource.END_ENTITY, Action.ENROLL]]
			}
		]
	},
	{
		title: 'Keys',
		icon: KeyIcon,
		children: [
			{
				title: 'Key Storage Configs',
				url: ['/keys/keystorageconfig'],
				requires: [[Resource.KEY_STORAGE_CONFIG, Action.READ]]
			},
			{
				title: 'Keys',
				url: ['/keys/keys'],
				requires: [[Resource.KEY, Action.READ]]
			}
		]
	},
	{
		title: 'Profiles',
		icon: UserIcon,
		children: [
			{
				title: 'Approval Profiles',
				url: ['/profiles/approvals'],
				requires: [[Resource.APPROVAL_PROFILE, Action.READ]]
			},
			{
				title: 'Certificate Profiles',
				url: ['/profiles/certificates'],
				requires: [[Resource.CERTIFICATE_PROFILE, Action.READ]]
			},
			{
				title: 'End Entity Profiles',
				url: ['/profiles/endentities'],
				requires: [[Resource.END_ENTITY_PROFILE, Action.READ]]
			}
		]
	},
	{
		title: 'Publishing',
		visible: ({ plugins }) => plugins.publishers.hasPlugins(),
		icon: SendIcon,
		url: ['/publishing/publishers'],
		requires: [[Resource.PUBLISHER, Action.READ]]
	},
	{
		title: 'Extensions',
		icon: ExternalLinkIcon,
		children: [
			{
				title: 'Certificate Extensions',
				url: ['/extensions/ext'],
				requires: [[Resource.CERTIFICATE_EXTENSION, Action.READ]]
			},
			{
				title: 'Extended Key Usages',
				url: ['/extensions/eku'],
				requires: [[Resource.EXTENDED_KEY_USAGE, Action.READ]]
			}
		]
	},
	{
		title: 'Task Log',
		icon: LogsIcon,
		url: [
			`/tasks?col=state&op=EQUALS&val=${encodeURIComponent(3)}&col1=queue&op1=EQUALS&val1=${encodeURIComponent('default:otpki')}`
		],
		requires: [[Resource.TASKLOG, Action.READ]]
	},
	{
		title: 'Snapshots',
		icon: DatabaseBackupIcon,
		url: ['/snapshots'],
		requires: [
			[Resource.CERTIFICATE_AUTHORITY, Action.READ],
			[Resource.CERTIFICATE, Action.READ],
			[Resource.END_ENTITY, Action.READ],
			[Resource.KEY, Action.READ],
			[Resource.CERTIFICATE_EXTENSION, Action.READ],
			[Resource.EXTENDED_KEY_USAGE, Action.READ],
			[Resource.CERTIFICATE_PROFILE, Action.READ],
			[Resource.END_ENTITY_PROFILE, Action.READ],
			[Resource.KEY_STORAGE_CONFIG, Action.READ],
			[Resource.PUBLISHER, Action.READ],
			[Resource.ROLE, Action.READ],
			[Resource.APPROVAL_PROFILE, Action.READ]
		]
	},
	{
		title: 'Auth',
		icon: LockIcon,
		children: [
			{
				title: 'Permissions',
				url: ['/auth/permissions'],
				requires: [[Resource.ROLE, Action.READ]]
			},
			{
				title: 'Users',
				url: ['/auth/users'],
				requires: [[Resource.USER, Action.READ]]
			},
			{
				title: 'Issuers',
				url: ['/auth/issuers'],
				requires: [[Resource.USER_CLIENT_CERTIFICATE, Action.READ]]
			},
			{
				title: 'Roles',
				url: ['/auth/roles'],
				requires: [[Resource.ROLE, Action.READ]]
			},
			{
				title: 'Groups',
				url: ['/auth/groups'],
				requires: [[Resource.GROUP, Action.READ]]
			},
			{
				title: 'Providers',
				url: ['/auth/providers'],
				requires: [[Resource.OIDC_PROVIDER, Action.READ]]
			}
		]
	},
	{
		title: 'Documentation',
		icon: BookOpenIcon,
		children: [
			{
				title: 'API',
				url: ['/docs/api'],
				icon: BracesIcon,
				services: ['issuance', 'enrollment']
			}
		]
	}
];

// Routes that never appear in the nav but still participate in per-instance
// service gating (same lookup path as nav items).
const unlistedRoutes: NavItemData[] = [
	{ url: ['/settings'], services: ['issuance', 'enrollment'] },
	{
		url: ['/login'],
		services: ['issuance', 'enrollment', 'validation']
	}
];

function itemPathname(item: NavItemData): string | null {
	if (!item.url) return null;
	const resolved = resolve(...(item.url as Parameters<typeof resolve>));
	const q = resolved.indexOf('?');
	return q === -1 ? resolved : resolved.slice(0, q);
}

type GateMatch<T> = { path: string; value: T };

// Longest-prefix match over nav items, their children, and unlisted routes.
// Only entries where pick() returns non-null participate in matching.
function matchNavPath<T>(
	pathname: string,
	pick: (item: NavItemData) => T | null
): T | null {
	const candidates: NavItemData[] = [...unlistedRoutes];
	for (const item of items) {
		candidates.push(item);
		if (item.children) candidates.push(...item.children);
	}

	let best: GateMatch<T> | null = null;
	for (const item of candidates) {
		const p = itemPathname(item);
		const value = p ? pick(item) : null;
		if (!p || value === null) continue;
		const matches =
			p === '/'
				? pathname === '/'
				: pathname === p || pathname.startsWith(p + '/');
		if (!matches) continue;
		if (!best || p.length > best.path.length) {
			best = { path: p, value };
		}
	}

	return best ? best.value : null;
}

export function findNavRequirements(
	pathname: string
): Array<[Resource, Action]> | null {
	return matchNavPath(pathname, (item) =>
		item.requires?.length ? item.requires : null
	);
}

// Services required for the route, or null when no nav entry matches the
// path (unmatched paths aren't service-gated, same as permissions).
export function findNavServices(pathname: string): readonly UIService[] | null {
	return matchNavPath(
		pathname,
		(item) => item.services ?? DEFAULT_NAV_SERVICES
	);
}
