import { callUnaryMethod } from '@connectrpc/connect-query';
import { getContext, setContext } from 'svelte';
import { SvelteURLSearchParams } from 'svelte/reactivity';

import {
	getTransport,
	setUnauthenticatedHandler
} from '#lib/pki-query/transport';
import {
	Action,
	type Permission,
	Resource,
	type User
} from '#proto/otpki/common/auth/v1/auth_pb';
import { getOIDCProviderNames } from '#proto/otpki/public/auth/oidc_provider/v1/oidc_provider-OIDCProviderService_connectquery';
import { getRolePermissions } from '#proto/otpki/public/auth/role/v1/role-RoleService_connectquery';
import { getCurrentUser } from '#proto/otpki/public/auth/user/v1/user-UserService_connectquery';
import { browser } from '$app/env';

// Symbol.for keeps the key stable across HMR module replacement — a plain
// Symbol() regenerates and desyncs getContext/setContext between stale
// (already-mounted) and fresh component instances
const AUTH_KEY = Symbol.for('otpki.auth');

const ANONYMOUS_DENIED_RESOURCES: ReadonlySet<Resource> = new Set([
	Resource.USER,
	Resource.ROLE,
	Resource.GROUP,
	Resource.OIDC_PROVIDER
]);

function permissionMatches(
	p: Permission,
	resource: Resource,
	action: Action,
	objectId?: string
): boolean {
	const resOK =
		p.resourceType === Resource.UNSPECIFIED || p.resourceType === resource;
	const actOK = p.actionType === Action.UNSPECIFIED || p.actionType === action;
	const objOK =
		!p.objectId || p.objectId === objectId || (!objectId && !!p.objectId);

	return resOK && actOK && objOK;
}

function permissionScore(p: Permission): number {
	return (
		(p.objectId ? 4 : 0) +
		(p.actionType !== Action.UNSPECIFIED ? 2 : 0) +
		(p.resourceType !== Resource.UNSPECIFIED ? 1 : 0)
	);
}

function evaluateAllowed(
	perms: Permission[],
	resource: Resource,
	action: Action,
	objectId?: string
): boolean {
	let topScore = -1;
	let topAllow = false;
	let topDeny = false;
	for (const p of perms) {
		if (!permissionMatches(p, resource, action, objectId)) continue;
		const s = objectId
			? permissionScore(p)
			: permissionScore(Object.assign({}, p, { objectId: undefined }));
		if (s > topScore) {
			topScore = s;
			topAllow = p.isAllowed;
			topDeny = !p.isAllowed;
		} else if (s === topScore) {
			if (p.isAllowed) topAllow = true;
			else topDeny = true;
		}
	}
	if (topScore === -1) return false;
	if (topAllow) return true;
	if (topDeny) return false;
	return topAllow;
}

export class AuthState {
	providerNames = $state<string[]>([]);
	user = $state<User | null>(null);
	permissions = $state<Permission[]>([]);
	loading = $state<boolean>(true);
	error = $state<string | null>(null);

	// From the instance manifest (config.json) — resolved before first render,
	// so the auth gate never depends on a bootstrap RPC succeeding.
	private _authEnabled: boolean;

	private _initPromise: Promise<void> | null = null;

	constructor(authEnabled: boolean) {
		this._authEnabled = authEnabled;
	}

	get authenticated(): boolean {
		return this.user !== null;
	}

	get enabled(): boolean {
		return this._authEnabled;
	}

	get ready(): Promise<void> {
		return this._initPromise ?? Promise.resolve();
	}

	async initialize(): Promise<void> {
		if (this._initPromise) {
			return this._initPromise;
		}
		this._initPromise = this._doInitialize();
		return this._initPromise;
	}

	private async _doInitialize(): Promise<void> {
		try {
			this.loading = true;
			this.error = null;

			// Auth fully disabled: no bootstrap RPCs needed at all.
			if (!this._authEnabled) {
				return;
			}

			const transport = getTransport();
			try {
				const response = await callUnaryMethod(
					transport,
					getOIDCProviderNames,
					{}
				);
				this.providerNames = response.providerNames;
			} catch (e) {
				// A failed providers call must not read as "auth disabled" —
				// enabled stays true and the gate fails closed to /login.
				console.error('Failed to load OIDC providers:', e);
				this.providerNames = [];
			}

			try {
				await this._fetchSession();
			} catch {
				this._clearSession();
			}
		} finally {
			this.loading = false;
		}
	}

	private async _fetchSession(): Promise<void> {
		const response = await callUnaryMethod(getTransport(), getCurrentUser, {});
		this.user = response.user ?? null;
		if (this.user) {
			await this.refreshPermissions();
		} else {
			this.permissions = [];
		}
	}

	async refreshPermissions(): Promise<void> {
		if (!this.user) {
			this.permissions = [];
			return;
		}
		const roleIds = this.user.roles ?? [];
		if (roleIds.length === 0) {
			this.permissions = [];
			return;
		}
		const results = await Promise.all(
			roleIds.map((roleId) =>
				callUnaryMethod(getTransport(), getRolePermissions, { roleId }).catch(
					() => ({ permissions: [] as Permission[] })
				)
			)
		);
		const merged: Permission[] = [];
		for (const r of results) merged.push(...r.permissions);
		this.permissions = merged;
	}

	can(resource: Resource, action: Action, objectId?: string): boolean {
		if (!this.enabled) return !ANONYMOUS_DENIED_RESOURCES.has(resource);
		if (!this.authenticated) return false;
		return evaluateAllowed(this.permissions, resource, action, objectId);
	}

	login(providerName: string, returnTo?: string | null): void {
		if (!providerName) {
			this.error = 'No OIDC provider selected';
			return;
		}
		// tell the backend where the IdP should send the callback — the page's
		// own origin is the only source that knows it regardless of proxies
		const params = new SvelteURLSearchParams({
			redirect_uri: `${window.location.origin}/auth/callback`
		});
		if (returnTo) {
			params.set('returnTo', returnTo);
		}
		window.location.href = `/auth/login/${encodeURIComponent(providerName)}?${params}`;
	}

	logout(): void {
		window.location.href = '/auth/logout';
	}

	handleUnauthenticated(): void {
		// Called by transport interceptor on unauth
		if (this.user === null) {
			return;
		}
		this._clearSession();
	}

	private _clearSession(): void {
		this.user = null;
		this.permissions = [];
	}
}

export function setAuthContext(authEnabled: boolean): AuthState {
	const state = new AuthState(authEnabled);
	setUnauthenticatedHandler(() => state.handleUnauthenticated());
	if (browser) {
		state.initialize();
	}
	return setContext(AUTH_KEY, state);
}

export function getAuthContext(): AuthState {
	return getContext<AuthState>(AUTH_KEY);
}
