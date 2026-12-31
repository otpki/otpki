import * as _ from 'lodash-es';
import { getContext, setContext } from 'svelte';

import { browser } from '$app/env';

type Pref<T> = {
	default: T;
	choices: readonly T[];
};

const PREFS = {
	theme: {
		default: 'system',
		choices: ['light', 'dark', 'system']
	} as Pref<'light' | 'dark' | 'system'>
};

export type Preferences = {
	[K in keyof typeof PREFS]: (typeof PREFS)[K] extends Pref<infer T>
		? T
		: never;
};

const STORAGE_KEY = 'preferences';
const CTX = Symbol.for('otpki.preferences');

export class PreferencesState {
	#data = $state<Partial<Preferences>>({});

	constructor() {
		if (!browser) return;
		try {
			this.#data = JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}');
		} catch {
			/* noop */
		}
	}

	get<K extends keyof Preferences>(key: K): Preferences[K] {
		return (this.#data[key] ?? PREFS[key].default) as Preferences[K];
	}

	getLabel<K extends keyof Preferences>(key: K): string {
		return _.startCase(this.get(key));
	}

	set<K extends keyof Preferences>(key: K, value: Preferences[K]) {
		this.#data[key] = value;
		if (!browser) return;
		try {
			localStorage.setItem(STORAGE_KEY, JSON.stringify(this.#data));
		} catch {
			/* noop */
		}
	}

	default<K extends keyof Preferences>(key: K): Preferences[K] {
		return PREFS[key].default as Preferences[K];
	}

	choices<K extends keyof Preferences>(key: K): readonly Preferences[K][] {
		return PREFS[key].choices as readonly Preferences[K][];
	}
}

export function setPreferencesContext() {
	return setContext(CTX, new PreferencesState());
}

export function getPreferencesContext() {
	return getContext<PreferencesState>(CTX);
}
