import base from '../ui/otpki/eslint.config.js';

export default [
	// Generated protobuf output mirrors the app's gitignored src/lib/gen.
	{ ignores: ['**/gen/**'] },
	...base,
	{
		// Plugin frontends live outside the app's tsconfig project, so the
		// typed parser options the app uses for Svelte files can't resolve a
		// program here. The enabled rules are syntactic, so typed linting is
		// safe to drop for these files.
		files: ['**/*.svelte', '**/*.svelte.ts', '**/*.svelte.js'],
		languageOptions: {
			parserOptions: { projectService: false }
		}
	}
];
