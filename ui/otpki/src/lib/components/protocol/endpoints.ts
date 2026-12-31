export interface ProtocolEndpoint {
	/** Short label describing the operation (e.g. "Directory", "Simple Enroll"). */
	label?: string;
	/** HTTP methods the endpoint accepts. */
	methods?: string[];
	/**
	 * Path served by the backend. `{alias}` is replaced with the
	 * configuration name; any other `{param}` is rendered as a placeholder.
	 */
	path: string;
	/** Optional helper text shown under the path. */
	description?: string;
	/** Secondary endpoints are hidden behind a "show all" expander. */
	secondary?: boolean;
}
