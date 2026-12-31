/** Preserve automatic dirty masks unless a form explicitly opts into its complete transformed mask. */
export function formUpdateMask(
	automatic: string[],
	transformed: unknown,
	explicit = false,
	allowed: string[] = automatic
): { paths: string[] } {
	if (!explicit) return { paths: automatic };
	const paths = (transformed as { paths?: unknown } | undefined)?.paths;
	if (
		!Array.isArray(paths) ||
		!paths.length ||
		paths.some((p) => typeof p !== 'string' || !allowed.includes(p))
	)
		throw new Error('An explicit nonempty valid update mask is required');
	return { paths: [...new Set(paths)] };
}
