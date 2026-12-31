// Shared parsing for protobuf-style ("3600s") and human ("1d 2h") duration
// strings. Used by DurationField for display and by form conditions that
// need to validate duration values.

const DURATION_UNITS: Record<string, number> = {
	y: 31536000,
	year: 31536000,
	years: 31536000,
	mo: 2592000,
	month: 2592000,
	months: 2592000,
	w: 604800,
	week: 604800,
	weeks: 604800,
	d: 86400,
	day: 86400,
	days: 86400,
	h: 3600,
	hr: 3600,
	hour: 3600,
	hours: 3600,
	m: 60,
	min: 60,
	minute: 60,
	minutes: 60,
	s: 1,
	sec: 1,
	second: 1,
	seconds: 1
};

// Parse duration string to total seconds
export function parseDurationToSeconds(
	duration: string | null | undefined
): number {
	if (!duration) return 0;
	const match = duration.match(/^(\d+(?:\.\d+)?)s$/);
	if (match) {
		return parseFloat(match[1]) || 0;
	}
	return parseComplexDuration(duration);
}

export function parseComplexDuration(text: string): number {
	let totalSeconds = 0;

	// Match patterns like "1y", "2mo", "3d", "4h", "30m", "45s"
	const matches = text.match(/(\d+(?:\.\d+)?)\s*([a-z]+)/gi);

	if (!matches || matches.length === 0) {
		const num = parseFloat(text);
		if (!isNaN(num)) {
			return num;
		}
		return 0;
	}

	matches.forEach((match) => {
		const [, numStr, unit] = match.match(/(\d+(?:\.\d+)?)\s*([a-z]+)/i) || [];
		if (numStr && unit) {
			const num = parseFloat(numStr);
			const unitLower = unit.toLowerCase();
			if (DURATION_UNITS[unitLower]) {
				totalSeconds += num * DURATION_UNITS[unitLower];
			}
		}
	});

	return totalSeconds;
}

// True when the value is a non-empty duration string that parses to a
// positive number of seconds. Rejects proto-style negative durations
// ("-5s") that the unit parser would otherwise read as positive.
export function isPositiveDuration(value: unknown): boolean {
	if (typeof value !== 'string') return false;
	const text = value.trim();
	if (!text || text === '0s' || text.startsWith('-')) return false;
	return parseDurationToSeconds(text) > 0;
}
