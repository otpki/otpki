import type {
	RowDecoration,
	RowDecorator,
	RowStyle
} from '#lib/types/components/table.svelte';

const STYLE_COLORS: Record<RowStyle, string> = {
	// we already use these css vars elsewhere
	success: 'var(--success)',
	info: 'var(--info)',
	warning: 'var(--warning)',
	danger: 'var(--destructive)',
	neutral: 'var(--muted-foreground)'
};

export interface ResolvedRowDecoration {
	rowClass: string;
	rowStyle?: string;
	stickyCellClass?: string; // For sticky cell (first + last column on side scrolling) matching
	accentCellClass?: string; // Edge of first col/cell
	title?: string;
}

const clamp01 = (n: number) => Math.min(1, Math.max(0, n));

export function resolveRowDecoration<TData>(
	decorator: RowDecorator<TData> | undefined,
	row: TData
): ResolvedRowDecoration | undefined {
	const raw = decorator?.(row);
	if (!raw) return undefined;
	const deco: RowDecoration = typeof raw === 'string' ? { style: raw } : raw;

	const classes: string[] = [];
	const styles: string[] = [];
	const resolved: ResolvedRowDecoration = { rowClass: '', title: deco.title };

	if (deco.style) {
		// Get css by style choice
		const color = STYLE_COLORS[deco.style];

		// Intensity of row tint can only go so high
		const pct = Math.round(6 + 18 * clamp01(deco.intensity ?? 0.5));
		styles.push(
			`--row-tint: color-mix(in oklab, ${color} ${pct}%, var(--background))`
		);
		classes.push('bg-(--row-tint)');
		resolved.stickyCellClass = 'bg-(--row-tint)'; // First + last col/cells
		if (deco.accent ?? true) {
			styles.push(`--row-accent: ${color}`);
			resolved.accentCellClass = 'shadow-[inset_3px_0_0_0_var(--row-accent)]';
		}
		if (deco.pulse) {
			// Cool (and subtle) pulse anim
			classes.push('animate-row-attention');
		}
	}
	if (deco.dim) {
		// just drop opacity to 55 on dimmed rows
		classes.push('opacity-55');
	}
	if (deco.class) {
		// class overrides
		classes.push(deco.class);
	}

	resolved.rowClass = classes.join(' ');
	if (styles.length > 0) {
		resolved.rowStyle = styles.join('; ');
	}
	return resolved;
}

// For stepped tone mapping, ex: 0 roentgens = green, 3.6 roentgens = yellow (not great, not terrible), ... red
export function toneByThreshold(
	value: number,
	stops: Array<[max: number, style: RowStyle]>
): RowStyle | undefined {
	for (const [max, style] of stops) {
		if (value <= max) return style;
	}
	return undefined;
}

// Tint strength grows as the ratio approaches critical. best = 1, critical = 0
export function urgencyDecoration(ratio: number): RowDecoration | undefined {
	const r = clamp01(ratio);
	if (r >= 2 / 3) return undefined;
	return {
		style: r < 1 / 3 ? 'danger' : 'warning',
		intensity: 1 - r
	};
}

// Handles competing decorations - first decorator wins, order sets priority
export function composeDecorators<TData>(
	...decorators: Array<RowDecorator<TData> | undefined>
): RowDecorator<TData> {
	return (row) => {
		for (const decorator of decorators) {
			const result = decorator?.(row);
			if (result) return result;
		}
		return undefined;
	};
}
