<script lang="ts">
	import { cn } from '#lib/utils';

	/**
	 * Component to display a fixed set of data (enum) with a deterministic mapping of colors
	 * as Badges
	 */
	import CustomColorBadge from './CustomColorBadge.svelte';

	let { name, value }: Record<string, unknown> = $props();
	const styles: string[] = [
		'bg-slate-600 text-white hover:bg-slate-700',
		'bg-emerald-600 text-white hover:bg-emerald-700',
		'bg-amber-600 text-white hover:bg-amber-700',
		'bg-sky-600 text-white hover:bg-sky-700',
		'bg-purple-600 text-white hover:bg-purple-700',
		'bg-teal-600 text-white hover:bg-teal-700',
		'bg-indigo-600 text-white hover:bg-indigo-700',
		'bg-cyan-600 text-white hover:bg-cyan-700',
		'bg-fuchsia-600 text-white hover:bg-fuchsia-700'
	];

	const style = $derived(styles[(value as number) % styles.length]);
</script>

<CustomColorBadge class={cn(style, 'mx-auto block w-fit')}
	>{name}</CustomColorBadge
>
