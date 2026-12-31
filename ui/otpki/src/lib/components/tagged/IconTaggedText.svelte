<script lang="ts">
	import { type IconProps } from '@lucide/svelte';
	import { type Component } from 'svelte';

	let { text, icon, iconProps }: Record<string, unknown> = $props();
	const Icon = icon as Component<IconProps, object, ''>;
	const iProps: IconProps = iconProps as IconProps;
</script>

<div class="flex items-center justify-between">
	{text}
	<Icon {...iProps} class="ml-2" />
</div>
