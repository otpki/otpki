<script lang="ts">
	import * as Button from "#lib/components/shadcn/ui/button";

	let { ref = $bindable(null), ...restProps }: Button.Props = $props();
</script>

<Button.Root bind:ref type="submit" {...restProps} />
