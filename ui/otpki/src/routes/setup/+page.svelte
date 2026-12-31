<script lang="ts">
	import Wizard from '#lib/components/wizard/Wizard.svelte';
	import { setHeaderTitle } from '#lib/stores/header.svelte';
	import { newPkiWizard } from '#lib/wizard/new-pki';

	setHeaderTitle('PKI Setup Wizard');
</script>

<Wizard def={newPkiWizard} />
