<script lang="ts">
	import CloneableForm from '#lib/components/form/CloneableForm.svelte';
	import PublisherForm from '#lib/components/forms/PublisherForm.svelte';
	import { getPublisher } from '#proto/otpki/public/issuance/publisher/v1/publisher-PublisherService_connectquery';
</script>

<CloneableForm
	form={PublisherForm}
	getMethod={getPublisher}
	dataExtractor={(res) => res.publisher}
	entityName="publisher"
/>
