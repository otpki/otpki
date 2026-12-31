(function () {
	try {
		const p = JSON.parse(localStorage.getItem('preferences') || '{}');
		const dark =
			p.theme === 'dark' ||
			(p.theme !== 'light' &&
				window.matchMedia('(prefers-color-scheme: dark)').matches);
		document.documentElement.classList.toggle('dark', dark);
		document.documentElement.style.colorScheme = dark ? 'dark' : 'light';
	} catch {
		/* default theme */
	}
})();
