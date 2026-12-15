(function () {
	'use strict';

	var cfg = window.requirePhoneConfig;
	if (!cfg || !cfg.strings) { return; }
	var s = cfg.strings;

	function el(tag, attrs, text) {
		var node = document.createElement(tag);
		Object.keys(attrs || {}).forEach(function (k) { node.setAttribute(k, attrs[k]); });
		if (text) { node.textContent = text; }
		return node;
	}

	function init() {
		if (document.getElementById('requirephone-overlay')) { return; }

		var overlay = el('div', { id: 'requirephone-overlay', 'class': 'requirephone-overlay' });
		var dialog = el('div', {
			'class': 'requirephone-dialog', role: 'dialog', 'aria-modal': 'true',
			'aria-labelledby': 'requirephone-title', 'aria-describedby': 'requirephone-body'
		});
		var form = el('form', { novalidate: 'novalidate' });

		var title = el('h2', { id: 'requirephone-title', 'class': 'requirephone-title' }, s.title);
		var body = el('p', { id: 'requirephone-body', 'class': 'requirephone-body' }, s.body);
		var label = el('label', { 'for': 'requirephone-input', 'class': 'requirephone-label' }, s.label);
		var input = el('input', {
			id: 'requirephone-input', type: 'tel', name: 'phone', inputmode: 'tel',
			autocomplete: 'tel', placeholder: s.placeholder, 'class': 'requirephone-input',
			'aria-describedby': 'requirephone-hint requirephone-error'
		});
		var hint = el('p', { id: 'requirephone-hint', 'class': 'requirephone-hint' }, s.hint);
		var error = el('p', { id: 'requirephone-error', 'class': 'requirephone-error', role: 'alert' });
		var actions = el('div', { 'class': 'requirephone-actions' });
		var submit = el('button', { type: 'submit', 'class': 'requirephone-btn requirephone-btn-primary' }, s.save);
		var logout = el('a', { href: cfg.logoutUrl, 'class': 'requirephone-logout' }, s.logout);

		actions.appendChild(submit);
		actions.appendChild(logout);
		[title, body, label, input, hint, error, actions].forEach(function (n) { form.appendChild(n); });
		dialog.appendChild(form);
		overlay.appendChild(dialog);
		document.body.appendChild(overlay);
		document.documentElement.classList.add('requirephone-lock');
		input.focus();

		// Modal wajib: Esc diabaikan, Tab dikunci di dalam dialog
		document.addEventListener('keydown', function (e) {
			if (!document.getElementById('requirephone-overlay')) { return; }
			if (e.key === 'Escape') { e.preventDefault(); return; }
			if (e.key === 'Tab') {
				var f = dialog.querySelectorAll('input, button, a[href]');
				var first = f[0], last = f[f.length - 1];
				if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
				else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
			}
		}, true);

		form.addEventListener('submit', function (e) {
			e.preventDefault();
			error.textContent = '';
			var value = input.value.trim();
			if (value.replace(/\D/g, '').length < 8) {
				error.textContent = s.invalid;
				input.focus();
				return;
			}
			submit.disabled = true;
			submit.textContent = s.saving;

			var data = new URLSearchParams();
			data.set('phone', value);
			data.set('csrfToken', cfg.csrfToken);

			fetch(cfg.saveUrl, {
				method: 'POST',
				credentials: 'same-origin',
				headers: { 'X-Requested-With': 'XMLHttpRequest', 'X-Csrf-Token': cfg.csrfToken },
				body: data
			}).then(function (r) {
				return r.json().catch(function () { return { success: false, message: s.generic }; });
			}).then(function (res) {
				if (res && res.success) {
					error.textContent = '';
					hint.textContent = res.message;
					hint.classList.add('requirephone-ok');
					setTimeout(function () {
						overlay.remove();
						document.documentElement.classList.remove('requirephone-lock');
					}, 900);
				} else {
					error.textContent = (res && res.message) || s.generic;
					submit.disabled = false;
					submit.textContent = s.save;
					input.focus();
				}
			}).catch(function () {
				error.textContent = s.generic;
				submit.disabled = false;
				submit.textContent = s.save;
			});
		});
	}

	if (document.readyState === 'loading') {
		document.addEventListener('DOMContentLoaded', init);
	} else {
		init();
	}
})();
