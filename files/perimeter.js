'use strict';
'require view';
'require fs';
'require poll';

return view.extend({
	render: function() {
		const panel = E('div');
		const text = value => document.createTextNode(String(value));
		const row = r => E('tr', {}, [r.At, r.State, r.Counts.Drops,
			r.Counts.NewPackets, r.Counts.UploadMiB].map(x => E('td', {}, [text(x)])));
		const update = () => fs.read('/var/run/perimeter-review/public/status.json').then(raw => {
			const s = JSON.parse(raw);
			const table = E('table', { 'class': 'table' }, [
				E('tr', {}, ['UTC', 'State', 'WAN denied (est.)', 'New-state packets', 'Upload MiB']
					.map(x => E('th', {}, [text(x)]))),
				row(s.Latest),
				...(s.Alerts || []).filter(r => r.At !== s.Latest.At).map(row)
			]);
			const age = Date.now() - Date.parse(s.Schema === 2 ? s.Heartbeat : s.Latest.At);
			const stale = !Number.isFinite(age) || age < -60000 || age > (s.Schema === 2 ? 40000 : 420000);
			const dns = { ok: 'Matches the approved baseline', unarmed: 'Awaiting approval',
				policy: 'DNS settings changed', upstream: 'Upstream resolvers changed',
				both: 'Settings and upstream resolvers changed', unavailable: 'Sensor unavailable' };
			panel.replaceChildren(
				E('p', {}, [text(stale ? 'Heartbeat missing. Check the service.' : 'Latest window and recent alerts')]),
				E('h3', {}, [text('DNS integrity · ' + (dns[s.DNS] || 'No sensor'))]),
				E('p', {}, [text(s.JournalOK === false ? 'Event storage unavailable' : '')]),
				E('p', {}, [text(s.DroppedEvents ? 'Older events overwritten: ' + s.DroppedEvents : '')]),
				...(s.Events || []).slice(-5).reverse().map(e =>
					E('div', {}, [text(e.At + ' · ' + e.Severity + ' · ' + dns[e.Kind])])),
				table, E('p', {}, [text('ChatGPT plan review: ' + s.Cloud)]),
				E('p', {}, [text(s.Review ? s.ReviewedAt + ' — ' + s.Review : '')])
			);
		}).catch(() => { panel.textContent = _('No perimeter readings available.'); });
		poll.add(update, 2);
		return E('div', {}, [
			E('h2', {}, _('Perimeter review')), panel,
			E('a', { href: 'https://chatgpt.com/settings/usage', target: '_blank',
				rel: 'noopener noreferrer' }, _('Manage ChatGPT usage'))
		]);
	},
	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
