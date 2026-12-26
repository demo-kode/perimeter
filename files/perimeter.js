'use strict';
'require view';
'require fs';
'require poll';

/* Keep the view independent of the active LuCI theme. */
const styles = `
.pr-view{--ink:#edf0f4;--muted:#afb8c3;--line:#353a42;--ok:#80d7b4;--warn:#f2bf77;--bad:#ff9897;--info:#99c9ff;color:var(--ink);background:#131519;padding:16px;font:14px/1.45 system-ui,sans-serif;font-variant-numeric:tabular-nums;border-radius:8px;overflow-wrap:anywhere;color-scheme:dark}
.pr-view *{box-sizing:border-box;min-width:0}
.pr-view .pr-top,.pr-view .pr-between{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:4px 12px}
.pr-view .pr-top{margin-bottom:12px}
.pr-view .pr-title{font-size:21px;letter-spacing:-.5px;font-weight:600}
.pr-view .pr-heading,.pr-view .pr-headline{font-size:16px;font-weight:600;letter-spacing:-.2px}
.pr-view .pr-small,.pr-view .pr-unit,.pr-view .pr-count{font-size:13px;color:var(--muted);font-weight:400}
.pr-view .pr-ok{--tone:var(--ok)}
.pr-view .pr-warn{--tone:var(--warn)}
.pr-view .pr-bad{--tone:var(--bad)}
.pr-view .pr-info{--tone:var(--info)}
.pr-view .pr-status,.pr-view .pr-label{font-size:13px;color:var(--tone)}
.pr-view .pr-top .pr-status:before{display:inline-block;content:"";width:8px;height:8px;background:currentColor;border-radius:50%;margin-right:8px}
.pr-view .pr-block{background:#1d2026;border:1px solid var(--line);border-radius:8px}
.pr-view .pr-pad{padding:16px}
.pr-view .pr-hero{padding:12px 16px;color:var(--muted)}
.pr-view .pr-headline{color:var(--ink);display:inline;margin-right:8px}
.pr-view .pr-hero .pr-label{display:inline;margin-right:12px}
.pr-view .pr-flag{color:var(--tone)}
.pr-view .pr-extra{padding:8px 16px;border-top:1px solid var(--line)}
.pr-view .pr-strip{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;padding:0 12px 12px}
.pr-view .pr-card{padding:12px;background:var(--surface);border:1px solid var(--edge);border-radius:6px}
.pr-view .pr-dns{--surface:#19312e;--edge:#31534a;--value:#a1e7ce}
.pr-view .pr-traffic{--surface:#1b2c42;--edge:#354d6c;--value:#b3d7ff}
.pr-view .pr-history{--surface:#2c263e;--edge:#4e4267;--value:#d8c5ff}
.pr-view .pr-card.pr-warn{--surface:#392d1e;--edge:#70532e;--value:var(--warn)}
.pr-view .pr-card.pr-bad{--surface:#3c242b;--edge:#78424b;--value:var(--bad)}
.pr-view .pr-card .pr-small{color:#c4cbd5;font-size:12px;font-weight:500}
.pr-view .pr-card .pr-status{color:var(--value);font-size:16px;font-weight:600;line-height:1.3;margin-top:4px}
.pr-view .pr-manual{display:block;width:100%;margin:8px 0 0;padding:8px;font:14px/1.5 ui-monospace,monospace;color:var(--ink);background:#131519;border:1px solid #596578;border-radius:4px;resize:vertical}
.pr-view .pr-manual:focus{outline:2px solid var(--info);outline-offset:2px}
.pr-view .pr-layout{display:grid;grid-template-columns:minmax(0,2fr) minmax(276px,1fr);gap:12px;margin:12px 0;align-items:start}
.pr-view .pr-values{margin:12px 0 4px}
.pr-view .pr-value{display:grid;grid-template-columns:140px minmax(0,1fr);align-items:center;gap:12px;border-top:1px solid var(--line);padding:12px 0}
.pr-view .pr-chart{display:flex;height:76px;gap:4px;align-items:end;border-bottom:1px solid var(--line)}
.pr-view .pr-rank{display:grid;grid-template-columns:minmax(0,1fr) 80px 76px 84px;gap:4px 8px;align-items:center;padding:8px 0 4px;font-size:13px;border-top:1px solid var(--line)}
.pr-view .pr-rank.pr-small{margin-top:12px}
.pr-view .pr-rank>:nth-child(4){text-align:right}
.pr-view .pr-ip{font:13px/1.5 ui-monospace,monospace}
.pr-view .pr-meter{grid-column:1/-1;background:#b09ae7;height:3px;min-width:2px}
.pr-view .pr-qty{font-weight:600}
.pr-view .pr-bar{position:relative;display:flex;align-items:end;flex:1;height:100%;min-width:0}
.pr-view .pr-fill{width:100%;background:var(--series);border-radius:4px 4px 0 0;opacity:.78}
.pr-view .pr-bar:last-child .pr-fill,.pr-view .pr-bar:hover .pr-fill,.pr-view .pr-bar:focus .pr-fill{opacity:1}
.pr-view .pr-bar:focus-visible{outline:2px solid var(--ink);outline-offset:2px}
.pr-view .pr-bar:after{display:none;position:absolute;content:attr(aria-label);background:#eef1f5;color:#16191f;border-radius:5px;bottom:100%;right:0;padding:5px 8px;max-width:160px;width:max-content;white-space:normal;font-size:12px;z-index:2}
.pr-view .pr-bar:nth-child(-n+6):after{left:0;right:auto}
.pr-view .pr-bar:hover:after,.pr-view .pr-bar:focus:after{display:block}
.pr-view .pr-missing{width:100%;height:7px;border-bottom:3px dashed #76808f}
.pr-view .pr-scale{margin-left:152px}
.pr-view .pr-unit{font-size:13px;font-weight:500;letter-spacing:0;color:var(--muted)}
.pr-view .pr-number{font-size:clamp(23px,2.3vw,30px);font-weight:650;letter-spacing:-.8px;font-variant-numeric:tabular-nums}
.pr-view .pr-divider{border-top:1px solid var(--line);margin-top:16px;padding-top:16px}
.pr-view .pr-event{border-left:3px solid var(--tone);padding:0 0 0 12px;margin-top:16px;font-size:14px;font-weight:500}
.pr-view .pr-event .pr-small{font-weight:400;margin-top:2px}
.pr-view .pr-actions{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:10px 0}
.pr-view .pr-action{font:600 13px/1.4 system-ui,sans-serif;box-shadow:none;text-shadow:none;letter-spacing:normal;text-transform:none;padding:6px 10px;min-height:32px;height:auto;margin:0;color:var(--ink);background:#262b32;border:1px solid #525d69;border-radius:7px;cursor:pointer}
.pr-view .pr-action:hover{color:#fff;background:#3b454f}
.pr-view .pr-action:focus-visible{outline:2px solid var(--info);outline-offset:2px}
.pr-view .pr-reviewed{--tone:#97a7b5;color:var(--muted)}

.pr-view .pr-copy{margin-top:8px;font-size:14px;white-space:pre-line}
.pr-view .pr-details{padding:0 16px}
.pr-view summary{display:list-item;cursor:pointer;padding:15px 0;font-weight:600;color:var(--ink)}
.pr-view summary:focus-visible{outline:2px solid var(--info)}
.pr-view .pr-data{font:13px/1.65 ui-monospace,monospace;white-space:pre-wrap;padding-bottom:16px}
.pr-view a{font-size:13px;color:var(--info);text-decoration:underline}
@media(max-width:960px){.pr-view .pr-layout{grid-template-columns:minmax(0,1fr)}}
@media(max-width:680px){.pr-view .pr-strip{grid-template-columns:1fr;padding:0 12px 12px}.pr-view .pr-card{padding:8px 12px;display:grid;grid-template-columns:96px 1fr;gap:8px;align-items:center}.pr-view .pr-card .pr-status{margin:0;font-size:15px}.pr-view{padding:8px}.pr-view .pr-pad,.pr-view .pr-extra{padding:12px}.pr-view .pr-rank{grid-template-columns:minmax(0,1fr) minmax(0,1fr) minmax(0,1fr)}.pr-view .pr-rank>:first-child{grid-column:1/-1}.pr-view .pr-rank.pr-small>:first-child{grid-column:1/-1}.pr-view .pr-action{min-height:44px}.pr-view .pr-bar:after{max-width:100px}.pr-view .pr-metric{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:4px}.pr-view .pr-value{grid-template-columns:1fr;gap:4px}.pr-view .pr-number{font-size:20px}.pr-view .pr-chart{height:46px}.pr-view .pr-scale{margin-left:0}.pr-view .pr-details{padding:0 16px}}
`;

const text = value => document.createTextNode(String(value));
const box = (cls, ...children) => E('div', { 'class': cls }, children);
const label = (cls, value) => box(cls, text(value));
const small = value => label('pr-small', value);
const heading = value => E('div', { 'class': 'pr-heading', role: 'heading', 'aria-level': '3' }, [text(value)]);
const statusLine = (tone, value) => label('pr-status pr-' + tone, value);
const localTime = at => Number.isFinite(Date.parse(at))
	? new Date(at).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' })
	: 'Time unknown';

const dnsStates = new Map([
	['ok', ['ok', 'Matches the approved baseline']],
	['policy', ['bad', 'DNS settings changed']],
	['upstream', ['bad', 'Upstream resolvers changed']],
	['both', ['bad', 'DNS settings and upstream resolvers changed']],
	['unarmed', ['warn', 'Awaiting approval']],
	['unavailable', ['warn', 'DNS sensor unavailable']]
]);
const trafficStates = new Map([
	['normal', ['ok', 'Within usual range']],
	['learning', ['info', 'Learning usual activity']],
	['local (learning)', ['warn', 'High traffic while learning']],
	['local', ['warn', 'Unusual traffic']],
	['sustained outbound spike', ['warn', 'Sustained outbound spike']],
	['waiting for counters', ['info', 'Waiting for counters']],
	['resynchronizing', ['info', 'Resynchronizing counters']],
	['telemetry unavailable', ['warn', 'Traffic data unavailable']]
]);
const dnsState = kind => dnsStates.get(kind) || ['warn', 'DNS status unknown'];
const trafficState = state => trafficStates.get(state) || ['warn', 'Traffic status unknown'];
const isWindow = state => ['normal', 'learning', 'local', 'local (learning)', 'sustained outbound spike'].includes(state);

// Earlier collectors emitted packet-only alerts. Keep the raw rows and review IDs.
function readingState(r) {
	if (r.State === 'local (learning)' && validCounts(r) &&
		r.Counts.NewPackets >= 200 && r.Counts.UploadMiB < 100 && r.Counts.Drops < 500)
		return 'learning';
	return r.State;
}

function trafficReading(r) {
	const state = readingState(r);
	if (state !== 'local (learning)' || !validCounts(r)) return trafficState(state);
	const { UploadMiB, Drops } = r.Counts;
	const upload = UploadMiB >= 100;
	const blocked = Drops >= 500;
	if (!upload && !blocked)
		return ['warn', 'High traffic while learning', 'A fixed threshold was crossed. Check the traffic chart for unexpected transfers or blocked packets.'];

	const advice = [];
	if (upload)
		advice.push(UploadMiB.toLocaleString() + ' MiB uploaded in 5 minutes (learning limit 100 MiB). Check for backups or file syncs. Investigate any unexpected transfer.');
	if (blocked)
		advice.push('An estimated ' + Drops.toLocaleString() + ' inbound packets were blocked in 5 minutes (learning limit 500). If this continues, check firewall logs and port forwards.');
	const title = upload && blocked ? 'High upload and blocked inbound traffic' :
		upload ? 'High upload while learning' : 'Burst of blocked inbound packets';
	return ['warn', title, advice.join(' ')];
}

// Match only published resolver endpoints (sources in README). Never use
// reverse DNS, query a suspect server, or copy its address into the report.
const providers = new Map();
for (const [name, addresses] of [
	['Cloudflare', ['1.1.1.1', '1.0.0.1', '2606:4700:4700::1111', '2606:4700:4700::1001',
		'1.1.1.2', '1.0.0.2', '2606:4700:4700::1112', '2606:4700:4700::1002',
		'1.1.1.3', '1.0.0.3', '2606:4700:4700::1113', '2606:4700:4700::1003']],
	['Google', ['8.8.8.8', '8.8.4.4', '2001:4860:4860::8888', '2001:4860:4860::8844']],
	['Quad9', ['9.9.9.9', '149.112.112.112', '2620:fe::fe', '2620:fe::9']]
]) for (const address of addresses) providers.set(address, name);

async function resolverCheck() {
	const unknown = 'Unverified DNS · Check the current upstream list with your ISP or network administrator.';
	try {
		const raw = await fs.read('/tmp/resolv.conf.d/resolv.conf.auto');
		if (!raw || raw.length > 16384) return unknown;
		const names = new Set();
		for (const line of raw.split('\n')) {
			const entry = line.trim();
			if (!entry || /^[#;]/.test(entry)) continue;
			const match = /^nameserver[ \t]+([^\s]+)(?:[ \t]+[#;].*)?$/.exec(entry);
			if (!match) return unknown;
			let address = match[1];
			// Use URL only to canonicalize literal IPv6. Never accept its
			// permissive IPv4 parsing, a hostname, credentials or a port.
			if (address.includes(':') && /^[0-9a-f:]+$/i.test(address))
				address = new URL('https://[' + address + ']/').hostname.slice(1, -1);
			const name = providers.get(address);
			if (!name) return unknown;
			names.add(name);
		}
		return names.size ? 'Known public DNS · Current upstream addresses match ' +
			Array.from(names).join(', ') + '. This does not authorize the change.' : unknown;
	} catch (_) {
		return unknown;
	}
}

function loginActivity(w) {
	if (w.Logs !== 1 || w.Pressure !== 0 || w.ClockJump !== 0) return null;
	const counts = w.Recent || w;
	const n = w.Recent ? counts.Samples : 1;
	if (!Number.isInteger(n) || n < 1 || n > 5) return null;
	const values = [counts.SSHOK, counts.SSHFailed, counts.WebOK, counts.WebFailed];
	if (!values.every(v => Number.isInteger(v) && v >= 0) ||
		values.reduce((a, b) => a + b, 0) > 128 * n) return null;
	return { ...counts, span: n === 1 ? 'Last sample' : 'Last ' + n + ' consecutive samples' };
}

function watchIssues(w, add, missingSample) {
	if (!w) {
		add('warn', 'Router checks unavailable', 'Check the watcher or package version. Firewall, login and resource readings are unknown.');
		return;
	}
	const changes = [];
	for (const [name, value] of [['Firewall policy', w.Policy], ['Port forwarding or UPnP', w.Forwards]]) {
		if (value === 1) changes.push(name + ' changed');
		if (value === 2) changes.push(name + ' reverted');
	}
	if (changes.length)
		add('warn', changes.join(' · '), 'Compare settings with intended WAN access and zone isolation. The first observation is not approval.');
	if (w.Pressure === 1)
		add('warn', 'Router under pressure', 'Optional checks paused after a slow pass or resource pressure. Check diagnostics.');
	const login = loginActivity(w);
	if (login && (login.SSHFailed || login.WebFailed))
		add('warn', 'Router login activity', login.span + ' · SSH and LuCI combined · ' +
			(login.SSHOK + login.WebOK) + ' accepted · ' + (login.SSHFailed + login.WebFailed) + ' failed. Verify unexpected activity in the router log.');
	const gaps = [];
	if (w.ClockJump !== 0) gaps.push(w.ClockJump === 1 ? 'clock changed' : 'clock unverified');
	if (w.Devices !== 1) gaps.push('interfaces');
	if (w.Counters !== true) gaps.push('counter window');
	if (w.Pressure !== 1) {
		if (w.FW4 !== 1) gaps.push(w.FW4 === -1 ? 'fw4 observed, management and isolation unverified' : 'fw4 or management and isolation rules missing, changed or unreadable (WAN denial unverified)');
		if (w.Aggregate !== 1) gaps.push('WAN/LAN traffic rules unverified');
		if (w.Inbound !== 1) gaps.push(w.Inbound === -1 ? 'inbound observer rotating or unreadable' : 'inbound family or counter rules incomplete');
		if (missingSample) gaps.push('inbound sample');
		if (!login) gaps.push(w.Logs === 0 ? 'login log gap or startup' : 'login log unavailable');
		if (w.Offload !== 0) gaps.push(w.Offload === 1 ? 'offload may bypass counters' : 'offload unknown');
		if (![w.Policy, w.Forwards, w.Redirects, w.UPnP].every(v => Number.isInteger(v) && v >= 0)) gaps.push('settings');
	}
	if (![w.RAMKiB, w.OverlayKiB, w.CPU, w.DurationMS].every(v => Number.isInteger(v) && v >= 0)) gaps.push('resources');
	if (gaps.length) add('warn', 'Limited monitoring', 'Check diagnostics · ' + gaps.join(' · '));
}

function watchDetails(w) {
	if (!w) return ['Router checks unavailable'];
	const login = loginActivity(w);
	const number = v => Number.isInteger(v) && v >= 0 ? v : '?';
	const state = (v, names) => names[v] || 'unknown';
	const compare = v => state(v, ['matches', 'changed', 'reverted']);
	const evidence = v => state(v, ['unverified', 'observed']);
	return [
		'Available KiB · RAM ' + number(w.RAMKiB) + ' · overlay ' + number(w.OverlayKiB) +
			' · CPU ' + number(w.CPU) + '% · watcher ' + number(w.DurationMS) + ' ms',
		'First reading since watcher start (RAM only, unapproved) · policy ' + compare(w.Policy) + ' · forwarding ' + compare(w.Forwards),
		'Configured redirects ' + number(w.Redirects) + ' · UPnP ' + state(w.UPnP, ['absent', 'disabled', 'enabled']) + ' · exposure untested',
		'Devices ' + evidence(w.Devices) + ' · fw4 and guards ' + evidence(w.FW4) + ' · traffic rules ' + evidence(w.Aggregate) + ' · inbound rules ' + evidence(w.Inbound),
		'Offload setting ' + state(w.Offload, ['off', 'on']) + ' · earlier drops and accelerated flows can be missed',
		login ? 'Login log sampled · ' + login.span + ' · accepted / failed · SSH ' +
			login.SSHOK + ' / ' + login.SSHFailed + ' · LuCI ' + login.WebOK + ' / ' + login.WebFailed :
			'Login log ' + (w.Logs === 0 ? 'gap or startup. Rotation or high volume can hide the previous boundary. Counts restart after a continuous sample.' : 'unavailable or paused. Counts unknown.')
	];
}

function summary(s, stale, late, reviewed, assessment, missingSample) {
	const state = readingState(s.Latest);
	const [dnsTone, dns] = dnsState(s.DNS);
	const [trafficTone, traffic, advice] = trafficReading(s.Latest);
	const issues = [];
	const add = (tone, title, advice) => issues.push({ tone, title, advice });

	if (stale)
		add('warn', 'Router report is out of date', 'Heartbeat missing or clocks differ. Check Perimeter and the clocks on this device and the router. All readings below are from the last report.');
	if (dnsTone === 'bad')
		add('bad', dns, (assessment ? assessment + ' ' : '') +
			(s.DNS === 'upstream' ? 'Confirm who changed the servers before approving.' :
				'Check DNS forwarding and DHCP settings separately before approving.'));
	const lost = s.DNS === 'unarmed' && (s.Events || []).some(e => e.Kind === 'unarmed' && e.Severity === 'critical');
	if (s.DNS === 'unarmed') {
		add(lost ? 'bad' : 'warn', lost ? 'DNS baseline is missing' : 'DNS needs a baseline',
			'Verify the router’s DNS settings and active servers before approving a baseline.');
	}
	if (late)
		add('warn', 'Traffic readings are out of date', 'Check the collector and router clock. The last traffic reading is shown below.');
	if (state === 'sustained outbound spike')
		add('warn', 'Outbound activity stayed high for 10 minutes', 'Uploads and new outbound packets were both elevated in two consecutive windows. Check for a backup or file sync, then check which devices are sending data.');
	else if (state === 'local (learning)') {
		if (!reviewed && trafficTone === 'warn') add('warn', traffic, advice);
	}
	else if (state === 'local')
		add('warn', traffic, 'At least one count rose well above its usual level for this hour. Check for large transfers or a burst of blocked traffic.');
	else if (trafficTone === 'warn')
		add('warn', traffic, 'Check the collector and the monitored network interfaces. No complete traffic totals are available.');
	if (s.DNS !== 'unarmed' && dnsTone === 'warn')
		add('warn', dns, 'Check the DNS watcher. Perimeter cannot verify the router’s DNS settings.');
	if (s.JournalOK === false)
		add('warn', 'Event storage unavailable', 'Check available space on the router. Recent DNS events may be lost on restart.');
	else if (s.Schema === 2 && s.JournalOK !== true)
		add('warn', 'Event storage status unknown', 'Check the Perimeter service before relying on the event history.');
	watchIssues(s.Watch, add, missingSample);
	if (!issues.length) {
		if (state === 'local (learning)' && reviewed)
			add('info', 'Latest traffic warning reviewed',
				'New warnings appear separately.');
		else if (state === 'learning')
			add('info', 'Learning your network’s routine', 'Watching for large uploads and inbound bursts.');
		else if (!isWindow(state))
			add('info', 'Waiting for a full traffic reading', 'Perimeter needs two counter samples about five minutes apart. Check the collector if this continues.');
		else
			add('ok', 'No unusual activity in the last 5 minutes', '');
	}

	const [first, ...others] = issues;
	const tone = first.tone;
	const field = (kind, name, color, value) => {
		const severity = stale && color !== 'bad' ? 'warn' : color;
		return box('pr-card pr-' + kind + ' pr-' + severity, small(name),
			statusLine(severity, stale ? 'Out of date · ' + value : value));
	};
	return box('pr-block',
		box('pr-hero pr-pad pr-' + tone,
			box('', label('pr-label', { bad: 'Check DNS now', warn: 'Needs attention', ok: 'On track', info: 'Calibrating' }[tone]),
				E('div', { 'class': 'pr-headline', role: 'heading', 'aria-level': '2' }, [text(first.title)]),
				text(first.advice))),
		...others.map(item => box('pr-extra pr-' + item.tone,
			E('strong', { 'class': 'pr-flag' }, [text((stale ? 'Last report · ' : '') + item.title + '. ')]), text(item.advice))),
		box('pr-strip',
			field('dns', 'DNS settings', lost ? 'bad' : dnsTone, lost ? 'Baseline missing' : dns),
			field('traffic', 'Traffic', late ? 'warn' : trafficTone, late && !stale ? 'Out of date' : traffic),
			field('history', 'Event history', s.JournalOK === true ? 'ok' : 'warn',
				s.JournalOK === true ? 'Recording' : s.JournalOK === false ? 'Storage unavailable' : 'Unknown')));
}

const step = 300000;
const clock = at => new Date(at).toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' });
const validCounts = r => r && r.Counts && ['Drops', 'NewPackets', 'UploadMiB'].every(k =>
	Number.isInteger(r.Counts[k]) && r.Counts[k] >= 0);

// Plot only complete five-minute windows. Never connect across collection gaps.
function charts(history, latest) {
	const end = Date.parse(latest.At);
	const slots = Array(12).fill(null);
	for (const row of [...history, latest]) {
		if (!validCounts(row) || !isWindow(row.State)) continue;
		const offset = (end - Date.parse(row.At)) / step;
		const i = 11 - Math.round(offset);
		if (!(offset >= 0 && offset < 12)) continue;
		const index = Math.max(0, i);
		const target = end - (11 - index) * step;
		if (!slots[index] || Math.abs(Date.parse(row.At) - target) <= Math.abs(Date.parse(slots[index].At) - target))
			slots[index] = row;
	}
	const series = (key, title, unit, color) => {
		const peak = Math.max(0, ...slots.map(row => row ? row.Counts[key] : 0));
		const bars = slots.map((row, i) => {
			const n = row && row.Counts[key];
			const tip = clock(row ? Date.parse(row.At) : end - (11 - i) * step) +
				' · ' + (row ? n.toLocaleString() + ' ' + unit : 'No sample');
			const bar = row ? E('div', { 'class': 'pr-fill', style: 'height:' + (100 * n / (peak || 1)) + '%;min-height:' + (n ? 2 : 0) + 'px' }) : box('pr-missing');
			const point = E('div', { 'class': 'pr-bar', role: 'img', 'aria-label': tip, tabindex: i === 11 ? '0' : '-1' }, [bar]);
			point.onkeydown = ev => {
				if (ev.key !== 'ArrowLeft' && ev.key !== 'ArrowRight') return;
				ev.preventDefault();
				const next = bars[i + (ev.key === 'ArrowLeft' ? -1 : 1)];
				if (next) next.focus();
			};
			return point;
		});
		return box('pr-value', box('pr-metric', label('', title),
			box('pr-number', text(latest.Counts[key].toLocaleString()), E('span', { 'class': 'pr-unit' }, [text(' ' + unit)])), small('Peak ' + peak.toLocaleString() + ' ' + unit)),
			E('div', { 'class': 'pr-chart', style: '--series:' + color, role: 'group', 'aria-label': title }, bars));
	};
	return box('pr-values',
		series('UploadMiB', 'Uploaded', 'MiB', '#62ccba'),
		series('NewPackets', 'New outbound', 'packets', '#74aef3'),
		series('Drops', 'Blocked inbound', 'packets', '#b09ae7'),
		box('pr-between pr-scale', small(clock(end - 11 * step)), small('Window end time'), small(clock(end))),
		label('pr-copy pr-small', '5 minutes per bar · Hover or use ← → for totals.' +
			(slots.includes(null) ? ' Dashes mean no sample.' : '')));
}

function validSource(ip) {
	if (/^[0-9a-fA-F:.]{2,45}$/.test(ip) && ip.includes(':')) {
		try { return new URL('http://[' + ip + ']/').hostname.startsWith('['); }
		catch (_) { return false; }
	}
	const parts = ip.split('.');
	return parts.length === 4 && parts.every(n => /^(0|[1-9]\d{0,2})$/.test(n) && +n <= 255);
}

async function inboundSample(s, stale) {
	if (stale) return { message: 'Router report is stale. Breakdown paused.' };
	let raw;
	try { raw = await fs.read('/tmp/perimeter-inbound/current'); }
	catch (err) {
		return { message: /denied|access|permission/i.test(String(err && err.name) + ' ' + String(err))
			? 'Access denied. Only router administrators can see this sample.'
			: 'No sample available. The observer may be starting or unsupported.' };
	}
	if (!raw) return { message: 'Waiting for the first one-minute sample.' };
	const invalid = { message: 'Unreadable sample. No source estimates shown.' };
	if (typeof raw !== 'string' || raw.length > 1024) return invalid;
	const [header, ...lines] = raw.replace(/\n$/, '').split('\n');
	const match = /^1 ([\w-]{1,96}) (\d{10}) (\d{10}) (limited|invalid|mismatch|ok (\d{1,3}) (\d{1,12}))$/.exec(header);
	if (!match) return invalid;
	const [, stream, start, end, state, count, total] = match;
	const lag = Date.parse(s.Heartbeat) / 1000 - end;
	if (stream !== s.StreamID || state === 'mismatch' || end - start < 59 || end - start > 75 || !Number.isFinite(lag) || lag < -40)
		return { message: 'Sample does not match this monitoring session.' };
	if (lag > 120) return { message: 'Sample is stale. Waiting for the next observation.' };
	if (state === 'limited') return { message: 'Incomplete sample. A tracking limit or counter mismatch prevents ranking.' };
	if (state === 'invalid' || +count > 508 || lines.length !== Math.min(+count, 8)) return invalid;
	const rows = [], seen = new Set();
	let sum = 0, last = 1000000000;
	for (const line of lines) {
		const fields = /^([\da-fA-F:.]+) (0|[1-9]\d{0,2}) (-|0|[1-9]\d{0,4}) ([1-9]\d{0,9})$/.exec(line);
		if (!fields) return invalid;
		const [, ip, proto, port, n] = fields;
		const key = ip + ' ' + proto + ' ' + port;
		if (!validSource(ip) || seen.has(key) || +proto > 255 || +port > 65535 ||
			([6, 17].includes(+proto) !== (port !== '-')) || +n > last) return invalid;
		seen.add(key);
		last = +n;
		sum += last;
		rows.push({ ip, protocol: ({ 6:'TCP', 17:'UDP', 1:'ICMP', 58:'ICMPv6' })[proto] || 'IP ' + proto, port, n: last });
	}
	const omitted = +count - rows.length;
	if (+total < sum + omitted || +total > sum + omitted * last) return invalid;
	return { start: start * 1000, end: end * 1000, count: +count, total: +total, rows };
}

function sampleCopy(rows) {
	const button = E('button', { type: 'button', 'class': 'pr-action pr-copy-ips',
		title: 'Copy unique source addresses shown in this sample' }, [text('Copy IPs')]);
	const feedback = E('div', { role: 'status', 'aria-live': 'polite', 'class': 'pr-small' });
	const fallback = box('');
	let active = true, attempt = 0;
	function reset() {
		if (fallback.firstChild) fallback.firstChild.value = '';
		fallback.replaceChildren();
		feedback.replaceChildren();
	}
	button.onclick = async () => {
		if (!active) return;
		const request = ++attempt;
		reset();
		const addresses = new Map();
		for (const { ip } of rows) {
			const key = ip.includes(':') ? new URL('http://[' + ip + ']/').hostname : ip;
			if (!addresses.has(key)) addresses.set(key, ip);
		}
		const payload = Array.from(addresses.values()).join('\n');
		try {
			await window.navigator.clipboard.writeText(payload);
			if (active && request === attempt)
				feedback.replaceChildren(text('Copied ' + addresses.size + (addresses.size === 1 ? ' IP.' : ' IPs.')));
		} catch (_) {
			if (!active || request !== attempt) return;
			const area = E('textarea', { 'class': 'pr-manual', readonly: 'readonly', rows: Math.max(2, addresses.size),
				'aria-label': 'Source IPs shown in this sample', autocomplete: 'off', spellcheck: 'false' });
			area.value = payload;
			feedback.replaceChildren(text('Clipboard unavailable. Select and copy these IPs manually.'));
			fallback.replaceChildren(area);
			if (document.activeElement === button) {
				area.focus();
				area.select();
			}
		}
	};
	return { button, feedback, fallback, dispose() {
		active = false;
		reset();
	} };
}

function inboundPanel(sample, copy) {
	const { rows, message, count, total } = sample;
	const title = box('pr-between', box('pr-between', heading('Blocked inbound · sample'), ...(copy ? [copy.button] : [])),
		small(message ? 'Local only' : clock(sample.start) + ' – ' + clock(sample.end) + ' · local time'));
	if (message) return box('pr-divider', title, label('pr-copy pr-small', message));
	const caption = count ? total.toLocaleString() + ' estimated blocks · ' + rows.length + ' of ' + count + ' combinations'
		: 'No blocks estimated in this sample.';
	return box('pr-divider', title, ...(copy ? [copy.feedback, copy.fallback] : []), label('pr-copy', caption),
		...(count ? [box('pr-rank pr-small', small('Observed source'), small('Protocol'), small('Dest. port'), small('Packets')),
			...rows.map(r => box('pr-rank', label('pr-ip', r.ip), label('', r.protocol), label('', r.port === '-' ? '—' : r.port),
				label('pr-qty', r.n.toLocaleString()), E('div', { 'class': 'pr-meter', style: 'width:' + (100 * r.n / rows[0].n) + '%' })))] : []),
		label('pr-small pr-copy', 'New and invalid WAN packets only. This minute cannot explain earlier five-minute totals. IPs may be spoofed.'));
}

function trafficPanel(s, stale, breakdown) {
	const r = s.Latest;
	const active = isWindow(r.State);
	const history = (s.History || []).filter(row => validCounts(row) && isWindow(row.State) && Number.isFinite(Date.parse(row.At)));
	const latest = active && Number.isFinite(Date.parse(r.At)) ? r : history[history.length - 1];
	return box('pr-block pr-pad',
		box('pr-between', heading('Network traffic'), small(latest ? (!active || stale ? 'Last recorded' : 'Last hour') + ' · ended ' + localTime(latest.At) : 'No complete window')),
		...(latest ? [
			charts(history, latest),
			small('Blocked inbound estimates firewall drops and rejects. New outbound packets can include retries.')
		] : [label('pr-copy', trafficState(r.State)[1])]), breakdown
	);
}

// Each decision covers only the rows seen at click time. DNS event IDs survive
// a restart, while traffic timestamps are meaningful within a single stream.
const trafficId = (s, r) => JSON.stringify(['traffic', s.StreamID, r.At, r.State]);

function activityGroups(s, decisions) {
	const groups = [];
	const rows = (s.Alerts || []).filter(r => readingState(r) !== 'learning').sort((a, b) => Date.parse(b.At) - Date.parse(a.At));
	for (const r of rows) {
		const id = trafficId(s, r);
		const mark = decisions.get(id);
		const state = trafficReading(r);
		const prev = groups[groups.length - 1];
		const gap = prev && Date.parse(prev.start) - Date.parse(r.At);
		if (prev && prev.kind === r.State && prev.state[0] === state[0] && prev.state[1] === state[1] && prev.mark === mark
			&& gap >= 290000 && gap <= 310000) {
			prev.ids.push(id);
			prev.start = r.At;
		} else {
			groups.push({ ids: [id], mark, at: r.At, start: r.At, kind: r.State,
				state, source: 'Traffic' });
		}
	}
	for (const e of s.Events || []) {
		const id = JSON.stringify(['dns', e.ID || e.Number, e.At, e.Kind]);
		groups.push({ ids: [id], mark: decisions.get(id), at: e.At,
			state: dnsState(e.Kind), source: 'DNS · ' + e.Severity });
	}
	return groups.sort((a, b) => Date.parse(b.at) - Date.parse(a.at));
}

function reviewState() {
	const key = 'perimeter.activity.v1';
	const state = { decisions: new Map(), expanded: false, showCleared: false, temporary: false };
	try {
		const entries = JSON.parse(window.localStorage.getItem(key) || '[]');
		if (Array.isArray(entries)) {
			for (const item of entries.slice(-28)) {
				if (Array.isArray(item) && typeof item[0] === 'string' && ['reviewed', 'cleared'].includes(item[1]))
					state.decisions.set(item[0], item[1]);
			}
		}
	} catch (_) { state.temporary = true; }
	state.save = (groups, ids, value, alerts) => {
		const retained = new Set(groups.flatMap(g => g.ids));
		for (const id of alerts) retained.add(id);
		for (const id of state.decisions.keys()) if (!retained.has(id)) state.decisions.delete(id);
		for (const id of ids) {
			if (value) state.decisions.set(id, value);
			else state.decisions.delete(id);
		}
		try {
			window.localStorage.setItem(key, JSON.stringify(Array.from(state.decisions)));
			state.temporary = false;
		} catch (_) { state.temporary = true; }
	};
	return state;
}

function recent(s, reviews, redraw, assessment) {
	const cloud = new Map([
		['disabled', 'Off'],
		['enabled, awaiting anomaly', 'Standby'],
		['review pending', 'Review pending'],
		['review complete', 'Review complete']
	]);

	const groups = activityGroups(s, reviews.decisions);
	const save = (ids, value) => reviews.save(groups, ids, value, (s.Alerts || []).map(r => trafficId(s, r)));
	const cleared = groups.filter(g => g.mark === 'cleared');
	const visible = groups.filter(g => g.mark !== 'cleared' || reviews.showCleared);
	const shown = reviews.expanded ? visible : visible.slice(0, 5);
	const reviewed = groups.filter(g => g.mark === 'reviewed');
	const button = (title, action) => {
		const control = E('button', { type: 'button', 'class': 'pr-action pr-review-action' }, [text(title)]);
		control.onclick = () => { action(); redraw(); };
		return control;
	};
	const controls = [];
	if (reviewed.length)
		controls.push(button('Clear reviewed', () => {
			save(reviewed.flatMap(g => g.ids), 'cleared');
			reviews.showCleared = false;
		}));
	if (cleared.length)
		controls.push(button(reviews.showCleared ? 'Hide cleared' : 'Show cleared (' + cleared.length + ')',
			() => { reviews.showCleared = !reviews.showCleared; reviews.expanded = reviews.showCleared; }));
	const card = g => {
		const count = g.ids.length;
		const period = count > 1 ? localTime(g.start) + ' – ' + localTime(g.at) : localTime(g.at);
		const action = g.mark === 'cleared' ? 'Restore' : g.mark ? 'Undo review' : 'Mark reviewed';
		return box('pr-event pr-' + (g.mark ? 'reviewed' : g.state[0]),
			box('pr-between', label('', g.state[1]), ...(count > 1 ? [label('pr-count', count + ' readings')] : [])),
			small(period + ' · ' + g.source),
			box('pr-actions', ...(g.mark ? [small(g.mark === 'cleared' ? 'Cleared' : 'Reviewed')] : []),
				button(action, () => save(g.ids, g.mark ? null : 'reviewed'))));
	};
	return box('pr-block pr-pad', box('pr-between', heading('Recent activity'), small('Local time')),
		...(controls.length ? [box('pr-actions', ...controls)] : []),
		...(groups.length ? [label('pr-copy pr-small', (reviews.temporary ? 'Reviews last until you leave this page.' : 'Reviews stay in this browser.') +
			' Clearing only hides entries.')] : []),
		...(shown.length ? shown.map(card) : [label('pr-copy', cleared.length ? 'All activity cleared from this list.' : 'No recent DNS changes or traffic alerts.')]),
		...(visible.length > 5 ? [box('pr-actions', button(reviews.expanded ? 'Show fewer' : 'Show all (' + visible.length + ')',
			() => { reviews.expanded = !reviews.expanded; }))] : []),
		...(s.DroppedEvents ? [label('pr-divider pr-small', 'Older events overwritten: ' + s.DroppedEvents)] : []),
		box('pr-divider',
			heading('Agentic review'),
			box('pr-between pr-copy', small('Local DNS check'), small(assessment || 'Unavailable')),
			box('pr-between pr-copy', small('Traffic review'), cloud.has(s.Cloud) ? small(cloud.get(s.Cloud)) : statusLine('warn', s.Cloud || 'Status unknown')),
			...(s.Review ? [label('pr-copy pr-small', 'Last completed review · ' + localTime(s.ReviewedAt)), label('pr-copy', s.Review)]
				: [])));
}

function diagnostics(s) {
	const row = r => [r.At, readingState(r), r.Counts.Drops, r.Counts.NewPackets, r.Counts.UploadMiB].join(' · ');
	const lines = ['Last full window: ' + (s.LastWindow || '—'),
		'DNS: ' + (s.DNS || 'unknown'), 'Traffic review: ' + s.Cloud, 'Last review: ' + (s.ReviewedAt || '—'),
		'', ...watchDetails(s.Watch),
		'', 'DNS events', ...(s.Events || []).slice().reverse().map(e => [e.At, e.Severity, e.Kind].join(' · ')),
		'', 'UTC · State · WAN denied (est.) · New-state packets · Upload MiB',
		'Latest: ' + (isWindow(s.Latest.State) ? row(s.Latest) : s.Latest.State),
		'Recent windows', ...(s.History || []).map(row), 'Traffic alerts', ...(s.Alerts || []).filter(r => readingState(r) !== 'learning').map(row)];
	return label('pr-data', lines.join('\n'));
}

return view.extend({
	render: function() {
		const panel = box('', small('Reading router status…'));
		const heartbeat = box('pr-data');
		const data = box('');
		const details = E('details', { 'class': 'pr-block pr-details' }, [
			E('summary', {}, [text('Technical details')]), heartbeat, data
		]);
		const title = E('div', { 'class': 'pr-title', role: 'heading', 'aria-level': '1' }, [text(_('Perimeter review'))]);
		const header = (tone, message) => box('pr-top', title, statusLine(tone, message));
		const reviews = reviewState();
		let copy, sampleKey, breakdown, revision = 0;
		let previous, lastBeat, lastStream, changedAt, firstAge, advanced;
		// After observing a heartbeat advance, measure silence using elapsed browser
		// time. A stable clock offset must not cause alternating outage warnings.
		function expired(s) {
			const now = performance.now();
			const beat = Date.parse(s.Heartbeat);
			if (!Number.isFinite(beat)) return true;
			if (lastStream !== s.StreamID || lastBeat == null || beat < lastBeat) {
				firstAge = Date.now() - beat;
				advanced = false;
				changedAt = now;
			} else if (beat > lastBeat) {
				advanced = true;
				changedAt = now;
			}
			lastStream = s.StreamID;
			lastBeat = beat;
			return now - changedAt > 40000 || (!advanced && (firstAge + now - changedAt > 40000 || firstAge < -60000));
		}
		const update = async () => {
			const current = ++revision;
			try {
				const raw = await fs.read('/var/run/perimeter-review/public/status.json');
				if (current !== revision) return;
				const s = JSON.parse(raw);
				if (!s || ![1, 2, undefined].includes(s.Schema) || !validCounts(s.Latest)) throw new Error('Invalid report');
				const age = (s.Schema === 2 && Number.isFinite(Date.parse(s.Heartbeat)) ? Date.parse(s.Heartbeat) : Date.now()) - Date.parse(s.Latest.At);
				const late = isWindow(s.Latest.State) && (!Number.isFinite(age) || age < -60000 || age > 420000);
				const stale = s.Schema === 2 ? expired(s) : late;
				let assessment = '';
				if (!stale && s.Schema === 2) {
					if (s.DNS === 'upstream' || s.DNS === 'both') assessment = await resolverCheck();
					if (s.DNS === 'policy') assessment = 'Automatic upstream list unchanged. DNS policy changed.';
					if (s.DNS === 'ok') assessment = 'Baseline matches';
				}
				// Keep the charts, focus and disclosure stable during heartbeat-only updates.
				const sample = await inboundSample(s, stale);
				if (current !== revision) return;
				const nextSample = JSON.stringify([s.StreamID, sample]);
				const key = JSON.stringify([sample, stale, late, assessment, s.Schema, s.StreamID, s.Latest, s.History, s.DNS, s.JournalOK,
					s.Watch, s.LastWindow, s.Events, s.DroppedEvents, s.Alerts, s.Cloud, s.Review, s.ReviewedAt]);
				function draw() {
					const stamp = stale ? 'Report out of date' : s.Schema === 2 ? 'Router reporting' : 'Legacy report';
					const focused = document.activeElement;
					const copyFocused = focused && (focused === copy?.button || focused === copy?.fallback.firstChild);
					const selector = focused && focused.tagName === 'BUTTON' ? '.pr-review-action' : '.pr-bar, summary';
					const index = focused ? Array.from(panel.querySelectorAll(selector)).indexOf(focused) : -1;
					const reviewed = reviews.decisions.has(trafficId(s, s.Latest));
					if (nextSample !== sampleKey) {
						copy?.dispose();
						copy = sample.rows?.length ? sampleCopy(sample.rows) : null;
						breakdown = inboundPanel(sample, copy);
						sampleKey = nextSample;
					}
					panel.replaceChildren(header(stale ? 'warn' : 'ok', stamp), summary(s, stale, late, reviewed, assessment, !!sample.message),
						box('pr-layout', trafficPanel(s, stale || late, breakdown), recent(s, reviews, draw, assessment)), details);
					if (copyFocused) {
						const target = focused === copy?.fallback.firstChild ? focused : copy?.button || details.querySelector('summary');
						target.focus({ preventScroll: true });
					} else if (index >= 0) {
						const nodes = panel.querySelectorAll(selector);
						const target = focused.tagName === 'SUMMARY' ? details.querySelector('summary') : nodes[Math.min(index, nodes.length - 1)];
						if (target) target.focus({ preventScroll: true });
					}
				}
				if (previous !== key) {
					draw();
					data.replaceChildren(diagnostics(s));
					previous = key;
				}
				const stamp = 'Times in UTC · Heartbeat: ' + (s.Heartbeat || '—');
				if (heartbeat.textContent !== stamp) heartbeat.textContent = stamp;
			} catch {
				if (current !== revision) return;
				copy?.dispose();
				copy = sampleKey = breakdown = null;
				previous = lastBeat = null;
				panel.replaceChildren(header('warn', 'Report unavailable'),
					box('pr-block pr-pad', heading(_('No perimeter readings available.')),
						label('pr-copy', 'Check that the Perimeter service is running and LuCI can read its report. This page will retry automatically.')));
			}
		};
		poll.add(update, 2);
		return box('pr-view', E('style', {}, [text(styles)]), panel,
			E('a', { href: 'https://chatgpt.com/settings/usage', target: '_blank',
				rel: 'noopener noreferrer' }, [text(_('Manage ChatGPT usage'))]));
	},
	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
