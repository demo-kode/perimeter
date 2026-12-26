// Render the packaged view with a simulated LuCI environment and synthetic data.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const root = path.join(__dirname, '..', '.artifacts', 'luci-preview');
const source = fs.readFileSync(path.join(__dirname, '../files/perimeter.js'), 'utf8');
const normal = require('../testdata/reports.json').normal;
fs.mkdirSync(root, { recursive: true });
const html = `<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Perimeter · Offline preview</title>
<style>
body{color-scheme:dark;background:#101216;margin:0 auto;max-width:1190px;font:14px system-ui;color:#edf0f4}
nav{display:flex;padding:14px 2.5%;gap:10px;align-items:center;justify-content:space-between;flex-wrap:wrap;border-bottom:1px solid #dbe4eb}
select{font:inherit;color:inherit;border:1px solid #535b65;background:#20242b;border-radius:6px;padding:6px 10px;max-width:100%}
</style>
<nav><strong>Offline preview · Sample data</strong>
<select aria-label="Sample scenario"><option value="normal">Typical traffic</option><option value="spike">Upload spike</option><option value="dns">DNS change</option><option value="stale">Report stopped</option><option value="gap">Missing samples</option><option value="learning">Learning</option>
<option value="packets">Learning · 773 outbound packets</option>
<option value="legacy">Older firmware · 820 outbound packets</option>
<option value="limited">Incomplete breakdown</option><option value="denied">Access denied</option>
<option value="empty">No estimated blocks</option><option value="drift">Settings changed</option>
<option value="pressure">Resource pressure</option><option value="login">Login activity</option></select></nav>
<main></main>
<script>
let report, refresh;
const base = ${JSON.stringify(normal)};
base.Watch = ${JSON.stringify(require('./watch.json'))};
const end = Date.parse(base.LastWindow);
Date.now = () => end + 15000;
function breakdown() {
    if (select.value === 'denied') throw new Error('Access denied');
    const header = ['1', report.StreamID, end / 1000 - 60, end / 1000].join(' ') + ' ';
    if (select.value === 'limited') return header + 'limited';
    if (select.value === 'empty') return header + 'ok 0 0';
    return header + ['ok 5 36', '192.0.2.41 6 443 14', '2001:db8:abcd:1234:5678:9abc:def0:1234 17 53 10',
        '198.51.100.8 6 22 7', '192.0.2.41 17 123 3', '2001:db8::4 58 - 2'].join('\\n');
}
function E(tag, attrs = {}, children = []) {
    const el = document.createElement(tag);
    for (const key in attrs) el.setAttribute(key, attrs[key]);
    el.append(...children);
    return el;
}
const view = (function(view, poll, fs, _) {
${source}
})({ extend: obj => obj }, { add: fn => refresh = fn }, { read: async path =>
    path === '/tmp/perimeter-inbound/current' ? breakdown() :
    path === '/tmp/resolv.conf.d/resolv.conf.auto' ? 'nameserver 192.0.2.53' : JSON.stringify(report) }, x => x);
document.querySelector('main').append(view.render());
const select = document.querySelector('select');
const at = minutes => new Date(end - minutes * 60000).toISOString();
function show() {
    const choice = select.value;
    const spike = choice === 'spike';
    const history = [8,13,7,22,12,16,29,9,14,18,10,21].map((value, i) => ({
        At: at((11 - i) * 5),
        State: spike && i >= 10 ? (i === 10 ? 'local' : 'sustained outbound spike') : 'normal',
        Counts: {
            Drops: [32,19,23,9,27,17,15,12,36,10,21,16][i],
            NewPackets: spike && i >= 10 ? [340,462][i-10] : [42,32,68,91,44,31,52,79,83,39,19,56][i],
            UploadMiB: spike && i >= 10 ? [164,238][i-10] : value
        }
    }));
    const events = [
        { At: at(172), Kind: 'upstream', Severity: 'critical' },
        { At: at(162), Kind: 'ok', Severity: 'info' }
    ];
    const alerts = [{ At: at(83), State: 'local', Counts: { Drops: 702, NewPackets: 41, UploadMiB: 2 } }];
    if (spike) alerts.unshift(history[11], history[10]);
    report = { ...base, StreamID: choice, Latest: history[11], History: history, Alerts: alerts, Events: events,
        Cloud: spike ? 'review pending' : 'enabled, awaiting anomaly' };
    if (choice === 'dns') {
        report.DNS = 'upstream';
        events.push({ At: at(0), Kind: 'upstream', Severity: 'critical' });
    }
    if (choice === 'gap') {
        history.splice(4, 3);
        report.Latest = { At: at(0), State: 'telemetry unavailable', Counts: { Drops: 0, NewPackets: 0, UploadMiB: 0 } };
        history.pop();
        report.LastWindow = history[history.length - 1].At;
    }
    if (choice === 'packets' || choice === 'legacy') {
        report.History = [history[7], history[8], report.Latest];
        report.History.forEach(row => { row.State = 'learning'; });
        report.Latest.Counts = { Drops: 118, NewPackets: 773, UploadMiB: 46 };
        report.Alerts = [];
        if (choice === 'legacy') {
            report.Latest.State = 'local (learning)';
            report.Latest.Counts.NewPackets = 820;
            report.Alerts.push(report.Latest);
        }
        report.Events = [];
    }
    if (choice === 'learning') {
        report.History = history.slice(-3);
        report.History.forEach((row, i) => {
            row.State = 'local (learning)';
            row.Counts.NewPackets = [320, 410, 290][i];
            if (i < 2) row.Counts.UploadMiB = 100 + i;
            else row.Counts.Drops = 500;
        });
        report.Alerts = report.History.slice().reverse();
        report.Events = [];
    }
    if (choice === 'stale') {
        report.Heartbeat = at(4);
        report.Latest = history[10];
        report.LastWindow = report.Latest.At;
        history.pop();
    }
    if (choice === 'drift') report.Watch = { ...base.Watch, Policy: 1, Forwards: 2 };
    if (choice === 'pressure') report.Watch = { ...base.Watch, CPU: 94, Pressure: 1,
        Policy: -1, Forwards: -1, Redirects: -1, UPnP: -1, Offload: -1, FW4: -1,
        Aggregate: -1, Inbound: -1, Logs: -1, SSHOK: -1, SSHFailed: -1, WebOK: -1, WebFailed: -1 };
    if (choice === 'login') report.Watch = { ...base.Watch, SSHOK: 1, WebFailed: 3 };
    return refresh();
}
if (location.hash) select.value = location.hash.slice(1);
select.onchange = show;
show();
</script></html>`;
const file = path.join(root, 'index.html');
fs.writeFileSync(file, html);
console.log(file);
