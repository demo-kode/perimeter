// Exercise the installed view with a simulated LuCI poller and text-only DOM.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const reports = require('../testdata/reports.json');
let tick, sample;
const view = new Function('view', 'poll', 'E', 'fs', 'document', '_',
    fs.readFileSync(__dirname + '/../files/perimeter.js', 'utf8'))(
    { extend: obj => obj },
    { add: (f, seconds) => { tick = f; assert.equal(seconds, 2); } },
    (tag, attrs, children) => ({ tag, attrs, children,
        replaceChildren(...nodes) { this.children = nodes; } }),
    { read: async path => {
        assert.equal(path, '/var/run/perimeter-review/public/status.json');
        return JSON.stringify(sample);
    } },
    { createTextNode: value => ({ text: value }) }, x => x);
const panel = view.render().children[1];
async function render(report) {
    sample = report;
    await tick();
    return JSON.stringify(panel.children);
}
(async () => {
    Date.now = () => Date.parse('2026-12-21T13:00:30Z');
    assert.match(await render(reports.normal), /Matches the approved baseline/);
    const alert = await render(reports.dns);
    assert.match(alert, /DNS settings changed/);
    assert.match(alert, /critical/);
    assert.match(alert, /review pending/);
    assert.match(await render(reports.stale), /Heartbeat missing/);
    assert.match(await render({ ...reports.normal, Heartbeat: null }), /Heartbeat missing/);
    assert.match(await render(reports.reboot), /DNS settings changed/);
    assert.match(await render(reports.dropped), /Older events overwritten: 3/);
    const untrusted = await render({ ...reports.normal, JournalOK: false, Review: '<script>example</script>' });
    assert.match(untrusted, /Event storage unavailable/);
    assert.match(untrusted, /"text":"[^"]*<script>example/);
    await render(null);
    assert.equal(panel.textContent, 'No perimeter readings available.');
    console.log('LuCI fixture checks passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
