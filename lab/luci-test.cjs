// Exercise the installed view with a simulated LuCI poller and text-only DOM.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const reports = require('../testdata/reports.json');
let tick, sample, elapsed = 0;
let resolverData = '', resolverReads = 0;
let inbound = '';
const saved = new Map();
const dom = { activeElement: null, createTextNode: value => ({ text: value }) };
class Element {
    constructor(tag, attrs, children = []) {
        Object.assign(this, { tag, attrs, children });
    }
    get tagName() { return this.tag.toUpperCase(); }
    get firstChild() { return this.children[0] || null; }
    replaceChildren(...nodes) { this.children = nodes; }
    focus() { dom.activeElement = this; }
    select() { this.selected = this.value; }
    querySelectorAll(selector) {
        return this.children.flatMap(child => {
            if (!(child instanceof Element)) return [];
            const matches = selector.split(', ').some(s => s[0] === '.'
                ? child.attrs?.class?.split(' ').includes(s.slice(1)) : child.tag === s);
            return [...(matches ? [child] : []), ...child.querySelectorAll(selector)];
        });
    }
    querySelector(selector) { return this.querySelectorAll(selector)[0]; }
}
const browser = { localStorage: {
    getItem: key => saved.get(key) ?? null,
    setItem: (key, value) => saved.set(key, String(value))
} };
const view = new Function('view', 'poll', 'E', 'fs', 'document', '_', 'performance', 'window',
    fs.readFileSync(__dirname + '/../files/perimeter.js', 'utf8'))(
    { extend: obj => obj },
    { add: (f, seconds) => { tick = f; assert.equal(seconds, 2); } },
    (...args) => new Element(...args),
    { read: async path => {
        if (path === '/tmp/perimeter-inbound/current') {
            if (inbound instanceof Error) throw inbound;
            return inbound;
        }
        if (path === '/tmp/resolv.conf.d/resolv.conf.auto') {
            resolverReads++;
            if (resolverData instanceof Error) throw resolverData;
            return resolverData;
        }
        assert.equal(path, '/var/run/perimeter-review/public/status.json');
        return JSON.stringify(sample);
    } },
    dom, x => x, { now: () => elapsed }, browser);
let panel = view.render().children[1];
function hasHeading(node, title) {
    return (node.attrs?.role === 'heading' && node.children[0]?.text === title) ||
        (node.children || []).some(child => hasHeading(child, title));
}
function buttons(title, node = panel) {
    if (node.tag === 'button' && node.children[0].text === title) return [node];
    return (node.children || []).flatMap(child => buttons(title, child));
}
function byClass(name, node = panel) {
    if (node.attrs?.class?.split(' ').includes(name)) return [node];
    return (node.children || []).flatMap(child => byClass(name, child));
}
function checkTone(node, tone, title) {
    assert.ok(node.attrs.class.split(' ').includes('pr-' + tone), title);
    assert.ok(JSON.stringify(node).includes(title), title);
}
function click(title) {
    const matches = buttons(title);
    assert.equal(matches.length, 1, title);
    return matches[0].onclick();
}
async function reload(report) {
    dom.activeElement = null;
    panel = view.render().children[1];
    return render(report);
}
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
    assert.ok(hasHeading(panel, 'Agentic review'));
    assert.doesNotMatch(alert, /ChatGPT review/);
    assert.equal(resolverReads, 0, 'Normal and policy-only reports need no resolver lookup');

    // Keep the report identical between polls so only resolver data can trigger a redraw.
    for (const [DNS, warning] of [
        ['upstream', /Upstream resolvers changed/],
        ['both', /DNS settings and upstream resolvers changed/]
    ]) {
        const report = { ...reports.normal, DNS };
        for (const [data, provider] of [
            ['nameserver 1.1.1.1\n', /Cloudflare/],
            ['nameserver 2001:4860:4860::8888\n', /Google/],
            ['# Interface wan\nnameserver 2620:00FE:0:0:0:0:0:9\nnameserver 9.9.9.9\n', /Quad9/],
            ['nameserver 1.1.1.1\nnameserver 8.8.4.4\n', /Cloudflare, Google/],
            ['nameserver 1.1.1.1\nnameserver 8.8.8.8.example\n', null],
            ['nameserver 1.1.1.1 8.8.8.8\n', null],
            ['nameserver 2001:4860:4860::8888]:443\n', null],
            ['nameserver 10.0.0.1\n', null],
            ['nameserver 1.1.1.1\nnameserver 192.0.2.42\n', null],
            ['nameserver not-an-address\n', null],
            ['', null],
            [new Error('Permission denied'), null]
        ]) {
            resolverData = data;
            const before = resolverReads;
            const output = await render(report);
            assert.ok(resolverReads > before, 'Fresh DNS alert should check current resolvers');
            assert.match(output, /Router reporting/);
            assert.match(JSON.stringify(panel.children[1]), warning);
            assert.doesNotMatch(output, /192\.0\.2\.42|not-an-address|On track/);
            if (provider) {
                assert.match(output, /Known public DNS/);
                assert.match(output, provider);
                assert.doesNotMatch(output, /Unverified DNS/);
            } else {
                assert.match(output, /Unverified DNS/);
                assert.doesNotMatch(output, /Known public DNS/);
            }
        }
    }
    resolverData = '';
    const readsBeforeStale = resolverReads;
    assert.doesNotMatch(await render({ ...reports.normal, Heartbeat: null, DNS: 'upstream' }), /Known public DNS/);
    assert.equal(resolverReads, readsBeforeStale);
    assert.match(await render(reports.stale), /Heartbeat missing/);
    assert.match(await render({ ...reports.normal, Heartbeat: null }), /Heartbeat missing/);
    assert.match(await render(reports.reboot), /DNS settings changed/);
    assert.match(await render(reports.dropped), /Older events overwritten: 3/);
    const untrusted = await render({ ...reports.normal, JournalOK: false, Review: '<script>example</script>' });
    assert.match(untrusted, /Event storage unavailable/);
    assert.match(untrusted, /"text":"[^"]*<script>example/);
    assert.match(await render(null), /No perimeter readings available\./);
    const Watch = require('./watch.json');
    const normal = { ...reports.normal, Watch };
    const end = Date.parse(normal.Heartbeat) / 1000;
    const sampleText = (body, time = end) => '1 ' + normal.StreamID + ' ' + (time - 60) + ' ' + time + ' ' + body + '\n';
    const ranked = sampleText('ok 3 12\n2001:db8::1 17 53 7\n192.0.2.1 6 80 3\n2001:db8::2 58 - 2');
    inbound = ranked;
    assert.match(await reload(reports.normal), /Router checks unavailable/);
    const healthy = await render(normal);
    assert.match(healthy, /On track/);
    assert.match(healthy, /RAM 49152 · overlay 6144 · CPU 23% · watcher 147 ms/);
    assert.match(healthy, /RAM only, unapproved/);
    assert.match(healthy, /Configured redirects 2 · UPnP disabled · exposure untested/);
    for (const [change, reason] of [
        [{ Policy: 1 }, /Firewall policy changed/],
        [{ Forwards: 2 }, /Port forwarding or UPnP reverted/],
        [{ Policy: 2, Forwards: 1 }, /Firewall policy reverted · Port forwarding or UPnP changed/],
        [{ SSHOK: 2, WebOK: 3, SSHFailed: 4, WebFailed: 7 }, /5 accepted · 11 failed/],
        [{ Logs: 0 }, /login log/], [{ Logs: -1 }, /login log/],
        [{ CPU: -1 }, /resources/], [{ Pressure: 1 }, /Optional checks paused/],
        [{ ClockJump: 1 }, /clock changed/], [{ Devices: 0 }, /interfaces/],
        [{ Counters: false }, /counter window/], [{ Offload: 1 }, /offload may bypass counters/],
        [{ FW4: 0 }, /fw4 or management and isolation rules missing, changed or unreadable/],
        [{ FW4: -1 }, /fw4 observed, management and isolation unverified/],
        [{ Aggregate: 0 }, /WAN\/LAN traffic rules unverified/],
        [{ Inbound: 0 }, /inbound family or counter rules incomplete/],
        [{ Inbound: -1 }, /inbound observer rotating or unreadable/],
        [{ Offload: -1 }, /offload unknown/], [{ UPnP: -1 }, /settings/]
    ]) {
        const output = await render({ ...normal, Watch: { ...Watch, ...change } });
        assert.doesNotMatch(output, /On track|No unusual activity/);
        assert.match(JSON.stringify(panel.children[1]), reason);
        assert.equal(buttons('Copy IPs').length, 1);
        assert.equal(byClass('pr-card').length, 3);
    }
    const Recent = { Samples: 5, SSHOK: 128, SSHFailed: 256, WebOK: 128, WebFailed: 128 };
    const logReport = change => ({ ...normal, Watch: { ...Watch, Recent, ...change } });
    const accepted = { Samples: 3, SSHOK: 2, SSHFailed: 0, WebOK: 1, WebFailed: 0 };
    for (const change of [{ Recent: accepted }, { Recent: null, SSHOK: 2, WebOK: 1 }]) {
        const quiet = await render(logReport(change));
        assert.match(quiet, /On track/);
        assert.doesNotMatch(quiet, /Router login activity|Verify unexpected activity/);
        assert.match(JSON.stringify(panel.children[3]), /accepted \/ failed · SSH 2 \/ 0 · LuCI 1 \/ 0/);
    }
    const failed = await render(logReport({ Recent: { ...accepted, WebFailed: 1 } }));
    assert.match(failed, /Last 3 consecutive samples.*3 accepted · 1 failed.*Verify unexpected activity/);
    checkTone(byClass('pr-hero')[0], 'warn', 'Router login activity');
    const lost = await render(logReport({ Logs: 0 }));
    assert.match(lost, /Rotation or high volume can hide the previous boundary/);
    assert.doesNotMatch(lost, /accepted \/ failed|Router login activity|On track/);
    const unavailable = await render(logReport({ Logs: -1 }));
    assert.match(unavailable, /unavailable or paused\. Counts unknown/);
    assert.doesNotMatch(unavailable, /accepted \/ failed|Router login activity|On track/);
    const dnsFirst = await render({ ...logReport({ Recent: accepted }), DNS: 'policy' });
    checkTone(byClass('pr-hero')[0], 'bad', 'DNS settings changed');
    assert.doesNotMatch(dnsFirst, /Router login activity/);
    const aggregate = await render(logReport({}));
    assert.match(aggregate, /Last 5 consecutive samples · SSH and LuCI combined · 256 accepted · 384 failed/);
    assert.match(aggregate, /SSH 128 \/ 256 · LuCI 128 \/ 128/);
    assert.equal(byClass('pr-event').length, 0);
    assert.equal(await render(logReport({})), aggregate);
    const single = await render(logReport({ Recent: { ...Recent, Samples: 1, SSHOK: 0,
        SSHFailed: 1, WebOK: 0, WebFailed: 0 } }));
    assert.match(single, /Last sample · SSH and LuCI combined · 0 accepted · 1 failed/);
    for (const gap of [{ Logs: 0 }, { Logs: -1 }, { Pressure: 1 }, { ClockJump: 1 },
        { Recent: { ...Recent, Samples: 6 } }, { Recent: { ...Recent, SSHFailed: 257 } }]) {
        const degraded = await render(logReport(gap));
        assert.doesNotMatch(degraded, /Router login activity|384 failed|On track/);
        assert.match(degraded, /Limited monitoring|Optional checks paused/);
    }
    const combined = await render({ ...logReport({ Policy: 1 }), DNS: 'policy' });
    checkTone(byClass('pr-hero')[0], 'bad', 'DNS settings changed');
    assert.match(combined, /Firewall policy changed/);
    assert.match(combined, /256 accepted · 384 failed/);
    assert.doesNotMatch(await render(normal), /Router login activity|384 failed/);
    const impaired = await render({ ...normal, DNS: 'policy',
        Watch: { ...Watch, FW4: 0, Aggregate: 0, Inbound: -1, SSHFailed: 1 } });
    checkTone(byClass('pr-hero')[0], 'bad', 'DNS settings changed');
    assert.match(impaired, /Router login activity/);
    assert.match(impaired, /management and isolation rules missing/);
    assert.match(impaired, /WAN\/LAN traffic rules unverified/);
    assert.match(impaired, /inbound observer rotating/);
    assert.equal(byClass('pr-bar').length, 36);
    await render({ ...normal, DNS: 'policy', Watch: { ...Watch, Pressure: 1, Policy: 1 } });
    checkTone(byClass('pr-hero')[0], 'bad', 'DNS settings changed');
    assert.match(await render(normal), /On track/);
    const copies = [];
    browser.navigator = { clipboard: { writeText: async value => copies.push(value) } };
    const repeated = sampleText('ok 5 15\n2001:0DB8::1 6 443 5\n192.0.2.1 17 53 4\n' +
        '2001:db8:0:0:0:0:0:1 17 123 3\n192.0.2.1 6 22 2\n2001:db8::2 58 - 1');
    const payload = '2001:0DB8::1\n192.0.2.1\n2001:db8::2';
    inbound = repeated;
    await reload(normal);
    const copy = buttons('Copy IPs')[0];
    assert.equal(copy.attrs.type, 'button');
    assert.equal(byClass('pr-ip').length, 5);
    assert.deepEqual(copies, []);
    copy.focus();
    await click('Copy IPs');
    assert.deepEqual(copies, [payload]);
    const feedback = byClass('pr-divider').flatMap(node => node.children)
        .find(node => node.attrs?.role === 'status');
    assert.equal(feedback.attrs['aria-live'], 'polite');
    assert.equal(feedback.firstChild.text, 'Copied 3 IPs.');
    await render({ ...normal, JournalOK: false });
    assert.equal(dom.activeElement, copy);
    assert.equal(buttons('Copy IPs')[0], copy);
    assert.deepEqual(copies, [payload]);
    for (const clipboard of [undefined, { writeText: async () => { throw new Error('denied'); } }]) {
        browser.navigator.clipboard = clipboard;
        copy.focus();
        await click('Copy IPs');
        const area = byClass('pr-manual')[0];
        assert.equal(area.tag, 'textarea');
        assert.equal(area.attrs.readonly, 'readonly');
        assert.equal(area.value, payload);
        assert.equal(area.selected, payload);
        assert.equal(dom.activeElement, area);
        assert.match(feedback.firstChild.text, /manually/);
        await render(normal);
        assert.equal(dom.activeElement, area);
    }
    const oldArea = dom.activeElement;
    inbound = sampleText('ok 1 1\n203.0.113.4 6 80 1');
    await render(normal);
    assert.equal(oldArea.value, '');
    assert.equal(feedback.firstChild, null);
    assert.equal(byClass('pr-manual').length, 0);
    assert.equal(dom.activeElement, buttons('Copy IPs')[0]);
    browser.navigator.clipboard = { writeText: async value => copies.push(value) };
    await copy.onclick(); // Detached button cannot export a previous sample.
    await click('Copy IPs');
    assert.deepEqual(copies, [payload, '203.0.113.4']);
    assert.match(JSON.stringify(panel), /Copied 1 IP\./);
    let rejectWrite;
    browser.navigator.clipboard.writeText = () => new Promise((_, reject) => { rejectWrite = reject; });
    const pending = click('Copy IPs');
    inbound = new Error('Permission denied');
    await render(normal);
    rejectWrite(new Error('clipboard rejected'));
    await pending;
    assert.equal(dom.activeElement.tag, 'summary');
    assert.doesNotMatch(JSON.stringify(panel), /Copied|Clipboard unavailable|203\.0\.113|pr-manual/);
    assert.doesNotMatch(JSON.stringify([...saved]), /2001:|192\.0\.2|203\.0\.113/);

    function checkCards(...expected) {
        const cards = byClass('pr-card');
        assert.deepEqual(cards.map(card => card.firstChild.firstChild.text), ['DNS settings', 'Traffic', 'Event history']);
        expected.forEach(([tone, value], i) => {
            checkTone(cards[i], tone, value);
            checkTone(byClass('pr-status', cards[i])[0], tone, value);
        });
    }
    await reload(normal);
    checkCards(['ok', 'Matches the approved baseline'], ['ok', 'Within usual range'], ['ok', 'Recording']);
    assert.match(JSON.stringify(panel), /5 minutes per bar.*Dashes mean no sample/);
    assert.doesNotMatch(JSON.stringify(panel), /Traffic looks typical for this hour/);
    await render({ ...normal, DNS: 'policy', Latest: { ...normal.Latest, State: 'local' }, JournalOK: false });
    checkCards(['bad', 'DNS settings changed'], ['warn', 'Unusual traffic'], ['warn', 'Storage unavailable']);
    await render({ ...normal, DNS: '?', Latest: { ...normal.Latest, State: '?' }, JournalOK: null });
    checkCards(['warn', 'DNS status unknown'], ['warn', 'Traffic status unknown'], ['warn', 'Unknown']);
    await reload({ ...normal, Heartbeat: null });
    checkCards(['warn', 'Out of date'], ['warn', 'Out of date'], ['warn', 'Out of date']);
    inbound = ranked;
    const shown = await reload(normal);
    assert.match(shown, /12 estimated blocks · 3 of 3/);
    assert.match(shown, /cannot explain earlier five-minute totals/);
    assert.match(shown, /may be spoofed/);
    const ranks = byClass('pr-rank').slice(1);
    assert.deepEqual(ranks.map(r => r.children.slice(0, 4).map(cell => cell.children[0].text)), [
        ['2001:db8::1', 'UDP', '53', '7'], ['192.0.2.1', 'TCP', '80', '3'], ['2001:db8::2', 'ICMPv6', '—', '2']
    ]);
    assert.doesNotMatch(JSON.stringify(panel.children[3]), /2001:db8|192\.0\.2/);
    await render(normal);
    assert.equal(byClass('pr-rank')[1], ranks[0]);
    for (const ip of ['::ffff:192.0.2.1', '2001:db8:1:2:3:4:198.51.100.3', '2001:db8:1:2:3:4:5:6']) {
        inbound = sampleText('ok 1 2\n' + ip + ' 17 53 2');
        await render(normal);
        assert.deepEqual(byClass('pr-ip').map(cell => cell.children[0].text), [ip]);
    }
    for (const ip of ['192.0.2.01', '192.0.2.256', '2001::db8::1', '2001:db8::aaaaa',
        '::ffff:192.0.2.300', '2001:db8:1:2:3:4:5:192.0.2.1']) {
        inbound = sampleText('ok 2 3\n192.0.2.5 6 80 2\n' + ip + ' 17 53 1');
        assert.match(await render(normal), /Unreadable sample/);
        assert.equal(byClass('pr-rank').length, 0);
    }
    inbound = ranked;
    await render(normal);
    inbound = new Error('Access denied');
    const denied = await render(normal);
    assert.match(denied, /Access denied/);
    assert.doesNotMatch(denied, /2001:db8|192\.0\.2/);
    assert.equal(byClass('pr-bar').length, 36);
    for (const [raw, message] of [
        [sampleText('ok 0 0'), /No blocks estimated/],
        [sampleText('limited'), /Incomplete sample/],
        [sampleText('invalid'), /Unreadable sample/],
        [sampleText('mismatch'), /does not match/],
        [ranked.replace(normal.StreamID, 'other'), /does not match/],
        [sampleText('ok 0 0', end - 121), /Sample is stale/],
        [sampleText('ok 0 0', end + 41), /does not match/],
        ['', /Waiting for the first/],
        [new Error('Permission denied'), /Access denied/],
        [new Error('ENOENT'), /No sample available/],
        ...['ok 1 1\n<script> 6 80 1', 'ok 1 1\n2001:::1 6 80 1', 'ok 1 1\n192.0.2.1 6 - 1',
            'ok 1 1\n192.0.2.1 17 65536 1', 'ok 1 2\n192.0.2.1 6 80 1',
            'ok 2 2\n192.0.2.1 6 80 1\n192.0.2.1 6 80 1', 'x'.repeat(1025)]
            .map(body => [sampleText(body), /Unreadable sample/])
    ]) {
        inbound = raw;
        const fallback = await render(normal);
        assert.match(fallback, message);
        if (raw === sampleText('ok 0 0')) {
            assert.match(fallback, /On track/);
        } else {
            assert.match(fallback, /Limited monitoring/);
            assert.doesNotMatch(fallback, /On track/);
        }
        assert.doesNotMatch(fallback, /2001:db8|192\.0\.2|<script>/);
        assert.equal(byClass('pr-rank').length, 0);
        assert.equal(byClass('pr-bar').length, 36);
        assert.equal(buttons('Copy IPs').length, 0);
    }
    inbound = ranked;
    assert.match(await reload(reports.stale), /Breakdown paused/);
    assert.equal(buttons('Copy IPs').length, 0);
    assert.equal(byClass('pr-rank').length, 0);
    await reload({ ...reports.dns, StreamID: normal.StreamID });
    click('Mark reviewed');
    assert.equal(byClass('pr-ip').length, 3);
    assert.doesNotMatch(JSON.stringify([...saved]), /2001:db8|192\.0\.2/);
    click('Undo review');
    inbound = sampleText('ok 0 0');
    const row = normal.Latest;
    const at = seconds => new Date(Date.parse(row.At) + seconds * 1000).toISOString();
    const withState = State => ({ ...normal, Latest: { ...row, State } });
    const times = [-3300, -3000, -2100, -1020, -600, -300, 0];
    const History = times.map((t, i) => ({ ...row, At: at(t), Counts: { ...row.Counts, UploadMiB: i * 11 } }));
    const graph = await render({ ...normal, History });
    assert.equal(graph.match(/"class":"pr-bar"/g).length, 36);
    assert.equal(graph.match(/"class":"pr-missing"/g).length, 15);
    assert.match(graph, /33 MiB/); // A real reading 120 seconds off the five-minute grid.
    assert.match(graph, /Peak 55 MiB/);
    assert.match(graph, /0 MiB/);
    assert.equal(graph.match(/"tabindex":"0"/g).length, 3);
    const layout = panel.children[2];
    const details = panel.children[3];
    details.open = true;
    await render({ ...normal, History, Heartbeat: at(20) });
    assert.equal(panel.children[2], layout);
    const offline = await render({ ...withState('telemetry unavailable'), History });
    assert.match(offline, /Last recorded/);
    assert.match(offline, /Traffic data unavailable/);
    assert.doesNotMatch(offline, /On track/);
    assert.equal(panel.children[3], details);
    assert.ok(details.open);
    assert.doesNotMatch(await render(withState('resynchronizing')), /pr-bar|On track/);
    assert.match(await render(withState('learning')), /Learning your network/);
    assert.match(await render(withState('local (learning)')), /fixed threshold/);
    assert.match(await render(withState('sustained outbound spike')), /two consecutive windows/);
    assert.match(await render({ ...normal, Latest: { ...row, At: at(-421) } }), /Traffic readings are out of date/);
    assert.match(await render({ ...normal, DNS: 'unarmed', Events: [{ Kind: 'unarmed', Severity: 'critical', At: at(0) }] }), /DNS baseline is missing/);
    assert.doesNotMatch(await render({ ...normal, DNS: 'unexpected' }), /On track/);
    assert.doesNotMatch(await render({ ...normal, Latest: { ...row, Counts: {} } }), /On track/);
    assert.match(await render({ ...normal, Schema: 1 }), /Legacy report/);
    // The browser clock is ahead. An advancing heartbeat still proves liveness.
    const skewed = { ...normal, StreamID: 'skew', Latest: { ...row, At: at(-130) }, Heartbeat: at(-120) };
    assert.match(await render(skewed), /Heartbeat missing/);
    elapsed += 20000;
    skewed.Heartbeat = at(-100);
    assert.match(await render(skewed), /Router reporting/);
    elapsed += 40001;
    assert.match(await render(skewed), /Heartbeat missing/);
    const reading = (seconds, State = 'local (learning)') => ({ ...row, At: at(seconds), State });
    const traffic = (...Alerts) => ({ ...normal, Alerts, Latest: Alerts.at(-1), LastWindow: Alerts.at(-1).At });
    const learning = (NewPackets, UploadMiB = 4, Drops = 16, seconds = 0) => ({
        ...reading(seconds), Counts: { NewPackets, UploadMiB, Drops }
    });
    const note = learning(773, 46, 118);
    const packetReport = { ...traffic(note), StreamID: 'packet-note' };
    inbound = sampleText('ok 0 0').replace(normal.StreamID, packetReport.StreamID);
    const hero = () => byClass('pr-hero')[0];
    const guidance = () => JSON.stringify(hero());
    function checkTraffic(tone, title) {
        checkTone(hero(), tone, title);
        checkTone(byClass('pr-status', byClass('pr-strip')[0])[1], tone, title);
        checkTone(byClass('pr-event')[0], tone, title);
    }
    for (const latest of [learning(199, 99, 499), learning(200, 99, 499), note, learning(820, 0), learning(2 ** 40)]) {
        // Current firmware records ordinary learning. Older firmware emitted alerts at 200.
        for (const legacy of latest.Counts.NewPackets >= 200 ? [false, true] : [false]) {
            const current = legacy ? latest : { ...latest, State: 'learning' };
            const output = await reload({ ...packetReport, Latest: current, Alerts: legacy ? [current] : [],
                History: [reading(-900, 'learning'), current] });
            checkTone(hero(), 'info', 'Learning your network');
            checkTone(byClass('pr-status', byClass('pr-strip')[0])[1], 'info', 'Learning usual activity');
            assert.doesNotMatch(output, /Learning outbound activity|local \(learning\)|Needs attention|learning limit is 200|Latest traffic note/);
            assert.equal(byClass('pr-event').length, 0);
            assert.equal(buttons('Mark reviewed').length, 0);
            assert.equal(byClass('pr-missing').length, 30);
            const bars = byClass('pr-bar');
            const { UploadMiB, NewPackets, Drops } = current.Counts;
            for (const [index, value, unit] of [[11, UploadMiB, 'MiB'], [23, NewPackets, 'packets'], [35, Drops, 'packets']]) {
                assert.ok(bars[index].attrs['aria-label'].endsWith(value.toLocaleString() + ' ' + unit));
            }
            assert.match(output, /estimates firewall drops and rejects/);
        }
    }
    await render(traffic(learning(199, 99, 499)));
    assert.match(guidance(), /fixed threshold/); // Inconsistent collector state stays a warning.
    for (const [latest, title] of [
        [learning(199, 100, 499), 'High upload while learning'],
        [learning(199, 99, 500), 'Burst of blocked inbound packets'],
        [learning(773, 100, 118), 'High upload while learning'],
        [learning(773, 46, 500), 'Burst of blocked inbound packets'],
        [learning(820, 100, 500), 'High upload and blocked inbound traffic']
    ]) {
        await render(traffic(learning(820, 4, 16, -300), latest));
        checkTraffic('warn', title);
        assert.equal(byClass('pr-event').length, 1);
        assert.doesNotMatch(guidance(), /200 packets|outbound activity/i);
        if (latest.Counts.UploadMiB >= 100) assert.match(guidance(), /backups or file syncs/);
        if (latest.Counts.Drops >= 500) assert.match(guidance(), /firewall logs and port forwards/);
    }
    for (const [change, tone, title] of [
        [{ DNS: 'policy' }, 'bad', 'DNS settings changed'],
        [{ Heartbeat: at(-180) }, 'warn', 'Router report is out of date'],
        [{ JournalOK: false }, 'warn', 'Event storage unavailable'],
        [{ Latest: reading(0, 'telemetry unavailable') }, 'warn', 'Traffic data unavailable'],
        [{ Latest: { ...note, State: 'local' } }, 'warn', 'Unusual traffic'],
        [{ Latest: reading(0, 'sustained outbound spike') }, 'warn', 'Outbound activity stayed high']
    ]) {
        await reload({ ...packetReport, ...change });
        checkTone(hero(), tone, title);
    }
    const oldNote = learning(820, 4, 16, -300);
    const oldID = JSON.stringify(['traffic', packetReport.StreamID, oldNote.At, oldNote.State]);
    const key = 'perimeter.activity.v1';
    saved.set(key, JSON.stringify([[oldID, 'reviewed']]));
    const mixed = { ...traffic(oldNote, learning(820, 100)), StreamID: packetReport.StreamID };
    await reload(mixed);
    checkTraffic('warn', 'High upload while learning');
    assert.equal(buttons('Undo review').length, 0);
    click('Mark reviewed');
    assert.equal(new Map(JSON.parse(saved.get(key))).get(oldID), 'reviewed');
    await reload(mixed);
    checkTone(hero(), 'info', 'Latest traffic warning reviewed');
    click('Undo review');

    const upload = seconds => learning(773, 100, 118, seconds);
    inbound = sampleText('ok 0 0');
    const pair = [upload(-600), upload(-300)];
    const warning = traffic(...pair);
    assert.match(await reload(warning), /2 readings/);
    assert.equal(buttons('Mark reviewed').length, 1);
    for (const older of [upload(-900), reading(-600, 'local'), learning(773, 46, 500, -600)]) {
        assert.doesNotMatch(await render(traffic(older, pair[1])), /2 readings/);
        assert.equal(buttons('Mark reviewed').length, 2);
    }

    await render(warning);
    click('Mark reviewed');
    assert.match(await reload(warning), /Latest traffic warning reviewed/);
    click('Undo review');
    assert.match(await reload(warning), /High upload while learning/);
    click('Mark reviewed');
    click('Clear reviewed');
    assert.match(await reload(warning), /All activity cleared/);
    click('Show cleared (1)');
    assert.match(JSON.stringify(panel.children), /2 readings/);
    click('Restore');
    assert.match(await reload(warning), /High upload while learning/);
    assert.match(JSON.stringify(panel.children), /2 readings/);
    assert.equal(buttons('Show cleared (1)').length, 0);
    click('Mark reviewed');
    click('Clear reviewed');

    // A fresh adjacent warning must not inherit the previous group's decision.
    const fresh = traffic(...pair, upload(0));
    await render(fresh);
    assert.match(JSON.stringify(panel.children[1]), /High upload while learning/);
    assert.equal(buttons('Mark reviewed').length, 1);
    click('Show cleared (1)');
    assert.equal(buttons('Restore').length, 1);
    assert.equal(buttons('Mark reviewed').length, 1);

    await reload(reports.dns);
    click('Mark reviewed');
    assert.match(JSON.stringify(panel.children[1]), /DNS settings changed/);
    click('Clear reviewed');
    assert.match(JSON.stringify(panel.children[1]), /DNS settings changed/);
    const next = { ...reports.dns.Events[0], ID: 'two', Number: 2, At: at(10) };
    await render({ ...reports.dns, Events: [...reports.dns.Events, next], Heartbeat: next.At });
    assert.equal(buttons('Mark reviewed').length, 1);
    assert.equal(buttons('Show cleared (1)').length, 1);

    const deny = () => { throw new Error('Storage blocked'); };
    browser.localStorage = { getItem: deny, setItem: deny };
    assert.match(await reload(warning), /Reviews last until you leave this page/);
    click('Mark reviewed');
    assert.match(await render(warning), /Latest traffic warning reviewed/);
    assert.match(await reload(warning), /High upload while learning/);
    console.log('LuCI fixture checks passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
