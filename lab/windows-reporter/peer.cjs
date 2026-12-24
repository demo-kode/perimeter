// A single HTTPS connection over stdio. No listener or certificate store.
const { Duplex } = require('node:stream');
const { TLSSocket, createSecureContext } = require('node:tls');
const http = require('node:http');
const assert = require('node:assert/strict');

function fail() {
    // Never log request contents or key material.
    process.stderr.write('Reporter TLS peer rejected the transcript\n');
    process.exit(1);
}
process.on('uncaughtException', fail);

function start({ cert, key, steps }) {
    const wire = new Duplex({
        read() {},
        write(chunk, _, done) { process.stdout.write(chunk, done); }
    });
    const tls = new TLSSocket(wire, {
        isServer: true, secureContext: createSecureContext({ cert, key })
    });
    // A pin rejection ends TLS without an HTTP request.
    tls.on('error', () => { if (steps.length) fail(); });
    const server = http.createServer((req, res) => {
        assert(tls.encrypted);
        assert.equal(req.method, 'POST');
        assert.equal(req.url, '/ubus');
        const step = steps.shift();
        assert(step);
        let body = '';
        req.setEncoding('utf8');
        req.on('data', chunk => { body += chunk; assert(body.length < 2048); });
        req.on('end', () => {
            const rpc = JSON.parse(body);
            assert.deepEqual(rpc, { jsonrpc: '2.0', id: 1, method: 'call', params: step.params });
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify({ jsonrpc: '2.0', id: 1, result: step.result }));
        });
    });
    server.on('clientError', fail);
    server.emit('connection', tls);
    process.stdin.on('data', chunk => wire.push(chunk));
    process.stdin.on('end', () => {
        wire.push(null);
        if (steps.length) fail();
    });
    return wire;
}

// The first line configures the peer. All remaining bytes are the TLS stream.
let setup = Buffer.alloc(0);
process.stdin.on('data', function initialize(chunk) {
    setup = Buffer.concat([setup, chunk]);
    const boundary = setup.indexOf(10);
    if (boundary < 0) return;
    process.stdin.off('data', initialize);
    const wire = start(JSON.parse(setup.subarray(0, boundary)));
    if (setup.length > boundary + 1) wire.push(setup.subarray(boundary + 1));
    setup = null;
});
