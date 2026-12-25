// 回环 TLS 夹具。证书、密码及令牌只用于本进程启动的 SDK。
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { performance } from 'node:perf_hooks';
import { setTimeout as delay } from 'node:timers/promises';

const dir = mkdtempSync(join(tmpdir(), 'sdk-heartbeat-'));
const key = join(dir, 'key.pem');
const cert = join(dir, 'cert.pem');
const workspace = join(dir, 'workspace');
const ca = join(workspace, 'vpn-config', 'ca', 'ca.pem');
const caKey = join(dir, 'ca.key');
const csr = join(dir, 'server.csr');
const ext = join(dir, 'server.ext');
const config = join(dir, 'client.json');
const identity = join(workspace, 'vpn-config', 'sdk', 'sdk-identity.pem');
const clientKey = join(dir, 'client.key');
const clientCert = join(dir, 'client.pem');
const clientCsr = join(dir, 'client.csr');
const clientExt = join(dir, 'client.ext');
const build = join(dir, 'build');
const password = randomBytes(24).toString('hex');
const bearer = randomBytes(24).toString('hex');
const arrivals = [];
let server;
let client;
let close;
let output = '';
let loginAt;
let timeoutCount = 0;
const sockets = new Set();

async function until(check, ms) {
    const deadline = performance.now() + ms;
    while (!check()) {
        assert.ok(performance.now() < deadline, 'fixture deadline');
        await delay(20);
    }
}

try {
    const stage = fileURLToPath(new URL('./stage-sdk-workspace.ps1', import.meta.url));
    execFileSync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', stage, workspace]);
    const openssl = args => execFileSync('openssl', args, { stdio: 'ignore' });
    openssl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', caKey, '-out', ca,
        '-days', '1', '-subj', '/CN=Heartbeat Fixture CA', '-addext', 'basicConstraints=critical,CA:TRUE']);
    openssl(['req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', csr,
        '-subj', '/CN=127.0.0.1']);
    writeFileSync(ext, 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n');
    openssl(['x509', '-req', '-in', csr, '-CA', ca, '-CAkey', caKey, '-CAcreateserial',
        '-out', cert, '-days', '1', '-extfile', ext]);
    openssl(['req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', clientKey,
        '-out', clientCsr, '-subj', '/CN=Heartbeat Fixture Client']);
    writeFileSync(clientExt, 'extendedKeyUsage=clientAuth\n');
    openssl(['x509', '-req', '-in', clientCsr, '-CA', ca, '-CAkey', caKey, '-CAcreateserial',
        '-out', clientCert, '-days', '1', '-extfile', clientExt]);
    writeFileSync(identity, Buffer.concat([readFileSync(clientCert), readFileSync(clientKey)]));
    execFileSync('cargo', ['rustc', '--locked', '--offline', '--release', '-p', 'simple-vpn-client',
        '--bin', 'simple-vpn-client'], {
        cwd: workspace,
        env: { ...process.env, CARGO_TARGET_DIR: build },
        stdio: 'ignore', timeout: 300_000
    });
    server = createServer({ key: readFileSync(key), cert: readFileSync(cert), ca: readFileSync(ca),
        minVersion: 'TLSv1.3', requestCert: true, rejectUnauthorized: true },
        async (req, res) => {
            assert.equal(req.method, 'POST');
            const parts = [];
            for await (const chunk of req) parts.push(chunk);
            const body = JSON.parse(Buffer.concat(parts));
            if (req.url === '/v1/login') {
                assert.ok(body.username === 'fixture' && body.password === password, 'login shape');
                loginAt = performance.now();
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ access_token: bearer, expires_at: Math.floor(Date.now() / 1000) + 300 }));
                return;
            }
            assert.equal(req.url, '/v1/sdk/heartbeat');
            assert.equal(req.headers.authorization, `Bearer ${bearer}`);
            assert.deepEqual(body, { role: 'sdk' });
            arrivals.push(performance.now());
            if (arrivals.length === 2) {
                req.socket.destroy();
                return;
            }
            if (arrivals.length === 4) {
                res.on('close', () => timeoutCount++);
                return;
            }
            res.writeHead(204).end();
        });
    server.on('connection', socket => {
        sockets.add(socket);
        socket.once('close', () => sockets.delete(socket));
    });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    writeFileSync(config, JSON.stringify({
        version: 1, control_plane: 'https://127.0.0.1:' + server.address().port
    }));
    client = spawn(join(build, 'release', 'simple-vpn-client.exe'), ['--login-standby', config]);
    close = once(client, 'close');
    client.stdout.on('data', data => { output += data.toString(); });
    client.stderr.on('data', data => { output += data.toString(); });
    for (const field of ['fixture', password]) {
        const bytes = Buffer.from(field);
        const header = Buffer.alloc(2);
        header.writeUInt16BE(bytes.length);
        client.stdin.write(Buffer.concat([header, bytes]));
    }
    await until(() => arrivals.length === 1, 5000);
    assert.ok(arrivals[0] - loginAt < 1000, 'first report must be immediate');
    await until(() => arrivals.length === 4, 35_000);
    assert.match(output, /sdk_heartbeat_failed=transport/);
    assert.equal((output.match(/sdk_heartbeat_ok active=false/g) ?? []).length, 2);
    const intervals = arrivals.slice(1).map((value, idx) => Math.round(value - arrivals[idx]));
    assert.ok(intervals.every(ms => ms >= 9500 && ms <= 10_500), '10-second cadence');
    const quitAt = performance.now();
    client.stdin.end('Q');
    const [code] = await Promise.race([close, delay(5000).then(() => { throw new Error('stop deadline'); })]);
    const stopMs = Math.round(performance.now() - quitAt);
    assert.equal(code, 0);
    assert.match(output, /sdk_heartbeat_failed=timeout/);
    await until(() => timeoutCount === 1, 1000);
    assert.equal(arrivals.length, 4);
    console.log(output.trim());
    console.log(JSON.stringify({ first_ms: Math.round(arrivals[0] - loginAt), intervals_ms: intervals,
        requests: arrivals.length, stop_inflight_ms: stopMs }));
} catch (error) {
    if (output) console.error(output.trim());
    throw error;
} finally {
    if (client && client.exitCode === null) {
        client.kill();
        await close;
    }
    if (server) {
        for (const socket of sockets) socket.destroy();
        await new Promise(done => server.close(done));
    }
    rmSync(dir, { recursive: true });
}
