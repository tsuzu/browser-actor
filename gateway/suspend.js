'use strict';
// Idle-suspend hook: POST /suspend -> kubectl-ate suspend actor (sync mode,
// returns once the snapshot is durable in object storage).
const http = require('http');
const { execFile } = require('child_process');

const PORT = parseInt(process.env.SUSPEND_PORT || '8090', 10);
const TARGET = process.env.ATE_TARGET_ACTOR || 'browser/main';
const [atespace, actor] = TARGET.split('/');
const TOKEN_FILE = process.env.ATE_TOKEN_FILE || '/run/ate-token/token';
const ENDPOINT = process.env.ATE_ENDPOINT || 'api.ate-system.svc:443';

http.createServer((req, res) => {
  if (req.method !== 'POST') { res.writeHead(405); return res.end(); }
  const args = ['--endpoint', ENDPOINT, '--token-file', TOKEN_FILE,
    'suspend', 'actor', actor, '-a', atespace, '--mode', 'sync'];
  execFile('kubectl-ate', args, { timeout: 300000 }, (e, stdout, stderr) => {
    console.log(new Date().toISOString(), 'suspend', TARGET, e ? `failed: ${stderr || e.message}` : 'ok');
    res.writeHead(e ? 500 : 200, { 'content-type': 'text/plain' });
    res.end(e ? String(stderr || e.message) : String(stdout));
  });
}).listen(PORT, '127.0.0.1', () => console.log(`suspend hook on 127.0.0.1:${PORT} for ${TARGET}`));
