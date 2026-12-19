'use strict';
const { test } = require('node:test');
const assert = require('node:assert');
const net = require('net');
const { relayUpgrade } = require('../proxy');

// Build a pair of connected loopback sockets: [clientSide, relaySide].
function socketPair() {
  return new Promise((resolve) => {
    const server = net.createServer((s) => { server.close(); resolve([client, s]); });
    let client;
    server.listen(0, '127.0.0.1', () => {
      client = net.connect(server.address().port, '127.0.0.1');
    });
  });
}

test('non-101 upstream response closes the client connection (no pool poisoning)', async () => {
  const [client, socket] = await socketPair();       // oauth2-proxy <-> gateway
  const [router, up] = await socketPair();           // gateway <-> router
  relayUpgrade(up, socket, null);
  // Router answers 404 keep-alive and keeps its side open, like the real one.
  router.write('HTTP/1.1 404 Not Found\r\ncontent-length: 9\r\nconnection: keep-alive\r\n\r\nnot found');
  const received = await new Promise((resolve) => {
    let data = '';
    client.on('data', (c) => { data += c; });
    client.on('end', () => resolve(data)); // must end despite router staying open
    setTimeout(() => resolve(data + '<NO-END>'), 2000);
  });
  assert.match(received, /^HTTP\/1\.1 404/);
  assert.match(received, /connection: close/i);
  assert.doesNotMatch(received, /keep-alive/);
  assert.match(received, /not found$/);
  client.destroy(); router.destroy();
});

test('non-101 chunked response is forwarded whole, then closed', async () => {
  const [client, socket] = await socketPair();
  const [router, up] = await socketPair();
  relayUpgrade(up, socket, null);
  router.write('HTTP/1.1 503 Service Unavailable\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n');
  const received = await new Promise((resolve) => {
    let data = '';
    client.on('data', (c) => { data += c; });
    client.on('end', () => resolve(data));
    setTimeout(() => resolve(data + '<NO-END>'), 2000);
  });
  assert.match(received, /^HTTP\/1\.1 503/);
  assert.match(received, /connection: close/i);
  assert.match(received, /hello/);
  client.destroy(); router.destroy();
});

test('101 response becomes a raw tunnel in both directions', async () => {
  const [client, socket] = await socketPair();
  const [router, up] = await socketPair();
  relayUpgrade(up, socket, null);
  router.write('HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\n\r\n');
  const head = await new Promise((resolve) => client.once('data', (c) => resolve(c.toString())));
  assert.match(head, /101 Switching Protocols/);
  // client -> router
  const fromClient = new Promise((resolve) => router.once('data', (c) => resolve(c.toString())));
  client.write('frame-from-client');
  assert.equal(await fromClient, 'frame-from-client');
  // router -> client
  const fromRouter = new Promise((resolve) => client.once('data', (c) => resolve(c.toString())));
  router.write('frame-from-router');
  assert.equal(await fromRouter, 'frame-from-router');
  client.destroy(); router.destroy(); socket.destroy(); up.destroy();
});
