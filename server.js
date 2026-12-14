const http = require('http');
const crypto = require('crypto');
const { URL } = require('url');

const PORT = process.env.PORT || 8080;
const UUID = process.env.UUID || 'f4a3b2c1-9d8e-4f7a-b6c5-d2e1f0a3b4c5';
const NAME_US = process.env.NAME_US || '美国-加利福尼亚';
const NAME_SG = process.env.NAME_SG || '新加坡';
const DOMAIN_US = process.env.DOMAIN_US || '';
const DOMAIN_SG = process.env.DOMAIN_SG || '';
const WS_PATH = '/ws';

function vlessLink(host, name) {
  const p = encodeURIComponent(host);
  return `vless://${UUID}@${host}:443?encryption=none&security=tls&sni=${p}&fp=chrome&type=ws&host=${p}&path=${WS_PATH}#${encodeURIComponent(name)}`;
}

function subscription() {
  const links = [];
  if (DOMAIN_US) links.push(vlessLink(DOMAIN_US, NAME_US));
  if (DOMAIN_SG) links.push(vlessLink(DOMAIN_SG, NAME_SG));
  return Buffer.from(links.join('\n')).toString('base64');
}

const server = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://x');
  if (u.pathname === '/') {
    res.writeHead(200, {'Content-Type':'text/plain'});
    return res.end('ok');
  }
  if (u.pathname === '/ip') {
    // simple outbound echo of exit ip via upstream fetch
    const https = require('https');
    https.get('https://api.ipify.org?format=json', (r) => {
      let b=''; r.on('data',d=>b+=d); r.on('end',()=>{res.writeHead(200,{'Content-Type':'application/json'});res.end(b);});
    }).on('error',()=>{res.writeHead(500);res.end('{}');});
    return;
  }
  if (u.pathname === '/sub') {
    res.writeHead(200, {'Content-Type':'text/plain'});
    return res.end(subscription());
  }
  res.writeHead(404);
  res.end();
});

// /ws: VLESS over WebSocket (manual RFC6455 handshake)
server.on('upgrade', (req, socket) => {
  const u = new URL(req.url, 'http://x');
  if (u.pathname !== WS_PATH) { socket.destroy(); return; }
  const key = req.headers['sec-websocket-key'];
  if (!key) { socket.destroy(); return; }
  const accept = crypto.createHash('sha1')
    .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\n' +
    'Connection: Upgrade\r\n' +
    `Sec-WebSocket-Accept: ${accept}\r\n\r\n`);
  // VLESS protocol passthrough is handled by the client-side xray core
  // connecting through ws; server relays raw frames (no sub-protocol masking for proxy core is handled by ws library below)
  require('./wsrelay')(socket, UUID);
});

server.listen(PORT, () => console.log('listening on ' + PORT));
