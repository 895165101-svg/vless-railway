const http = require('http');
const net = require('net');
const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const { URL } = require('url');

const PORT = process.env.PORT || 8080;
const XRAY_PORT = 10000;
const UUID = process.env.UUID || 'f4a3b2c1-9d8e-4f7a-b6c5-d2e1f0a3b4c5';
const NAME_US = process.env.NAME_US || '美国-加利福尼亚';
const NAME_SG = process.env.NAME_SG || '新加坡';
const DOMAIN_US = process.env.DOMAIN_US || '';
const DOMAIN_SG = process.env.DOMAIN_SG || '';
const WS_PATH = '/ws';

// ---- xray config: VLESS inbound over WS, no TLS (Railway edge terminates TLS) ----
const xrayCfg = {
  log: { loglevel: 'warning' },
  inbounds: [{
    tag: 'vless-ws', port: XRAY_PORT, protocol: 'vless',
    settings: { clients: [{ id: UUID, flow: '' }], decryption: 'none' },
    streamSettings: { network: 'ws', wsSettings: { path: WS_PATH } },
    sniffing: { enabled: true, destOverride: ['http', 'tls'] }
  }],
  outbounds: [{ protocol: 'freedom', tag: 'direct' }]
};
const cfgPath = path.join(__dirname, 'xray_config.json');
fs.writeFileSync(cfgPath, JSON.stringify(xrayCfg));

const xrayBin = path.join(__dirname, 'xray');
if (fs.existsSync(xrayBin)) {
  const child = spawn(xrayBin, ['run', '-c', cfgPath], { stdio: ['ignore', 'pipe', 'pipe'] });
  child.stdout.on('data', d => process.stdout.write('[xray] ' + d));
  child.stderr.on('data', d => process.stderr.write('[xray] ' + d));
}

function vlessLink(host, name) {
  const p = encodeURIComponent(host);
  return `vless://${UUID}@${host}:443?encryption=none&security=tls&sni=${p}&fp=chrome&type=ws&host=${p}&path=${WS_PATH}#${encodeURIComponent(name)}`.replace('}', '');
}
function subscription() {
  const links = [];
  if (DOMAIN_US) links.push(vlessLink(DOMAIN_US, NAME_US));
  if (DOMAIN_SG) links.push(vlessLink(DOMAIN_SG, NAME_SG));
  return Buffer.from(links.join('\n')).toString('base64');
}

const server = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://x');
  if (u.pathname === '/') { res.writeHead(200, { 'Content-Type': 'text/plain' }); return res.end('ok'); }
  if (u.pathname === '/sub') { res.writeHead(200, { 'Content-Type': 'text/plain' }); return res.end(subscription()); }
  if (u.pathname === '/ip') {
    require('https').get('https://api.ipify.org?format=json', r => {
      let b = ''; r.on('data', d => b += d); r.on('end', () => { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(b); });
    }).on('error', () => { res.writeHead(500); res.end('{}'); });
    return;
  }
  res.writeHead(404); res.end();
});

// Tunnel WebSocket upgrades to local xray (it performs the real WS handshake + VLESS)
server.on('upgrade', (req, clientSocket, head) => {
  const u = new URL(req.url, 'http://x');
  if (u.pathname !== WS_PATH) { clientSocket.destroy(); return; }
  const upstream = net.connect(XRAY_PORT, '127.0.0.1', () => {
    let raw = `${req.method} ${req.url} HTTP/1.1\r\n`;
    for (let i = 0; i < req.rawHeaders.length; i += 2) raw += `${req.rawHeaders[i]}: ${req.rawHeaders[i+1]}\r\n`;
    raw += '\r\n';
    upstream.write(raw);
    if (head && head.length) upstream.write(head);
    clientSocket.pipe(upstream);
    upstream.pipe(clientSocket);
  });
  upstream.on('error', () => clientSocket.destroy());
  clientSocket.on('error', () => upstream.destroy());
});

server.listen(PORT, () => console.log('listening on ' + PORT));
