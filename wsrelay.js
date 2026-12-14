// VLESS over WebSocket server-side relay (Xray-compatible inbound).
// server.js performs the RFC6455 handshake; this module parses WS frames,
// decodes the standard VLESS request header, dials the target and relays data.

function parseFrames(buf) {
  const frames = [];
  let off = 0;
  while (off + 2 <= buf.length) {
    const b0 = buf[off], b1 = buf[off + 1];
    const fin = (b0 & 0x80) !== 0;
    const opcode = b0 & 0x0f;
    const masked = (b1 & 0x80) !== 0;
    let len = b1 & 0x7f;
    let headerLen = 2;
    if (len === 126) { if (off + 4 > buf.length) break; len = buf.readUInt16BE(off + 2); headerLen = 4; }
    else if (len === 127) { if (off + 10 > buf.length) break; len = Number(buf.readBigUInt64BE(off + 2)); headerLen = 10; }
    let dataStart = off + headerLen;
    let mask = null;
    if (masked) { if (dataStart + 4 > buf.length) break; mask = buf.slice(dataStart, dataStart + 4); dataStart += 4; }
    if (dataStart + len > buf.length) break;
    let payload = Buffer.from(buf.slice(dataStart, dataStart + len));
    if (mask) for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4];
    frames.push({ fin, opcode, payload });
    off = dataStart + len;
  }
  return { frames, rest: buf.slice(off) };
}

function wsFrame(opcode, payload) {
  const len = payload.length;
  let header;
  if (len < 126) header = Buffer.from([0x80 | opcode, len]);
  else if (len < 65536) { header = Buffer.alloc(4); header[0] = 0x80 | opcode; header[1] = 126; header.writeUInt16BE(len, 2); }
  else { header = Buffer.alloc(10); header[0] = 0x80 | opcode; header[1] = 127; header.writeBigUInt64BE(BigInt(len), 2); }
  return Buffer.concat([header, payload]);
}

module.exports = function (socket) {
  const net = require('net');
  let buf = Buffer.alloc(0);
  let upstream = null;
  let established = false;
  let fragOpcode = null;
  let fragParts = [];

  function emitFrame(f) {
    if (f.opcode === 8) { try { socket.end(); } catch(e){} return; }
    if (f.opcode === 9) { socket.write(wsFrame(10, f.payload)); return; }
    if (f.opcode === 10) return;
    // data frames: 0x01 text, 0x02 binary, 0x00 continuation
    let data;
    if (f.opcode === 0) { fragParts.push(f.payload); if (!f.fin) return; data = Buffer.concat(fragParts); fragParts = []; fragOpcode = null; }
    else if (!f.fin) { fragOpcode = f.opcode; fragParts = [f.payload]; return; }
    else data = f.payload;

    if (!established) {
      established = true;
      try {
        // VLESS request header:
        // ver(1) | uuid(16) | addonsLen(1) | addons | cmd(1) | atyp(1) | addr | port(2)
        const b = data;
        if (b.length < 1) throw new Error('empty vless header');
        const ver = b[0];
        const uuidHex = b.slice(1,17).toString('hex');
        const addonsLen = b[17];
        let p = 18 + addonsLen;
        const cmd = b[p]; p += 1;              // 0x00 tcp, 0x01 udp
        const atyp = b[p]; p += 1;
        let addr;
        if (atyp === 1) { addr = `${b[p]}.${b[p+1]}.${b[p+2]}.${b[p+3]}`; p += 4; }
        else if (atyp === 2) { const dl = b[p]; addr = b.slice(p+1, p+1+dl).toString(); p += 1 + dl; }
        else if (atyp === 3) { addr = b.slice(p, p+16).toString(); p += 16; }
        else throw new Error('bad atyp ' + atyp);
        const port = b.readUInt16BE(p); p += 2;

        upstream = net.connect(port, addr, () => {
          // VLESS response header: version 0, addons length 0
          socket.write(wsFrame(2, Buffer.from([0, 0])));
          if (p < b.length) upstream.write(b.slice(p));
        });
        upstream.on('data', (d) => { try { socket.write(wsFrame(2, d)); } catch(e){} });
        upstream.on('error', () => { try { socket.destroy(); } catch(e){} });
        upstream.on('close', () => { try { socket.end(); } catch(e){} });
      } catch (e) {
        if (process.env.DEBUG_VLESS) console.error('VLESS decode error:', e.message, 'ver='+ver+' uuid='+uuidHex+' addonsLen='+addonsLen+'
        try { console.error('VLESS hdr fields: cmd=',b[18+addonsLen],' atyp=',b[19+addonsLen],' b18..24=',b.slice(18,25).toString('hex')); } catch(e){});
        socket.destroy();
      }
    } else if (upstream) {
      upstream.write(data);
    }
  }

  socket.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    const { frames, rest } = parseFrames(buf);
    buf = rest;
    for (const f of frames) emitFrame(f);
  });
  socket.on('error', () => { if (upstream) upstream.destroy(); });
  socket.on('close', () => { if (upstream) upstream.destroy(); });
};
