// Minimal WebSocket server relay for VLESS over WebSocket (Xray client-compatible inbound).
// Implements RFC6455 server-side handshake already done by server.js; here we parse frames.
module.exports = function (socket, uuid) {
  const net = require('net');
  let buffer = Buffer.alloc(0);
  let established = false;
  let upstream = null;

  function parseFrames(buf) {
    // returns array of {fin, opcode, payload} and remaining buffer
    const frames = [];
    let off = 0;
    while (off + 2 <= buf.length) {
      const b0 = buf[off], b1 = buf[off + 1];
      const len = b1 & 0x7f;
      let headerLen = 2;
      if (len === 126) headerLen = 4;
      else if (len === 127) headerLen = 10;
      if (off + headerLen > buf.length) break;
      let payloadLen = len;
      if (len === 126) { if (off + 4 > buf.length) break; payloadLen = buf.readUInt16BE(off + 2); }
      else if (len === 127) { if (off + 10 > buf.length) break; payloadLen = Number(buf.readBigUInt64BE(off + 2)); }
      const masked = (b1 & 0x80) !== 0;
      let maskKey = null;
      let dataStart = off + headerLen;
      if (masked) {
        maskKey = buf.slice(dataStart, dataStart + 4);
        dataStart += 4;
      }
      if (dataStart + payloadLen > buf.length) break;
      let payload = buf.slice(dataStart, dataStart + payloadLen);
      if (masked) {
        for (let i = 0; i < payload.length; i++) payload[i] ^= maskKey[i % 4];
      }
      frames.push({ opcode: b0 & 0x0f, fin: (b0 & 0x80) !== 0, payload });
      off = dataStart + payloadLen;
    }
    return { frames, rest: buf.slice(off) };
  }

  function wsSend(opcode, payload) {
    const len = payload.length;
    let header;
    if (len < 126) {
      header = Buffer.from([0x80 | opcode, len]);
    } else if (len < 65536) {
      header = Buffer.alloc(4);
      header[0] = 0x80 | opcode; header[1] = 126;
      header.writeUInt16BE(len, 2);
    } else {
      header = Buffer.alloc(10);
      header[0] = 0x80 | opcode; header[1] = 127;
      header.writeBigUInt64BE(BigInt(len), 2);
    }
    socket.write(Buffer.concat([header, payload]));
  }

  socket.on('data', (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);
    if (!established) {
      const { frames, rest } = parseFrames(buffer);
      buffer = rest;
      for (const f of frames) {
        if (f.opcode === 8) { socket.end(); return; }
        if (f.opcode === 9) { wsSend(10, f.payload); continue; }
        if (f.opcode !== 2 && f.opcode !== 1) continue;
        if (!established) {
          established = true;
          // VLESS request: ver(1) | ilen(1) | i | addrlen(1) | addr | port(2)
          const b = f.payload;
          const ilen = b[1];
          let p = 2 + ilen;
          const atyp = b[p]; p += 1;
          let addr;
          if (atyp === 1) { addr = `${b[p]}.${b[p+1]}.${b[p+2]}.${b[p+3]}`; p += 4; }
          else if (atyp === 2) { addr = b.slice(p+1, p+1+b[p]).toString(); p += 1 + b[p]; }
          else if (atyp === 3) { addr = b.slice(p, p+16).toString(); p += 16; }
          const port = b.readUInt16BE(p); p += 2;
          const clientOK = b.slice(0, 2).equals(Buffer.from([0, ilen]));
          upstream = net.connect(port, addr, () => {
            // reply: ver 0, ilen 0
            wsSend(2, Buffer.from([0, 0]));
            if (p < b.length) upstream.write(b.slice(p));
          });
          upstream.on('data', (d) => { try { wsSend(2, d); } catch(e){} });
          upstream.on('error', () => { try { socket.destroy(); } catch(e){} });
          upstream.on('close', () => { try { socket.end(); } catch(e){} });
        } else if (upstream) {
          upstream.write(f.payload);
        }
      }
    } else {
      const { frames, rest } = parseFrames(buffer);
      buffer = rest;
      for (const f of frames) {
        if (f.opcode === 8) { socket.end(); return; }
        if (f.opcode === 9) wsSend(10, f.payload);
        if (f.opcode === 2 || f.opcode === 1) {
          if (upstream) upstream.write(f.payload);
        }
      }
    }
  });
  socket.on('error', () => { if (upstream) upstream.destroy(); });
  socket.on('close', () => { if (upstream) upstream.destroy(); });
};
