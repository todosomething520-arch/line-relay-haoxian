const http = require('http');
const crypto = require('crypto');

const TARGET = process.env.ROUTINE_URL ||
  'https://api2.cursor.sh/automations/webhook/4367ee6a-da9d-5feb-9c98-2abda67f8690';
const PORT = process.env.PORT || 3000;

function validSignature(raw, sig) {
  const secret = process.env.LINE_CHANNEL_SECRET;
  if (!secret || !sig) return false;
  const expected = crypto.createHmac('sha256', secret).update(raw).digest();
  let got;
  try { got = Buffer.from(sig, 'base64'); } catch { return false; }
  return got.length === expected.length && crypto.timingSafeEqual(got, expected);
}

async function forward(raw) {
  const token = process.env.ROUTINE_SECRET; // read at request time
  if (!token) { console.log('forward skipped: ROUTINE_SECRET not set'); return; }
  for (let i = 1; i <= 3; i++) {
    try {
      const r = await fetch(TARGET, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token },
        body: raw,
      });
      console.log('forward status', r.status, 'attempt', i);
      if (r.status < 500) return;
    } catch (e) {
      console.log('forward error', e.message, 'attempt', i);
    }
    await new Promise((res) => setTimeout(res, 1000 * i));
  }
}

http.createServer((req, res) => {
  if (req.method === 'GET' && (req.url === '/' || req.url === '/health')) {
    res.writeHead(200); return res.end('ok');
  }
  if (req.method !== 'POST' || req.url.split('?')[0] !== '/webhook') {
    res.writeHead(404); return res.end();
  }
  const chunks = [];
  let size = 0;
  req.on('data', (c) => {
    size += c.length;
    if (size > 1024 * 1024) { res.writeHead(413); res.end(); req.destroy(); return; }
    chunks.push(c);
  });
  req.on('end', () => {
    if (size > 1024 * 1024) return;
    const raw = Buffer.concat(chunks);
    if (!validSignature(raw, req.headers['x-line-signature'])) {
      console.log('rejected: bad signature');
      res.writeHead(401); return res.end('invalid signature');
    }
    res.writeHead(200); res.end('ok');
    let events = [];
    try { events = JSON.parse(raw.toString('utf8')).events || []; } catch {}
    if (events.length === 0) { console.log('verify/empty events: not forwarded'); return; }
    console.log('forwarding', events.length, 'event(s)');
    forward(raw);
  });
}).listen(PORT, () => console.log('line-relay listening on', PORT));
