'use strict';

/* ============================================================================
   DS PRODUCTIONS — Photography Studio (v2)
   ----------------------------------------------------------------------------
   One connected app, two roles, one shared database.
     * Customer: opens an album by code or QR scan, views photos, downloads
       (watermarked until the studio allows the original), favourites,
       shoot status, booking requests, rating, portfolio, customer care.
     * Studio:  PIN-protected dashboard. Albums, clients, portfolio,
       business (bookings / payments / packages), notifications, preview.
   Everything a studio album creates appears on the customer side by the
   same code / QR — no manual step.

   Run:   npm install && npm start        (or: node server.js)
   Env:   PORT        — port to listen on (default 8080)
          STUDIO_PIN  — optional 4–6 digit PIN set by the owner. When set it
                        takes precedence and the in-app PIN setup is disabled.
   Data:  data.json next to this file (created on first start) plus
          data/photos/ for uploaded images. Writes are atomic
          (write temp file, then rename) so a crash never corrupts data.

   Security notes
     * The studio PIN is never stored in plain text — only a salted SHA-256
       hash. It is never written to logs or files.
     * Every /api/studio/* endpoint (except status / setup / login) rejects
       requests without a valid studio session token. Hiding a button in
       the UI is not treated as protection.
     * Album photos are served only with a valid customer token for that
       album, or a valid studio token. Portfolio photos are public samples.
     * Tokens are random 256-bit values, kept server-side, and expire
       after 30 days of inactivity. Signing out deletes them.
   ========================================================================== */

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const zlib = require('zlib');

const PORT = parseInt(process.env.PORT || '8080', 10);
const HOST = '0.0.0.0';
const DATA_DIR = __dirname;
const DATA_FILE = path.join(DATA_DIR, 'data.json');
const PHOTOS_DIR = path.join(DATA_DIR, 'data', 'photos');
const MAX_BODY_BYTES = 12 * 1024 * 1024; // 12 MB — enough for one photo upload
const MAX_PHOTO_BYTES = 8 * 1024 * 1024; // 8 MB per photo
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
const ACTIVITY_LIMIT = 200; // recent-activity entries kept
const HISTORY_LIMIT = 500; // download-history entries kept

/* --------------------------------------------------------------------------
   Small utilities
   -------------------------------------------------------------------------- */

function nowIso() { return new Date().toISOString(); }

function newId() { return crypto.randomBytes(12).toString('hex'); }

function newToken() { return crypto.randomBytes(32).toString('hex'); }

/* Album code: DS-XXXXXX, six unambiguous characters (no 0/O, 1/I). */
const CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
function newAlbumCode() {
  let code = 'DS-';
  for (let i = 0; i < 6; i++) {
    code += CODE_ALPHABET[crypto.randomInt(CODE_ALPHABET.length)];
  }
  return code;
}

function escHtml(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function inr(n) {
  const v = Number(n) || 0;
  return 'Rs ' + v.toLocaleString('en-IN');
}

function fmtDate(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  if (isNaN(d.getTime())) return String(iso);
  return d.toLocaleDateString('en-IN', { day: 'numeric', month: 'short', year: 'numeric' });
}

function fmtDateTime(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  if (isNaN(d.getTime())) return String(iso);
  return d.toLocaleDateString('en-IN', { day: 'numeric', month: 'short' }) + ', ' +
    d.toLocaleTimeString('en-IN', { hour: 'numeric', minute: '2-digit' });
}

/* --------------------------------------------------------------------------
   Store — file-based JSON database with atomic writes
   -------------------------------------------------------------------------- */

function defaultData() {
  return {
    meta: { version: 2, createdAt: nowIso(), salt: crypto.randomBytes(16).toString('hex') },
    studio: { pinHash: null }, // salted SHA-256 hash only; never a plain PIN
    sessions: { studio: {}, customer: {} }, // token -> { createdAt, lastUsedAt, code? }
    albums: [], // { id, code, clientName, occasion, allowDownload, open, createdAt, photos: [{id, name, file, size, uploadedAt}] }
    bookings: [], // { id, clientName, date, venue, packageName, total, advance, payments: [{id, amount, at}], status, albumCode, createdAt }
    packages: [ // default price list — editable from the studio dashboard
      { id: 'pkg-wedding', name: 'Wedding', price: 25000, active: true },
      { id: 'pkg-haldi', name: 'Haldi', price: 8000, active: true },
      { id: 'pkg-mehndi', name: 'Mehndi', price: 8000, active: true },
      { id: 'pkg-prewedding', name: 'Pre-Wedding', price: 12000, active: true }
    ],
    notifications: [], // { id, to: 'all' | albumCode, message, scheduledAt, sentAt, createdAt }
    portfolio: [], // { id, category, file, name, visible, order, createdAt }
    alerts: [], // customer login alerts { id, code, clientName, at }
    favourites: [], // { code, photoId, at }
    ratings: [], // { code, rating, review, at }
    bookingRequests: [], // { id, name, phone, occasion, date, message, code, at, status }
    activity: [], // recent-activity feed { id, type, text, code, clientName, at } — newest first
    downloads: [], // download history { id, code, clientName, photoId, photoName, tag, at } — newest first
    pendingShares: [] // photos shared from a phone gallery via Web Share Target { id, name, file, size, mime, title, text, at } — filed into an album by the studio
  };
}

let db = null;

function loadDb() {
  try {
    if (fs.existsSync(DATA_FILE)) {
      const raw = fs.readFileSync(DATA_FILE, 'utf8');
      const parsed = JSON.parse(raw);
      db = Object.assign(defaultData(), parsed);
      if (!db.meta || !db.meta.salt) db.meta.salt = crypto.randomBytes(16).toString('hex');
      if (!db.sessions) db.sessions = { studio: {}, customer: {} };
      if (!db.activity) db.activity = [];
      if (!db.downloads) db.downloads = [];
      return;
    }
  } catch (err) {
    console.error('[store] data.json unreadable, starting with a fresh database:', err.message);
  }
  db = defaultData();
  saveDb();
}

/* Atomic save: write to a temp file in the same directory, then rename.
   A rename on the same filesystem is atomic, so a crash mid-write can
   never leave a half-written data.json behind. */
function saveDb() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    const tmp = DATA_FILE + '.tmp-' + process.pid;
    fs.writeFileSync(tmp, JSON.stringify(db, null, 2), 'utf8');
    fs.renameSync(tmp, DATA_FILE);
  } catch (err) {
    console.error('[store] failed to save data.json:', err.message);
  }
}

loadDb();
fs.mkdirSync(PHOTOS_DIR, { recursive: true });

/* --------------------------------------------------------------------------
   PIN handling — salted hash, constant-time compare, env override
   -------------------------------------------------------------------------- */

/* Brute-force guard for the studio PIN: after 5 wrong guesses in a row
   from one address, that address is locked out for 15 minutes. The
   record is in-memory only — a restart clears it, which is acceptable
   for a small studio app. A 4–6 digit PIN must never be guessable
   by trying again and again. */
const PIN_ATTEMPTS = {}; // ip -> { fails, lockedUntil }
function pinAttemptIp(req) {
  return (req && req.socket && req.socket.remoteAddress) || 'unknown';
}
function pinLockedOut(ip) {
  const rec = PIN_ATTEMPTS[ip];
  return Boolean(rec && rec.lockedUntil && Date.now() < rec.lockedUntil);
}
function pinAttemptFailed(ip) {
  const rec = PIN_ATTEMPTS[ip] || (PIN_ATTEMPTS[ip] = { fails: 0, lockedUntil: 0 });
  rec.fails += 1;
  if (rec.fails >= 5) { rec.lockedUntil = Date.now() + 15 * 60 * 1000; rec.fails = 0; }
}
function pinAttemptOk(ip) { delete PIN_ATTEMPTS[ip]; }

function envPin() {
  const pin = (process.env.STUDIO_PIN || '').trim();
  return /^[0-9]{4,6}$/.test(pin) ? pin : null;
}

function pinHash(pin) {
  return crypto.createHash('sha256').update(db.meta.salt + ':' + pin).digest('hex');
}

function pinMatches(pin) {
  const env = envPin();
  const stored = env ? pinHash(env) : db.studio.pinHash;
  if (!stored) return false;
  const given = pinHash(String(pin));
  const a = Buffer.from(given, 'hex');
  const b = Buffer.from(stored, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function pinIsSet() { return Boolean(envPin() || db.studio.pinHash); }

/* --------------------------------------------------------------------------
   Sessions
   -------------------------------------------------------------------------- */

function createSession(kind, extra) {
  const token = newToken();
  const rec = Object.assign({ createdAt: nowIso(), lastUsedAt: nowIso() }, extra || {});
  db.sessions[kind][token] = rec;
  saveDb();
  return token;
}

function validSession(kind, token) {
  if (!token || typeof token !== 'string') return null;
  const rec = db.sessions[kind][token];
  if (!rec) return null;
  const last = new Date(rec.lastUsedAt || rec.createdAt).getTime();
  if (Date.now() - last > SESSION_TTL_MS) {
    delete db.sessions[kind][token];
    saveDb();
    return null;
  }
  rec.lastUsedAt = nowIso();
  return rec;
}

function dropSession(kind, token) {
  if (token && db.sessions[kind][token]) {
    delete db.sessions[kind][token];
    saveDb();
  }
}

/* --------------------------------------------------------------------------
   Recent Activity feed — server-side, survives restarts
   -------------------------------------------------------------------------- */

function logActivity(type, text, code, clientName) {
  db.activity.unshift({
    id: newId(), type: type, text: text,
    code: code || null, clientName: clientName || null, at: nowIso()
  });
  if (db.activity.length > ACTIVITY_LIMIT) db.activity.length = ACTIVITY_LIMIT;
  saveDb();
}

/* --------------------------------------------------------------------------
   Download History — server-side, survives restarts
   -------------------------------------------------------------------------- */

function logDownload(code, clientName, photoId, photoName, tag) {
  db.downloads.unshift({
    id: newId(), code: code, clientName: clientName,
    photoId: photoId, photoName: photoName, tag: tag, at: nowIso()
  });
  if (db.downloads.length > HISTORY_LIMIT) db.downloads.length = HISTORY_LIMIT;
  saveDb();
}

/* --------------------------------------------------------------------------
   Lookups
   -------------------------------------------------------------------------- */

function findAlbumByCode(code) {
  if (!code) return null;
  const c = String(code).trim().toUpperCase();
  return db.albums.find(function (a) { return a.code === c; }) || null;
}

function findAlbumPhoto(album, photoId) {
  return album.photos.find(function (p) { return p.id === photoId; }) || null;
}

function findPortfolioPhoto(id) {
  return db.portfolio.find(function (p) { return p.id === id; }) || null;
}

function paymentSummary() {
  let total = 0, received = 0;
  db.bookings.forEach(function (b) {
    if (b.status === 'cancelled') return;
    total += Number(b.total) || 0;
    received += Number(b.advance) || 0;
    (b.payments || []).forEach(function (p) { received += Number(p.amount) || 0; });
  });
  return { totalBooked: total, received: received, balanceDue: Math.max(0, total - received) };
}

/* Notifications whose time has come are marked sent (runs on a timer
   and whenever the dashboard is loaded). */
function sweepNotifications() {
  const now = Date.now();
  let changed = false;
  db.notifications.forEach(function (n) {
    if (!n.sentAt && new Date(n.scheduledAt).getTime() <= now) {
      n.sentAt = nowIso();
      changed = true;
    }
  });
  if (changed) saveDb();
}
setInterval(sweepNotifications, 60 * 1000);

function visibleNotificationsFor(code) {
  sweepNotifications();
  const now = Date.now();
  return db.notifications.filter(function (n) {
    return n.sentAt && new Date(n.sentAt).getTime() <= now &&
      (n.to === 'all' || n.to === code);
  }).sort(function (a, b) { return new Date(b.sentAt) - new Date(a.sentAt); });
}

/* Shoot status steps for one album, derived from its booking (if any). */
function shootStatusFor(album) {
  const booking = db.bookings.find(function (b) { return b.albumCode === album.code && b.status !== 'cancelled'; }) || null;
  const steps = [
    { key: 'booked', label: 'Booking Confirmed', done: Boolean(booking) },
    { key: 'scheduled', label: 'Shoot Scheduled', done: Boolean(booking && booking.date) },
    { key: 'shot', label: 'Shoot Complete', done: Boolean(booking && booking.status === 'shoot-complete') },
    { key: 'ready', label: 'Album Ready', done: Boolean(album.open && album.photos.length > 0) }
  ];
  const doneCount = steps.filter(function (s) { return s.done; }).length;
  return { steps: steps, doneCount: doneCount, total: steps.length, booking: booking };
}

/* --------------------------------------------------------------------------
   App icons — real PNG files generated in code (no external assets)
   Charcoal background, antique-gold ring, gold "DS" monogram in a 5x7
   pixel font. Generated once at startup with Node's built-in zlib.
   -------------------------------------------------------------------------- */

const CRC_TABLE = (function () {
  const table = new Int32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
    table[n] = c;
  }
  return table;
})();

function crc32(buf) {
  let c = 0xFFFFFFFF;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xFF] ^ (c >>> 8);
  return (c ^ 0xFFFFFFFF) >>> 0;
}

function pngChunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const body = Buffer.concat([Buffer.from(type, 'ascii'), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(body), 0);
  return Buffer.concat([len, body, crc]);
}

/* 5x7 pixel font, only the letters we need. */
const FONT_5X7 = {
  D: ['01110', '10001', '10001', '10001', '10001', '10001', '01110'],
  S: ['01111', '10000', '10000', '01110', '00001', '00001', '11110']
};

function makeIcon(size, ringFactor) {
  const w = size, h = size;
  const px = Buffer.alloc(w * h * 4);
  const BG = [28, 28, 30, 255]; // charcoal
  const GOLD = [201, 162, 39, 255]; // antique gold
  for (let i = 0; i < w * h; i++) {
    px[i * 4] = BG[0]; px[i * 4 + 1] = BG[1]; px[i * 4 + 2] = BG[2]; px[i * 4 + 3] = BG[3];
  }
  function set(x, y, c) {
    if (x < 0 || y < 0 || x >= w || y >= h) return;
    const i = (y * w + x) * 4;
    px[i] = c[0]; px[i + 1] = c[1]; px[i + 2] = c[2]; px[i + 3] = c[3];
  }
  // Gold ring.
  const cx = w / 2, cy = h / 2, r = w * (ringFactor || 0.44), thick = Math.max(2, Math.round(w * 0.018));
  for (let a = 0; a < 360; a++) {
    const rad = a * Math.PI / 180;
    for (let t = 0; t < thick; t++) {
      set(Math.round(cx + (r - t) * Math.cos(rad)), Math.round(cy + (r - t) * Math.sin(rad)), GOLD);
    }
  }
  // "DS" monogram, centred inside the ring.
  const cols = 11, rows = 7;
  const cell = Math.max(2, Math.floor(w * 0.62 / cols));
  const gw = cols * cell, gh = rows * cell;
  const ox = Math.round((w - gw) / 2), oy = Math.round((h - gh) / 2);
  const letters = ['D', 'S'];
  letters.forEach(function (ch, li) {
    const glyph = FONT_5X7[ch];
    for (let row = 0; row < 7; row++) {
      for (let col = 0; col < 5; col++) {
        if (glyph[row][col] !== '1') continue;
        const x0 = ox + (li * 6 + col) * cell, y0 = oy + row * cell;
        for (let dy = 0; dy < cell; dy++)
          for (let dx = 0; dx < cell; dx++)
            set(x0 + dx, y0 + dy, GOLD);
      }
    }
  });
  // Raw scanlines: one filter byte (0 = none) per row, then RGBA pixels.
  const raw = Buffer.alloc(h * (1 + w * 4));
  for (let y = 0; y < h; y++) {
    raw[y * (1 + w * 4)] = 0;
    px.copy(raw, y * (1 + w * 4) + 1, y * w * 4, (y + 1) * w * 4);
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4);
  ihdr[8] = 8; ihdr[9] = 6; ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  return Buffer.concat([
    sig,
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', zlib.deflateSync(raw, { level: 9 })),
    pngChunk('IEND', Buffer.alloc(0))
  ]);
}

const ICON_192 = makeIcon(192);
const ICON_512 = makeIcon(512);
/* Maskable variants keep the ring and monogram inside the 80% safe zone,
   so Android adaptive-icon cropping never cuts the design. */
const ICON_192_MASKABLE = makeIcon(192, 0.33);
const ICON_512_MASKABLE = makeIcon(512, 0.33);

/* --------------------------------------------------------------------------
   HTTP helpers
   -------------------------------------------------------------------------- */

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store'
  });
  res.end(body);
}

function sendText(res, status, body, type) {
  res.writeHead(status, {
    'Content-Type': type || 'text/plain; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store'
  });
  res.end(body);
}

function readBody(req) {
  return new Promise(function (resolve, reject) {
    const chunks = [];
    let total = 0;
    let tooBig = false;
    req.on('data', function (c) {
      total += c.length;
      if (total > MAX_BODY_BYTES) { tooBig = true; return; }
      chunks.push(c);
    });
    req.on('end', function () {
      if (tooBig) return reject(new Error('Body too large'));
      resolve(Buffer.concat(chunks).toString('utf8'));
    });
    req.on('error', reject);
  });
}

async function readJsonBody(req) {
  const raw = await readBody(req);
  if (!raw) return {};
  try { return JSON.parse(raw); } catch (e) { throw new Error('Invalid JSON body'); }
}

/* Raw body reader with its own size cap — used by the Web Share Target,
   which posts photos as multipart/form-data, not JSON. */
function readBufferBody(req, maxBytes) {
  return new Promise(function (resolve, reject) {
    const chunks = [];
    let total = 0;
    let tooBig = false;
    req.on('data', function (c) {
      total += c.length;
      if (total > maxBytes) { tooBig = true; return; }
      chunks.push(c);
    });
    req.on('end', function () {
      if (tooBig) return reject(new Error('Body too large'));
      resolve(Buffer.concat(chunks));
    });
    req.on('error', reject);
  });
}

/* Minimal multipart/form-data parser (built-ins only). Returns an array of
   parts: { name, filename (null for plain fields), mime, data: Buffer }.
   File bytes are copied out verbatim — no text decoding, so photos stay
   byte-perfect. Only the shapes Android/iOS share sheets send are needed:
   CRLF boundaries, one Content-Disposition and one Content-Type per part. */
function parseMultipart(buf, contentType) {
  const m = /boundary=(?:"([^"]+)"|([^;]+))/.exec(contentType || '');
  if (!m) throw new Error('Missing multipart boundary');
  const boundary = Buffer.from('--' + (m[1] || m[2]).trim());
  const parts = [];
  let start = buf.indexOf(boundary);
  while (start >= 0) {
    let pos = start + boundary.length;
    if (buf[pos] === 45 && buf[pos + 1] === 45) break; // closing --boundary--
    if (buf[pos] === 13 && buf[pos + 1] === 10) pos += 2; // CRLF after boundary
    const headerEnd = buf.indexOf('\r\n\r\n', pos);
    if (headerEnd < 0) break;
    const headers = buf.slice(pos, headerEnd).toString('utf8');
    const dataStart = headerEnd + 4;
    const next = buf.indexOf(boundary, dataStart);
    if (next < 0) break;
    let dataEnd = next - 2; // strip the CRLF before the next boundary
    if (dataEnd < dataStart) dataEnd = dataStart;
    const disp = /Content-Disposition:[^\r\n]*form-data;\s*name="([^"]*)"(?:;\s*filename="([^"]*)")?/.exec(headers);
    const typeM = /Content-Type:\s*([^\r\n;]+)/i.exec(headers);
    if (disp) {
      parts.push({
        name: disp[1],
        filename: disp[2] || null,
        mime: (typeM && typeM[1].trim()) || 'application/octet-stream',
        data: buf.slice(dataStart, dataEnd)
      });
    }
    start = next;
  }
  return parts;
}

function bearerToken(req) {
  const h = req.headers['authorization'] || '';
  const m = /^Bearer\s+(.+)$/.exec(h);
  return m ? m[1].trim() : null;
}

function tokenFrom(req, body) {
  return bearerToken(req) || (body && body.token) || null;
}

/* --------------------------------------------------------------------------
   Photo files
   -------------------------------------------------------------------------- */

const PHOTO_MIME = {
  'image/jpeg': 'jpg', 'image/png': 'png', 'image/webp': 'webp', 'image/gif': 'gif'
};

function savePhotoBuffer(id, mime, buf) {
  const ext = PHOTO_MIME[mime];
  if (!ext) throw new Error('Only JPEG, PNG, WebP or GIF photos are allowed');
  if (!buf || buf.length === 0 || buf.length > MAX_PHOTO_BYTES) {
    throw new Error('Photo must be between 1 byte and 8 MB');
  }
  const file = id + '.' + ext;
  fs.writeFileSync(path.join(PHOTOS_DIR, file), buf);
  return { file: file, size: buf.length };
}

function savePhotoFile(id, mime, base64) {
  return savePhotoBuffer(id, mime, Buffer.from(base64, 'base64'));
}

function photoContentType(file) {
  if (file.endsWith('.png')) return 'image/png';
  if (file.endsWith('.webp')) return 'image/webp';
  if (file.endsWith('.gif')) return 'image/gif';
  return 'image/jpeg';
}

/* --------------------------------------------------------------------------
   API — shared response helpers
   -------------------------------------------------------------------------- */

function ok(res, obj) { sendJson(res, 200, Object.assign({ ok: true }, obj || {})); }
function bad(res, msg) { sendJson(res, 400, { ok: false, error: msg }); }
function unauth(res, msg) { sendJson(res, 401, { ok: false, error: msg || 'Login required' }); }
function notFound(res, msg) { sendJson(res, 404, { ok: false, error: msg || 'Not found' }); }

/* Studio auth guard used by every protected studio endpoint. */
function requireStudio(req, body) {
  const token = tokenFrom(req, body);
  if (!token) return null;
  const rec = validSession('studio', token);
  return rec ? { token: token, session: rec } : null;
}

/* Customer auth guard — returns the album this token belongs to. */
function requireCustomer(req, body) {
  const token = tokenFrom(req, body);
  if (!token) return null;
  const rec = validSession('customer', token);
  if (!rec || !rec.code) return null;
  const album = findAlbumByCode(rec.code);
  if (!album) return null;
  return { token: token, session: rec, album: album };
}

/* Public album view — only the fields a client is allowed to see. */
function publicAlbum(album) {
  return {
    code: album.code, clientName: album.clientName, occasion: album.occasion,
    allowDownload: album.allowDownload, open: album.open,
    createdAt: album.createdAt,
    keyPhotoId: album.keyPhotoId || null,
    keyPhotoSet: Boolean(album.keyPhotoId),
    faceSet: Boolean(album.faceDescriptor),
    photos: album.photos.map(function (p) {
      return { id: p.id, name: p.name, uploadedAt: p.uploadedAt, ext: (String(p.file || '').split('.').pop() || 'jpg') };
    })
  };
}

function publicPortfolioItem(p) {
  return { id: p.id, category: p.category, name: p.name, visible: p.visible, order: p.order };
}

/* --------------------------------------------------------------------------
   API — studio authentication
   -------------------------------------------------------------------------- */

async function apiStudioStatus(req, res) {
  ok(res, { pinSet: pinIsSet(), envPin: Boolean(envPin()) });
}

async function apiStudioSetup(req, res, body) {
  if (envPin()) return bad(res, 'The studio PIN is set by the server and cannot be changed here');
  if (pinIsSet()) return bad(res, 'A PIN is already set. Use Studio Login.');
  const pin = String((body && body.pin) || '').trim();
  if (!/^[0-9]{4,6}$/.test(pin)) return bad(res, 'PIN must be 4 to 6 digits');
  db.studio.pinHash = pinHash(pin);
  saveDb();
  const token = createSession('studio', {});
  logActivity('pin', 'Studio PIN was set up', null, null);
  ok(res, { token: token });
}

async function apiStudioLogin(req, res, body) {
  if (!pinIsSet()) return bad(res, 'No PIN is set yet. Please set up a PIN first.');
  const ip = pinAttemptIp(req);
  if (pinLockedOut(ip)) {
    return sendJson(res, 429, { ok: false, error: 'Too many wrong attempts. Please wait 15 minutes and try again.' });
  }
  const pin = String((body && body.pin) || '').trim();
  if (!pinMatches(pin)) {
    pinAttemptFailed(ip);
    return unauth(res, 'Incorrect PIN. Please try again.');
  }
  pinAttemptOk(ip);
  const token = createSession('studio', {});
  ok(res, { token: token });
}

async function apiStudioSignout(req, res, body) {
  dropSession('studio', tokenFrom(req, body));
  ok(res, {});
}

async function apiStudioMe(req, res, body) {
  if (!requireStudio(req, body)) return unauth(res);
  ok(res, {});
}

/* --------------------------------------------------------------------------
   API — studio dashboard (all data the dashboard needs, in one call)
   -------------------------------------------------------------------------- */

async function apiStudioDashboard(req, res, body) {
  if (!requireStudio(req, body)) return unauth(res);
  sweepNotifications();
  const clients = db.albums.map(function (a) {
    const favs = db.favourites.filter(function (f) { return f.code === a.code; }).length;
    const lastLogin = db.alerts.filter(function (x) { return x.code === a.code; })
      .map(function (x) { return x.at; }).sort().pop() || null;
    const rating = db.ratings.filter(function (r) { return r.code === a.code; })
      .sort(function (x, y) { return new Date(y.at) - new Date(x.at); })[0] || null;
    return {
      code: a.code, clientName: a.clientName, occasion: a.occasion,
      photos: a.photos.length, allowDownload: a.allowDownload, open: a.open,
      createdAt: a.createdAt, favourites: favs, lastLogin: lastLogin, rating: rating
    };
  });
  ok(res, {
    albums: db.albums.map(publicAlbum),
    clients: clients,
    bookings: db.bookings.slice().sort(function (a, b) { return new Date(a.date) - new Date(b.date); }),
    payments: paymentSummary(),
    packages: db.packages,
    notifications: db.notifications.slice().sort(function (a, b) { return new Date(b.createdAt) - new Date(a.createdAt); }),
    portfolio: db.portfolio.slice().sort(function (a, b) { return (a.order - b.order) || (new Date(a.createdAt) - new Date(b.createdAt)); }),
    alerts: db.alerts.slice().sort(function (a, b) { return new Date(b.at) - new Date(a.at); }).slice(0, 50),
    activity: db.activity.slice(0, 50),
    downloads: db.downloads.slice(0, 100),
    bookingRequests: db.bookingRequests.slice().sort(function (a, b) { return new Date(b.at) - new Date(a.at); }),
    pendingShares: db.pendingShares.map(function (s) {
      return { id: s.id, name: s.name, size: s.size, at: s.at };
    })
  });
}

/* --------------------------------------------------------------------------
   API — studio albums
   -------------------------------------------------------------------------- */

async function apiStudioCreateAlbum(req, res, body) {
  if (!requireStudio(req, body)) return unauth(res);
  const clientName = String((body && body.clientName) || '').trim();
  const occasion = String((body && body.occasion) || 'Wedding').trim();
  if (!clientName) return bad(res, 'Client name is required');
  let code = newAlbumCode();
  while (findAlbumByCode(code)) code = newAlbumCode();
  const album = {
    id: newId(), code: code, clientName: clientName, occasion: occasion,
    allowDownload: false, open: true, createdAt: nowIso(), photos: []
  };
  db.albums.unshift(album);
  logActivity('album', 'Album created for ' + clientName + ' (' + occasion + ')', code, clientName);
  saveDb();
  ok(res, { album: publicAlbum(album) });
}

async function apiStudioRegenerateCode(req, res, body, code) {
  if (!requireStudio(req, body)) return unauth(res);
  const album = findAlbumByCode(code);
  if (!album) return notFound(res, 'Album not found');
  const old = album.code;
  let next = newAlbumCode();
  while (findAlbumByCode(next)) next = newAlbumCode();
  album.code = next;
  // Keep linked records pointing at the new code.
  db.bookings.forEach(function (b) { if (b.albumCode === old) b.albumCode = next; });
  db.notifications.forEach(function (n) { if (n.to === old) n.to = next; });
  db.alerts.forEach(function (a) { if (a.code === old) a.code = next; });
  db.favourites.forEach(function (f) { if (f.code === old) f.code = next; });
  db.ratings.forEach(function (r) { if (r.code === old) r.code = next; });
  db.activity.forEach(function (a) { if (a.code === old) a.code = next; });
  db.downloads.forEach(function (d) { if (d.code === old) d.code = next; });
  db.bookingRequests.forEach(function (r) { if (r.code === old) r.code = next; });
  Object.keys(db.sessions.customer).forEach(function (t) {
    if (db.sessions.customer[t].code === old) db.sessions.customer[t].code = next;
  });
  logActivity('album', 'Album code regenerated for ' + album.clientName, next, album.clientName);
  saveDb();
  ok(res, { album: publicAlbum(album) });
}

async function apiStudioAlbumToggle(req, res, body, code, field) {
  if (!requireStudio(req, body)) return unauth(res);
  const album = findAlbumByCode(code);
  if (!album) return notFound(res, 'Album not found');
  const value = Boolean(body && body.value);
  album[field] = value;
  if (field === 'allowDownload') {
    logActivity('download', 'Download ' + (value ? 'allowed (original)' : 'locked (watermark)') +
      ' for ' + album.clientName, code, album.clientName);
  } else {
    logActivity('album', 'Album ' + (value ? 'opened' : 'closed') + ' for ' + album.clientName, code, album.clientName);
  }
  saveDb();
  ok(res, { album: publicAlbum(album) });
}

async function apiStudioUploadPhoto(req, res, body, code) {
  if (!requireStudio(req, body)) return unauth(res);
  const album = findAlbumByCode(code);
  if (!album) return notFound(res, 'Album not found');
  const name = String((body && body.name) || 'Photo').trim().slice(0, 120);
  const mime = String((body && body.mime) || '');
  const data = String((body && body.data) || '');
  if (!data) return bad(res, 'Photo data is required');
  let saved;
  try { saved = savePhotoFile(newId(), mime, data); }
  catch (e) { return bad(res, e.message); }
  const photo = { id: saved.file.split('.')[0], name: name, file: saved.file, size: saved.size, uploadedAt: nowIso() };
  album.photos.push(photo);
  logActivity('photo', 'Photo uploaded to ' + album.clientName + ' — ' + name, code, album.clientName);
  saveDb();
  ok(res, { photo: { id: photo.id, name: photo.name, uploadedAt: photo.uploadedAt } });
}

async function apiStudioDeletePhoto(req, res, body, code, photoId) {
  if (!requireStudio(req, body)) return unauth(res);
  const album = findAlbumByCode(code);
  if (!album) return notFound(res, 'Album not found');
  const idx = album.photos.findIndex(function (p) { return p.id === photoId; });
  if (idx < 0) return notFound(res, 'Photo not found');
  const photo = album.photos[idx];
  album.photos.splice(idx, 1);
  // If the deleted photo was the scanner key photo, clear the reference
  // so the album does not claim a key photo that no longer exists.
  if (album.keyPhotoId === photoId) {
    album.keyPhotoId = null;
    album.keyPhotoHash = null;
    album.faceDescriptor = null;
  }
  try { fs.unlinkSync(path.join(PHOTOS_DIR, photo.file)); } catch (e) { /* file already gone */ }
  logActivity('photo', 'Photo removed from ' + album.clientName + ' — ' + photo.name, code, album.clientName);
  saveDb();
  ok(res, {});
}

/* --------------------------------------------------------------------------
   API — studio business: bookings, payments, packages
   -------------------------------------------------------------------------- */

async function apiStudioCreateBooking(req, res, body) {
  if (!requireStudio(req, body)) return unauth(res);
  const clientName = String((body && body.clientName) || '').trim();
  const date = String((body && body.date) || '').trim();
  const venue = String((body && body.venue) || '').trim();
  const packageName = String((body && body.packageName) || '').trim();
  const total = Number(body && body.total) || 0;
  const advance = Number(body && body.advance) || 0;
  const albumCode = String((body && body.albumCode) || '').trim().toUpperCase() || null;
  const requestId = String((body && body.requestId) || '').trim() || null;
  if (!clientName || !date) return bad(res, 'Client name and date are required');
  if (total < 0 || advance < 0 || advance > total) return bad(res, 'Advance must be between 0 and the package total');
  const booking = {
    id: newId(), clientName: clientName, date: date, venue: venue,
    packageName: packageName, total: total, advance: advance,
    payments: [], status: 'scheduled', albumCode: albumCode, createdAt: nowIso()
  };
  db.bookings.push(booking);
  if (requestId) {
    const reqRec = db.bookingRequests.find(function (x) { return x.id === requestId; });
    if (reqRec) reqRec.status = 'booked';
  }
  logActivity('booking', 'Booking created for ' + clientName + ' — ' + fmtDate(date) + (venue ? ', ' + venue : ''), albumCode, clientName);
  saveDb();
  ok(res, { booking: booking });
}

async function apiStudioBookingStatus(req, res, body, id) {
  if (!requireStudio(req, body)) return unauth(res);
  const booking = db.bookings.find(function (b) { return b.id === id; });
  if (!booking) return notFound(res, 'Booking not found');
  const status = String((body && body.status) || '');
  if (status !== 'shoot-complete' && status !== 'cancelled' && status !== 'scheduled') {
    return bad(res, 'Unknown status');
  }
  booking.status = status;
  if (status === 'shoot-complete') {
    logActivity('booking', 'Shoot completed for ' + booking.clientName + ' — ' + fmtDate(booking.date), booking.albumCode, booking.clientName);
  } else if (status === 'cancelled') {
    logActivity('booking', 'Booking cancelled for ' + booking.clientName + ' — ' + fmtDate(booking.date), booking.albumCode, booking.clientName);
  }
  saveDb();
  ok(res, { booking: booking });
}

async function apiStudioBookingPayment(req, res, body, id) {
  if (!requireStudio(req, body)) return unauth(res);
  const booking = db.bookings.find(function (b) { return b.id === id; });
  if (!booking) return notFound(res, 'Booking not found');
  const amount = Number(body && body.amount) || 0;
  if (amount <= 0) return bad(res, 'Payment amount must be more than 0');
  booking.payments.push({ id: newId(), amount: amount, at: nowIso() });
  logActivity('payment', 'Payment received from ' + booking.clientName + ' — ' + inr(amount), booking.albumCode, booking.clientName);
  saveDb();
  ok(res, { booking: booking, payments: paymentSummary() });
}

async function apiStudioBookingAlbum(req, res, body, id) {
  if (!requireStudio(req, body)) return unauth(res);
  const booking = db.bookings.find(function (b) { return b.id === id; });
  if (!booking) return notFound(res, 'Booking not found');
  if (booking.albumCode) {
    const existing = findAlbumByCode(booking.albumCode);
    if (existing) return ok(res, { album: publicAlbum(existing) });
  }
  let code = newAlbumCode();
  while (findAlbumByCode(code)) code = newAlbumCode();
  const album = {
    id: newId(), code: code, clientName: booking.clientName,
    occasion: booking.packageName || 'Wedding',
    allowDownload: false, open: true, createdAt: nowIso(), photos: []
  };
  db.albums.unshift(album);
  booking.albumCode = code;
  logActivity('album', 'Album created from booking for ' + booking.clientName, code, booking.clientName);
  saveDb();
  ok(res, { album: publicAlbum(album) });
}

async function apiStudioCreatePackage(req, res, body) {
  if (!requireStudio(req, body)) return unauth(res);
  const name = String((body && body.name) || '').trim();
  const price = Number(body && body.price) || 0;
  if (!name || price < 0) return bad(res, 'Package name and a valid price are required');
  const pkg = { id: newId(), name: name, price: price, active: body && body.active !== false };
  db.packages.push(pkg);
  logActivity('package', 'Package added — ' + name + ' (' + inr(price) + ')', null, null);
  saveDb();
  ok(res, { package: pkg });
}

async function apiStudioUpdatePackage(req, res, body, id) {
  if (!requireStudio(req, body)) return unauth(res);
  const pkg = db.packages.find(function (p) { return p.id === id; });
  if (!pkg) return notFound(res, 'Package not found');
  if (body && body.name !== undefined) pkg.name = String(body.name).trim() || pkg.name;
  if (body && body.price !== undefined) pkg.price = Math.max(0, Number(body.price) || 0);
  if (body && body.active !== undefined) pkg.active = Boolean(body.active);
  logActivity('package', 'Package updated — ' + pkg.name + ' (' + inr(pkg.price) + ', ' + (pkg.active ? 'Active' : 'Inactive') + ')', null, null);
  saveDb();
  ok(res, { package: pkg });
}

/* --------------------------------------------------------------------------
   API — studio notifications and portfolio
   -------------------------------------------------------------------------- */

async function apiStudioNotify(req, res, body) {
  if (!requireStudio(req, body)) return unauth(res);
  const to = String((body && body.to) || 'all');
  const message = String((body && body.message) || '').trim();
  const scheduledAt = String((body && body.scheduledAt) || '').trim();
  if (!message) return bad(res, 'Message is required');
  if (to !== 'all' && !findAlbumByCode(to)) return bad(res, 'Unknown album code');
  const when = scheduledAt ? new Date(scheduledAt) : new Date();
  if (isNaN(when.getTime())) return bad(res, 'Invalid date');
  const n = {
    id: newId(), to: to, message: message,
    scheduledAt: when.toISOString(), sentAt: when.getTime() <= Date.now() ? nowIso() : null,
    createdAt: nowIso()
  };
  db.notifications.unshift(n);
  const target = to === 'all' ? 'all clients' : (findAlbumByCode(to).clientName);
  logActivity('notification', 'Notification ' + (n.sentAt ? 'sent to ' : 'scheduled for ') + target + ' — "' + message.slice(0, 80) + '"', to === 'all' ? null : to, to === 'all' ? null : target);
  saveDb();
  ok(res, { notification: n });
}

async function apiStudioPortfolioAdd(req, res, body) {
  if (!requireStudio(req, body)) return unauth(res);
  const category = String((body && body.category) || 'Wedding').trim();
  const name = String((body && body.name) || 'Portfolio Photo').trim().slice(0, 120);
  const mime = String((body && body.mime) || '');
  const data = String((body && body.data) || '');
  if (!data) return bad(res, 'Photo data is required');
  let saved;
  try { saved = savePhotoFile(newId(), mime, data); }
  catch (e) { return bad(res, e.message); }
  const item = {
    id: saved.file.split('.')[0], category: category, name: name, file: saved.file,
    visible: true, order: db.portfolio.length, createdAt: nowIso()
  };
  db.portfolio.push(item);
  logActivity('portfolio', 'Portfolio photo added — ' + category, null, null);
  saveDb();
  ok(res, { item: publicPortfolioItem(item) });
}

async function apiStudioPortfolioUpdate(req, res, body, id) {
  if (!requireStudio(req, body)) return unauth(res);
  const item = findPortfolioPhoto(id);
  if (!item) return notFound(res, 'Portfolio photo not found');
  if (body && body.visible !== undefined) item.visible = Boolean(body.visible);
  if (body && body.order !== undefined) item.order = Number(body.order) || 0;
  if (body && body.category !== undefined) item.category = String(body.category).trim() || item.category;
  saveDb();
  ok(res, { item: publicPortfolioItem(item) });
}

async function apiStudioPortfolioDelete(req, res, body, id) {
  if (!requireStudio(req, body)) return unauth(res);
  const idx = db.portfolio.findIndex(function (p) { return p.id === id; });
  if (idx < 0) return notFound(res, 'Portfolio photo not found');
  const item = db.portfolio[idx];
  db.portfolio.splice(idx, 1);
  try { fs.unlinkSync(path.join(PHOTOS_DIR, item.file)); } catch (e) { /* already gone */ }
  saveDb();
  ok(res, {});
}

/* --------------------------------------------------------------------------
   API — Web Share Target (photos shared from the phone gallery)
   The OS posts the shared files to /share as multipart/form-data. The
   server saves them as pending shares and redirects back to the app.
   Nothing is filed into an album automatically — the studio chooses the
   album in the dashboard, so a photo can never land in the wrong album.
   -------------------------------------------------------------------------- */

const SHARE_MAX_BYTES = 32 * 1024 * 1024; // 32 MB per share (several photos)
const SHARE_MAX_FILES = 10;

async function apiShareReceive(req, res) {
  let buf;
  try { buf = await readBufferBody(req, SHARE_MAX_BYTES); }
  catch (e) {
    res.writeHead(303, { Location: '/?shared=0' });
    return res.end();
  }
  let parts;
  try { parts = parseMultipart(buf, req.headers['content-type'] || ''); }
  catch (e) {
    res.writeHead(303, { Location: '/?shared=0' });
    return res.end();
  }
  const fields = {};
  const files = [];
  parts.forEach(function (p) {
    if (p.filename) files.push(p);
    else fields[p.name] = p.data.toString('utf8');
  });
  let saved = 0;
  files.slice(0, SHARE_MAX_FILES).forEach(function (f) {
    if (!/^image\//.test(f.mime)) return; // only photos, never other files
    if (f.data.length === 0 || f.data.length > MAX_PHOTO_BYTES) return;
    try {
      const id = newId();
      const savedFile = savePhotoBuffer(id, f.mime, f.data);
      db.pendingShares.push({
        id: id,
        name: (f.filename || 'Shared photo').slice(0, 120),
        file: savedFile.file, size: savedFile.size, mime: f.mime,
        title: (fields.title || '').slice(0, 200),
        text: (fields.text || '').slice(0, 500),
        at: nowIso()
      });
      saved++;
    } catch (e) { /* skip a file we cannot store */ }
  });
  if (saved > 0) saveDb();
  res.writeHead(303, { Location: saved > 0 ? '/?shared=1' : '/?shared=0' });
  res.end();
}

/* Serve a pending-share thumbnail — studio only. Pending photos belong to
   no album yet, so they cannot go through the album photo route. */
function serveSharePhoto(req, res, id) {
  const token = new URL(req.url, 'http://localhost').searchParams.get('token') || '';
  if (!token || !validSession('studio', token)) return unauth(res, 'Please sign in to view this photo');
  const share = db.pendingShares.find(function (s) { return s.id === id; });
  if (!share) return notFound(res, 'Shared photo not found');
  const filePath = path.join(PHOTOS_DIR, share.file);
  if (!fs.existsSync(filePath)) return notFound(res, 'Photo file missing');
  const buf = fs.readFileSync(filePath);
  res.writeHead(200, {
    'Content-Type': photoContentType(share.file),
    'Content-Length': buf.length,
    'Cache-Control': 'private, max-age=3600'
  });
  res.end(buf);
}

async function apiStudioFileShare(req, res, body) {
  if (!requireStudio(req, body)) return unauth(res);
  const shareId = String((body && body.shareId) || '');
  const code = String((body && body.code) || '').trim().toUpperCase();
  const idx = db.pendingShares.findIndex(function (s) { return s.id === shareId; });
  if (idx < 0) return notFound(res, 'Shared photo not found');
  const album = findAlbumByCode(code);
  if (!album) return notFound(res, 'Album not found');
  const share = db.pendingShares[idx];
  const photo = { id: share.id, name: share.name, file: share.file, size: share.size, uploadedAt: nowIso() };
  album.photos.push(photo);
  db.pendingShares.splice(idx, 1);
  logActivity('photo', 'Shared photo added to ' + album.clientName + ' — ' + share.name, code, album.clientName);
  saveDb();
  ok(res, { photo: { id: photo.id, name: photo.name } });
}

async function apiStudioDiscardShare(req, res, body) {
  if (!requireStudio(req, body)) return unauth(res);
  const shareId = String((body && body.shareId) || '');
  const idx = db.pendingShares.findIndex(function (s) { return s.id === shareId; });
  if (idx < 0) return notFound(res, 'Shared photo not found');
  const share = db.pendingShares[idx];
  db.pendingShares.splice(idx, 1);
  try { fs.unlinkSync(path.join(PHOTOS_DIR, share.file)); } catch (e) { /* file already gone */ }
  saveDb();
  ok(res, {});
}

async function apiPortfolioPublic(req, res) {
  const items = db.portfolio.filter(function (p) { return p.visible; })
    .sort(function (a, b) { return (a.order - b.order) || (new Date(a.createdAt) - new Date(b.createdAt)); })
    .map(publicPortfolioItem);
  ok(res, { photos: items });
}

/* --------------------------------------------------------------------------
   API — customer side
   -------------------------------------------------------------------------- */

async function apiCustomerSignin(req, res, body) {
  const code = String((body && body.code) || '').trim().toUpperCase();
  const album = findAlbumByCode(code);
  if (!album) return notFound(res, 'Album not found. Please check the code.');
  if (!album.open) return bad(res, 'This album is currently closed. Please contact the studio.');
  const token = createSession('customer', { code: album.code });
  db.alerts.unshift({ id: newId(), code: album.code, clientName: album.clientName, at: nowIso() });
  if (db.alerts.length > 200) db.alerts.length = 200;
  logActivity('login', album.clientName + ' signed in to their album', album.code, album.clientName);
  saveDb();
  ok(res, { token: token, album: publicAlbum(album) });
}

async function apiCustomerMe(req, res, body) {
  const auth = requireCustomer(req, body);
  if (!auth) return unauth(res, 'Please sign in with your album code');
  const album = auth.album;
  const myActivity = db.activity.filter(function (a) { return a.code === album.code; }).slice(0, 20);
  const myDownloads = db.downloads.filter(function (d) { return d.code === album.code; }).slice(0, 100);
  const myFavourites = db.favourites.filter(function (f) { return f.code === album.code; }).map(function (f) { return f.photoId; });
  ok(res, {
    album: publicAlbum(album),
    notifications: visibleNotificationsFor(album.code),
    activity: myActivity,
    downloads: myDownloads,
    favourites: myFavourites,
    shootStatus: shootStatusFor(album)
  });
}

async function apiCustomerSignout(req, res, body) {
  dropSession('customer', tokenFrom(req, body));
  ok(res, {});
}

async function apiCustomerFavourite(req, res, body) {
  const auth = requireCustomer(req, body);
  if (!auth) return unauth(res, 'Please sign in with your album code');
  const photoId = String((body && body.photoId) || '');
  const fav = Boolean(body && body.fav);
  if (!findAlbumPhoto(auth.album, photoId)) return notFound(res, 'Photo not found in your album');
  const idx = db.favourites.findIndex(function (f) { return f.code === auth.album.code && f.photoId === photoId; });
  if (fav && idx < 0) {
    db.favourites.push({ code: auth.album.code, photoId: photoId, at: nowIso() });
    logActivity('favourite', auth.album.clientName + ' marked a photo as favourite', auth.album.code, auth.album.clientName);
  } else if (!fav && idx >= 0) {
    db.favourites.splice(idx, 1);
  }
  saveDb();
  ok(res, { favourites: db.favourites.filter(function (f) { return f.code === auth.album.code; }).map(function (f) { return f.photoId; }) });
}

async function apiCustomerRating(req, res, body) {
  const auth = requireCustomer(req, body);
  if (!auth) return unauth(res, 'Please sign in with your album code');
  const rating = Number(body && body.rating) || 0;
  const review = String((body && body.review) || '').trim().slice(0, 500);
  if (rating < 1 || rating > 5) return bad(res, 'Rating must be between 1 and 5');
  db.ratings.unshift({ code: auth.album.code, rating: rating, review: review, at: nowIso() });
  logActivity('rating', auth.album.clientName + ' rated the studio ' + rating + ' out of 5', auth.album.code, auth.album.clientName);
  saveDb();
  ok(res, {});
}

/* Records a download in the server-side history and returns the entry.
   The tag is decided by the studio's Allow setting — never by the client. */
async function apiCustomerDownloadLog(req, res, body) {
  const auth = requireCustomer(req, body);
  if (!auth) return unauth(res, 'Please sign in with your album code');
  const photoId = String((body && body.photoId) || '');
  const photo = findAlbumPhoto(auth.album, photoId);
  if (!photo) return notFound(res, 'Photo not found in your album');
  const tag = auth.album.allowDownload ? 'Original' : 'Watermark';
  logDownload(auth.album.code, auth.album.clientName, photo.id, photo.name, tag);
  logActivity('download', auth.album.clientName + ' downloaded a photo (' + tag + ') — ' + photo.name, auth.album.code, auth.album.clientName);
  ok(res, { entry: db.downloads[0] });
}

async function apiCustomerDownloadRemove(req, res, body) {
  const auth = requireCustomer(req, body);
  if (!auth) return unauth(res, 'Please sign in with your album code');
  const id = String((body && body.id) || '');
  const idx = db.downloads.findIndex(function (d) { return d.id === id && d.code === auth.album.code; });
  if (idx < 0) return notFound(res, 'Download entry not found');
  db.downloads.splice(idx, 1);
  saveDb();
  ok(res, {});
}

async function apiCustomerDownloadClear(req, res, body) {
  const auth = requireCustomer(req, body);
  if (!auth) return unauth(res, 'Please sign in with your album code');
  db.downloads = db.downloads.filter(function (d) { return d.code !== auth.album.code; });
  saveDb();
  ok(res, {});
}

async function apiCustomerBookingRequest(req, res, body) {
  // The request comes from inside a signed-in album, so the client is
  // already identified — the phone number is optional, not required.
  const auth = requireCustomer(req, body);
  if (!auth) return unauth(res, 'Please sign in with your album code');
  const album = auth.album;
  const name = album.clientName;
  const phone = String((body && body.phone) || '').trim();
  const occasion = String((body && body.occasion) || album.occasion || 'Wedding').trim();
  const date = String((body && body.date) || '').trim();
  const message = String((body && body.message) || '').trim().slice(0, 500);
  if (!date) return bad(res, 'Please choose a preferred date');
  const r = {
    id: newId(), name: name, phone: phone, occasion: occasion, date: date,
    message: message, code: album.code, at: nowIso(), status: 'new'
  };
  db.bookingRequests.unshift(r);
  logActivity('booking', 'New booking request from ' + name + ' — ' + occasion + ', ' + fmtDate(date), album.code, name);
  saveDb();
  ok(res, { id: r.id });
}

/* --------------------------------------------------------------------------
   Photo serving — album photos need a valid token; portfolio is public
   -------------------------------------------------------------------------- */

function servePhoto(req, res, id) {
  const url = new URL(req.url, 'http://localhost');
  const token = url.searchParams.get('token') || '';
  // Portfolio photos are public samples.
  const pf = findPortfolioPhoto(id);
  let file = null;
  if (pf) {
    file = pf.file;
  } else {
    // Album photo: find the album that owns it, then check the token.
    let owner = null, photo = null;
    for (const a of db.albums) {
      const p = a.photos.find(function (x) { return x.id === id; });
      if (p) { owner = a; photo = p; break; }
    }
    if (!owner) return notFound(res, 'Photo not found');
    const studioOk = token && validSession('studio', token);
    const cust = token ? validSession('customer', token) : null;
    const custOk = cust && cust.code === owner.code;
    if (!studioOk && !custOk) return unauth(res, 'Please sign in to view this photo');
    file = photo.file;
  }
  const filePath = path.join(PHOTOS_DIR, file);
  if (!fs.existsSync(filePath)) return notFound(res, 'Photo file missing');
  const buf = fs.readFileSync(filePath);
  res.writeHead(200, {
    'Content-Type': photoContentType(file),
    'Content-Length': buf.length,
    'Cache-Control': 'private, max-age=3600'
  });
  res.end(buf);
}

/* --------------------------------------------------------------------------
   PWA — manifest and service worker
   -------------------------------------------------------------------------- */

const MANIFEST = {
  name: 'DS Productions',
  short_name: 'DS Productions',
  description: 'DS Productions Photography Studio — client galleries, bookings and studio management.',
  lang: 'en',
  start_url: '/',
  scope: '/',
  display: 'standalone',
  orientation: 'portrait',
  background_color: '#f5f1ea',
  theme_color: '#1c1c1e',
  icons: [
    { src: '/icon-192.png', sizes: '192x192', type: 'image/png', purpose: 'any' },
    { src: '/icon-512.png', sizes: '512x512', type: 'image/png', purpose: 'any' },
    { src: '/icon-192-maskable.png', sizes: '192x192', type: 'image/png', purpose: 'maskable' },
    { src: '/icon-512-maskable.png', sizes: '512x512', type: 'image/png', purpose: 'maskable' }
  ],
  // Web Share Target — share photos from the phone gallery straight into
  // the app. Android sends them as a multipart POST to /share; the server
  // files them as pending shares for the studio to place into an album.
  // If the platform does not support it, the app works exactly as before.
  share_target: {
    action: '/share',
    method: 'POST',
    enctype: 'multipart/form-data',
    params: {
      title: 'title',
      text: 'text',
      url: 'url',
      files: [{ name: 'photos', accept: ['image/*'] }]
    }
  }
};

const SW_JS = [
  "'use strict';",
  "var CACHE = 'ds-productions-v3';",
  "var SHELL = ['/', '/manifest.webmanifest', '/icon-192.png', '/icon-512.png', '/icon-192-maskable.png', '/icon-512-maskable.png'];",
  "self.addEventListener('install', function (e) {",
  "  e.waitUntil(caches.open(CACHE).then(function (c) { return c.addAll(SHELL); }).then(function () { return self.skipWaiting(); }));",
  "});",
  "self.addEventListener('activate', function (e) {",
  "  e.waitUntil(caches.keys().then(function (keys) {",
  "    return Promise.all(keys.filter(function (k) { return k !== CACHE; }).map(function (k) { return caches.delete(k); }));",
  "  }).then(function () { return self.clients.claim(); }));",
  "});",
  "self.addEventListener('fetch', function (e) {",
  "  if (e.request.method !== 'GET') return;",
  "  var url = new URL(e.request.url);",
  "  if (url.pathname.indexOf('/api/') === 0) return; // never cache API calls",
  "  e.respondWith(caches.match(e.request).then(function (hit) {",
  "    return hit || fetch(e.request).then(function (res) {",
  "      var copy = res.clone();",
  "      caches.open(CACHE).then(function (c) { c.put(e.request, copy); });",
  "      return res;",
  "    }).catch(function () { return caches.match('/'); });",
  "  }));",
  "});",
  "/* Background Sync — when an upload was queued while offline, the page",
  "   registers a 'ds-uploads' sync. The browser fires this when the",
  "   connection returns, even if the app is in the background. The",
  "   worker cannot read the page's storage, so it simply wakes every",
  "   open app tab and asks it to send the queued photos. If no tab is",
  "   open, the queue is still sent the next time the app opens. */",
  "self.addEventListener('sync', function (e) {",
  "  if (e.tag !== 'ds-uploads') return;",
  "  e.waitUntil(self.clients.matchAll({ includeUncontrolled: true }).then(function (clients) {",
  "    clients.forEach(function (c) { c.postMessage({ type: 'ds-flush-uploads' }); });",
  "  }));",
  "});",
  ""
].join('\n');

/* --------------------------------------------------------------------------
   The app page.
   IMPORTANT — this string is held in String.raw on purpose. The previous
   version broke because escaped quotes inside a normal template literal
   collapsed when served, which made the whole script fail to parse. With
   String.raw, backslashes survive exactly as written, so the client
   JavaScript below parses cleanly. Two rules are still enforced in this
   block: no backticks and no ${ ... } sequences anywhere inside it.
   -------------------------------------------------------------------------- */

const PAGE = String.raw`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>DS Productions — Photography Studio</title>
<meta name="description" content="DS Productions Photography Studio — client galleries, bookings and studio management.">
<meta name="theme-color" content="#1c1c1e">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<meta name="apple-mobile-web-app-title" content="DS Productions">
<link rel="manifest" href="/manifest.webmanifest">
<link rel="icon" href="/icon-192.png">
<link rel="apple-touch-icon" href="/icon-192.png">
<style>
:root{
  --bg:#f2f2f7; --card:#ffffff; --text:#1c1c1e; --muted:#6e6e73;
  --gold:#a8842a; --gold-bright:#c9a227; --gold-soft:#f3ead0; --ivory:#f5f1ea;
  --line:rgba(60,60,67,.14); --bar:rgba(255,255,255,.78); --bar-dark:rgba(28,28,30,.78);
  --shadow:0 10px 30px rgba(0,0,0,.10); --shadow-sm:0 2px 10px rgba(0,0,0,.08);
  --danger:#c0392b; --green:#1e7d32; --radius:20px;
}
[data-theme="dark"]{
  --bg:#000000; --card:#1c1c1e; --text:#f5f5f7; --muted:#98989d;
  --gold:#c9a227; --gold-soft:#2c2716; --line:rgba(255,255,255,.16);
  --bar:rgba(28,28,30,.78); --shadow:0 10px 30px rgba(0,0,0,.55); --shadow-sm:0 2px 10px rgba(0,0,0,.5);
}
*{box-sizing:border-box; -webkit-tap-highlight-color:transparent}
html,body{margin:0; padding:0}
body{
  font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text","Segoe UI",Roboto,Helvetica,Arial,sans-serif;
  background:var(--bg); color:var(--text); font-size:16px; line-height:1.45;
  min-height:100vh;
}
.hidden{display:none !important}
button{font-family:inherit; cursor:pointer}
input,select,textarea{font-family:inherit; font-size:16px}
img{display:block; max-width:100%}
a{color:var(--gold)}

/* ---------- Top bar (frosted) ---------- */
.topbar{
  position:sticky; top:0; z-index:40;
  display:flex; align-items:center; justify-content:space-between;
  padding:calc(10px + env(safe-area-inset-top)) 18px 10px;
  background:var(--bar); backdrop-filter:blur(20px) saturate(180%); -webkit-backdrop-filter:blur(20px) saturate(180%);
  border-bottom:1px solid var(--line);
}
.brand{display:flex; align-items:center; gap:10px}
.brand .mark{
  width:38px; height:38px; border-radius:12px; background:#1c1c1e; color:#c9a227;
  display:flex; align-items:center; justify-content:center; font-weight:800; letter-spacing:.5px; font-size:15px;
  box-shadow:var(--shadow-sm);
}
.brand .name{font-weight:800; font-size:17px; letter-spacing:.2px}
.brand .sub{font-size:11px; color:var(--muted); letter-spacing:2px; text-transform:uppercase}
.iconbtn{
  width:38px; height:38px; border-radius:50%; border:1px solid var(--line);
  background:var(--card); color:var(--text); font-size:18px; line-height:1;
  display:flex; align-items:center; justify-content:center;
}

/* ---------- Layout ---------- */
.wrap{max-width:640px; margin:0 auto; padding:18px 16px 120px}
h1.title{font-size:34px; line-height:1.1; margin:6px 0 4px; letter-spacing:-.5px}
h2.stitle{font-size:22px; margin:18px 0 10px}
.subtitle{color:var(--muted); font-size:15px; margin:0 0 14px}
.card{
  background:var(--card); border-radius:var(--radius); box-shadow:var(--shadow-sm);
  padding:16px; margin:0 0 14px; border:1px solid var(--line);
}
.card h3{margin:0 0 6px; font-size:17px}
.card p{margin:0 0 10px; color:var(--muted); font-size:14px}
.row{display:flex; align-items:center; gap:10px}
.row.between{justify-content:space-between}
.grow{flex:1}
.muted{color:var(--muted); font-size:13px}
.small{font-size:13px}
.center{text-align:center}
.mt{margin-top:14px}.mb{margin-bottom:14px}

/* ---------- Buttons & inputs ---------- */
.btn{
  display:inline-flex; align-items:center; justify-content:center; gap:8px;
  border:none; border-radius:14px; padding:13px 18px; font-size:16px; font-weight:700;
  transition:transform .12s ease, box-shadow .12s ease, opacity .12s ease;
}
.btn:active{transform:scale(.97)}
.btn-gold{background:linear-gradient(180deg,#d4af37,#a8842a); color:#fff; box-shadow:0 6px 16px rgba(168,132,42,.35)}
.btn-dark{background:#1c1c1e; color:#f5f5f7}
.btn-ghost{background:transparent; color:var(--gold); border:1px solid var(--gold)}
.btn-danger{background:transparent; color:var(--danger); border:1px solid var(--danger)}
.btn-block{width:100%}
.btn-sm{padding:9px 13px; font-size:14px; border-radius:11px}
.btn[disabled]{opacity:.5}
.input,select.input,textarea.input{
  width:100%; padding:13px 14px; border-radius:14px; border:1px solid var(--line);
  background:var(--bg); color:var(--text); outline:none;
}
.input:focus{border-color:var(--gold); box-shadow:0 0 0 3px rgba(201,162,39,.25)}
label.lbl{display:block; font-size:13px; font-weight:600; color:var(--muted); margin:12px 0 6px}
.chips{display:flex; flex-wrap:wrap; gap:8px; margin:6px 0 12px}
.chip{
  padding:8px 14px; border-radius:999px; border:1px solid var(--line);
  background:var(--card); color:var(--text); font-size:14px; font-weight:600;
}
.chip.on{background:#1c1c1e; color:#f5f5f7; border-color:#1c1c1e}

/* iOS-style switch */
.switch{position:relative; width:52px; height:32px; flex:none}
.switch input{opacity:0; width:0; height:0}
.switch .track{
  position:absolute; inset:0; border-radius:999px; background:#d1d1d6; transition:background .2s;
}
.switch .track:before{
  content:""; position:absolute; width:28px; height:28px; left:2px; top:2px; border-radius:50%;
  background:#fff; box-shadow:0 2px 6px rgba(0,0,0,.25); transition:transform .2s;
}
.switch input:checked + .track{background:#34c759}
.switch input:checked + .track:before{transform:translateX(20px)}

/* ---------- Hero (light 3D) ---------- */
.hero{
  border-radius:26px; padding:26px 20px 20px; margin:0 0 16px;
  background:linear-gradient(160deg,#26262b,#101012 60%,#1d1a12);
  color:#f5f5f7; box-shadow:var(--shadow); overflow:hidden; position:relative;
  transform:perspective(900px) rotateX(3deg) rotateY(-4deg);
  transition:transform .3s ease;
}
.hero:hover{transform:perspective(900px) rotateX(0deg) rotateY(0deg)}
.hero .ring{
  position:absolute; right:-46px; top:-46px; width:170px; height:170px; border-radius:50%;
  border:26px solid rgba(201,162,39,.28);
}
.hero h1{font-size:30px; margin:0 0 4px; letter-spacing:-.5px}
.hero p{margin:0 0 14px; color:rgba(245,245,247,.72); font-size:14px}
.hero .ds{font-size:52px; font-weight:800; color:#c9a227; letter-spacing:2px; line-height:1}
.lift{transition:transform .15s ease, box-shadow .15s ease}
.lift:active{transform:translateY(1px) scale(.985)}

/* ---------- Photo grid & lightbox ---------- */
.grid{display:grid; grid-template-columns:repeat(3,1fr); gap:8px}
.ph{position:relative; border-radius:14px; overflow:hidden; aspect-ratio:1; cursor:pointer; box-shadow:var(--shadow-sm);
  background:linear-gradient(110deg,#d8d8de 30%,#ececf0 45%,#d8d8de 60%); background-size:200% 100%; animation:shimmer 1.8s linear infinite}
@keyframes shimmer{to{background-position:-200% 0}}
.ph img{width:100%; height:100%; object-fit:cover}
/* Blur-up placeholder: gallery photos start soft and blurred over the
   shimmer, then sharpen smoothly once loaded — big albums feel fast
   on slow phones instead of popping in blank. */
img.phimg{filter:blur(14px) scale(1.06); opacity:.55; transition:filter .55s ease, opacity .55s ease}
img.phimg.loaded{filter:none; opacity:1}
.ph .fav{
  position:absolute; top:6px; right:6px; width:28px; height:28px; border-radius:50%;
  background:rgba(0,0,0,.45); color:#fff; border:none; font-size:15px; line-height:1;
}
.ph .fav.on{color:#ff375f}
.ph .wm{
  position:absolute; left:6px; bottom:6px; font-size:10px; font-weight:700; letter-spacing:.5px;
  background:rgba(0,0,0,.5); color:#fff; padding:2px 6px; border-radius:6px;
}
.lightbox{
  position:fixed; inset:0; z-index:80; background:rgba(0,0,0,.92);
  display:flex; flex-direction:column; align-items:center; justify-content:center; padding:16px;
}
.lightbox img{max-width:100%; max-height:76vh; border-radius:14px; object-fit:contain}
.lb-bar{display:flex; align-items:center; gap:12px; margin-top:14px; color:#fff}
.lb-bar .btn{background:rgba(255,255,255,.14); color:#fff; border:none; border-radius:999px; padding:10px 16px; font-weight:700}
.counter{color:rgba(255,255,255,.8); font-size:14px}
.lb-close{position:absolute; top:calc(14px + env(safe-area-inset-top)); right:16px; background:rgba(255,255,255,.16); color:#fff; border:none; width:38px; height:38px; border-radius:50%; font-size:18px}

/* ---------- Bottom pill tab bar ---------- */
.tabbar{
  position:fixed; left:50%; transform:translateX(-50%); bottom:calc(14px + env(safe-area-inset-bottom)); z-index:50;
  display:flex; gap:2px; padding:6px; border-radius:999px;
  background:var(--bar); backdrop-filter:blur(20px) saturate(180%); -webkit-backdrop-filter:blur(20px) saturate(180%);
  border:1px solid var(--line); box-shadow:var(--shadow); max-width:calc(100vw - 20px);
}
.tabbar button{
  border:none; background:transparent; color:var(--muted); font-size:12px; font-weight:700;
  padding:9px 13px; border-radius:999px; white-space:nowrap;
}
.tabbar button.on{background:#1c1c1e; color:#f5f5f7}
.tabbar .badge{
  display:inline-block; min-width:18px; padding:1px 5px; border-radius:999px;
  background:#c9a227; color:#fff; font-size:11px; margin-left:4px;
}

/* ---------- Lists, steps, FAQ ---------- */
.item{display:flex; gap:12px; align-items:flex-start; padding:12px 0; border-bottom:1px solid var(--line)}
.item:last-child{border-bottom:none}
.item .thumb{width:56px; height:56px; border-radius:12px; object-fit:cover; flex:none; background:#d8d8de}
.dot{width:10px; height:10px; border-radius:50%; background:#c9a227; margin-top:5px; flex:none}
.dot.grey{background:#c7c7cc}
.steps{display:flex; flex-direction:column; gap:0}
.step{display:flex; gap:12px; align-items:flex-start}
.step .rail{display:flex; flex-direction:column; align-items:center}
.step .ball{
  width:26px; height:26px; border-radius:50%; background:#e5e5ea; color:#6e6e73;
  display:flex; align-items:center; justify-content:center; font-size:13px; font-weight:800; flex:none;
}
.step.done .ball{background:#34c759; color:#fff}
.step .line-v{width:2px; height:22px; background:var(--line)}
.step .txt{padding-bottom:16px}
.step .txt b{display:block; font-size:15px}
.step .txt span{font-size:13px; color:var(--muted)}
.faq{border-bottom:1px solid var(--line); padding:12px 0}
.faq b{font-size:15px}
.faq p{margin:6px 0 0; color:var(--muted); font-size:14px}
.tag{
  display:inline-block; font-size:11px; font-weight:800; letter-spacing:.4px; text-transform:uppercase;
  padding:3px 8px; border-radius:999px; background:var(--gold-soft); color:var(--gold);
}
.tag.green{background:#e3f3e5; color:var(--green)}
.tag.red{background:#fbe9e7; color:var(--danger)}
.notice{
  border-radius:16px; padding:13px 14px; margin:0 0 14px; font-size:14px;
  background:#fff8e1; color:#6d4c00; border:1px solid #f0dc9a;
}
[data-theme="dark"] .notice{background:#2c2716; color:#f0d98c; border-color:#4a3f1c}
.stars{font-size:26px; letter-spacing:4px}
.stars button{background:none; border:none; color:#c7c7cc; font-size:28px; padding:0 2px}
.stars button.on{color:#c9a227}
.qrbox{background:#fff; padding:12px; border-radius:16px; display:inline-block; box-shadow:var(--shadow-sm)}
.qrbox canvas{display:block}
.toast{
  position:fixed; left:50%; transform:translateX(-50%) translateY(20px); bottom:96px; z-index:90;
  background:#1c1c1e; color:#f5f5f7; padding:12px 18px; border-radius:999px; font-size:14px; font-weight:600;
  opacity:0; pointer-events:none; transition:opacity .2s, transform .2s; box-shadow:var(--shadow);
}
.toast.show{opacity:1; transform:translateX(-50%) translateY(0)}
.modal{
  position:fixed; inset:0; z-index:70; background:rgba(0,0,0,.55);
  display:flex; align-items:flex-end; justify-content:center;
}
.modal .sheet{
  background:var(--card); color:var(--text); width:100%; max-width:640px; max-height:88vh; overflow:auto;
  border-radius:26px 26px 0 0; padding:20px 18px calc(24px + env(safe-area-inset-bottom));
}
.scanner video{width:100%; border-radius:16px; background:#000}
.kv{display:flex; justify-content:space-between; gap:12px; padding:9px 0; border-bottom:1px solid var(--line); font-size:14px}
.kv:last-child{border-bottom:none}
.kv b{text-align:right}
.progress{height:8px; border-radius:999px; background:#e5e5ea; overflow:hidden}
.progress i{display:block; height:100%; background:linear-gradient(90deg,#d4af37,#a8842a)}

/* ---------- Splash ---------- */
#splash{
  position:fixed; inset:0; z-index:200; background:#0b0b0c; color:#f5f5f7;
  display:flex; align-items:center; justify-content:center; flex-direction:column;
  animation:splashBg 4.2s ease forwards; cursor:pointer;
}
@keyframes splashBg{0%{background:#0b0b0c}70%{background:#0b0b0c}100%{background:#f5f1ea}}
#splash .stage{position:relative; width:280px; height:280px; display:flex; align-items:center; justify-content:center}
#splash .shutter{position:absolute; inset:0; display:flex; align-items:center; justify-content:center; animation:shutterOut .4s ease 1.5s forwards}
#splash .shutter .ring{width:96px; height:96px; border-radius:50%; border:3px solid rgba(245,245,247,.85); display:flex; align-items:center; justify-content:center; animation:shutterPress .55s ease .8s both}
#splash .shutter .btn{width:62px; height:62px; border-radius:50%; background:#c9a227; box-shadow:0 0 0 8px rgba(201,162,39,.18)}
@keyframes shutterPress{0%{transform:scale(1)}40%{transform:scale(.82)}100%{transform:scale(1)}}
@keyframes shutterOut{to{opacity:0}}
#splash .flash{
  position:absolute; width:340px; height:340px; border-radius:50%; pointer-events:none; opacity:0;
  background:radial-gradient(circle, rgba(255,214,120,.85) 0%, rgba(255,190,80,.35) 35%, rgba(255,190,80,0) 70%);
  animation:flashGlow .7s ease 1.05s both;
}
@keyframes flashGlow{0%{opacity:0; transform:scale(.6)}25%{opacity:.95; transform:scale(1)}100%{opacity:0; transform:scale(1.25)}}
#splash .letters{position:absolute; inset:0; display:flex; align-items:center; justify-content:center; gap:0}
#splash .letters .s{
  font-size:120px; font-weight:800; line-height:1; color:#f5f5f7; opacity:0;
  animation:sIn .5s ease 1.7s both, sColor .6s ease 3.4s forwards;
}
@keyframes sIn{from{opacity:0; transform:scale(.7)}to{opacity:1; transform:scale(1)}}
@keyframes sColor{to{color:#a8842a}}
#splash .lockup{position:absolute; left:0; right:0; bottom:-8px; text-align:center; opacity:0; animation:lockIn .6s ease 2.9s both}
@keyframes lockIn{from{opacity:0; transform:translateY(10px)}to{opacity:1; transform:translateY(0)}}
#splash .lockup .the{font-size:13px; letter-spacing:6px; color:#c9a227; font-weight:700}
#splash .lockup .name{font-size:26px; font-weight:800; letter-spacing:3px; color:#f5f5f7; margin:2px 0; animation:lockColor .6s ease 3.4s forwards}
@keyframes lockColor{to{color:#1c1c1e}}
#splash .lockup .tag{font-size:12px; letter-spacing:4px; color:#6e6e73; text-transform:uppercase}
#splash .skip{position:absolute; bottom:calc(26px + env(safe-area-inset-bottom)); font-size:13px; color:rgba(245,245,247,.65); letter-spacing:1px}
@media (max-width:380px){ .tabbar button{padding:9px 9px} h1.title{font-size:30px} }
</style>
</head>
<body>

<!-- ======================= SPLASH ======================= -->
<div id="splash" role="button" aria-label="Tap to skip intro">
  <div class="stage">
    <div class="shutter"><div class="ring"><div class="btn"></div></div></div>
    <div class="flash"></div>
    <div class="letters"><span class="s">S</span></div>
    <div class="lockup">
      <div class="the">THE</div>
      <div class="name">DS PRODUCTIONS</div>
      <div class="tag">Photography Studio</div>
    </div>
  </div>
  <div class="skip">TAP TO SKIP</div>
</div>

<div id="app" class="hidden">
  <!-- ======================= ENTRY ======================= -->
  <section id="screen-entry">
    <div class="topbar">
      <div class="brand"><div class="mark">DS</div><div><div class="name">DS Productions</div><div class="sub">Photography Studio</div></div></div>
      <button class="iconbtn" id="themeToggle" aria-label="Switch day and night mode">☾</button>
    </div>
    <div class="wrap">
      <div class="notice center" id="offlineNotice" style="display:none">You are offline. Your saved albums and photos will be available again once you are back online.</div>
      <div class="card" id="uploadQueueBar" style="display:none; border-color:#c9a86a">
        <div class="row between">
          <span id="uploadQueueText">Photos waiting for connection…</span>
          <button class="btn btn-gold btn-sm" id="btnRetryUploads">Retry Now</button>
        </div>
      </div>
      <div class="hero lift">
        <div class="ring"></div>
        <div class="ds">DS</div>
        <h1>Client Gallery</h1>
        <p>Your wedding and event photographs, in one private place. Sign in with your album code to view and download them.</p>
        <div class="chips" style="margin:0">
          <span class="chip" style="background:rgba(255,255,255,.12); color:#f5f5f7; border-color:rgba(255,255,255,.25)">Wedding</span>
          <span class="chip" style="background:rgba(255,255,255,.12); color:#f5f5f7; border-color:rgba(255,255,255,.25)">Haldi</span>
          <span class="chip" style="background:rgba(255,255,255,.12); color:#f5f5f7; border-color:rgba(255,255,255,.25)">Mehndi</span>
          <span class="chip" style="background:rgba(255,255,255,.12); color:#f5f5f7; border-color:rgba(255,255,255,.25)">Baraat</span>
          <span class="chip" style="background:rgba(255,255,255,.12); color:#f5f5f7; border-color:rgba(255,255,255,.25)">Pre-Wedding</span>
        </div>
      </div>

      <div class="card">
        <h3>Sign In</h3>
        <p>Enter the album code shared by the studio. Only your album will open.</p>
        <label class="lbl" for="albumCodeInput">Album Code</label>
        <input class="input" id="albumCodeInput" placeholder="DS-XXXXXX" autocomplete="off" autocapitalize="characters" spellcheck="false">
        <div class="row mt">
          <button class="btn btn-gold grow" id="btnCustomerSignin">Open My Album</button>
          <button class="btn btn-ghost" id="btnScanQr">Scan</button>
        </div>
        <p class="muted mt" id="entryError" style="color:var(--danger); display:none"></p>
      </div>

      <div class="center">
        <button class="btn btn-ghost btn-sm" id="btnStudioLoginLink">Studio Login</button>
      </div>
      <div class="center mt" id="installRow" style="display:none">
        <button class="btn btn-dark btn-sm" id="btnInstallApp">Install App</button>
      </div>
      <p class="muted center mt">DS Productions — professional photography for weddings and events.</p>
    </div>
  </section>

  <!-- ======================= STUDIO PIN ======================= -->
  <section id="screen-studio-auth" class="hidden">
    <div class="topbar">
      <div class="brand"><div class="mark">DS</div><div><div class="name">Studio Login</div><div class="sub">Private — Studio Only</div></div></div>
      <button class="iconbtn" id="themeToggle2" aria-label="Switch day and night mode">☾</button>
    </div>
    <div class="wrap">
      <div class="card">
        <h3 id="pinTitle">Studio Login</h3>
        <p id="pinText">Enter your 4–6 digit studio PIN to open the dashboard.</p>
        <label class="lbl" for="pinInput">Studio PIN</label>
        <input class="input" id="pinInput" type="password" inputmode="numeric" placeholder="••••••" autocomplete="off" maxlength="6">
        <button class="btn btn-dark btn-block mt" id="btnStudioAuth">Sign In</button>
        <p class="muted mt" id="pinError" style="color:var(--danger); display:none"></p>
        <button class="btn btn-ghost btn-block mt" id="btnBackToEntry">Back to Client Sign In</button>
      </div>
    </div>
  </section>

  <!-- ======================= CUSTOMER APP ======================= -->
  <section id="screen-customer" class="hidden">
    <div class="topbar">
      <div class="brand"><div class="mark">DS</div><div><div class="name" id="custTitle">My Album</div><div class="sub" id="custSub">DS Productions</div></div></div>
      <button class="iconbtn" id="themeToggle3" aria-label="Switch day and night mode">☾</button>
    </div>
    <div class="wrap">
      <div id="custNotifications"></div>

      <div class="card">
        <div class="row between">
          <div>
            <div style="font-weight:800; font-size:17px" id="custName">Client</div>
            <div class="muted" id="custCode">Customer ID —</div>
          </div>
          <span class="tag green" id="custAlbumTag">Album Open</span>
        </div>
        <button class="btn btn-ghost btn-block mt" id="btnCustomerSignout">Sign Out</button>
      </div>

      <!-- My Photos -->
      <div class="cust-page" id="page-photos">
        <h2 class="stitle">My Photos</h2>
        <div class="card" id="shootCard">
          <h3>Shoot Status</h3>
          <div class="steps" id="shootSteps"></div>
        </div>
        <div id="photoGrid" class="grid"></div>
        <p class="muted center mt" id="photoEmpty" style="display:none">No photos yet. The studio will add your photos here once they are ready.</p>
        <div class="card mt">
          <h3>Recent Activity</h3>
          <div id="custActivity"></div>
        </div>
      </div>

      <!-- My Downloads -->
      <div class="cust-page hidden" id="page-downloads">
        <h2 class="stitle">My Downloads</h2>
        <p class="subtitle">Every photo you download is saved here with its date and type. You can view it again, download it again, or remove it.</p>
        <div id="downloadsList"></div>
        <button class="btn btn-danger btn-block mt" id="btnClearDownloads">Clear All Downloads</button>
      </div>

      <!-- Portfolio -->
      <div class="cust-page hidden" id="page-portfolio">
        <h2 class="stitle">Portfolio</h2>
        <p class="subtitle">Selected work from DS Productions across weddings and events.</p>
        <div class="chips" id="portfolioFilters"></div>
        <div id="portfolioGrid" class="grid"></div>
        <p class="muted center mt" id="portfolioEmpty" style="display:none">Portfolio photos will appear here soon.</p>
      </div>

      <!-- Profile -->
      <div class="cust-page hidden" id="page-profile">
        <h2 class="stitle">Profile</h2>
        <div class="card">
          <div class="kv"><span>Client Name</span><b id="profName">—</b></div>
          <div class="kv"><span>Customer ID</span><b id="profCode">—</b></div>
          <div class="kv"><span>Occasion</span><b id="profOccasion">—</b></div>
          <div class="kv"><span>Photos in Album</span><b id="profCount">—</b></div>
        </div>
        <div class="card">
          <h3>Rate Your Experience</h3>
          <p>Your rating helps the studio serve you better.</p>
          <div class="stars" id="ratingStars">
            <button data-star="1" aria-label="1 star">★</button><button data-star="2" aria-label="2 stars">★</button><button data-star="3" aria-label="3 stars">★</button><button data-star="4" aria-label="4 stars">★</button><button data-star="5" aria-label="5 stars">★</button>
          </div>
          <textarea class="input mt" id="ratingReview" rows="3" placeholder="Write a short review (optional)"></textarea>
          <button class="btn btn-gold btn-block mt" id="btnSubmitRating">Submit Rating</button>
        </div>
        <div class="card">
          <h3>Request a Booking</h3>
          <p>Book your next shoot with the studio.</p>
          <label class="lbl">Occasion</label>
          <select class="input" id="bkOccasion">
            <option>Wedding</option><option>Haldi</option><option>Mehndi</option><option>Pre-Wedding</option><option>Baraat</option><option>Engagement</option>
          </select>
          <label class="lbl">Preferred Date</label>
          <input class="input" type="date" id="bkDate">
          <label class="lbl">Phone (optional)</label>
          <input class="input" type="tel" id="bkPhone" placeholder="Your phone number" autocomplete="tel">
          <label class="lbl">Message (optional)</label>
          <textarea class="input" id="bkMessage" rows="2" placeholder="Anything the studio should know"></textarea>
          <button class="btn btn-dark btn-block mt" id="btnBookingRequest">Send Booking Request</button>
        </div>
      </div>

      <!-- Care -->
      <div class="cust-page hidden" id="page-care">
        <h2 class="stitle">Customer Care</h2>
        <div class="card">
          <h3>Contact the Studio</h3>
          <p>Call, message or email the studio for anything about your album or booking.</p>
          <div class="kv"><span>Phone / WhatsApp</span><b><a href="tel:7987306713">79873 06713</a></b></div>
          <div class="kv"><span>Phone / WhatsApp</span><b><a href="tel:9243265197">92432 65197</a></b></div>
          <div class="kv"><span>Email</span><b><a href="mailto:sonishyam287@gmail.com">sonishyam287@gmail.com</a></b></div>
        </div>
        <div class="card">
          <h3>Frequently Asked Questions</h3>
          <div class="faq"><b>How do I open my album?</b><p>Enter the album code shared by the studio on the Sign In screen, or scan the QR code from the studio.</p></div>
          <div class="faq"><b>Why do some downloads have a watermark?</b><p>Downloads carry a small studio watermark until the studio allows the original. Once allowed, the same photo downloads without a watermark.</p></div>
          <div class="faq"><b>Can another client see my photos?</b><p>No. Each album opens only with its own code, and clients see only their own photographs.</p></div>
          <div class="faq"><b>How do I download a photo?</b><p>Open a photo, tap Download, and it is saved to My Downloads. You can download it again from there at any time.</p></div>
          <div class="faq"><b>How do I book a shoot?</b><p>Use the booking form on the Profile page, or call the studio directly on either number above.</p></div>
        </div>
      </div>
    </div>
    <nav class="tabbar" id="custTabbar">
      <button data-tab="photos" class="on">My Photos</button>
      <button data-tab="downloads">Downloads<span class="badge" id="dlBadge" style="display:none">0</span></button>
      <button data-tab="portfolio">Portfolio</button>
      <button data-tab="profile">Profile</button>
      <button data-tab="care">Care</button>
    </nav>
  </section>

  <!-- ======================= STUDIO APP ======================= -->
  <section id="screen-studio" class="hidden">
    <div class="topbar">
      <div class="brand"><div class="mark">DS</div><div><div class="name">Studio Dashboard</div><div class="sub">DS Productions — Private</div></div></div>
      <button class="iconbtn" id="themeToggle4" aria-label="Switch day and night mode">☾</button>
    </div>
    <div class="wrap">
      <div class="card">
        <div class="row between">
          <div>
            <div style="font-weight:800; font-size:17px">Studio Owner</div>
            <div class="muted">Signed in to the studio dashboard</div>
          </div>
          <span class="tag green">Studio</span>
        </div>
        <button class="btn btn-ghost btn-block mt" id="btnStudioSignout">Sign Out</button>
      </div>

      <!-- Albums -->
      <div class="studio-page" id="page-albums">
        <h2 class="stitle">Albums</h2>
        <div class="card">
          <h3>Recent Activity</h3>
          <div id="studioActivity"></div>
        </div>
        <div class="card">
          <h3>Create Album</h3>
          <p>One album per client. The client opens it with the code or QR.</p>
          <label class="lbl">Client Name</label>
          <input class="input" id="alClientName" placeholder="e.g. Dev Soni">
          <label class="lbl">Occasion</label>
          <select class="input" id="alOccasion">
            <option>Wedding</option><option>Haldi</option><option>Mehndi</option><option>Pre-Wedding</option><option>Baraat</option><option>Engagement</option>
          </select>
          <button class="btn btn-gold btn-block mt" id="btnCreateAlbum">Create Album</button>
        </div>
        <div class="card" id="sharedBox" style="display:none">
          <h3>Shared Photos</h3>
          <p>Photos shared from a phone gallery. Choose an album for each photo — nothing is filed automatically.</p>
          <div id="sharedList"></div>
        </div>
        <div id="albumList"></div>
      </div>

      <!-- Clients -->
      <div class="studio-page hidden" id="page-clients">
        <h2 class="stitle">Clients</h2>
        <div class="card">
          <div class="kv"><span>Connected Clients</span><b id="clientCount">0</b></div>
          <div class="kv"><span>Total Albums</span><b id="albumCount">0</b></div>
          <div class="kv"><span>Total Photos</span><b id="photoCount">0</b></div>
        </div>
        <div id="clientList"></div>
        <div class="card">
          <h3>Login Alerts</h3>
          <p>Every time a client signs in to their album.</p>
          <div id="alertList"></div>
        </div>
        <div class="card">
          <h3>Download History</h3>
          <p>Every photo downloaded by every client, with date and type.</p>
          <div id="studioDownloads"></div>
        </div>
      </div>

      <!-- Portfolio -->
      <div class="studio-page hidden" id="page-sportfol">
        <h2 class="stitle">Portfolio</h2>
        <div class="card">
          <h3>Add Portfolio Photo</h3>
          <label class="lbl">Category</label>
          <select class="input" id="pfCategory">
            <option>Wedding</option><option>Haldi</option><option>Mehndi</option><option>Pre-Wedding</option><option>Baraat</option><option>Engagement</option>
          </select>
          <input class="input mt" type="file" id="pfFile" accept="image/*">
          <button class="btn btn-gold btn-block mt" id="btnAddPortfolio">Add to Portfolio</button>
        </div>
        <div id="portfolioManage"></div>
      </div>

      <!-- Business -->
      <div class="studio-page hidden" id="page-business">
        <h2 class="stitle">Business</h2>
        <div class="card">
          <h3>Payment Summary</h3>
          <div class="kv"><span>Total Booked</span><b id="payTotal">Rs 0</b></div>
          <div class="kv"><span>Received</span><b id="payReceived">Rs 0</b></div>
          <div class="kv"><span>Balance Due</span><b id="payDue">Rs 0</b></div>
          <div class="progress mt"><i id="payBar" style="width:0%"></i></div>
        </div>
        <div class="card">
          <h3>New Booking</h3>
          <label class="lbl">Client Name</label>
          <input class="input" id="bkClientName" placeholder="Client name">
          <label class="lbl">Date</label>
          <input class="input" type="date" id="bkDateInput">
          <label class="lbl">Venue</label>
          <input class="input" id="bkVenue" placeholder="Venue">
          <label class="lbl">Package</label>
          <select class="input" id="bkPackage"></select>
          <label class="lbl">Advance Received (Rs)</label>
          <input class="input" type="number" id="bkAdvance" placeholder="0" min="0">
          <button class="btn btn-gold btn-block mt" id="btnCreateBooking">Create Booking</button>
        </div>
        <div class="card">
          <h3>Bookings</h3>
          <div id="bookingList"></div>
        </div>
        <div class="card">
          <h3>Package Price List</h3>
          <div id="packageList"></div>
          <div class="row mt">
            <input class="input grow" id="pkgName" placeholder="Package name">
            <input class="input" type="number" id="pkgPrice" placeholder="Price" min="0" style="width:120px">
            <button class="btn btn-dark btn-sm" id="btnAddPackage">Add</button>
          </div>
        </div>
        <div class="card">
          <h3>Booking Requests</h3>
          <p>Requests sent by clients from the app.</p>
          <div id="requestList"></div>
        </div>
      </div>

      <!-- Notify -->
      <div class="studio-page hidden" id="page-notify">
        <h2 class="stitle">Notify Clients</h2>
        <div class="card">
          <h3>Send Notification</h3>
          <p>Clients see it at the top of their album. This is an in-app notification.</p>
          <label class="lbl">Send To</label>
          <select class="input" id="ntTo"><option value="all">All Clients</option></select>
          <label class="lbl">Message</label>
          <textarea class="input" id="ntMessage" rows="3" placeholder="Write your message"></textarea>
          <div class="chips" id="ntTemplates"></div>
          <label class="lbl">Send At</label>
          <select class="input" id="ntWhen">
            <option value="now">Now</option>
            <option value="later">Scheduled date and time</option>
          </select>
          <input class="input mt" type="datetime-local" id="ntDateTime" style="display:none">
          <button class="btn btn-gold btn-block mt" id="btnSendNotify">Send Notification</button>
        </div>
        <div class="card">
          <h3>Sent Notifications</h3>
          <div id="notifyList"></div>
        </div>
      </div>

      <!-- Preview -->
      <div class="studio-page hidden" id="page-preview">
        <h2 class="stitle">Customer Preview</h2>
        <p class="subtitle">See exactly what a client sees when they open their album.</p>
        <div class="card">
          <label class="lbl">Choose Album</label>
          <select class="input" id="pvAlbum"></select>
        </div>
        <div id="previewBox"></div>
      </div>
    </div>
    <nav class="tabbar" id="studioTabbar">
      <button data-stab="albums" class="on">Albums</button>
      <button data-stab="clients">Clients</button>
      <button data-stab="sportfol">Portfolio</button>
      <button data-stab="business">Business</button>
      <button data-stab="notify">Notify</button>
      <button data-stab="preview">Preview</button>
    </nav>
  </section>

  <!-- ======================= LIGHTBOX ======================= -->
  <div id="lightbox" class="lightbox hidden">
    <button class="lb-close" id="lbClose" aria-label="Close">✕</button>
    <img id="lbImg" alt="Photo">
    <div class="lb-bar">
      <button id="lbPrev">‹ Prev</button>
      <span class="counter" id="lbCounter">1 / 1</span>
      <button id="lbNext">Next ›</button>
      <button id="lbFav">♡ Favourite</button>
      <button id="lbDownload">Download</button>
    </div>
  </div>

  <!-- ======================= SCAN (Face / QR / Photo) ======================= -->
  <div id="scanner" class="modal hidden">
    <div class="sheet">
      <h3 style="margin-top:0">Scan to Open Your Album</h3>
      <p class="muted">Three ways to open your album. Your photos never leave this device — only a small mathematical fingerprint is checked.</p>
      <div class="chips" id="scanTabs">
        <button class="chip on" data-scan="face">Face Scanner</button>
        <button class="chip" data-scan="qr">QR Scanner</button>
        <button class="chip" data-scan="photo">Photo Scanner</button>
      </div>

      <div class="scan-pane" id="scan-face">
        <p class="muted">Show your face to the camera, or choose a selfie. Matching is best-effort and works best in good light — it is not 100% perfect. If it does not match, use the QR code instead.</p>
        <div class="scanner"><video id="scanVideoFace" playsinline muted></video></div>
        <p class="muted center" id="scanFaceStatus">Camera is off. Tap Start Camera to begin.</p>
        <div class="row mt">
          <button class="btn btn-dark grow" id="btnFaceCamera">Start Camera</button>
          <button class="btn btn-gold grow" id="btnFaceCapture">Take Selfie</button>
        </div>
        <input class="input mt" type="file" id="faceFile" accept="image/*">
        <p class="muted mt">Privacy: your selfie is processed on this device only. Only a face signature is checked, and it is not saved.</p>
      </div>

      <div class="scan-pane hidden" id="scan-qr">
        <p class="muted">Point your camera at the studio QR code. If the camera is unavailable, type the code instead.</p>
        <div class="scanner"><video id="scanVideoQr" playsinline muted></video></div>
        <p class="muted center" id="scanStatus">Starting camera…</p>
        <input class="input mt" id="scanManual" placeholder="Or type the album code">
        <button class="btn btn-gold btn-block mt" id="btnScanUseCode">Use This Code</button>
      </div>

      <div class="scan-pane hidden" id="scan-photo">
        <p class="muted">Show the studio key photo (for example, the couple photo) to the camera, or choose it from your gallery. The full album opens when it matches. Best in good light — if it does not match, use the QR code instead.</p>
        <div class="scanner"><video id="scanVideoPhoto" playsinline muted></video></div>
        <p class="muted center" id="scanPhotoStatus">Camera is off. Tap Start Camera to begin.</p>
        <div class="row mt">
          <button class="btn btn-dark grow" id="btnPhotoCamera">Start Camera</button>
          <button class="btn btn-gold grow" id="btnPhotoCapture">Capture Photo</button>
        </div>
        <input class="input mt" type="file" id="photoFile" accept="image/*">
        <p class="muted mt">Privacy: your photo is processed on this device only. Only a small image fingerprint is checked, and it is not saved.</p>
      </div>

      <button class="btn btn-ghost btn-block mt" id="btnScanClose">Close</button>
    </div>
  </div>

  <div class="toast" id="toast"></div>
</div>


<script>
"use strict";
/* ================= Client application =================
   Single-page app: entry -> customer app or studio dashboard.
   Sessions are kept in localStorage as tokens; the server validates
   every token, so a token alone never grants access to another
   client's album. Sign out deletes the token on both sides.
   No template literals are used in this script (the page is embedded
   in the server with String.raw), only string concatenation. */

function $(id) { return document.getElementById(id); }
function esc(s) {
  return String(s == null ? "" : s).replace(/&/g, "&amp;").replace(/</g, "&lt;")
    .replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
function inr(n) { return "Rs " + (Number(n) || 0).toLocaleString("en-IN"); }
function fmtDate(iso) {
  if (!iso) return "";
  var d = new Date(iso);
  if (isNaN(d.getTime())) return String(iso);
  return d.toLocaleDateString("en-IN", { day: "numeric", month: "short", year: "numeric" });
}
function fmtDateTime(iso) {
  if (!iso) return "";
  var d = new Date(iso);
  if (isNaN(d.getTime())) return String(iso);
  return d.toLocaleDateString("en-IN", { day: "numeric", month: "short" }) + ", " +
    d.toLocaleTimeString("en-IN", { hour: "numeric", minute: "2-digit" });
}
var toastTimer = null;
function toast(msg) {
  var t = $("toast");
  t.textContent = msg;
  t.classList.add("show");
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(function () { t.classList.remove("show"); }, 3200);
}

/* ---- API helper (JSON in, JSON out) ---- */
function api(path, body, token) {
  var headers = { "Content-Type": "application/json" };
  if (token) headers["Authorization"] = "Bearer " + token;
  return fetch(path, {
    method: "POST",
    headers: headers,
    body: JSON.stringify(body || {})
  }).then(function (r) { return r.json(); }).catch(function () {
    // network: true lets upload code tell "no connection" apart from a
    // server error, so an offline photo can be queued instead of lost.
    return { ok: false, network: true, error: "Network error. Please check your connection and try again." };
  });
}
function apiGet(path) {
  return fetch(path).then(function (r) { return r.json(); }).catch(function () {
    return { ok: false, error: "Network error. Please check your connection and try again." };
  });
}

/* ---- Blur-up gallery images ----
   Every gallery / portfolio image carries class "phimg" and starts blurred
   over a shimmer. The load event (captured — load does not bubble) sharpens
   it; images already in the cache are caught by markLoadedImgs(). */
document.addEventListener("load", function (e) {
  var t = e.target;
  if (t && t.tagName === "IMG" && t.classList && t.classList.contains("phimg")) {
    t.classList.add("loaded");
  }
}, true);
function markLoadedImgs() {
  Array.prototype.forEach.call(document.querySelectorAll("img.phimg"), function (im) {
    if (im.complete && im.naturalWidth > 0) im.classList.add("loaded");
  });
}

/* ---- Day / night theme (remembered) ---- */
var theme = localStorage.getItem("ds_theme") || "light";
function applyTheme() {
  document.documentElement.setAttribute("data-theme", theme);
  var icon = theme === "dark" ? "☀" : "☾";
  ["themeToggle", "themeToggle2", "themeToggle3", "themeToggle4"].forEach(function (id) {
    var b = $(id); if (b) b.textContent = icon;
  });
}
function toggleTheme() {
  theme = theme === "dark" ? "light" : "dark";
  localStorage.setItem("ds_theme", theme);
  applyTheme();
}
["themeToggle", "themeToggle2", "themeToggle3", "themeToggle4"].forEach(function (id) {
  var b = $(id); if (b) b.addEventListener("click", toggleTheme);
});

/* ---- App state ---- */
var S = {
  customerToken: localStorage.getItem("ds_customer_token") || null,
  studioToken: localStorage.getItem("ds_studio_token") || null,
  album: null,
  albumMeta: null, // notifications, activity, downloads, favourites, shootStatus
  portfolio: [],
  portfolioFilter: "All",
  studio: null, // dashboard payload
  custTab: "photos",
  studioTab: "albums",
  lb: { list: [], index: 0, kind: "album" },
  scanStream: null,
  scanMode: "face",
  faceApiState: "idle", // idle | loading | ready | failed
  ratingValue: 0
};

/* ---- Screens ---- */
function showScreen(id) {
  ["screen-entry", "screen-studio-auth", "screen-customer", "screen-studio"].forEach(function (s) {
    $(s).classList.toggle("hidden", s !== id);
  });
  window.scrollTo(0, 0);
}

/* ---- Splash (~4 seconds, tap to skip) ---- */
var splashDone = false;
function hideSplash() {
  if (splashDone) return;
  splashDone = true;
  var sp = $("splash");
  sp.style.transition = "opacity .45s ease";
  sp.style.opacity = "0";
  setTimeout(function () { sp.style.display = "none"; $("app").classList.remove("hidden"); }, 450);
}
$("splash").addEventListener("click", hideSplash);
setTimeout(hideSplash, 4200);

/* ---- Entry: customer sign in ---- */
function showEntryError(msg) {
  var e = $("entryError");
  e.textContent = msg;
  e.style.display = msg ? "block" : "none";
}
function customerSignin(code) {
  var c = (code || $("albumCodeInput").value || "").trim().toUpperCase();
  if (!c) { showEntryError("Please enter your album code."); return; }
  showEntryError("");
  api("/api/customer/signin", { code: c }).then(function (r) {
    if (!r.ok) { showEntryError(r.error || "Could not open the album."); return; }
    S.customerToken = r.token;
    localStorage.setItem("ds_customer_token", r.token);
    openCustomer(r.album);
  });
}
$("btnCustomerSignin").addEventListener("click", function () { customerSignin(); });
$("albumCodeInput").addEventListener("keydown", function (e) { if (e.key === "Enter") customerSignin(); });
$("btnScanQr").addEventListener("click", function () { openScanner("face"); });
$("btnStudioLoginLink").addEventListener("click", openStudioAuth);

/* ---- Studio PIN auth ---- */
function openStudioAuth() {
  apiGet("/api/studio/status").then(function (r) {
    if (r.pinSet) {
      $("pinTitle").textContent = "Studio Login";
      $("pinText").textContent = "Enter your 4–6 digit studio PIN to open the dashboard.";
      $("btnStudioAuth").textContent = "Sign In";
    } else {
      $("pinTitle").textContent = "Set Your Studio PIN";
      $("pinText").textContent = "This is the first use. Choose a 4–6 digit PIN. Only you will know it — it is never shown anywhere.";
      $("btnStudioAuth").textContent = "Set PIN and Sign In";
    }
    $("pinError").style.display = "none";
    $("pinInput").value = "";
    showScreen("screen-studio-auth");
    setTimeout(function () { $("pinInput").focus(); }, 100);
  });
}
function studioAuth() {
  var pin = $("pinInput").value.trim();
  if (!/^[0-9]{4,6}$/.test(pin)) {
    $("pinError").textContent = "PIN must be 4 to 6 digits.";
    $("pinError").style.display = "block";
    return;
  }
  apiGet("/api/studio/status").then(function (st) {
    var path = st.pinSet ? "/api/studio/login" : "/api/studio/setup";
    return api(path, { pin: pin });
  }).then(function (r) {
    if (!r.ok) {
      $("pinError").textContent = r.error || "Could not sign in.";
      $("pinError").style.display = "block";
      return;
    }
    S.studioToken = r.token;
    localStorage.setItem("ds_studio_token", r.token);
    loadStudio();
  });
}
$("btnStudioAuth").addEventListener("click", studioAuth);
$("pinInput").addEventListener("keydown", function (e) { if (e.key === "Enter") studioAuth(); });
$("btnBackToEntry").addEventListener("click", function () { showScreen("screen-entry"); });

/* ================= QR code encoder =================
   Byte mode, error correction level M, versions 1–9 (payloads up to
   180 characters — more than any album code or app link needs).
   Pure JavaScript, no dependencies. Verified against the public
   goqr.me reference encoder during development. */
var QR_VERSIONS = [
  { total: 26, ec: 10, blocks: [16], align: [], rem: 0 },
  { total: 44, ec: 16, blocks: [28], align: [6, 18], rem: 7 },
  { total: 70, ec: 26, blocks: [44], align: [6, 22], rem: 7 },
  { total: 100, ec: 18, blocks: [32, 32], align: [6, 26], rem: 7 },
  { total: 134, ec: 24, blocks: [43, 43], align: [6, 30], rem: 7 },
  { total: 172, ec: 16, blocks: [27, 27, 27, 27], align: [6, 34], rem: 7 },
  { total: 196, ec: 18, blocks: [31, 31, 31, 31], align: [6, 22, 38], rem: 0 },
  { total: 242, ec: 22, blocks: [38, 38, 39, 39], align: [6, 24, 42], rem: 0 },
  { total: 292, ec: 22, blocks: [36, 36, 36, 36, 38], align: [6, 26, 46], rem: 0 }
];
var QR_CAPACITY = [14, 26, 42, 62, 84, 106, 122, 152, 180]; // byte mode, level M

function rsMultiply(x, y) {
  var z = 0;
  for (var i = 7; i >= 0; i--) {
    z = (z << 1) ^ ((z >>> 7) * 0x11D);
    z ^= ((y >>> i) & 1) * x;
  }
  return z;
}
function rsDivisor(degree) {
  var result = [];
  for (var i = 0; i < degree - 1; i++) result.push(0);
  result.push(1);
  var root = 1;
  for (var i2 = 0; i2 < degree; i2++) {
    for (var j = 0; j < result.length; j++) {
      result[j] = rsMultiply(result[j], root);
      if (j + 1 < result.length) result[j] ^= result[j + 1];
    }
    root = rsMultiply(root, 0x02);
  }
  return result;
}
function rsRemainder(data, divisor) {
  var result = [];
  for (var i = 0; i < divisor.length; i++) result.push(0);
  data.forEach(function (b) {
    var factor = b ^ result.shift();
    result.push(0);
    divisor.forEach(function (coef, k) { result[k] ^= rsMultiply(coef, factor); });
  });
  return result;
}
function qrBit(x, i) { return ((x >>> i) & 1) !== 0; }
function qrFormatBits(mask) {
  var data = mask; // EC level M = 00, so data is just the 3 mask bits
  var rem = data;
  for (var i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >> 9) * 0x537);
  return ((data << 10) | rem) ^ 0x5412;
}
function qrVersionBits(version) {
  var rem = version;
  for (var i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
  return (version << 12) | rem;
}

function qrEncode(text) {
  var bytes = new TextEncoder().encode(text);
  var ver = 0;
  while (ver < 9 && bytes.length > QR_CAPACITY[ver]) ver++;
  if (bytes.length > QR_CAPACITY[ver]) throw new Error("Text too long for a QR code");
  var info = QR_VERSIONS[ver];
  var version = ver + 1;
  var size = 17 + 4 * version;
  var numData = info.total - info.ec * info.blocks.length;

  // Bit buffer: mode (0100), length (8 bits), data, terminator, pad.
  var bits = [];
  function appendBits(val, len) {
    for (var i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
  }
  appendBits(4, 4);
  appendBits(bytes.length, 8);
  for (var b = 0; b < bytes.length; b++) appendBits(bytes[b], 8);
  var capacityBits = numData * 8;
  appendBits(0, Math.min(4, capacityBits - bits.length));
  while (bits.length % 8 !== 0) bits.push(0);
  var pad = 0xEC;
  while (bits.length < capacityBits) { appendBits(pad, 8); pad = pad === 0xEC ? 0x11 : 0xEC; }
  var dataBytes = [];
  for (var i = 0; i < bits.length; i += 8) {
    var v = 0;
    for (var j = 0; j < 8; j++) v = (v << 1) | bits[i + j];
    dataBytes.push(v);
  }

  // Split into blocks, add Reed–Solomon error correction, interleave.
  var blocks = [];
  var off = 0;
  var divisor = rsDivisor(info.ec);
  info.blocks.forEach(function (len) {
    var chunk = dataBytes.slice(off, off + len);
    off += len;
    blocks.push({ data: chunk, ecc: rsRemainder(chunk, divisor) });
  });
  var final = [];
  var maxLen = Math.max.apply(null, info.blocks);
  for (var i2 = 0; i2 < maxLen; i2++) {
    blocks.forEach(function (bl) { if (i2 < bl.data.length) final.push(bl.data[i2]); });
  }
  for (var i3 = 0; i3 < info.ec; i3++) {
    blocks.forEach(function (bl) { final.push(bl.ecc[i3]); });
  }

  // Matrix with function patterns.
  var modules = [], isFunc = [];
  for (var y = 0; y < size; y++) {
    modules.push([]); isFunc.push([]);
    for (var x = 0; x < size; x++) { modules[y].push(false); isFunc[y].push(false); }
  }
  function setFunc(x, y, val) {
    if (x < 0 || y < 0 || x >= size || y >= size) return;
    modules[y][x] = val; isFunc[y][x] = true;
  }
  var i4, j4;
  for (i4 = 0; i4 < size; i4++) { // timing patterns first (finders overwrite overlaps)
    setFunc(6, i4, i4 % 2 === 0);
    setFunc(i4, 6, i4 % 2 === 0);
  }
  function finder(cx, cy) {
    for (var dy = -4; dy <= 4; dy++) for (var dx = -4; dx <= 4; dx++) {
      var dist = Math.max(Math.abs(dx), Math.abs(dy));
      setFunc(cx + dx, cy + dy, dist !== 2 && dist !== 4);
    }
  }
  finder(3, 3); finder(size - 4, 3); finder(3, size - 4);
  info.align.forEach(function (ax) {
    info.align.forEach(function (ay) {
      // Skip the three alignment positions that overlap the finder patterns.
      var first = info.align[0], last = info.align[info.align.length - 1];
      if ((ax === first && ay === first) || (ax === first && ay === last) || (ax === last && ay === first)) return;
      for (var dy2 = -2; dy2 <= 2; dy2++) for (var dx2 = -2; dx2 <= 2; dx2++) {
        setFunc(ax + dx2, ay + dy2, Math.max(Math.abs(dx2), Math.abs(dy2)) !== 1);
      }
    });
  });
  function drawFormat(mask) {
    var bits15 = qrFormatBits(mask);
    for (var i5 = 0; i5 <= 5; i5++) setFunc(8, i5, qrBit(bits15, i5));
    setFunc(8, 7, qrBit(bits15, 6));
    setFunc(8, 8, qrBit(bits15, 7));
    setFunc(7, 8, qrBit(bits15, 8));
    for (var i6 = 9; i6 < 15; i6++) setFunc(14 - i6, 8, qrBit(bits15, i6));
    for (var i7 = 0; i7 < 8; i7++) setFunc(size - 1 - i7, 8, qrBit(bits15, i7));
    for (var i8 = 8; i8 < 15; i8++) setFunc(8, size - 15 + i8, qrBit(bits15, i8));
    setFunc(8, size - 8, true); // Dark module: column 8, row (size - 8) — always black.
  }
  drawFormat(0);
  if (version >= 7) {
    var vb = qrVersionBits(version);
    for (var i9 = 0; i9 < 18; i9++) {
      var bit = qrBit(vb, i9);
      var a = size - 11 + (i9 % 3), bb = Math.floor(i9 / 3);
      setFunc(a, bb, bit);
      setFunc(bb, a, bit);
    }
  }

  // Data placement, zig-zag from the bottom right.
  var bitIndex = 0;
  for (var right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (var vert = 0; vert < size; vert++) {
      for (var j5 = 0; j5 < 2; j5++) {
        var xx = right - j5;
        var upward = ((right + 1) & 2) === 0;
        var yy = upward ? size - 1 - vert : vert;
        if (!isFunc[yy][xx] && bitIndex < final.length * 8) {
          modules[yy][xx] = qrBit(final[bitIndex >>> 3], 7 - (bitIndex & 7));
          bitIndex++;
        }
      }
    }
  }

  // Try all 8 masks, keep the one with the lowest penalty score.
  function maskApplies(mask, x, y) {
    switch (mask) {
      case 0: return (x + y) % 2 === 0;
      case 1: return y % 2 === 0;
      case 2: return x % 3 === 0;
      case 3: return (x + y) % 3 === 0;
      case 4: return (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0;
      case 5: return (x * y) % 2 + (x * y) % 3 === 0;
      case 6: return ((x * y) % 2 + (x * y) % 3) % 2 === 0;
      default: return ((x + y) % 2 + (x * y) % 3) % 2 === 0;
    }
  }
  function penalty(mod) {
    var score = 0, x2, y2, run, color, k;
    for (y2 = 0; y2 < size; y2++) {
      run = 1; color = mod[y2][0];
      for (x2 = 1; x2 < size; x2++) {
        if (mod[y2][x2] === color) { run++; }
        else { if (run >= 5) score += 3 + (run - 5); run = 1; color = mod[y2][x2]; }
      }
      if (run >= 5) score += 3 + (run - 5);
    }
    for (x2 = 0; x2 < size; x2++) {
      run = 1; color = mod[0][x2];
      for (y2 = 1; y2 < size; y2++) {
        if (mod[y2][x2] === color) { run++; }
        else { if (run >= 5) score += 3 + (run - 5); run = 1; color = mod[y2][x2]; }
      }
      if (run >= 5) score += 3 + (run - 5);
    }
    for (y2 = 0; y2 < size - 1; y2++) for (x2 = 0; x2 < size - 1; x2++) {
      if (mod[y2][x2] === mod[y2][x2 + 1] && mod[y2][x2] === mod[y2 + 1][x2] && mod[y2][x2] === mod[y2 + 1][x2 + 1]) score += 3;
    }
    function finderLike(line) {
      var s = 0;
      for (var i10 = 0; i10 <= line.length - 7; i10++) {
        var pat = line[i10] && !line[i10 + 1] && line[i10 + 2] && line[i10 + 3] && line[i10 + 4] && !line[i10 + 5] && line[i10 + 6];
        if (!pat) continue;
        var before = i10 >= 4 && !line[i10 - 1] && !line[i10 - 2] && !line[i10 - 3] && !line[i10 - 4];
        var after = i10 + 11 <= line.length && !line[i10 + 7] && !line[i10 + 8] && !line[i10 + 9] && !line[i10 + 10];
        if (before || after) s += 40;
      }
      return s;
    }
    for (y2 = 0; y2 < size; y2++) score += finderLike(mod[y2]);
    for (x2 = 0; x2 < size; x2++) {
      var col = [];
      for (y2 = 0; y2 < size; y2++) col.push(mod[y2][x2]);
      score += finderLike(col);
    }
    var dark = 0;
    for (y2 = 0; y2 < size; y2++) for (x2 = 0; x2 < size; x2++) if (mod[y2][x2]) dark++;
    var total = size * size;
    k = Math.floor(Math.abs(dark * 100 / total - 50) / 5);
    score += k * 10;
    return score;
  }
  var bestMask = 0, bestScore = Infinity, bestModules = null;
  for (var m = 0; m < 8; m++) {
    var trial = [];
    for (var ty = 0; ty < size; ty++) trial.push(modules[ty].slice());
    for (var my = 0; my < size; my++) for (var mx = 0; mx < size; mx++) {
      if (!isFunc[my][mx] && maskApplies(m, mx, my)) trial[my][mx] = !trial[my][mx];
    }
    var sc = penalty(trial);
    if (sc < bestScore) { bestScore = sc; bestMask = m; bestModules = trial; }
  }
  // Rebuild the final matrix with the winning mask and its format bits.
  for (var fy = 0; fy < size; fy++) for (var fx = 0; fx < size; fx++) {
    if (!isFunc[fy][fx] && maskApplies(bestMask, fx, fy)) modules[fy][fx] = !modules[fy][fx];
  }
  drawFormat(bestMask);
  return { size: size, modules: modules, version: version, mask: bestMask };
}

function renderQR(canvas, text) {
  try {
    var qr = qrEncode(text);
    var quiet = 4;
    var total = qr.size + quiet * 2;
    var scale = Math.max(2, Math.floor(220 / total));
    canvas.width = total * scale;
    canvas.height = total * scale;
    var ctx = canvas.getContext("2d");
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = "#1c1c1e";
    for (var y = 0; y < qr.size; y++) for (var x = 0; x < qr.size; x++) {
      if (qr.modules[y][x]) ctx.fillRect((x + quiet) * scale, (y + quiet) * scale, scale, scale);
    }
    return true;
  } catch (e) {
    return false;
  }
}

/* ================= Customer side ================= */

function openCustomer(album) {
  S.album = album;
  $("custTitle").textContent = album.occasion + " Album";
  $("custSub").textContent = "DS Productions";
  $("custName").textContent = album.clientName;
  $("custCode").textContent = "Customer ID — " + album.code;
  $("custAlbumTag").textContent = album.open ? "Album Open" : "Album Closed";
  $("custAlbumTag").className = "tag " + (album.open ? "green" : "red");
  $("profName").textContent = album.clientName;
  $("profCode").textContent = album.code;
  $("profOccasion").textContent = album.occasion;
  $("profCount").textContent = String(album.photos.length);
  showScreen("screen-customer");
  switchCustTab("photos");
  refreshCustomer();
}

function refreshCustomer() {
  if (!S.customerToken) return;
  api("/api/customer/me", {}, S.customerToken).then(function (r) {
    if (!r.ok) {
      // Session expired or album closed — back to sign in.
      S.customerToken = null;
      localStorage.removeItem("ds_customer_token");
      showScreen("screen-entry");
      showEntryError(r.error || "Please sign in again.");
      return;
    }
    S.album = r.album;
    S.albumMeta = r;
    renderNotifications(r.notifications);
    renderShootStatus(r.shootStatus);
    renderPhotos();
    renderDownloads(r.downloads);
    renderCustActivity(r.activity);
    loadPortfolio();
  });
}

function renderNotifications(list) {
  var box = $("custNotifications");
  if (!list || list.length === 0) { box.innerHTML = ""; return; }
  var html = "";
  list.slice(0, 3).forEach(function (n) {
    html += "<div class=\"notice\"><b>Studio Message</b> — " + esc(n.message) +
      "<br><span class=\"small\">" + fmtDateTime(n.sentAt) + "</span></div>";
  });
  box.innerHTML = html;
}

function renderShootStatus(st) {
  var box = $("shootSteps");
  if (!st) { box.innerHTML = ""; return; }
  var html = "";
  st.steps.forEach(function (s, i) {
    var last = i === st.steps.length - 1;
    html += "<div class=\"step" + (s.done ? " done" : "") + "\"><div class=\"rail\">" +
      "<div class=\"ball\">" + (s.done ? "✓" : (i + 1)) + "</div>" +
      (last ? "" : "<div class=\"line-v\"></div>") + "</div>" +
      "<div class=\"txt\"><b>" + esc(s.label) + "</b><span>" +
      (s.done ? "Completed" : "Pending") + "</span></div></div>";
  });
  box.innerHTML = html;
}

function photoUrl(id) {
  return "/api/photo/" + encodeURIComponent(id) + "?token=" + encodeURIComponent(S.customerToken || "");
}

function renderPhotos() {
  var album = S.album;
  var grid = $("photoGrid");
  var favs = (S.albumMeta && S.albumMeta.favourites) || [];
  if (!album || album.photos.length === 0) {
    grid.innerHTML = "";
    $("photoEmpty").style.display = "block";
    return;
  }
  $("photoEmpty").style.display = "none";
  var html = "";
  album.photos.forEach(function (p, i) {
    var fav = favs.indexOf(p.id) >= 0;
    html += "<div class=\"ph lift\" data-photo=\"" + i + "\">" +
      "<img class=\"phimg\" src=\"" + photoUrl(p.id) + "\" alt=\"" + esc(p.name) + "\" loading=\"lazy\" decoding=\"async\">" +
      "<button class=\"fav" + (fav ? " on" : "") + "\" data-fav=\"" + p.id + "\" aria-label=\"Favourite\">" +
      (fav ? "♥" : "♡") + "</button>" +
      (album.allowDownload ? "" : "<span class=\"wm\">DS PRODUCTIONS</span>") +
      "</div>";
  });
  grid.innerHTML = html;
  markLoadedImgs();
}

function renderCustActivity(list) {
  var box = $("custActivity");
  if (!list || list.length === 0) {
    box.innerHTML = "<p class=\"muted\">No recent activity yet.</p>";
    return;
  }
  var html = "";
  list.slice(0, 10).forEach(function (a) {
    html += "<div class=\"item\"><div class=\"dot\"></div><div class=\"grow\">" +
      "<div style=\"font-size:14px\">" + esc(a.text) + "</div>" +
      "<div class=\"muted\">" + fmtDateTime(a.at) + "</div></div></div>";
  });
  box.innerHTML = html;
}

/* ---- My Downloads (server-side history) ---- */
function renderDownloads(list) {
  var box = $("downloadsList");
  var badge = $("dlBadge");
  if (!list || list.length === 0) {
    box.innerHTML = "<div class=\"card\"><p>No downloads yet. Open a photo and tap Download — it will be saved here.</p></div>";
    badge.style.display = "none";
    return;
  }
  badge.style.display = "inline-block";
  badge.textContent = String(list.length);
  var html = "";
  list.forEach(function (d) {
    html += "<div class=\"card\"><div class=\"row between\">" +
      "<div class=\"grow\"><b style=\"font-size:15px\">" + esc(d.photoName) + "</b>" +
      "<div class=\"muted\">" + fmtDateTime(d.at) + "</div></div>" +
      "<span class=\"tag" + (d.tag === "Original" ? " green" : "") + "\">" + esc(d.tag) + "</span></div>" +
      "<div class=\"row mt\">" +
      "<button class=\"btn btn-ghost btn-sm grow\" data-dl-view=\"" + d.photoId + "\">View</button>" +
      "<button class=\"btn btn-dark btn-sm grow\" data-dl-again=\"" + d.photoId + "\">Download Again</button>" +
      "<button class=\"btn btn-danger btn-sm\" data-dl-remove=\"" + d.id + "\">Remove</button>" +
      "</div></div>";
  });
  box.innerHTML = html;
}

$("btnClearDownloads").addEventListener("click", function () {
  if (!S.customerToken) return;
  api("/api/customer/download-clear", {}, S.customerToken).then(function (r) {
    if (r.ok) { toast("Download history cleared."); refreshCustomer(); }
    else toast(r.error || "Could not clear downloads.");
  });
});

/* ---- Lightbox: swipe, counter, favourite, download ---- */
function openLightbox(index, kind) {
  var list = kind === "portfolio" ? S.portfolio : (S.album ? S.album.photos : []);
  if (!list || list.length === 0) return;
  S.lb = { list: list, index: index, kind: kind };
  showLightboxPhoto();
  $("lightbox").classList.remove("hidden");
}
function showLightboxPhoto() {
  var item = S.lb.list[S.lb.index];
  if (!item) return;
  var src = S.lb.kind === "portfolio"
    ? "/api/photo/" + encodeURIComponent(item.id)
    : photoUrl(item.id);
  $("lbImg").src = src;
  $("lbImg").alt = item.name || "Photo";
  $("lbCounter").textContent = (S.lb.index + 1) + " / " + S.lb.list.length;
  var favs = (S.albumMeta && S.albumMeta.favourites) || [];
  var isFav = S.lb.kind === "album" && favs.indexOf(item.id) >= 0;
  $("lbFav").textContent = isFav ? "♥ Favourite" : "♡ Favourite";
  $("lbDownload").style.display = S.lb.kind === "portfolio" ? "none" : "";
}
function lbStep(dir) {
  var n = S.lb.list.length;
  if (!n) return;
  S.lb.index = (S.lb.index + dir + n) % n;
  showLightboxPhoto();
}
$("lbPrev").addEventListener("click", function () { lbStep(-1); });
$("lbNext").addEventListener("click", function () { lbStep(1); });
$("lbClose").addEventListener("click", function () { $("lightbox").classList.add("hidden"); });
$("lightbox").addEventListener("click", function (e) {
  if (e.target === $("lightbox")) $("lightbox").classList.add("hidden");
});
document.addEventListener("keydown", function (e) {
  if ($("lightbox").classList.contains("hidden")) return;
  if (e.key === "Escape") $("lightbox").classList.add("hidden");
  if (e.key === "ArrowLeft") lbStep(-1);
  if (e.key === "ArrowRight") lbStep(1);
});
(function () {
  var startX = null;
  var lb = $("lightbox");
  lb.addEventListener("touchstart", function (e) { startX = e.touches[0].clientX; }, { passive: true });
  lb.addEventListener("touchend", function (e) {
    if (startX === null) return;
    var dx = e.changedTouches[0].clientX - startX;
    if (Math.abs(dx) > 40) lbStep(dx < 0 ? 1 : -1);
    startX = null;
  }, { passive: true });
})();

$("lbFav").addEventListener("click", function () {
  if (S.lb.kind !== "album" || !S.customerToken) return;
  var item = S.lb.list[S.lb.index];
  var favs = (S.albumMeta && S.albumMeta.favourites) || [];
  var nowFav = favs.indexOf(item.id) < 0;
  api("/api/customer/favourite", { photoId: item.id, fav: nowFav }, S.customerToken).then(function (r) {
    if (r.ok) {
      S.albumMeta.favourites = r.favourites;
      showLightboxPhoto();
      renderPhotos();
      toast(nowFav ? "Added to favourites." : "Removed from favourites.");
    }
  });
});

/* ---- Download with watermark (small corner logo, very transparent) ---- */
function downloadPhoto(photoId, photoName, ext) {
  if (!S.customerToken || !S.album) return;
  var allow = S.album.allowDownload;
  var url = photoUrl(photoId);
  fetch(url).then(function (r) { return r.blob(); }).then(function (blob) {
    if (allow) return blob;
    // Watermarked copy: draw the photo on a canvas and add a small,
    // very transparent corner logo. The original file is never exposed.
    return new Promise(function (resolve) {
      var img = new Image();
      img.onload = function () {
        var c = document.createElement("canvas");
        c.width = img.naturalWidth;
        c.height = img.naturalHeight;
        var ctx = c.getContext("2d");
        ctx.drawImage(img, 0, 0);
        var size = Math.max(18, Math.round(c.width / 46));
        ctx.font = "700 " + size + "px -apple-system, Arial, sans-serif";
        ctx.fillStyle = "rgba(255,255,255,0.16)";
        ctx.textAlign = "right";
        ctx.textBaseline = "bottom";
        ctx.fillText("DS PRODUCTIONS", c.width - size, c.height - size * 0.7);
        c.toBlob(function (b) { resolve(b || blob); }, "image/jpeg", 0.92);
      };
      img.onerror = function () { resolve(blob); };
      img.src = URL.createObjectURL(blob);
    });
  }).then(function (blob) {
    var a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    // A watermarked copy is re-drawn as JPEG; an allowed original keeps
    // its own file type, so a PNG does not come down misnamed as .jpg.
    a.download = (photoName || "photo").replace(/[^\w\-. ]/g, "") + "." + (allow ? (ext || "jpg") : "jpg");
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 5000);
    // Record the download in the server-side history.
    api("/api/customer/download-log", { photoId: photoId }, S.customerToken).then(function (r) {
      if (r.ok) { toast(allow ? "Original downloaded." : "Downloaded with watermark."); refreshCustomer(); }
    });
  }).catch(function () { toast("Download failed. Please try again."); });
}
$("lbDownload").addEventListener("click", function () {
  var item = S.lb.list[S.lb.index];
  if (item) downloadPhoto(item.id, item.name, item.ext);
});

/* ---- Customer tabs ---- */
function switchCustTab(tab) {
  S.custTab = tab;
  ["photos", "downloads", "portfolio", "profile", "care"].forEach(function (t) {
    $("page-" + t).classList.toggle("hidden", t !== tab);
  });
  Array.prototype.forEach.call($("custTabbar").querySelectorAll("button"), function (b) {
    b.classList.toggle("on", b.getAttribute("data-tab") === tab);
  });
  if (tab === "downloads") refreshCustomer();
  if (tab === "portfolio") loadPortfolio();
}
$("custTabbar").addEventListener("click", function (e) {
  var b = e.target.closest("button[data-tab]");
  if (b) switchCustTab(b.getAttribute("data-tab"));
});

/* ---- Customer photo grid + downloads clicks (delegated) ---- */
$("photoGrid").addEventListener("click", function (e) {
  var favBtn = e.target.closest("[data-fav]");
  if (favBtn) {
    e.stopPropagation();
    var pid = favBtn.getAttribute("data-fav");
    var favs = (S.albumMeta && S.albumMeta.favourites) || [];
    var nowFav = favs.indexOf(pid) < 0;
    api("/api/customer/favourite", { photoId: pid, fav: nowFav }, S.customerToken).then(function (r) {
      if (r.ok) { S.albumMeta.favourites = r.favourites; renderPhotos(); }
    });
    return;
  }
  var cell = e.target.closest("[data-photo]");
  if (cell) openLightbox(Number(cell.getAttribute("data-photo")), "album");
});
$("downloadsList").addEventListener("click", function (e) {
  var view = e.target.closest("[data-dl-view]");
  var again = e.target.closest("[data-dl-again]");
  var rem = e.target.closest("[data-dl-remove]");
  if (view) {
    var idx = (S.album.photos || []).findIndex(function (p) { return p.id === view.getAttribute("data-dl-view"); });
    if (idx >= 0) openLightbox(idx, "album");
    else toast("This photo is no longer in the album.");
  } else if (again) {
    var pid = again.getAttribute("data-dl-again");
    var ph = (S.album.photos || []).find(function (p) { return p.id === pid; });
    if (ph) downloadPhoto(ph.id, ph.name, ph.ext);
    else toast("This photo is no longer in the album.");
  } else if (rem) {
    api("/api/customer/download-remove", { id: rem.getAttribute("data-dl-remove") }, S.customerToken).then(function (r) {
      if (r.ok) { toast("Removed from My Downloads."); refreshCustomer(); }
    });
  }
});

/* ---- Portfolio (customer view) ---- */
function loadPortfolio() {
  apiGet("/api/portfolio").then(function (r) {
    if (!r.ok) return;
    S.portfolio = r.photos || [];
    renderPortfolioFilters();
    renderPortfolioGrid();
  });
}
function renderPortfolioFilters() {
  var cats = ["All"];
  S.portfolio.forEach(function (p) { if (cats.indexOf(p.category) < 0) cats.push(p.category); });
  var html = "";
  cats.forEach(function (c) {
    html += "<button class=\"chip" + (S.portfolioFilter === c ? " on" : "") + "\" data-pf=\"" + esc(c) + "\">" + esc(c) + "</button>";
  });
  $("portfolioFilters").innerHTML = html;
}
function renderPortfolioGrid() {
  var list = S.portfolio.filter(function (p) {
    return S.portfolioFilter === "All" || p.category === S.portfolioFilter;
  });
  var grid = $("portfolioGrid");
  if (list.length === 0) {
    grid.innerHTML = "";
    $("portfolioEmpty").style.display = "block";
    return;
  }
  $("portfolioEmpty").style.display = "none";
  var html = "";
  list.forEach(function (p, i) {
    html += "<div class=\"ph lift\" data-pf-photo=\"" + i + "\">" +
      "<img class=\"phimg\" src=\"/api/photo/" + encodeURIComponent(p.id) + "\" alt=\"" + esc(p.name) + "\" loading=\"lazy\" decoding=\"async\"></div>";
  });
  grid.innerHTML = html;
  markLoadedImgs();
}
$("portfolioFilters").addEventListener("click", function (e) {
  var b = e.target.closest("[data-pf]");
  if (!b) return;
  S.portfolioFilter = b.getAttribute("data-pf");
  renderPortfolioFilters();
  renderPortfolioGrid();
});
$("portfolioGrid").addEventListener("click", function (e) {
  var cell = e.target.closest("[data-pf-photo]");
  if (!cell) return;
  var list = S.portfolio.filter(function (p) {
    return S.portfolioFilter === "All" || p.category === S.portfolioFilter;
  });
  var idx = Number(cell.getAttribute("data-pf-photo"));
  // Open the lightbox over the filtered list.
  var saved = S.portfolio;
  S.portfolio = list;
  openLightbox(idx, "portfolio");
  S.portfolio = saved;
});

/* ---- Rating (kept exactly as the approved design) ---- */
$("ratingStars").addEventListener("click", function (e) {
  var b = e.target.closest("[data-star]");
  if (!b) return;
  S.ratingValue = Number(b.getAttribute("data-star"));
  Array.prototype.forEach.call($("ratingStars").querySelectorAll("button"), function (x) {
    x.classList.toggle("on", Number(x.getAttribute("data-star")) <= S.ratingValue);
  });
});
$("btnSubmitRating").addEventListener("click", function () {
  if (!S.ratingValue) { toast("Please choose a star rating first."); return; }
  api("/api/customer/rating", { rating: S.ratingValue, review: $("ratingReview").value }, S.customerToken).then(function (r) {
    if (r.ok) { toast("Thank you for your rating."); $("ratingReview").value = ""; }
    else toast(r.error || "Could not submit your rating.");
  });
});

/* ---- Booking request ---- */
$("btnBookingRequest").addEventListener("click", function () {
  if (!S.album) return;
  var date = $("bkDate").value;
  if (!date) { toast("Please choose a preferred date."); return; }
  api("/api/customer/booking-request", {
    name: S.album.clientName, phone: $("bkPhone").value.trim(), occasion: $("bkOccasion").value,
    date: date, message: $("bkMessage").value, code: S.album.code
  }).then(function (r) {
    if (r.ok) { toast("Booking request sent to the studio."); $("bkMessage").value = ""; $("bkDate").value = ""; $("bkPhone").value = ""; }
    else toast(r.error || "Could not send the request.");
  });
});

/* ---- Customer sign out (directly below the signed-in account) ---- */
$("btnCustomerSignout").addEventListener("click", function () {
  if (S.customerToken) api("/api/customer/signout", {}, S.customerToken);
  S.customerToken = null;
  S.album = null;
  S.albumMeta = null;
  localStorage.removeItem("ds_customer_token");
  $("albumCodeInput").value = "";
  showScreen("screen-entry");
  toast("Signed out.");
});

/* ================= Studio side ================= */

function apiMethod(path, method, body, token) {
  var headers = { "Content-Type": "application/json" };
  if (token) headers["Authorization"] = "Bearer " + token;
  return fetch(path, {
    method: method, headers: headers,
    body: body ? JSON.stringify(body) : undefined
  }).then(function (r) { return r.json(); }).catch(function () {
    return { ok: false, error: "Network error. Please check your connection and try again." };
  });
}

function loadStudio() {
  if (!S.studioToken) return;
  api("/api/studio/dashboard", {}, S.studioToken).then(function (r) {
    if (!r.ok) {
      S.studioToken = null;
      localStorage.removeItem("ds_studio_token");
      showScreen("screen-entry");
      toast(r.error || "Please sign in again.");
      return;
    }
    S.studio = r;
    showScreen("screen-studio");
    switchStudioTab("albums");
    renderStudio();
  });
}

function renderStudio() {
  var d = S.studio;
  renderStudioActivity(d.activity);
  renderPendingShares(d.pendingShares);
  renderAlbums(d.albums);
  renderClients(d);
  renderPortfolioManage(d.portfolio);
  renderBusiness(d);
  renderNotify(d);
  renderPreviewOptions(d.albums);
}

function switchStudioTab(tab) {
  S.studioTab = tab;
  ["albums", "clients", "sportfol", "business", "notify", "preview"].forEach(function (t) {
    $("page-" + t).classList.toggle("hidden", t !== tab);
  });
  Array.prototype.forEach.call($("studioTabbar").querySelectorAll("button"), function (b) {
    b.classList.toggle("on", b.getAttribute("data-stab") === tab);
  });
}
$("studioTabbar").addEventListener("click", function (e) {
  var b = e.target.closest("button[data-stab]");
  if (b) switchStudioTab(b.getAttribute("data-stab"));
});

$("btnStudioSignout").addEventListener("click", function () {
  if (S.studioToken) api("/api/studio/signout", {}, S.studioToken);
  S.studioToken = null;
  S.studio = null;
  localStorage.removeItem("ds_studio_token");
  showScreen("screen-entry");
  toast("Signed out.");
});

/* ---- Recent Activity (studio) ---- */
function renderStudioActivity(list) {
  var box = $("studioActivity");
  if (!list || list.length === 0) {
    box.innerHTML = "<p class=\"muted\">No activity yet. Create an album or a booking to see it here.</p>";
    return;
  }
  var html = "";
  list.slice(0, 15).forEach(function (a) {
    html += "<div class=\"item\"><div class=\"dot\"></div><div class=\"grow\">" +
      "<div style=\"font-size:14px\">" + esc(a.text) + "</div>" +
      "<div class=\"muted\">" + fmtDateTime(a.at) +
      (a.clientName ? " · " + esc(a.clientName) : "") + "</div></div></div>";
  });
  box.innerHTML = html;
}

/* ---- Albums ---- */
function albumCard(a) {
  var photos = "";
  a.photos.forEach(function (p) {
    photos += "<div class=\"ph\">" +
      "<img class=\"phimg\" src=\"/api/photo/" + encodeURIComponent(p.id) + "?token=" + encodeURIComponent(S.studioToken) + "\" alt=\"" + esc(p.name) + "\" loading=\"lazy\" decoding=\"async\">" +
      "<button class=\"fav\" data-del-photo=\"" + esc(a.code) + "|" + p.id + "\" aria-label=\"Delete photo\">✕</button>" +
      (a.keyPhotoId === p.id
        ? "<span class=\"wm\">KEY PHOTO</span>"
        : "<button class=\"fav\" style=\"top:auto; bottom:6px; right:6px; left:auto; width:auto; padding:2px 8px; font-size:11px; font-weight:700\" data-key=\"" + esc(a.code) + "|" + p.id + "\">SET KEY</button>") +
      "</div>";
  });
  return "<div class=\"card\">" +
    "<div class=\"row between\"><div><b style=\"font-size:17px\">" + esc(a.clientName) + "</b>" +
    "<div class=\"muted\">" + esc(a.occasion) + " · " + a.photos.length + " photos</div></div>" +
    "<span class=\"tag" + (a.open ? " green" : " red") + "\">" + (a.open ? "Open" : "Closed") + "</span></div>" +
    "<div class=\"kv\"><span>Album Code</span><b>" + esc(a.code) + "</b></div>" +
    "<div class=\"kv\"><span>Key Photo</span><b>" + (a.keyPhotoSet ? (a.faceSet ? "Set — Face + Photo Scanner" : "Set — Photo Scanner") : "Not set") + "</b></div>" +
    "<div class=\"center mt\"><div class=\"qrbox\"><canvas id=\"qr-" + esc(a.code) + "\"></canvas></div>" +
    "<div class=\"muted mt\">Scan this QR to open the album</div>" +
    "<button class=\"btn btn-ghost btn-sm mt\" data-share-qr=\"" + esc(a.code) + "\">Share QR</button></div>" +
    "<div class=\"row mt\">" +
    "<button class=\"btn btn-ghost btn-sm grow\" data-copy-code=\"" + esc(a.code) + "\">Copy Code</button>" +
    "<button class=\"btn btn-ghost btn-sm grow\" data-copy-link=\"" + esc(a.code) + "\">Copy Link</button>" +
    "<button class=\"btn btn-ghost btn-sm grow\" data-share=\"" + esc(a.code) + "\">Share</button>" +
    "<button class=\"btn btn-dark btn-sm grow\" data-regen=\"" + esc(a.code) + "\">New Code</button></div>" +
    "<div class=\"row mt\"><label class=\"grow\">Download Original (Allow)</label>" +
    "<label class=\"switch\"><input type=\"checkbox\" data-allow=\"" + esc(a.code) + "\"" + (a.allowDownload ? " checked" : "") + "><span class=\"track\"></span></label></div>" +
    "<div class=\"row mt\"><label class=\"grow\">Album Open</label>" +
    "<label class=\"switch\"><input type=\"checkbox\" data-open=\"" + esc(a.code) + "\"" + (a.open ? " checked" : "") + "><span class=\"track\"></span></label></div>" +
    "<div class=\"row mt\"><input class=\"input grow\" type=\"file\" accept=\"image/*\" data-upload=\"" + esc(a.code) + "\">" +
    "<button class=\"btn btn-gold btn-sm\" data-upload-btn=\"" + esc(a.code) + "\">Upload</button></div>" +
    (photos ? "<div class=\"grid mt\">" + photos + "</div>" : "<p class=\"muted mt\">No photos yet. Upload the first photo above.</p>") +
    "</div>";
}

function renderAlbums(albums) {
  var box = $("albumList");
  if (!albums || albums.length === 0) {
    box.innerHTML = "<div class=\"card\"><p>No albums yet. Create the first album above.</p></div>";
    return;
  }
  var html = "";
  albums.forEach(function (a) { html += albumCard(a); });
  box.innerHTML = html;
  markLoadedImgs();
  albums.forEach(function (a) {
    var cv = $("qr-" + a.code);
    if (cv) renderQR(cv, window.location.origin + "/?code=" + a.code);
  });
}

$("btnCreateAlbum").addEventListener("click", function () {
  var name = $("alClientName").value.trim();
  if (!name) { toast("Please enter the client name."); return; }
  api("/api/studio/album", { clientName: name, occasion: $("alOccasion").value }, S.studioToken).then(function (r) {
    if (r.ok) {
      toast("Album created — code " + r.album.code);
      $("alClientName").value = "";
      loadStudio();
    } else toast(r.error || "Could not create the album.");
  });
});

function copyText(text, msg) {
  function done() { toast(msg); }
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(done, function () { fallbackCopy(text); done(); });
  } else { fallbackCopy(text); done(); }
  function fallbackCopy(t) {
    var ta = document.createElement("textarea");
    ta.value = t;
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand("copy"); } catch (e) {}
    ta.remove();
  }
}

$("albumList").addEventListener("click", function (e) {
  var copyCode = e.target.closest("[data-copy-code]");
  var copyLink = e.target.closest("[data-copy-link]");
  var shareBtn = e.target.closest("[data-share]");
  var shareQr = e.target.closest("[data-share-qr]");
  var regen = e.target.closest("[data-regen]");
  var uploadBtn = e.target.closest("[data-upload-btn]");
  var delPhoto = e.target.closest("[data-del-photo]");
  var keyBtn = e.target.closest("[data-key]");
  if (copyCode) copyText(copyCode.getAttribute("data-copy-code"), "Album code copied.");
  else if (copyLink) shareAlbumLink(copyLink.getAttribute("data-copy-link"));
  else if (shareBtn) shareAlbumLink(shareBtn.getAttribute("data-share"));
  else if (shareQr) shareQrImage(shareQr.getAttribute("data-share-qr"));
  else if (regen) {
    var code = regen.getAttribute("data-regen");
    api("/api/studio/album/" + encodeURIComponent(code) + "/regenerate", {}, S.studioToken).then(function (r) {
      if (r.ok) { toast("New code issued: " + r.album.code); loadStudio(); }
      else toast(r.error || "Could not regenerate the code.");
    });
  } else if (uploadBtn) {
    var code2 = uploadBtn.getAttribute("data-upload-btn");
    var input = $("albumList").querySelector("[data-upload=\"" + code2 + "\"]");
    var file = input && input.files && input.files[0];
    if (!file) { toast("Please choose a photo first."); return; }
    uploadAlbumPhoto(code2, file);
  } else if (delPhoto) {
    var parts = delPhoto.getAttribute("data-del-photo").split("|");
    apiMethod("/api/studio/album/" + encodeURIComponent(parts[0]) + "/photo/" + encodeURIComponent(parts[1]), "DELETE", null, S.studioToken).then(function (r) {
      if (r.ok) { toast("Photo deleted."); loadStudio(); }
      else toast(r.error || "Could not delete the photo.");
    });
  } else if (keyBtn) {
    var kp = keyBtn.getAttribute("data-key").split("|");
    setKeyPhoto(kp[0], kp[1]);
  }
});

$("albumList").addEventListener("change", function (e) {
  var allow = e.target.closest("[data-allow]");
  var open = e.target.closest("[data-open]");
  if (allow) {
    var code = allow.getAttribute("data-allow");
    api("/api/studio/album/" + encodeURIComponent(code) + "/download-toggle", { value: allow.checked }, S.studioToken).then(function (r) {
      if (r.ok) { toast(allow.checked ? "Original download allowed." : "Download locked — watermark applies."); loadStudio(); }
      else toast(r.error || "Could not change the setting.");
    });
  } else if (open) {
    var code2 = open.getAttribute("data-open");
    api("/api/studio/album/" + encodeURIComponent(code2) + "/open-toggle", { value: open.checked }, S.studioToken).then(function (r) {
      if (r.ok) { toast(open.checked ? "Album opened." : "Album closed."); loadStudio(); }
      else toast(r.error || "Could not change the setting.");
    });
  }
});

function uploadAlbumPhoto(code, file) {
  toast("Compressing photo…");
  compressImageFile(file).then(function (f) {
    var reader = new FileReader();
    reader.onload = function () {
      var dataUrl = String(reader.result || "");
      var comma = dataUrl.indexOf(",");
      var mime = dataUrl.slice(5, dataUrl.indexOf(";"));
      var payload = {
        name: f.name.replace(/\.[^.]+$/, ""), mime: mime, data: dataUrl.slice(comma + 1)
      };
      api("/api/studio/album/" + encodeURIComponent(code) + "/photo", payload, S.studioToken).then(function (r) {
        if (r.ok) { toast("Photo uploaded."); loadStudio(); }
        else if (r.network) {
          if (queueUpload({ kind: "album", code: code, name: payload.name, mime: payload.mime, data: payload.data })) {
            toast("No connection — photo queued. It will upload when you are back online.");
          }
        }
        else toast(r.error || "Upload failed.");
      });
    };
    reader.onerror = function () { toast("Could not read the photo."); };
    reader.readAsDataURL(f);
  });
}

/* ================= Photo upload — compression + offline queue ================
   1. Compression: before sending, a photo is downscaled to max 2048px on
      the long edge and re-encoded as JPEG quality 0.85. PNGs that really
      contain transparency stay PNG; everything else becomes JPEG, which
      is much smaller on slow phones. GIFs pass through untouched so
      animations keep working. The server accepts the result exactly as
      before — nothing changed in the upload API.
   2. Offline queue: if the upload fails because there is no connection,
      the photo is kept in the browser (localStorage, max 5) and sent
      automatically when the connection returns — via Background Sync
      when the browser supports it, or the "online" event, or the
      Retry Now button. A photo is never lost silently. */
function compressImageFile(file) {
  return new Promise(function (resolve) {
    if (!file || !file.type || file.type.indexOf("image/") !== 0) return resolve(file);
    if (file.type === "image/gif") return resolve(file); // keep animations intact
    var url = URL.createObjectURL(file);
    var img = new Image();
    img.onload = function () {
      URL.revokeObjectURL(url);
      var w = img.naturalWidth || 0, h = img.naturalHeight || 0;
      if (!w || !h) return resolve(file);
      var scale = Math.min(1, 2048 / Math.max(w, h));
      var tw = Math.max(1, Math.round(w * scale)), th = Math.max(1, Math.round(h * scale));
      var c = document.createElement("canvas");
      c.width = tw; c.height = th;
      var ctx = c.getContext("2d");
      if (!ctx) return resolve(file);
      ctx.drawImage(img, 0, 0, tw, th);
      // Transparency check (PNG only): sample every ~100th pixel — real
      // transparency covers large areas, so sampling is enough and fast.
      var hasAlpha = false;
      if (file.type === "image/png") {
        try {
          var data = ctx.getImageData(0, 0, tw, th).data;
          for (var i = 3; i < data.length; i += 401) { if (data[i] < 255) { hasAlpha = true; break; } }
        } catch (e) { hasAlpha = false; }
      }
      var outType = hasAlpha ? "image/png" : "image/jpeg";
      if (c.toBlob) {
        c.toBlob(function (b) {
          if (!b) return resolve(file);
          var name = file.name.replace(/\.[^.]+$/, "") + (outType === "image/png" ? ".png" : ".jpg");
          try { resolve(new File([b], name, { type: outType })); }
          catch (e) { resolve(file); }
        }, outType, hasAlpha ? undefined : 0.85);
      } else resolve(file);
    };
    img.onerror = function () { URL.revokeObjectURL(url); resolve(file); };
    img.src = url;
  });
}

var UPLOAD_QUEUE_KEY = "ds_upload_queue";
var UPLOAD_QUEUE_MAX = 5;
function loadUploadQueue() {
  try { return JSON.parse(localStorage.getItem(UPLOAD_QUEUE_KEY) || "[]") || []; }
  catch (e) { return []; }
}
function saveUploadQueue(q) {
  try { localStorage.setItem(UPLOAD_QUEUE_KEY, JSON.stringify(q)); }
  catch (e) { toast("Storage is full — this photo could not be queued."); }
}
function renderUploadQueue() {
  var bar = $("uploadQueueBar");
  if (!bar) return;
  var q = loadUploadQueue();
  if (q.length === 0) { bar.style.display = "none"; return; }
  bar.style.display = "block";
  $("uploadQueueText").textContent = q.length + (q.length === 1 ? " photo" : " photos") +
    " waiting for connection… They will upload automatically when you are back online.";
}
function queueUpload(entry) {
  var q = loadUploadQueue();
  if (q.length >= UPLOAD_QUEUE_MAX) {
    toast("Upload queue is full (" + UPLOAD_QUEUE_MAX + " photos). Reconnect to send them first.");
    return false;
  }
  q.push(entry);
  saveUploadQueue(q);
  renderUploadQueue();
  registerUploadSync();
  return true;
}
var flushingQueue = false;
function flushUploadQueue() {
  if (flushingQueue || !navigator.onLine) return;
  var q = loadUploadQueue();
  if (q.length === 0) { renderUploadQueue(); return; }
  flushingQueue = true;
  function next() {
    q = loadUploadQueue();
    if (q.length === 0) { flushingQueue = false; renderUploadQueue(); return; }
    var item = q[0];
    var p;
    if (item.kind === "album") {
      p = api("/api/studio/album/" + encodeURIComponent(item.code) + "/photo",
        { name: item.name, mime: item.mime, data: item.data }, S.studioToken);
    } else {
      p = api("/api/studio/portfolio",
        { category: item.category, name: item.name, mime: item.mime, data: item.data }, S.studioToken);
    }
    p.then(function (r) {
      if (r.ok) {
        q.shift(); saveUploadQueue(q); renderUploadQueue();
        toast("Queued photo uploaded.");
        if (S.studioToken) loadStudio();
        next();
      } else if (r.network) {
        flushingQueue = false; renderUploadQueue(); registerUploadSync();
      } else {
        q.shift(); saveUploadQueue(q);
        toast("A queued photo was rejected by the server and removed.");
        next();
      }
    });
  }
  next();
}
function registerUploadSync() {
  // Background Sync: the service worker wakes the app when connectivity
  // returns, even from the background. If unsupported, the "online"
  // event and the Retry Now button cover the same job.
  if ("serviceWorker" in navigator && "SyncManager" in window) {
    navigator.serviceWorker.ready.then(function (reg) {
      if (reg.sync) reg.sync.register("ds-uploads").catch(function () {});
    }).catch(function () {});
  }
}
$("btnRetryUploads").addEventListener("click", function () {
  if (!navigator.onLine) { toast("Still offline. Please check your connection and try again."); return; }
  toast("Retrying queued uploads…");
  flushUploadQueue();
});
window.addEventListener("online", function () { updateOnline(); flushUploadQueue(); });

/* ---- Album link sharing (Web Share API, clipboard fallback) ----
   "Copy Link" and "Share" both try the native share sheet first
   (link + client name), so the studio can send the album straight to
   WhatsApp. If sharing is unavailable, or fails for any reason other
   than the user dismissing the sheet, the link is copied instead. */
function shareAlbumLink(code) {
  var url = window.location.origin + "/?code=" + code;
  var album = ((S.studio && S.studio.albums) || []).find(function (a) { return a.code === code; });
  var name = album ? album.clientName : code;
  if (navigator.share) {
    navigator.share({ title: "DS Productions — " + name, text: "Open your photo album: " + name, url: url })
      .then(function () { toast("Album link shared."); })
      .catch(function (e) {
        if (e && e.name === "AbortError") return; // user dismissed the sheet — do nothing
        copyText(url, "Album link copied.");
      });
  } else {
    copyText(url, "Album link copied.");
  }
}

/* Share the album QR as a picture (WhatsApp-friendly). Falls back to
   downloading the QR image when the device cannot share files. */
function shareQrImage(code) {
  var cv = $("qr-" + code);
  if (!cv || !cv.toBlob) { toast("QR is not ready yet."); return; }
  cv.toBlob(function (blob) {
    if (!blob) { toast("Could not create the QR image."); return; }
    var file = null;
    try { file = new File([blob], "album-" + code + ".png", { type: "image/png" }); } catch (e) { file = null; }
    if (file && navigator.canShare && navigator.canShare({ files: [file] })) {
      navigator.share({ files: [file], title: "DS Productions — Album QR", text: "Scan this QR to open your photo album." })
        .catch(function () {});
    } else {
      var a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "album-" + code + ".png";
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(function () { URL.revokeObjectURL(a.href); }, 5000);
      toast("QR image downloaded.");
    }
  }, "image/png");
}

/* ---- Shared Photos (Web Share Target inbox) ---- */
function renderPendingShares(list) {
  var box = $("sharedBox");
  var listEl = $("sharedList");
  if (!list || list.length === 0) { box.style.display = "none"; listEl.innerHTML = ""; return; }
  box.style.display = "block";
  var albums = (S.studio && S.studio.albums) || [];
  var opts = albums.map(function (a) {
    return "<option value=\"" + esc(a.code) + "\">" + esc(a.clientName) + " — " + esc(a.code) + "</option>";
  }).join("");
  var html = "";
  list.forEach(function (s) {
    html += "<div class=\"row mt\">" +
      "<img class=\"thumb phimg\" src=\"/api/share-photo/" + encodeURIComponent(s.id) + "?token=" + encodeURIComponent(S.studioToken) + "\" alt=\"" + esc(s.name) + "\" loading=\"lazy\" decoding=\"async\">" +
      "<div class=\"grow\"><b>" + esc(s.name) + "</b><div class=\"muted\">" + fmtDateTime(s.at) + "</div></div></div>" +
      "<div class=\"row mt\">" +
      (albums.length
        ? "<select class=\"input grow\" data-share-album=\"" + s.id + "\">" + opts + "</select>" +
          "<button class=\"btn btn-gold btn-sm\" data-share-file=\"" + s.id + "\">Add to Album</button>"
        : "<span class=\"muted grow\">Create an album first, then file this photo.</span>") +
      "<button class=\"btn btn-danger btn-sm\" data-share-discard=\"" + s.id + "\">Discard</button></div>";
  });
  listEl.innerHTML = html;
  markLoadedImgs();
}
$("sharedList").addEventListener("click", function (e) {
  var fileBtn = e.target.closest("[data-share-file]");
  var discBtn = e.target.closest("[data-share-discard]");
  if (fileBtn) {
    var id = fileBtn.getAttribute("data-share-file");
    var sel = $("sharedList").querySelector("[data-share-album=\"" + id + "\"]");
    var code = sel ? sel.value : "";
    if (!code) { toast("Please choose an album first."); return; }
    api("/api/studio/shares/file", { shareId: id, code: code }, S.studioToken).then(function (r) {
      if (r.ok) { toast("Photo added to the album."); loadStudio(); }
      else toast(r.error || "Could not add the photo.");
    });
  } else if (discBtn) {
    var id2 = discBtn.getAttribute("data-share-discard");
    api("/api/studio/shares/discard", { shareId: id2 }, S.studioToken).then(function (r) {
      if (r.ok) { toast("Shared photo discarded."); loadStudio(); }
      else toast(r.error || "Could not discard the photo.");
    });
  }
});

/* ---- Key photo (Face + Photo Scanner reference) ---- */
function setKeyPhoto(code, photoId) {
  toast("Setting key photo…");
  var img = new Image();
  img.onload = function () {
    var hash = dHashFromImage(img);
    var faceLibOk = false;
    loadFaceApi().then(function (ok) {
      faceLibOk = ok;
      if (!ok) return null;
      return faceDescriptorFrom(img);
    }).then(function (desc) {
      return api("/api/studio/album/" + encodeURIComponent(code) + "/key-photo", {
        photoId: photoId, hash: hash, faceDescriptor: desc
      }, S.studioToken).then(function (r) { return { r: r, faceLibOk: faceLibOk }; });
    }).then(function (out) {
      var r = out.r;
      if (r.ok) {
        toast(r.album.faceSet ? "Key photo set. Face and Photo Scanner enabled."
          : (out.faceLibOk ? "Key photo set. Photo Scanner enabled (no face found in this photo)."
            : "Key photo set. Photo Scanner enabled (Face Scanner could not load — check connection)."));
        loadStudio();
      } else toast(r.error || "Could not set the key photo.");
    }).catch(function () { toast("Could not set the key photo."); });
  };
  img.onerror = function () { toast("Could not load the photo."); };
  img.className = "phimg";
  img.decoding = "async";
  img.src = "/api/photo/" + encodeURIComponent(photoId) + "?token=" + encodeURIComponent(S.studioToken);
}

/* ---- Clients ---- */
function renderClients(d) {
  $("clientCount").textContent = String(d.clients.length);
  $("albumCount").textContent = String(d.albums.length);
  var totalPhotos = 0;
  d.albums.forEach(function (a) { totalPhotos += a.photos.length; });
  $("photoCount").textContent = String(totalPhotos);
  var box = $("clientList");
  if (d.clients.length === 0) { box.innerHTML = "<div class=\"card\"><p>No clients yet.</p></div>"; }
  else {
    var html = "";
    d.clients.forEach(function (c) {
      html += "<div class=\"card\"><div class=\"row between\"><div><b style=\"font-size:16px\">" + esc(c.clientName) + "</b>" +
        "<div class=\"muted\">" + esc(c.occasion) + " · " + esc(c.code) + " · " + c.photos + " photos</div></div>" +
        "<span class=\"tag" + (c.open ? " green" : " red") + "\">" + (c.open ? "Open" : "Closed") + "</span></div>" +
        "<div class=\"kv\"><span>Last Login</span><b>" + (c.lastLogin ? fmtDateTime(c.lastLogin) : "Never") + "</b></div>" +
        "<div class=\"kv\"><span>Favourites</span><b>" + c.favourites + "</b></div>" +
        "<div class=\"kv\"><span>Latest Rating</span><b>" + (c.rating ? c.rating.rating + " / 5" + (c.rating.review ? " — “" + esc(c.rating.review) + "”" : "") : "—") + "</b></div>" +
        "</div>";
    });
    box.innerHTML = html;
  }
  var alerts = $("alertList");
  if (!d.alerts || d.alerts.length === 0) alerts.innerHTML = "<p class=\"muted\">No logins yet.</p>";
  else {
    var ah = "";
    d.alerts.slice(0, 15).forEach(function (a) {
      ah += "<div class=\"item\"><div class=\"dot\"></div><div class=\"grow\">" +
        "<div style=\"font-size:14px\"><b>" + esc(a.clientName) + "</b> signed in</div>" +
        "<div class=\"muted\">" + fmtDateTime(a.at) + " · " + esc(a.code) + "</div></div></div>";
    });
    alerts.innerHTML = ah;
  }
  var dl = $("studioDownloads");
  if (!d.downloads || d.downloads.length === 0) dl.innerHTML = "<p class=\"muted\">No downloads yet.</p>";
  else {
    var dh = "";
    d.downloads.slice(0, 30).forEach(function (x) {
      dh += "<div class=\"item\"><div class=\"dot\"></div><div class=\"grow\">" +
        "<div style=\"font-size:14px\"><b>" + esc(x.clientName) + "</b> downloaded <b>" + esc(x.photoName) + "</b> " +
        "<span class=\"tag" + (x.tag === "Original" ? " green" : "") + "\">" + esc(x.tag) + "</span></div>" +
        "<div class=\"muted\">" + fmtDateTime(x.at) + " · " + esc(x.code) + "</div></div></div>";
    });
    dl.innerHTML = dh;
  }
}

/* ---- Portfolio management ---- */
function renderPortfolioManage(items) {
  var box = $("portfolioManage");
  if (!items || items.length === 0) {
    box.innerHTML = "<div class=\"card\"><p>No portfolio photos yet.</p></div>";
    return;
  }
  var html = "";
  items.forEach(function (p, i) {
    html += "<div class=\"card\"><div class=\"row\">" +
      "<img class=\"thumb phimg\" src=\"/api/photo/" + encodeURIComponent(p.id) + "\" alt=\"" + esc(p.name) + "\" loading=\"lazy\" decoding=\"async\">" +
      "<div class=\"grow\"><b>" + esc(p.name) + "</b><div class=\"muted\">" + esc(p.category) + "</div></div>" +
      "<label class=\"switch\"><input type=\"checkbox\" data-pf-vis=\"" + p.id + "\"" + (p.visible ? " checked" : "") + "><span class=\"track\"></span></label></div>" +
      "<div class=\"row mt\">" +
      "<button class=\"btn btn-ghost btn-sm\" data-pf-up=\"" + p.id + "\"" + (i === 0 ? " disabled" : "") + ">↑ Move Up</button>" +
      "<button class=\"btn btn-ghost btn-sm\" data-pf-down=\"" + p.id + "\"" + (i === items.length - 1 ? " disabled" : "") + ">↓ Move Down</button>" +
      "<button class=\"btn btn-danger btn-sm\" data-pf-del=\"" + p.id + "\">Delete</button></div></div>";
  });
  box.innerHTML = html;
  markLoadedImgs();
}

$("btnAddPortfolio").addEventListener("click", function () {
  var file = $("pfFile").files && $("pfFile").files[0];
  if (!file) { toast("Please choose a photo first."); return; }
  toast("Compressing photo…");
  compressImageFile(file).then(function (f) {
    var reader = new FileReader();
    reader.onload = function () {
      var dataUrl = String(reader.result || "");
      var comma = dataUrl.indexOf(",");
      var mime = dataUrl.slice(5, dataUrl.indexOf(";"));
      var payload = {
        category: $("pfCategory").value, name: f.name.replace(/\.[^.]+$/, ""),
        mime: mime, data: dataUrl.slice(comma + 1)
      };
      api("/api/studio/portfolio", payload, S.studioToken).then(function (r) {
        if (r.ok) { toast("Added to portfolio."); $("pfFile").value = ""; loadStudio(); }
        else if (r.network) {
          if (queueUpload({ kind: "portfolio", category: payload.category, name: payload.name, mime: payload.mime, data: payload.data })) {
            toast("No connection — photo queued. It will upload when you are back online.");
          }
        }
        else toast(r.error || "Could not add the photo.");
      });
    };
    reader.onerror = function () { toast("Could not read the photo."); };
    reader.readAsDataURL(f);
  });
});

$("portfolioManage").addEventListener("click", function (e) {
  var up = e.target.closest("[data-pf-up]");
  var down = e.target.closest("[data-pf-down]");
  var del = e.target.closest("[data-pf-del]");
  var items = (S.studio && S.studio.portfolio) || [];
  function move(id, dir) {
    var idx = items.findIndex(function (p) { return p.id === id; });
    var j = idx + dir;
    if (idx < 0 || j < 0 || j >= items.length) return;
    var a = items[idx], b = items[j];
    var oa = a.order, ob = b.order;
    api("/api/studio/portfolio/" + encodeURIComponent(a.id), { order: ob }, S.studioToken).then(function () {
      return api("/api/studio/portfolio/" + encodeURIComponent(b.id), { order: oa }, S.studioToken);
    }).then(function () { loadStudio(); });
  }
  if (up) move(up.getAttribute("data-pf-up"), -1);
  else if (down) move(down.getAttribute("data-pf-down"), 1);
  else if (del) {
    apiMethod("/api/studio/portfolio/" + encodeURIComponent(del.getAttribute("data-pf-del")), "DELETE", null, S.studioToken).then(function (r) {
      if (r.ok) { toast("Portfolio photo deleted."); loadStudio(); }
      else toast(r.error || "Could not delete the photo.");
    });
  }
});
$("portfolioManage").addEventListener("change", function (e) {
  var vis = e.target.closest("[data-pf-vis]");
  if (!vis) return;
  api("/api/studio/portfolio/" + encodeURIComponent(vis.getAttribute("data-pf-vis")), { visible: vis.checked }, S.studioToken).then(function (r) {
    if (r.ok) toast(vis.checked ? "Photo is now visible in the portfolio." : "Photo hidden from the portfolio.");
    else toast(r.error || "Could not change visibility.");
  });
});

/* ---- Business ---- */
function renderBusiness(d) {
  $("payTotal").textContent = inr(d.payments.totalBooked);
  $("payReceived").textContent = inr(d.payments.received);
  $("payDue").textContent = inr(d.payments.balanceDue);
  $("payBar").style.width = (d.payments.totalBooked > 0 ? Math.round(d.payments.received / d.payments.totalBooked * 100) : 0) + "%";
  var sel = $("bkPackage");
  var active = d.packages.filter(function (p) { return p.active; });
  var html = "";
  active.forEach(function (p) {
    html += "<option value=\"" + esc(p.name) + "\" data-price=\"" + p.price + "\">" + esc(p.name) + " — " + inr(p.price) + "</option>";
  });
  sel.innerHTML = html;
  var bl = $("bookingList");
  if (!d.bookings || d.bookings.length === 0) bl.innerHTML = "<p class=\"muted\">No bookings yet.</p>";
  else {
    var bh = "";
    d.bookings.forEach(function (b) {
      var paid = (Number(b.advance) || 0) + (b.payments || []).reduce(function (s, p) { return s + (Number(p.amount) || 0); }, 0);
      bh += "<div class=\"card\"><div class=\"row between\"><div><b style=\"font-size:16px\">" + esc(b.clientName) + "</b>" +
        "<div class=\"muted\">" + fmtDate(b.date) + (b.venue ? " · " + esc(b.venue) : "") + " · " + esc(b.packageName || "") + "</div></div>" +
        "<span class=\"tag" + (b.status === "shoot-complete" ? " green" : b.status === "cancelled" ? " red" : "") + "\">" +
        (b.status === "shoot-complete" ? "Shoot Complete" : b.status === "cancelled" ? "Cancelled" : "Scheduled") + "</span></div>" +
        "<div class=\"kv\"><span>Total</span><b>" + inr(b.total) + "</b></div>" +
        "<div class=\"kv\"><span>Received</span><b>" + inr(paid) + "</b></div>" +
        "<div class=\"kv\"><span>Balance</span><b>" + inr(Math.max(0, b.total - paid)) + "</b></div>" +
        (b.albumCode ? "<div class=\"kv\"><span>Album</span><b>" + esc(b.albumCode) + "</b></div>" : "") +
        "<div class=\"row mt\">" +
        (b.status === "scheduled" ? "<button class=\"btn btn-dark btn-sm grow\" data-bk-done=\"" + b.id + "\">Mark Shoot Complete</button>" : "") +
        (b.status === "scheduled" ? "<button class=\"btn btn-danger btn-sm\" data-bk-cancel=\"" + b.id + "\">Cancel</button>" : "") +
        (!b.albumCode && b.status !== "cancelled" ? "<button class=\"btn btn-gold btn-sm grow\" data-bk-album=\"" + b.id + "\">Create Album</button>" : "") +
        "</div>" +
        (b.status !== "cancelled" ? "<div class=\"row mt\"><input class=\"input grow\" type=\"number\" min=\"0\" placeholder=\"Payment amount (Rs)\" data-pay-amt=\"" + b.id + "\">" +
        "<button class=\"btn btn-gold btn-sm\" data-pay=\"" + b.id + "\">Record Payment</button></div>" : "") +
        "</div>";
    });
    bl.innerHTML = bh;
  }
  var pl = $("packageList");
  var ph = "";
  d.packages.forEach(function (p) {
    ph += "<div class=\"row\" style=\"padding:8px 0; border-bottom:1px solid var(--line)\">" +
      "<b class=\"grow\">" + esc(p.name) + "</b>" +
      "<input class=\"input\" type=\"number\" min=\"0\" value=\"" + p.price + "\" data-pkg-price=\"" + p.id + "\" style=\"width:110px\">" +
      "<label class=\"switch\"><input type=\"checkbox\" data-pkg-active=\"" + p.id + "\"" + (p.active ? " checked" : "") + "><span class=\"track\"></span></label></div>";
  });
  pl.innerHTML = ph;
  var rl = $("requestList");
  if (!d.bookingRequests || d.bookingRequests.length === 0) rl.innerHTML = "<p class=\"muted\">No booking requests.</p>";
  else {
    var rh = "";
    d.bookingRequests.slice(0, 10).forEach(function (r) {
      rh += "<div class=\"item\"><div class=\"dot\"></div><div class=\"grow\">" +
        "<div style=\"font-size:14px\"><b>" + esc(r.name) + "</b> — " + esc(r.occasion) + ", " + fmtDate(r.date) + "</div>" +
        "<div class=\"muted\">" + esc(r.phone || "") + (r.message ? " · " + esc(r.message) : "") + " · " + fmtDateTime(r.at) + "</div></div>" +
        (r.status === "booked" ? "<span class=\"tag green\">Booked</span>"
          : "<button class=\"btn btn-gold btn-sm\" data-req-book=\"" + r.id + "\">Book</button>") + "</div>";
    });
    rl.innerHTML = rh;
  }
}

$("btnCreateBooking").addEventListener("click", function () {
  var name = $("bkClientName").value.trim();
  var date = $("bkDateInput").value;
  if (!name || !date) { toast("Client name and date are required."); return; }
  var opt = $("bkPackage").selectedOptions && $("bkPackage").selectedOptions[0];
  var total = opt ? Number(opt.getAttribute("data-price")) || 0 : 0;
  api("/api/studio/booking", {
    clientName: name, date: date, venue: $("bkVenue").value.trim(),
    packageName: $("bkPackage").value, total: total, advance: Number($("bkAdvance").value) || 0
  }, S.studioToken).then(function (r) {
    if (r.ok) {
      toast("Booking created.");
      $("bkClientName").value = ""; $("bkVenue").value = ""; $("bkAdvance").value = "";
      loadStudio();
    } else toast(r.error || "Could not create the booking.");
  });
});

$("bookingList").addEventListener("click", function (e) {
  var done = e.target.closest("[data-bk-done]");
  var cancel = e.target.closest("[data-bk-cancel]");
  var album = e.target.closest("[data-bk-album]");
  var pay = e.target.closest("[data-pay]");
  if (done) {
    api("/api/studio/booking/" + encodeURIComponent(done.getAttribute("data-bk-done")) + "/status", { status: "shoot-complete" }, S.studioToken).then(function (r) {
      if (r.ok) { toast("Shoot marked complete."); loadStudio(); }
    });
  } else if (cancel) {
    api("/api/studio/booking/" + encodeURIComponent(cancel.getAttribute("data-bk-cancel")) + "/status", { status: "cancelled" }, S.studioToken).then(function (r) {
      if (r.ok) { toast("Booking cancelled."); loadStudio(); }
    });
  } else if (album) {
    api("/api/studio/booking/" + encodeURIComponent(album.getAttribute("data-bk-album")) + "/album", {}, S.studioToken).then(function (r) {
      if (r.ok) { toast("Album created — code " + r.album.code); loadStudio(); }
      else toast(r.error || "Could not create the album.");
    });
  } else if (pay) {
    var id = pay.getAttribute("data-pay");
    var input = $("bookingList").querySelector("[data-pay-amt=\"" + id + "\"]");
    var amount = input ? Number(input.value) || 0 : 0;
    if (amount <= 0) { toast("Enter a payment amount first."); return; }
    api("/api/studio/booking/" + encodeURIComponent(id) + "/payment", { amount: amount }, S.studioToken).then(function (r) {
      if (r.ok) { toast("Payment recorded."); loadStudio(); }
      else toast(r.error || "Could not record the payment.");
    });
  }
});

$("packageList").addEventListener("change", function (e) {
  var price = e.target.closest("[data-pkg-price]");
  var active = e.target.closest("[data-pkg-active]");
  if (price) {
    api("/api/studio/package/" + encodeURIComponent(price.getAttribute("data-pkg-price")), { price: Number(price.value) || 0 }, S.studioToken).then(function (r) {
      if (r.ok) toast("Package price updated.");
    });
  } else if (active) {
    api("/api/studio/package/" + encodeURIComponent(active.getAttribute("data-pkg-active")), { active: active.checked }, S.studioToken).then(function (r) {
      if (r.ok) { toast(active.checked ? "Package activated." : "Package deactivated."); loadStudio(); }
    });
  }
});

$("btnAddPackage").addEventListener("click", function () {
  var name = $("pkgName").value.trim();
  var price = Number($("pkgPrice").value) || 0;
  if (!name) { toast("Enter a package name."); return; }
  api("/api/studio/package", { name: name, price: price, active: true }, S.studioToken).then(function (r) {
    if (r.ok) { toast("Package added."); $("pkgName").value = ""; $("pkgPrice").value = ""; loadStudio(); }
    else toast(r.error || "Could not add the package.");
  });
});

$("requestList").addEventListener("click", function (e) {
  var b = e.target.closest("[data-req-book]");
  if (!b) return;
  var req = ((S.studio && S.studio.bookingRequests) || []).find(function (r) { return r.id === b.getAttribute("data-req-book"); });
  if (!req) return;
  var pkg = ((S.studio && S.studio.packages) || []).find(function (p) { return p.name === req.occasion && p.active; });
  api("/api/studio/booking", {
    clientName: req.name, date: req.date, venue: "", packageName: req.occasion,
    total: pkg ? pkg.price : 0, advance: 0, albumCode: req.code || null, requestId: req.id
  }, S.studioToken).then(function (r) {
    if (r.ok) { toast("Booking created from the request."); loadStudio(); }
    else toast(r.error || "Could not create the booking.");
  });
});

/* ---- Notify ---- */
var NT_TEMPLATES = [
  "Season work has started. Book your shoot soon.",
  "Your album is ready. Please check your photos.",
  "Your shoot is scheduled for tomorrow. Please be ready on time.",
  "Please complete your pending payment at your convenience."
];
function renderNotify(d) {
  var sel = $("ntTo");
  var html = "<option value=\"all\">All Clients</option>";
  d.albums.forEach(function (a) {
    html += "<option value=\"" + esc(a.code) + "\">" + esc(a.clientName) + " (" + esc(a.code) + ")</option>";
  });
  sel.innerHTML = html;
  var th = "";
  NT_TEMPLATES.forEach(function (t) {
    th += "<button class=\"chip\" data-nt-tpl=\"" + esc(t) + "\">" + esc(t) + "</button>";
  });
  $("ntTemplates").innerHTML = th;
  var nl = $("notifyList");
  if (!d.notifications || d.notifications.length === 0) nl.innerHTML = "<p class=\"muted\">No notifications sent yet.</p>";
  else {
    var nh = "";
    d.notifications.slice(0, 15).forEach(function (n) {
      var target = n.to === "all" ? "All Clients" : n.to;
      nh += "<div class=\"item\"><div class=\"dot" + (n.sentAt ? "" : " grey") + "\"></div><div class=\"grow\">" +
        "<div style=\"font-size:14px\">" + esc(n.message) + "</div>" +
        "<div class=\"muted\">To " + esc(target) + " · " + (n.sentAt ? "Sent " + fmtDateTime(n.sentAt) : "Scheduled for " + fmtDateTime(n.scheduledAt)) + "</div></div></div>";
    });
    nl.innerHTML = nh;
  }
}
$("ntTemplates").addEventListener("click", function (e) {
  var b = e.target.closest("[data-nt-tpl]");
  if (b) $("ntMessage").value = b.getAttribute("data-nt-tpl");
});
$("ntWhen").addEventListener("change", function () {
  $("ntDateTime").style.display = $("ntWhen").value === "later" ? "block" : "none";
});
$("btnSendNotify").addEventListener("click", function () {
  var msg = $("ntMessage").value.trim();
  if (!msg) { toast("Please write a message."); return; }
  var when = $("ntWhen").value;
  var scheduledAt = null;
  if (when === "later") {
    if (!$("ntDateTime").value) { toast("Please choose a date and time."); return; }
    scheduledAt = new Date($("ntDateTime").value).toISOString();
  }
  api("/api/studio/notify", { to: $("ntTo").value, message: msg, scheduledAt: scheduledAt }, S.studioToken).then(function (r) {
    if (r.ok) {
      toast(scheduledAt ? "Notification scheduled." : "Notification sent.");
      $("ntMessage").value = "";
      loadStudio();
    } else toast(r.error || "Could not send the notification.");
  });
});

/* ---- Preview ---- */
function renderPreviewOptions(albums) {
  var sel = $("pvAlbum");
  var html = "";
  albums.forEach(function (a) {
    html += "<option value=\"" + esc(a.code) + "\">" + esc(a.clientName) + " (" + esc(a.code) + ")</option>";
  });
  sel.innerHTML = html;
  if (albums.length) renderPreview(albums[0].code);
  else $("previewBox").innerHTML = "<div class=\"card\"><p>No albums yet.</p></div>";
}
function renderPreview(code) {
  var a = ((S.studio && S.studio.albums) || []).find(function (x) { return x.code === code; });
  if (!a) return;
  var html = "<div class=\"card\"><h3>" + esc(a.clientName) + " — " + esc(a.occasion) + "</h3>" +
    "<p>Code " + esc(a.code) + " · " + a.photos.length + " photos · " +
    (a.allowDownload ? "Original download allowed" : "Watermarked download") + "</p>";
  if (a.photos.length === 0) html += "<p class=\"muted\">No photos yet.</p>";
  else {
    html += "<div class=\"grid\">";
    a.photos.forEach(function (p) {
      html += "<div class=\"ph\"><img class=\"phimg\" src=\"/api/photo/" + encodeURIComponent(p.id) + "?token=" + encodeURIComponent(S.studioToken) + "\" alt=\"" + esc(p.name) + "\" loading=\"lazy\" decoding=\"async\"></div>";
    });
    html += "</div>";
  }
  html += "</div>";
  $("previewBox").innerHTML = html;
  markLoadedImgs();
}
$("pvAlbum").addEventListener("change", function () { renderPreview($("pvAlbum").value); });

/* ================= Scanner: Face / QR / Photo =================
   Three ways to open an album, as tabs. Privacy first: the customer's
   selfie or photo never leaves the device — only a small mathematical
   fingerprint is checked, and it is not saved. Face matching is
   best-effort (good light works best) and never 100% perfect; the QR
   code always works as a backup. */

var qrScanTimer = null;

function switchScanTab(mode) {
  S.scanMode = mode;
  stopCameras();
  if (qrScanTimer) { clearTimeout(qrScanTimer); qrScanTimer = null; }
  ["face", "qr", "photo"].forEach(function (m) {
    $("scan-" + m).classList.toggle("hidden", m !== mode);
  });
  Array.prototype.forEach.call($("scanTabs").querySelectorAll("button"), function (b) {
    b.classList.toggle("on", b.getAttribute("data-scan") === mode);
  });
  if (mode === "qr") startQrScan();
}

function openScanner(mode) {
  $("scanner").classList.remove("hidden");
  switchScanTab(mode || "face");
}

function stopScanner() {
  stopCameras();
  if (qrScanTimer) { clearTimeout(qrScanTimer); qrScanTimer = null; }
  $("scanner").classList.add("hidden");
}

$("scanTabs").addEventListener("click", function (e) {
  var b = e.target.closest("button[data-scan]");
  if (b) switchScanTab(b.getAttribute("data-scan"));
});
$("btnScanClose").addEventListener("click", stopScanner);

function startCamera(videoEl) {
  stopCameras();
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    return Promise.reject(new Error("Camera not available"));
  }
  return navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } }).then(function (stream) {
    videoEl.srcObject = stream;
    S.scanStream = stream;
    return videoEl.play();
  });
}
function stopCameras() {
  if (S.scanStream) {
    S.scanStream.getTracks().forEach(function (t) { t.stop(); });
    S.scanStream = null;
  }
  ["scanVideoFace", "scanVideoQr", "scanVideoPhoto"].forEach(function (id) {
    var v = $(id);
    if (v) v.srcObject = null;
  });
}

/* ---- QR tab: BarcodeDetector with manual-code fallback ---- */
function startQrScan() {
  if (!("BarcodeDetector" in window)) {
    $("scanStatus").textContent = "QR scanning is not supported in this browser. Please type the code below.";
    return;
  }
  startCamera($("scanVideoQr")).then(function () {
    $("scanStatus").textContent = "Point the camera at the QR code…";
    var detector = new BarcodeDetector({ formats: ["qr_code"] });
    var loop = function () {
      if ($("scanner").classList.contains("hidden") || S.scanMode !== "qr") return;
      detector.detect($("scanVideoQr")).then(function (codes) {
        if (codes && codes.length) {
          var val = codes[0].rawValue || "";
          stopScanner();
          customerSignin(val);
        } else {
          qrScanTimer = setTimeout(loop, 300);
        }
      }).catch(function () { qrScanTimer = setTimeout(loop, 500); });
    };
    loop();
  }).catch(function () {
    $("scanStatus").textContent = "Camera is unavailable. Please type the code below.";
  });
}
$("btnScanUseCode").addEventListener("click", function () {
  var code = $("scanManual").value.trim();
  if (!code) { toast("Please enter the album code."); return; }
  stopScanner();
  customerSignin(code);
});

/* ---- Face matching (face-api.js from CDN, loaded only when needed) ---- */
var FACE_LIB = "https://cdn.jsdelivr.net/npm/face-api.js@0.22.2/dist/face-api.min.js";
var FACE_MODELS = [
  "https://justadudewhohacks.github.io/face-api.js/models",
  "https://cdn.jsdelivr.net/gh/justadudewhohacks/face-api.js@master/weights"
];

function loadFaceApi() {
  return new Promise(function (resolve) {
    if (S.faceApiState === "ready") return resolve(true);
    if (S.faceApiState === "failed") return resolve(false);
    if (S.faceApiState === "loading") {
      var wait = setInterval(function () {
        if (S.faceApiState === "ready") { clearInterval(wait); resolve(true); }
        if (S.faceApiState === "failed") { clearInterval(wait); resolve(false); }
      }, 300);
      return;
    }
    S.faceApiState = "loading";
    if (!window.faceapi) {
      var s = document.createElement("script");
      s.src = FACE_LIB;
      s.onload = function () { loadFaceModels(0, resolve); };
      s.onerror = function () { S.faceApiState = "failed"; resolve(false); };
      document.head.appendChild(s);
    } else {
      loadFaceModels(0, resolve);
    }
  });
}
function loadFaceModels(idx, resolve) {
  var base = FACE_MODELS[idx];
  var fa = window.faceapi;
  Promise.all([
    fa.nets.tinyFaceDetector.loadFromUri(base),
    fa.nets.faceLandmark68Net.loadFromUri(base),
    fa.nets.faceRecognitionNet.loadFromUri(base)
  ]).then(function () {
    S.faceApiState = "ready";
    resolve(true);
  }).catch(function () {
    if (idx + 1 < FACE_MODELS.length) loadFaceModels(idx + 1, resolve);
    else { S.faceApiState = "failed"; resolve(false); }
  });
}
function faceDescriptorFrom(source) {
  var fa = window.faceapi;
  return fa.detectSingleFace(source, new fa.TinyFaceDetectorOptions({ inputSize: 320, scoreThreshold: 0.5 }))
    .withFaceLandmarks()
    .withFaceDescriptor()
    .then(function (d) { return d ? Array.prototype.slice.call(d.descriptor) : null; })
    .catch(function () { return null; });
}

$("btnFaceCamera").addEventListener("click", function () {
  startCamera($("scanVideoFace")).then(function () {
    $("scanFaceStatus").textContent = "Camera on. Look at the camera and tap Take Selfie.";
  }).catch(function () {
    $("scanFaceStatus").textContent = "Camera is unavailable. Please choose a selfie photo below.";
  });
});
$("btnFaceCapture").addEventListener("click", function () {
  var v = $("scanVideoFace");
  if (!v.srcObject) {
    $("scanFaceStatus").textContent = "Start the camera first, or choose a selfie photo below.";
    return;
  }
  var c = document.createElement("canvas");
  c.width = v.videoWidth || 640;
  c.height = v.videoHeight || 480;
  c.getContext("2d").drawImage(v, 0, 0);
  matchFaceFrom(c);
});
$("faceFile").addEventListener("change", function (e) {
  var f = e.target.files && e.target.files[0];
  if (!f) return;
  var img = new Image();
  img.onload = function () { matchFaceFrom(img); };
  img.onerror = function () { $("scanFaceStatus").textContent = "Could not read that photo."; };
  img.src = URL.createObjectURL(f);
});
function matchFaceFrom(source) {
  $("scanFaceStatus").textContent = "Checking your face…";
  loadFaceApi().then(function (ok) {
    if (!ok) {
      $("scanFaceStatus").textContent = "Face matching could not load. Please use the QR code instead.";
      return null;
    }
    return faceDescriptorFrom(source);
  }).then(function (desc) {
    if (desc === null) return; // message already shown
    if (!desc) {
      $("scanFaceStatus").textContent = "No face found. Try again in better light, or use the QR code.";
      return;
    }
    return api("/api/customer/face-match", { descriptor: desc }).then(function (r) {
      if (r.ok && r.matched) {
        stopScanner();
        S.customerToken = r.token;
        localStorage.setItem("ds_customer_token", r.token);
        openCustomer(r.album);
        toast("Album opened with Face Scanner.");
      } else {
        $("scanFaceStatus").textContent = "No matching album found. Please use the QR code instead.";
      }
    });
  }).catch(function () {
    $("scanFaceStatus").textContent = "Face matching failed. Please use the QR code instead.";
  });
}

/* ---- Photo tab: on-device difference hash (dHash) ---- */
function dHashFromImage(img) {
  var c = document.createElement("canvas");
  c.width = 9;
  c.height = 8;
  var ctx = c.getContext("2d");
  ctx.drawImage(img, 0, 0, 9, 8);
  var data = ctx.getImageData(0, 0, 9, 8).data;
  var gray = [];
  for (var i = 0; i < 72; i++) {
    gray.push(0.299 * data[i * 4] + 0.587 * data[i * 4 + 1] + 0.114 * data[i * 4 + 2]);
  }
  var bits = "";
  for (var y = 0; y < 8; y++) for (var x = 0; x < 8; x++) {
    bits += gray[y * 9 + x] > gray[y * 9 + x + 1] ? "1" : "0";
  }
  var hex = "";
  for (var k = 0; k < 64; k += 4) hex += parseInt(bits.substr(k, 4), 2).toString(16);
  return hex;
}

$("btnPhotoCamera").addEventListener("click", function () {
  startCamera($("scanVideoPhoto")).then(function () {
    $("scanPhotoStatus").textContent = "Camera on. Show the studio key photo and tap Capture Photo.";
  }).catch(function () {
    $("scanPhotoStatus").textContent = "Camera is unavailable. Please choose the photo from your gallery below.";
  });
});
$("btnPhotoCapture").addEventListener("click", function () {
  var v = $("scanVideoPhoto");
  if (!v.srcObject) {
    $("scanPhotoStatus").textContent = "Start the camera first, or choose the photo from your gallery below.";
    return;
  }
  var c = document.createElement("canvas");
  c.width = v.videoWidth || 640;
  c.height = v.videoHeight || 480;
  c.getContext("2d").drawImage(v, 0, 0);
  matchPhotoFrom(c);
});
$("photoFile").addEventListener("change", function (e) {
  var f = e.target.files && e.target.files[0];
  if (!f) return;
  var img = new Image();
  img.onload = function () { matchPhotoFrom(img); };
  img.onerror = function () { $("scanPhotoStatus").textContent = "Could not read that photo."; };
  img.src = URL.createObjectURL(f);
});
function matchPhotoFrom(source) {
  $("scanPhotoStatus").textContent = "Checking the photo…";
  var hash;
  try {
    hash = dHashFromImage(source);
  } catch (e) {
    $("scanPhotoStatus").textContent = "Could not read that photo. Please try the QR code.";
    return;
  }
  api("/api/customer/photo-match", { hash: hash }).then(function (r) {
    if (r.ok && r.matched) {
      stopScanner();
      S.customerToken = r.token;
      localStorage.setItem("ds_customer_token", r.token);
      openCustomer(r.album);
      toast("Album opened with Photo Scanner.");
    } else {
      $("scanPhotoStatus").textContent = "This photo did not match any album. Please try again in better light, or use the QR code.";
    }
  }).catch(function () {
    $("scanPhotoStatus").textContent = "Photo matching failed. Please use the QR code.";
  });
}

/* ================= Install prompt (PWA) ================= */
var installEvent = null;
window.addEventListener("beforeinstallprompt", function (e) {
  e.preventDefault();
  installEvent = e;
  $("installRow").style.display = "block";
});
$("btnInstallApp").addEventListener("click", function () {
  if (!installEvent) return;
  installEvent.prompt();
  installEvent.userChoice.then(function () {
    installEvent = null;
    $("installRow").style.display = "none";
  });
});
window.addEventListener("appinstalled", function () {
  $("installRow").style.display = "none";
  toast("App installed.");
});

/* ================= Offline indicator ================= */
function updateOnline() {
  $("offlineNotice").style.display = navigator.onLine ? "none" : "block";
}
window.addEventListener("online", updateOnline);
window.addEventListener("offline", updateOnline);
updateOnline();

/* ================= Startup ================= */
function init() {
  applyTheme();
  renderUploadQueue();
  var params = new URLSearchParams(window.location.search);
  var codeParam = params.get("code");
  var sharedParam = params.get("shared");
  if (sharedParam === "1") {
    toast("Photos received. Open the Studio dashboard to file them into an album.");
  } else if (sharedParam === "0") {
    toast("No photos were received from the share. Please try sharing again.");
  }
  if (codeParam) $("albumCodeInput").value = codeParam.toUpperCase();
  if (S.customerToken) {
    api("/api/customer/me", {}, S.customerToken).then(function (r) {
      if (r.ok) openCustomer(r.album);
      else {
        S.customerToken = null;
        localStorage.removeItem("ds_customer_token");
        if (codeParam) customerSignin(codeParam);
      }
    });
  } else if (S.studioToken) {
    api("/api/studio/me", {}, S.studioToken).then(function (r) {
      if (r.ok) loadStudio();
      else {
        S.studioToken = null;
        localStorage.removeItem("ds_studio_token");
        if (codeParam) customerSignin(codeParam);
      }
    });
  } else if (codeParam) {
    customerSignin(codeParam);
  }
  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/sw.js").catch(function () { /* offline support is optional */ });
    // Background Sync wakes the app: the service worker tells every open
    // tab to send queued uploads when the connection returns.
    navigator.serviceWorker.addEventListener("message", function (e) {
      if (e.data && e.data.type === "ds-flush-uploads") flushUploadQueue();
    });
  }
  flushUploadQueue();
}
init();
</script>
</body>
</html>`;

/* --------------------------------------------------------------------------
   API — Scan: Face Scanner and Customized Photo Scanner
   Privacy design:
     * The customer's selfie / photo never leaves the device. Only a
       mathematical fingerprint is sent for matching, and it is never saved.
     * Face: a 128-number face signature (face-api.js descriptor). The
       reference signature comes from the album's key photo, set by the
       studio. Matching threshold is a Euclidean distance of 0.6, the
       standard face-api.js recommendation. Best-effort — poor light,
       angles and expressions reduce accuracy; QR always works as backup.
     * Photo: a 64-bit difference hash (dHash) of the key photo. Matching
       threshold is a Hamming distance of 10 out of 64 bits.
   -------------------------------------------------------------------------- */

function hammingDistance(a, b) {
  let d = 0;
  for (let i = 0; i < 16; i++) {
    let x = parseInt(a[i], 16) ^ parseInt(b[i], 16);
    while (x) { d += x & 1; x >>= 1; }
  }
  return d;
}

function euclideanDistance(a, b) {
  let s = 0;
  for (let i = 0; i < a.length; i++) { const d = a[i] - b[i]; s += d * d; }
  return Math.sqrt(s);
}

function validDescriptor(d) {
  return Array.isArray(d) && d.length === 128 &&
    d.every(function (v) { return typeof v === 'number' && isFinite(v); });
}

/* Studio sets the key photo for an album. The studio browser computes the
   photo fingerprint (dHash) and, when a face is found in the key photo,
   the face signature — both are computed on the studio device, not here. */
async function apiStudioKeyPhoto(req, res, body, code) {
  if (!requireStudio(req, body)) return unauth(res);
  const album = findAlbumByCode(code);
  if (!album) return notFound(res, 'Album not found');
  const photoId = String((body && body.photoId) || '');
  const photo = findAlbumPhoto(album, photoId);
  if (!photo) return notFound(res, 'Photo not found in this album');
  const hash = String((body && body.hash) || '');
  if (!/^[0-9a-f]{16}$/.test(hash)) return bad(res, 'Invalid photo fingerprint');
  let descriptor = null;
  if (body && body.faceDescriptor !== undefined && body.faceDescriptor !== null) {
    if (!validDescriptor(body.faceDescriptor)) return bad(res, 'Invalid face signature');
    descriptor = body.faceDescriptor;
  }
  album.keyPhotoId = photo.id;
  album.keyPhotoHash = hash;
  album.faceDescriptor = descriptor;
  logActivity('album', 'Key photo set for ' + album.clientName + ' — ' + photo.name, code, album.clientName);
  saveDb();
  ok(res, { album: publicAlbum(album) });
}

/* Face match: the customer device sends only the 128-number signature
   computed from their selfie. The selfie itself never reaches the server,
   and the sent signature is used for this one comparison and not saved. */
async function apiCustomerFaceMatch(req, res, body) {
  const d = body && body.descriptor;
  if (!validDescriptor(d)) return bad(res, 'Invalid face signature');
  let best = null, bestDist = Infinity;
  db.albums.forEach(function (a) {
    if (!a.open || !a.faceDescriptor) return;
    const dist = euclideanDistance(d, a.faceDescriptor);
    if (dist < bestDist) { bestDist = dist; best = a; }
  });
  if (!best || bestDist > 0.6) return ok(res, { matched: false });
  const token = createSession('customer', { code: best.code });
  db.alerts.unshift({ id: newId(), code: best.code, clientName: best.clientName, at: nowIso() });
  if (db.alerts.length > 200) db.alerts.length = 200;
  logActivity('login', best.clientName + ' signed in with Face Scanner', best.code, best.clientName);
  saveDb();
  ok(res, { matched: true, token: token, album: publicAlbum(best) });
}

/* Photo match: the customer device sends only the 64-bit fingerprint of
   the photo it captured. The photo itself never reaches the server. */
async function apiCustomerPhotoMatch(req, res, body) {
  const hash = String((body && body.hash) || '');
  if (!/^[0-9a-f]{16}$/.test(hash)) return bad(res, 'Invalid photo fingerprint');
  let best = null, bestDist = Infinity;
  db.albums.forEach(function (a) {
    if (!a.open || !a.keyPhotoHash) return;
    const dist = hammingDistance(hash, a.keyPhotoHash);
    if (dist < bestDist) { bestDist = dist; best = a; }
  });
  if (!best || bestDist > 10) return ok(res, { matched: false });
  const token = createSession('customer', { code: best.code });
  db.alerts.unshift({ id: newId(), code: best.code, clientName: best.clientName, at: nowIso() });
  if (db.alerts.length > 200) db.alerts.length = 200;
  logActivity('login', best.clientName + ' signed in with Photo Scanner', best.code, best.clientName);
  saveDb();
  ok(res, { matched: true, token: token, album: publicAlbum(best) });
}

/* --------------------------------------------------------------------------
   HTTP server and routing
   -------------------------------------------------------------------------- */

/* The request handler. Route handlers are async and their promises are
   returned (not awaited) inside the dispatch, so a bug in any handler
   would otherwise reject outside the try/catch below and crash the
   process. The wrapper at the bottom catches those rejections and
   answers 500 instead — the server must never die on one bad request. */
async function handleRequest(req, res) {
  try {
    const url = new URL(req.url, 'http://localhost');
    const pathname = url.pathname;
    const method = req.method;

    /* --- Static / PWA routes (correct content types matter for install) --- */
    if (method === 'GET' && pathname === '/') {
      return sendText(res, 200, PAGE, 'text/html; charset=utf-8');
    }
    if (method === 'GET' && pathname === '/manifest.webmanifest') {
      return sendText(res, 200, JSON.stringify(MANIFEST, null, 2), 'application/manifest+json');
    }
    if (method === 'GET' && pathname === '/manifest.json') {
      return sendText(res, 200, JSON.stringify(MANIFEST, null, 2), 'application/manifest+json');
    }
    /* Android App Links verification for the TWA (com.dsproductions.app).
       Without this file the installed APK falls back to opening in Chrome. */
    if (method === 'GET' && pathname === '/.well-known/assetlinks.json') {
      return sendText(res, 200, JSON.stringify([{"relation":["delegate_permission/common.handle_all_urls"],"target":{"namespace":"android_app","package_name":"com.dsproductions.app","sha256_cert_fingerprints":["5E:7C:FE:B8:BF:3D:B4:BC:87:D3:64:5A:11:7C:10:14:BF:EA:7F:AE:5F:ED:38:F6:D2:23:5D:0A:3C:2C:EE:9E"]}}], null, 2), 'application/json');
    }
    if (method === 'GET' && pathname === '/sw.js') {
      return sendText(res, 200, SW_JS, 'application/javascript; charset=utf-8');
    }
    if (method === 'GET' && pathname === '/icon-192.png') {
      res.writeHead(200, { 'Content-Type': 'image/png', 'Content-Length': ICON_192.length, 'Cache-Control': 'public, max-age=86400' });
      return res.end(ICON_192);
    }
    if (method === 'GET' && pathname === '/icon-512.png') {
      res.writeHead(200, { 'Content-Type': 'image/png', 'Content-Length': ICON_512.length, 'Cache-Control': 'public, max-age=86400' });
      return res.end(ICON_512);
    }
    if (method === 'GET' && pathname === '/icon-192-maskable.png') {
      res.writeHead(200, { 'Content-Type': 'image/png', 'Content-Length': ICON_192_MASKABLE.length, 'Cache-Control': 'public, max-age=86400' });
      return res.end(ICON_192_MASKABLE);
    }
    if (method === 'GET' && pathname === '/icon-512-maskable.png') {
      res.writeHead(200, { 'Content-Type': 'image/png', 'Content-Length': ICON_512_MASKABLE.length, 'Cache-Control': 'public, max-age=86400' });
      return res.end(ICON_512_MASKABLE);
    }

    /* --- Web Share Target --- */
    if (method === 'GET' && pathname === '/share') {
      return sendText(res, 200, PAGE, 'text/html; charset=utf-8');
    }
    if (method === 'POST' && pathname === '/share') {
      return apiShareReceive(req, res);
    }

    /* --- Public read routes --- */
    if (method === 'GET' && pathname === '/api/portfolio') return apiPortfolioPublic(req, res);
    if (method === 'GET' && pathname.startsWith('/api/photo/')) {
      return servePhoto(req, res, decodeURIComponent(pathname.slice('/api/photo/'.length)));
    }
    if (method === 'GET' && pathname.startsWith('/api/share-photo/')) {
      return serveSharePhoto(req, res, decodeURIComponent(pathname.slice('/api/share-photo/'.length)));
    }

    /* --- JSON API routes --- */
    if (method === 'POST' && pathname.startsWith('/api/')) {
      let body;
      try { body = await readJsonBody(req); }
      catch (e) { return bad(res, e.message); }

      const seg = pathname.split('/').filter(Boolean); // e.g. ['api','studio','album','DS-ABC','photo']

      // Studio auth (public)
      if (pathname === '/api/studio/status') return apiStudioStatus(req, res);
      if (pathname === '/api/studio/setup') return apiStudioSetup(req, res, body);
      if (pathname === '/api/studio/login') return apiStudioLogin(req, res, body);
      if (pathname === '/api/studio/signout') return apiStudioSignout(req, res, body);
      if (pathname === '/api/studio/me') return apiStudioMe(req, res, body);
      if (pathname === '/api/studio/dashboard') return apiStudioDashboard(req, res, body);

      // Studio albums
      if (pathname === '/api/studio/album') return apiStudioCreateAlbum(req, res, body);
      if (seg.length === 4 && seg[0] === 'api' && seg[1] === 'studio' && seg[2] === 'album' && seg[3] === 'regenerate') return bad(res, 'Missing album code');
      if (seg.length === 5 && seg[1] === 'studio' && seg[2] === 'album' && seg[4] === 'regenerate') return apiStudioRegenerateCode(req, res, body, seg[3]);
      if (seg.length === 5 && seg[1] === 'studio' && seg[2] === 'album' && seg[4] === 'download-toggle') return apiStudioAlbumToggle(req, res, body, seg[3], 'allowDownload');
      if (seg.length === 5 && seg[1] === 'studio' && seg[2] === 'album' && seg[4] === 'open-toggle') return apiStudioAlbumToggle(req, res, body, seg[3], 'open');
      if (seg.length === 5 && seg[1] === 'studio' && seg[2] === 'album' && seg[4] === 'photo') return apiStudioUploadPhoto(req, res, body, seg[3]);
      if (seg.length === 5 && seg[1] === 'studio' && seg[2] === 'album' && seg[4] === 'key-photo') return apiStudioKeyPhoto(req, res, body, seg[3]);

      // Studio business
      if (pathname === '/api/studio/booking') return apiStudioCreateBooking(req, res, body);
      if (seg.length === 5 && seg[1] === 'studio' && seg[2] === 'booking' && seg[4] === 'status') return apiStudioBookingStatus(req, res, body, seg[3]);
      if (seg.length === 5 && seg[1] === 'studio' && seg[2] === 'booking' && seg[4] === 'payment') return apiStudioBookingPayment(req, res, body, seg[3]);
      if (seg.length === 5 && seg[1] === 'studio' && seg[2] === 'booking' && seg[4] === 'album') return apiStudioBookingAlbum(req, res, body, seg[3]);
      if (pathname === '/api/studio/package') return apiStudioCreatePackage(req, res, body);
      if (seg.length === 4 && seg[1] === 'studio' && seg[2] === 'package') return apiStudioUpdatePackage(req, res, body, seg[3]);
      if (pathname === '/api/studio/notify') return apiStudioNotify(req, res, body);
      if (pathname === '/api/studio/shares/file') return apiStudioFileShare(req, res, body);
      if (pathname === '/api/studio/shares/discard') return apiStudioDiscardShare(req, res, body);
      if (pathname === '/api/studio/portfolio') return apiStudioPortfolioAdd(req, res, body);
      if (seg.length === 4 && seg[1] === 'studio' && seg[2] === 'portfolio') return apiStudioPortfolioUpdate(req, res, body, seg[3]);

      // Customer
      if (pathname === '/api/customer/signin') return apiCustomerSignin(req, res, body);
      if (pathname === '/api/customer/me') return apiCustomerMe(req, res, body);
      if (pathname === '/api/customer/signout') return apiCustomerSignout(req, res, body);
      if (pathname === '/api/customer/favourite') return apiCustomerFavourite(req, res, body);
      if (pathname === '/api/customer/rating') return apiCustomerRating(req, res, body);
      if (pathname === '/api/customer/download-log') return apiCustomerDownloadLog(req, res, body);
      if (pathname === '/api/customer/download-remove') return apiCustomerDownloadRemove(req, res, body);
      if (pathname === '/api/customer/download-clear') return apiCustomerDownloadClear(req, res, body);
      if (pathname === '/api/customer/booking-request') return apiCustomerBookingRequest(req, res, body);
      if (pathname === '/api/customer/face-match') return apiCustomerFaceMatch(req, res, body);
      if (pathname === '/api/customer/photo-match') return apiCustomerPhotoMatch(req, res, body);

      return notFound(res, 'Unknown API route');
    }

    /* --- DELETE routes --- */
    if (method === 'DELETE' && pathname.startsWith('/api/')) {
      const seg = pathname.split('/').filter(Boolean);
      if (seg.length === 6 && seg[1] === 'studio' && seg[2] === 'album' && seg[4] === 'photo') {
        return apiStudioDeletePhoto(req, res, {}, seg[3], seg[5]);
      }
      if (seg.length === 4 && seg[1] === 'studio' && seg[2] === 'portfolio') {
        return apiStudioPortfolioDelete(req, res, {}, seg[3]);
      }
      return notFound(res, 'Unknown API route');
    }

    return notFound(res, 'Route not found');
  } catch (err) {
    console.error('[server] unhandled error:', err && err.message);
    if (!res.headersSent) sendJson(res, 500, { ok: false, error: 'Server error' });
  }
}

const server = http.createServer(function (req, res) {
  handleRequest(req, res).catch(function (err) {
    console.error('[server] unhandled error:', err && err.message);
    if (!res.headersSent) sendJson(res, 500, { ok: false, error: 'Server error' });
  });
});

server.listen(PORT, HOST, function () {
  console.log('[ds-productions] listening on http://' + HOST + ':' + PORT);
  console.log('[ds-productions] studio PIN ' + (pinIsSet() ? (envPin() ? 'is set from the environment' : 'is set') : 'is NOT set yet — the owner sets it on first use'));
  console.log('[ds-productions] data file: ' + DATA_FILE);
});
