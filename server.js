// מערכת הצבעה דיסקרטית – שרת
const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const QRCode = require('qrcode');
const os = require('os');
const { exec, spawn } = require('child_process');

const PORT = process.env.PORT || 3000;
const ENV_PASSWORD = process.env.ADMIN_PASSWORD || '';
// כשהמערכת ארוזה כקובץ הפעלה, הנתונים נשמרים ליד הקובץ
const APP_DIR = process.pkg ? path.dirname(process.execPath) : __dirname;
// בשרת אינטרנט (Render) הכתובת הציבורית מוגדרת אוטומטית
const BASE_URL = (process.env.BASE_URL || process.env.RENDER_EXTERNAL_URL || '').replace(/\/$/, '');
const HOSTED = !!(process.env.RENDER || process.env.HOSTED);
const DATABASE_URL = process.env.DATABASE_URL || ''; // לדוגמה https://vote.example.com
const ROTATE_SECONDS = Number(process.env.QR_ROTATE_SECONDS || 5); // כל כמה שניות מתחלף ה-QR
const ROTATE_GRACE_STEPS = 2;   // כמה קודים קודמים עדיין מתקבלים (זמן סריקה)
const TICKET_MINUTES = 5;       // זמן למילוי ההצבעה אחרי סריקה
const DATA_FILE = process.env.DATA_FILE || path.join(APP_DIR, 'voting-data.json');


// ---------- אחסון ----------
// עם DATABASE_URL הנתונים נשמרים במסד נתונים (Postgres) – מתאים לשרת באינטרנט.
// בלי – בקובץ JSON ליד התוכנה.
let db = { polls: [] };
let pool = null;
async function loadData() {
  if (DATABASE_URL) {
    const { Pool } = require('pg');
    const local = /localhost|127\.0\.0\.1|\/tmp|host=\//.test(DATABASE_URL);
    pool = new Pool({ connectionString: DATABASE_URL, ssl: local ? false : { rejectUnauthorized: false }, max: 3 });
    await pool.query('CREATE TABLE IF NOT EXISTS voting_state (id INT PRIMARY KEY, data JSONB NOT NULL, updated_at TIMESTAMPTZ DEFAULT now())');
    const r = await pool.query('SELECT data FROM voting_state WHERE id = 1');
    if (r.rows[0]) db = r.rows[0].data;
  } else if (fs.existsSync(DATA_FILE)) {
    db = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  }
  db.polls ||= [];
  if (db.polls.map(migrate).some(Boolean)) save();
}
let saveTimer = null, saving = Promise.resolve();
function save() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    const snapshot = JSON.stringify(db);
    saving = saving.then(async () => {
      try {
        if (pool) {
          await pool.query('INSERT INTO voting_state (id, data, updated_at) VALUES (1, $1, now()) ON CONFLICT (id) DO UPDATE SET data = $1, updated_at = now()', [snapshot]);
        } else {
          const tmp = DATA_FILE + '.tmp';
          fs.writeFileSync(tmp, snapshot);
          fs.renameSync(tmp, DATA_FILE);
        }
      } catch (e) { console.error('Save failed:', e.message); setTimeout(save, 3000); }
    });
  }, 50);
}
const rid = (n = 12) => crypto.randomBytes(n).toString('base64url');
// ---------- סיסמת מנהל (נקבעת בדפדפן בהפעלה הראשונה) ----------
const hasPassword = () => !!(ENV_PASSWORD || db.admin);
function setPassword(pw) {
  const salt = rid(16);
  db.admin = { salt, hash: crypto.scryptSync(pw, salt, 32).toString('base64') };
  save();
}
function checkPassword(pw) {
  if (ENV_PASSWORD) return safeEqual(pw, ENV_PASSWORD);
  if (!db.admin) return false;
  return safeEqual(crypto.scryptSync(String(pw), db.admin.salt, 32).toString('base64'), db.admin.hash);
}

// ---------- כתובת הרשת של המחשב (בשביל ה-QR) ----------
function lanIp() {
  const all = [];
  for (const [name, list] of Object.entries(os.networkInterfaces()))
    for (const a of list || []) if (a.family === 'IPv4' && !a.internal) all.push({ name, ip: a.address });
  const score = (x) => (/^192\.168\./.test(x.ip) ? 3 : /^10\./.test(x.ip) ? 2 : /^172\.(1[6-9]|2\d|3[01])\./.test(x.ip) ? 1 : 0) - (/vmware|virtual|vbox|hyper-v|wsl|docker/i.test(x.name) ? 5 : 0);
  all.sort((a, b) => score(b) - score(a));
  return all[0]?.ip || null;
}
const LOOPBACK = ['127.0.0.1', '::1', '::ffff:127.0.0.1'];
// בקשה שהגיעה דרך מנהרת האינטרנט מגיעה מ-localhost, אבל עם כותרת של Cloudflare
const viaTunnel = (req) => LOOPBACK.includes(req.socket.remoteAddress) && !!req.get('cf-connecting-ip');
const isLocal = (req) => LOOPBACK.includes(req.socket.remoteAddress) && !viaTunnel(req);
function clientIp(req) {
  if (viaTunnel(req)) return req.get('cf-connecting-ip');
  if (HOSTED) {
    // מאחורי שרת הביניים של Render: הכתובת האחרונה ברשימה היא זו שהשרת עצמו ראה
    const xff = (req.get('x-forwarded-for') || '').split(',').map((x) => x.trim()).filter(Boolean);
    return req.get('cf-connecting-ip') || xff[xff.length - 1] || req.socket.remoteAddress;
  }
  return req.socket.remoteAddress;
}

// ---------- חיבור לאינטרנט (בשביל מצביעים ברשת סלולרית) ----------
let publicUrl = null;
function startTunnel() {
  const exe = ['cloudflared.exe', 'cloudflared', 'cloudflared-windows-amd64.exe']
    .map((f) => path.join(APP_DIR, f)).find((f) => fs.existsSync(f));
  if (!exe || process.env.NO_TUNNEL) return false;
  console.log('  Internet: connecting...');
  const cp = spawn(exe, ['tunnel', '--no-autoupdate', '--url', `http://localhost:${PORT}`], { windowsHide: true });
  const onData = (buf) => {
    const m = String(buf).match(/https:\/\/[a-z0-9-]+\.trycloudflare\.com/);
    if (m && !publicUrl) {
      publicUrl = m[0];
      console.log(`  Internet: ${publicUrl}   (works on cellular data too)`);
    }
  };
  cp.stdout.on('data', onData); cp.stderr.on('data', onData);
  cp.on('exit', (code) => { if (publicUrl) console.log('  ! Internet connection lost - restart the program'); publicUrl = null; });
  cp.on('error', () => console.log('  ! Could not start internet connection'));
  process.on('exit', () => cp.kill());
  for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(sig, () => { cp.kill(); process.exit(0); });
  return true;
}

const findPoll = (id) => db.polls.find((p) => p.id === id);
const findByToken = (t) => db.polls.find((p) => p.token === t);
// ---------- QR מתחלף ----------
const stepNow = () => Math.floor(Date.now() / (ROTATE_SECONDS * 1000));
function ensureSecret(p) { if (!p.secret) { p.secret = rid(16); save(); } return p.secret; }
function codeAt(p, step) {
  return crypto.createHmac('sha256', ensureSecret(p)).update(p.token + ':' + step).digest('base64url').slice(0, 10);
}
function validCode(p, c) {
  if (!c) return false;
  const now = stepNow();
  for (let k = 0; k <= ROTATE_GRACE_STEPS; k++) if (safeEqual(c, codeAt(p, now - k))) return true;
  return false;
}
function currentVoteUrl(req, p) {
  const u = `${baseUrl(req)}/v/${p.token}`;
  return p.rotate ? `${u}?c=${codeAt(p, stepNow())}` : u;
}
const tickets = new Map(); // ticket -> { pollId, exp }
function issueTicket(p) {
  const t = rid(18);
  tickets.set(t, { pollId: p.id, exp: Date.now() + TICKET_MINUTES * 60e3 });
  return t;
}
function validTicket(p, t) {
  const x = t && tickets.get(t);
  return !!(x && x.pollId === p.id && x.exp > Date.now());
}
setInterval(() => { const n = Date.now(); for (const [k, v] of tickets) if (v.exp < n) tickets.delete(k); }, 60e3);

const norm = (s) => String(s || '').trim().replace(/\s+/g, ' ').toLowerCase();

// תוצאות ציבוריות – בלי שמות
// הצבעה חשאית: שומרים רק ספירה לכל אפשרות (tally) ורשימת משתתפים נפרדת.
// אין שום רשומה שמקשרת בין שם לבחירה.
function migrate(p) {
  p.tally ||= {};
  p.participants ||= [];
  if (Array.isArray(p.votes)) {
    // המרה מגרסה קודמת: מפרידים ומוחקים את הקישור בין שם להצבעה
    for (const v of p.votes) {
      p.tally[v.optionId] = (p.tally[v.optionId] || 0) + 1;
      p.participants.push({ voterId: v.voterId, name: v.name, at: v.at, ip: v.ip });
    }
    delete p.votes;
    return true;
  }
  return false;
}
// ---------- מה מותר להציג ----------
// resultsMode: 'reveal' – מוסתר עד לחיצה על "הצג תוצאות"; 'live' – מתעדכן במנות כל PUBLISH_SECONDS.
// גם בממשק הניהול מוצגת רק התמונה ה"מפורסמת" (published), כדי שאי אפשר יהיה לקשר קול למצביע לפי תזמון.
const PUBLISH_SECONDS = Number(process.env.RESULTS_DELAY_SECONDS || 5);
const resultsVisible = (p) => (p.resultsMode || 'reveal') === 'live' || !!p.revealed;
function publish(p) { p.published = { ...p.tally }; }
function publicResults(p) {
  const base = { id: p.id, question: p.question, status: p.status, resultsMode: p.resultsMode || 'reveal', revealed: !!p.revealed };
  if (!resultsVisible(p)) {
    return { ...base, hidden: true, total: p.participants.length, options: p.options.map((o) => ({ id: o.id, text: o.text, count: null })) };
  }
  const pub = p.published || {};
  const options = p.options.map((o) => ({ id: o.id, text: o.text, count: pub[o.id] || 0 }));
  return { ...base, hidden: false, total: options.reduce((a, o) => a + o.count, 0), options };
}
// פרסום במנות: כל כמה שניות, רק אם משהו השתנה
setInterval(() => {
  for (const p of db.polls) {
    if (!resultsVisible(p)) continue;
    if (JSON.stringify(p.published || {}) === JSON.stringify(p.tally)) continue;
    publish(p); save(); broadcast(p); adminBroadcast(p);
  }
}, PUBLISH_SECONDS * 1000);

// ---------- עדכונים חיים (SSE) ----------
const streams = new Map(); // pollId -> Set(res)
function broadcast(p) {
  const set = streams.get(p.id);
  if (!set) return;
  const data = `data: ${JSON.stringify(publicResults(p))}\n\n`;
  for (const res of set) res.write(data);
}
const adminStreams = new Set();
function adminBroadcast(p) {
  const data = `data: ${JSON.stringify({ pollId: p.id })}\n\n`;
  for (const res of adminStreams) res.write(data);
}

// ---------- הרשאות אדמין ----------
const sessions = new Map(); // token -> expiry
function getCookie(req, name) {
  const m = (req.headers.cookie || '').match(new RegExp('(?:^|; )' + name + '=([^;]+)'));
  return m ? decodeURIComponent(m[1]) : null;
}
function isAdmin(req) {
  const t = getCookie(req, 'adm');
  const exp = t && sessions.get(t);
  return exp && exp > Date.now();
}
function requireAdmin(req, res, next) {
  if (isAdmin(req)) return next();
  res.status(401).json({ error: 'נדרשת התחברות' });
}
function safeEqual(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

const app = express();
app.set('trust proxy', false);
app.use(express.json({ limit: '50kb' }));
app.use((req, res, next) => {
  res.set('X-Content-Type-Options', 'nosniff');
  res.set('Referrer-Policy', 'no-referrer');
  next();
});

function baseUrl(req) {
  if (BASE_URL) return BASE_URL;
  if (publicUrl) return publicUrl;
  const host = req.get('host') || '';
  if (/^(localhost|127\.0\.0\.1|\[::1\])(:|$)/.test(host)) {
    const ip = lanIp();
    if (ip) return `http://${ip}:${PORT}`;
  }
  return `${req.protocol}://${host}`;
}

// דפים
const page = (f) => (req, res) => res.sendFile(path.join(__dirname, 'public', f));
app.get('/', (req, res) => res.redirect('/admin'));
app.get('/admin', page('admin.html'));
app.get('/v/:token', page('vote.html'));
app.get('/display/:id', page('display.html'));
app.use('/static', express.static(path.join(__dirname, 'public')));

// ---------- API אדמין ----------
const loginAttempts = new Map();
app.post('/api/admin/login', (req, res) => {
  const ip = clientIp(req);
  const a = loginAttempts.get(ip) || { n: 0, t: Date.now() };
  if (Date.now() - a.t > 15 * 60e3) { a.n = 0; a.t = Date.now(); }
  if (a.n >= 10) return res.status(429).json({ error: 'יותר מדי ניסיונות. נסו שוב בעוד כמה דקות.' });
  if (!checkPassword(req.body.password || '')) {
    a.n++; loginAttempts.set(ip, a);
    return res.status(401).json({ error: 'סיסמה שגויה' });
  }
  loginAttempts.delete(ip);
  const t = rid(24);
  sessions.set(t, Date.now() + 12 * 3600e3);
  res.set('Set-Cookie', `adm=${t}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${12 * 3600}${req.secure || HOSTED ? '; Secure' : ''}`);
  res.json({ ok: true });
});
app.post('/api/admin/logout', (req, res) => {
  sessions.delete(getCookie(req, 'adm'));
  res.set('Set-Cookie', 'adm=; Path=/; Max-Age=0');
  res.json({ ok: true });
});
app.get('/api/admin/me', (req, res) => res.json({
  admin: !!isAdmin(req),
  setup: !hasPassword(),
  setupAllowed: isLocal(req) && !HOSTED,
  hosted: HOSTED,
  network: BASE_URL || publicUrl || (lanIp() ? `http://${lanIp()}:${PORT}` : null),
  internet: !!(BASE_URL || publicUrl),
}));
// קביעת סיסמה ראשונה – רק מהמחשב שמריץ את המערכת
app.post('/api/admin/setup', (req, res) => {
  if (hasPassword()) return res.status(409).json({ error: 'כבר נקבעה סיסמה' });
  if (HOSTED) return res.status(403).json({ error: 'בשרת אינטרנט הסיסמה נקבעת בהגדרת ADMIN_PASSWORD' });
  if (!isLocal(req)) return res.status(403).json({ error: 'את הסיסמה הראשונה קובעים מהמחשב שמריץ את המערכת' });
  const pw = String(req.body.password || '');
  if (pw.length < 6) return res.status(400).json({ error: 'סיסמה של 6 תווים לפחות' });
  setPassword(pw);
  const t = rid(24);
  sessions.set(t, Date.now() + 12 * 3600e3);
  res.set('Set-Cookie', `adm=${t}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${12 * 3600}`);
  res.json({ ok: true });
});
app.post('/api/admin/password', requireAdmin, (req, res) => {
  if (ENV_PASSWORD) return res.status(400).json({ error: 'הסיסמה מוגדרת במשתנה סביבה' });
  const pw = String(req.body.password || '');
  if (pw.length < 6) return res.status(400).json({ error: 'סיסמה של 6 תווים לפחות' });
  setPassword(pw); res.json({ ok: true });
});

app.get('/api/admin/polls', requireAdmin, (req, res) => {
  res.json(db.polls.map((p) => ({ ...publicResults(p), createdAt: p.createdAt })).reverse());
});

app.post('/api/admin/polls', requireAdmin, (req, res) => {
  const question = String(req.body.question || '').trim().slice(0, 300);
  const options = (req.body.options || []).map((s) => String(s).trim().slice(0, 120)).filter(Boolean);
  const requireName = req.body.requireName !== false;
  const rotate = req.body.rotate !== false;
  const resultsMode = req.body.resultsMode === 'live' ? 'live' : 'reveal';
  if (!question) return res.status(400).json({ error: 'חסרה שאלה' });
  if (options.length < 2) return res.status(400).json({ error: 'נדרשות לפחות 2 אפשרויות' });
  const p = {
    id: rid(6),
    token: rid(16),
    question,
    options: options.map((text) => ({ id: rid(4), text })),
    requireName,
    rotate,
    resultsMode,
    revealed: false,
    published: {},
    secret: rid(16),
    status: 'open',
    createdAt: Date.now(),
    tally: {},
    participants: [],
  };
  db.polls.push(p); save();
  res.json({ id: p.id });
});

app.get('/api/admin/polls/:id', requireAdmin, async (req, res) => {
  const p = findPoll(req.params.id);
  if (!p) return res.status(404).json({ error: 'לא נמצא' });
  const voteUrl = `${baseUrl(req)}/v/${p.token}`;
  const qr = p.rotate ? null : await QRCode.toDataURL(voteUrl, { width: 600, margin: 2, errorCorrectionLevel: 'M' });
  res.json({
    ...publicResults(p),
    requireName: p.requireName,
    rotate: !!p.rotate,
    rotateSeconds: ROTATE_SECONDS,
    publishSeconds: PUBLISH_SECONDS,
    participantsCount: p.participants.length,
    createdAt: p.createdAt,
    voteUrl,
    displayUrl: `/display/${p.id}`,
    qr,
    voters: p.participants.map((v) => ({ name: v.name, at: v.at, ip: v.ip })).reverse(),
  });
});

app.patch('/api/admin/polls/:id', requireAdmin, (req, res) => {
  const p = findPoll(req.params.id);
  if (!p) return res.status(404).json({ error: 'לא נמצא' });
  if (['open', 'closed'].includes(req.body.status)) p.status = req.body.status;
  if (typeof req.body.rotate === 'boolean') p.rotate = req.body.rotate;
  if (req.body.regenerateQr) { p.token = rid(16); p.secret = rid(16); } // ה־QR הישן מפסיק לעבוד
  if (['reveal', 'live'].includes(req.body.resultsMode)) { p.resultsMode = req.body.resultsMode; p.revealed = false; }
  if (typeof req.body.revealed === 'boolean') {
    p.revealed = req.body.revealed;
    if (p.revealed) publish(p); // מציגים מיד את מה שהצביעו עד עכשיו
  }
  if (req.body.reset) { p.tally = {}; p.participants = []; p.published = {}; p.revealed = false; }
  save(); broadcast(p); adminBroadcast(p);
  res.json({ ok: true });
});

app.delete('/api/admin/polls/:id', requireAdmin, (req, res) => {
  db.polls = db.polls.filter((p) => p.id !== req.params.id);
  save(); res.json({ ok: true });
});

app.get('/api/admin/stream', requireAdmin, (req, res) => {
  res.set({ 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
  res.flushHeaders();
  adminStreams.add(res);
  const ping = setInterval(() => res.write(': ping\n\n'), 25e3);
  req.on('close', () => { clearInterval(ping); adminStreams.delete(res); });
});

// ---------- API מצביע ----------
app.get('/api/vote/:token', (req, res) => {
  const p = findByToken(req.params.token);
  if (!p) return res.status(404).json({ error: 'קוד ההצבעה אינו בתוקף' });
  const voterId = getCookie(req, 'vid_' + p.id);
  const alreadyVoted = !!(voterId && p.participants.some((v) => v.voterId === voterId));
  let ticket = null;
  if (p.rotate && !alreadyVoted) {
    const t = req.get('x-ticket');
    if (validTicket(p, t)) ticket = t;
    else if (validCode(p, req.query.c)) ticket = issueTicket(p);
    else return res.status(403).json({ error: 'הקוד פג תוקף', expired: true });
  }
  res.json({
    ticket,
    question: p.question,
    status: p.status,
    requireName: p.requireName,
    options: p.options.map((o) => ({ id: o.id, text: o.text })),
    alreadyVoted,
  });
});

app.post('/api/vote/:token', (req, res) => {
  const p = findByToken(req.params.token);
  if (!p) return res.status(404).json({ error: 'קוד ההצבעה אינו בתוקף' });
  if (p.status !== 'open') return res.status(403).json({ error: 'ההצבעה סגורה' });
  if (p.rotate && !validTicket(p, req.body.ticket)) return res.status(403).json({ error: 'פג הזמן להצבעה. סרקו שוב את ה-QR שעל המסך', expired: true });
  const opt = p.options.find((o) => o.id === req.body.optionId);
  if (!opt) return res.status(400).json({ error: 'בחרו אפשרות' });
  const name = String(req.body.name || '').trim().replace(/\s+/g, ' ').slice(0, 80);
  if (p.requireName && name.length < 2) return res.status(400).json({ error: 'יש להזין שם מלא' });

  const cookieName = 'vid_' + p.id;
  let voterId = getCookie(req, cookieName);
  if (voterId && p.participants.some((v) => v.voterId === voterId)) return res.status(409).json({ error: 'כבר הצבעת מהמכשיר הזה' });
  if (name && p.participants.some((v) => norm(v.name) === norm(name))) return res.status(409).json({ error: 'השם הזה כבר הצביע' });

  voterId = rid(12);
  p.participants.push({ voterId, name: name || 'ללא שם', at: Date.now(), ip: clientIp(req) });
  p.tally[opt.id] = (p.tally[opt.id] || 0) + 1;
  if (p.rotate) tickets.delete(req.body.ticket); // כרטיס חד-פעמי
  save(); broadcast(p); adminBroadcast(p);
  res.set('Set-Cookie', `${cookieName}=${voterId}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${180 * 86400}${req.secure || HOSTED ? '; Secure' : ''}`);
  res.json({ ok: true });
});

// ---------- API תצוגה (ציבורי, ללא שמות) ----------
app.get('/api/display/:id', async (req, res) => {
  const p = findPoll(req.params.id);
  if (!p) return res.status(404).json({ error: 'לא נמצא' });
  const qr = await QRCode.toDataURL(currentVoteUrl(req, p), { width: 400, margin: 1 });
  const stepMs = ROTATE_SECONDS * 1000;
  res.json({ ...publicResults(p), qr, rotate: !!p.rotate, nextInMs: p.rotate ? stepMs - (Date.now() % stepMs) : 30000 });
});
app.get('/api/display/:id/stream', (req, res) => {
  const p = findPoll(req.params.id);
  if (!p) return res.status(404).end();
  res.set({ 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
  res.flushHeaders();
  if (!streams.has(p.id)) streams.set(p.id, new Set());
  streams.get(p.id).add(res);
  res.write(`data: ${JSON.stringify(publicResults(p))}\n\n`);
  const ping = setInterval(() => res.write(': ping\n\n'), 25e3);
  req.on('close', () => { clearInterval(ping); streams.get(p.id)?.delete(res); });
});

function openBrowser(url) {
  if (process.env.NO_BROWSER) return;
  const cmd = process.platform === 'win32' ? `start "" "${url}"` : process.platform === 'darwin' ? `open "${url}"` : `xdg-open "${url}"`;
  exec(cmd, () => {});
}
async function main() {
try { await loadData(); }
catch (e) {
  console.error('\n  ! Could not load data:', e.message);
  console.error('    Check DATABASE_URL.\n');
  setTimeout(() => process.exit(1), HOSTED ? 0 : 30000);
  return;
}
if (HOSTED && !hasPassword()) console.warn('  ! ADMIN_PASSWORD is not set - admin login is disabled until you set it.');
const server = app.listen(PORT, () => {
  const ip = lanIp();
  console.log('\n==============================================');
  if (process.platform === 'win32') process.title = 'Voting System';
  console.log('  Voting system is running');
  console.log('==============================================');
  if (HOSTED) { console.log(`  Public:  ${BASE_URL || '(no public URL)'}/admin`); console.log(`  Storage: ${pool ? 'database' : 'file (will be lost on restart!)'}`); return; }
  console.log(`  Admin:   http://localhost:${PORT}/admin`);
  if (ip) console.log(`  Network: http://${ip}:${PORT}`);
  else console.log('  ! No network found - connect this computer to Wi-Fi');
  console.log(`  Data:    ${pool ? 'database' : DATA_FILE}`);
  if (!startTunnel()) console.log('  Internet: off (voters must be on the same Wi-Fi).\n            To allow cellular data, put cloudflared.exe next to this program.');
  console.log('\n  Keep this window open during the vote.');
  console.log('  Close it (or Ctrl+C) to stop.\n');
  openBrowser(`http://localhost:${PORT}/admin`);
});
server.on('error', (e) => {
  if (e.code === 'EADDRINUSE') {
    console.log(`\n  The system is already running. Opening the browser...`);
    openBrowser(`http://localhost:${PORT}/admin`);
    setTimeout(() => process.exit(0), 3000);
  } else {
    console.error(e);
    setTimeout(() => process.exit(1), 30000);
  }
});
}
main();
