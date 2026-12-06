require('dotenv').config();
const express = require('express'), helmet = require('helmet'), rateLimit = require('express-rate-limit');
const cookieParser = require('cookie-parser'), jwt = require('jsonwebtoken'), bcrypt = require('bcryptjs');
const Database = require('better-sqlite3'), path = require('path'), fs = require('fs'), crypto = require('crypto');

const SECRET = process.env.JWT_SECRET;
if (!SECRET || SECRET.length < 32) { console.error('Set JWT_SECRET (32+ characters) in .env'); process.exit(1); }
const PROD = process.env.NODE_ENV === 'production';
const DB_PATH = process.env.DB_PATH || './data/emr.db';
fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
const db = new Database(DB_PATH); db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL, hash TEXT NOT NULL, role TEXT NOT NULL, active INTEGER DEFAULT 1, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS records(id INTEGER PRIMARY KEY, kind TEXT NOT NULL, data TEXT NOT NULL, created_by INTEGER, created_at TEXT DEFAULT CURRENT_TIMESTAMP, updated_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE INDEX IF NOT EXISTS idx_kind ON records(kind);
CREATE TABLE IF NOT EXISTS license(id INTEGER PRIMARY KEY CHECK(id=1), code TEXT NOT NULL, activated_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts TEXT DEFAULT CURRENT_TIMESTAMP, user_id INTEGER, user_name TEXT, action TEXT, kind TEXT, record_id INTEGER, ip TEXT);
`);
const audit = (req, action, kind = null, rid = null, u = req.user) =>
  db.prepare('INSERT INTO audit(user_id,user_name,action,kind,record_id,ip) VALUES(?,?,?,?,?,?)').run(u?.id || null, u?.name || null, action, kind, rid, req.ip);

const ROLES = ['Doctor', 'Pharmacist', 'Nurse', 'Cashier', 'Admin'], ALL = ['Doctor', 'Pharmacist', 'Nurse', 'Admin'];
// r = read, w = create/update, d = delete
const PERM = {
  patients:      { r: ALL, w: ['Doctor', 'Nurse', 'Admin'], d: ['Admin'] },
  appointments:  { r: ALL, w: ['Doctor', 'Nurse', 'Admin'], d: ['Doctor', 'Nurse', 'Admin'] },
  prescriptions: { r: ALL, w: ['Doctor', 'Admin'], d: ['Admin'] },
  labs:          { r: ALL, w: ['Doctor', 'Nurse', 'Admin'], d: ['Admin'] },
  bills:         { r: ['Pharmacist', 'Nurse', 'Admin'], w: ['Pharmacist', 'Nurse', 'Admin'], d: ['Admin'] },
  stock:         { r: ALL, w: ['Pharmacist', 'Admin'], d: ['Pharmacist', 'Admin'] },
  staff:         { r: ALL, w: ['Admin'], d: ['Admin'] },
  cp_stock:      { r: ['Pharmacist', 'Cashier', 'Admin'], w: ['Pharmacist', 'Admin'], d: ['Pharmacist', 'Admin'] },
  cp_sales:      { r: ['Pharmacist', 'Cashier', 'Admin'], w: ['Pharmacist', 'Cashier', 'Admin'], d: ['Admin'] },
  cp_customers:  { r: ['Pharmacist', 'Cashier', 'Admin'], w: ['Pharmacist', 'Cashier', 'Admin'], d: ['Pharmacist', 'Admin'] },
  cp_refills:    { r: ['Pharmacist', 'Cashier', 'Admin'], w: ['Pharmacist', 'Cashier', 'Admin'], d: ['Pharmacist', 'Admin'] },
  cp_suppliers:  { r: ['Pharmacist', 'Admin'], w: ['Pharmacist', 'Admin'], d: ['Admin'] },
  cp_orders:     { r: ['Pharmacist', 'Admin'], w: ['Pharmacist', 'Admin'], d: ['Admin'] },
  cp_register:   { r: ['Pharmacist', 'Admin'], w: ['Pharmacist', 'Admin'], d: [] }   // permanent log: no edits, no deletes
};

// ---------- LICENSING (hospital / pharmacy / both) ----------
// Codes are signed with YOUR private key (vendor-tools). This server holds only the PUBLIC key, so codes cannot be forged.
const PUB = process.env.LICENSE_PUBLIC_KEY || (fs.existsSync(path.join(__dirname, 'license-public.pem')) ? fs.readFileSync(path.join(__dirname, 'license-public.pem'), 'utf8') : null);
const DEV_OFF = process.env.LICENSE_MODE === 'off' && !PROD;   // local development only
const EDITION_KINDS = { hospital: Object.keys(PERM).filter(k => !k.startsWith('cp_')), pharmacy: Object.keys(PERM).filter(k => k.startsWith('cp_')), both: Object.keys(PERM) };
function verifyLicense(code, host) {
  try {
    if (!PUB) return { ok: false, error: 'Server has no license-public.pem installed' };
    const [p, sig] = String(code).trim().replace(/^MCEMR-/, '').split('.');
    if (!crypto.verify(null, Buffer.from(p, 'base64url'), PUB, Buffer.from(sig, 'base64url'))) return { ok: false, error: 'Invalid license code' };
    const L = JSON.parse(Buffer.from(p, 'base64url').toString());
    if (!EDITION_KINDS[L.edition]) return { ok: false, error: 'Invalid license code' };
    if (L.exp && Date.now() > L.exp) return { ok: false, error: 'License expired' };
    if (L.host && L.host !== host) return { ok: false, error: 'This license is for a different domain' };
    return { ok: true, ...L };
  } catch { return { ok: false, error: 'Invalid license code' }; }
}
function current(req) {
  if (DEV_OFF) return { ok: true, edition: 'both', customer: 'Development' };
  const row = db.prepare('SELECT code FROM license WHERE id=1').get();
  const code = row ? row.code : process.env.LICENSE_KEY;
  return code ? verifyLicense(code, req.hostname) : { ok: false, error: 'Not activated' };
}

const app = express();
app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: { directives: {
  defaultSrc: ["'self'"], scriptSrc: ["'self'", "'unsafe-inline'", 'https://cdnjs.cloudflare.com'],
  scriptSrcAttr: ["'unsafe-inline'"], styleSrc: ["'self'", "'unsafe-inline'"], imgSrc: ["'self'", 'data:'],
  connectSrc: ["'self'"], objectSrc: ["'none'"], frameAncestors: ["'none'"],
  upgradeInsecureRequests: PROD ? [] : null } } }));
app.use(express.json({ limit: '1mb' }));
app.use(cookieParser());
// CSRF defence: SameSite=Strict cookie + custom header required on every state-changing request
app.use('/api', (req, res, next) => {
  if (req.method !== 'GET' && req.get('X-Requested-With') !== 'fetch') return res.status(403).json({ error: 'Missing X-Requested-With header' });
  next();
});

const sign = u => jwt.sign({ id: u.id }, SECRET, { expiresIn: '8h' });
const setCookie = (res, u) => res.cookie('token', sign(u), { httpOnly: true, secure: PROD, sameSite: 'strict', maxAge: 8 * 3600 * 1000 });
function auth(req, res, next) {
  try {
    const { id } = jwt.verify(req.cookies.token || '', SECRET);
    const u = db.prepare('SELECT id,name,email,role FROM users WHERE id=? AND active=1').get(id);
    if (!u) throw 0; req.user = u; next();
  } catch { res.status(401).json({ error: 'Not logged in' }); }
}
const need = (...roles) => (req, res, next) => roles.includes(req.user.role) ? next() : res.status(403).json({ error: 'Your role is not allowed to do this' });
const str = (v, max = 200) => typeof v === 'string' && v.trim().length > 0 && v.length <= max;
const strongPw = p => typeof p === 'string' && p.length >= 10 && p.length <= 100;

// ---------- AUTH ----------
const loginLimit = rateLimit({ windowMs: 15 * 60 * 1000, max: 10, standardHeaders: true, legacyHeaders: false, message: { error: 'Too many attempts. Try again in 15 minutes.' } });
const DUMMY = bcrypt.hashSync('dummy-password', 12);
app.get('/api/auth/setup-needed', (req, res) => res.json({ needed: db.prepare('SELECT COUNT(*) c FROM users').get().c === 0 }));
app.post('/api/auth/setup', loginLimit, (req, res) => {   // first-ever account becomes Admin
  if (!current(req).ok) return res.status(402).json({ error: 'Activate a license first' });
  if (db.prepare('SELECT COUNT(*) c FROM users').get().c > 0) return res.status(403).json({ error: 'Setup already done' });
  const { name, email, password } = req.body || {};
  if (!str(name) || !str(email) || !strongPw(password)) return res.status(400).json({ error: 'Name, email and a password of 10+ characters required' });
  const r = db.prepare('INSERT INTO users(name,email,hash,role) VALUES(?,?,?,?)').run(name.trim(), email.trim().toLowerCase(), bcrypt.hashSync(password, 12), 'Admin');
  const u = { id: r.lastInsertRowid, name: name.trim(), role: 'Admin' };
  audit(req, 'setup-admin', 'users', u.id, u); setCookie(res, u); res.json({ name: u.name, role: u.role });
});
app.post('/api/auth/login', loginLimit, (req, res) => {
  const { email, password } = req.body || {};
  const u = str(email) && typeof password === 'string' ? db.prepare('SELECT * FROM users WHERE email=? AND active=1').get(email.trim().toLowerCase()) : null;
  const ok = bcrypt.compareSync(password || '', u ? u.hash : DUMMY);   // same work whether or not user exists
  if (!u || !ok) { audit(req, 'login-failed', null, null, { name: String(email || '').slice(0, 80) }); return res.status(401).json({ error: 'Wrong email or password' }); }
  audit(req, 'login', 'users', u.id, u); setCookie(res, u); res.json({ name: u.name, role: u.role });
});
app.post('/api/auth/logout', auth, (req, res) => { audit(req, 'logout'); res.clearCookie('token').json({ ok: true }); });
app.get('/api/auth/me', auth, (req, res) => res.json({ name: req.user.name, role: req.user.role, email: req.user.email }));
app.post('/api/auth/change-password', auth, (req, res) => {
  const { current, next } = req.body || {};
  const u = db.prepare('SELECT * FROM users WHERE id=?').get(req.user.id);
  if (!bcrypt.compareSync(current || '', u.hash) || !strongPw(next)) return res.status(400).json({ error: 'Current password wrong, or new password under 10 characters' });
  db.prepare('UPDATE users SET hash=? WHERE id=?').run(bcrypt.hashSync(next, 12), u.id); audit(req, 'change-password', 'users', u.id); res.json({ ok: true });
});

// ---------- LICENSE ENDPOINTS ----------
app.get('/api/license', (req, res) => { const L = current(req); res.json({ activated: L.ok, edition: L.ok ? L.edition : null, error: L.ok ? undefined : L.error }); });
app.get('/api/license/info', auth, need('Admin'), (req, res) => { const L = current(req); res.json(L.ok ? { edition: L.edition, customer: L.customer, expires: L.exp ? new Date(L.exp).toISOString().slice(0, 10) : 'never' } : { error: L.error }); });
app.post('/api/license/activate', loginLimit, (req, res, next) => current(req).ok ? auth(req, res, () => need('Admin')(req, res, next)) : next(), (req, res) => {
  const v = verifyLicense((req.body || {}).code, req.hostname);
  if (!v.ok) return res.status(400).json({ error: v.error });
  db.prepare("INSERT INTO license(id,code) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET code=excluded.code, activated_at=CURRENT_TIMESTAMP").run(String(req.body.code).trim());
  audit(req, 'license-activate', null, null, req.user || { name: 'first-run' }); res.json({ edition: v.edition, customer: v.customer });
});

// ---------- USER MANAGEMENT (Admin) ----------
app.get('/api/users', auth, need('Admin'), (req, res) => res.json(db.prepare('SELECT id,name,email,role,active,created_at FROM users').all()));
app.post('/api/users', auth, need('Admin'), (req, res) => {
  const { name, email, password, role } = req.body || {};
  if (!str(name) || !str(email) || !strongPw(password) || !ROLES.includes(role)) return res.status(400).json({ error: 'Invalid user details (password needs 10+ characters)' });
  try {
    const r = db.prepare('INSERT INTO users(name,email,hash,role) VALUES(?,?,?,?)').run(name.trim(), email.trim().toLowerCase(), bcrypt.hashSync(password, 12), role);
    audit(req, 'create-user', 'users', r.lastInsertRowid); res.json({ id: r.lastInsertRowid });
  } catch { res.status(409).json({ error: 'Email already exists' }); }
});
app.patch('/api/users/:id', auth, need('Admin'), (req, res) => {
  const id = +req.params.id, { role, active, password } = req.body || {};
  if (id === req.user.id && (active === false || (role && role !== 'Admin'))) return res.status(400).json({ error: 'You cannot demote or disable yourself' });
  if (role) { if (!ROLES.includes(role)) return res.status(400).json({ error: 'Bad role' }); db.prepare('UPDATE users SET role=? WHERE id=?').run(role, id); }
  if (typeof active === 'boolean') db.prepare('UPDATE users SET active=? WHERE id=?').run(active ? 1 : 0, id);
  if (password) { if (!strongPw(password)) return res.status(400).json({ error: 'Password needs 10+ characters' }); db.prepare('UPDATE users SET hash=? WHERE id=?').run(bcrypt.hashSync(password, 12), id); }
  audit(req, 'update-user', 'users', id); res.json({ ok: true });
});
app.get('/api/audit', auth, need('Admin'), (req, res) => res.json(db.prepare('SELECT * FROM audit ORDER BY id DESC LIMIT 500').all()));

// ---------- PRESCRIPTION DISPENSING (Pharmacist/Admin) ----------
app.post('/api/prescriptions/:id/dispense', auth, need('Pharmacist', 'Admin'), (req, res) => {
  const row = db.prepare("SELECT * FROM records WHERE id=? AND kind='prescriptions'").get(+req.params.id);
  if (!row) return res.status(404).json({ error: 'Not found' });
  const d = JSON.parse(row.data); if (d.status === 'Dispensed') return res.status(409).json({ error: 'Already dispensed' });
  Object.assign(d, { status: 'Dispensed', dispensedBy: req.user.name, dispensedAt: new Date().toISOString() });
  db.prepare('UPDATE records SET data=?, updated_at=CURRENT_TIMESTAMP WHERE id=?').run(JSON.stringify(d), row.id);
  audit(req, 'dispense', 'prescriptions', row.id); res.json({ id: row.id, ...d });
});

// ---------- GENERIC RECORDS ----------
const out = r => ({ ...JSON.parse(r.data), id: r.id, createdAt: r.created_at, updatedAt: r.updated_at });
function clean(kind, body, user, old) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw 'Invalid body';
  const d = { ...body }; delete d.id; delete d.createdAt; delete d.updatedAt;
  if (JSON.stringify(d).length > 600000) throw 'Record too large';
  if (kind === 'patients' && (!str(d.name) || !str(d.phone, 30))) throw 'Patient needs a name and phone';
  if (kind === 'prescriptions') {
    if (!str(d.patient) || !Array.isArray(d.drugs) || !d.drugs.length) throw 'Prescription needs a patient and at least one drug';
    d.doctor = old ? old.doctor : user.name;                      // server decides who prescribed
    d.status = old ? old.status : 'Pending';                     // clients cannot mark as dispensed
    if (old) { d.dispensedBy = old.dispensedBy; d.dispensedAt = old.dispensedAt; }
  }
  return d;
}
const kindOk = (req, res, next) => {
  const k = req.params.kind; if (!PERM[k]) return res.status(404).json({ error: 'Unknown resource' });
  const L = current(req); if (!L.ok) return res.status(402).json({ error: 'License problem: ' + L.error });
  if (!EDITION_KINDS[L.edition].includes(k)) return res.status(403).json({ error: 'Not included in your ' + L.edition + ' edition' });
  next();
};
app.get('/api/:kind', auth, kindOk, (req, res) => {
  if (!PERM[req.params.kind].r.includes(req.user.role)) return res.status(403).json({ error: 'Your role is not allowed to do this' });
  res.json(db.prepare('SELECT * FROM records WHERE kind=? ORDER BY id DESC').all(req.params.kind).map(out));
});
app.get('/api/:kind/:id', auth, kindOk, (req, res) => {
  if (!PERM[req.params.kind].r.includes(req.user.role)) return res.status(403).json({ error: 'Your role is not allowed to do this' });
  const row = db.prepare('SELECT * FROM records WHERE id=? AND kind=?').get(+req.params.id, req.params.kind);
  if (!row) return res.status(404).json({ error: 'Not found' });
  if (req.params.kind === 'patients') audit(req, 'view', 'patients', row.id);
  res.json(out(row));
});
app.post('/api/:kind', auth, kindOk, (req, res) => {
  const k = req.params.kind; if (!PERM[k].w.includes(req.user.role)) return res.status(403).json({ error: 'Your role is not allowed to do this' });
  try {
    const d = clean(k, req.body, req.user);
    const r = db.prepare('INSERT INTO records(kind,data,created_by) VALUES(?,?,?)').run(k, JSON.stringify(d), req.user.id);
    audit(req, 'create', k, r.lastInsertRowid); res.status(201).json({ ...d, id: r.lastInsertRowid });
  } catch (e) { res.status(400).json({ error: String(e) }); }
});
app.put('/api/:kind/:id', auth, kindOk, (req, res) => {
  const k = req.params.kind; if (k === 'cp_register') return res.status(405).json({ error: 'Register entries cannot be edited' }); if (!PERM[k].w.includes(req.user.role)) return res.status(403).json({ error: 'Your role is not allowed to do this' });
  const row = db.prepare('SELECT * FROM records WHERE id=? AND kind=?').get(+req.params.id, k);
  if (!row) return res.status(404).json({ error: 'Not found' });
  try {
    const d = clean(k, { ...JSON.parse(row.data), ...req.body }, req.user, JSON.parse(row.data));
    db.prepare('UPDATE records SET data=?, updated_at=CURRENT_TIMESTAMP WHERE id=?').run(JSON.stringify(d), row.id);
    audit(req, 'update', k, row.id); res.json({ ...d, id: row.id });
  } catch (e) { res.status(400).json({ error: String(e) }); }
});
app.delete('/api/:kind/:id', auth, kindOk, (req, res) => {
  const k = req.params.kind; if (!PERM[k].d.includes(req.user.role)) return res.status(403).json({ error: 'Your role is not allowed to do this' });
  const r = db.prepare('DELETE FROM records WHERE id=? AND kind=?').run(+req.params.id, k);
  if (!r.changes) return res.status(404).json({ error: 'Not found' });
  audit(req, 'delete', k, +req.params.id); res.json({ ok: true });
});

app.use('/api', (req, res) => res.status(404).json({ error: 'Not found' }));
// Page lock: hospital pages are blocked on a pharmacy license and vice versa
const HOSP = new Set(['index', 'patients', 'appointments', 'staff', 'pharmacy', 'lab', 'billings', 'reports']);
app.get('/', (req, res) => { const L = current(req); res.redirect(!L.ok ? '/activate.html' : L.edition === 'pharmacy' ? '/cp-dashboard.html' : '/login.html'); });
app.use((req, res, next) => {
  const m = req.path.match(/^\/([\w-]+)\.html$/); if (!m) return next();
  const n = m[1]; if (['login', 'signup', 'activate', 'settings'].includes(n)) return next();
  const L = current(req); if (!L.ok) return res.redirect('/activate.html');
  if (HOSP.has(n) && L.edition === 'pharmacy') return res.redirect('/cp-dashboard.html');
  if (n.startsWith('cp-') && L.edition === 'hospital') return res.redirect('/index.html');
  next();
});
app.use(express.static(path.join(__dirname, 'public')));
app.use((err, req, res, next) => { console.error(err); res.status(500).json({ error: 'Server error' }); });
app.listen(process.env.PORT || 3000, () => console.log('Medicare EMR running on port ' + (process.env.PORT || 3000)));
