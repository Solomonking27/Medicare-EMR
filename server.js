// Medicare EMR - simple server with edition licensing (hospital / pharmacy / both)
// Needs only: npm install express   (crypto and fs are built into Node)
const express = require('express'), path = require('path'), fs = require('fs'), crypto = require('crypto');
const app = express();
const PORT = process.env.PORT || 3000;
app.set('trust proxy', 1);
app.use(express.json({ limit: '10kb' }));

// ---------- LICENSE CHECK ----------
// Codes are signed with the vendor's PRIVATE key. This server holds only the PUBLIC key,
// so a code can be checked here but can never be forged here.
const PUB_FILE = path.join(__dirname, 'license-public.pem');
const LIC_FILE = path.join(__dirname, 'license.json');
const PUB = fs.existsSync(PUB_FILE) ? fs.readFileSync(PUB_FILE, 'utf8') : null;
const EDITIONS = ['hospital', 'pharmacy', 'both'];

function verify(code, host) {
  try {
    if (!PUB) return { ok: false, error: 'This server has no license-public.pem file' };
    const [payload, sig] = String(code).trim().replace(/^MCEMR-/, '').split('.');
    if (!crypto.verify(null, Buffer.from(payload, 'base64url'), PUB, Buffer.from(sig, 'base64url'))) return { ok: false, error: 'Invalid license code' };
    const L = JSON.parse(Buffer.from(payload, 'base64url').toString());
    if (!EDITIONS.includes(L.edition)) return { ok: false, error: 'Invalid license code' };
    if (L.exp && Date.now() > L.exp) return { ok: false, error: 'This license has expired' };
    if (L.host && L.host !== host) return { ok: false, error: 'This license is for a different domain' };
    return { ok: true, ...L };
  } catch { return { ok: false, error: 'Invalid license code' }; }
}
function storedCode() {
  try { return JSON.parse(fs.readFileSync(LIC_FILE, 'utf8')).code; } catch { return process.env.LICENSE_KEY || null; }
}
function current(req) {
  const code = storedCode();
  return code ? verify(code, req.hostname) : { ok: false, error: 'Not activated' };
}

app.get('/api/license', (req, res) => {
  const L = current(req);
  res.json({ activated: L.ok, edition: L.ok ? L.edition : null, error: L.ok ? undefined : L.error });
});

const tries = new Map();   // simple brake on repeated activation attempts
app.post('/api/license/activate', (req, res) => {
  const t = tries.get(req.ip) || { n: 0, at: Date.now() };
  if (Date.now() - t.at > 600000) { t.n = 0; t.at = Date.now(); }
  tries.set(req.ip, t);
  if (++t.n > 10) return res.status(429).json({ error: 'Too many attempts. Try again in 10 minutes.' });
  const code = String((req.body || {}).code || '').trim();
  const v = verify(code, req.hostname);
  if (!v.ok) return res.status(400).json({ error: v.error });
  fs.writeFileSync(LIC_FILE, JSON.stringify({ code, activatedAt: new Date().toISOString() }));
  res.json({ edition: v.edition, customer: v.customer });
});

// ---------- PAGE LOCK ----------
// hospital edition  = hospital pages only (incl. its login, signup, settings)
// pharmacy edition  = community pharmacy pages only (incl. cp-login, cp-signup, cp-settings)
// both              = everything
const HOSPITAL_PAGES = new Set(['index', 'patients', 'appointments', 'staff', 'pharmacy', 'lab', 'billings', 'reports', 'settings', 'login', 'signup']);
const PHARMACY_EQUIVALENT = { login: '/cp-login.html', signup: '/cp-signup.html', settings: '/cp-settings.html' };
app.get('/', (req, res) => {
  const L = current(req);
  res.redirect(!L.ok ? '/activate.html' : L.edition === 'pharmacy' ? '/cp-dashboard.html' : '/index.html');
});
app.use((req, res, next) => {
  let p; try { p = decodeURIComponent(req.path).toLowerCase(); } catch { return res.status(400).end(); }
  const m = path.basename(p).match(/^([a-z0-9_-]+)\.htm/);   // also catches "cp-pos.html." and similar tricks
  if (!m) return next();
  const stem = m[1];
  if (stem === 'activate') return next();
  const L = current(req);
  if (!L.ok) return res.redirect('/activate.html');
  if (L.edition === 'pharmacy' && HOSPITAL_PAGES.has(stem)) return res.redirect(PHARMACY_EQUIVALENT[stem] || '/cp-login.html');
  if (L.edition === 'hospital' && stem.startsWith('cp-')) return res.redirect('/login.html');
  next();
});

app.use(express.static(path.join(__dirname, 'public')));
app.listen(PORT, () => console.log(`Medicare EMR running on http://localhost:${PORT}`));
