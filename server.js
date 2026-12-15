// Lokaler Entwicklungsserver für das Desk Panel.
// - liefert index.html aus
// - leitet /vbn/* an die VBN-OTP-API weiter und hängt dabei den API-Key aus .env an.
//   Der Key bleibt so auf dem Rechner und taucht weder im Browser noch im Git-Repo auf.
// Start: node server.js   (keine weiteren Pakete nötig)

const http = require('http');
const fs = require('fs');
const path = require('path');

const ROOT = __dirname;

// --- .env einlesen (einfacher Parser, ohne Abhängigkeiten) ---
function loadEnv(file) {
  const out = {};
  let txt = '';
  try { txt = fs.readFileSync(file, 'utf8'); } catch (e) { return out; }
  for (const line of txt.split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/i);
    if (!m || line.trim().startsWith('#')) continue;
    out[m[1]] = m[2].replace(/^(['"])(.*)\1$/, '$2');
  }
  return out;
}
const env = Object.assign({}, loadEnv(path.join(ROOT, '.env')), process.env);
const KEY = env.VBN_OTP_KEY || '';
// Der VBN-Server antwortet nur über http (https liefert 404) – eine https-Angabe wird deshalb korrigiert.
const BASE = (env.VBN_OTP_BASE || 'http://gtfsr.vbn.de/api').replace(/\/+$/, '').replace(/^https:\/\/gtfsr\.vbn\.de\b/i, 'http://gtfsr.vbn.de');
const PORT = +env.PORT || 8080;
// Spotify Client ID (öffentlich, kein Geheimnis – PKCE-Login braucht kein Client Secret)
const SPOTIFY_CLIENT_ID = /^[0-9a-f]{32}$/i.test(env.SPOTIFY_CLIENT_ID || '') ? env.SPOTIFY_CLIENT_ID.toLowerCase() : '';
const HOST = env.HOST || '127.0.0.1';
const PLACES_PASSWORD = env.PLACES_PASSWORD || '';

// Der VBN akzeptiert den Key je nach Server als "Bearer <key>" oder nur "<key>".
// Wir probieren beides und merken uns, was funktioniert.
let authStyle = env.VBN_OTP_AUTH || ''; // 'bearer' | 'plain' | '' (= automatisch)
const authHeader = style => (style === 'bearer' ? 'Bearer ' + KEY : KEY);

async function proxyVbn(req, res, sub) {
  if (!KEY) return send(res, 503, { error: 'VBN_OTP_KEY fehlt in .env' });
  const url = BASE + sub;
  const body = req.method === 'POST' ? await readBody(req) : undefined;
  const headers = { Accept: 'application/json' };
  if (body) headers['Content-Type'] = req.headers['content-type'] || 'application/json';
  const styles = authStyle ? [authStyle] : ['plain', 'bearer'];
  let r;
  for (const s of styles) {
    try {
      r = await fetch(url, { method: req.method, headers: Object.assign({ Authorization: authHeader(s) }, headers), body });
    } catch (e) {
      return send(res, 502, { error: 'VBN nicht erreichbar: ' + e.message });
    }
    if (r.status !== 401 && r.status !== 403) { authStyle = s; break; }
  }
  const buf = Buffer.from(await r.arrayBuffer());
  res.writeHead(r.status, { 'Content-Type': r.headers.get('content-type') || 'application/json', 'Cache-Control': 'no-store' });
  res.end(buf);
  console.log(`[vbn] ${req.method} ${sub.slice(0, 120)} -> ${r.status}`);
}

function readBody(req) {
  return new Promise((ok, bad) => {
    const parts = []; let n = 0;
    req.on('data', c => { n += c.length; if (n > 1e6) { req.destroy(); bad(new Error('zu groß')); } else parts.push(c); });
    req.on('end', () => ok(Buffer.concat(parts)));
    req.on('error', bad);
  });
}

function send(res, code, obj) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(obj));
}

// --- Orte mit der PIN entsperren ---
// Der Server prüft die 4-stellige PIN gegen denselben Hash wie die PIN-Sperre im Panel (aus index.html gelesen)
// und gibt nur bei richtiger PIN das Orte-Passwort heraus. Nach 5 Fehlversuchen pro Adresse: 60 s Sperre.
const crypto = require('crypto');
const fromB64u = s => Buffer.from(String(s).replace(/-/g, '+').replace(/_/g, '/'), 'base64');
let LOCK = null;
function lockHash() {
  if (LOCK) return LOCK;
  try {
    const h = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
    const salt = (h.match(/L_SALT='([\w-]+)'/) || [])[1], hash = (h.match(/L_HASH='([\w-]+)'/) || [])[1];
    if (salt && hash) LOCK = { salt: fromB64u(salt), hash: fromB64u(hash) };
  } catch (e) {}
  return LOCK;
}
const fails = new Map();
// Selbstprüfung ohne Geheimnis: kann PLACES_PASSWORD die verschlüsselten Orte in index.html öffnen?
let checkCache = null;
function placesCheck() {
  if (checkCache) return checkCache;
  try {
    const h = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
    const blob = (h.match(/const PLACES_ENC='([\w.-]*)'/) || [])[1] || '';
    if (!blob) return (checkCache = { ok: false, reason: 'keine verschlüsselten Orte in index.html' });
    if (!PLACES_PASSWORD) return (checkCache = { ok: false, reason: 'PLACES_PASSWORD fehlt' });
    const [s, i, c] = blob.split('.').map(fromB64u);
    const key = crypto.pbkdf2Sync(PLACES_PASSWORD, s, 310000, 32, 'sha256');
    const d = crypto.createDecipheriv('aes-256-gcm', key, i);
    d.setAuthTag(c.subarray(c.length - 16));
    JSON.parse(Buffer.concat([d.update(c.subarray(0, c.length - 16)), d.final()]).toString('utf8'));
    checkCache = { ok: true };
  } catch (e) { checkCache = { ok: false, reason: 'PLACES_PASSWORD passt nicht zu den verschlüsselten Orten' }; }
  return checkCache;
}
async function unlock(req, res) {
  if (req.method !== 'POST') return send(res, 405, { error: 'nur POST' });
  if (!PLACES_PASSWORD) return send(res, 503, { error: 'PLACES_PASSWORD ist auf dem Server nicht gesetzt' });
  const L = lockHash();
  if (!L) return send(res, 503, { error: 'PIN-Hash nicht gefunden' });
  const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
  const f = fails.get(ip) || { n: 0, until: 0 };
  if (Date.now() < f.until) return send(res, 429, { error: 'Zu viele Versuche – bitte eine Minute warten' });
  let pin = '';
  try { pin = String(JSON.parse((await readBody(req)).toString() || '{}').pin || ''); } catch (e) {}
  await new Promise(r => setTimeout(r, 400)); // bremst Durchprobieren zusätzlich
  const ok = /^\d{4}$/.test(pin) && crypto.timingSafeEqual(crypto.pbkdf2Sync(pin, L.salt, 310000, 32, 'sha256'), L.hash);
  if (!ok) {
    f.n++; if (f.n >= 5) { f.n = 0; f.until = Date.now() + 60e3; }
    fails.set(ip, f);
    return send(res, 401, { error: 'PIN falsch' });
  }
  fails.delete(ip);
  send(res, 200, { password: PLACES_PASSWORD });
}

// --- Adresse → Koordinaten (Photon / OpenStreetMap) und Autofahrzeit (OSRM / OpenStreetMap) ---
// Beides ohne Schlüssel; Ergebnisse werden im Speicher zwischengespeichert. Keine Live-Verkehrslage.
const geoCache = new Map(), driveCache = new Map();
const UA = { 'User-Agent': 'desk-panel/1.0', Accept: 'application/json' };
async function geo(req, res, q) {
  q = String(q || '').trim().slice(0, 200);
  if (q.length < 3) return send(res, 400, { error: 'Adresse fehlt' });
  if (geoCache.has(q)) return send(res, 200, geoCache.get(q));
  try {
    const r = await fetch('https://photon.komoot.io/api/?limit=1&lang=de&lat=53.08&lon=8.8&q=' + encodeURIComponent(q), { headers: UA });
    const j = await r.json();
    const f = j && j.features && j.features[0];
    if (!f) return send(res, 404, { error: 'Adresse nicht gefunden' });
    const p = f.properties || {}, c = f.geometry.coordinates;
    const out = { lat: c[1], lon: c[0], name: [p.name, p.street && (p.street + (p.housenumber ? ' ' + p.housenumber : '')), p.city].filter(Boolean).join(', ') };
    geoCache.set(q, out);
    send(res, 200, out);
  } catch (e) { send(res, 502, { error: 'Adresssuche nicht erreichbar' }); }
}
const ll = s => { const m = String(s || '').match(/^(-?\d+(?:\.\d+)?),(-?\d+(?:\.\d+)?)$/); return m ? [+m[1], +m[2]] : null; };
async function drive(req, res, u) {
  const a = ll(u.searchParams.get('from')), b = ll(u.searchParams.get('to'));
  if (!a || !b) return send(res, 400, { error: 'from/to fehlen' });
  const key = a.concat(b).map(x => x.toFixed(4)).join(',');
  const c = driveCache.get(key);
  if (c && Date.now() - c.t < 10 * 60e3) return send(res, 200, c.v);
  try {
    const r = await fetch(`https://router.project-osrm.org/route/v1/driving/${a[1]},${a[0]};${b[1]},${b[0]}?overview=false`, { headers: UA });
    const j = await r.json();
    const rt = j && j.routes && j.routes[0];
    if (!rt) return send(res, 404, { error: 'Keine Route gefunden' });
    const v = { duration: Math.round(rt.duration), km: Math.round(rt.distance / 100) / 10 };
    driveCache.set(key, { t: Date.now(), v });
    send(res, 200, v);
  } catch (e) { send(res, 502, { error: 'Routenberechnung nicht erreichbar' }); }
}

// --- Störungen und Hinweise der BSAG (gleiche Quelle wie bsag.de: HAFAS-HIM-Feed + Störticker), 5 Min Zwischenspeicher ---
let alertCache = null;
const decode = s => String(s || '')
  .replace(/<br\s*\/?>/gi, '\n').replace(/<\/(p|li|div)>/gi, '\n').replace(/<[^>]+>/g, ' ')
  .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(+n)).replace(/&#x([0-9a-f]+);/gi, (_, n) => String.fromCharCode(parseInt(n, 16)))
  .replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/&quot;/g, '"').replace(/&lt;/g, '<').replace(/&gt;/g, '>')
  .replace(/&([aou])uml;/gi, (m, c) => ({ a: 'ä', o: 'ö', u: 'ü', A: 'Ä', O: 'Ö', U: 'Ü' })[c]).replace(/&szlig;/g, 'ß')
  .replace(/[ \t]+/g, ' ').replace(/\s*\n\s*/g, '\n').trim();
async function alerts(req, res) {
  if (alertCache && Date.now() - alertCache.t < 5 * 60e3) return send(res, 200, alertCache.v);
  try {
    const base = 'https://www.bsag.de';
    const [rh, rt] = await Promise.all([
      fetch(base + '/typo3conf/ext/iu_bsag/Resources/Public/Scripts/him-feeds/umleitungen-und-hinweise.php', { headers: UA }),
      fetch(base + '/fileadmin/stoermeldungen.html', { headers: UA }).catch(() => null)
    ]);
    const j = await rh.json();
    const ticker = rt && rt.ok ? await rt.text() : '';
    const acuteIds = new Set([...ticker.matchAll(/<li[^>]*id="([^"]+)"/g)].map(m => m[1]));
    const gid = x => typeof x === 'string' ? x : (x && (x[0] || x['#text'])) || '';
    const items = {};
    for (const it of [].concat((j.channel && j.channel.item) || [])) {
      const id = gid(it.guid);
      const title = decode(it.title);
      const text = decode(it.description).replace(/^Betrifft die Linien?:[^\n]*\n?/i, '').replace(/^\s*(Grafische Darstellung|Darstellung der Umleitung(en)?)\s*$/gim, '').replace(/\n{2,}/g, '\n').trim();
      items[id] = { id, title, text, date: it.pubDate ? new Date(it.pubDate).toISOString() : '', acute: acuteIds.has(id) || /^aktuelle meldung/i.test(title) };
    }
    const lines = {};
    for (const [ln, ids] of Object.entries(j.lineMessages || {})) {
      if (!ln) continue;
      lines[ln] = [].concat(ids || []).map(gid).map(id => items[id]).filter(Boolean);
    }
    const tick = [...ticker.matchAll(/<li[^>]*id="([^"]+)"[^>]*>([\s\S]*?)<\/li>/g)].map(m => ({ id: m[1], text: decode(m[2]) }));
    const v = { lines, ticker: tick, updated: new Date().toISOString(), source: 'BSAG' };
    alertCache = { t: Date.now(), v };
    send(res, 200, v);
  } catch (e) {
    if (alertCache) return send(res, 200, alertCache.v);
    send(res, 502, { error: 'BSAG-Meldungen nicht erreichbar' });
  }
}

// --- tagesschau: Top-Themen der Startseite + neueste Meldungen (öffentliche API), 3 Min Zwischenspeicher ---
let newsCache = null;
const TS_UA = { 'User-Agent': 'Mozilla/5.0 (desk-panel)' };
const tsItem = n => {
  const v = (n.teaserImage && n.teaserImage.imageVariants) || {};
  return {
    id: n.externalId || n.sophoraId || n.shareURL, title: String(n.title || '').trim(), top: String(n.topline || '').trim(),
    text: String(n.firstSentence || '').trim(), date: n.date || '', url: n.shareURL || n.detailsweb || '',
    img: v['16x9-640'] || v['16x9-512'] || v['16x9-960'] || '', breaking: !!n.breakingNews, ressort: n.ressort || ''
  };
};
async function news(req, res) {
  if (newsCache && Date.now() - newsCache.t < 3 * 60e3) return send(res, 200, newsCache.v);
  try {
    const [rh, rn] = await Promise.all([
      fetch('https://www.tagesschau.de/api2u/homepage/', { headers: TS_UA }),
      fetch('https://www.tagesschau.de/api2u/news/', { headers: TS_UA }).catch(() => null)
    ]);
    const h = await rh.json(), n = rn && rn.ok ? await rn.json() : { news: [] };
    const ok = x => x && x.title && x.type === 'story';
    const top = (h.news || []).filter(ok).map(tsItem).slice(0, 8);
    const seen = new Set(top.map(x => x.id));
    const latest = (n.news || []).filter(ok).map(tsItem).filter(x => !seen.has(x.id))
      .sort((a, b) => String(b.date).localeCompare(String(a.date))).slice(0, 10);
    const v = { top, latest, updated: new Date().toISOString(), source: 'tagesschau.de' };
    newsCache = { t: Date.now(), v };
    send(res, 200, v);
  } catch (e) {
    if (newsCache) return send(res, 200, newsCache.v);
    send(res, 502, { error: 'tagesschau nicht erreichbar' });
  }
}

// --- Spritpreise: Tankerkönig (Schlüssel TANKERKOENIG_KEY in .env / Vercel), günstigste offene Tankstelle im Umkreis, 5 Min Zwischenspeicher ---
const TK_RAW = String(env.TANKERKOENIG_KEY || '').trim().replace(/^["']|["']$/g, '').trim();
const TK_KEY = /^[0-9a-f-]{36}$/i.test(TK_RAW) ? TK_RAW : '';
const fuelCache = new Map();
async function fuel(req, res, u) {
  if (!TK_KEY) return send(res, 503, { error: 'Kein Tankerkönig-Schlüssel hinterlegt', nokey: true });
  const lat = +u.searchParams.get('lat'), lon = +u.searchParams.get('lon');
  const type = ['e5', 'e10', 'diesel'].includes(u.searchParams.get('type')) ? u.searchParams.get('type') : 'e10';
  const fav = /^[0-9a-f-]{36}$/i.test(u.searchParams.get('fav') || '') ? u.searchParams.get('fav').toLowerCase() : '';
  if (!isFinite(lat) || !isFinite(lon) || Math.abs(lat) > 90 || Math.abs(lon) > 180) return send(res, 400, { error: 'Ort fehlt' });
  const k = lat.toFixed(3) + ',' + lon.toFixed(3) + ',' + type + ',' + fav;
  const c = fuelCache.get(k);
  if (c && Date.now() - c.t < 5 * 60e3) return send(res, 200, c.v);
  try {
    const r = await fetch(`https://creativecommons.tankerkoenig.de/json/list.php?lat=${lat}&lng=${lon}&rad=5&sort=dist&type=${type}&apikey=${TK_KEY}`);
    const j = await r.json();
    if (!j.ok) throw new Error(j.message || 'Tankerkönig-Fehler');
    const near = (j.stations || []).slice(0, 40).map(s => ({ id: s.id, name: s.name, brand: s.brand, street: [s.street, s.houseNumber].filter(Boolean).join(' '), dist: s.dist, price: s.price || null, open: !!s.isOpen, lat: s.lat, lng: s.lng }));
    const open = near.filter(s => s.open && s.price);
    const cheapest = open.length ? open.reduce((a, b) => (b.price < a.price || (b.price === a.price && b.dist < a.dist) ? b : a)) : null;
    let favSt = fav ? near.find(s => s.id === fav) || null : null;
    if (fav && !favSt) {
      // favourite outside the 5 km list: ask for its price directly
      try {
        const p = await (await fetch(`https://creativecommons.tankerkoenig.de/json/prices.php?ids=${fav}&apikey=${TK_KEY}`)).json();
        const x = p && p.ok && p.prices && p.prices[fav];
        if (x) favSt = { id: fav, price: typeof x[type] === 'number' ? x[type] : null, open: x.status === 'open' };
      } catch (e) {}
    }
    const v = { type, cheapest, fav: favSt, near, updated: new Date().toISOString(), source: 'Tankerkönig (MTS-K)' };
    fuelCache.set(k, { t: Date.now(), v });
    send(res, 200, v);
  } catch (e) {
    if (c) return send(res, 200, c.v);
    send(res, 502, { error: 'Spritpreise nicht erreichbar' });
  }
}

// --- Werder live: öffentliches ESPN-Scoreboard (Bundesliga + DFB-Pokal), Tore + Karten, 15 s Zwischenspeicher ---
let wbCache = null;
const WB_ID = '137';
const WB_NAMES = { 'FC Cologne': 'Köln', 'Cologne': 'Köln', 'Bayern Munich': 'Bayern', 'Munich': 'Bayern', 'Hamburg SV': 'HSV', 'Mainz': 'Mainz 05', 'TSG Hoffenheim': 'Hoffenheim', 'Monchengladbach': 'Gladbach', 'Mönchengladbach': 'Gladbach' };
const wbName = t => WB_NAMES[t.shortDisplayName] || WB_NAMES[t.displayName] || t.shortDisplayName || t.displayName || '';
async function werder(req, res) {
  if (wbCache && Date.now() - wbCache.t < 15e3) return send(res, 200, wbCache.v);
  try {
    const ymd = new Intl.DateTimeFormat('sv-SE', { timeZone: 'Europe/Berlin' }).format(new Date()).replace(/-/g, '');
    let ev = null, comp = '';
    for (const [lg, name] of [['ger.1', 'Bundesliga'], ['ger.dfb_pokal', 'DFB-Pokal']]) {
      const r = await fetch('https://site.api.espn.com/apis/site/v2/sports/soccer/' + lg + '/scoreboard?dates=' + ymd, { headers: TS_UA }).catch(() => null);
      if (!r || !r.ok) continue;
      const j = await r.json();
      ev = (j.events || []).find(e => (e.competitions[0].competitors || []).some(c => c.team && c.team.id === WB_ID));
      if (ev) { comp = name; break; }
    }
    let v = { match: null, source: 'ESPN' };
    if (ev) {
      const c = ev.competitions[0], st = c.status || {}, ty = st.type || {};
      const side = id => { const t = c.competitors.find(x => x.team.id === id); return t ? (t.homeAway === 'home' ? 'h' : 'a') : ''; };
      const team = ha => { const t = c.competitors.find(x => x.homeAway === ha) || {}; const id = t.team && t.team.id; return { name: wbName(t.team || {}), score: t.score == null ? null : +t.score, werder: id === WB_ID, logo: id ? 'https://a.espncdn.com/combiner/i?img=/i/teamlogos/soccer/500/' + id + '.png&w=64&h=64' : '' }; };
      const events = (c.details || []).map(x => ({
        t: x.redCard ? 'red' : x.yellowCard ? 'yellow' : x.scoringPlay ? (x.ownGoal ? 'og' : x.penaltyKick ? 'pen' : 'goal') : '',
        min: (x.clock && x.clock.displayValue) || '', sec: (x.clock && x.clock.value) || 0,
        name: ((x.athletesInvolved || [])[0] || {}).displayName || '', side: side(x.team && x.team.id)
      })).filter(x => x.t);
      v = { match: { id: ev.id, comp, ko: ev.date, state: ty.state || 'pre', status: ty.name || '', clock: st.displayClock || '', period: st.period || 0, home: team('home'), away: team('away'), events }, source: 'ESPN', updated: new Date().toISOString() };
    }
    wbCache = { t: Date.now(), v };
    send(res, 200, v);
  } catch (e) {
    if (wbCache) return send(res, 200, wbCache.v);
    send(res, 502, { error: 'Spieldaten nicht erreichbar' });
  }
}

// Nur diese Adressen liefern die Seite aus – .env, server.js usw. nie.
// Fester Pfad, damit Vercel index.html beim Bündeln der Funktion mitnimmt.
const INDEX_FILE = path.join(__dirname, 'index.html');
const STATIC = { '/': 1, '/index.html': 1 };

http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://localhost');
  try {
    if (u.pathname === '/vbn-status') return send(res, 200, { key: !!KEY, base: BASE, auth: authStyle || 'auto' });
    if (u.pathname === '/config') return send(res, 200, { spotifyClientId: SPOTIFY_CLIENT_ID });
    if (u.pathname === '/unlock') return await unlock(req, res);
    if (u.pathname === '/unlock-check') return send(res, 200, placesCheck());
    if (u.pathname === '/geo') return await geo(req, res, u.searchParams.get('q'));
    if (u.pathname === '/drive') return await drive(req, res, u);
    if (u.pathname === '/alerts') return await alerts(req, res);
    if (u.pathname === '/news') return await news(req, res);
    if (u.pathname === '/werder') return await werder(req, res);
    if (u.pathname === '/fuel') return await fuel(req, res, u);
    if (u.pathname.startsWith('/vbn/')) return await proxyVbn(req, res, u.pathname.slice(4) + u.search);
    if (!STATIC[u.pathname]) return send(res, 404, { error: 'nicht gefunden' });
    // erst lesen, dann antworten: fehlt die Datei, gibt es einen sauberen Fehler statt einer hängenden Antwort
    const html = fs.readFileSync(INDEX_FILE);
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' });
    res.end(html);
  } catch (e) {
    send(res, 500, { error: e.message });
  }
}).listen(PORT, HOST, () => {
  console.log(`Desk Panel läuft auf http://${HOST === '0.0.0.0' ? 'localhost' : HOST}:${PORT}`);
  console.log(KEY ? 'VBN-OTP-Key aus .env geladen.' : 'Achtung: VBN_OTP_KEY in .env ist leer.');
  console.log(SPOTIFY_CLIENT_ID ? 'Spotify Client ID aus .env geladen.' : 'Hinweis: SPOTIFY_CLIENT_ID in .env fehlt oder hat nicht 32 Zeichen.');
});
