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

// Nur diese Adressen liefern die Seite aus – .env, server.js usw. nie.
// Fester Pfad, damit Vercel index.html beim Bündeln der Funktion mitnimmt.
const INDEX_FILE = path.join(__dirname, 'index.html');
const STATIC = { '/': 1, '/index.html': 1 };

http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://localhost');
  try {
    if (u.pathname === '/vbn-status') return send(res, 200, { key: !!KEY, base: BASE, auth: authStyle || 'auto' });
    if (u.pathname === '/config') return send(res, 200, { spotifyClientId: SPOTIFY_CLIENT_ID });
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
