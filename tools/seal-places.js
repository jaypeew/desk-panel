// Verschlüsselt places.json (Arbeit, Hochschule, Wetterort) mit PLACES_PASSWORD aus .env
// und schreibt das Ergebnis in index.html (Zeile mit PLACES_ENC). Klartext bleibt nur lokal.
// Aufruf: node tools/seal-places.js
// Format und Verfahren wie im Panel: PBKDF2-SHA256 (310.000 Runden) -> AES-256-GCM, "salt.iv.ciphertext" (base64url)

const fs = require('fs');
const path = require('path');
const { webcrypto: crypto } = require('crypto');

const ROOT = path.join(__dirname, '..');
const envTxt = (() => { try { return fs.readFileSync(path.join(ROOT, '.env'), 'utf8'); } catch (e) { return ''; } })();
const envPw = (envTxt.match(/^\s*PLACES_PASSWORD\s*=\s*(.*?)\s*$/m) || [])[1] || '';
const PW = process.env.PLACES_PASSWORD || envPw.replace(/^(['"])(.*)\1$/, '$2');
if (PW.length < 8) { console.error('PLACES_PASSWORD in .env fehlt oder ist kürzer als 8 Zeichen.'); process.exit(1); }

const places = JSON.parse(fs.readFileSync(path.join(ROOT, 'places.json'), 'utf8'));
const b64u = u8 => Buffer.from(u8).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

(async () => {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(PW), 'PBKDF2', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 310000, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(JSON.stringify(places))));
  const blob = b64u(salt) + '.' + b64u(iv) + '.' + b64u(ct);

  const file = path.join(ROOT, 'index.html');
  const html = fs.readFileSync(file, 'utf8');
  const re = /const PLACES_ENC='[^']*';/;
  if (!re.test(html)) { console.error('Zeile "const PLACES_ENC=\'…\';" nicht in index.html gefunden.'); process.exit(1); }
  fs.writeFileSync(file, html.replace(re, `const PLACES_ENC='${blob}';`));
  console.log('Orte verschlüsselt und in index.html eingetragen (' + blob.length + ' Zeichen).');
})();
