// server.js
// Minimal Express backend for URL & Leak Scanner (authorized, defensive use only)

const express = require('express');
const axios = require('axios');
const cheerio = require('cheerio');
const rateLimit = require('express-rate-limit');
const robotsParser = require('robots-parser');
const { parse: parseTld } = require('tldts');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const app = express();
app.use(express.json({ limit: '1mb' }));
app.use(express.static('public')); // serve frontend from /public

// Basic config
const PORT = process.env.PORT || 3000;
const USER_AGENT = 'URL-Leak-Scanner/1.0 (+https://example.com)';
const BLACKLISTED_DOMAINS = new Set(['google.com','facebook.com','amazon.com','twitter.com']);

// Simple request rate limiting per IP
const limiter = rateLimit({ windowMs: 60_000, max: 6 }); // 6 requests per minute
app.use(limiter);

// Utility: write consent log (append-only)
function logConsent(record) {
  try {
    const logfile = path.join(__dirname, 'consents.log');
    fs.appendFileSync(logfile, JSON.stringify(record) + '\\n');
  } catch (e) {
    console.warn('Failed to write consent log', e.message);
  }
}

// Utility: compute SHA-256 hex
function sha256Hex(s) {
  return crypto.createHash('sha256').update(s, 'utf8').digest('hex');
}

// Heuristic secret regexes (defensive only)
const SECRET_PATTERNS = [
  { name: 'AWS Access Key (AKIA...)', re: /\b(AKIA[0-9A-Z]{16})\b/g },
  { name: 'Google API key (AIza...)', re: /\b(AIza[0-9A-Za-z_\-]{20,})\b/g },
  { name: 'Stripe key (sk_live_/sk_test_)', re: /\b(sk_(live|test)_[0-9A-Za-z]{16,})\b/g },
  { name: 'api_key param', re: /api[_-]?key\s*[:=]\s*['"]?([A-Za-z0-9_\-]{8,})['"]?/ig },
  { name: 'Authorization header-like', re: /Authorization\s*:\s*([A-Za-z0-9\-._~=+\/]{10,})/ig },
  { name: 'Long token (base64-like)', re: /\b([A-Za-z0-9_\-]{30,})\b/g }
];

// Mask function: show only first/last 4 characters
function maskValue(val) {
  if (!val) return '';
  if (val.length <= 10) return val.slice(0,1) + '****' + val.slice(-1);
  return val.slice(0,4) + '****' + val.slice(-4);
}

// Resolve relative URLs safely using URL constructor
function resolveUrl(base, relative) {
  try { return new URL(relative, base).href; } catch (e) { return null; }
}

// Respect robots.txt for the target origin — returns boolean allowed
async function isAllowedByRobots(targetUrl) {
  try {
    const u = new URL(targetUrl);
    const robotsUrl = u.origin + '/robots.txt';
    const res = await axios.get(robotsUrl, { headers: { 'User-Agent': USER_AGENT }, timeout: 5000 });
    const robots = robotsParser(robotsUrl, res.data);
    return robots.isAllowed(targetUrl, USER_AGENT);
  } catch (e) {
    // if robots.txt inaccessible, be conservative: allow
    return true;
  }
}

// Extract URLs and run secret heuristics from HTML text
function extractFromHtml(html, base) {
  const $ = cheerio.load(html);
  const urls = [];
  const add = (type, raw) => { const resolved = resolveUrl(base, raw); if (resolved) urls.push({ type, raw, resolved }); };

  // tags and attributes
  const mapping = [ ['a','href','anchor'], ['link','href','link'], ['img','src','image'], ['script','src','script'], ['iframe','src','iframe'], ['form','action','form'], ['video','src','video'], ['source','src','source'], ['object','data','object'] ];
  mapping.forEach(([tag, attr, type]) => {
    $(tag).each((i,el) => { const v = $(el).attr(attr); if (v) add(type,v); });
  });

  // CSS url(...) inside style tags
  $('style').each((i,el) => {
    const text = $(el).text();
    const re = /url\((?:'|")?([^'")]+)(?:'|")?\)/gi;
    let m; while ((m = re.exec(text))) { add('css', m[1]); }
  });

  // inline style attributes
  $('[style]').each((i,el)=>{
    const st = $(el).attr('style')||'';
    const re = /url\((?:'|")?([^'")]+)(?:'|")?\)/gi;
    let m; while ((m = re.exec(st))) { add('css-inline', m[1]); }
  });

  // meta refresh
  $('meta[http-equiv]').each((i,el)=>{
    const eq = ($(el).attr('http-equiv')||'').toLowerCase();
    if (eq === 'refresh') {
      const content = $(el).attr('content')||'';
      const mm = content.match(/url=([^;]+)/i);
      if (mm) add('meta-refresh', mm[1].trim());
    }
  });

  // inline scripts: look for fetch('...'), open('GET','...') and any http(s) literals
  const scripts = $('script').map((i,el)=>$(el).html()||'').get().join('\n');
  const fetchRe = /fetch\(\s*['"]([^'"]+)['"]/gi; let m;
  while ((m = fetchRe.exec(scripts))) add('fetch', m[1]);
  const xhrRe = /open\(\s*['"][A-Z]+['"]\s*,\s*['"]([^'"]+)['"]/gi;
  while ((m = xhrRe.exec(scripts))) add('xhr', m[1]);

  const absRe = /https?:\/\/[0-9A-Za-z\-._~:/?#\[\]@!$&'()*+,;=%]+/gi;
  while ((m = absRe.exec(html + '\n' + scripts))) add('literal', m[0]);

  // dedupe by resolved
  const seen = new Set();
  const out = [];
  for (const u of urls) {
    if (!u.resolved) continue;
    if (seen.has(u.resolved)) continue;
    seen.add(u.resolved);
    out.push(u);
  }

  // scan for secrets in the entire HTML+scripts text
  const textForScan = html + '\n' + scripts;
  const secrets = [];
  SECRET_PATTERNS.forEach(p => {
    let re = p.re;
    let mm;
    // ensure global
    const flags = (re.flags || 'g').includes('g') ? re.flags : re.flags + 'g';
    re = new RegExp(re.source, flags);
    let count = 0;
    while ((mm = re.exec(textForScan)) && count < 10) {
      const raw = mm[1] || mm[0];
      if (p.name.includes('Long token') && raw.length < 30) continue;
      const masked = maskValue(raw);
      const fingerprint = sha256Hex(raw);
      secrets.push({ label: p.name, masked, fingerprint: fingerprint.slice(0,12) });
      count++;
    }
  });

  return { urls: out, secrets };
}

// Simple domain extraction using URL and tldts for canonical domain
function getDomain(hostOrUrl) {
  try {
    const u = new URL(hostOrUrl);
    return parseTld(u.hostname).domain || u.hostname;
  } catch (e) {
    return parseTld(hostOrUrl).domain || hostOrUrl;
  }
}

// POST /scan
// body: { targetUrl, confirmDomain (typed by user to confirm), consentText }
app.post('/scan', async (req, res) => {
  try {
    const { targetUrl, confirmDomain, consentText } = req.body || {};
    if (!targetUrl || !confirmDomain || !consentText) return res.status(400).json({ error: 'targetUrl, confirmDomain and consentText required' });

    // check confirmation
    const targetDomain = getDomain(targetUrl);
    if (!targetDomain) return res.status(400).json({ error: 'Unable to parse target domain' });
    if (confirmDomain.toLowerCase() !== targetDomain.toLowerCase()) {
      return res.status(400).json({ error: 'confirmDomain must exactly match the target domain (safety check)' });
    }

    if (BLACKLISTED_DOMAINS.has(targetDomain.toLowerCase())) return res.status(403).json({ error: 'Scanning this domain is disallowed by policy' });

    // record consent (append-only)
    const consentRecord = { timestamp: new Date().toISOString(), targetDomain, consentText: String(consentText).slice(0,1000) };
    logConsent(consentRecord);

    // robots.txt check
    const allowed = await isAllowedByRobots(targetUrl);
    if (!allowed) return res.status(403).json({ error: 'Robots.txt disallows fetching this URL' });

    // fetch page with timeout and limited redirects
    const resp = await axios.get(targetUrl, {
      headers: { 'User-Agent': USER_AGENT },
      timeout: 10_000,
      maxRedirects: 3,
      responseType: 'text'
    });

    const html = resp.data || '';
    const extracted = extractFromHtml(html, targetUrl);

    // server returns full resolved URLs but secrets are masked and only fingerprint shown
    return res.json({ ok: true, targetDomain, extracted });

  } catch (err) {
    console.error('Scan error', err && err.message);
    return res.status(500).json({ error: 'Server error', details: err.message });
  }
});

app.get('/', (req, res) => res.send('URL & Leak Scanner backend. POST /scan'));

app.listen(PORT, () => console.log('Server listening on', PORT));