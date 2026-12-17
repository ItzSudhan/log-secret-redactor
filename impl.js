// Redact API keys, emails and card numbers from a log, in the brief's order:
//   text.replace(KEYS, '[KEY]').replace(EMAILS, '[EMAIL]').replace(CARDS, '[CARD]')
// Every pattern is ASCII, so the file is read as latin1 (one character per
// byte) and written back as latin1: every byte outside a match is unchanged.

// The run is a few milliseconds of work: compiling the scanner with TurboFan
// costs more than it saves, and a regular expression that runs once should be
// compiled to machine code at once rather than interpreted first. The flags
// are set through the v8 binding, which costs far less to reach than
// require('v8') (with require('v8') in its place if the binding is missing).
{
  const flags = '--no-opt --regexp-tier-up-ticks=0';
  process.noDeprecation = true;
  let v8 = null;
  try {
    v8 = process.binding('v8');
  } catch (e) {}
  if (v8 === null || typeof v8.setFlagsFromString !== 'function') v8 = require('v8');
  v8.setFlagsFromString(flags);
}
const fs = require('fs');

const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';

const KEYS = /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g;
const CARDS = /\b(?:\d{4}[- ]?){3}\d{4}\b/g;

// Character classes of /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g.
const LOCAL = 1;   // [A-Za-z0-9._%+-]
const DOMAIN = 2;  // [A-Za-z0-9.-]
const ALPHA = 4;   // [A-Za-z]
const CLS = new Uint8Array(256);
for (let c = 0; c < 128; c++) {
  const ch = String.fromCharCode(c);
  if (/[A-Za-z0-9._%+-]/.test(ch)) CLS[c] |= LOCAL;
  if (/[A-Za-z0-9.-]/.test(ch)) CLS[c] |= DOMAIN;
  if (/[A-Za-z]/.test(ch)) CLS[c] |= ALPHA;
}

// The email pass without the regex engine, whose leading [..]+ would retry
// from every character of every long token. The local part cannot hold "@",
// so a match is anchored at an "@": its local part is the run of local
// characters just before it (from the end of the last match at the
// earliest), and the greedy domain gives back characters until the
// rightmost "." inside the run of domain characters that two letters follow;
// the last part then takes every letter after that ".". That is the leftmost
// match the regex would find, and the search goes on after it.
function redactEmails(t) {
  const n = t.length;
  let out = '';
  let last = 0;
  let at = t.indexOf('@');
  while (at !== -1) {
    let s = at;
    while (s > last && CLS[t.charCodeAt(s - 1)] & LOCAL) s--;
    if (s < at) {
      let e = at + 1;
      while (e < n && CLS[t.charCodeAt(e)] & DOMAIN) e++;
      let d = e - 3;
      while (d >= at + 2) {
        if (t.charCodeAt(d) === 46 && CLS[t.charCodeAt(d + 1)] & ALPHA && CLS[t.charCodeAt(d + 2)] & ALPHA) break;
        d--;
      }
      if (d >= at + 2) {
        let end = d + 3;
        while (end < n && CLS[t.charCodeAt(end)] & ALPHA) end++;
        out += t.slice(last, s) + '[EMAIL]';
        last = end;
        at = t.indexOf('@', end);
        continue;
      }
    }
    at = t.indexOf('@', at + 1);
  }
  return last === 0 ? t : out + t.slice(last);
}

for (const name of fs.readdirSync(inDir)) {
  if (!name.endsWith('.in')) continue;
  const text = fs.readFileSync(inDir + '/' + name, 'latin1');
  const out = redactEmails(text.replace(KEYS, '[KEY]')).replace(CARDS, '[CARD]');
  fs.writeFileSync(outDir + '/' + name.slice(0, -3) + '.out', out, 'latin1');
}
