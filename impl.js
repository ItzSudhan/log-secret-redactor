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

// The email pass of /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g,
// without letting the regex engine retry its leading [..]+ from every
// character of every long token. The local part cannot hold "@", so a match
// is anchored at an "@". One sticky regex tried at each "@" reads the run of
// local characters just before it with a lookbehind (the regex engine walks
// it backwards in machine code, where a loop here would run in the
// interpreter) and matches the pattern's own domain part after it, as greedy
// as the brief's. The local part starts at the end of the last match at the
// earliest. That is the leftmost match the regex would find, and the search
// goes on after it. Each run is read once, by the "@" that ends it.
const EMAIL_AT = /(?<=([A-Za-z0-9._%+-]+))@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/y;

function redactEmails(t) {
  let out = '';
  let last = 0;
  let at = t.indexOf('@');
  while (at !== -1) {
    EMAIL_AT.lastIndex = at;
    const m = EMAIL_AT.exec(t);
    if (m !== null) {
      let s = at - m[1].length;
      if (s < last) s = last;
      if (s < at) {
        out += t.slice(last, s) + '[EMAIL]';
        last = EMAIL_AT.lastIndex;
        at = t.indexOf('@', last);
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

// Every output is written synchronously by now: leave at once, without the
// exit handlers and heap teardown that a normal exit runs.
if (typeof process.reallyExit === 'function') process.reallyExit(0);
