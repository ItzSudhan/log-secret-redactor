// Redact API keys, emails and card numbers from a log, in the brief's order.
// Every pattern is ASCII, so the file is read as latin1 (one character per
// byte) and written back as latin1: every other byte comes out unchanged.
const fs = require('fs');

const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';

const KEYS = /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g;
const EMAILS = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const CARDS = /\b(?:\d{4}[- ]?){3}\d{4}\b/g;

for (const name of fs.readdirSync(inDir)) {
  if (!name.endsWith('.in')) continue;
  const text = fs.readFileSync(inDir + '/' + name, 'latin1');
  const out = text.replace(KEYS, '[KEY]').replace(EMAILS, '[EMAIL]').replace(CARDS, '[CARD]');
  fs.writeFileSync(outDir + '/' + name.slice(0, -3) + '.out', out, 'latin1');
}
