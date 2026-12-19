// env-secret-guard scanner core (no vscode dependency, 100% offline).
'use strict';

const PLACEHOLDER_RE = /(your[_-]|xxx+|<[^>]*>|\$\{|\{\{|changeme|change_me|example|placeholder|dummy|sample|replace|insert|todo|fixme|\.\.\.|redacted|\*{3,}|^none$|^null$|^true$|^false$|^(test|secret|password|token|key)[_-]?$|process\.env|os\.environ|getenv)/i;
const B58 = '[1-9A-HJ-NP-Za-km-z]';

const RULES = [
  ['anthropic-api-key', 'critical', /\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{20,}/g, 'Anthropic API key'],
  ['openai-api-key', 'critical', /\bsk-(?:proj-|svcacct-|admin-)?(?!ant-)[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,}|\bsk-proj-[A-Za-z0-9_\-]{40,}/g, 'OpenAI API key'],
  ['aws-access-key-id', 'high', /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g, 'AWS access key ID'],
  ['aws-secret-access-key', 'critical', /aws[_-]?secret[_-]?access[_-]?key\s*[=:]\s*['"]?([A-Za-z0-9/+=]{40})/gi, 'AWS secret access key', 1, 3.5],
  ['github-token', 'critical', /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b/g, 'GitHub personal/OAuth/app token'],
  ['github-fine-grained-pat', 'critical', /\bgithub_pat_[A-Za-z0-9_]{22,255}\b/g, 'GitHub fine-grained PAT'],
  ['gitlab-pat', 'high', /\bglpat-[A-Za-z0-9_\-]{20,}\b/g, 'GitLab personal access token'],
  ['stripe-live-key', 'critical', /\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}\b/g, 'Stripe live secret/restricted key'],
  ['stripe-test-key', 'medium', /\b(?:sk|rk)_test_[0-9a-zA-Z]{20,}\b/g, 'Stripe test secret key'],
  ['stripe-webhook-secret', 'high', /\bwhsec_[A-Za-z0-9]{24,}\b/g, 'Stripe webhook signing secret'],
  ['slack-token', 'high', /\bxox[abprs]-[A-Za-z0-9\-]{10,}\b/g, 'Slack token'],
  ['slack-webhook', 'high', /https:\/\/hooks\.slack\.com\/services\/T[A-Za-z0-9]+\/B[A-Za-z0-9]+\/[A-Za-z0-9]{20,}/g, 'Slack incoming webhook URL'],
  ['google-api-key', 'high', /\bAIza[0-9A-Za-z_\-]{35}\b/g, 'Google API key'],
  ['google-oauth-secret', 'high', /\bGOCSPX-[A-Za-z0-9_\-]{28}\b/g, 'Google OAuth client secret'],
  ['huggingface-token', 'high', /\bhf_[A-Za-z0-9]{30,}\b/g, 'Hugging Face token'],
  ['npm-token', 'high', /\bnpm_[A-Za-z0-9]{36}\b/g, 'npm access token'],
  ['pypi-token', 'critical', /\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}/g, 'PyPI API token'],
  ['sendgrid-api-key', 'high', /\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b/g, 'SendGrid API key'],
  ['twilio-api-key', 'high', /\bSK[0-9a-fA-F]{32}\b/g, 'Twilio API key SID'],
  ['digitalocean-token', 'high', /\bdop_v1_[a-f0-9]{64}\b/g, 'DigitalOcean token'],
  ['shopify-token', 'high', /\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b/g, 'Shopify access token'],
  ['telegram-bot-token', 'high', /\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b/g, 'Telegram bot token'],
  ['jwt', 'medium', /\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b/g, 'JSON Web Token'],
  ['pem-private-key', 'critical', /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----/g, 'PEM private key'],
  ['solana-keypair-json', 'critical', /\[\s*(?:\d{1,3}\s*,\s*){63}\d{1,3}\s*\]/g, 'Solana keypair JSON byte array (64 bytes)'],
  ['solana-private-key-base58', 'critical', new RegExp('(?:solana|phantom|keypair|wallet|private[_-]?key|secret[_-]?key|privkey)[^\\n]{0,40}?[\'"=:\\s]\\s*[\'"]?(' + B58 + '{86,90})[\'"]?(?!' + B58 + ')', 'gi'), 'Solana base58 private key', 1],
  ['evm-private-key', 'critical', /(?:private[_-]?key|priv[_-]?key|privkey|eth[_-]?key|wallet[_-]?key|signer[_-]?key|deployer[_-]?key|secret[_-]?key)[^\n]{0,30}?[=:\s]\s*['"]?(0x)?([a-fA-F0-9]{64})(?![a-fA-F0-9])/gi, 'EVM private key (64 hex)', 2],
  ['binance-credential', 'critical', /\bBINANCE[_-]?(?:API[_-]?KEY|API[_-]?SECRET|SECRET[_-]?KEY|SECRET)\b\s*[=:]\s*['"]?([A-Za-z0-9]{32,128})/gi, 'Binance API key/secret assignment', 1, 3.0],
  ['generic-secret-assignment', 'medium', /\b([A-Za-z0-9_.\-]*(?:secret|token|passwd|password|api[_-]?key|apikey|access[_-]?key|private[_-]?key|auth[_-]?key|client[_-]?secret)[A-Za-z0-9_.\-]*)\s*(?:=|:|=>)\s*['"]?([^\s'",;#]{16,})/gi, 'Generic high-entropy secret assignment', 2, 3.6],
].map(([id, severity, regex, message, group = 0, minEntropy = 0]) => ({ id, severity, regex, message, group, minEntropy }));

function shannon(s) {
  if (!s) return 0;
  const c = {};
  for (const ch of s) c[ch] = (c[ch] || 0) + 1;
  return -Object.values(c).reduce((a, v) => a + (v / s.length) * Math.log2(v / s.length), 0);
}

function mask(secret) {
  const s = String(secret).trim().replace(/^['"]|['"]$/g, '');
  if (s.includes('-----BEGIN')) return s.split('\n')[0].trim() + ' ...[REDACTED]';
  if (s.startsWith('[')) {
    const n = s.replace(/^\[|\]$/g, '').split(',').filter((x) => x.trim()).length;
    return '[' + n + ' bytes REDACTED]';
  }
  const n = s.length;
  if (n <= 8) return '*'.repeat(n);
  const keep = n >= 16 ? 4 : 2;
  return s.slice(0, keep) + '*'.repeat(Math.min(16, n - 2 * keep)) + s.slice(-keep);
}

function validSolanaArray(text) {
  const vals = (text.match(/\d+/g) || []).map(Number);
  return vals.length === 64 && vals.every((v) => v >= 0 && v <= 255) && new Set(vals).size > 8;
}

function isPlaceholder(v) {
  if (PLACEHOLDER_RE.test(v)) return true;
  if (new Set(v).size < 6) return true;
  if (/^[a-z_\-.]+$/.test(v) || /^[A-Z_\-.]+$/.test(v)) return true;
  return false;
}

function lineStarts(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) starts.push(i + 1);
  return starts;
}

function locate(starts, idx) {
  let lo = 0, hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid] <= idx) lo = mid; else hi = mid - 1;
  }
  return { line: lo, column: idx - starts[lo] };
}

function groupSpan(m, g) {
  // Compute span of capture group g using the match indices when available.
  if (m.indices && m.indices[g]) return m.indices[g];
  const val = m[g];
  const off = m[0].lastIndexOf(val);
  return [m.index + off, m.index + off + val.length];
}

function scanText(text) {
  const findings = [];
  const taken = [];
  const starts = lineStarts(text);
  const overlaps = (a, b) => taken.some(([s, e]) => a < e && s < b);
  for (const rule of RULES) {
    const re = new RegExp(rule.regex.source, rule.regex.flags.includes('d') ? rule.regex.flags : rule.regex.flags + 'd');
    let m;
    while ((m = re.exec(text)) !== null) {
      if (m[0].length === 0) { re.lastIndex++; continue; }
      const g = rule.group;
      if (g && m[g] == null) continue;
      const [start, end] = groupSpan(m, g);
      const value = m[g];
      if (rule.id === 'solana-keypair-json' && !validSolanaArray(value)) continue;
      if (['generic-secret-assignment', 'binance-credential', 'aws-secret-access-key'].includes(rule.id)) {
        if (isPlaceholder(value)) continue;
        if (rule.id === 'generic-secret-assignment' && !(/\d/.test(value) && /[A-Za-z]/.test(value))) continue;
      }
      if (rule.minEntropy && shannon(value) < rule.minEntropy) continue;
      if (overlaps(start, end)) continue;
      taken.push([start, end]);
      const a = locate(starts, start);
      const b = locate(starts, Math.max(start, end - 1));
      findings.push({
        rule: rule.id, severity: rule.severity, message: rule.message, masked: mask(value),
        line: a.line, column: a.column, endLine: b.line, endColumn: b.column + 1, start, end,
      });
    }
  }
  findings.sort((x, y) => x.start - y.start);
  return findings;
}

const ENV_KEY = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*=/;

function parseEnvKeys(text) {
  const keys = [];
  for (const line of String(text).split(/\r?\n/)) {
    if (/^\s*#/.test(line)) continue;
    const m = ENV_KEY.exec(line);
    if (m && !keys.includes(m[1])) keys.push(m[1]);
  }
  return keys;
}

function checkEnvDrift(envText, exampleText) {
  const envKeys = parseEnvKeys(envText);
  const exKeys = parseEnvKeys(exampleText);
  return {
    missingInEnv: exKeys.filter((k) => !envKeys.includes(k)),
    undocumentedInExample: envKeys.filter((k) => !exKeys.includes(k)),
    envKeys, exampleKeys: exKeys,
  };
}

module.exports = { RULES, RULE_COUNT: RULES.length, scanText, mask, parseEnvKeys, checkEnvDrift, shannon };
