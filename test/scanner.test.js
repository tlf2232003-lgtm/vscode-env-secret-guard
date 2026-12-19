const test = require('node:test');
const assert = require('node:assert');
const g = require('../scanner.js');

const A = 'Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z';
const OPENAI = 'sk-proj-' + A + 'T3BlbkFJ' + A;
const ANTHROPIC = 'sk-ant-api03-' + A + A;
const AWS_ID = 'AKIA' + 'Q7XZ2LMN4PRSTUVW';
const AWS_SECRET = ('wJalrXUtnFEMI/K7MDENG/bPxRfiCYxK7q2mZp9L').slice(0, 40);
const GH = 'ghp_' + (A + A).slice(0, 36);
const STRIPE = 'sk_live_' + A.slice(0, 24);
const SLACK = 'xoxb-' + '1234567890-9876543210-' + A.slice(0, 16);
const GOOGLE = 'AIza' + (A + 'SyB7cD9e').slice(0, 35);
const SOL_ARR = '[' + Array.from({ length: 64 }, (_, i) => (i * 37 + 11) % 256).join(',') + ']';
const SOL_B58 = '5K' + '3hJ9kLmNpQrStUvWxYzAbCdEfGhijkmnopqrstuvwxyz123456789ABCDEFGHJKLMNPQ' + '4nBvCxZaSdFgHjKl';
const EVM = '0x' + '4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318';
const BIN = 'bN7kQ2xZ9pL4mR8vT1wY6cH3jF5sD0aG' + 'eU2iO';
const PEM = '-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----';
const rules = (t) => new Set(g.scanText(t).map((f) => f.rule));

const cases = {
  'openai-api-key': 'OPENAI_API_KEY=' + OPENAI,
  'anthropic-api-key': ANTHROPIC,
  'aws-access-key-id': AWS_ID,
  'aws-secret-access-key': 'AWS_SECRET_ACCESS_KEY=' + AWS_SECRET,
  'github-token': GH,
  'stripe-live-key': STRIPE,
  'slack-token': SLACK,
  'google-api-key': GOOGLE,
  'solana-keypair-json': SOL_ARR,
  'solana-private-key-base58': 'SOLANA_PRIVATE_KEY=' + SOL_B58,
  'evm-private-key': 'PRIVATE_KEY=' + EVM,
  'binance-credential': 'BINANCE_API_SECRET=' + BIN,
  'pem-private-key': PEM,
  'generic-secret-assignment': 'DB_PASSWORD=Zx9kLm2Qp7!vR4tY8wE1',
  'huggingface-token': 'hf_' + A + 'BcDe',
  'gitlab-pat': 'glpat-' + A.slice(0, 20),
};
for (const [rule, text] of Object.entries(cases)) {
  test('detects ' + rule, () => assert.ok(rules(text).has(rule), [...rules(text)].join(',')));
}

test('rule count >= 20', () => assert.ok(g.RULE_COUNT >= 20));
test('anthropic not double-flagged as openai', () => assert.ok(!rules(ANTHROPIC).has('openai-api-key')));
test('evm needs key context', () => assert.ok(!rules('tx_hash=' + EVM).has('evm-private-key')));
test('constant solana array ignored', () => assert.ok(!rules('[' + Array(64).fill(1).join(',') + ']').has('solana-keypair-json')));
test('placeholders ignored', () => {
  assert.strictEqual(g.scanText('API_KEY=your_api_key_here_placeholder\nSECRET_TOKEN=${SECRET_TOKEN_VALUE}\nDB_PASSWORD=<password>').length, 0);
});
test('clean text', () => assert.strictEqual(g.scanText('const x = 1;\nPORT=8080').length, 0));

test('masked output never contains full secret', () => {
  const text = [OPENAI, ANTHROPIC, AWS_ID, STRIPE, SLACK, GOOGLE, GH, 'PRIVATE_KEY=' + EVM, SOL_ARR, PEM].join('\n');
  const fs = g.scanText(text);
  assert.ok(fs.length >= 8);
  for (const f of fs) for (const s of [OPENAI, ANTHROPIC, AWS_ID, STRIPE, SLACK, GOOGLE, GH, EVM.slice(2)]) assert.ok(!f.masked.includes(s));
});

test('positions: line/column', () => {
  const fs = g.scanText('a=1\nbb STRIPE=' + STRIPE + '\n');
  assert.strictEqual(fs[0].line, 1);
  assert.strictEqual(fs[0].column, 10);
  assert.strictEqual(fs[0].endColumn, 10 + STRIPE.length);
});

test('multiline solana array position', () => {
  const fs = g.scanText('x\n' + SOL_ARR.replace(/,/g, ',\n') + '\n');
  const f = fs.find((x) => x.rule === 'solana-keypair-json');
  assert.strictEqual(f.line, 1);
  assert.ok(f.endLine > f.line);
});

test('drift', () => {
  const d = g.checkEnvDrift('A=1\nB=2\nexport C=3\n# D=4\n', 'A=\nB=\nE=\n');
  assert.deepStrictEqual(d.missingInEnv, ['E']);
  assert.deepStrictEqual(d.undocumentedInExample, ['C']);
});
