'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const https = require('node:https');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { startServer } = require('./helpers');
const { normalizeTarget } = require('../src/target');
const { analyzeHeaders, checkHttpsRedirect } = require('../src/checks/headers');
const { analyzeCookies } = require('../src/checks/cookies');
const { evaluateSpf, evaluateDmarc, checkDns } = require('../src/checks/dns');
const { scanForSecrets } = require('../src/checks/secrets');
const { checkContent } = require('../src/checks/content');
const { checkTls } = require('../src/checks/tls');

const ids = (findings) => findings.map((f) => f.id).sort();
// Monta segredos falsos em tempo de execução para não deixá-los literais no repositório.
const fake = (...parts) => parts.join('');

// ---------- Cabeçalhos ----------

test('sem cabeçalhos de segurança em HTTPS gera achados de HSTS, CSP, clickjacking e nosniff', () => {
  const r = analyzeHeaders({}, { isHttps: true });
  const got = ids(r);
  for (const id of ['hsts-missing', 'csp-missing', 'clickjacking', 'xcto-missing', 'referrer-policy-missing']) {
    assert.ok(got.includes(id), `faltou ${id}`);
  }
});

test('site bem configurado não gera achados de cabeçalho', () => {
  const r = analyzeHeaders(
    {
      'strict-transport-security': 'max-age=31536000; includeSubDomains',
      'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'strict-origin-when-cross-origin',
      'permissions-policy': 'camera=()',
    },
    { isHttps: true },
  );
  assert.deepEqual(r, []);
});

test('HSTS só é cobrado em HTTPS', () => {
  assert.ok(!ids(analyzeHeaders({}, { isHttps: false })).includes('hsts-missing'));
});

test('HSTS com max-age curto é fraco', () => {
  const r = analyzeHeaders({ 'strict-transport-security': 'max-age=300' }, { isHttps: true });
  assert.ok(ids(r).includes('hsts-weak'));
});

test('Server com versão e X-Powered-By são vazamento de informação', () => {
  const r = analyzeHeaders({ server: 'Apache/2.4.41 (Ubuntu)', 'x-powered-by': 'PHP/7.2.1' }, { isHttps: false });
  const server = r.find((f) => f.id === 'server-version');
  assert.ok(server);
  assert.equal(server.severity, 'low');
  assert.match(server.evidence, /Apache\/2\.4\.41/);
  assert.ok(ids(r).includes('powered-by'));
});

test('Server sem versão não é achado', () => {
  assert.ok(!ids(analyzeHeaders({ server: 'cloudflare' }, { isHttps: false })).includes('server-version'));
});

test('CORS * com credenciais é alto', () => {
  const r = analyzeHeaders(
    { 'access-control-allow-origin': '*', 'access-control-allow-credentials': 'true' },
    { isHttps: false },
  );
  assert.equal(r.find((f) => f.id === 'cors-permissive').severity, 'high');
});

test('CSP com unsafe-inline em scripts é sinalizado', () => {
  const r = analyzeHeaders(
    { 'content-security-policy': "default-src 'self'; script-src 'self' 'unsafe-inline'" },
    { isHttps: false },
  );
  assert.ok(ids(r).includes('csp-unsafe-inline'));
});

// ---------- Cookies ----------

test('cookie de sessão sem flags gera 3 achados', () => {
  const r = analyzeCookies(['PHPSESSID=abc123; path=/'], { isHttps: true });
  assert.deepEqual(ids(r), ['cookie-no-httponly', 'cookie-no-samesite', 'cookie-no-secure']);
  assert.match(r[0].evidence, /PHPSESSID/);
});

test('cookie com todas as flags não gera achados', () => {
  assert.deepEqual(analyzeCookies(['sid=x; Secure; HttpOnly; SameSite=Lax'], { isHttps: true }), []);
});

test('sem HTTPS não cobra a flag Secure', () => {
  const r = analyzeCookies(['sid=x; HttpOnly; SameSite=Lax'], { isHttps: false });
  assert.deepEqual(r, []);
});

// ---------- DNS / e-mail ----------

test('SPF +all é alto', () => {
  const r = evaluateSpf(['v=spf1 +all']);
  assert.equal(r[0].id, 'spf-pass-all');
  assert.equal(r[0].severity, 'high');
});

test('SPF ausente é médio', () => {
  assert.equal(evaluateSpf(['google-site-verification=abc'])[0].id, 'spf-missing');
});

test('SPF com -all está ok', () => {
  assert.deepEqual(evaluateSpf(['v=spf1 include:_spf.google.com -all']), []);
});

test('dois registros SPF é erro', () => {
  assert.equal(evaluateSpf(['v=spf1 -all', 'v=spf1 ~all'])[0].id, 'spf-multiple');
});

test('DMARC ausente é médio e p=none é baixo', () => {
  assert.equal(evaluateDmarc([])[0].id, 'dmarc-missing');
  assert.equal(evaluateDmarc(['v=DMARC1; p=none; rua=mailto:a@b.com'])[0].id, 'dmarc-none');
  assert.deepEqual(evaluateDmarc(['v=DMARC1; p=reject']), []);
});

test('checkDns consulta o domínio sem www e o _dmarc', async () => {
  const asked = [];
  const nodata = () => Object.assign(new Error('nodata'), { code: 'ENODATA' });
  const resolver = {
    async resolveTxt(name) {
      asked.push(name);
      if (name === 'exemplo.com.br') return [['v=spf1 -all']];
      if (name === '_dmarc.exemplo.com.br') return [['v=DMARC1; p=reject']];
      throw nodata();
    },
    async resolveMx() {
      return [];
    },
    async resolveCaa() {
      throw nodata();
    },
  };
  const r = await checkDns('www.exemplo.com.br', resolver);
  assert.ok(asked.includes('exemplo.com.br'));
  assert.ok(asked.includes('_dmarc.exemplo.com.br'));
  assert.ok(!ids(r).includes('spf-missing'));
  assert.ok(!ids(r).includes('dmarc-missing'));
  assert.ok(ids(r).includes('caa-missing'));
});

test('checkDns usa o domínio da empresa ao analisar um subdomínio', async () => {
  const asked = [];
  const resolver = {
    async resolveTxt(name) {
      asked.push(name);
      return [];
    },
    async resolveMx() {
      return [];
    },
    async resolveCaa() {
      return [];
    },
  };
  await checkDns('loja.exemplo.com.br', resolver);
  await checkDns('app.exemplo.com', resolver);
  assert.ok(asked.includes('_dmarc.exemplo.com.br'), `consultou: ${asked}`);
  assert.ok(asked.includes('_dmarc.exemplo.com'), `consultou: ${asked}`);
  assert.ok(!asked.includes('_dmarc.loja.exemplo.com.br'));
});

test('checkDns ignora alvo que é endereço IP', async () => {
  assert.deepEqual(await checkDns('127.0.0.1'), []);
});

// ---------- Segredos ----------

test('scanForSecrets encontra chave AWS e mascara a evidência', () => {
  const key = fake('AKIA', 'IOSFODNN7EXAMPLE');
  const r = scanForSecrets(`const cfg = { accessKeyId: "${key}" };`, 'app.js');
  assert.equal(r.length, 1);
  assert.equal(r[0].id, 'secret-aws-key');
  assert.equal(r[0].category, 'secrets');
  assert.match(r[0].evidence, /app\.js/);
  assert.match(r[0].evidence, /AKIA••••••••MPLE/);
  assert.ok(!r[0].evidence.includes(key));
});

test('scanForSecrets encontra chave privada, Stripe live e connection string', () => {
  const text = [
    '-----BEGIN RSA PRIVATE KEY-----\nMIIEow...',
    `stripe("${fake('sk_live_', 'a1B2c3D4e5F6g7H8i9J0k1L2')}")`,
    `DB = "${fake('mongodb+srv://admin:', 'S3nh4Forte', '@cluster0.exemplo.net/db')}"`,
  ].join('\n');
  const got = ids(scanForSecrets(text, 'x.js'));
  assert.deepEqual(got, ['secret-connection-string', 'secret-private-key', 'secret-stripe-live']);
});

test('scanForSecrets acha senha escrita no código mas ignora placeholders', () => {
  assert.equal(scanForSecrets('var password = "Xk9#pLm2qR";', 'a.js')[0].id, 'secret-hardcoded-password');
  assert.deepEqual(scanForSecrets('var password = "YOUR_PASSWORD_HERE";', 'a.js'), []);
  assert.deepEqual(scanForSecrets('<input type="password" name="password">', 'a.html'), []);
  assert.deepEqual(scanForSecrets('placeholder: "Digite sua senha"', 'a.js'), []);
});

test('scanForSecrets não acusa texto comum nem chave publicável do Stripe', () => {
  assert.deepEqual(scanForSecrets('function soma(a, b) { return a + b; } // AKIA', 'a.js'), []);
  assert.deepEqual(scanForSecrets(`Stripe("${fake('pk_live_', 'a1B2c3D4e5F6g7H8i9J0k1L2')}")`, 'a.js'), []);
});

test('scanForSecrets não repete o mesmo segredo encontrado duas vezes', () => {
  const key = fake('AKIA', 'IOSFODNN7EXAMPLE');
  assert.equal(scanForSecrets(`${key} ${key}`, 'a.js').length, 1);
});

// ---------- Conteúdo ----------

test('checkContent acha segredo no JS do site e source map exposto', async () => {
  const key = fake('AKIA', 'IOSFODNN7EXAMPLE');
  const srv = await startServer({
    '/': { status: 200, body: '<html><script src="/static/app.js"></script></html>' },
    '/static/app.js': {
      status: 200,
      headers: { 'content-type': 'application/javascript' },
      body: `var k="${key}";\n//# sourceMappingURL=app.js.map`,
    },
    '/static/app.js.map': {
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: '{"version":3,"sources":["src/index.ts"],"mappings":"AAAA"}',
    },
  });
  try {
    const target = normalizeTarget(srv.origin);
    const main = { body: '<html><script src="/static/app.js"></script></html>', finalUrl: target.url };
    const r = await checkContent(target, main);
    const aws = r.find((f) => f.id === 'secret-aws-key');
    assert.ok(aws, 'deveria achar a chave AWS no app.js');
    assert.match(aws.evidence, /\/static\/app\.js/);
    assert.ok(!aws.evidence.includes(key));
    assert.ok(ids(r).includes('sourcemap-exposed'));
    assert.ok(ids(r).includes('securitytxt-missing'));
  } finally {
    await srv.close();
  }
});

test('checkContent não baixa scripts de outros domínios', async () => {
  let hits = 0;
  const srv = await startServer({
    '/': { status: 200, body: '' },
    '/.well-known/security.txt': { status: 200, body: 'Contact: mailto:seg@exemplo.com' },
  });
  try {
    const target = normalizeTarget(srv.origin);
    const main = {
      body: '<script src="https://cdn.terceiro.invalid/lib.js"></script>',
      finalUrl: target.url,
    };
    const r = await checkContent(target, main, { onFetch: () => hits++ });
    assert.equal(hits, 0);
    assert.deepEqual(r, []);
  } finally {
    await srv.close();
  }
});

test('checkContent sinaliza conteúdo misto em página HTTPS', async () => {
  const target = normalizeTarget('https://exemplo.invalid');
  const main = { body: '<img src="http://exemplo.invalid/logo.png">', finalUrl: 'https://exemplo.invalid/' };
  const r = await checkContent(target, main, { skipNetwork: true });
  assert.ok(ids(r).includes('mixed-content'));
});

// ---------- Redirecionamento HTTP -> HTTPS ----------

test('site só em HTTP gera achado alto de ausência de HTTPS', async () => {
  const srv = await startServer({ '/': { status: 200, body: 'oi' } });
  try {
    const r = await checkHttpsRedirect(normalizeTarget(srv.origin));
    assert.equal(r[0].id, 'no-https');
    assert.equal(r[0].severity, 'high');
  } finally {
    await srv.close();
  }
});

// ---------- TLS ----------

function makeSelfSignedCert() {
  try {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cert-'));
    const key = path.join(dir, 'key.pem');
    const cert = path.join(dir, 'cert.pem');
    execFileSync(
      'openssl',
      ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', cert, '-days', '10', '-subj', '/CN=outro-nome.invalid'],
      { stdio: 'ignore' },
    );
    return { key: fs.readFileSync(key), cert: fs.readFileSync(cert) };
  } catch {
    return null;
  }
}

test('checkTls detecta certificado autoassinado, nome errado e expiração próxima', async (t) => {
  const creds = makeSelfSignedCert();
  if (!creds) return t.skip('openssl indisponível');
  const server = https.createServer(creds, (req, res) => res.end('ok'));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const target = normalizeTarget(`https://127.0.0.1:${server.address().port}`);
    const { findings, info } = await checkTls(target);
    const got = ids(findings);
    assert.ok(got.includes('cert-self-signed'), `achados: ${got}`);
    assert.ok(got.includes('cert-name-mismatch'), `achados: ${got}`);
    assert.ok(got.includes('cert-expiring'), `achados: ${got}`);
    assert.ok(info.daysLeft <= 10 && info.daysLeft >= 9);
    assert.match(info.protocol, /TLSv1\.[23]/);
  } finally {
    await new Promise((r) => server.close(r));
  }
});

test('checkTls registra falha quando não há HTTPS na porta', async () => {
  const srv = await startServer({});
  try {
    const target = normalizeTarget(`https://127.0.0.1:${srv.port}`);
    const { findings } = await checkTls(target, { timeout: 2000 });
    assert.equal(findings[0].id, 'tls-unavailable');
  } finally {
    await srv.close();
  }
});
