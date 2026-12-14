'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');
const { startServer } = require('./helpers');
const { createApp } = require('../server');

process.env.ALLOW_PRIVATE_TARGETS = 'true';

async function startPanel(env = {}) {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'painel-'));
  const prev = {};
  for (const [k, v] of Object.entries(env)) {
    prev[k] = process.env[k];
    process.env[k] = v;
  }
  const app = createApp({ dataDir });
  const server = await new Promise((r) => {
    const s = app.listen(0, '127.0.0.1', () => r(s));
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  return {
    base,
    dataDir,
    api: async (method, url, body, headers = {}) => {
      const res = await fetch(`${base}${url}`, {
        method,
        headers: { 'content-type': 'application/json', ...headers },
        body: body ? JSON.stringify(body) : undefined,
      });
      const text = await res.text();
      let json = null;
      try {
        json = JSON.parse(text);
      } catch {
        /* não-JSON */
      }
      return { status: res.status, json, headers: res.headers };
    },
    close: async () => {
      for (const [k, v] of Object.entries(prev)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
      await new Promise((r) => server.close(r));
    },
  };
}

async function waitDone(panel, id, ms = 20000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    const { json } = await panel.api('GET', `/api/scans/${id}`);
    if (json.status !== 'running') return json;
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error('análise não terminou a tempo');
}

async function closedPort() {
  const s = net.createServer();
  await new Promise((r) => s.listen(0, '127.0.0.1', r));
  const { port } = s.address();
  await new Promise((r) => s.close(r));
  return port;
}

test('modo ativo sem autorização é recusado com 400', async () => {
  const panel = await startPanel();
  try {
    const r = await panel.api('POST', '/api/scans', { url: 'http://127.0.0.1:1', mode: 'active' });
    assert.equal(r.status, 400);
    assert.match(r.json.error, /autoriza/i);
    const r2 = await panel.api('POST', '/api/scans', {
      url: 'http://127.0.0.1:1',
      mode: 'active',
      authorization: { authorizedBy: 'Fulano', company: 'Empresa', confirmed: false },
    });
    assert.equal(r2.status, 400);
  } finally {
    await panel.close();
  }
});

test('URL inválida e modo desconhecido são recusados com 400', async () => {
  const panel = await startPanel();
  try {
    assert.equal((await panel.api('POST', '/api/scans', { url: 'não é url', mode: 'passive' })).status, 400);
    assert.equal((await panel.api('POST', '/api/scans', { url: 'exemplo.com', mode: 'turbo' })).status, 400);
  } finally {
    await panel.close();
  }
});

test('análise passiva termina com nota, achados e aparece no histórico', async () => {
  const site = await startServer({ '/': { status: 200, headers: { 'content-type': 'text/html', server: 'nginx/1.18.0' }, body: '<h1>Loja</h1>' } });
  const panel = await startPanel();
  try {
    const r = await panel.api('POST', '/api/scans', { url: site.origin, mode: 'passive', client: 'Loja Exemplo' });
    assert.equal(r.status, 202);
    const scan = await waitDone(panel, r.json.id);
    assert.equal(scan.status, 'done');
    assert.equal(typeof scan.score, 'number');
    assert.match(scan.grade, /^[ABCDF]$/);
    assert.equal(scan.client, 'Loja Exemplo');
    const got = scan.findings.map((f) => f.id);
    assert.ok(got.includes('no-https'));
    assert.ok(got.includes('server-version'));
    assert.ok(!got.some((id) => id.startsWith('port-') || id.startsWith('exposed-')), 'passivo não pode rodar sondas ativas');
    // ordenados do mais grave para o menos grave
    const order = ['critical', 'high', 'medium', 'low', 'info'];
    const ranks = scan.findings.map((f) => order.indexOf(f.severity));
    assert.deepEqual(ranks, [...ranks].sort((a, b) => a - b));

    const list = await panel.api('GET', '/api/scans');
    assert.equal(list.json.length, 1);
    assert.equal(list.json[0].id, r.json.id);
    assert.equal(list.json[0].findings, undefined, 'lista não deve trazer os achados completos');
  } finally {
    await panel.close();
    await site.close();
  }
});

test('análise ativa autorizada registra a autorização e encontra .env exposto', async () => {
  const site = await startServer({
    '/': { status: 200, body: '<h1>ok</h1>' },
    '/.env': { status: 200, headers: { 'content-type': 'text/plain' }, body: 'DB_PASSWORD=abc123456789\n' },
  });
  const panel = await startPanel();
  try {
    const r = await panel.api('POST', '/api/scans', {
      url: site.origin,
      mode: 'active',
      client: 'Cliente X',
      authorization: { authorizedBy: 'Maria Souza (CTO)', company: 'Cliente X Ltda', confirmed: true },
    });
    assert.equal(r.status, 202);
    const scan = await waitDone(panel, r.json.id);
    assert.equal(scan.status, 'done');
    assert.equal(scan.authorization.authorizedBy, 'Maria Souza (CTO)');
    assert.ok(scan.authorization.confirmedAt);
    const env = scan.findings.find((f) => f.id === 'exposed-env');
    assert.ok(env);
    assert.ok(scan.score <= 49);
    // nada no disco pode conter o valor completo do segredo
    const raw = fs.readFileSync(path.join(panel.dataDir, 'scans', `${r.json.id}.json`), 'utf8');
    assert.ok(!raw.includes('abc123456789'));
  } finally {
    await panel.close();
    await site.close();
  }
});

test('site fora do ar termina com status de erro, sem derrubar o painel', async () => {
  const panel = await startPanel();
  try {
    const port = await closedPort();
    const r = await panel.api('POST', '/api/scans', { url: `http://127.0.0.1:${port}`, mode: 'passive' });
    assert.equal(r.status, 202);
    const scan = await waitDone(panel, r.json.id);
    assert.equal(scan.status, 'error');
    assert.match(scan.error, /acessar/i);
    assert.equal((await panel.api('GET', '/api/scans')).status, 200);
  } finally {
    await panel.close();
  }
});

test('alvo em rede privada é recusado quando ALLOW_PRIVATE_TARGETS não está ativo', async () => {
  const panel = await startPanel({ ALLOW_PRIVATE_TARGETS: 'false' });
  try {
    const r = await panel.api('POST', '/api/scans', { url: 'http://127.0.0.1:8080', mode: 'passive' });
    assert.equal(r.status, 400);
    assert.match(r.json.error, /privad|interna/i);
  } finally {
    await panel.close();
  }
});

test('análise pode ser excluída', async () => {
  const site = await startServer({ '/': { status: 200, body: 'ok' } });
  const panel = await startPanel();
  try {
    const { json } = await panel.api('POST', '/api/scans', { url: site.origin, mode: 'passive' });
    await waitDone(panel, json.id);
    assert.equal((await panel.api('DELETE', `/api/scans/${json.id}`)).status, 204);
    assert.equal((await panel.api('GET', `/api/scans/${json.id}`)).status, 404);
  } finally {
    await panel.close();
    await site.close();
  }
});

test('id malicioso não acessa arquivos fora da pasta de dados', async () => {
  const panel = await startPanel();
  try {
    const r = await panel.api('GET', '/api/scans/..%2F..%2Fpackage');
    assert.equal(r.status, 404);
  } finally {
    await panel.close();
  }
});

test('configurações da marca são salvas e lidas', async () => {
  const panel = await startPanel();
  try {
    const put = await panel.api('PUT', '/api/settings', { consultantName: 'Pedro', company: 'Segura TI', email: 'contato@segura.ti', extra: 'x' });
    assert.equal(put.status, 200);
    const get = await panel.api('GET', '/api/settings');
    assert.equal(get.json.company, 'Segura TI');
    assert.equal(get.json.extra, undefined);
  } finally {
    await panel.close();
  }
});

test('com PANEL_PASSWORD o painel exige senha', async () => {
  const panel = await startPanel({ PANEL_PASSWORD: 's3gr3d0' });
  try {
    assert.equal((await panel.api('GET', '/api/scans')).status, 401);
    const auth = { authorization: `Basic ${Buffer.from('admin:s3gr3d0').toString('base64')}` };
    assert.equal((await panel.api('GET', '/api/scans', null, auth)).status, 200);
    const wrong = { authorization: `Basic ${Buffer.from('admin:errada').toString('base64')}` };
    assert.equal((await panel.api('GET', '/api/scans', null, wrong)).status, 401);
  } finally {
    await panel.close();
  }
});

test('o próprio painel envia cabeçalhos de segurança', async () => {
  const panel = await startPanel();
  try {
    const r = await panel.api('GET', '/api/settings');
    assert.match(r.headers.get('content-security-policy'), /default-src 'self'/);
    assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(r.headers.get('x-powered-by'), null);
  } finally {
    await panel.close();
  }
});
