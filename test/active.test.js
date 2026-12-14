'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const net = require('node:net');
const { startServer } = require('./helpers');
const { normalizeTarget } = require('../src/target');
const { checkExposedFiles } = require('../src/checks/exposed-files');
const { checkPorts } = require('../src/checks/ports');

const ids = (findings) => findings.map((f) => f.id).sort();
const HTML_PAGE = '<!DOCTYPE html><html><head><title>Loja</title></head><body>Página não encontrada</body></html>';

test('.env exposto é crítico e a evidência mostra nomes das variáveis, nunca os valores', async () => {
  const srv = await startServer({
    '/.env': {
      status: 200,
      headers: { 'content-type': 'text/plain' },
      body: 'APP_ENV=production\nDB_HOST=10.0.0.5\nDB_PASSWORD=Sup3rS3cr3t!2024\n',
    },
  });
  try {
    const r = await checkExposedFiles(normalizeTarget(srv.origin));
    const env = r.find((f) => f.id === 'exposed-env');
    assert.ok(env, `achados: ${ids(r)}`);
    assert.equal(env.severity, 'critical');
    assert.match(env.evidence, /DB_PASSWORD/);
    assert.ok(!env.evidence.includes('Sup3rS3cr3t'));
  } finally {
    await srv.close();
  }
});

test('site que responde 200 com HTML para qualquer caminho não gera achados (soft 404)', async () => {
  const srv = await startServer({}, { status: 200, headers: { 'content-type': 'text/html' }, body: HTML_PAGE });
  try {
    assert.deepEqual(await checkExposedFiles(normalizeTarget(srv.origin)), []);
  } finally {
    await srv.close();
  }
});

test('site que responde o mesmo texto para qualquer caminho não gera achados (soft 404 em texto)', async () => {
  const srv = await startServer({}, { status: 200, headers: { 'content-type': 'text/plain' }, body: 'ERROR=not_found\n' });
  try {
    assert.deepEqual(await checkExposedFiles(normalizeTarget(srv.origin)), []);
  } finally {
    await srv.close();
  }
});

test('repositório .git exposto é crítico', async () => {
  const srv = await startServer({ '/.git/HEAD': { status: 200, headers: { 'content-type': 'text/plain' }, body: 'ref: refs/heads/main\n' } });
  try {
    const r = await checkExposedFiles(normalizeTarget(srv.origin));
    assert.equal(r.find((f) => f.id === 'exposed-git').severity, 'critical');
  } finally {
    await srv.close();
  }
});

test('dump SQL exposto é detectado pelo conteúdo', async () => {
  const srv = await startServer({
    '/backup.sql': { status: 200, headers: { 'content-type': 'application/sql' }, body: '-- MySQL dump 10.13\nCREATE TABLE `clientes` (id int);' },
  });
  try {
    const r = await checkExposedFiles(normalizeTarget(srv.origin));
    const dump = r.find((f) => f.id === 'exposed-database-dump');
    assert.ok(dump);
    assert.match(dump.evidence, /\/backup\.sql/);
  } finally {
    await srv.close();
  }
});

test('enumeração de usuários do WordPress lista os logins', async () => {
  const srv = await startServer({
    '/wp-json/wp/v2/users': {
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify([{ id: 1, name: 'Admin', slug: 'admin' }]),
    },
  });
  try {
    const r = await checkExposedFiles(normalizeTarget(srv.origin));
    const wp = r.find((f) => f.id === 'wp-user-enum');
    assert.ok(wp);
    assert.match(wp.evidence, /admin/);
  } finally {
    await srv.close();
  }
});

test('listagem de diretório ativada é sinalizada', async () => {
  const srv = await startServer({
    '/uploads/': { status: 200, body: '<html><head><title>Index of /uploads</title></head><body><h1>Index of /uploads</h1></body></html>' },
  });
  try {
    const r = await checkExposedFiles(normalizeTarget(srv.origin));
    assert.ok(ids(r).includes('directory-listing'));
  } finally {
    await srv.close();
  }
});

test('redirecionamento (ex.: para login) não conta como arquivo exposto', async () => {
  const srv = await startServer({}, { status: 302, headers: { location: '/login' } });
  try {
    assert.deepEqual(await checkExposedFiles(normalizeTarget(srv.origin)), []);
  } finally {
    await srv.close();
  }
});

test('checkExposedFiles respeita o limite de concorrência', async () => {
  let active = 0;
  let peak = 0;
  const srv = await startServer({}, (req, res) => {
    active++;
    peak = Math.max(peak, active);
    setTimeout(() => {
      active--;
      res.writeHead(404);
      res.end();
    }, 5);
  });
  try {
    await checkExposedFiles(normalizeTarget(srv.origin), { concurrency: 3 });
    assert.ok(peak <= 3, `pico de ${peak} requisições simultâneas`);
  } finally {
    await srv.close();
  }
});

// ---------- Portas ----------

test('checkPorts informa porta aberta e ignora porta fechada', async () => {
  const open = net.createServer((s) => s.destroy());
  await new Promise((r) => open.listen(0, '127.0.0.1', r));
  const closedSrv = net.createServer();
  await new Promise((r) => closedSrv.listen(0, '127.0.0.1', r));
  const closedPort = closedSrv.address().port;
  await new Promise((r) => closedSrv.close(r));
  try {
    const r = await checkPorts('127.0.0.1', {
      ports: [
        { port: open.address().port, service: 'Banco de teste', severity: 'high' },
        { port: closedPort, service: 'Fechada', severity: 'high' },
      ],
      timeout: 1000,
    });
    assert.equal(r.length, 1);
    assert.equal(r[0].id, `port-${open.address().port}`);
    assert.equal(r[0].severity, 'high');
    assert.equal(r[0].category, 'ports');
    assert.match(r[0].title, /Banco de teste/);
  } finally {
    await new Promise((res) => open.close(res));
  }
});
