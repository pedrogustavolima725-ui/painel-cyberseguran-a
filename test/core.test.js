'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { startServer } = require('./helpers');
const { computeScore } = require('../src/score');
const { maskSecret } = require('../src/mask');
const { normalizeTarget, assertPublicTarget } = require('../src/target');
const { finding } = require('../src/findings');
const { fetchUrl } = require('../src/http-client');

const f = (severity) =>
  finding({ id: `t-${severity}`, category: 'headers', severity, title: 't', description: 'd', recommendation: 'r' });

test('nota 100/A quando não há achados', () => {
  const r = computeScore([]);
  assert.equal(r.score, 100);
  assert.equal(r.grade, 'A');
  assert.deepEqual(r.counts, { critical: 0, high: 0, medium: 0, low: 0, info: 0 });
});

test('um achado alto e um médio dão 78/B', () => {
  const r = computeScore([f('high'), f('medium')]);
  assert.equal(r.score, 78);
  assert.equal(r.grade, 'B');
  assert.equal(r.counts.high, 1);
  assert.equal(r.counts.medium, 1);
});

test('qualquer achado crítico limita a nota a 49', () => {
  const r = computeScore([f('critical')]);
  assert.equal(r.score, 49);
  assert.equal(r.grade, 'D');
});

test('nota nunca fica negativa e muitos achados dão F', () => {
  const r = computeScore(Array.from({ length: 10 }, () => f('high')));
  assert.equal(r.score, 0);
  assert.equal(r.grade, 'F');
});

test('achados info não descontam pontos', () => {
  assert.equal(computeScore([f('info'), f('info')]).score, 100);
});

test('finding rejeita gravidade desconhecida', () => {
  assert.throws(() => f('gravissimo'), /gravidade/i);
});

test('maskSecret mostra só 4 primeiros e 4 últimos caracteres', () => {
  assert.equal(maskSecret('AKIAIOSFODNN7EXAMPLE'), 'AKIA••••••••MPLE');
});

test('maskSecret esconde tudo em valores curtos', () => {
  assert.equal(maskSecret('senha123'), '••••••••');
});

test('normalizeTarget completa https:// e descarta caminho e espaços', () => {
  const t = normalizeTarget('  exemplo.com.br/contato?x=1 ');
  assert.equal(t.origin, 'https://exemplo.com.br');
  assert.equal(t.url, 'https://exemplo.com.br/');
  assert.equal(t.hostname, 'exemplo.com.br');
  assert.equal(t.port, 443);
  assert.equal(t.protocol, 'https:');
});

test('normalizeTarget mantém http e porta explícitos', () => {
  const t = normalizeTarget('http://127.0.0.1:8080/abc');
  assert.equal(t.origin, 'http://127.0.0.1:8080');
  assert.equal(t.port, 8080);
});

test('normalizeTarget rejeita entrada inválida', () => {
  assert.throws(() => normalizeTarget(''), /URL inválida/);
  assert.throws(() => normalizeTarget('ftp://exemplo.com'), /URL inválida/);
  assert.throws(() => normalizeTarget('não é url'), /URL inválida/);
});

test('assertPublicTarget recusa loopback e rede privada', async () => {
  const prev = process.env.ALLOW_PRIVATE_TARGETS;
  delete process.env.ALLOW_PRIVATE_TARGETS;
  try {
    await assert.rejects(assertPublicTarget('127.0.0.1'), /privad|interno/i);
    await assert.rejects(assertPublicTarget('192.168.0.10'), /privad|interno/i);
    await assert.rejects(assertPublicTarget('10.1.2.3'), /privad|interno/i);
    await assert.rejects(assertPublicTarget('localhost'), /privad|interno/i);
    await assert.doesNotReject(assertPublicTarget('8.8.8.8'));
  } finally {
    if (prev !== undefined) process.env.ALLOW_PRIVATE_TARGETS = prev;
  }
});

test('assertPublicTarget libera alvos privados com ALLOW_PRIVATE_TARGETS=true', async () => {
  const prev = process.env.ALLOW_PRIVATE_TARGETS;
  process.env.ALLOW_PRIVATE_TARGETS = 'true';
  try {
    await assert.doesNotReject(assertPublicTarget('127.0.0.1'));
  } finally {
    if (prev === undefined) delete process.env.ALLOW_PRIVATE_TARGETS;
    else process.env.ALLOW_PRIVATE_TARGETS = prev;
  }
});

test('fetchUrl segue redirecionamento e devolve cookies', async () => {
  process.env.ALLOW_PRIVATE_TARGETS = 'true';
  const srv = await startServer({
    '/': { status: 301, headers: { location: '/home' } },
    '/home': {
      status: 200,
      headers: { 'content-type': 'text/html', 'set-cookie': ['a=1; HttpOnly', 'b=2'] },
      body: '<h1>ok</h1>',
    },
  });
  try {
    const r = await fetchUrl(`${srv.origin}/`);
    assert.equal(r.status, 200);
    assert.equal(r.body, '<h1>ok</h1>');
    assert.equal(r.finalUrl, `${srv.origin}/home`);
    assert.deepEqual(r.redirects, [`${srv.origin}/home`]);
    assert.deepEqual(r.setCookies, ['a=1; HttpOnly', 'b=2']);
    assert.equal(r.headers['content-type'], 'text/html');
  } finally {
    delete process.env.ALLOW_PRIVATE_TARGETS;
    await srv.close();
  }
});

test('fetchUrl não segue redirecionamento para rede interna (proteção SSRF)', async () => {
  delete process.env.ALLOW_PRIVATE_TARGETS;
  const srv = await startServer({ '/': { status: 302, headers: { location: 'http://169.254.169.254/latest/meta-data/' } } });
  try {
    await assert.rejects(fetchUrl(`${srv.origin}/`, { timeout: 1000 }), /privad|interna/i);
  } finally {
    await srv.close();
  }
});

test('fetchUrl sem seguir redirecionamento devolve o 301', async () => {
  const srv = await startServer({ '/': { status: 301, headers: { location: '/x' } } });
  try {
    const r = await fetchUrl(`${srv.origin}/`, { followRedirects: false });
    assert.equal(r.status, 301);
    assert.equal(r.headers.location, '/x');
  } finally {
    await srv.close();
  }
});

test('fetchUrl corta o corpo em maxBytes', async () => {
  const srv = await startServer({ '/': { status: 200, body: 'a'.repeat(5000) } });
  try {
    const r = await fetchUrl(`${srv.origin}/`, { maxBytes: 100 });
    assert.equal(r.body.length, 100);
    assert.equal(r.truncated, true);
  } finally {
    await srv.close();
  }
});

test('fetchUrl falha com erro claro quando o tempo esgota', async () => {
  const srv = await startServer({ '/': () => {} }); // nunca responde
  try {
    await assert.rejects(fetchUrl(`${srv.origin}/`, { timeout: 200 }), /tempo/i);
  } finally {
    srv.server.closeAllConnections();
    await srv.close();
  }
});
