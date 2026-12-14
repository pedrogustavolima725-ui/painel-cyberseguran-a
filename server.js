'use strict';
const path = require('node:path');
const crypto = require('node:crypto');
const express = require('express');
const { createStore } = require('./src/store');
const { runScan } = require('./src/scanner');
const { normalizeTarget, assertPublicTarget } = require('./src/target');

const MAX_PARALLEL_SCANS = 3;

const text = (v, max = 200) => String(v ?? '').trim().slice(0, max);

function securityHeaders(req, res, next) {
  res.set({
    'Content-Security-Policy':
      "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  });
  next();
}

function basicAuth(password) {
  const expected = Buffer.from(password);
  return (req, res, next) => {
    const header = req.headers.authorization || '';
    const decoded = header.startsWith('Basic ') ? Buffer.from(header.slice(6), 'base64').toString() : '';
    const given = Buffer.from(decoded.slice(decoded.indexOf(':') + 1));
    if (decoded.includes(':') && given.length === expected.length && crypto.timingSafeEqual(given, expected)) return next();
    res.set('WWW-Authenticate', 'Basic realm="Painel de Ciberseguranca", charset="UTF-8"');
    res.status(401).json({ error: 'Senha necessária.' });
  };
}

function createApp({ dataDir = path.join(__dirname, 'data') } = {}) {
  const store = createStore(dataDir);
  store.markInterrupted();
  const running = new Map(); // id -> scan em andamento (com progresso)

  const app = express();
  app.disable('x-powered-by');
  app.use(securityHeaders);
  if (process.env.PANEL_PASSWORD) app.use(basicAuth(process.env.PANEL_PASSWORD));
  app.use(express.json({ limit: '50kb' }));
  app.use(express.static(path.join(__dirname, 'public')));

  app.post('/api/scans', async (req, res) => {
    const { url, mode, client, authorization } = req.body || {};
    if (!['passive', 'active'].includes(mode)) return res.status(400).json({ error: 'Modo inválido (use passivo ou ativo).' });

    let target;
    try {
      target = normalizeTarget(url);
    } catch {
      return res.status(400).json({ error: 'URL inválida. Exemplo: https://www.empresa.com.br' });
    }

    let auth = null;
    if (mode === 'active') {
      const authorizedBy = text(authorization?.authorizedBy);
      const company = text(authorization?.company);
      if (authorization?.confirmed !== true || !authorizedBy || !company) {
        return res.status(400).json({
          error: 'Para o modo ativo é obrigatório registrar a autorização: quem autorizou, a empresa e a confirmação de que a autorização existe por escrito.',
        });
      }
      auth = { authorizedBy, company, reference: text(authorization?.reference), confirmedAt: new Date().toISOString() };
    }

    try {
      await assertPublicTarget(target.hostname);
    } catch (err) {
      return res.status(400).json({ error: err.message });
    }

    if (running.size >= MAX_PARALLEL_SCANS) {
      return res.status(429).json({ error: `Já existem ${MAX_PARALLEL_SCANS} análises em andamento. Aguarde uma terminar.` });
    }

    const scan = {
      id: crypto.randomUUID(),
      status: 'running',
      mode,
      client: text(client),
      authorization: auth,
      target,
      startedAt: new Date().toISOString(),
      progress: { done: 0, total: mode === 'active' ? 8 : 6, label: 'Iniciando' },
    };
    store.saveScan(scan);
    running.set(scan.id, scan);
    res.status(202).json({ id: scan.id });

    try {
      const result = await runScan({ input: target.url, mode }, (p) => {
        scan.progress = p;
      });
      Object.assign(scan, result);
    } catch (err) {
      Object.assign(scan, { status: 'error', error: `Erro inesperado na análise: ${err.message}` });
    }
    delete scan.progress;
    scan.finishedAt = new Date().toISOString();
    store.saveScan(scan);
    running.delete(scan.id);
  });

  app.get('/api/scans', (req, res) => {
    res.json(
      store.listScans().map((s) => {
        const live = running.get(s.id);
        return live ? { ...s, progress: live.progress } : s;
      }),
    );
  });

  app.get('/api/scans/:id', (req, res) => {
    const scan = running.get(req.params.id) || store.getScan(req.params.id);
    if (!scan) return res.status(404).json({ error: 'Análise não encontrada.' });
    res.json(scan);
  });

  app.delete('/api/scans/:id', (req, res) => {
    if (running.has(req.params.id)) return res.status(409).json({ error: 'Aguarde a análise terminar para excluí-la.' });
    if (!store.deleteScan(req.params.id)) return res.status(404).json({ error: 'Análise não encontrada.' });
    res.status(204).end();
  });

  app.get('/api/settings', (req, res) => res.json(store.getSettings()));
  app.put('/api/settings', (req, res) => res.json(store.saveSettings(req.body)));

  app.use('/api', (req, res) => res.status(404).json({ error: 'Rota não encontrada.' }));
  return app;
}

if (require.main === module) {
  const port = Number(process.env.PORT) || 3000;
  const host = process.env.HOST || '127.0.0.1';
  createApp().listen(port, host, () => {
    console.log(`Painel de Cibersegurança rodando em http://${host === '0.0.0.0' ? 'localhost' : host}:${port}`);
    if (host !== '127.0.0.1' && !process.env.PANEL_PASSWORD) {
      console.warn('ATENÇÃO: o painel está acessível pela rede sem senha. Defina PANEL_PASSWORD.');
    }
  });
}

module.exports = { createApp };
