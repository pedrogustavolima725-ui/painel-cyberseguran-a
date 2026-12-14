'use strict';
const http = require('node:http');
const https = require('node:https');
const { assertPublicTarget } = require('./target');

const USER_AGENT = 'Mozilla/5.0 (compatible; PainelCiberseguranca/1.0; auditoria autorizada)';
const MAX_REDIRECTS = 5;

function requestOnce(url, { method, timeout, maxBytes, headers }) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const lib = u.protocol === 'https:' ? https : http;
    const req = lib.request(
      u,
      {
        method,
        headers: { 'user-agent': USER_AGENT, accept: '*/*', ...headers },
        // O certificado é avaliado à parte (checks/tls.js); aqui só queremos ler a resposta.
        rejectUnauthorized: false,
        timeout,
      },
      (res) => {
        const chunks = [];
        let size = 0;
        let truncated = false;
        res.on('data', (chunk) => {
          if (truncated) return;
          const room = maxBytes - size;
          if (chunk.length >= room) {
            chunks.push(chunk.subarray(0, room));
            size += room;
            truncated = true;
            res.destroy();
            finish();
          } else {
            chunks.push(chunk);
            size += chunk.length;
          }
        });
        let done = false;
        function finish() {
          if (done) return;
          done = true;
          const setCookie = res.headers['set-cookie'];
          resolve({
            status: res.statusCode,
            headers: res.headers,
            setCookies: Array.isArray(setCookie) ? setCookie : setCookie ? [setCookie] : [],
            bodyBuffer: Buffer.concat(chunks),
            truncated,
          });
        }
        res.on('end', finish);
        res.on('close', finish);
        res.on('error', (err) => (done ? null : reject(err)));
      },
    );
    req.on('timeout', () => req.destroy(new Error(`Tempo esgotado ao acessar ${url}`)));
    req.on('error', reject);
    req.end();
  });
}

/**
 * Requisição HTTP(S) com limite de tempo e de tamanho, seguindo redirecionamentos.
 * Lança erro em falha de rede/tempo esgotado.
 */
async function fetchUrl(
  url,
  { method = 'GET', timeout = 8000, maxBytes = 524288, followRedirects = true, headers = {} } = {},
) {
  const redirects = [];
  let current = url;
  for (let i = 0; ; i++) {
    const res = await requestOnce(current, { method, timeout, maxBytes, headers });
    const location = res.headers.location;
    if (followRedirects && location && res.status >= 300 && res.status < 400 && i < MAX_REDIRECTS) {
      current = new URL(location, current).toString();
      // Um site pode redirecionar para a rede interna de quem roda o painel (ex.: metadados da nuvem).
      await assertPublicTarget(new URL(current).hostname.replace(/^\[|\]$/g, ''));
      redirects.push(current);
      continue;
    }
    return {
      status: res.status,
      headers: res.headers,
      setCookies: res.setCookies,
      body: res.bodyBuffer.toString('utf8'),
      bodyBuffer: res.bodyBuffer,
      truncated: res.truncated,
      finalUrl: current,
      redirects,
    };
  }
}

module.exports = { fetchUrl, USER_AGENT };
