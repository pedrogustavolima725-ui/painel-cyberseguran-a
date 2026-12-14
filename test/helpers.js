'use strict';
// Utilitários de teste: sobe um servidor HTTP local com rotas fixas.
const http = require('node:http');

/**
 * routes: { '/caminho': { status, headers, body } | (req, res) => void }
 * fallback: resposta para caminhos não listados (padrão 404).
 */
function startServer(routes = {}, fallback = { status: 404, body: 'Not Found' }) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const path = req.url.split('?')[0];
      const route = Object.prototype.hasOwnProperty.call(routes, path) ? routes[path] : fallback;
      if (typeof route === 'function') return route(req, res);
      res.writeHead(route.status || 200, route.headers || { 'content-type': 'text/html' });
      res.end(route.body || '');
    });
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({
        server,
        port,
        origin: `http://127.0.0.1:${port}`,
        close: () => new Promise((r) => server.close(r)),
      });
    });
  });
}

module.exports = { startServer };
