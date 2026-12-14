'use strict';
const { finding } = require('../findings');
const { fetchUrl } = require('../http-client');

const HSTS_MIN_SECONDS = 15552000; // 180 dias

function h(headers, name) {
  const v = headers[name];
  return Array.isArray(v) ? v.join(', ') : v;
}

/**
 * Analisa os cabeçalhos HTTP da página inicial.
 * headers: objeto com nomes em minúsculas (formato do Node).
 */
function analyzeHeaders(headers, { isHttps }) {
  const out = [];
  const hsts = h(headers, 'strict-transport-security');
  const csp = h(headers, 'content-security-policy');
  const xfo = h(headers, 'x-frame-options');

  if (isHttps) {
    if (!hsts) {
      out.push(
        finding({
          id: 'hsts-missing',
          category: 'headers',
          severity: 'medium',
          title: 'HSTS não configurado',
          description:
            'Sem o cabeçalho Strict-Transport-Security, o navegador pode ser levado a abrir o site sem HTTPS, permitindo interceptação (ataque "SSL stripping").',
          recommendation: 'Envie "Strict-Transport-Security: max-age=31536000; includeSubDomains" em todas as respostas HTTPS.',
        }),
      );
    } else {
      const m = hsts.match(/max-age\s*=\s*"?(\d+)/i);
      const maxAge = m ? Number(m[1]) : 0;
      if (maxAge < HSTS_MIN_SECONDS) {
        out.push(
          finding({
            id: 'hsts-weak',
            category: 'headers',
            severity: 'low',
            title: 'HSTS com duração curta',
            description: `O HSTS está ativo, mas por apenas ${maxAge} segundos. O recomendado é no mínimo 6 meses.`,
            recommendation: 'Aumente para "max-age=31536000; includeSubDomains".',
            evidence: hsts,
          }),
        );
      }
    }
  }

  if (!csp) {
    out.push(
      finding({
        id: 'csp-missing',
        category: 'headers',
        severity: 'medium',
        title: 'Política de Segurança de Conteúdo (CSP) ausente',
        description:
          'Sem CSP, um script malicioso injetado (XSS) roda sem restrições e pode roubar sessões ou dados digitados pelos visitantes.',
        recommendation:
          "Defina um Content-Security-Policy restritivo, começando por \"default-src 'self'\" e liberando só os domínios necessários.",
      }),
    );
  } else {
    const scriptDirective =
      (csp.match(/script-src\s+([^;]+)/i) || [])[1] || (csp.match(/default-src\s+([^;]+)/i) || [])[1] || '';
    if (/'unsafe-inline'|'unsafe-eval'/i.test(scriptDirective)) {
      out.push(
        finding({
          id: 'csp-unsafe-inline',
          category: 'headers',
          severity: 'low',
          title: "CSP permite scripts inline ('unsafe-inline' / 'unsafe-eval')",
          description: 'A política existe, mas liberar scripts inline anula boa parte da proteção contra XSS.',
          recommendation: "Remova 'unsafe-inline'/'unsafe-eval' e use nonces ou hashes para os scripts necessários.",
          evidence: csp,
        }),
      );
    }
  }

  if (!xfo && !/frame-ancestors/i.test(csp || '')) {
    out.push(
      finding({
        id: 'clickjacking',
        category: 'headers',
        severity: 'medium',
        title: 'Site pode ser embutido em outras páginas (clickjacking)',
        description:
          'Sem X-Frame-Options ou "frame-ancestors" no CSP, um site malicioso pode carregar este site invisível por cima de botões falsos e induzir cliques do usuário.',
        recommendation: "Envie \"X-Frame-Options: DENY\" (ou SAMEORIGIN) ou \"Content-Security-Policy: frame-ancestors 'self'\".",
      }),
    );
  }

  if (String(h(headers, 'x-content-type-options') || '').toLowerCase() !== 'nosniff') {
    out.push(
      finding({
        id: 'xcto-missing',
        category: 'headers',
        severity: 'low',
        title: 'X-Content-Type-Options ausente',
        description: 'O navegador pode "adivinhar" o tipo de arquivos e executar como script algo que deveria ser texto ou imagem.',
        recommendation: 'Envie "X-Content-Type-Options: nosniff".',
      }),
    );
  }

  if (!h(headers, 'referrer-policy')) {
    out.push(
      finding({
        id: 'referrer-policy-missing',
        category: 'headers',
        severity: 'low',
        title: 'Referrer-Policy ausente',
        description: 'Endereços completos das páginas (que podem conter tokens ou dados pessoais) podem vazar para sites externos.',
        recommendation: 'Envie "Referrer-Policy: strict-origin-when-cross-origin".',
      }),
    );
  }

  if (!h(headers, 'permissions-policy')) {
    out.push(
      finding({
        id: 'permissions-policy-missing',
        category: 'headers',
        severity: 'info',
        title: 'Permissions-Policy ausente',
        description: 'O site não restringe o uso de recursos sensíveis do navegador (câmera, microfone, localização) por scripts de terceiros.',
        recommendation: 'Envie, por exemplo, "Permissions-Policy: camera=(), microphone=(), geolocation=()".',
      }),
    );
  }

  const server = h(headers, 'server');
  if (server && /\d/.test(server)) {
    out.push(
      finding({
        id: 'server-version',
        category: 'headers',
        severity: 'low',
        title: 'Versão do servidor exposta',
        description: 'O cabeçalho Server revela software e versão, facilitando que um atacante procure falhas conhecidas para essa versão.',
        recommendation: 'Oculte a versão (ex.: "ServerTokens Prod" no Apache, "server_tokens off" no Nginx).',
        evidence: `Server: ${server}`,
      }),
    );
  }

  const leaks = ['x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version', 'x-generator']
    .filter((n) => h(headers, n))
    .map((n) => `${n}: ${h(headers, n)}`);
  if (leaks.length) {
    out.push(
      finding({
        id: 'powered-by',
        category: 'headers',
        severity: 'low',
        title: 'Tecnologia e versão expostas nos cabeçalhos',
        description: 'Cabeçalhos como X-Powered-By revelam linguagem/framework e versão usados no site.',
        recommendation: 'Remova esses cabeçalhos (ex.: "expose_php = Off" no PHP, app.disable("x-powered-by") no Express).',
        evidence: leaks.join(' | '),
      }),
    );
  }

  const acao = h(headers, 'access-control-allow-origin');
  if (acao && acao.trim() === '*') {
    const withCreds = String(h(headers, 'access-control-allow-credentials') || '').toLowerCase() === 'true';
    out.push(
      finding({
        id: 'cors-permissive',
        category: 'headers',
        severity: withCreds ? 'high' : 'low',
        title: withCreds ? 'CORS aberto para qualquer site com credenciais' : 'CORS aberto para qualquer site',
        description: withCreds
          ? 'Qualquer site pode fazer requisições autenticadas em nome do visitante e ler as respostas.'
          : 'Qualquer site pode ler as respostas deste endereço. Aceitável para conteúdo público, perigoso se houver dados privados.',
        recommendation: 'Restrinja Access-Control-Allow-Origin a uma lista de domínios confiáveis.',
        evidence: `Access-Control-Allow-Origin: ${acao}${withCreds ? ' + Allow-Credentials: true' : ''}`,
      }),
    );
  }

  return out;
}

/**
 * Verifica se o site força HTTPS.
 * - alvo em http:// que nunca chega a https  -> alto (site sem HTTPS)
 * - alvo em https:// cuja versão http não redireciona -> médio
 */
async function checkHttpsRedirect(target, { timeout = 8000 } = {}) {
  const targetIsHttp = target.protocol === 'http:';
  const httpUrl = targetIsHttp ? target.url : `http://${target.hostname}/`;
  let res;
  try {
    res = await fetchUrl(httpUrl, { timeout, maxBytes: 65536 });
  } catch {
    return []; // porta 80 fechada: nada a cobrar aqui
  }
  if (res.finalUrl.startsWith('https://')) return [];
  if (targetIsHttp) {
    return [
      finding({
        id: 'no-https',
        category: 'tls',
        severity: 'high',
        title: 'Site funciona sem HTTPS',
        description:
          'O site é servido sem criptografia. Senhas, formulários e cookies trafegam em texto puro e podem ser lidos ou alterados por qualquer um na rede (Wi-Fi público, provedor etc.).',
        recommendation: 'Instale um certificado (gratuito via Let\'s Encrypt) e redirecione todo o tráfego HTTP para HTTPS.',
        evidence: `${httpUrl} → ${res.status}`,
      }),
    ];
  }
  return [
    finding({
      id: 'http-no-redirect',
      category: 'tls',
      severity: 'medium',
      title: 'Versão HTTP não redireciona para HTTPS',
      description: 'Quem digita o endereço sem "https://" continua navegando sem criptografia.',
      recommendation: 'Configure redirecionamento 301 de todo http:// para https://.',
      evidence: `${httpUrl} → ${res.status}`,
    }),
  ];
}

module.exports = { analyzeHeaders, checkHttpsRedirect };
