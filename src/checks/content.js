'use strict';
const { finding } = require('../findings');
const { fetchUrl } = require('../http-client');
const { scanForSecrets } = require('./secrets');

const SCRIPT_MAX_BYTES = 2 * 1024 * 1024;
const MAX_SOURCEMAPS = 10;

function baseDomain(hostname) {
  return hostname.replace(/^www\./i, '');
}

function isSameSite(url, target) {
  try {
    const host = new URL(url).hostname;
    const base = baseDomain(target.hostname);
    return host === target.hostname || host === base || host.endsWith(`.${base}`);
  } catch {
    return false;
  }
}

async function mapLimit(items, limit, fn) {
  const results = [];
  let i = 0;
  async function worker() {
    while (i < items.length) {
      const idx = i++;
      results[idx] = await fn(items[idx]);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return results;
}

function findMixedContent(html) {
  const re = /<(?:script|img|iframe|link|audio|video|source|embed|object)\b[^>]*?\b(?:src|href|data)\s*=\s*["']?(http:\/\/[^"'\s>]+)/gi;
  const urls = new Set();
  let m;
  while ((m = re.exec(html)) !== null) urls.add(m[1]);
  return [...urls];
}

function findScriptUrls(html, baseUrl) {
  const re = /<script\b[^>]*?\bsrc\s*=\s*["']?([^"'\s>]+)/gi;
  const urls = new Set();
  let m;
  while ((m = re.exec(html)) !== null) {
    try {
      urls.add(new URL(m[1], baseUrl).toString());
    } catch {
      /* src inválido: ignora */
    }
  }
  return [...urls];
}

function findSourceMapUrl(res, scriptUrl) {
  const header = res.headers.sourcemap || res.headers['x-sourcemap'];
  const comment = (res.body.match(/\/[/*][#@]\s*sourceMappingURL=([^\s*]+)/) || [])[1];
  const ref = header || comment;
  if (!ref || ref.startsWith('data:')) return null;
  try {
    return new URL(ref, scriptUrl).toString();
  } catch {
    return null;
  }
}

/**
 * Analisa o conteúdo público do site: HTML da página inicial, scripts do próprio site,
 * source maps referenciados e o arquivo security.txt.
 * Só baixa o que o próprio site referencia (o mesmo que um navegador baixaria).
 */
async function checkContent(target, main, { maxScripts = 25, skipNetwork = false, onFetch } = {}) {
  const out = [];
  const base = main.finalUrl || target.url;
  const html = main.body || '';

  if (base.startsWith('https:')) {
    const mixed = findMixedContent(html);
    if (mixed.length) {
      out.push(
        finding({
          id: 'mixed-content',
          category: 'content',
          severity: 'medium',
          title: 'Conteúdo misto (recursos carregados sem HTTPS)',
          description:
            'A página é HTTPS, mas carrega arquivos por HTTP. Esses arquivos podem ser alterados no caminho, e scripts modificados assumem o controle da página.',
          recommendation: 'Troque todos os endereços "http://" de scripts, imagens e estilos por "https://".',
          evidence: `${mixed.length} recurso(s), ex.: ${mixed.slice(0, 3).join(', ')}`,
        }),
      );
    }
  }

  out.push(...scanForSecrets(html, 'página inicial (HTML)'));
  if (skipNetwork) return out;

  const scripts = findScriptUrls(html, base)
    .filter((u) => isSameSite(u, target))
    .slice(0, maxScripts);

  const mapUrls = new Set();
  await mapLimit(scripts, 4, async (url) => {
    onFetch?.(url);
    let res;
    try {
      res = await fetchUrl(url, { maxBytes: SCRIPT_MAX_BYTES });
    } catch {
      return;
    }
    if (res.status !== 200) return;
    out.push(...scanForSecrets(res.body, new URL(url).pathname));
    const mapUrl = findSourceMapUrl(res, url);
    if (mapUrl && isSameSite(mapUrl, target)) mapUrls.add(mapUrl);
  });

  const exposedMaps = (
    await mapLimit([...mapUrls].slice(0, MAX_SOURCEMAPS), 4, async (url) => {
      onFetch?.(url);
      try {
        const res = await fetchUrl(url, { maxBytes: 65536 });
        return res.status === 200 && /"mappings"\s*:/.test(res.body) ? url : null;
      } catch {
        return null;
      }
    })
  ).filter(Boolean);

  if (exposedMaps.length) {
    out.push(
      finding({
        id: 'sourcemap-exposed',
        category: 'content',
        severity: 'medium',
        title: 'Código-fonte exposto via source maps',
        description:
          'Os arquivos .map publicados permitem reconstruir o código-fonte original do site, incluindo comentários, rotas internas e eventuais segredos.',
        recommendation: 'Não publique arquivos .map em produção (desative "sourcemap" no build ou bloqueie o acesso a *.map).',
        evidence: exposedMaps.slice(0, 5).map((u) => new URL(u).pathname).join(', '),
      }),
    );
  }

  let hasSecurityTxt = false;
  try {
    const res = await fetchUrl(`${target.origin}/.well-known/security.txt`, { maxBytes: 32768 });
    hasSecurityTxt = res.status === 200 && /^\s*contact\s*:/im.test(res.body);
  } catch {
    /* ignora */
  }
  if (!hasSecurityTxt) {
    out.push(
      finding({
        id: 'securitytxt-missing',
        category: 'content',
        severity: 'info',
        title: 'Sem arquivo security.txt',
        description: 'Não há um canal publicado para pesquisadores reportarem falhas de segurança à empresa.',
        recommendation: 'Publique /.well-known/security.txt com "Contact:" e "Expires:" (padrão RFC 9116).',
      }),
    );
  }

  return out;
}

module.exports = { checkContent, isSameSite, mapLimit };
