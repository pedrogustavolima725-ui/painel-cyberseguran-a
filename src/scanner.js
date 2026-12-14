'use strict';
const { normalizeTarget } = require('./target');
const { fetchUrl } = require('./http-client');
const { computeScore } = require('./score');
const { SEVERITIES } = require('./findings');
const { analyzeHeaders, checkHttpsRedirect } = require('./checks/headers');
const { analyzeCookies } = require('./checks/cookies');
const { checkTls } = require('./checks/tls');
const { checkDns } = require('./checks/dns');
const { checkContent, isSameSite } = require('./checks/content');
const { checkExposedFiles } = require('./checks/exposed-files');
const { checkPorts } = require('./checks/ports');

/** Busca a página inicial; se HTTPS (porta 443) falhar, tenta HTTP antes de desistir. */
async function fetchMain(target) {
  try {
    return { target, res: await fetchUrl(target.url) };
  } catch (err) {
    if (target.protocol === 'https:' && target.port === 443) {
      const httpTarget = normalizeTarget(`http://${target.hostname}`);
      try {
        return { target: httpTarget, res: await fetchUrl(httpTarget.url) };
      } catch {
        /* cai no erro original */
      }
    }
    throw err;
  }
}

async function step(label, fn, progress) {
  try {
    return await fn();
  } catch {
    return []; // uma verificação com problema não derruba a análise inteira
  } finally {
    progress(label);
  }
}

/**
 * Executa a análise completa.
 * mode: 'passive' | 'active'. onProgress({ done, total, label }) é chamado a cada etapa.
 * Nunca lança por falha do site: devolve status 'error' com a mensagem.
 */
async function runScan({ input, mode }, onProgress = () => {}) {
  let target = normalizeTarget(input);
  const total = mode === 'active' ? 8 : 6;
  let done = 0;
  const progress = (label) => onProgress({ done: ++done, total, label });

  let main;
  try {
    ({ target, res: main } = await fetchMain(target));
  } catch (err) {
    return {
      status: 'error',
      error: `Não foi possível acessar o site (${err.code || err.message}).`,
      target,
      findings: [],
      info: {},
    };
  }
  progress('Página inicial carregada');

  // Se o site redireciona para outra origem do mesmo domínio (ex.: http -> https, raiz -> www), analisa a origem final.
  const finalOrigin = new URL(main.finalUrl).origin;
  if (finalOrigin !== target.origin && isSameSite(main.finalUrl, target)) {
    target = normalizeTarget(finalOrigin);
  }
  const isHttps = target.protocol === 'https:';

  const [tls, redirect, dns, content] = await Promise.all([
    step('Certificado e TLS', () => checkTls(target), progress),
    step('Redirecionamento para HTTPS', () => checkHttpsRedirect(normalizeTarget(input)), progress),
    step('E-mail e DNS', () => checkDns(target.hostname), progress),
    step('Conteúdo e segredos no código', () => checkContent(target, main), progress),
  ]);
  const headerFindings = [...analyzeHeaders(main.headers, { isHttps }), ...analyzeCookies(main.setCookies, { isHttps })];
  progress('Cabeçalhos e cookies');

  const findings = [...(tls.findings || []), ...redirect, ...dns, ...content, ...headerFindings];

  if (mode === 'active') {
    const [files, ports] = await Promise.all([
      step('Arquivos e credenciais expostos', () => checkExposedFiles(target), progress),
      step('Portas e serviços', () => checkPorts(target.hostname), progress),
    ]);
    findings.push(...files, ...ports);
  }

  findings.sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
  const { score, grade, counts } = computeScore(findings);
  return {
    status: 'done',
    target,
    score,
    grade,
    counts,
    findings,
    info: {
      finalUrl: main.finalUrl,
      httpStatus: main.status,
      server: main.headers.server || '',
      tls: tls.info || null,
    },
  };
}

module.exports = { runScan };
