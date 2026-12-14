'use strict';
const dnsPromises = require('node:dns').promises;
const net = require('node:net');
const { finding } = require('../findings');

const DKIM_SELECTORS = ['default', 'google', 'selector1', 'selector2', 'k1', 'mail', 'dkim', 's1', 's2', 'smtp'];

function evaluateSpf(txtRecords) {
  const spf = txtRecords.filter((r) => /^v=spf1(\s|$)/i.test(r.trim()));
  if (spf.length === 0) {
    return [
      finding({
        id: 'spf-missing',
        category: 'email',
        severity: 'medium',
        title: 'Sem registro SPF',
        description: 'Qualquer servidor pode enviar e-mails fingindo ser este domínio (phishing usando o nome da empresa).',
        recommendation:
          'Crie um registro TXT SPF listando os servidores que enviam e-mail (ex.: "v=spf1 include:_spf.google.com -all"). Se o domínio não envia e-mail, use "v=spf1 -all".',
      }),
    ];
  }
  if (spf.length > 1) {
    return [
      finding({
        id: 'spf-multiple',
        category: 'email',
        severity: 'medium',
        title: 'Mais de um registro SPF',
        description: 'Ter dois registros SPF invalida a verificação: provedores tratam o domínio como sem SPF.',
        recommendation: 'Junte tudo em um único registro "v=spf1 ...".',
        evidence: spf.join(' | '),
      }),
    ];
  }
  const record = spf[0];
  const all = (record.match(/(^|\s)([+?~-]?)all(\s|$)/i) || [])[2];
  if (all === undefined) {
    if (/redirect=/i.test(record)) return [];
    return [
      finding({
        id: 'spf-no-all',
        category: 'email',
        severity: 'low',
        title: 'SPF sem regra final "all"',
        description: 'Sem "-all" ou "~all", servidores não autorizados não são rejeitados.',
        recommendation: 'Termine o registro com "-all".',
        evidence: record,
      }),
    ];
  }
  if (all === '' || all === '+') {
    return [
      finding({
        id: 'spf-pass-all',
        category: 'email',
        severity: 'high',
        title: 'SPF autoriza qualquer servidor (+all)',
        description: 'O registro SPF aprova e-mails de qualquer origem, o que equivale a não ter proteção — e ainda dá credibilidade a e-mails falsos.',
        recommendation: 'Troque "+all" por "-all" e liste apenas os servidores legítimos.',
        evidence: record,
      }),
    ];
  }
  if (all === '?') {
    return [
      finding({
        id: 'spf-neutral',
        category: 'email',
        severity: 'medium',
        title: 'SPF neutro (?all)',
        description: 'O SPF não instrui os provedores a rejeitar remetentes não autorizados.',
        recommendation: 'Use "-all" (ou "~all" durante a transição).',
        evidence: record,
      }),
    ];
  }
  return [];
}

function evaluateDmarc(txtRecords) {
  const dmarc = txtRecords.find((r) => /^v=DMARC1/i.test(r.trim()));
  if (!dmarc) {
    return [
      finding({
        id: 'dmarc-missing',
        category: 'email',
        severity: 'medium',
        title: 'Sem política DMARC',
        description: 'Sem DMARC, provedores como Gmail e Outlook não sabem o que fazer com e-mails falsos usando o domínio, e a empresa não recebe relatórios de abuso.',
        recommendation: 'Crie o TXT "_dmarc" com "v=DMARC1; p=quarantine; rua=mailto:dmarc@seudominio" e evolua para p=reject.',
      }),
    ];
  }
  const policy = ((dmarc.match(/(?:^|;)\s*p\s*=\s*(\w+)/i) || [])[1] || '').toLowerCase();
  if (!policy) {
    return [
      finding({
        id: 'dmarc-invalid',
        category: 'email',
        severity: 'medium',
        title: 'DMARC sem política (p=)',
        description: 'O registro DMARC existe, mas não define a política, então é ignorado.',
        recommendation: 'Adicione "p=quarantine" ou "p=reject".',
        evidence: dmarc,
      }),
    ];
  }
  if (policy === 'none') {
    return [
      finding({
        id: 'dmarc-none',
        category: 'email',
        severity: 'low',
        title: 'DMARC apenas em monitoramento (p=none)',
        description: 'E-mails falsos ainda são entregues; a política só gera relatórios.',
        recommendation: 'Depois de revisar os relatórios, mude para "p=quarantine" e então "p=reject".',
        evidence: dmarc,
      }),
    ];
  }
  return [];
}

/**
 * Domínio da empresa a partir do endereço do site: "loja.exemplo.com.br" -> "exemplo.com.br",
 * "www.exemplo.com" -> "exemplo.com". Heurística para sufixos de segundo nível (com.br, co.uk...).
 */
function orgDomain(hostname) {
  const labels = hostname.toLowerCase().replace(/\.$/, '').split('.');
  if (labels.length <= 2) return labels.join('.');
  const [sld, tld] = labels.slice(-2);
  const secondLevel = tld.length === 2 && (/^(com|net|org|gov|edu|co|ac|art|adv|eng|ind|inf|med|blog|app|dev|ltd|plc)$/.test(sld) || sld.length <= 2);
  return labels.slice(secondLevel ? -3 : -2).join('.');
}

async function safe(fn) {
  try {
    return await fn();
  } catch {
    return [];
  }
}

/**
 * Verificações de e-mail/DNS no domínio do site (sem o "www.").
 * resolver: objeto com resolveTxt/resolveMx/resolveCaa (injetável para testes).
 */
async function checkDns(hostname, resolver = dnsPromises) {
  if (net.isIP(hostname) || hostname === 'localhost') return [];
  const domain = orgDomain(hostname);
  const txt = (name) => safe(async () => (await resolver.resolveTxt(name)).map((chunks) => chunks.join('')));

  const [rootTxt, dmarcTxt, mx, caa] = await Promise.all([
    txt(domain),
    txt(`_dmarc.${domain}`),
    safe(() => resolver.resolveMx(domain)),
    safe(() => resolver.resolveCaa(domain)),
  ]);

  const out = [...evaluateSpf(rootTxt), ...evaluateDmarc(dmarcTxt)];

  if (mx.length) {
    const dkimHits = await Promise.all(
      DKIM_SELECTORS.map(async (sel) => (await txt(`${sel}._domainkey.${domain}`)).some((r) => /v=DKIM1|p=/i.test(r))),
    );
    if (!dkimHits.some(Boolean)) {
      out.push(
        finding({
          id: 'dkim-not-found',
          category: 'email',
          severity: 'info',
          title: 'DKIM não encontrado nos seletores comuns',
          description:
            'Não achamos assinatura DKIM nos seletores mais usados. Pode estar em um seletor personalizado — vale confirmar com o provedor de e-mail.',
          recommendation: 'Ative a assinatura DKIM no provedor de e-mail (Google Workspace, Microsoft 365 etc.).',
          evidence: `MX: ${mx.map((m) => m.exchange).join(', ')}`,
        }),
      );
    }
  }

  if (!caa.length) {
    out.push(
      finding({
        id: 'caa-missing',
        category: 'email',
        severity: 'info',
        title: 'Sem registro CAA',
        description: 'Qualquer autoridade certificadora pode emitir certificados para o domínio.',
        recommendation: 'Crie um registro CAA autorizando só a sua CA (ex.: 0 issue "letsencrypt.org").',
      }),
    );
  }
  return out;
}

module.exports = { evaluateSpf, evaluateDmarc, checkDns, orgDomain };
