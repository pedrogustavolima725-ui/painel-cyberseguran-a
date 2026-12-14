'use strict';
/* global el, api, fmtDate, gradeTone, severityBadge, executiveSummary, SEVERITY, CATEGORY_LABELS, MODE_LABELS */

const root = document.getElementById('report');
document.getElementById('print').addEventListener('click', () => window.print());

const PASSIVE_METHODS = [
  'Certificado SSL/TLS (validade, emissor, versões aceitas)',
  'Redirecionamento HTTP → HTTPS',
  'Cabeçalhos de segurança (HSTS, CSP, X-Frame-Options e outros)',
  'Proteção dos cookies (Secure, HttpOnly, SameSite)',
  'Vazamento de versões de software',
  'Proteção de e-mail contra falsificação (SPF, DMARC, DKIM)',
  'Credenciais e chaves expostas no código público (HTML/JavaScript)',
  'Código-fonte exposto (source maps) e conteúdo misto',
];
const ACTIVE_METHODS = [
  'Arquivos sensíveis expostos (.env, .git, backups, dumps de banco)',
  'Páginas de diagnóstico e painéis administrativos',
  'Listagem de diretórios e enumeração de usuários',
  'Portas de serviços sensíveis abertas para a internet',
];

function findingBlock(f) {
  return el(
    'div',
    { class: `finding ${f.severity}` },
    el('span', { class: 'cat small muted', text: CATEGORY_LABELS[f.category] || '' }),
    severityBadge(f.severity),
    el('h3', { text: f.title }),
    el('p', { class: 'muted', text: f.description }),
    el('p', { class: 'rec' }, el('b', { text: 'Recomendação: ' }), f.recommendation),
    f.evidence ? el('div', { class: 'evidence mono', text: `Evidência: ${f.evidence}` }) : null,
  );
}

async function render() {
  const id = new URLSearchParams(location.search).get('id');
  let scan;
  let settings;
  try {
    [scan, settings] = await Promise.all([api('GET', `/api/scans/${encodeURIComponent(id || '')}`), api('GET', '/api/settings')]);
  } catch (err) {
    root.replaceChildren(el('p', { text: `Não foi possível carregar o relatório: ${err.message}` }));
    return;
  }
  if (scan.status !== 'done') {
    root.replaceChildren(el('p', { text: 'Esta análise ainda não terminou ou terminou com erro.' }));
    return;
  }

  document.title = `Relatório de Segurança — ${scan.target.hostname}`;
  const problems = scan.findings.filter((f) => f.severity !== 'info');
  const infos = scan.findings.filter((f) => f.severity === 'info');
  const top = problems.slice(0, 5);
  const brandName = settings.company || settings.consultantName || 'Avaliação de Segurança';

  const contact = [settings.consultantName && settings.company ? settings.consultantName : '', settings.email, settings.phone, settings.website].filter(Boolean);

  root.replaceChildren(
    ...[
    el(
      'div',
      { class: 'brandbar' },
      el('div', { class: 'brand', text: brandName }),
      el('div', { class: 'contact small muted' }, contact.map((c) => el('div', { text: c }))),
    ),
    el('h1', { text: 'Relatório de Avaliação de Segurança' }),
    el('p', { class: 'muted', text: scan.target.hostname }),
    el(
      'dl',
      { class: 'facts' },
      el('dt', { text: 'Cliente' }), el('dd', { text: scan.client || scan.authorization?.company || '—' }),
      el('dt', { text: 'Site avaliado' }), el('dd', { text: scan.info?.finalUrl || scan.target.url }),
      el('dt', { text: 'Data' }), el('dd', { text: fmtDate(scan.startedAt) }),
      el('dt', { text: 'Tipo de avaliação' }), el('dd', { text: MODE_LABELS[scan.mode] }),
    ),

    el('h2', { text: '1. Resumo executivo' }),
    el(
      'div',
      { class: 'summary' },
      el('span', { class: `grade grade-${gradeTone(scan.grade)}`, text: scan.grade }),
      el(
        'div',
        {},
        el('div', { class: 'score' }, el('b', { text: String(scan.score) }), ' de 100 pontos'),
        el('div', { class: 'small muted scale', text: 'Escala: A (90–100) · B (75–89) · C (60–74) · D (40–59) · F (0–39). Um único problema crítico limita a nota a D.' }),
        el('p', { class: 'small', text: executiveSummary(scan) }),
      ),
    ),
    el(
      'table',
      { class: 'counts' },
      el('thead', {}, el('tr', {}, Object.values(SEVERITY).map((s) => el('th', { text: s.label })))),
      el('tbody', {}, el('tr', {}, Object.keys(SEVERITY).map((k) => el('td', { text: String(scan.counts?.[k] || 0) })))),
    ),

    top.length ? el('h2', { text: '2. Prioridades de correção' }) : null,
    top.length
      ? el('ol', { class: 'priorities' }, top.map((f) => el('li', {}, el('b', { text: `[${SEVERITY[f.severity].label}] ` }), `${f.title} — ${f.recommendation}`)))
      : null,

    el('h2', { text: `${top.length ? 3 : 2}. Detalhamento dos problemas (${problems.length})` }),
    problems.length ? problems.map(findingBlock) : el('p', { text: 'Nenhum problema encontrado nos testes realizados.' }),

    infos.length ? el('h2', { text: 'Observações' }) : null,
    infos.map(findingBlock),

    el('h2', { text: 'Metodologia e escopo' }),
    el('p', { text: 'Avaliação automatizada externa, feita a partir da internet, sem uso de credenciais e sem explorar falhas. Credenciais eventualmente encontradas aparecem mascaradas e não foram testadas.' }),
    el('ul', { class: 'methods' }, [...PASSIVE_METHODS, ...(scan.mode === 'active' ? ACTIVE_METHODS : [])].map((m) => el('li', { text: m }))),
    scan.authorization
      ? el(
          'div',
          { class: 'auth' },
          el('b', { text: 'Autorização do teste ativo' }),
          el('p', { class: 'small', text: `Autorizado por ${scan.authorization.authorizedBy}, em nome de ${scan.authorization.company}. Registrado em ${fmtDate(scan.authorization.confirmedAt)}.${scan.authorization.reference ? ` Referência: ${scan.authorization.reference}.` : ''}` }),
        )
      : null,
    el('p', { class: 'small muted', text: 'Limitações: esta avaliação não substitui um teste de intrusão (pentest) completo. Resultados refletem o estado do site na data da análise.' }),

    el('div', { class: 'footer small muted', text: `${brandName}${settings.email ? ` · ${settings.email}` : ''}${settings.phone ? ` · ${settings.phone}` : ''} — Relatório gerado em ${fmtDate(new Date().toISOString())}` }),
    ].flat().filter(Boolean),
  );
}

render();
