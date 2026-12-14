'use strict';
/* global el, api, fmtDate, gradeBadge, severityBadge, groupBy, scoreChart, executiveSummary,
   SEVERITY, CATEGORY_LABELS, MODE_LABELS */

const view = document.getElementById('view');
let pollTimer = null;

function setView(...children) {
  view.replaceChildren(...children.flat().filter(Boolean));
}

function setNav(key) {
  document.querySelectorAll('nav a').forEach((a) => a.classList.toggle('active', a.dataset.nav === key));
}

function go(hash) {
  location.hash = hash;
}

/* ---------------- Nova análise + painel ---------------- */

function scanForm(prefill = {}) {
  const urlInput = el('input', { type: 'text', id: 'url', placeholder: 'https://www.empresa.com.br', required: true, autocomplete: 'off', value: prefill.url || '' });
  const clientInput = el('input', { type: 'text', id: 'client', placeholder: 'Ex.: Padaria Pão Quente Ltda', value: prefill.client || '' });

  const modeCard = (value, title, desc) => {
    const input = el('input', { type: 'radio', name: 'mode', value, checked: (prefill.mode || 'passive') === value });
    const card = el('label', { class: 'mode' }, input, el('strong', { text: title }), el('span', { text: desc }));
    return { input, card };
  };
  const passive = modeCard('passive', 'Passivo', 'Só lê o que qualquer navegador já vê: certificado, cabeçalhos, cookies, e-mail/DNS e segredos no código público. Serve para prospecção.');
  const active = modeCard('active', 'Ativo', 'Também procura arquivos e credenciais expostos (.env, .git, backups), painéis e portas abertas. Exige autorização por escrito.');

  const authBy = el('input', { type: 'text', id: 'authBy', placeholder: 'Ex.: João Silva — Diretor de TI' });
  const authCompany = el('input', { type: 'text', id: 'authCompany', placeholder: 'Razão social da empresa' });
  const authRef = el('input', { type: 'text', id: 'authRef', placeholder: 'Ex.: Contrato nº 12/2026 ou e-mail de 10/12/2026' });
  const authCheck = el('input', { type: 'checkbox', id: 'authCheck' });
  const authBox = el(
    'div',
    { class: 'auth-box' },
    el('div', { class: 'warn', text: 'Registro de autorização (obrigatório no modo ativo)' }),
    el('div', { class: 'grid-2' },
      el('div', { class: 'field' }, el('label', { for: 'authBy', text: 'Quem autorizou (nome e cargo)' }), authBy),
      el('div', { class: 'field' }, el('label', { for: 'authCompany', text: 'Empresa responsável pelo site' }), authCompany),
    ),
    el('div', { class: 'field' }, el('label', { for: 'authRef', text: 'Referência do documento (opcional)' }), authRef),
    el('label', { class: 'check' }, authCheck,
      el('span', { text: 'Confirmo que tenho autorização por escrito do responsável para testar este site. Testar sistemas de terceiros sem autorização é crime (Lei 12.737/2012, art. 154-A).' })),
  );

  const errorBox = el('div', { class: 'error-msg', role: 'alert' });
  const submit = el('button', { class: 'btn btn-primary', type: 'submit', text: 'Iniciar análise' });

  const refreshMode = () => {
    const isActive = active.input.checked;
    passive.card.classList.toggle('selected', !isActive);
    active.card.classList.toggle('selected', isActive);
    authBox.hidden = !isActive;
    submit.textContent = isActive ? 'Iniciar análise ativa' : 'Iniciar análise passiva';
  };
  passive.input.addEventListener('change', refreshMode);
  active.input.addEventListener('change', refreshMode);

  const form = el(
    'form',
    { class: 'card', novalidate: true },
    el('h2', { text: 'Nova análise' }),
    el('div', { class: 'grid-2' },
      el('div', { class: 'field' }, el('label', { for: 'url', text: 'Site' }), urlInput, el('div', { class: 'hint', text: 'Pode digitar só o domínio, ex.: empresa.com.br' })),
      el('div', { class: 'field' }, el('label', { for: 'client', text: 'Cliente / empresa (opcional)' }), clientInput),
    ),
    el('div', { class: 'modes', role: 'radiogroup', 'aria-label': 'Tipo de análise' }, passive.card, active.card),
    authBox,
    el('div', { class: 'row' }, submit),
    errorBox,
  );

  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    errorBox.textContent = '';
    const mode = active.input.checked ? 'active' : 'passive';
    const body = { url: urlInput.value, client: clientInput.value, mode };
    if (mode === 'active') {
      body.authorization = { authorizedBy: authBy.value, company: authCompany.value, reference: authRef.value, confirmed: authCheck.checked };
      if (!authBy.value.trim() || !authCompany.value.trim() || !authCheck.checked) {
        errorBox.textContent = 'Preencha quem autorizou, a empresa e marque a confirmação para usar o modo ativo.';
        return;
      }
    }
    submit.disabled = true;
    try {
      const { id } = await api('POST', '/api/scans', body);
      go(`#/analise/${id}`);
    } catch (err) {
      errorBox.textContent = err.message;
      submit.disabled = false;
    }
  });

  refreshMode();
  setTimeout(() => urlInput.focus(), 0);
  return form;
}

function scansTable(scans, { emptyText = 'Nenhuma análise ainda.' } = {}) {
  if (!scans.length) return el('div', { class: 'empty', text: emptyText });
  return el(
    'table',
    {},
    el('thead', {}, el('tr', {}, ...['Nota', 'Site', 'Cliente', 'Tipo', 'Data', 'Problemas'].map((h, i) => el('th', { text: h, class: i >= 2 && i <= 3 ? 'hide-sm' : undefined })))),
    el(
      'tbody',
      {},
      scans.map((s) => {
        const c = s.counts || {};
        const problems = (c.critical || 0) + (c.high || 0) + (c.medium || 0) + (c.low || 0);
        const status =
          s.status === 'running'
            ? el('span', { class: 'pill', text: 'em andamento' })
            : s.status === 'error'
              ? el('span', { class: 'pill', text: 'erro' })
              : el('span', { class: 'num' }, `${problems}`, c.critical ? el('span', { class: 'muted small' }, ` (${c.critical} crítico${c.critical > 1 ? 's' : ''})`) : null);
        return el(
          'tr',
          { class: 'clickable', onclick: () => go(`#/analise/${s.id}`) },
          el('td', {}, gradeBadge(s.grade, s.score)),
          el('td', {}, el('a', { href: `#/analise/${s.id}`, text: s.target?.hostname || '?' })),
          el('td', { class: 'hide-sm', text: s.client || '—' }),
          el('td', { class: 'hide-sm' }, el('span', { class: `pill${s.mode === 'active' ? ' active' : ''}`, text: MODE_LABELS[s.mode] || s.mode })),
          el('td', { class: 'num', text: fmtDate(s.startedAt) }),
          el('td', {}, status),
        );
      }),
    ),
  );
}

async function renderHome() {
  setNav('home');
  const prefill = JSON.parse(sessionStorage.getItem('prefill') || '{}');
  sessionStorage.removeItem('prefill');
  const form = scanForm(prefill);
  setView(form, el('div', { class: 'empty', text: 'Carregando…' }));

  let scans = [];
  try {
    scans = await api('GET', '/api/scans');
  } catch (err) {
    setView(form, el('div', { class: 'error-msg', text: err.message }));
    return;
  }
  const done = scans.filter((s) => s.status === 'done');
  const avg = done.length ? Math.round(done.reduce((a, s) => a + s.score, 0) / done.length) : null;
  const sites = new Set(scans.map((s) => s.target?.hostname)).size;
  const criticalSites = new Set(done.filter((s) => s.counts?.critical).map((s) => s.target?.hostname)).size;
  const kpi = (label, value) => el('div', { class: 'kpi' }, el('div', { class: 'label', text: label }), el('div', { class: 'value', text: value }));

  setView(
    el('div', { class: 'kpis' }, kpi('Sites analisados', String(sites)), kpi('Nota média', avg === null ? '—' : `${avg}/100`), kpi('Sites com falha crítica', String(criticalSites))),
    form,
    el('section', { class: 'card' }, el('div', { class: 'row spread' }, el('h2', { text: 'Análises recentes' }), scans.length > 8 ? el('a', { href: '#/historico', text: 'Ver todas' }) : null), scansTable(scans.slice(0, 8))),
  );
}

/* ---------------- Resultado de uma análise ---------------- */

function findingCard(f) {
  return el(
    'article',
    { class: `finding ${f.severity}` },
    severityBadge(f.severity),
    el('h3', { text: f.title }),
    el('p', { class: 'muted', text: f.description }),
    el('p', { class: 'rec' }, el('b', { text: 'Como corrigir: ' }), f.recommendation),
    f.evidence ? el('div', { class: 'evidence mono', text: `Evidência: ${f.evidence}` }) : null,
  );
}

function sevCounts(counts = {}) {
  return el(
    'div',
    { class: 'sev-counts' },
    Object.entries(SEVERITY).map(([k, s]) => el('div', { class: `sev-count ${k}` }, el('div', { class: 'n', text: String(counts[k] || 0) }), el('div', { class: 'l', text: s.label }))),
  );
}

async function historyChart(hostname, currentId) {
  const scans = (await api('GET', '/api/scans')).filter((s) => s.status === 'done' && s.target?.hostname === hostname);
  if (scans.length < 2) return null;
  const points = scans
    .slice()
    .reverse()
    .map((s) => ({ id: s.id, date: s.startedAt, score: s.score, grade: s.grade, mode: s.mode }));
  return el(
    'section',
    { class: 'card' },
    el('h2', { text: `Evolução da nota — ${hostname}` }),
    el('p', { class: 'muted small', text: `${scans.length} análises. Passe o mouse nos pontos para ver cada uma; clique para abrir.` }),
    scoreChart(points, { onSelect: (id) => id !== currentId && go(`#/analise/${id}`) }),
  );
}

function renderRunning(scan) {
  const p = scan.progress || { done: 0, total: 1, label: 'Iniciando' };
  const bar = el('div');
  bar.style.width = `${Math.round((p.done / p.total) * 100)}%`;
  setView(
    el(
      'section',
      { class: 'card' },
      el('h1', { text: `Analisando ${scan.target?.hostname}…` }),
      el('p', { class: 'muted', text: scan.mode === 'active' ? 'Análise ativa: pode levar até 1 minuto.' : 'Análise passiva: costuma levar menos de 30 segundos.' }),
      el('div', { class: 'progress', role: 'progressbar', 'aria-valuemin': 0, 'aria-valuemax': p.total, 'aria-valuenow': p.done }, bar),
      el('p', { class: 'small muted', text: `Etapa ${p.done} de ${p.total}: ${p.label}` }),
    ),
  );
}

async function renderScan(id) {
  setNav('history');
  clearTimeout(pollTimer);
  let scan;
  try {
    scan = await api('GET', `/api/scans/${encodeURIComponent(id)}`);
  } catch (err) {
    setView(el('section', { class: 'card' }, el('h1', { text: 'Análise não encontrada' }), el('p', { class: 'muted', text: err.message }), el('a', { href: '#/', text: 'Voltar' })));
    return;
  }
  if (location.hash !== `#/analise/${id}`) return; // usuário já navegou para outro lugar

  if (scan.status === 'running') {
    renderRunning(scan);
    pollTimer = setTimeout(() => renderScan(id), 1000);
    return;
  }

  const again = () => {
    sessionStorage.setItem('prefill', JSON.stringify({ url: scan.target?.url, client: scan.client, mode: 'passive' }));
    go('#/');
  };
  const del = async () => {
    if (!confirm('Excluir esta análise do histórico?')) return;
    await api('DELETE', `/api/scans/${id}`);
    go('#/historico');
  };

  const actions = el(
    'div',
    { class: 'row' },
    scan.status === 'done' ? el('a', { class: 'btn btn-primary', href: `report.html?id=${encodeURIComponent(id)}`, target: '_blank', rel: 'noopener', text: 'Abrir relatório (PDF)' }) : null,
    el('button', { class: 'btn btn-ghost', type: 'button', onclick: again, text: 'Analisar novamente' }),
    el('button', { class: 'btn btn-danger', type: 'button', onclick: del, text: 'Excluir' }),
  );

  const meta = el(
    'div',
    { class: 'row small muted' },
    el('span', { class: `pill${scan.mode === 'active' ? ' active' : ''}`, text: MODE_LABELS[scan.mode] }),
    el('span', { text: fmtDate(scan.startedAt) }),
    scan.client ? el('span', { text: `Cliente: ${scan.client}` }) : null,
  );

  if (scan.status === 'error') {
    setView(el('section', { class: 'card' }, el('h1', { text: scan.target?.hostname || 'Análise' }), meta, el('p', { class: 'error-msg', text: scan.error }), el('p', { class: 'muted', text: 'Confira se o endereço está certo e se o site está no ar.' }), actions));
    return;
  }

  const auth = scan.authorization
    ? el('p', { class: 'small muted', text: `Teste ativo autorizado por ${scan.authorization.authorizedBy} (${scan.authorization.company})${scan.authorization.reference ? ` — ref.: ${scan.authorization.reference}` : ''}, registrado em ${fmtDate(scan.authorization.confirmedAt)}.` })
    : null;

  const tls = scan.info?.tls;
  const facts = el(
    'div',
    { class: 'small muted' },
    el('div', { text: `Endereço final: ${scan.info?.finalUrl || scan.target?.url}` }),
    scan.info?.server ? el('div', { text: `Servidor: ${scan.info.server}` }) : null,
    tls ? el('div', { text: `Certificado: ${tls.issuer || '?'} · ${tls.protocol || ''} · vence em ${tls.daysLeft ?? '?'} dia(s)` }) : null,
  );

  const byCategory = groupBy(scan.findings, (f) => f.category);
  const problems = scan.findings.filter((f) => f.severity !== 'info');
  const infos = scan.findings.filter((f) => f.severity === 'info');
  const findingsSection = el('section', { class: 'card' }, el('h2', { text: `Problemas encontrados (${problems.length})` }));
  if (!problems.length) findingsSection.append(el('div', { class: 'empty', text: 'Nenhum problema encontrado nos testes realizados.' }));
  for (const [cat, list] of Object.entries(byCategory)) {
    const visible = list.filter((f) => f.severity !== 'info');
    if (!visible.length) continue;
    findingsSection.append(el('div', { class: 'category-title', text: CATEGORY_LABELS[cat] || cat }), ...visible.map(findingCard));
  }

  const infoSection = infos.length
    ? el('section', { class: 'card' }, el('h2', { text: `Observações (${infos.length})` }), el('p', { class: 'muted small', text: 'Itens informativos: não descontam pontos, mas valem a conversa com o cliente.' }), ...infos.map(findingCard))
    : null;

  setView(
    el(
      'section',
      { class: 'card' },
      el(
        'div',
        { class: 'hero' },
        gradeBadge(scan.grade, scan.score, true),
        el('div', {}, el('h1', { text: scan.target?.hostname }), el('div', { class: 'score' }, el('b', { text: `${scan.score}` }), ' / 100 pontos'), meta),
      ),
      el('p', { class: 'small', text: executiveSummary(scan) }),
      sevCounts(scan.counts),
      el('div', { class: 'row spread' }, facts, actions),
      auth,
    ),
    findingsSection,
    infoSection,
  );

  const chart = await historyChart(scan.target?.hostname, id).catch(() => null);
  if (chart && location.hash === `#/analise/${id}`) view.append(chart);
}

/* ---------------- Histórico ---------------- */

async function renderHistory() {
  setNav('history');
  const scans = await api('GET', '/api/scans');
  const search = el('input', { type: 'search', placeholder: 'Filtrar por site ou cliente…', 'aria-label': 'Filtrar análises' });
  const tableBox = el('div');
  const chartBox = el('div');

  const refresh = () => {
    const q = search.value.trim().toLowerCase();
    const list = q ? scans.filter((s) => `${s.target?.hostname} ${s.client}`.toLowerCase().includes(q)) : scans;
    tableBox.replaceChildren(scansTable(list, { emptyText: q ? 'Nenhuma análise corresponde ao filtro.' : 'Nenhuma análise ainda.' }));
    const hosts = new Set(list.filter((s) => s.status === 'done').map((s) => s.target?.hostname));
    chartBox.replaceChildren();
    if (q && hosts.size === 1) {
      const host = [...hosts][0];
      const points = list
        .filter((s) => s.status === 'done')
        .reverse()
        .map((s) => ({ id: s.id, date: s.startedAt, score: s.score, grade: s.grade, mode: s.mode }));
      if (points.length >= 2) {
        chartBox.append(el('h3', { class: 'category-title', text: `Evolução da nota — ${host}` }), scoreChart(points, { onSelect: (id) => go(`#/analise/${id}`) }));
      }
    }
  };
  search.addEventListener('input', refresh);
  refresh();
  setView(el('section', { class: 'card' }, el('div', { class: 'row spread' }, el('h1', { text: 'Histórico de análises' })), el('div', { class: 'field' }, search), chartBox, tableBox));
}

/* ---------------- Configurações ---------------- */

async function renderSettings() {
  setNav('settings');
  const s = await api('GET', '/api/settings');
  const fields = [
    ['company', 'Nome da sua empresa / marca', 'Ex.: Segura TI Consultoria'],
    ['consultantName', 'Seu nome (responsável técnico)', 'Ex.: Pedro Lima'],
    ['email', 'E-mail de contato', 'contato@suaempresa.com.br'],
    ['phone', 'Telefone / WhatsApp', '(11) 90000-0000'],
    ['website', 'Site', 'www.suaempresa.com.br'],
  ];
  const inputs = {};
  const msg = el('div', { class: 'small muted', role: 'status' });
  const form = el(
    'form',
    { class: 'card' },
    el('h1', { text: 'Configurações do relatório' }),
    el('p', { class: 'muted', text: 'Esses dados aparecem no topo e no rodapé dos relatórios que você entrega aos clientes.' }),
    fields.map(([k, label, ph]) => {
      inputs[k] = el('input', { type: 'text', id: `s-${k}`, value: s[k] || '', placeholder: ph });
      return el('div', { class: 'field' }, el('label', { for: `s-${k}`, text: label }), inputs[k]);
    }),
    el('div', { class: 'row' }, el('button', { class: 'btn btn-primary', type: 'submit', text: 'Salvar' }), msg),
  );
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('PUT', '/api/settings', Object.fromEntries(Object.entries(inputs).map(([k, i]) => [k, i.value])));
      msg.textContent = 'Salvo.';
    } catch (err) {
      msg.textContent = err.message;
    }
  });
  setView(form);
}

/* ---------------- Rotas ---------------- */

async function route() {
  clearTimeout(pollTimer);
  const hash = location.hash || '#/';
  try {
    const m = hash.match(/^#\/analise\/([\w-]+)$/);
    if (m) await renderScan(m[1]);
    else if (hash === '#/historico') await renderHistory();
    else if (hash === '#/configuracoes') await renderSettings();
    else await renderHome();
  } catch (err) {
    setView(el('section', { class: 'card' }, el('p', { class: 'error-msg', text: err.message })));
  }
}

window.addEventListener('hashchange', () => {
  route();
  view.focus({ preventScroll: true });
  window.scrollTo(0, 0);
});
route();
