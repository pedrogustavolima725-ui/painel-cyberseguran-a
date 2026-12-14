'use strict';
/* Funções compartilhadas pelo painel (app.js) e pelo relatório (report.js).
   Todo texto vindo das análises é inserido com textContent — nunca como HTML —
   porque parte dele (evidências) vem do site analisado. */

const SEVERITY = {
  critical: { label: 'Crítico', order: 0 },
  high: { label: 'Alto', order: 1 },
  medium: { label: 'Médio', order: 2 },
  low: { label: 'Baixo', order: 3 },
  info: { label: 'Informativo', order: 4 },
};

const CATEGORY_LABELS = {
  tls: 'Certificado e HTTPS',
  headers: 'Cabeçalhos de segurança',
  cookies: 'Cookies',
  email: 'E-mail e DNS',
  secrets: 'Credenciais e segredos expostos',
  content: 'Conteúdo do site',
  files: 'Arquivos e páginas expostos',
  ports: 'Portas e serviços expostos',
  general: 'Geral',
};

const MODE_LABELS = { passive: 'Passivo', active: 'Ativo (autorizado)' };

function el(tag, props = {}, ...children) {
  const node = tag === 'svg' || props.svg ? document.createElementNS('http://www.w3.org/2000/svg', tag) : document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v === undefined || v === null || v === false || k === 'svg') continue;
    if (k === 'class') node.setAttribute('class', v);
    else if (k === 'text') node.textContent = v;
    else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

const svgEl = (tag, props = {}, ...children) => el(tag, { ...props, svg: true }, ...children);

function fmtDate(iso, withTime = true) {
  if (!iso) return '—';
  const d = new Date(iso);
  return d.toLocaleString('pt-BR', withTime ? { dateStyle: 'short', timeStyle: 'short' } : { dateStyle: 'long' });
}

function gradeTone(grade) {
  return { A: 'good', B: 'good', C: 'warning', D: 'serious', F: 'critical' }[grade] || 'neutral';
}

function severityBadge(sev) {
  const s = SEVERITY[sev] || SEVERITY.info;
  return el('span', { class: `sev sev-${sev}` }, el('span', { class: 'sev-dot', 'aria-hidden': 'true' }), s.label);
}

function gradeBadge(grade, score, big = false) {
  if (!grade) return el('span', { class: 'grade grade-neutral' + (big ? ' grade-big' : '') }, '—');
  return el(
    'span',
    { class: `grade grade-${gradeTone(grade)}` + (big ? ' grade-big' : ''), title: `Nota ${score}/100` },
    grade,
  );
}

async function api(method, url, body) {
  const res = await fetch(url, {
    method,
    headers: body ? { 'content-type': 'application/json' } : {},
    body: body ? JSON.stringify(body) : undefined,
  });
  if (res.status === 204) return null;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Erro ${res.status}`);
  return data;
}

function groupBy(list, keyFn) {
  const out = {};
  for (const item of list) (out[keyFn(item)] ||= []).push(item);
  return out;
}

/** Resumo em linguagem simples para o cliente. */
function executiveSummary(scan) {
  const c = scan.counts || {};
  const problems = (c.critical || 0) + (c.high || 0) + (c.medium || 0) + (c.low || 0);
  const host = scan.target?.hostname || '';
  if (problems === 0) {
    return `Não encontramos problemas de segurança relevantes em ${host} nos testes realizados. A configuração está acima da média.`;
  }
  const parts = [];
  if (c.critical) parts.push(`${c.critical} crítico(s)`);
  if (c.high) parts.push(`${c.high} de risco alto`);
  if (c.medium) parts.push(`${c.medium} de risco médio`);
  if (c.low) parts.push(`${c.low} de risco baixo`);
  let text = `Encontramos ${problems} problema(s) de segurança em ${host}: ${parts.join(', ')}.`;
  if (c.critical) text += ' Os itens críticos podem ser explorados hoje e devem ser corrigidos imediatamente.';
  else if (c.high) text += ' Os itens de risco alto devem ser priorizados nas próximas semanas.';
  else text += ' Não há falhas graves, mas as melhorias abaixo reduzem a superfície de ataque.';
  return text;
}

/**
 * Gráfico de linha da evolução da nota (uma série, eixo 0–100).
 * points: [{ id, date, score, grade }] em ordem cronológica. onSelect(id) ao clicar num ponto.
 */
function scoreChart(points, { onSelect } = {}) {
  const W = 640;
  const H = 220;
  const m = { top: 16, right: 24, bottom: 32, left: 40 };
  const iw = W - m.left - m.right;
  const ih = H - m.top - m.bottom;
  const x = (i) => m.left + (points.length === 1 ? iw / 2 : (i / (points.length - 1)) * iw);
  const y = (v) => m.top + ih - (v / 100) * ih;

  const wrap = el('div', { class: 'chart' });
  const svg = svgEl('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'Evolução da nota de segurança' });

  for (const v of [0, 25, 50, 75, 100]) {
    svg.append(svgEl('line', { x1: m.left, x2: W - m.right, y1: y(v), y2: y(v), class: v === 0 ? 'axis' : 'grid' }));
    svg.append(svgEl('text', { x: m.left - 8, y: y(v) + 4, class: 'tick', 'text-anchor': 'end' }, String(v)));
  }
  const labelIdx = points.length > 1 ? [0, points.length - 1] : [0];
  const sameDay = new Date(points[0].date).toDateString() === new Date(points[points.length - 1].date).toDateString();
  for (const i of labelIdx) {
    svg.append(
      svgEl('text', { x: x(i), y: H - 10, class: 'tick', 'text-anchor': points.length === 1 ? 'middle' : i === 0 ? 'start' : 'end' }, fmtDate(points[i].date, sameDay)),
    );
  }
  if (points.length > 1) {
    svg.append(svgEl('path', { d: points.map((p, i) => `${i ? 'L' : 'M'}${x(i)},${y(p.score)}`).join(' '), class: 'line' }));
  }

  const tip = el('div', { class: 'chart-tip', role: 'status' });
  tip.hidden = true;
  points.forEach((p, i) => {
    svg.append(svgEl('circle', { cx: x(i), cy: y(p.score), r: 4, class: 'marker' }));
    const hit = svgEl('circle', { cx: x(i), cy: y(p.score), r: 14, class: 'hit', tabindex: 0 });
    const show = () => {
      tip.textContent = `${fmtDate(p.date)} — nota ${p.score} (${p.grade})${p.mode ? ` · ${MODE_LABELS[p.mode] || p.mode}` : ''}`;
      tip.hidden = false;
      tip.style.left = `${(x(i) / W) * 100}%`;
      tip.style.top = `${(y(p.score) / H) * 100}%`;
    };
    hit.addEventListener('mouseenter', show);
    hit.addEventListener('focus', show);
    hit.addEventListener('mouseleave', () => (tip.hidden = true));
    hit.addEventListener('blur', () => (tip.hidden = true));
    if (onSelect) hit.addEventListener('click', () => onSelect(p.id));
    svg.append(hit);
  });

  wrap.append(svg, tip);
  return wrap;
}
