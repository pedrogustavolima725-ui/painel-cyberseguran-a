# Painel de Cibersegurança Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Painel web local que roda testes de segurança passivos e ativos (com autorização) em um site, gera nota A–F, lista achados em português e produz relatório imprimível.

**Architecture:** Um processo Node.js/Express serve a API e o front-end estático. Cada verificação é um módulo em `src/checks/` que devolve uma lista de achados (`Finding`); `src/scanner.js` orquestra e `src/score.js` calcula a nota. Histórico e configurações em arquivos JSON em `data/`.

**Tech Stack:** Node.js ≥ 20 (testado em 22), Express 4, `node:test`, HTML/CSS/JS sem framework.

**Spec:** `docs/superpowers/specs/2026-12-14-painel-ciberseguranca-design.md`

## Global Constraints

- Todo texto visível ao usuário em português (pt-BR).
- Segredos encontrados são sempre mascarados (`maskSecret`) antes de sair do módulo que os encontrou; o valor completo nunca é salvo nem exibido.
- Nenhum código usa uma credencial encontrada.
- Modo `active` exige `authorization = { authorizedBy, company, confirmed: true }`; sem isso a API responde 400.
- Sondagens ativas: concorrência ≤ 5, timeout ≤ 8 s por requisição, corpo lido até 512 KB.
- Pesos: critical 25, high 15, medium 7, low 3, info 0; algum critical limita a nota a 49. A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F < 40.
- Alvos que resolvem para IP privado/loopback são recusados, salvo `ALLOW_PRIVATE_TARGETS=true`.

## Review Focus

1. Site que devolve 200 com página HTML para qualquer caminho (soft 404) — não pode gerar falso positivo de `.env`/backup exposto.
2. Site fora do ar / domínio inexistente / timeout — a análise termina com achado de erro, não trava nem derruba o servidor.
3. Certificado inválido ou vencido — cabeçalhos ainda são analisados (cliente HTTP não rejeita o certificado) e o problema de TLS vira achado crítico.
4. URL digitada sem `https://`, com caminho ou espaços — é normalizada para a origem.
5. Arquivo JS enorme ou muitos scripts — limite de tamanho e de quantidade de arquivos.

---

### Task 1: Base — cliente HTTP, alvo, achados, nota, máscara

**Files:**
- Create: `package.json`, `src/http-client.js`, `src/target.js`, `src/findings.js`, `src/score.js`, `src/mask.js`
- Test: `test/core.test.js`

**Interfaces — Produces:**
- `fetchUrl(url, { method='GET', timeout=8000, maxBytes=524288, followRedirects=true, headers }) -> Promise<{ status, headers, setCookies: string[], body: string, finalUrl, redirects: string[] }>` (http/https nativos, `rejectUnauthorized:false`, até 5 redirecionamentos; lança erro em falha de rede).
- `normalizeTarget(input: string) -> { url, origin, hostname, port, protocol }` (lança `Error('URL inválida')`).
- `assertPublicTarget(hostname) -> Promise<void>` (lança `Error` em IP privado, salvo env).
- `finding({ id, category, severity, title, description, recommendation, evidence? }) -> Finding`; `SEVERITIES`, `CATEGORIES`.
- `computeScore(findings) -> { score, grade, counts: { critical, high, medium, low, info } }`.
- `maskSecret(value: string) -> string` (4 primeiros + `••••••••` + 4 últimos; ≤ 8 chars → `••••••••`).

- [ ] Testes: `computeScore([])` → `{score:100, grade:'A'}`; um high + um medium → 78/B; um critical → ≤ 49 e grade D/F; `maskSecret('AKIAIOSFODNN7EXAMPLE')` === `'AKIA••••••••MPLE'`; `normalizeTarget('exemplo.com.br/path ')` → origin `https://exemplo.com.br`; `fetchUrl` contra servidor local segue redirecionamento e devolve `setCookies`.
- [ ] Implementar, rodar `npm test`, commit.

### Task 2: Verificações passivas

**Files:**
- Create: `src/checks/headers.js`, `src/checks/cookies.js`, `src/checks/tls.js`, `src/checks/dns.js`, `src/checks/secrets.js`, `src/checks/content.js`
- Test: `test/passive.test.js`

**Interfaces — Produces (todas devolvem `Finding[]` ou `{ findings, info }`):**
- `analyzeHeaders(headers, { isHttps }) -> Finding[]` — HSTS, CSP, X-Frame-Options/frame-ancestors, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Server/X-Powered-By com versão, CORS `*`.
- `analyzeCookies(setCookies: string[]) -> Finding[]` — Secure, HttpOnly, SameSite.
- `checkHttpsRedirect(target) -> Promise<Finding[]>`.
- `checkTls(target) -> Promise<{ findings, info: { protocol, issuer, validTo, daysLeft } }>` — validade, expiração < 30 dias, nome não confere, TLS 1.0/1.1 aceito.
- `evaluateSpf(txtRecords)`, `evaluateDmarc(txtRecords)` (puros) e `checkDns(hostname, resolver = dns.promises) -> Promise<Finding[]>` (SPF, DMARC, DKIM em seletores comuns, CAA).
- `scanForSecrets(text, source) -> Finding[]` — padrões: AWS access key, Google API key, Stripe live, GitHub token, Slack token, chave privada PEM, JWT, senha em atribuição (`password = "..."`), connection string com senha.
- `checkContent(target, mainResponse, { maxScripts=25 }) -> Promise<Finding[]>` — conteúdo misto, segredos no HTML e nos JS do mesmo site, source maps acessíveis, security.txt.

- [ ] Testes: cabeçalhos vazios → achados para HSTS/CSP/XFO/XCTO; `Server: Apache/2.4.41` → achado de versão; cookie sem flags → 3 problemas; `evaluateSpf(['v=spf1 +all'])` → critical/high; sem DMARC → achado; `scanForSecrets` acha AWS key mascarada e não acha texto comum; `checkContent` em servidor local com JS contendo chave → achado com evidência mascarada.
- [ ] Implementar, `npm test`, commit.

### Task 3: Verificações ativas

**Files:**
- Create: `src/checks/exposed-files.js`, `src/checks/ports.js`
- Test: `test/active.test.js`

**Interfaces — Produces:**
- `checkExposedFiles(target, { concurrency=5 }) -> Promise<Finding[]>` — lista de caminhos com validador de conteúdo por caminho (`.env`, `.git/HEAD`, `.git/config`, backups zip/sql, configs, phpinfo, server-status, listagem de diretório, painéis admin, enumeração WordPress). Antes, pede um caminho aleatório; resposta 200 igual à do caminho aleatório é descartada (soft 404). `.env` exposto: segredos mascarados na evidência.
- `checkPorts(hostname, { ports = DEFAULT_PORTS, timeout=2500, concurrency=5 }) -> Promise<Finding[]>` — conexão TCP simples; severidade por serviço.

- [ ] Testes: servidor local que serve `.env` real → critical; servidor que responde 200 HTML para tudo → zero achados de arquivo; `checkPorts` com porta local aberta e lista customizada → achado.
- [ ] Implementar, `npm test`, commit.

### Task 4: Orquestrador, persistência e API

**Files:**
- Create: `src/scanner.js`, `src/store.js`, `server.js`
- Test: `test/api.test.js`

**Interfaces — Produces:**
- `runScan({ input, mode, client, authorization }, onProgress) -> Promise<ScanResult>`; `ScanResult = { id, target, mode, client, authorization, status, startedAt, finishedAt, score, grade, counts, findings, info, error? }`.
- `createStore(dir) -> { saveScan, getScan, listScans, deleteScan, getSettings, saveSettings }`.
- API: `POST /api/scans` (202 `{id}`; 400 se modo ativo sem autorização ou URL inválida), `GET /api/scans`, `GET /api/scans/:id`, `DELETE /api/scans/:id`, `GET/PUT /api/settings`. `createApp({ dataDir })` exportado para testes. Basic auth se `PANEL_PASSWORD`.

- [ ] Testes: POST ativo sem autorização → 400; POST passivo em servidor local → status termina `done` com nota; site inexistente → `done` com achado de erro (não 500).
- [ ] Implementar, `npm test`, commit.

### Task 5: Front-end e relatório

**Files:**
- Create: `public/index.html`, `public/style.css`, `public/app.js`, `public/report.html`, `public/report.js`
- Modify: `README.md`

- Painel: formulário (URL, cliente, modo; campos de autorização aparecem no modo ativo), progresso, resultado (nota, contagem por gravidade, achados por categoria com recomendação), histórico com filtro por domínio, configurações da marca.
- Relatório: página branca para impressão/PDF com marca, resumo executivo, achados e registro da autorização.
- [ ] Verificar com Playwright (screenshot do painel e do relatório após análise em servidor local), commit, push.
