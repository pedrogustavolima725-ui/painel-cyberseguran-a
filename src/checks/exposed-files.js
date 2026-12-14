'use strict';
const crypto = require('node:crypto');
const { finding } = require('../findings');
const { fetchUrl } = require('../http-client');
const { scanForSecrets } = require('./secrets');
const { mapLimit } = require('./content');

const looksHtml = (body) => /^\s*(?:<!doctype|<html|<head|<body)/i.test(body);
const startsWith = (buf, bytes) => buf.length >= bytes.length && bytes.every((b, i) => buf[i] === b);

// Tipos de exposição (um achado por tipo, listando os caminhos encontrados).
const GROUPS = {
  'exposed-env': {
    severity: 'critical',
    title: 'Arquivo de configuração .env exposto',
    description:
      'O arquivo .env normalmente guarda senhas de banco de dados, chaves de API e segredos da aplicação. Qualquer pessoa consegue baixá-lo.',
    recommendation:
      'Bloqueie o acesso ao arquivo imediatamente (ou mova-o para fora da pasta pública) e TROQUE todas as senhas e chaves que estavam nele.',
  },
  'exposed-git': {
    severity: 'critical',
    title: 'Repositório Git exposto',
    description:
      'A pasta .git está acessível. Com ela é possível baixar todo o código-fonte do site e o histórico, muitas vezes com senhas que já foram commitadas.',
    recommendation: 'Bloqueie o acesso a /.git no servidor web e remova a pasta do diretório público. Revise o histórico em busca de segredos.',
  },
  'exposed-svn': {
    severity: 'high',
    title: 'Repositório SVN exposto',
    description: 'A pasta .svn está acessível e permite reconstruir o código-fonte do site.',
    recommendation: 'Bloqueie o acesso a /.svn e remova-a do diretório público.',
  },
  'exposed-credentials-file': {
    severity: 'critical',
    title: 'Arquivo com credenciais exposto',
    description: 'Um arquivo que contém senhas, chaves ou tokens de acesso está disponível para download público.',
    recommendation: 'Remova o arquivo do servidor público e troque imediatamente todas as credenciais contidas nele.',
  },
  'exposed-config-backup': {
    severity: 'critical',
    title: 'Backup de arquivo de configuração exposto',
    description:
      'Cópias como wp-config.php.bak não são executadas pelo servidor e são entregues como texto, revelando a senha do banco de dados.',
    recommendation: 'Apague as cópias de backup da pasta pública e troque a senha do banco de dados.',
  },
  'exposed-backup': {
    severity: 'critical',
    title: 'Backup completo do site disponível para download',
    description: 'Arquivos compactados de backup costumam conter todo o código, configurações e, às vezes, o banco de dados.',
    recommendation: 'Remova os backups da pasta pública e guarde-os em local privado.',
  },
  'exposed-database-dump': {
    severity: 'critical',
    title: 'Cópia do banco de dados exposta',
    description:
      'Um dump SQL está acessível publicamente. Ele pode conter dados de clientes, senhas e informações pessoais — incidente que pode exigir comunicação à ANPD pela LGPD.',
    recommendation: 'Remova o arquivo imediatamente, avalie se houve acesso indevido (logs) e trate como possível vazamento de dados.',
  },
  'exposed-logs': {
    severity: 'high',
    title: 'Arquivos de log expostos',
    description: 'Logs da aplicação estão públicos e costumam revelar caminhos internos, consultas, e-mails e às vezes tokens.',
    recommendation: 'Mova os logs para fora da pasta pública ou bloqueie o acesso a eles.',
  },
  'exposed-debug': {
    severity: 'high',
    title: 'Página de diagnóstico/debug exposta',
    description:
      'Páginas como phpinfo, server-status ou painéis de debug revelam configuração interna, variáveis de ambiente e, às vezes, segredos.',
    recommendation: 'Remova essas páginas de produção ou restrinja por IP/senha. Desative o modo debug.',
  },
  'exposed-metadata': {
    severity: 'low',
    title: 'Arquivos de metadados expostos',
    description: 'Arquivos como .DS_Store revelam a estrutura de pastas e nomes de arquivos do servidor.',
    recommendation: 'Remova esses arquivos do servidor e bloqueie o acesso a arquivos ocultos (que começam com ponto).',
  },
  'exposed-infra-config': {
    severity: 'medium',
    title: 'Configuração de infraestrutura exposta',
    description: 'Arquivos como docker-compose.yml revelam serviços internos, portas e às vezes senhas.',
    recommendation: 'Retire arquivos de infraestrutura da pasta pública.',
  },
  'directory-listing': {
    severity: 'medium',
    title: 'Listagem de diretórios ativada',
    description: 'Qualquer visitante pode navegar pelas pastas e ver todos os arquivos, inclusive os que não têm link no site.',
    recommendation: 'Desative a listagem ("Options -Indexes" no Apache, "autoindex off" no Nginx).',
  },
  'database-admin': {
    severity: 'medium',
    title: 'Painel de administração do banco de dados acessível',
    description: 'O phpMyAdmin está aberto na internet e é alvo constante de ataques de força bruta e de falhas conhecidas.',
    recommendation: 'Restrinja o acesso por IP/VPN ou remova-o do servidor público.',
  },
  'wp-user-enum': {
    severity: 'medium',
    title: 'WordPress revela os nomes de usuário',
    description: 'A API do WordPress lista os logins dos usuários, entregando metade do que um atacante precisa para tentar adivinhar senhas.',
    recommendation: 'Restrinja o endpoint /wp-json/wp/v2/users a usuários autenticados (plugin de segurança ou filtro "rest_endpoints").',
  },
  'wp-xmlrpc': {
    severity: 'low',
    title: 'XML-RPC do WordPress ativo',
    description: 'O xmlrpc.php permite testar muitas senhas numa só requisição e é usado em ataques de força bruta e DDoS.',
    recommendation: 'Desative o XML-RPC se não for usado (aplicativos antigos/Jetpack).',
  },
  'admin-panel': {
    severity: 'info',
    title: 'Página de login administrativo encontrada',
    description: 'A área administrativa é acessível pela internet. Não é uma falha em si, mas é o principal alvo de ataques de senha.',
    recommendation: 'Use senhas fortes, autenticação em dois fatores, limite de tentativas e, se possível, restrição por IP.',
  },
};

const envNames = (body) => [...body.matchAll(/^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=/gm)].map((m) => m[1]);

// Caminhos sondados. validate recebe { body, buffer, headers } e diz se o conteúdo é mesmo o arquivo esperado.
const PROBES = [
  ...['/.env', '/.env.production', '/.env.local', '/.env.backup', '/.env.bak', '/api/.env'].map((path) => ({
    path,
    group: 'exposed-env',
    scanSecrets: true,
    validate: ({ body }) => !looksHtml(body) && envNames(body).length > 0,
    detail: ({ body }) => {
      const names = envNames(body);
      return `variáveis: ${names.slice(0, 12).join(', ')}${names.length > 12 ? '…' : ''} (valores ocultos)`;
    },
  })),
  { path: '/.git/HEAD', group: 'exposed-git', validate: ({ body }) => /^(?:ref: refs\/|[0-9a-f]{40}\s*$)/m.test(body) },
  { path: '/.git/config', group: 'exposed-git', scanSecrets: true, validate: ({ body }) => /^\s*\[core\]/m.test(body) },
  {
    path: '/.svn/wc.db',
    group: 'exposed-svn',
    maxBytes: 64,
    validate: ({ buffer }) => buffer.subarray(0, 15).toString('latin1') === 'SQLite format 3',
  },
  {
    path: '/.DS_Store',
    group: 'exposed-metadata',
    maxBytes: 64,
    validate: ({ buffer }) => startsWith(buffer, [0x00, 0x00, 0x00, 0x01, 0x42, 0x75, 0x64, 0x31]),
  },
  ...['/wp-config.php.bak', '/wp-config.php~', '/wp-config.php.old', '/wp-config.bak', '/config.php.bak', '/configuration.php.bak'].map(
    (path) => ({
      path,
      group: 'exposed-config-backup',
      scanSecrets: true,
      validate: ({ body }) => /DB_PASSWORD|DB_NAME|\$password\s*=|<\?php/.test(body),
    }),
  ),
  { path: '/.aws/credentials', group: 'exposed-credentials-file', scanSecrets: true, validate: ({ body }) => /aws_access_key_id/i.test(body) },
  { path: '/.npmrc', group: 'exposed-credentials-file', validate: ({ body }) => /_authToken\s*=|_auth\s*=/.test(body) },
  {
    path: '/.vscode/sftp.json',
    group: 'exposed-credentials-file',
    validate: ({ body }) => /"host"\s*:/.test(body) && /"password"|"privateKeyPath"/.test(body),
  },
  { path: '/id_rsa', group: 'exposed-credentials-file', validate: ({ body }) => /-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(body) },
  {
    path: '/.htpasswd',
    group: 'exposed-credentials-file',
    validate: ({ body }) => !looksHtml(body) && /^[\w.-]+:(?:\$apr1\$|\$2[ayb]\$|\{SHA\}|[A-Za-z0-9./]{13}\s*$)/m.test(body),
  },
  ...['/backup.zip', '/site.zip', '/www.zip', '/public_html.zip', '/backup.tar.gz', '/site.tar.gz'].map((path) => ({
    path,
    group: 'exposed-backup',
    maxBytes: 16,
    validate: ({ buffer }) => startsWith(buffer, [0x50, 0x4b, 0x03, 0x04]) || startsWith(buffer, [0x1f, 0x8b]),
  })),
  ...['/backup.sql', '/dump.sql', '/database.sql', '/db.sql', '/data.sql'].map((path) => ({
    path,
    group: 'exposed-database-dump',
    maxBytes: 16384,
    validate: ({ body }) => !looksHtml(body) && /CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump/i.test(body),
  })),
  {
    path: '/storage/logs/laravel.log',
    group: 'exposed-logs',
    maxBytes: 16384,
    validate: ({ body }) => /^\[\d{4}-\d{2}-\d{2} [\d:]+\] \w+\.(?:ERROR|INFO|DEBUG|WARNING)/m.test(body),
  },
  {
    path: '/wp-content/debug.log',
    group: 'exposed-logs',
    maxBytes: 16384,
    validate: ({ body }) => /PHP (?:Warning|Notice|Fatal error|Deprecated)/.test(body),
  },
  ...['/phpinfo.php', '/info.php', '/php_info.php'].map((path) => ({
    path,
    group: 'exposed-debug',
    validate: ({ body }) => /<title>phpinfo\(\)|PHP Version \d/i.test(body),
  })),
  { path: '/server-status', group: 'exposed-debug', validate: ({ body }) => /Apache Server Status/i.test(body) },
  { path: '/actuator/env', group: 'exposed-debug', validate: ({ body }) => /"propertySources"|"activeProfiles"/.test(body) },
  { path: '/_profiler/', group: 'exposed-debug', validate: ({ body }) => /Symfony Profiler/i.test(body) },
  { path: '/elmah.axd', group: 'exposed-debug', validate: ({ body }) => /Error Log for/i.test(body) },
  {
    path: '/docker-compose.yml',
    group: 'exposed-infra-config',
    scanSecrets: true,
    validate: ({ body }) => !looksHtml(body) && /^services:\s*$/m.test(body),
  },
  ...['/uploads/', '/backup/', '/backups/', '/files/', '/wp-content/uploads/', '/images/', '/assets/'].map((path) => ({
    path,
    group: 'directory-listing',
    validate: ({ body }) => /<title>\s*Index of \/|Directory listing for \//i.test(body),
  })),
  ...['/phpmyadmin/', '/pma/', '/phpMyAdmin/'].map((path) => ({
    path,
    group: 'database-admin',
    validate: ({ body }) => /phpMyAdmin/.test(body) && /<form|pma_/i.test(body),
  })),
  {
    path: '/wp-json/wp/v2/users',
    group: 'wp-user-enum',
    validate: ({ body }) => {
      try {
        const data = JSON.parse(body);
        return Array.isArray(data) && data.some((u) => u && typeof u.slug === 'string');
      } catch {
        return false;
      }
    },
    detail: ({ body }) => `usuários: ${JSON.parse(body).map((u) => u.slug).filter(Boolean).slice(0, 5).join(', ')}`,
  },
  { path: '/xmlrpc.php', group: 'wp-xmlrpc', validate: ({ body }) => /XML-RPC server accepts POST requests only/i.test(body) },
  ...['/wp-login.php', '/admin/', '/administrator/', '/admin/login'].map((path) => ({
    path,
    group: 'admin-panel',
    validate: ({ body }) => /type\s*=\s*["']?password/i.test(body),
  })),
];

const DEBUG_MARKERS = [
  /You're seeing this error because you have <code>DEBUG = True<\/code>/i,
  /Whoops! There was an error|Ignition|laravel\.com\/docs.*?debug/i,
  /Server Error in '\/' Application/i,
];

function normalizeBody(body, ...tokens) {
  let out = body;
  for (const t of tokens) out = out.split(t).join('');
  return out.trim();
}

function isLikeBaseline(res, path, baselines) {
  return baselines.some((b) => {
    if (!b || b.status !== res.status) return false;
    const a = normalizeBody(res.body, path);
    const c = normalizeBody(b.body, b.path);
    if (a === c) return true;
    return a.length > 0 && Math.abs(a.length - c.length) / Math.max(a.length, c.length) < 0.02 && a.slice(0, 64) === c.slice(0, 64);
  });
}

/**
 * Procura arquivos e páginas sensíveis acessíveis publicamente. Somente modo ativo (com autorização).
 * - não segue redirecionamentos (redirecionar para login = protegido)
 * - compara com a resposta de caminhos aleatórios para descartar "soft 404"
 * - baixa só o necessário para confirmar o tipo do arquivo
 */
async function checkExposedFiles(target, { concurrency = 5, timeout = 8000 } = {}) {
  const get = (path, maxBytes = 65536) =>
    fetchUrl(`${target.origin}${path}`, { timeout, maxBytes, followRedirects: false }).catch(() => null);

  const rand = crypto.randomBytes(8).toString('hex');
  const baselinePaths = [`/${rand}.txt`, `/${rand}/`];
  const baselines = (await Promise.all(baselinePaths.map((p) => get(p)))).map((r, i) => r && { ...r, path: baselinePaths[i] });

  const hits = {}; // grupo -> [{ path, detail }]
  const secretFindings = [];

  await mapLimit(PROBES, concurrency, async (probe) => {
    const res = await get(probe.path, probe.maxBytes);
    if (!res || (res.status !== 200 && res.status !== 206)) return;
    const ctx = { body: res.body, buffer: res.bodyBuffer, headers: res.headers };
    if (!probe.validate(ctx)) return;
    if (isLikeBaseline(res, probe.path, baselines)) return;
    let detail = '';
    try {
      detail = probe.detail ? probe.detail(ctx) : '';
    } catch {
      detail = '';
    }
    (hits[probe.group] ||= []).push({ path: probe.path, detail });
    if (probe.scanSecrets) secretFindings.push(...scanForSecrets(res.body, probe.path));
  });

  const out = Object.entries(hits).map(([group, list]) => {
    const meta = GROUPS[group];
    const evidence = list
      .sort((a, b) => a.path.localeCompare(b.path))
      .map((h) => (h.detail ? `${h.path} — ${h.detail}` : h.path))
      .join(' | ');
    return finding({ id: group, category: 'files', ...meta, evidence });
  });

  const debugBaseline = baselines.find((b) => b && DEBUG_MARKERS.some((re) => re.test(b.body)));
  if (debugBaseline) {
    out.push(
      finding({
        id: 'debug-mode',
        category: 'files',
        severity: 'high',
        title: 'Aplicação em modo debug',
        description:
          'As páginas de erro mostram detalhes internos (rotas, código, configuração). Isso ajuda muito um atacante e às vezes expõe variáveis de ambiente.',
        recommendation: 'Desative o modo debug em produção (DEBUG=False no Django, APP_DEBUG=false no Laravel, customErrors no ASP.NET).',
        evidence: `${debugBaseline.path} → ${debugBaseline.status}`,
      }),
    );
  }

  return [...out, ...secretFindings];
}

module.exports = { checkExposedFiles, PROBES, GROUPS };
