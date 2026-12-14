'use strict';
const { finding } = require('../findings');
const { maskSecret } = require('../mask');

// Cada padrão identifica um tipo de credencial. "group" indica qual grupo da regex é o segredo.
const PATTERNS = [
  {
    id: 'secret-private-key',
    name: 'Chave privada',
    severity: 'critical',
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g,
  },
  { id: 'secret-aws-key', name: 'Chave de acesso AWS', severity: 'high', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  {
    id: 'secret-aws-secret',
    name: 'Chave secreta AWS',
    severity: 'critical',
    regex: /aws_?secret_?access_?key["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})\b/gi,
    group: 1,
  },
  { id: 'secret-stripe-live', name: 'Chave secreta Stripe (produção)', severity: 'critical', regex: /\b[sr]k_live_[0-9a-zA-Z]{20,}\b/g },
  {
    id: 'secret-github-token',
    name: 'Token do GitHub',
    severity: 'critical',
    regex: /\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})\b/g,
  },
  { id: 'secret-slack-token', name: 'Token do Slack', severity: 'critical', regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g },
  {
    id: 'secret-slack-webhook',
    name: 'Webhook do Slack',
    severity: 'high',
    regex: /https:\/\/hooks\.slack\.com\/services\/T[A-Za-z0-9]+\/B[A-Za-z0-9]+\/[A-Za-z0-9]+/g,
  },
  {
    id: 'secret-sendgrid',
    name: 'Chave SendGrid',
    severity: 'critical',
    regex: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g,
  },
  { id: 'secret-openai', name: 'Chave da OpenAI', severity: 'critical', regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}\b/g },
  { id: 'secret-anthropic', name: 'Chave da Anthropic', severity: 'critical', regex: /\bsk-ant-[A-Za-z0-9_-]{40,}\b/g },
  { id: 'secret-mailgun', name: 'Chave Mailgun', severity: 'high', regex: /\bkey-[0-9a-f]{32}\b/g },
  { id: 'secret-twilio', name: 'Chave Twilio', severity: 'high', regex: /\bSK[0-9a-f]{32}\b/g },
  {
    id: 'secret-google-api-key',
    name: 'Chave de API do Google',
    severity: 'medium',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    note: 'Chaves do Google (Maps/Firebase) costumam ser públicas, mas precisam estar restritas por domínio no Google Cloud para não serem usadas por terceiros às custas da empresa.',
  },
  {
    id: 'secret-connection-string',
    name: 'String de conexão com banco de dados (com senha)',
    severity: 'critical',
    regex: /\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mariadb|redis|rediss|amqps?|mssql):\/\/[^\s:@/'"]+:[^\s@/'"]+@[^\s'"<>]+/g,
  },
  {
    id: 'secret-jwt',
    name: 'Token JWT',
    severity: 'medium',
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    note: 'Alguns serviços (ex.: chave "anon" do Supabase) usam JWT público de propósito; confirme se este token dá acesso a algo privado.',
  },
  {
    id: 'secret-hardcoded-password',
    name: 'Senha/chave escrita no código',
    severity: 'medium',
    regex: /\b(?:password|passwd|senha|pwd|secret|client_?secret|api_?key|apikey|access_?token|auth_?token)["']?\s*[:=]\s*["']([^"'\s]{8,})["']/gi,
    group: 1,
    filter: (value) =>
      !/^[a-z]+$/i.test(value) && // palavra comum (ex.: "password", "hidden")
      !/your|example|exemplo|xxx|\*\*\*|change|placeholder|digite|insira|<|>|\{|\}|\$|process\.env|undefined|null/i.test(value),
  },
];

/**
 * Procura credenciais conhecidas em um texto (HTML, JS, arquivo exposto).
 * Devolve achados com a evidência já mascarada; o valor completo nunca sai daqui.
 */
function scanForSecrets(text, source) {
  const out = [];
  const seen = new Set();
  for (const p of PATTERNS) {
    p.regex.lastIndex = 0;
    let m;
    while ((m = p.regex.exec(String(text))) !== null) {
      const value = p.group ? m[p.group] : m[0];
      if (p.filter && !p.filter(value)) continue;
      const key = `${p.id}:${value}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const shown = p.id === 'secret-private-key' ? value : maskSecret(value);
      out.push(
        finding({
          id: p.id,
          category: 'secrets',
          severity: p.severity,
          title: `${p.name} exposta publicamente`,
          description:
            `Encontramos o que parece ser uma credencial (${p.name.toLowerCase()}) em um arquivo que qualquer visitante pode baixar.` +
            (p.note ? ` ${p.note}` : ' Quem obtiver esse valor pode acessar o serviço em nome da empresa.'),
          recommendation:
            'Revogue e gere uma nova credencial imediatamente, remova-a do código público e guarde segredos apenas no servidor (variáveis de ambiente / cofre de segredos).',
          evidence: `${source}: ${shown}`,
        }),
      );
    }
  }
  return out;
}

module.exports = { scanForSecrets, PATTERNS };
