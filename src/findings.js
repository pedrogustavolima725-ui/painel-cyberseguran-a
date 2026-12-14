'use strict';

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

const SEVERITY_LABELS = {
  critical: 'Crítico',
  high: 'Alto',
  medium: 'Médio',
  low: 'Baixo',
  info: 'Informativo',
};

const CATEGORIES = {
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

/**
 * Cria um achado padronizado. Toda verificação devolve objetos neste formato.
 */
function finding({ id, category, severity, title, description, recommendation, evidence }) {
  if (!SEVERITIES.includes(severity)) {
    throw new Error(`Gravidade desconhecida: ${severity}`);
  }
  if (!CATEGORIES[category]) {
    throw new Error(`Categoria desconhecida: ${category}`);
  }
  const f = { id, category, severity, title, description, recommendation };
  if (evidence !== undefined && evidence !== null && evidence !== '') f.evidence = String(evidence);
  return f;
}

module.exports = { finding, SEVERITIES, SEVERITY_LABELS, CATEGORIES };
