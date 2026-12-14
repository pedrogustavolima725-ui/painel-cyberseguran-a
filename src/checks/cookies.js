'use strict';
const { finding } = require('../findings');

const SESSION_LIKE = /sess|sid|token|auth|jwt|login|remember/i;

function parseCookie(line) {
  const parts = line.split(';').map((p) => p.trim());
  const name = (parts[0] || '').split('=')[0];
  const attrs = parts.slice(1).map((p) => p.toLowerCase());
  return {
    name,
    secure: attrs.includes('secure'),
    httpOnly: attrs.includes('httponly'),
    sameSite: attrs.some((a) => a.startsWith('samesite=')),
  };
}

/**
 * Verifica as proteções dos cookies definidos pela página inicial.
 * Agrupa por tipo de problema: um achado por flag faltante, listando os cookies.
 */
function analyzeCookies(setCookies, { isHttps }) {
  const cookies = setCookies.map(parseCookie).filter((c) => c.name);
  const out = [];

  const noSecure = isHttps ? cookies.filter((c) => !c.secure) : [];
  const noHttpOnly = cookies.filter((c) => !c.httpOnly);
  const noSameSite = cookies.filter((c) => !c.sameSite);
  const names = (list) => list.map((c) => c.name).join(', ');

  if (noSecure.length) {
    out.push(
      finding({
        id: 'cookie-no-secure',
        category: 'cookies',
        severity: 'medium',
        title: 'Cookies sem a flag Secure',
        description: 'Esses cookies podem ser enviados por conexão sem criptografia e interceptados.',
        recommendation: 'Adicione o atributo "Secure" a todos os cookies.',
        evidence: names(noSecure),
      }),
    );
  }
  if (noHttpOnly.length) {
    const sensitive = noHttpOnly.some((c) => SESSION_LIKE.test(c.name));
    out.push(
      finding({
        id: 'cookie-no-httponly',
        category: 'cookies',
        severity: sensitive ? 'medium' : 'low',
        title: 'Cookies sem a flag HttpOnly',
        description: sensitive
          ? 'Cookies que parecem de sessão podem ser lidos por JavaScript; um XSS permitiria sequestrar a conta do usuário.'
          : 'Esses cookies podem ser lidos por JavaScript, o que facilita o roubo em caso de XSS.',
        recommendation: 'Adicione "HttpOnly" a todo cookie que não precisa ser lido pelo JavaScript (principalmente os de sessão).',
        evidence: names(noHttpOnly),
      }),
    );
  }
  if (noSameSite.length) {
    out.push(
      finding({
        id: 'cookie-no-samesite',
        category: 'cookies',
        severity: 'low',
        title: 'Cookies sem o atributo SameSite',
        description: 'Sem SameSite, o cookie é enviado em requisições vindas de outros sites, facilitando ataques CSRF.',
        recommendation: 'Defina "SameSite=Lax" (ou Strict) nos cookies.',
        evidence: names(noSameSite),
      }),
    );
  }
  return out;
}

module.exports = { analyzeCookies };
