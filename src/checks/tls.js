'use strict';
const tls = require('node:tls');
const net = require('node:net');
const { finding } = require('../findings');

const DAY_MS = 86400000;

function handshake(target, extra, timeout) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: target.hostname,
      port: target.port,
      servername: net.isIP(target.hostname) ? undefined : target.hostname,
      rejectUnauthorized: false,
      ...extra,
    });
    socket.setTimeout(timeout, () => socket.destroy(new Error('Tempo esgotado na conexão TLS')));
    socket.once('secureConnect', () => {
      const result = {
        cert: socket.getPeerCertificate(),
        protocol: socket.getProtocol(),
        authorizationError: socket.authorizationError,
      };
      socket.end();
      resolve(result);
    });
    socket.once('error', reject);
  });
}

const CERT_ERRORS = {
  CERT_HAS_EXPIRED: {
    id: 'cert-expired',
    severity: 'critical',
    title: 'Certificado SSL vencido',
    description: 'O certificado expirou. Navegadores mostram alerta de "site não seguro" e visitantes deixam o site.',
    recommendation: 'Renove o certificado e ative a renovação automática (ex.: certbot / Let\'s Encrypt).',
  },
  DEPTH_ZERO_SELF_SIGNED_CERT: {
    id: 'cert-self-signed',
    severity: 'critical',
    title: 'Certificado autoassinado',
    description: 'O certificado não foi emitido por uma autoridade confiável; navegadores alertam o visitante e a conexão pode ser interceptada.',
    recommendation: 'Use um certificado de uma autoridade reconhecida (Let\'s Encrypt é gratuito).',
  },
  UNABLE_TO_VERIFY_LEAF_SIGNATURE: {
    id: 'cert-chain-incomplete',
    severity: 'high',
    title: 'Cadeia do certificado incompleta',
    description: 'O servidor não envia os certificados intermediários. Alguns navegadores e celulares vão recusar a conexão.',
    recommendation: 'Configure o servidor para enviar a cadeia completa (arquivo "fullchain").',
  },
};
CERT_ERRORS.SELF_SIGNED_CERT_IN_CHAIN = CERT_ERRORS.DEPTH_ZERO_SELF_SIGNED_CERT;
CERT_ERRORS.UNABLE_TO_GET_ISSUER_CERT_LOCALLY = CERT_ERRORS.UNABLE_TO_VERIFY_LEAF_SIGNATURE;

function nameOf(entity) {
  if (!entity) return '';
  return entity.O || entity.CN || '';
}

/**
 * Avalia o certificado e as versões de TLS do site.
 * Devolve { findings, info } — info resume o certificado para exibição.
 */
async function checkTls(target, { timeout = 8000 } = {}) {
  if (target.protocol !== 'https:') return { findings: [], info: null };
  const findings = [];
  let main;
  try {
    main = await handshake(target, {}, timeout);
  } catch (err) {
    findings.push(
      finding({
        id: 'tls-unavailable',
        category: 'tls',
        severity: 'high',
        title: 'Não foi possível estabelecer conexão HTTPS',
        description: 'O servidor não respondeu corretamente ao HTTPS. Visitantes podem ver erro de conexão ou navegar sem criptografia.',
        recommendation: 'Verifique se o HTTPS está configurado na porta correta e com certificado válido.',
        evidence: err.message,
      }),
    );
    return { findings, info: null };
  }

  const { cert, protocol, authorizationError } = main;
  const code = authorizationError ? String(authorizationError.code || authorizationError) : null;
  if (code) {
    const known = CERT_ERRORS[code];
    findings.push(
      finding({
        category: 'tls',
        ...(known || {
          id: 'cert-invalid',
          severity: 'high',
          title: 'Certificado SSL inválido',
          description: 'O navegador não consegue validar o certificado do site e vai exibir alerta de segurança.',
          recommendation: 'Reemita o certificado por uma autoridade reconhecida e confira a configuração do servidor.',
        }),
        evidence: code,
      }),
    );
  }

  if (cert && cert.raw) {
    const identityError = tls.checkServerIdentity(target.hostname, cert);
    if (identityError) {
      findings.push(
        finding({
          id: 'cert-name-mismatch',
          category: 'tls',
          severity: 'critical',
          title: 'Certificado não corresponde ao endereço do site',
          description: 'O certificado foi emitido para outro nome. O navegador exibe alerta de segurança.',
          recommendation: 'Emita um certificado que inclua este domínio (e o "www", se usado).',
          evidence: `Emitido para: ${cert.subjectaltname || (cert.subject && cert.subject.CN) || '?'}`,
        }),
      );
    }
  }

  const validTo = cert && cert.valid_to ? new Date(cert.valid_to) : null;
  const daysLeft = validTo ? Math.floor((validTo.getTime() - Date.now()) / DAY_MS) : null;
  if (daysLeft !== null) {
    if (daysLeft < 0 && !findings.some((f) => f.id === 'cert-expired')) {
      findings.push(finding({ category: 'tls', ...CERT_ERRORS.CERT_HAS_EXPIRED, evidence: `Venceu em ${cert.valid_to}` }));
    } else if (daysLeft >= 0 && daysLeft < 30) {
      findings.push(
        finding({
          id: 'cert-expiring',
          category: 'tls',
          severity: daysLeft < 15 ? 'high' : 'medium',
          title: `Certificado vence em ${daysLeft} dia(s)`,
          description: 'Se não for renovado a tempo, o site passa a exibir alerta de "não seguro".',
          recommendation: 'Renove agora e configure renovação automática.',
          evidence: `Válido até ${cert.valid_to}`,
        }),
      );
    }
  }

  if (protocol === 'TLSv1' || protocol === 'TLSv1.1') {
    findings.push(
      finding({
        id: 'tls-old-protocol',
        category: 'tls',
        severity: 'high',
        title: `Servidor negocia protocolo obsoleto (${protocol})`,
        description: 'TLS 1.0/1.1 têm falhas conhecidas e foram abandonados pelos navegadores.',
        recommendation: 'Habilite apenas TLS 1.2 e 1.3.',
      }),
    );
  } else {
    try {
      const legacy = await handshake(
        target,
        { minVersion: 'TLSv1', maxVersion: 'TLSv1.1', ciphers: 'DEFAULT:@SECLEVEL=0' },
        timeout,
      );
      findings.push(
        finding({
          id: 'tls-legacy-enabled',
          category: 'tls',
          severity: 'medium',
          title: 'Servidor ainda aceita TLS 1.0/1.1',
          description: 'Versões antigas do TLS têm falhas conhecidas (BEAST, POODLE) e não deveriam mais ser aceitas.',
          recommendation: 'Desative TLS 1.0 e 1.1 na configuração do servidor; mantenha só TLS 1.2 e 1.3.',
          evidence: `Aceitou ${legacy.protocol}`,
        }),
      );
    } catch {
      /* recusou TLS antigo: correto */
    }
  }

  const info = {
    protocol,
    issuer: nameOf(cert && cert.issuer),
    subject: (cert && cert.subject && cert.subject.CN) || '',
    altNames: (cert && cert.subjectaltname) || '',
    validTo: cert && cert.valid_to,
    daysLeft,
  };
  return { findings, info };
}

module.exports = { checkTls };
