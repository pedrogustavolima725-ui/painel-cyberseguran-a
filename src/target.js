'use strict';
const dns = require('node:dns').promises;
const net = require('node:net');

/**
 * Converte o que o usuário digitou na origem do site a analisar.
 * Aceita "exemplo.com", "https://exemplo.com/pagina" etc.
 */
function normalizeTarget(input) {
  const raw = String(input ?? '').trim();
  if (!raw || /\s/.test(raw)) throw new Error('URL inválida');
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`;
  let u;
  try {
    u = new URL(withScheme);
  } catch {
    throw new Error('URL inválida');
  }
  if (!['http:', 'https:'].includes(u.protocol) || !u.hostname) throw new Error('URL inválida');
  const port = u.port ? Number(u.port) : u.protocol === 'https:' ? 443 : 80;
  return {
    url: `${u.origin}/`,
    origin: u.origin,
    hostname: u.hostname.replace(/^\[|\]$/g, ''),
    port,
    protocol: u.protocol,
  };
}

function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return (
      a === 10 ||
      a === 127 ||
      a === 0 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127)
    );
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    if (lower === '::1' || lower === '::') return true;
    if (lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80')) return true;
    const mapped = lower.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped) return isPrivateIp(mapped[1]);
  }
  return false;
}

/**
 * Recusa alvos que apontam para a rede interna (localhost, 10.x, 192.168.x...),
 * para o painel não ser usado contra a própria rede onde está hospedado.
 * ALLOW_PRIVATE_TARGETS=true desliga a proteção (ex.: testar um servidor de homologação).
 */
async function assertPublicTarget(hostname) {
  if (process.env.ALLOW_PRIVATE_TARGETS === 'true') return;
  let addresses;
  if (net.isIP(hostname)) {
    addresses = [hostname];
  } else {
    try {
      addresses = (await dns.lookup(hostname, { all: true })).map((a) => a.address);
    } catch {
      return; // domínio que não resolve: a análise vai registrar o erro de conexão
    }
  }
  if (addresses.some(isPrivateIp)) {
    throw new Error('Alvo aponta para rede privada/interna. Defina ALLOW_PRIVATE_TARGETS=true para permitir.');
  }
}

module.exports = { normalizeTarget, assertPublicTarget, isPrivateIp };
