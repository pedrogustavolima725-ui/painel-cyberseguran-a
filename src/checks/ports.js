'use strict';
const net = require('node:net');
const { finding } = require('../findings');
const { mapLimit } = require('./content');

// Portas que não deveriam estar abertas para a internet (80/443 são esperadas e ficam de fora).
const DEFAULT_PORTS = [
  { port: 21, service: 'FTP', severity: 'medium', why: 'FTP envia usuário e senha sem criptografia.' },
  { port: 22, service: 'SSH', severity: 'info', why: 'Acesso remoto ao servidor; alvo frequente de força bruta.' },
  { port: 23, service: 'Telnet', severity: 'high', why: 'Telnet é acesso remoto sem nenhuma criptografia.' },
  { port: 25, service: 'SMTP', severity: 'info', why: 'Servidor de e-mail; confirme que não aceita relay aberto.' },
  { port: 110, service: 'POP3', severity: 'low', why: 'Protocolo de e-mail que pode trafegar senhas sem criptografia.' },
  { port: 143, service: 'IMAP', severity: 'low', why: 'Protocolo de e-mail que pode trafegar senhas sem criptografia.' },
  { port: 445, service: 'SMB (compartilhamento Windows)', severity: 'critical', why: 'SMB exposto é porta de entrada clássica de ransomware (ex.: WannaCry).' },
  { port: 1433, service: 'Microsoft SQL Server', severity: 'high', why: 'Banco de dados acessível direto da internet.' },
  { port: 1521, service: 'Oracle Database', severity: 'high', why: 'Banco de dados acessível direto da internet.' },
  { port: 2375, service: 'Docker API sem TLS', severity: 'critical', why: 'Permite controlar os containers do servidor sem senha.' },
  { port: 3306, service: 'MySQL', severity: 'high', why: 'Banco de dados acessível direto da internet.' },
  { port: 3389, service: 'RDP (Área de Trabalho Remota)', severity: 'high', why: 'RDP exposto é um dos principais vetores de ransomware.' },
  { port: 5432, service: 'PostgreSQL', severity: 'high', why: 'Banco de dados acessível direto da internet.' },
  { port: 5900, service: 'VNC', severity: 'high', why: 'Controle remoto de tela, muitas vezes com senha fraca.' },
  { port: 5984, service: 'CouchDB', severity: 'high', why: 'Banco de dados acessível direto da internet.' },
  { port: 6379, service: 'Redis', severity: 'critical', why: 'Redis costuma não ter senha e permite tomar o servidor.' },
  { port: 8080, service: 'HTTP alternativo', severity: 'info', why: 'Serviço web adicional; pode ser painel ou ambiente de testes esquecido.' },
  { port: 8443, service: 'HTTPS alternativo', severity: 'info', why: 'Serviço web adicional; pode ser painel administrativo.' },
  { port: 9200, service: 'Elasticsearch', severity: 'critical', why: 'Elasticsearch exposto é causa frequente de vazamento de bases inteiras.' },
  { port: 11211, service: 'Memcached', severity: 'high', why: 'Pode vazar dados em cache e ser usado em ataques DDoS.' },
  { port: 27017, service: 'MongoDB', severity: 'critical', why: 'MongoDB exposto é causa frequente de vazamento e sequestro de dados.' },
];

function isOpen(host, port, timeout) {
  return new Promise((resolve) => {
    const socket = net.connect({ host, port });
    const done = (open) => {
      socket.destroy();
      resolve(open);
    };
    socket.setTimeout(timeout, () => done(false));
    socket.once('connect', () => done(true));
    socket.once('error', () => done(false));
  });
}

/**
 * Testa se portas de serviços sensíveis aceitam conexão (apenas abre e fecha a conexão TCP).
 * Somente modo ativo (com autorização).
 */
async function checkPorts(hostname, { ports = DEFAULT_PORTS, timeout = 2500, concurrency = 5 } = {}) {
  const results = await mapLimit(ports, concurrency, async (p) => ((await isOpen(hostname, p.port, timeout)) ? p : null));
  return results.filter(Boolean).map((p) =>
    finding({
      id: `port-${p.port}`,
      category: 'ports',
      severity: p.severity,
      title: `Porta ${p.port} aberta — ${p.service}`,
      description: `${p.why || 'Serviço acessível pela internet.'}`,
      recommendation:
        p.severity === 'info'
          ? 'Confirme se o serviço precisa estar público; se sim, mantenha-o atualizado e com autenticação forte.'
          : 'Feche a porta no firewall ou restrinja o acesso a IPs/VPN da empresa. Serviços internos não devem ficar expostos à internet.',
      evidence: `${hostname}:${p.port}`,
    }),
  );
}

module.exports = { checkPorts, DEFAULT_PORTS };
