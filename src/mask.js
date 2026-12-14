'use strict';

const DOTS = '••••••••';

/**
 * Mascara um segredo para exibição: mantém 4 caracteres no início e 4 no fim.
 * Valores com 8 caracteres ou menos ficam totalmente ocultos.
 */
function maskSecret(value) {
  const s = String(value ?? '');
  if (s.length <= 8) return DOTS;
  return `${s.slice(0, 4)}${DOTS}${s.slice(-4)}`;
}

module.exports = { maskSecret };
