'use strict';

const WEIGHTS = { critical: 25, high: 15, medium: 7, low: 3, info: 0 };
const CRITICAL_CAP = 49;

function gradeFor(score) {
  if (score >= 90) return 'A';
  if (score >= 75) return 'B';
  if (score >= 60) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

/**
 * Nota de 0 a 100: começa em 100 e desconta pelo peso de cada achado.
 * Havendo algum achado crítico, a nota fica limitada a 49.
 */
function computeScore(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  let score = 100;
  for (const f of findings) {
    counts[f.severity] += 1;
    score -= WEIGHTS[f.severity];
  }
  if (counts.critical > 0) score = Math.min(score, CRITICAL_CAP);
  score = Math.max(0, score);
  return { score, grade: gradeFor(score), counts };
}

module.exports = { computeScore, gradeFor, WEIGHTS };
