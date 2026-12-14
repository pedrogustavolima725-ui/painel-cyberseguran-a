'use strict';
const fs = require('node:fs');
const path = require('node:path');

const ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const SETTINGS_FIELDS = ['consultantName', 'company', 'email', 'phone', 'website'];

function writeJson(file, data) {
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2));
  fs.renameSync(tmp, file);
}

function summary(scan) {
  const { findings, info, ...rest } = scan;
  return rest;
}

/**
 * Persistência em arquivos JSON: data/scans/<id>.json e data/settings.json.
 */
function createStore(dir) {
  const scansDir = path.join(dir, 'scans');
  fs.mkdirSync(scansDir, { recursive: true });
  const fileFor = (id) => (ID_RE.test(id) ? path.join(scansDir, `${id}.json`) : null);

  function getScan(id) {
    const file = fileFor(id);
    if (!file || !fs.existsSync(file)) return null;
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  }

  function saveScan(scan) {
    writeJson(fileFor(scan.id), scan);
  }

  function listScans() {
    return fs
      .readdirSync(scansDir)
      .filter((f) => f.endsWith('.json'))
      .map((f) => {
        try {
          return summary(JSON.parse(fs.readFileSync(path.join(scansDir, f), 'utf8')));
        } catch {
          return null;
        }
      })
      .filter(Boolean)
      .sort((a, b) => String(b.startedAt).localeCompare(String(a.startedAt)));
  }

  function deleteScan(id) {
    const file = fileFor(id);
    if (!file || !fs.existsSync(file)) return false;
    fs.unlinkSync(file);
    return true;
  }

  /** Análises que ficaram "running" porque o painel foi encerrado no meio. */
  function markInterrupted() {
    for (const s of listScans()) {
      if (s.status === 'running') {
        const full = getScan(s.id);
        saveScan({ ...full, status: 'error', error: 'Análise interrompida (o painel foi reiniciado).' });
      }
    }
  }

  const settingsFile = path.join(dir, 'settings.json');
  function getSettings() {
    try {
      return JSON.parse(fs.readFileSync(settingsFile, 'utf8'));
    } catch {
      return Object.fromEntries(SETTINGS_FIELDS.map((k) => [k, '']));
    }
  }
  function saveSettings(input) {
    const clean = Object.fromEntries(SETTINGS_FIELDS.map((k) => [k, String(input?.[k] ?? '').trim().slice(0, 200)]));
    writeJson(settingsFile, clean);
    return clean;
  }

  return { getScan, saveScan, listScans, deleteScan, markInterrupted, getSettings, saveSettings };
}

module.exports = { createStore };
