'use strict';

/**
 * Persistent zero-dependency Node.js oracle for ScopeScan's eBPF verifier simulator.
 * Reads newline-delimited JSON commands on stdin and emits one JSON response per line.
 *
 * Commands:
 *   {"cmd": "missions"}
 *   {"cmd": "verify", "source": "...", "mapSize": 64}
 */

const path = require('path');
const readline = require('readline');

const enginePath = path.resolve(__dirname, '..', 'assets', 'ebpf-engine.js');
const engine = require(enginePath);

function serializeJson(obj) {
  return JSON.stringify(obj, (_key, val) => (typeof val === 'bigint' ? val.toString() : val));
}

function handleCommand(req) {
  if (!req || typeof req !== 'object') {
    return { ok: false, error: 'Invalid request object' };
  }
  if (req.cmd === 'missions') {
    const missions = (engine.EBPF_MISSIONS || []).map((m) => ({
      id: m.id,
      code: m.code,
      title: m.title,
      starterCode: m.starterCode,
      solutionCode: m.solutionCode,
      mapSize: m.mapSize || 64,
    }));
    return { ok: true, missions };
  }
  if (req.cmd === 'verify') {
    const source = typeof req.source === 'string' ? req.source : '';
    const mapSize = Number.isInteger(req.mapSize) && req.mapSize > 0 ? req.mapSize : 64;
    const res = engine.verifyProgram(source, { mapSize });
    const steps = Array.isArray(res.steps) ? res.steps : [];
    const lastStep = steps.length > 0 ? steps[steps.length - 1] : null;
    const finalRegs = lastStep && Array.isArray(lastStep.regsAfter) ? lastStep.regsAfter : [];
    return {
      ok: Boolean(res.ok),
      phase: res.phase || '',
      error: res.error || '',
      errorLine: res.errorLine || 0,
      errorPc: typeof res.errorPc === 'number' ? res.errorPc : -1,
      exploredInsns: res.exploredInsns || 0,
      branchStates: res.branchStates || 0,
      stepCount: steps.length,
      finalRegs,
    };
  }
  return { ok: false, error: `Unknown cmd: ${String(req.cmd)}` };
}

const rl = readline.createInterface({
  input: process.stdin,
  crlfDelay: Infinity,
  terminal: false,
});

rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let resp;
  try {
    const req = JSON.parse(trimmed);
    resp = handleCommand(req);
  } catch (err) {
    resp = { ok: false, error: err && err.message ? err.message : String(err) };
  }
  process.stdout.write(`${serializeJson(resp)}\n`);
});
