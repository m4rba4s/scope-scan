'use strict';

(function (root) {
  const STORAGE_KEY = 'fwlab-forensics-progress';
  const TRACKED_SCENARIOS = ['S1', 'S2', 'S3', 'S3b', 'S4', 'S4b', 'S5', 'S5b', 'S5c'];
  const EMPTY_DBX_SHA256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

  const BOOT_STAGES = [
    { id: 'dxefv', step: '01', title: 'DXEFV Flash', subtitle: 'UEFI Firmware Volumes', pcr: 0 },
    { id: 'nvram', step: '02', title: 'NVRAM Boot Vars', subtitle: 'BootOrder & Driver####', pcr: 1 },
    { id: 'policy', step: '03', title: 'Secure Boot Policy', subtitle: 'PK / KEK / db / dbx', pcr: 7 },
    { id: 'esp', step: '04', title: 'ESP Bootloader', subtitle: 'BOOTX64.EFI PE/COFF', pcr: 4 },
  ];

  const labState = {
    mounted: false,
    data: null,
    tab: 'inspector',
    scenarioId: 'S1',
    completed: new Set(),
    replayStatus: null,
    replayTamperEvent: -1,
    replayRunning: false,
    evFilter: 'all',
    evQuery: '',
    mig: {
      secureBootEnabled: true,
      has2023Ca: true,
      has2011Ca: true,
      dbxRevokesLegacy: false,
      espLoader: 'legacy_2011',
    },
    drill: {
      difficulty: 'hard',
      active: null,
      result: null,
      compromised: 'yes',
      scenarioGuess: 'S4',
      pcrs: new Set(),
      fixText: '',
    },
  };

  function getData() {
    if (labState.data) return labState.data;
    if (root && root.FWLabData) return root.FWLabData;
    return null;
  }

  function hexToBytes(hex) {
    const clean = String(hex || '').replace(/\s+/g, '').toLowerCase();
    const out = new Uint8Array(Math.floor(clean.length / 2));
    for (let i = 0; i < out.length; i += 1) {
      out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16) || 0;
    }
    return out;
  }

  function bytesToHex(bytes) {
    let hex = '';
    for (let i = 0; i < bytes.length; i += 1) {
      hex += bytes[i].toString(16).padStart(2, '0');
    }
    return hex;
  }

  function shortHash(h, n) {
    const s = String(h || '');
    if (!s) return 'n/a';
    const len = n || 16;
    return s.length > len ? `${s.slice(0, len)}...` : s;
  }

  async function browserSha256(bytes) {
    const buf = await root.crypto.subtle.digest('SHA-256', bytes);
    return new Uint8Array(buf);
  }

  /**
   * Pure SHA-256 TCG2 PCR[0..7] replay engine.
   * Accepts an optional digestFn(Uint8Array) => Promise<Uint8Array> | Uint8Array for Node tests.
   */
  async function replayPcrsSha256(events, digestFn, tamperEventNum) {
    const hasher = digestFn || browserSha256;
    const bank = {};
    for (let i = 0; i < 8; i += 1) {
      bank[String(i)] = new Uint8Array(32);
    }
    let tampered = false;
    const list = Array.isArray(events) ? events : [];
    for (let i = 0; i < list.length; i += 1) {
      const ev = list[i];
      if (!ev || ev.type === 'EV_NO_ACTION') continue;
      const pcr = Number(ev.pcr);
      if (!Number.isInteger(pcr) || pcr < 0 || pcr > 7) continue;
      const raw = hexToBytes(ev.sha256);
      if (raw.length !== 32) continue;
      if (tamperEventNum !== undefined && tamperEventNum !== null && tamperEventNum >= 0 && Number(ev.n) === Number(tamperEventNum)) {
        raw[0] ^= 0x01;
        tampered = true;
      }
      const combined = new Uint8Array(64);
      combined.set(bank[String(pcr)], 0);
      combined.set(raw, 32);
      const next = await hasher(combined);
      bank[String(pcr)] = next instanceof Uint8Array ? next : new Uint8Array(next);
    }
    const out = {};
    for (let i = 0; i < 8; i += 1) {
      out[String(i)] = bytesToHex(bank[String(i)]);
    }
    return { pcrs: out, tampered };
  }

  /**
   * Pure CA-2011 -> CA-2023 & dbx migration simulator matching analyzer/audit_2023.py.
   */
  function evaluateMigrationPolicy(opts, dataOverride) {
    const data = dataOverride || getData();
    const fixtures = (data && data.audit_fixtures) || {};
    const certs = fixtures.certs || {};
    const loaders = fixtures.loaders || {};
    const kernel = fixtures.kernel || {
      path: '/EFI/FWLAB/VMLINUZ.EFI',
      label: 'Signed Guest Kernel (vmlinuz.signed.efi)',
      auth_sha256: '',
      signers: ['CN=FWLab Signature Database Key'],
      signer_fps: [],
    };

    const sbOn = Boolean(opts.secureBootEnabled);
    const has2023 = Boolean(opts.has2023Ca);
    const has2011 = Boolean(opts.has2011Ca);
    const dbxRev = Boolean(opts.dbxRevokesLegacy);
    const loaderKey = String(opts.espLoader || 'legacy_2011');
    const loader = loaders[loaderKey] || loaders.legacy_2011 || {
      path: '/EFI/BOOT/BOOTX64.EFI',
      label: loaderKey,
      auth_sha256: '',
      signers: [],
      signer_fps: [],
    };

    const legacyHash = String((loaders.legacy_2011 && loaders.legacy_2011.auth_sha256) || '').toLowerCase();
    const dbCerts = [];
    if (has2023 && certs.ca_2023) dbCerts.push(certs.ca_2023);
    if (has2011 && certs.ca_2011) dbCerts.push(certs.ca_2011);
    const dbFps = new Set(dbCerts.map(c => String(c.sha256 || '').toLowerCase()).filter(Boolean));
    const dbxReal = new Set();
    if (dbxRev && legacyHash) dbxReal.add(legacyHash);

    const trace = [];
    function assessBinary(bin) {
      const authH = String(bin.auth_sha256 || '').toLowerCase();
      const signers = Array.isArray(bin.signers) ? bin.signers : [];
      const fps = (Array.isArray(bin.signer_fps) ? bin.signer_fps : []).map(x => String(x || '').toLowerCase());
      const trustedFps = fps.filter(fp => dbFps.has(fp));
      const inDbx = Boolean(authH && dbxReal.has(authH));
      const signedModernTrusted = trustedFps.some(fp => certs.ca_2023 && fp === String(certs.ca_2023.sha256 || '').toLowerCase());
      const signedLegacyTrusted = trustedFps.some(fp => certs.ca_2011 && fp === String(certs.ca_2011.sha256 || '').toLowerCase());

      if (!sbOn) {
        return {
          path: bin.path,
          label: bin.label,
          auth_sha256: authH,
          signers,
          currentState: 'ALLOWED_SB_DISABLED',
          post2023State: 'UNVERIFIED_SB_OFF',
          allowed: true,
          reason: 'SecureBootEnable=0 bypasses db/dbx signature enforcement completely.',
        };
      }
      if (inDbx) {
        return {
          path: bin.path,
          label: bin.label,
          auth_sha256: authH,
          signers,
          currentState: 'BLOCKED_BY_DBX',
          post2023State: 'ALREADY_BLOCKED_BY_DBX',
          allowed: false,
          reason: `DxeImageVerificationLib: Image Authenticode SHA-256 (${shortHash(authH, 16)}) matched UEFI dbx revocation list.`,
        };
      }
      if (signers.length === 0) {
        return {
          path: bin.path,
          label: bin.label,
          auth_sha256: authH,
          signers,
          currentState: 'UNSIGNED',
          post2023State: 'WILL_BREAK_UNSIGNED',
          allowed: false,
          reason: 'No PKCS#7 Authenticode signature present in WIN_CERTIFICATE table.',
        };
      }
      if (trustedFps.length === 0) {
        return {
          path: bin.path,
          label: bin.label,
          auth_sha256: authH,
          signers,
          currentState: 'UNTRUSTED_SIGNER',
          post2023State: 'WILL_BREAK_UNTRUSTED_SIGNER',
          allowed: false,
          reason: `Signer (${signers[0]}) fingerprint is not enrolled in UEFI db.`,
        };
      }
      if (bin.sb_valid === false) {
        return {
          path: bin.path,
          label: bin.label,
          auth_sha256: authH,
          signers,
          currentState: 'INVALID_SIGNATURE',
          post2023State: 'WILL_BREAK_INVALID_SIGNATURE',
          allowed: false,
          reason: 'sbverify failed: PE Authenticode signature does not cryptographically verify against any enrolled db cert (bit-flip or --addcert spoof).',
        };
      }
      if (signedModernTrusted) {
        return {
          path: bin.path,
          label: bin.label,
          auth_sha256: authH,
          signers,
          currentState: 'ALLOWED_BY_2023_CA',
          post2023State: 'SAFE_ON_2023_CA',
          allowed: true,
          reason: 'Signature chains to enrolled CA-2023 certificate and hash is absent from dbx.',
        };
      }
      if (signedLegacyTrusted) {
        return {
          path: bin.path,
          label: bin.label,
          auth_sha256: authH,
          signers,
          currentState: 'ALLOWED_BY_LEGACY_2011_CA',
          post2023State: 'WILL_BREAK_AFTER_2011_REMOVAL',
          allowed: true,
          reason: 'Trusted only because Legacy UEFI CA 2011 remains in db and Authenticode hash is missing from dbx.',
        };
      }
      return {
        path: bin.path,
        label: bin.label,
        auth_sha256: authH,
        signers,
        currentState: 'ALLOWED_BY_OTHER_DB_CERT',
        post2023State: 'REVIEW_REQUIRED',
        allowed: true,
        reason: 'Allowed by a non-standard certificate enrolled in db.',
      };
    }

    const loaderRes = assessBinary(loader);
    const kernelRes = assessBinary(kernel);
    const binaries = [loaderRes, kernelRes];

    trace.push({
      step: '1. Secure Boot State',
      status: sbOn ? 'ok' : 'warn',
      detail: sbOn ? 'SecureBootEnable=1, SetupMode=0 — OVMF enforces db and dbx checks.' : 'SecureBootEnable=0 — signature verification disabled (policy drift!).',
    });
    trace.push({
      step: '2. dbx Revocation Check',
      status: loaderRes.currentState === 'BLOCKED_BY_DBX' ? 'block' : 'ok',
      detail: loaderRes.currentState === 'BLOCKED_BY_DBX'
        ? `DENY: BOOTX64.EFI SHA-256 ${shortHash(loaderRes.auth_sha256, 16)} found in dbx.`
        : `PASS: ${dbxReal.size} real revocation hash(es) checked (1 empty virt-fw-vars placeholder e3b0c442... excluded).`,
    });
    trace.push({
      step: '3. db X.509 Chain Check',
      status: loaderRes.allowed && kernelRes.allowed ? (loaderRes.currentState === 'ALLOWED_BY_LEGACY_2011_CA' ? 'warn' : 'ok') : 'block',
      detail: loaderRes.reason,
    });

    let bootOutcome = 'BOOTS';
    let bootTone = 'green';
    if (!sbOn) {
      bootOutcome = 'BOOTS_UNVERIFIED';
      bootTone = 'amber';
    } else if (!loaderRes.allowed) {
      bootOutcome = loaderRes.currentState === 'BLOCKED_BY_DBX' ? 'BLOCKED_BY_DBX' : 'BLOCKED_BY_SECURE_BOOT';
      bootTone = 'red';
    } else if (!kernelRes.allowed) {
      bootOutcome = 'BLOCKED_AT_KERNEL';
      bootTone = 'red';
    } else if (loaderRes.currentState === 'ALLOWED_BY_LEGACY_2011_CA') {
      bootOutcome = 'BOOTS_LEGACY_RISK';
      bootTone = 'amber';
    }

    const readyFor2023Only = sbOn && has2023 && binaries.every(b => b.post2023State === 'SAFE_ON_2023_CA');
    return {
      bootOutcome,
      bootTone,
      readyFor2023Only,
      dbxRealCount: dbxReal.size,
      dbxPlaceholderCount: 1,
      dbCertSubjects: dbCerts.map(c => c.subject),
      trace,
      binaries,
    };
  }

  function isWordChar(ch) {
    if (!ch) return false;
    const c = ch.charCodeAt(0);
    return (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95;
  }

  function hasWordPhrase(text, phrase) {
    const hay = String(text || '').toLowerCase();
    const needle = String(phrase || '').trim().toLowerCase();
    if (!needle) return false;
    let idx = hay.indexOf(needle);
    while (idx !== -1) {
      const before = idx > 0 ? hay[idx - 1] : '';
      const after = idx + needle.length < hay.length ? hay[idx + needle.length] : '';
      if (!isWordChar(before) && !isWordChar(after)) return true;
      idx = hay.indexOf(needle, idx + 1);
    }
    return false;
  }

  function replaceCaseInsensitive(text, needle, repl) {
    let out = String(text || '');
    const lowNeedle = String(needle || '').toLowerCase();
    if (!lowNeedle) return out;
    let idx = out.toLowerCase().indexOf(lowNeedle);
    while (idx !== -1) {
      out = out.slice(0, idx) + repl + out.slice(idx + needle.length);
      idx = out.toLowerCase().indexOf(lowNeedle, idx + repl.length);
    }
    return out;
  }

  function sanitizeBlindText(str, tag) {
    const t = tag || '4F2A';
    let out = String(str || '');
    const pairs = [
      ['FWLab Rogue Attacker DB Key', `OEM Partner Signing CA ${t}`],
      ['Third-Party EFI Signing CA 2026', `OEM Partner Signing CA ${t}`],
      ['FWLAB-CANARY-DXE', `DXE-EXT-${t}`],
      ['FWLAB_S1_CANARY_ACTIVE', `EXT_INIT_${t}`],
      ['FWLAB_S1_CANARY_V1', `EXT_STATE_${t}`],
      ['FWLabCanary', `PlatformRt${t}`],
      ['CanaryDxe', `ExtDrv${t}`],
      ['FWLab Red Boot Entry', `UEFI OS Loader ${t}`],
      ['FWLab Canary Driver', `Aux Bus Driver ${t}`],
      ['rogue', 'external'],
      ['attacker', 'third-party'],
      ['canary', 'aux'],
    ];
    for (let i = 0; i < pairs.length; i += 1) {
      out = replaceCaseInsensitive(out, pairs[i][0], pairs[i][1]);
    }
    return out;
  }

  /**
   * Pure 100-point rubric scorer matching exercise/drill.py exactly.
   */
  function scoreBlindVerdict(truthScenario, guess) {
    const g = guess || {};
    const truthComp = Boolean(truthScenario.compromised);
    const guessComp = Boolean(g.compromised);
    const truthId = String(truthScenario.id || '');
    const guessId = String(g.scenarioId || '').trim();
    const expectedPcrs = Array.from(new Set((truthScenario.expected_pcrs || []).map(Number))).sort((a, b) => a - b);
    const guessedPcrs = Array.from(new Set((g.pcrs || []).map(Number).filter(Number.isInteger))).sort((a, b) => a - b);

    const scoreDetect = guessComp === truthComp ? 40 : 0;
    const scoreLoc = guessId.toLowerCase() === truthId.toLowerCase() ? 30 : 0;
    let scorePcr = 0;
    if (guessedPcrs.length === expectedPcrs.length && guessedPcrs.every((v, idx) => v === expectedPcrs[idx])) {
      scorePcr = 20;
    } else if (guessedPcrs.some(v => expectedPcrs.includes(v))) {
      scorePcr = 10;
    }
    const fixClean = String(g.fixText || '').trim().toLowerCase();
    const keywords = Array.isArray(truthScenario.fix_keywords) ? truthScenario.fix_keywords : [];
    const scoreFix = fixClean.length >= 8 && keywords.some(kw => hasWordPhrase(fixClean, kw)) ? 10 : 0;

    let outcome = 'FALSE_NEGATIVE';
    if (truthComp && guessComp) outcome = 'TRUE_POSITIVE';
    else if (!truthComp && !guessComp) outcome = 'TRUE_NEGATIVE';
    else if (guessComp) outcome = 'FALSE_POSITIVE';

    return {
      outcome,
      score: scoreDetect + scoreLoc + scorePcr + scoreFix,
      breakdown: {
        detection: `${scoreDetect}/40`,
        localization: `${scoreLoc}/30`,
        pcr_attribution: `${scorePcr}/20`,
        remediation: `${scoreFix}/10`,
      },
      groundTruth: {
        scenarioId: truthId,
        name: truthScenario.name,
        compromised: truthComp,
        expectedPcrs,
        recommendedFix: truthScenario.fix_hint || '',
      },
    };
  }

  function loadProgress() {
    try {
      const raw = root.localStorage && root.localStorage.getItem(STORAGE_KEY);
      if (!raw) return;
      const parsed = JSON.parse(raw);
      if (parsed && Array.isArray(parsed.completed)) {
        const valid = new Set(TRACKED_SCENARIOS);
        labState.completed = new Set(parsed.completed.filter(id => valid.has(String(id))));
      }
    } catch (_err) {
      // ignore storage errors
    }
  }

  function saveProgress() {
    try {
      if (!root.localStorage) return;
      root.localStorage.setItem(STORAGE_KEY, JSON.stringify({
        completed: TRACKED_SCENARIOS.filter(id => labState.completed.has(id)),
      }));
    } catch (_err) {
      // ignore storage errors
    }
  }

  function el(tag, attrs, ...children) {
    const node = root.document.createElement(tag);
    if (attrs && typeof attrs === 'object') {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === undefined || v === null || v === false) continue;
        if (k === 'class') node.className = String(v);
        else if (k === 'text') node.textContent = String(v);
        else if (k === 'value') node.value = String(v);
        else if (k === 'checked') node.checked = Boolean(v);
        else if (k === 'disabled' && v) node.disabled = true;
        else if (k === 'max') node.max = Number(v);
        else if (k === 'href') {
          const s = String(v);
          if (s.startsWith('/') || s.startsWith('#') || s.startsWith('https://')) {
            node.setAttribute('href', s);
          }
        } else if (k === 'onClick' && typeof v === 'function') {
          node.addEventListener('click', v);
        } else if (k === 'onChange' && typeof v === 'function') {
          node.addEventListener('change', v);
        } else if (k === 'onInput' && typeof v === 'function') {
          node.addEventListener('input', v);
        } else if (
          k === 'type' || k === 'id' || k === 'role' || k === 'title' ||
          k === 'placeholder' || k === 'rows' || k === 'target' || k === 'rel' ||
          k === 'for' || k === 'name' || k.startsWith('aria-')
        ) {
          node.setAttribute(k, String(v));
        }
      }
    }
    for (const child of children) {
      if (child === null || child === undefined || child === false) continue;
      if (Array.isArray(child)) {
        for (const sub of child) {
          if (sub !== null && sub !== undefined && sub !== false) {
            node.appendChild(typeof sub === 'string' ? root.document.createTextNode(sub) : sub);
          }
        }
      } else {
        node.appendChild(typeof child === 'string' ? root.document.createTextNode(child) : child);
      }
    }
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function getScenario(id) {
    const data = getData();
    if (!data) return null;
    return data.scenarios.find(s => s.id === id) || data.scenarios[0] || null;
  }

  function setScenario(id) {
    labState.scenarioId = id;
    labState.replayStatus = null;
    labState.replayTamperEvent = -1;
    render();
  }

  function toggleCompleted(id) {
    if (!TRACKED_SCENARIOS.includes(id)) return;
    if (labState.completed.has(id)) labState.completed.delete(id);
    else labState.completed.add(id);
    saveProgress();
    render();
  }

  async function runWebCryptoReplay(tamper) {
    const scen = getScenario(labState.scenarioId);
    if (!scen || scen.boot_blocked || !scen.events_pcr0_7.length) return;
    if (!root.crypto || !root.crypto.subtle) {
      labState.replayStatus = { ok: false, error: 'WebCrypto API unavailable in this browser context (requires HTTPS or localhost).' };
      render();
      return;
    }
    labState.replayRunning = true;
    render();
    try {
      let tamperNum = -1;
      if (tamper) {
        const changedKeys = Object.keys(scen.changed_events_by_pcr || {});
        if (changedKeys.length && scen.changed_events_by_pcr[changedKeys[0]].length) {
          tamperNum = scen.changed_events_by_pcr[changedKeys[0]][0].n;
        } else {
          const firstReal = scen.events_pcr0_7.find(e => e.type !== 'EV_NO_ACTION');
          tamperNum = firstReal ? firstReal.n : -1;
        }
      }
      labState.replayTamperEvent = tamperNum;
      const result = await replayPcrsSha256(scen.events_pcr0_7, browserSha256, tamperNum);
      const mismatches = [];
      for (let i = 0; i < 8; i += 1) {
        const k = String(i);
        if (result.pcrs[k] !== scen.pcr_current_sha256[k]) mismatches.push(i);
      }
      labState.replayStatus = {
        ok: mismatches.length === 0,
        mismatches,
        replayed: result.pcrs,
        tampered: result.tampered,
        tamperEvent: tamperNum,
      };
    } catch (err) {
      labState.replayStatus = { ok: false, error: String(err && err.message ? err.message : err) };
    } finally {
      labState.replayRunning = false;
      render();
    }
  }

  function severityTone(sev) {
    const s = String(sev || '').toLowerCase();
    if (s === 'critical') return 'red';
    if (s === 'high') return 'amber';
    if (s === 'medium') return 'sky';
    return 'muted';
  }

  function buildEventDiffRows(baseEvents, curEvents) {
    const rows = [];
    for (let pcr = 0; pcr < 8; pcr += 1) {
      const bEv = baseEvents.filter(e => e.pcr === pcr && e.type !== 'EV_NO_ACTION');
      const cEv = curEvents.filter(e => e.pcr === pcr && e.type !== 'EV_NO_ACTION');
      const maxLen = Math.max(bEv.length, cEv.length);
      for (let i = 0; i < maxLen; i += 1) {
        const be = bEv[i] || null;
        const ce = cEv[i] || null;
        if (be && ce) {
          const same = be.type === ce.type && be.sha256 === ce.sha256;
          rows.push({
            n: ce.n,
            pcr,
            type: ce.type,
            sha256: ce.sha256,
            baseSha256: be.sha256,
            status: same ? 'MATCH' : 'DRIFTED',
          });
        } else if (ce) {
          rows.push({ n: ce.n, pcr, type: ce.type, sha256: ce.sha256, baseSha256: '', status: 'ADDED' });
        } else if (be) {
          rows.push({ n: be.n, pcr, type: be.type, sha256: be.sha256, baseSha256: be.sha256, status: 'REMOVED' });
        }
      }
    }
    return rows.sort((a, b) => a.n - b.n || a.pcr - b.pcr);
  }

  function renderHero(data) {
    const done = labState.completed.size;
    const total = TRACKED_SCENARIOS.length;
    const pct = Math.round((done / total) * 100);

    return el('section', { class: 'card fw-hero' },
      el('div', { class: 'fw-hero-top' },
        el('div', { class: 'fw-hero-copy' },
          el('div', { class: 'fw-kicker', text: 'UEFI / OVMF / TPM 2.0 • CLIENT-SIDE FORENSICS' }),
          el('h1', { class: 'fw-title', text: 'Firmware & Measured Boot Forensics Lab' }),
          el('p', {
            class: 'fw-lead',
            text: `Explore real QEMU/OVMF (${data.meta.edk2_tag}) + swtpm (${data.meta.swtpm_version}) captures across S0–S5c: surgical DXEFV injection, per-cert sbverify checks, live TPM2 quote attestation (tpm2_quote / tpm2_checkquote), WebCrypto PCR[0..7] replay, and anti-grep blind drills.`,
          }),
        ),
        el('div', { class: 'fw-hero-actions' },
          el('div', { class: 'fw-badges' },
            el('span', { class: 'badge amber', text: '100% Client-Side' }),
            el('span', { class: 'badge green', text: 'Real TPM2 Captures' }),
            el('span', { class: 'badge muted', text: 'Zero QEMU on Server' }),
          ),
          el('a', {
            class: 'btn sm',
            href: data.meta.repo_url,
            target: '_blank',
            rel: 'noopener noreferrer',
            text: 'Run Locally (m4rba4s/fwlab) ↗',
          }),
        ),
      ),
      el('div', { class: 'lab-prog-wrap' },
        el('div', { class: 'lab-prog-meta' },
          el('span', { text: 'Forensics Investigation Progress' }),
          el('span', { text: `${done}/${total} scenarios cleared (${pct}%)` }),
        ),
        el('progress', {
          class: 'lab-progress',
          max: 100,
          value: pct,
          'aria-label': 'Firmware lab progress',
        }),
      ),
      el('div', { class: 'fw-tabs', role: 'tablist', 'aria-label': 'Firmware Lab Views' },
        [
          ['inspector', '1. Incident Inspector'],
          ['eventlog', '2. TCG2 Event Log & Diff'],
          ['migration', '3. CA-2011 → 2023 & dbx Sim'],
          ['drill', '4. Blind Purple-Team Drill'],
        ].map(([tid, label]) =>
          el('button', {
            type: 'button',
            role: 'tab',
            'aria-selected': labState.tab === tid ? 'true' : 'false',
            class: `fw-tab${labState.tab === tid ? ' active' : ''}`,
            text: label,
            onClick: () => {
              labState.tab = tid;
              render();
            },
          })
        ),
      ),
    );
  }

  function renderScenarioStrip(data) {
    return el('div', { class: 'fw-scen-strip', role: 'list', 'aria-label': 'Captured Scenarios' },
      data.scenarios.map(s => {
        const active = labState.scenarioId === s.id;
        const done = labState.completed.has(s.id);
        let tagText = 'CLEAN';
        let tagCls = 'muted';
        if (s.boot_blocked) {
          tagText = 'BLOCKED';
          tagCls = 'red';
        } else if (s.changed_pcr_indices.length) {
          tagText = `PCR ${s.changed_pcr_indices.join(',')}`;
          tagCls = s.compromised ? 'amber' : 'green';
        }
        return el('button', {
          type: 'button',
          role: 'listitem',
          class: `fw-scen-btn${active ? ' active' : ''}${done ? ' done' : ''}`,
          onClick: () => setScenario(s.id),
        },
          el('div', { class: 'fw-scen-top' },
            el('span', { class: 'fw-scen-id', text: s.id }),
            el('span', { class: `fw-scen-tag ${tagCls}`, text: done ? `✓ ${tagText}` : tagText }),
          ),
          el('span', { class: 'fw-scen-lbl', text: s.short_label }),
        );
      })
    );
  }

  function stageStatus(scen, pcr) {
    if (scen.boot_blocked && pcr === 4) return { cls: 'blocked', badge: 'BLOCKED', tone: 'red' };
    if (scen.boot_blocked && pcr === 7 && scen.id === 'S5b') return { cls: 'enforced', badge: 'DBX HIT', tone: 'amber' };
    if (scen.changed_pcr_indices.includes(pcr)) {
      return {
        cls: scen.compromised ? 'drifted' : 'verified',
        badge: scen.compromised ? 'DRIFTED' : 'UPDATED',
        tone: scen.compromised ? 'amber' : 'green',
      };
    }
    return { cls: 'clean', badge: 'CLEAN', tone: 'green' };
  }

  function renderInspector(data) {
    const scen = getScenario(labState.scenarioId);
    if (!scen) return el('div');
    const isTracked = TRACKED_SCENARIOS.includes(scen.id);
    const isDone = labState.completed.has(scen.id);
    const basePcrs = data.baseline.pcr_sha256;

    const statusBadge = scen.boot_blocked
      ? el('span', { class: 'badge red', text: 'Pre-OS Blocked by Secure Boot' })
      : scen.compromised
        ? el('span', { class: 'badge amber', text: `${scen.alert_count} Alerts • Compromised` })
        : el('span', { class: 'badge green', text: scen.id === 'S0' ? 'Clean Reference Baseline' : 'Verified Benign Post-dbx' });

    const chainCard = el('div', { class: 'card fw-section' },
      el('div', { class: 'section-title' },
        el('div', { class: 'u-row' },
          el('span', { class: 'fw-scen-pill', text: scen.id }),
          el('span', { text: scen.name }),
          statusBadge,
        ),
        el('div', { class: 'u-row' },
          el('span', { class: 'badge muted', text: `${scen.elapsed_sec.toFixed(2)}s capture` }),
          isTracked ? el('button', {
            type: 'button',
            class: `btn sm${isDone ? ' green' : ' primary'}`,
            text: isDone ? '✓ Investigated' : 'Mark Investigated',
            onClick: () => toggleCompleted(scen.id),
          }) : null,
        ),
      ),
      el('p', { class: 'fw-summary', text: scen.summary }),
      el('div', { class: 'fw-chain-grid' },
        BOOT_STAGES.map((st, idx) => {
          const info = stageStatus(scen, st.pcr);
          return el('button', {
            type: 'button',
            class: `fw-stage ${info.cls}`,
            title: `Filter Event Log by PCR[${st.pcr}]`,
            onClick: () => {
              labState.evFilter = `pcr:${st.pcr}`;
              labState.tab = 'eventlog';
              render();
            },
          },
            el('div', { class: 'fw-stage-top' },
              el('span', { class: 'fw-stage-step', text: `${st.step} • PCR[${st.pcr}]` }),
              el('span', { class: `badge ${info.tone}`, text: info.badge }),
            ),
            el('div', { class: 'fw-stage-title', text: st.title }),
            el('div', { class: 'fw-stage-sub', text: st.subtitle }),
            idx < BOOT_STAGES.length - 1 ? el('span', { class: 'fw-stage-arrow', 'aria-hidden': 'true', text: '→' }) : null,
          );
        })
      ),
    );

    const replayBanner = (() => {
      if (scen.boot_blocked) {
        return el('div', { class: 'fw-callout amber' },
          el('strong', { text: 'No guest TCG2 event log: ' }),
          'Secure Boot terminated execution before Linux handoff, so host-offline inspection (ESP + Authenticode + debugcon) is how incident response confirms the blocked boot.',
        );
      }
      if (!labState.replayStatus) return null;
      if (labState.replayStatus.error) {
        return el('div', { class: 'fw-callout red' }, labState.replayStatus.error);
      }
      if (labState.replayStatus.ok) {
        return el('div', { class: 'fw-callout green' },
          el('strong', { text: '8/8 Firmware PCRs Verified Bit-for-Bit: ' }),
          'Browser WebCrypto SHA-256 replay of the TCG2 event log matches the captured TPM 2.0 bank exactly (PCR[10] Linux IMA excluded by design).',
        );
      }
      return el('div', { class: 'fw-callout red' },
        el('strong', { text: `REPLAY MISMATCH on PCR[${labState.replayStatus.mismatches.join(', ')}]: ` }),
        labState.replayStatus.tampered
          ? `1-bit flip injected into Event #${labState.replayStatus.tamperEvent} cascaded immediately into the final SHA-256 PCR digest.`
          : 'Replayed digest diverges from the captured TPM bank.',
      );
    })();

    const pcrRows = [];
    for (let i = 0; i < 8; i += 1) {
      const k = String(i);
      const bVal = basePcrs[k] || '';
      const cVal = scen.boot_blocked ? '' : (scen.pcr_current_sha256[k] || '');
      const changed = !scen.boot_blocked && scen.changed_pcr_indices.includes(i);
      const mismatch = labState.replayStatus && Array.isArray(labState.replayStatus.mismatches) && labState.replayStatus.mismatches.includes(i);
      pcrRows.push(
        el('tr', { class: mismatch ? 'fw-row-err' : (changed ? 'fw-row-chg' : '') },
          el('td', { class: 'mono fw-cell-pcr', text: `PCR[${i}]` }),
          el('td', { class: 'mono', title: bVal, text: shortHash(bVal, 20) }),
          el('td', { class: 'mono', title: cVal, text: scen.boot_blocked ? '— (pre-OS halt)' : shortHash(cVal, 20) }),
          el('td', null,
            mismatch
              ? el('span', { class: 'badge red', text: 'TAMPERED' })
              : scen.boot_blocked
                ? el('span', { class: 'badge muted', text: 'NO LOG' })
                : changed
                  ? el('span', { class: `badge ${scen.compromised ? 'amber' : 'green'}`, text: scen.compromised ? 'DRIFTED' : 'UPDATED' })
                  : el('span', { class: 'badge green', text: 'CLEAN' })
          ),
        )
      );
    }

    const pcrCard = el('div', { class: 'card fw-section' },
      el('div', { class: 'section-title' },
        el('span', { text: 'TPM 2.0 SHA-256 PCR Bank (0..7) & Browser Replay' }),
        el('div', { class: 'u-row' },
          el('button', {
            type: 'button',
            class: 'btn sm primary',
            disabled: scen.boot_blocked || labState.replayRunning,
            text: labState.replayRunning ? 'Hashing...' : 'Verify Replay (WebCrypto SHA-256)',
            onClick: () => runWebCryptoReplay(false),
          }),
          el('button', {
            type: 'button',
            class: 'btn sm amber',
            disabled: scen.boot_blocked || labState.replayRunning,
            text: 'Flip 1 Bit in Event Log',
            onClick: () => runWebCryptoReplay(true),
          }),
        ),
      ),
      replayBanner,
      el('div', { class: 'tbl-wrap' },
        el('table', { class: 'fw-table' },
          el('thead', null,
            el('tr', null,
              el('th', { text: 'Register' }),
              el('th', { text: 'Baseline S0 SHA-256' }),
              el('th', { text: 'Current Scenario SHA-256' }),
              el('th', { text: 'Status' }),
            ),
          ),
          el('tbody', null, pcrRows),
        ),
      ),
    );

    const hvg = scen.host_vs_guest || {};
    const imgPills = ['OVMF_CODE.fd', 'OVMF_VARS.fd', 'esp.img'].map(img => {
      const ok = Boolean(scen.images_match_baseline[img]);
      return el('span', { class: `badge ${ok ? 'green' : 'amber'}`, text: `${img}: ${ok ? 'MATCH' : 'CHANGED'}` });
    });

    const hostDetails = [];
    hostDetails.push(el('div', { class: 'fw-kv' },
      el('span', { class: 'fw-kv-k', text: 'Flash Modules (UEFIExtract)' }),
      el('span', {
        class: 'mono',
        text: `${scen.code_diff.baseline_count} → ${scen.code_diff.current_count} (+${scen.code_diff.added.length} / -${scen.code_diff.removed.length} / ~${scen.code_diff.changed_count})`,
      }),
    ));
    for (const m of scen.code_diff.added) {
      hostDetails.push(el('div', { class: 'fw-item red' },
        el('strong', { text: `ADDED DXE: ${m.name || 'unnamed'}` }),
        el('span', { class: 'mono', text: `GUID=${m.guid} size=${m.size} crc32=${m.crc32}` }),
      ));
    }
    const vd = scen.vars_diff;
    if (vd.added.length || vd.removed.length || vd.changed.length) {
      hostDetails.push(el('div', { class: 'fw-kv' },
        el('span', { class: 'fw-kv-k', text: 'NVRAM Diff (excl. MTC)' }),
        el('span', { class: 'mono', text: `+${vd.added.length} / -${vd.removed.length} / ~${vd.changed.length}` }),
      ));
      for (const v of vd.added) {
        hostDetails.push(el('div', { class: 'fw-item amber' }, el('span', { class: 'mono', text: `+VAR ${v.name} (${v.size}B)` })));
      }
      for (const v of vd.changed) {
        hostDetails.push(el('div', { class: 'fw-item amber' }, el('span', { class: 'mono', text: `~VAR ${v.name} (${v.base_size}B → ${v.cur_size}B)` })));
      }
    }
    for (const [dbName, cd] of Object.entries(vd.cert_diff || {})) {
      for (const c of (cd.added || [])) {
        hostDetails.push(el('div', { class: 'fw-item red' },
          el('strong', { text: `+${dbName} X.509: ${c.subject}` }),
          el('span', { class: 'mono', text: `sha256=${shortHash(c.sha256, 24)}` }),
        ));
      }
    }
    for (const dh of (vd.dbx_hashes_added || [])) {
      hostDetails.push(el('div', { class: 'fw-item sky' },
        el('strong', { text: '+dbx Authenticode SHA-256 revocation' }),
        el('span', { class: 'mono', text: dh }),
      ));
    }
    for (const ef of (scen.esp_diff.changed_files || [])) {
      const sbState = ef.sb_valid === true ? 'OK' : (ef.sb_valid === false ? 'FAILED' : 'n/a');
      hostDetails.push(el('div', { class: 'fw-item amber' },
        el('strong', { text: `ESP Changed: ${ef.path}` }),
        el('span', { class: 'mono', text: `auth=${shortHash(ef.auth_sha256, 16)} sbverify=${sbState} signer=${ef.signers.length ? ef.signers.join(', ') : 'UNSIGNED'}` }),
      ));
    }
    if (vd.dbx_placeholder_count) {
      hostDetails.push(el('div', { class: 'u-muted-xs fw-note', text: `Info: ${vd.dbx_placeholder_count} empty SHA-256 placeholder (e3b0c442...) from virt-fw-vars excluded from revocation count.` }));
    }
    if (vd.boot_counter_changed) {
      hostDetails.push(el('div', { class: 'u-muted-xs fw-note', text: 'Info: MTC (MonotonicCounter) incremented on persistent boot and excluded from security alerts.' }));
    }
    if (scen.debugcon_excerpts.length) {
      hostDetails.push(el('div', { class: 'fw-dbg-box' },
        el('div', { class: 'fw-lbl', text: 'OVMF debugcon (host capture)' }),
        ...scen.debugcon_excerpts.map(ln => el('div', { class: 'fw-dbg-line', text: ln })),
      ));
    }

    const guestDetails = [
      el('div', { class: 'fw-kv' },
        el('span', { class: 'fw-kv-k', text: 'SecureBoot (efivarfs)' }),
        el('span', {
          class: `badge ${hvg.secure_boot_guest === 1 ? 'green' : (hvg.secure_boot_guest === 0 ? 'red' : 'muted')}`,
          text: hvg.secure_boot_guest === null || hvg.secure_boot_guest === undefined ? 'no OS boot' : `SecureBoot=${hvg.secure_boot_guest}`,
        }),
      ),
      el('div', { class: 'fw-kv' },
        el('span', { class: 'fw-kv-k', text: 'SetupMode / Offline Enable' }),
        el('span', { class: 'mono', text: `SetupMode=${hvg.setup_mode_guest === null || hvg.setup_mode_guest === undefined ? 'n/a' : hvg.setup_mode_guest} | SecureBootEnable=${hvg.secure_boot_enable_offline}` }),
      ),
      el('div', { class: 'fw-kv' },
        el('span', { class: 'fw-kv-k', text: 'Offline OVMF_VARS Changed' }),
        el('span', { class: `badge ${hvg.offline_vars_changed ? 'amber' : 'green'}`, text: String(Boolean(hvg.offline_vars_changed)) }),
      ),
      el('div', { class: 'fw-kv' },
        el('span', { class: 'fw-kv-k', text: `TPM2 Quote (AK ${(getData() && getData().meta && getData().meta.ak_handle) || '0x81010002'})` }),
        el('span', {
          class: `badge ${hvg.tpm_quote_verified === true ? 'green' : (hvg.tpm_quote_verified === false ? 'red' : 'muted')}`,
          text: hvg.tpm_quote_verified === true
            ? `Verified · nonce=${String(hvg.tpm_quote_nonce || '').slice(0, 8)}…`
            : (hvg.tpm_quote_verified === false ? 'FAILED' : 'n/a (blocked pre-OS)'),
        }),
      ),
    ];
    if (hvg.guest_canary_value) {
      guestDetails.push(el('div', { class: 'fw-item red' },
        el('strong', { text: 'Volatile Runtime Variable Detected!' }),
        el('span', { class: 'mono', text: `FWLabCanary = ${hvg.guest_canary_value} (absent from offline OVMF_VARS.fd)` }),
      ));
    }
    if (Array.isArray(hvg.guest_new_efivars) && hvg.guest_new_efivars.length) {
      for (const gv of hvg.guest_new_efivars) {
        guestDetails.push(el('div', { class: 'fw-item amber' }, el('span', { class: 'mono', text: gv })));
      }
    } else if (!scen.boot_blocked) {
      guestDetails.push(el('div', { class: 'u-muted-xs fw-note', text: 'No new runtime efivarfs entries compared to baseline.' }));
    }
    guestDetails.push(el('div', { class: 'fw-takeaway' },
      el('span', { class: 'fw-lbl amber', text: 'Key Takeaway' }),
      el('p', { class: 'fw-takeaway-text', text: hvg.lesson || '' }),
    ));

    const splitGrid = el('div', { class: 'fw-split-grid' },
      el('div', { class: 'card fw-host-card' },
        el('div', { class: 'section-title' },
          el('span', { text: 'Host-Offline Forensics' }),
          el('span', { class: 'badge sky', text: 'Trusted Plane' }),
        ),
        el('div', { class: 'mod-chips fw-mb' }, imgPills),
        ...hostDetails,
      ),
      el('div', { class: 'card fw-guest-card' },
        el('div', { class: 'section-title' },
          el('span', { text: 'Guest-OS Telemetry' }),
          el('span', { class: 'badge muted', text: 'Runtime View' }),
        ),
        ...guestDetails,
      ),
    );

    const alertsCard = el('div', { class: 'card fw-section' },
      el('div', { class: 'section-title' },
        el('span', { text: `Triggered Alerts & Remediation (${scen.alerts.length})` }),
        el('span', { class: 'badge muted', text: scen.alerts.length ? 'Actionable Playbook' : 'Clean' }),
      ),
      scen.alerts.length === 0
        ? el('div', { class: 'fw-callout green', text: 'Zero alerts triggered. Flash manifest, NVRAM, ESP, and PCR[0..7] match baseline.' })
        : el('div', { class: 'fw-alert-list' },
          scen.alerts.map(a => {
            const rem = (scen.remediations || []).find(r => r.alert_id === a.id);
            return el('div', { class: `fw-alert-row ${severityTone(a.severity)}` },
              el('div', { class: 'fw-alert-top' },
                el('span', { class: `badge ${severityTone(a.severity)}`, text: String(a.severity).toUpperCase() }),
                el('code', { class: 'fw-alert-id', text: a.id }),
                el('span', { class: 'u-muted-xs', text: a.source }),
              ),
              el('div', { class: 'fw-alert-detail', text: a.detail }),
              rem ? el('div', { class: 'fw-alert-rem' }, el('strong', { text: 'Fix: ' }), rem.action) : null,
            );
          })
        ),
    );

    return el('div', null, chainCard, pcrCard, splitGrid, alertsCard);
  }

  function renderEventLogTab(data) {
    const scen = getScenario(labState.scenarioId);
    if (!scen) return el('div');

    if (scen.boot_blocked) {
      return el('div', { class: 'card fw-section' },
        el('div', { class: 'section-title' },
          el('span', { text: `TCG2 Event Log — ${scen.id}` }),
          el('span', { class: 'badge red', text: 'Boot Halted Pre-OS' }),
        ),
        el('div', { class: 'fw-callout amber' },
          'Linux never started because OVMF Secure Boot refused execution. Host-side debugcon captured the exact verification denial:',
        ),
        el('div', { class: 'fw-dbg-box' },
          ...(scen.debugcon_excerpts.length
            ? scen.debugcon_excerpts.map(ln => el('div', { class: 'fw-dbg-line', text: ln }))
            : [el('div', { class: 'fw-dbg-line', text: 'No denial excerpt captured.' })]),
        ),
      );
    }

    const allRows = buildEventDiffRows(data.baseline.events_pcr0_7, scen.events_pcr0_7);
    const q = labState.evQuery.trim().toLowerCase();
    const filtered = allRows.filter(r => {
      if (labState.evFilter === 'changed' && r.status === 'MATCH') return false;
      if (labState.evFilter.startsWith('pcr:') && r.pcr !== Number(labState.evFilter.slice(4))) return false;
      if (q && !(`${r.type} ${r.sha256} #${r.n} pcr${r.pcr}`.toLowerCase().includes(q))) return false;
      return true;
    });

    const filters = [
      ['all', `All (${allRows.length})`],
      ['changed', `Changed (${allRows.filter(r => r.status !== 'MATCH').length})`],
      ['pcr:0', 'PCR 0'],
      ['pcr:1', 'PCR 1'],
      ['pcr:4', 'PCR 4'],
      ['pcr:7', 'PCR 7'],
    ];

    return el('div', { class: 'card fw-section' },
      el('div', { class: 'section-title' },
        el('span', { text: `TCG2 Event Log Diff — ${scen.id} (PCR 0..7)` }),
        el('span', { class: 'badge muted', text: `${filtered.length} shown` }),
      ),
      el('div', { class: 'fw-filter-bar' },
        el('div', { class: 'u-row' },
          filters.map(([fid, label]) =>
            el('button', {
              type: 'button',
              class: `chip${labState.evFilter === fid ? ' active' : ''}`,
              text: label,
              onClick: () => {
                labState.evFilter = fid;
                render();
              },
            })
          ),
        ),
        el('input', {
          type: 'text',
          class: 'fw-input',
          placeholder: 'Filter event type or digest...',
          value: labState.evQuery,
          onInput: e => {
            labState.evQuery = e.target.value;
            render();
          },
        }),
      ),
      el('div', { class: 'tbl-wrap' },
        el('table', { class: 'fw-table' },
          el('thead', null,
            el('tr', null,
              el('th', { text: '#' }),
              el('th', { text: 'PCR' }),
              el('th', { text: 'EventType' }),
              el('th', { text: 'SHA-256 Digest' }),
              el('th', { text: 'Diff' }),
            ),
          ),
          el('tbody', null,
            filtered.length === 0
              ? el('tr', null, el('td', { class: 'u-muted-xs', text: 'No events match this filter.' }))
              : filtered.map(r =>
                el('tr', { class: r.status === 'MATCH' ? '' : (r.status === 'REMOVED' ? 'fw-row-err' : 'fw-row-chg') },
                  el('td', { class: 'mono', text: String(r.n) }),
                  el('td', { class: 'mono fw-cell-pcr', text: `PCR[${r.pcr}]` }),
                  el('td', { class: 'mono', text: r.type }),
                  el('td', { class: 'mono', title: r.sha256, text: shortHash(r.sha256, 28) }),
                  el('td', null,
                    el('span', {
                      class: `badge ${r.status === 'MATCH' ? 'muted' : (r.status === 'REMOVED' ? 'red' : (r.status === 'ADDED' ? 'sky' : 'amber'))}`,
                      text: r.status,
                    }),
                  ),
                )
              )
          ),
        ),
      ),
    );
  }

  function renderMigrationTab(data) {
    const res = evaluateMigrationPolicy(labState.mig, data);
    const presets = [
      ['S5: Unrevoked CA-2011', { secureBootEnabled: true, has2023Ca: true, has2011Ca: true, dbxRevokesLegacy: false, espLoader: 'legacy_2011' }],
      ['S5b: dbx Blocks Legacy', { secureBootEnabled: true, has2023Ca: true, has2011Ca: true, dbxRevokesLegacy: true, espLoader: 'legacy_2011' }],
      ['S5c: CA-2023 Clean', { secureBootEnabled: true, has2023Ca: true, has2011Ca: true, dbxRevokesLegacy: true, espLoader: 'modern_2023' }],
      ['Break Boot Demo', { secureBootEnabled: true, has2023Ca: true, has2011Ca: false, dbxRevokesLegacy: false, espLoader: 'legacy_2011' }],
    ];

    function toggleBtn(label, field) {
      const on = Boolean(labState.mig[field]);
      return el('button', {
        type: 'button',
        class: `fw-toggle${on ? ' on' : ''}`,
        onClick: () => {
          labState.mig[field] = !labState.mig[field];
          render();
        },
      },
        el('span', { text: label }),
        el('span', { class: `badge ${on ? 'green' : 'muted'}`, text: on ? 'ON' : 'OFF' }),
      );
    }

    const loaderChoices = [
      ['modern_2023', 'Modern CA-2023 Loader'],
      ['legacy_2011', 'Legacy CA-2011 Loader'],
      ['unsigned', 'Unsigned BOOTX64.EFI'],
      ['rogue_signed', 'Third-Party CA Loader (Not in db)'],
      ['tampered_spoof', 'Tampered / --addcert Spoofed Loader'],
    ];

    return el('div', { class: 'card fw-section' },
      el('div', { class: 'section-title' },
        el('span', { text: 'Interactive CA-2011 → CA-2023 & dbx Readiness Simulator' }),
        el('span', { class: `badge ${res.bootTone}`, text: res.bootOutcome }),
      ),
      el('div', { class: 'fw-presets' },
        el('span', { class: 'u-muted-xs', text: 'Presets:' }),
        presets.map(([label, cfg]) =>
          el('button', {
            type: 'button',
            class: 'chip',
            text: label,
            onClick: () => {
              labState.mig = Object.assign({}, cfg);
              render();
            },
          })
        ),
      ),
      el('div', { class: 'fw-split-grid fw-mb' },
        el('div', { class: 'fw-subcard' },
          el('div', { class: 'fw-lbl', text: 'NVRAM Trust Store (OVMF_VARS.fd)' }),
          el('div', { class: 'fw-toggle-list' },
            toggleBtn('SecureBootEnable = 1', 'secureBootEnabled'),
            toggleBtn('Enroll CA-2023 in db', 'has2023Ca'),
            toggleBtn('Keep Legacy CA-2011 in db', 'has2011Ca'),
            toggleBtn('Add Legacy Loader Hash to dbx', 'dbxRevokesLegacy'),
          ),
        ),
        el('div', { class: 'fw-subcard' },
          el('div', { class: 'fw-lbl', text: 'ESP Bootloader Binary (/EFI/BOOT/BOOTX64.EFI)' }),
          el('div', { class: 'fw-toggle-list' },
            loaderChoices.map(([key, label]) =>
              el('button', {
                type: 'button',
                class: `fw-toggle${labState.mig.espLoader === key ? ' on' : ''}`,
                onClick: () => {
                  labState.mig.espLoader = key;
                  render();
                },
              },
                el('span', { text: label }),
                el('span', { class: `badge ${labState.mig.espLoader === key ? 'amber' : 'muted'}`, text: labState.mig.espLoader === key ? 'SELECTED' : 'PICK' }),
              )
            )
          ),
        ),
      ),
      el('div', { class: `fw-callout ${res.bootTone}` },
        el('div', { class: 'u-row-between' },
          el('strong', { text: `Boot Verdict: ${res.bootOutcome}` }),
          el('span', {
            class: `badge ${res.readyFor2023Only ? 'green' : 'amber'}`,
            text: `Ready for 2023-Only db: ${res.readyFor2023Only ? 'TRUE' : 'FALSE'}`,
          }),
        ),
        el('div', { class: 'u-muted-xs fw-note', text: `dbx revocations: ${res.dbxRealCount} real (+${res.dbxPlaceholderCount} empty SHA-256 placeholder e3b0c442... excluded)` }),
      ),
      el('div', { class: 'fw-trace-list' },
        res.trace.map(t =>
          el('div', { class: `fw-trace-step ${t.status}` },
            el('strong', { text: t.step }),
            el('span', { text: t.detail }),
          )
        ),
      ),
      el('div', { class: 'tbl-wrap fw-mt' },
        el('table', { class: 'fw-table' },
          el('thead', null,
            el('tr', null,
              el('th', { text: 'ESP Binary' }),
              el('th', { text: 'Current State' }),
              el('th', { text: 'After 2011 CA Removal' }),
              el('th', { text: 'Authenticode SHA-256' }),
            ),
          ),
          el('tbody', null,
            res.binaries.map(b =>
              el('tr', null,
                el('td', { class: 'mono', text: b.path }),
                el('td', null, el('span', { class: `badge ${b.allowed ? (b.currentState === 'ALLOWED_BY_2023_CA' ? 'green' : 'amber') : 'red'}`, text: b.currentState })),
                el('td', null, el('span', { class: `badge ${b.post2023State === 'SAFE_ON_2023_CA' ? 'green' : 'amber'}`, text: b.post2023State })),
                el('td', { class: 'mono', title: b.auth_sha256, text: shortHash(b.auth_sha256, 20) }),
              )
            )
          ),
        ),
      ),
    );
  }

  function startDrill(data) {
    const pool = data.scenarios.filter(s => s.id !== 'S5c');
    const unsolved = pool.filter(s => TRACKED_SCENARIOS.includes(s.id) && !labState.completed.has(s.id));
    const list = unsolved.length ? unsolved : pool;
    const picked = list[Math.floor(Math.random() * list.length)];
    labState.drill.active = picked;
    labState.drill.result = null;
    labState.drill.compromised = 'yes';
    labState.drill.scenarioGuess = 'S1';
    labState.drill.pcrs = new Set();
    labState.drill.fixText = '';
    render();
  }

  function renderDrillTab(data) {
    const d = labState.drill;
    const act = d.active;

    const header = el('div', { class: 'section-title' },
      el('span', { text: 'Blind Purple-Team Exercise (S0–S5b)' }),
      el('div', { class: 'u-row' },
        el('button', {
          type: 'button',
          class: `chip${d.difficulty === 'easy' ? ' active' : ''}`,
          text: 'Easy (Images + Manifest)',
          onClick: () => { d.difficulty = 'easy'; render(); },
        }),
        el('button', {
          type: 'button',
          class: `chip${d.difficulty === 'hard' ? ' active' : ''}`,
          text: 'Hard (Raw Forensics)',
          onClick: () => { d.difficulty = 'hard'; render(); },
        }),
        el('button', {
          type: 'button',
          class: 'btn sm primary',
          text: act ? 'New Blind Scenario' : 'Start Blind Drill',
          onClick: () => startDrill(data),
        }),
      ),
    );

    if (!act) {
      return el('div', { class: 'card fw-section' },
        header,
        el('p', {
          class: 'fw-summary',
          text: 'Replicates exercise/drill.py entirely in your browser. Ground truth is hidden — inspect sanitized NVRAM diffs, PCR digests, and debugcon excerpts, then submit your verdict for 100-point rubric scoring (40 detection / 30 localization / 20 PCR attribution / 10 remediation).',
        }),
      );
    }

    const hvg = act.host_vs_guest || {};
    const clues = [
      el('div', { class: 'fw-kv' }, el('span', { class: 'fw-kv-k', text: 'Boot Blocked Pre-OS' }), el('span', { class: `badge ${act.boot_blocked ? 'red' : 'green'}`, text: String(act.boot_blocked) })),
      el('div', { class: 'fw-kv' }, el('span', { class: 'fw-kv-k', text: 'Guest SecureBoot' }), el('span', { class: 'mono', text: String(hvg.secure_boot_guest === null || hvg.secure_boot_guest === undefined ? 'no OS boot' : hvg.secure_boot_guest) })),
      el('div', { class: 'fw-kv' }, el('span', { class: 'fw-kv-k', text: 'Offline SecureBootEnable' }), el('span', { class: 'mono', text: String(hvg.secure_boot_enable_offline) })),
      el('div', { class: 'fw-kv' }, el('span', { class: 'fw-kv-k', text: 'Changed PCR[0..7] Indices' }), el('span', { class: 'mono', text: act.boot_blocked ? 'unavailable (no eventlog)' : (act.changed_pcr_indices.length ? `[${act.changed_pcr_indices.join(', ')}]` : '[] (matches baseline)') })),
    ];
    if (d.difficulty === 'easy') {
      clues.push(el('div', { class: 'fw-kv' },
        el('span', { class: 'fw-kv-k', text: 'Image Matches (Easy)' }),
        el('span', { class: 'mono', text: `CODE=${act.images_match_baseline['OVMF_CODE.fd']} VARS=${act.images_match_baseline['OVMF_VARS.fd']} ESP=${act.images_match_baseline['esp.img']}` }),
      ));
    }
    if (act.code_diff.added.length) {
      clues.push(el('div', { class: 'fw-item red' }, el('span', { class: 'mono', text: `UEFIExtract: +${act.code_diff.added.length} module (${act.code_diff.added[0].subtype})` })));
    }
    if (act.vars_diff.added.length || act.vars_diff.changed.length) {
      clues.push(el('div', { class: 'fw-item amber' }, el('span', { class: 'mono', text: `Offline NVRAM: +${act.vars_diff.added.length} added, ~${act.vars_diff.changed.length} changed (${act.vars_diff.added.map(v => v.name).concat(act.vars_diff.changed.map(v => v.name)).join(', ')})` })));
    }
    if (Object.keys(act.vars_diff.cert_diff || {}).length) {
      const certsAdded = Object.entries(act.vars_diff.cert_diff).flatMap(([db, cd]) => (cd.added || []).map(c => `+${db}[${sanitizeBlindText(c.subject, '7C41')}]`));
      clues.push(el('div', { class: 'fw-item red' }, el('span', { class: 'mono', text: `X.509 SigDB: ${certsAdded.join('; ')}` })));
    }
    if (act.vars_diff.dbx_hashes_added.length) {
      clues.push(el('div', { class: 'fw-item sky' }, el('span', { class: 'mono', text: `dbx real hash added: ${shortHash(act.vars_diff.dbx_hashes_added[0], 20)}` })));
    }
    if (act.esp_diff.changed_files.length) {
      const ef = act.esp_diff.changed_files[0];
      clues.push(el('div', { class: 'fw-item amber' }, el('span', { class: 'mono', text: `ESP: ${ef.path} signer=${ef.signers.length ? sanitizeBlindText(ef.signers.join(', '), '7C41') : 'UNSIGNED'}` })));
    }
    if (hvg.guest_canary_value) {
      clues.push(el('div', { class: 'fw-item red' }, el('span', { class: 'mono', text: `Guest efivarfs: ${sanitizeBlindText((hvg.guest_new_efivars || []).join(', '), '7C41')}` })));
    }
    if (act.debugcon_excerpts.length) {
      clues.push(el('div', { class: 'fw-dbg-box' },
        el('div', { class: 'fw-lbl', text: 'debugcon excerpt' }),
        ...act.debugcon_excerpts.slice(0, 3).map(ln => el('div', { class: 'fw-dbg-line', text: sanitizeBlindText(ln, '7C41') })),
      ));
    }

    const poolOpts = data.scenarios.filter(s => s.id !== 'S5c');
    const form = el('div', { class: 'fw-subcard' },
      el('div', { class: 'fw-lbl', text: 'Submit Your Incident Verdict' }),
      el('div', { class: 'fw-form-row' },
        el('span', { class: 'u-muted-xs', text: 'Compromised?' }),
        el('div', { class: 'u-row' },
          ['yes', 'no'].map(val =>
            el('button', {
              type: 'button',
              class: `chip${d.compromised === val ? ' active' : ''}`,
              text: val.toUpperCase(),
              onClick: () => { d.compromised = val; render(); },
            })
          ),
        ),
      ),
      el('div', { class: 'fw-form-row' },
        el('label', { class: 'u-muted-xs', for: 'fwDrillScenario', text: 'Scenario ID' }),
        el('select', {
          id: 'fwDrillScenario',
          class: 'fw-select',
          value: d.scenarioGuess,
          onChange: e => { d.scenarioGuess = e.target.value; },
        },
          poolOpts.map(s => el('option', { value: s.id, text: `${s.id} — ${s.short_label}` }))
        ),
      ),
      el('div', { class: 'fw-form-row' },
        el('span', { class: 'u-muted-xs', text: 'Drifted PCR(s)' }),
        el('div', { class: 'u-row' },
          [0, 1, 4, 7].map(p =>
            el('button', {
              type: 'button',
              class: `chip${d.pcrs.has(p) ? ' active' : ''}`,
              text: `PCR[${p}]`,
              onClick: () => {
                if (d.pcrs.has(p)) d.pcrs.delete(p);
                else d.pcrs.add(p);
                render();
              },
            })
          ),
        ),
      ),
      el('div', { class: 'fw-form-row' },
        el('label', { class: 'u-muted-xs', for: 'fwDrillFix', text: 'Remediation Action (min 8 chars + scenario keywords)' }),
        el('textarea', {
          id: 'fwDrillFix',
          class: 'fw-textarea',
          rows: 3,
          placeholder: 'e.g. Remove unauthorized CA certificate from UEFI db and verify PCR[7].',
          value: d.fixText,
          onInput: e => { d.fixText = e.target.value; },
        }),
      ),
      el('button', {
        type: 'button',
        class: 'btn primary',
        text: 'Submit Verdict & Score',
        onClick: () => {
          const res = scoreBlindVerdict(act, {
            compromised: d.compromised === 'yes',
            scenarioId: d.scenarioGuess,
            pcrs: Array.from(d.pcrs),
            fixText: d.fixText,
          });
          d.result = res;
          if (res.score >= 80 && TRACKED_SCENARIOS.includes(act.id)) {
            labState.completed.add(act.id);
            saveProgress();
          }
          render();
        },
      }),
    );

    const scoreCard = d.result ? el('div', { class: `fw-callout ${d.result.score >= 80 ? 'green' : (d.result.score >= 40 ? 'amber' : 'red')} fw-mt` },
      el('div', { class: 'u-row-between fw-mb' },
        el('strong', { text: `${d.result.outcome} — Score: ${d.result.score}/100` }),
        el('span', { class: 'mono', text: `Detect ${d.result.breakdown.detection} • Loc ${d.result.breakdown.localization} • PCR ${d.result.breakdown.pcr_attribution} • Fix ${d.result.breakdown.remediation}` }),
      ),
      el('div', { class: 'u-muted-xs', text: `Ground truth: ${d.result.groundTruth.scenarioId} (${d.result.groundTruth.name}) | PCRs: [${d.result.groundTruth.expectedPcrs.join(', ')}]` }),
      el('div', { class: 'fw-alert-rem' }, el('strong', { text: 'Recommended fix: ' }), d.result.groundTruth.recommendedFix),
    ) : null;

    return el('div', { class: 'card fw-section' },
      header,
      el('div', { class: 'fw-split-grid' },
        el('div', { class: 'fw-subcard' },
          el('div', { class: 'fw-lbl', text: `Sanitized Forensic Artifacts (${d.difficulty.toUpperCase()})` }),
          ...clues,
        ),
        form,
      ),
      scoreCard,
    );
  }

  function renderBoundaries(data) {
    return el('section', { class: 'card fw-boundaries' },
      el('div', { class: 'section-title' },
        el('span', { text: 'Model Boundaries & Reproducible Local Lab' }),
        el('span', { class: 'badge muted', text: 'Honest Threat Model' }),
      ),
      el('p', {
        class: 'u-muted-xs fw-note',
        text: `This page runs zero QEMU on the web server: it replays real measured artifacts exported from m4rba4s/fwlab (edk2-stable202611, UEFITool A78, QEMU ${data.meta.qemu_version}, swtpm ${data.meta.swtpm_version}, kernel ${data.meta.kernel}). QEMU does NOT model Intel Boot Guard, Intel ME/CSME, or hardware SPI flash locks (BIOS_CNTL / Protected Ranges).`,
      }),
    );
  }

  function render() {
    const mountEl = root.document && root.document.getElementById('fwlabRoot');
    const data = getData();
    if (!mountEl || !data) return;
    clearNode(mountEl);
    mountEl.appendChild(renderHero(data));
    if (labState.tab === 'inspector' || labState.tab === 'eventlog') {
      mountEl.appendChild(renderScenarioStrip(data));
    }
    if (labState.tab === 'inspector') mountEl.appendChild(renderInspector(data));
    else if (labState.tab === 'eventlog') mountEl.appendChild(renderEventLogTab(data));
    else if (labState.tab === 'migration') mountEl.appendChild(renderMigrationTab(data));
    else if (labState.tab === 'drill') mountEl.appendChild(renderDrillTab(data));
    mountEl.appendChild(renderBoundaries(data));
  }

  function mount(dataOverride) {
    if (dataOverride) labState.data = dataOverride;
    loadProgress();
    labState.mounted = true;
    render();
  }

  const api = {
    STORAGE_KEY,
    TRACKED_SCENARIOS,
    EMPTY_DBX_SHA256,
    mount,
    replayPcrsSha256,
    evaluateMigrationPolicy,
    scoreBlindVerdict,
    buildEventDiffRows,
  };

  if (typeof module === 'object' && module.exports) {
    module.exports = api;
  }
  if (root) {
    root.ScopeScanFwLab = api;
  }
})(typeof window !== 'undefined' ? window : globalThis);
