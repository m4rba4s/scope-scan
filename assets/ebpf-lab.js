'use strict';

(function () {
  const STORAGE_KEY = 'ebpf-xdp-lab-progress';
  const SVG_NS = 'http://www.w3.org/2000/svg';

  const labState = {
    mounted: false,
    missionId: 1,
    sandboxMode: false,
    sandboxCode: '',
    completed: new Set(),
    attemptsByMission: {},
    codeByMission: {},
    hintOpen: false,
    isaOpen: false,
    cOpen: false,
    rustOpen: false,
    shareStatus: '',
    openPktHexIdx: -1,
    lastVerify: null,
    lastXdp: null,
    selectedStepIdx: -1,
  };

  function encodeCodeToHash(source) {
    try {
      const bytes = new TextEncoder().encode(String(source || '').slice(0, 8192));
      let bin = '';
      for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
      return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    } catch (_err) {
      return '';
    }
  }

  function decodeCodeFromHash(rawHash) {
    try {
      const h = String(rawHash || '').replace(/^#/, '');
      if (!h.startsWith('code=')) return null;
      let b64 = h.slice(5).trim();
      if (!b64 || b64.length > 12000 || !/^[A-Za-z0-9_-]+={0,2}$/.test(b64)) return null;
      b64 = b64.replace(/-/g, '+').replace(/_/g, '/');
      b64 += '='.repeat((4 - (b64.length % 4)) % 4);
      const bin = atob(b64);
      if (bin.length > 8192) return null;
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
      return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    } catch (_err) {
      return null;
    }
  }

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs && typeof attrs === 'object') {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === undefined || v === null || v === false) continue;
        if (k === 'class') node.className = String(v);
        else if (k === 'text') node.textContent = String(v);
        else if (k === 'dataset' && typeof v === 'object') {
          for (const [dk, dv] of Object.entries(v)) {
            if (dv !== undefined && dv !== null) node.dataset[dk] = String(dv);
          }
        } else if (k === 'disabled' && v) {
          node.disabled = true;
        } else if (k === 'value') {
          node.value = String(v);
        } else if (k === 'max') {
          node.max = Number(v);
        } else if (k === 'spellcheck') {
          node.setAttribute('spellcheck', String(v));
        } else if (k === 'href') {
          const s = String(v);
          if (s.startsWith('/') || s.startsWith('#') || s.startsWith('https://')) {
            node.setAttribute('href', s);
          }
        } else if (k === 'target' || k === 'rel' || k.startsWith('aria-') || k === 'title' || k === 'type' || k === 'role' || k === 'placeholder' || k === 'id' || k === 'rows') {
          node.setAttribute(k, String(v));
        }
      }
    }
    for (const child of children) {
      if (child === undefined || child === null || child === false) continue;
      node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
    }
    return node;
  }

  function svgEl(tag, attrs, ...children) {
    const node = document.createElementNS(SVG_NS, tag);
    if (attrs && typeof attrs === 'object') {
      for (const [k, v] of Object.entries(attrs)) {
        if (v !== undefined && v !== null && v !== false) {
          node.setAttribute(k, String(v));
        }
      }
    }
    for (const child of children) {
      if (child === undefined || child === null || child === false) continue;
      node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
    }
    return node;
  }

  function clearEl(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  function engine() {
    return window.ScopeScanEbpfEngine || null;
  }

  function loadProgress() {
    const eng = engine();
    const maxId = eng ? eng.EBPF_MISSIONS.length : 6;
    const set = new Set();
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && Array.isArray(parsed.completed)) {
          for (const v of parsed.completed) {
            if (typeof v === 'number' && Number.isInteger(v) && v >= 1 && v <= maxId) {
              set.add(v);
            }
          }
        }
      }
    } catch (_err) {
      // ignore corrupt storage
    }
    labState.completed = set;
  }

  function saveProgress() {
    try {
      localStorage.setItem(
        STORAGE_KEY,
        JSON.stringify({ completed: Array.from(labState.completed).sort((a, b) => a - b) })
      );
    } catch (_err) {
      // ignore quota/private-mode storage failure
    }
    window.dispatchEvent(new CustomEvent('ebpf-progress-updated'));
  }

  function getProgress() {
    const eng = engine();
    const total = eng ? eng.EBPF_MISSIONS.length : 6;
    return { done: labState.completed.size, total };
  }

  function currentMission() {
    const eng = engine();
    if (!eng) return null;
    return eng.EBPF_MISSIONS.find(m => m.id === labState.missionId) || eng.EBPF_MISSIONS[0];
  }

  function getCode(mission) {
    const eng = engine();
    if (labState.sandboxMode) {
      if (!labState.sandboxCode && eng && eng.SANDBOX_PRESETS) {
        labState.sandboxCode = eng.SANDBOX_PRESETS.defaultCode;
      }
      return labState.sandboxCode;
    }
    if (!mission) return '';
    if (!Object.prototype.hasOwnProperty.call(labState.codeByMission, mission.id)) {
      labState.codeByMission[mission.id] = mission.starterCode;
    }
    return labState.codeByMission[mission.id];
  }

  function activePackets(mission) {
    const eng = engine();
    if (labState.sandboxMode && eng && eng.SANDBOX_PRESETS) {
      return eng.SANDBOX_PRESETS.packets;
    }
    return mission ? mission.packets : [];
  }

  function runVerification(countAttempt) {
    const eng = engine();
    const mission = currentMission();
    if (!eng || !mission) return;

    const code = getCode(mission);
    if (countAttempt && !labState.sandboxMode) {
      labState.attemptsByMission[mission.id] = (labState.attemptsByMission[mission.id] || 0) + 1;
    }

    const vRes = eng.verifyProgram(code, { mapSize: 64 });
    labState.lastVerify = vRes;
    if (vRes.steps && vRes.steps.length > 0) {
      labState.selectedStepIdx = vRes.steps.length - 1;
    } else {
      labState.selectedStepIdx = -1;
    }

    if (vRes.ok) {
      const pkts = activePackets(mission);
      const mapStore = labState.sandboxMode ? {} : mission.mapStore;
      const xRes = eng.runXdpProgram(code, pkts, mapStore);
      labState.lastXdp = xRes;
      if (!labState.sandboxMode && xRes.allPassed && !labState.completed.has(mission.id)) {
        labState.completed.add(mission.id);
        saveProgress();
      }
    } else {
      labState.lastXdp = null;
    }
    render();
  }

  function selectMission(id) {
    const eng = engine();
    if (!eng) return;
    const found = eng.EBPF_MISSIONS.find(m => m.id === Number(id));
    if (!found) return;
    labState.sandboxMode = false;
    labState.missionId = found.id;
    labState.hintOpen = false;
    labState.shareStatus = '';
    labState.openPktHexIdx = -1;
    runVerification(false);
  }

  function openSandbox() {
    const eng = engine();
    if (!eng) return;
    labState.sandboxMode = true;
    labState.hintOpen = false;
    labState.shareStatus = '';
    labState.openPktHexIdx = -1;
    if (!labState.sandboxCode && eng.SANDBOX_PRESETS) {
      labState.sandboxCode = eng.SANDBOX_PRESETS.defaultCode;
    }
    runVerification(false);
  }

  function shareCurrentCode() {
    const mission = currentMission();
    const code = getCode(mission);
    const encoded = encodeCodeToHash(code);
    if (!encoded) return;
    const url = `${window.location.origin}${window.location.pathname}#code=${encoded}`;
    try {
      window.history.replaceState(null, '', `#code=${encoded}`);
    } catch (_err) {
      // ignore history errors
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(url).then(() => {
        labState.shareStatus = 'Share link copied!';
        render();
      }).catch(() => {
        labState.shareStatus = 'URL updated in address bar';
        render();
      });
    } else {
      labState.shareStatus = 'URL updated in address bar';
      render();
    }
  }

  function resetStarter() {
    const eng = engine();
    const mission = currentMission();
    if (!mission) return;
    if (labState.sandboxMode) {
      labState.sandboxCode = eng && eng.SANDBOX_PRESETS ? eng.SANDBOX_PRESETS.defaultCode : '';
    } else {
      labState.codeByMission[mission.id] = mission.starterCode;
    }
    labState.hintOpen = false;
    runVerification(false);
  }

  function revealReference() {
    const mission = currentMission();
    if (!mission) return;
    const tries = labState.attemptsByMission[mission.id] || 0;
    if (tries < 2 && !labState.completed.has(mission.id)) return;
    labState.codeByMission[mission.id] = mission.solutionCode;
    runVerification(false);
  }

  function resetAllProgress() {
    labState.completed = new Set();
    labState.attemptsByMission = {};
    saveProgress();
    render();
  }

  function syncGutterLines(gutter, code, errLine, activeLine) {
    if (!gutter) return;
    clearEl(gutter);
    const lines = Math.max(1, code.split(/\r?\n/).length);
    for (let i = 1; i <= lines; i += 1) {
      const cls = i === errLine ? 'ebpf-g-line err-line' : (i === activeLine ? 'ebpf-g-line active-line' : 'ebpf-g-line');
      gutter.appendChild(el('div', { class: cls, text: String(i) }));
    }
  }

  function insertSnippet(snippet) {
    const ta = document.getElementById('ebpfEditor');
    const gutter = document.getElementById('ebpfGutter');
    const mission = currentMission();
    if (!ta || !mission) return;
    const start = ta.selectionStart || 0;
    const end = ta.selectionEnd || 0;
    const val = ta.value;
    const next = val.slice(0, start) + snippet + val.slice(end);
    if (labState.sandboxMode) {
      labState.sandboxCode = next;
    } else {
      labState.codeByMission[mission.id] = next;
    }
    ta.value = next;
    const pos = start + snippet.length;
    ta.selectionStart = pos;
    ta.selectionEnd = pos;
    syncGutterLines(gutter, next, -1, -1);
    ta.focus();
  }

  function regTypeClass(type) {
    if (type === 'NOT_INIT') return 'uninit';
    if (type === 'SCALAR_VALUE') return 'scalar';
    if (type === 'PTR_TO_PACKET' || type === 'PTR_TO_PACKET_END') return 'pkt';
    if (type === 'PTR_TO_MAP_VALUE') return 'map';
    if (type === 'PTR_TO_MAP_VALUE_OR_NULL') return 'mapnull';
    if (type === 'PTR_TO_CTX') return 'ctx';
    if (type === 'PTR_TO_STACK') return 'stack';
    return 'uninit';
  }

  function buildPacketWindowSvg(step) {
    const maxBytes = 44;
    const proven = step && step.pktWindow ? Math.max(0, Number(step.pktWindow.provenBytes || 0)) : 0;
    const acc = step && step.pktWindow ? step.pktWindow.accessedRange : null;
    const accStart = acc ? Math.max(0, Number(acc.start || 0)) : -1;
    const accEnd = acc ? Math.max(0, Number(acc.end || 0)) : -1;
    const isErr = Boolean(step && step.status === 'error' && acc);

    const W = 520;
    const H = 68;
    const barX = 16;
    const barW = W - 32;
    const scale = (b) => barX + Math.min(maxBytes, Math.max(0, b)) / maxBytes * barW;

    const svg = svgEl('svg', {
      class: 'ebpf-pkt-svg',
      viewBox: `0 0 ${W} ${H}`,
      role: 'img',
      'aria-label': `Packet bounds window: ${proven} bytes proven`,
    });

    svg.appendChild(svgEl('rect', { x: barX, y: 20, width: barW, height: 22, rx: 4, fill: '#0b1220', stroke: '#223047', 'stroke-width': 1 }));

    const regions = [
      { end: 14, label: 'Eth 14B' },
      { end: 34, label: 'IPv4 +20B' },
      { end: 38, label: 'L4 +4B' },
    ];
    for (const reg of regions) {
      const x = scale(reg.end);
      svg.appendChild(svgEl('line', { x1: x, y1: 18, x2: x, y2: 44, stroke: '#334155', 'stroke-dasharray': '2,2', 'stroke-width': 1 }));
      const txt = svgEl('text', { x: x - 2, y: 13, fill: '#64748b', 'font-size': 9, 'text-anchor': 'end', 'font-family': 'ui-monospace, monospace' });
      txt.textContent = reg.label;
      svg.appendChild(txt);
    }

    if (proven > 0) {
      svg.appendChild(svgEl('rect', {
        x: barX,
        y: 20,
        width: Math.max(2, scale(proven) - barX),
        height: 22,
        rx: 4,
        fill: 'rgba(34, 197, 94, 0.25)',
        stroke: '#22c55e',
        'stroke-width': 1.2,
      }));
    }

    if (acc && accEnd > accStart) {
      const ax = scale(accStart);
      const aw = Math.max(4, scale(accEnd) - ax);
      svg.appendChild(svgEl('rect', {
        x: ax,
        y: 22,
        width: aw,
        height: 18,
        rx: 2,
        fill: isErr ? 'rgba(239, 68, 68, 0.45)' : 'rgba(56, 189, 248, 0.4)',
        stroke: isErr ? '#ef4444' : '#38bdf8',
        'stroke-width': 1.5,
      }));
    }

    const footLeft = svgEl('text', { x: barX, y: 58, fill: proven > 0 ? '#86efac' : '#94a3b8', 'font-size': 10, 'font-family': 'ui-monospace, monospace' });
    footLeft.textContent = `data (0)  •  proven range r=${proven}B`;
    svg.appendChild(footLeft);

    const footRight = svgEl('text', { x: W - barX, y: 58, fill: isErr ? '#fca5a5' : '#94a3b8', 'font-size': 10, 'text-anchor': 'end', 'font-family': 'ui-monospace, monospace' });
    if (acc) {
      footRight.textContent = isErr
        ? `OOB ACCESS [${accStart}..${accEnd}) > r=${proven}B`
        : `access [${accStart}..${accEnd}) OK`;
    } else {
      footRight.textContent = 'data_end (unknown runtime length)';
    }
    svg.appendChild(footRight);

    return svg;
  }

  function buildPipelineBanner(vRes, xRes) {
    const asmOk = Boolean(vRes && vRes.phase !== 'assemble');
    const verOk = Boolean(vRes && vRes.ok);
    const xdpOk = Boolean(verOk && xRes && xRes.allPassed);

    const s1Cls = vRes ? (asmOk ? 'ok' : 'err') : 'idle';
    const s2Cls = vRes ? (verOk ? 'ok' : (asmOk ? 'err' : 'blocked')) : 'idle';
    const s3Cls = vRes ? (xdpOk ? 'ok' : (verOk ? 'err' : 'blocked')) : 'idle';

    return el('div', { class: 'ebpf-pipeline', role: 'status', 'aria-label': 'eBPF verification pipeline' },
      el('div', { class: `ebpf-stage ${s1Cls}` },
        el('span', { class: 'ebpf-stage-num', text: '1' }),
        el('span', { class: 'ebpf-stage-name', text: 'Assemble' }),
        el('span', { class: 'ebpf-stage-state', text: vRes ? (asmOk ? 'OK' : 'SYNTAX ERR') : 'IDLE' })
      ),
      el('span', { class: 'ebpf-stage-arrow', text: '→', 'aria-hidden': 'true' }),
      el('div', { class: `ebpf-stage ${s2Cls}` },
        el('span', { class: 'ebpf-stage-num', text: '2' }),
        el('span', { class: 'ebpf-stage-name', text: 'Kernel Verifier' }),
        el('span', { class: 'ebpf-stage-state', text: vRes ? (verOk ? 'PROVEN SAFE' : (asmOk ? 'REJECTED' : 'BLOCKED')) : 'IDLE' })
      ),
      el('span', { class: 'ebpf-stage-arrow', text: '→', 'aria-hidden': 'true' }),
      el('div', { class: `ebpf-stage ${s3Cls}` },
        el('span', { class: 'ebpf-stage-num', text: '3' }),
        el('span', { class: 'ebpf-stage-name', text: 'XDP Packet Bench' }),
        el('span', { class: 'ebpf-stage-state', text: vRes ? (xdpOk ? 'ALL PASS' : (verOk ? 'VERDICT FAIL' : 'BLOCKED')) : 'IDLE' })
      )
    );
  }

  function buildIsaDrawer() {
    return el('div', { class: 'ebpf-drawer' },
      el('div', { class: 'ebpf-isa-grid' },
        el('div', { class: 'ebpf-isa-col' },
          el('div', { class: 'ebpf-lbl', text: 'Register ABI & xdp_md' }),
          el('div', { class: 'ebpf-isa-txt', text: 'R0: return verdict (XDP_DROP=1, XDP_PASS=2)\nR1: ctx (xdp_md: +0 data, +4 data_end, +8 meta)\nR1-R5: caller-saved (clobbered by call)\nR6-R9: callee-saved (survive helper calls)\nR10: read-only frame pointer (fp, 512B stack)' })
        ),
        el('div', { class: 'ebpf-isa-col' },
          el('div', { class: 'ebpf-lbl', text: 'Little-Endian Wire Values' }),
          el('div', { class: 'ebpf-isa-txt', text: 'IPv4 EtherType (0x0800): ldxh -> 0x0008\nIPv6 EtherType (0x86dd): ldxh -> 0xdd86\nIPv4 proto [+23]: TCP=6, UDP=17\nUDP dst port [+36] DNS 53  -> 0x3500\nUDP dst port [+36] NTP 123 -> 0x7b00\nUDP dst port [+36] QUIC 443 -> 0xbb01' })
        ),
        el('div', { class: 'ebpf-isa-col' },
          el('div', { class: 'ebpf-lbl', text: 'Supported ISA Subset' }),
          el('div', { class: 'ebpf-isa-txt', text: 'ALU64/32: mov, mov32, add, sub, and, or, xor, lsh, rsh\nMem: ldxb/ldxh/ldxw/ldxdw, stxb/stxh/stxw/stxdw\nBranch: ja, jeq/jne/jgt/jge/jlt/jle (+ s* & *32)\nHelper: call bpf_map_lookup_elem\nEnd: exit' })
        )
      )
    );
  }

  function buildPacketHexInspector(pktBytes, eng) {
    if (!eng || typeof eng.formatPacketHex !== 'function') return null;
    const rows = eng.formatPacketHex(pktBytes);
    const wrap = el('div', { class: 'ebpf-hex-wrap' },
      el('div', { class: 'ebpf-hex-legend' },
        el('span', { class: 'ebpf-hb-tag eth', text: 'Eth 0..11' }),
        el('span', { class: 'ebpf-hb-tag ethtype', text: 'EtherType 12..13' }),
        el('span', { class: 'ebpf-hb-tag proto', text: 'Proto 23' }),
        el('span', { class: 'ebpf-hb-tag srcip', text: 'SrcIP 26..29' }),
        el('span', { class: 'ebpf-hb-tag l4', text: 'L4 Ports 34..37' })
      )
    );
    const grid = el('div', { class: 'ebpf-hex-grid' });
    for (const row of rows) {
      const cellsNode = el('span', { class: 'ebpf-hex-cells' });
      for (const c of row.cells) {
        cellsNode.appendChild(el('span', {
          class: `ebpf-hb ${c.region}`,
          title: `offset +${c.offset} (0x${c.offset.toString(16)}) • ${c.region}`,
          text: c.hex,
        }));
      }
      grid.appendChild(el('div', { class: 'ebpf-hex-row' },
        el('span', { class: 'ebpf-hex-off', text: `${row.offset}:` }),
        cellsNode
      ));
    }
    wrap.appendChild(grid);
    return wrap;
  }

  function buildDiagnosticCard(diag) {
    if (!diag) return null;
    return el('div', { class: 'ebpf-diag-card' },
      el('div', { class: 'ebpf-diag-head' },
        el('span', { class: 'badge red', text: diag.kernelFn }),
        el('span', { class: 'badge amber', text: diag.category })
      ),
      el('div', { class: 'ebpf-diag-row' },
        el('strong', { text: 'Why the kernel rejects this: ' }),
        el('span', { text: diag.whyItMatters })
      ),
      el('div', { class: 'ebpf-diag-row fix' },
        el('strong', { text: 'How to fix: ' }),
        el('span', { text: diag.fixHint })
      )
    );
  }

  function computeRegDeltas(prevStep, activeStep) {
    const deltas = [];
    if (!activeStep || !activeStep.regsAfter) return deltas;
    const prevRegs = prevStep && prevStep.regsAfter ? prevStep.regsAfter : null;
    for (let r = 0; r < 11; r += 1) {
      const cur = activeStep.regsAfter[r];
      const prev = prevRegs ? prevRegs[r] : null;
      if (!prev) continue;
      const parts = [];
      if (prev.type !== cur.type) parts.push(`type: ${prev.type} → ${cur.type}`);
      if (prev.smin !== cur.smin || prev.smax !== cur.smax) {
        parts.push(`s=[${prev.smin},${prev.smax}] → [${cur.smin},${cur.smax}]`);
      }
      if (prev.umin !== cur.umin || prev.umax !== cur.umax) {
        parts.push(`u=[${prev.umin},${prev.umax}] → [${cur.umin},${cur.umax}]`);
      }
      if (prev.info !== cur.info && parts.length === 0) {
        parts.push(cur.info);
      }
      if (parts.length > 0) {
        deltas.push({ reg: r, summary: parts.join(' • ') });
      }
    }
    const prevProven = prevStep && prevStep.pktWindow ? Number(prevStep.pktWindow.provenBytes || 0) : 0;
    const curProven = activeStep.pktWindow ? Number(activeStep.pktWindow.provenBytes || 0) : 0;
    if (curProven !== prevProven) {
      deltas.push({ reg: -1, summary: `pktWindow.provenBytes: ${prevProven}B → ${curProven}B` });
    }
    return deltas;
  }

  function buildCfgSvg(cfg, activePc, errPc) {
    if (!cfg || !cfg.ok || !cfg.blocks || !cfg.blocks.length) {
      return el('div', { class: 'u-muted-xs', text: 'Fix syntax errors to render Control-Flow Graph.' });
    }
    const blocks = cfg.blocks.slice(0, 12);
    const cols = Math.min(3, Math.max(1, blocks.length));
    const bw = 152;
    const bh = 48;
    const gx = 24;
    const gy = 26;
    const padX = 16;
    const padY = 16;
    const rows = Math.ceil(blocks.length / cols);
    const W = padX * 2 + cols * bw + (cols - 1) * gx;
    const H = padY * 2 + rows * bh + (rows - 1) * gy;

    const coords = blocks.map((_, i) => {
      const col = i % cols;
      const row = Math.floor(i / cols);
      return { x: padX + col * (bw + gx), y: padY + row * (bh + gy) };
    });

    const svg = svgEl('svg', {
      class: 'ebpf-pkt-svg',
      viewBox: `0 0 ${W} ${H}`,
      role: 'img',
      'aria-label': `Verifier Control-Flow Graph with ${blocks.length} basic blocks`,
    });

    const defs = svgEl('defs', {});
    const mkArrow = (id, color) => {
      const marker = svgEl('marker', { id, viewBox: '0 0 10 10', refX: 8, refY: 5, markerWidth: 5, markerHeight: 5, orient: 'auto-start-reverse' });
      marker.appendChild(svgEl('path', { d: 'M 0 1 L 10 5 L 0 9 z', fill: color }));
      return marker;
    };
    defs.appendChild(mkArrow('cfgArrTaken', '#f59e0b'));
    defs.appendChild(mkArrow('cfgArrFall', '#38bdf8'));
    defs.appendChild(mkArrow('cfgArrUncond', '#10b981'));
    svg.appendChild(defs);

    for (const edge of cfg.edges) {
      if (edge.from >= blocks.length || edge.to >= blocks.length) continue;
      const a = coords[edge.from];
      const b = coords[edge.to];
      const x1 = a.x + bw / 2;
      const y1 = a.y + bh;
      const x2 = b.x + bw / 2;
      const y2 = b.y;
      const color = edge.kind === 'taken' ? '#f59e0b' : (edge.kind === 'uncond' ? '#10b981' : '#38bdf8');
      const marker = edge.kind === 'taken' ? 'url(#cfgArrTaken)' : (edge.kind === 'uncond' ? 'url(#cfgArrUncond)' : 'url(#cfgArrFall)');
      const midY = (y1 + y2) / 2;
      const pathD = Math.abs(a.y - b.y) < 4
        ? `M ${a.x + bw} ${a.y + bh / 2} L ${b.x} ${b.y + bh / 2}`
        : `M ${x1} ${y1} C ${x1} ${midY}, ${x2} ${midY}, ${x2} ${y2}`;
      svg.appendChild(svgEl('path', {
        d: pathD,
        fill: 'none',
        stroke: color,
        'stroke-width': 1.4,
        'stroke-dasharray': edge.kind === 'taken' ? '4,2' : '',
        'marker-end': marker,
      }));
    }

    blocks.forEach((blk, idx) => {
      const c = coords[idx];
      const isErr = errPc >= blk.startPc && errPc <= blk.endPc;
      const isActive = !isErr && activePc >= blk.startPc && activePc <= blk.endPc;
      const stroke = isErr ? '#ef4444' : (isActive ? '#22c55e' : '#243249');
      const fill = isErr ? 'rgba(239,68,68,0.16)' : (isActive ? 'rgba(34,197,94,0.14)' : '#0a1220');
      svg.appendChild(svgEl('rect', { x: c.x, y: c.y, width: bw, height: bh, rx: 7, fill, stroke, 'stroke-width': isActive || isErr ? 1.8 : 1 }));
      const title = svgEl('text', { x: c.x + 8, y: c.y + 17, fill: isErr ? '#fca5a5' : (isActive ? '#86efac' : '#e2e8f0'), 'font-size': 10, 'font-weight': 'bold', 'font-family': 'ui-monospace, monospace' });
      title.textContent = `${blk.label} [pc ${blk.startPc}..${blk.endPc}]`;
      svg.appendChild(title);
      const sub = svgEl('text', { x: c.x + 8, y: c.y + 34, fill: '#94a3b8', 'font-size': 9, 'font-family': 'ui-monospace, monospace' });
      sub.textContent = `${blk.insns.length} insn • end: ${blk.termOp}`;
      svg.appendChild(sub);
    });

    return svg;
  }

  function buildLearningPathStrip() {
    return el('div', { class: 'card ebpf-path-strip' },
      el('div', { class: 'section-title' },
        el('span', { text: 'Complete Low-Level Security Lab Track (17 Missions)' }),
        el('span', { class: 'badge muted', text: '100% Client-Side • Zero Server Exec' })
      ),
      el('div', { class: 'ebpf-path-grid' },
        el('a', { class: 'ebpf-path-item', href: '/labs/aslr/' },
          el('span', { class: 'badge', text: 'Part 1 • Userland' }),
          el('strong', { text: 'ASLR Bypass Simulator →' }),
          el('span', { class: 'u-muted-xs', text: 'Format strings, partial overwrites, heap spray, GOT + ROP' })
        ),
        el('a', { class: 'ebpf-path-item', href: '/labs/kaslr/' },
          el('span', { class: 'badge red', text: 'Part 2 • Linux Kernel' }),
          el('strong', { text: 'KASLR Adventures →' }),
          el('span', { class: 'u-muted-xs', text: 'kallsyms, dmesg, Prefetch timing, Spectre v1, eBPF escape' })
        ),
        el('div', { class: 'ebpf-path-item current' },
          el('span', { class: 'badge green', text: 'Part 3 • Current Lab' }),
          el('strong', { text: 'eBPF Verifier & XDP' }),
          el('span', { class: 'u-muted-xs', text: 'R0-R10 bounds, tnum, ALU32/64 traps, CFG & packet filtering' })
        )
      )
    );
  }

  function render() {
    const root = document.getElementById('ebpfLabRoot');
    const eng = engine();
    if (!root || !eng) return;

    const mission = currentMission();
    const vRes = labState.lastVerify;
    const xRes = labState.lastXdp;
    const activeStep = (vRes && vRes.steps && labState.selectedStepIdx >= 0 && labState.selectedStepIdx < vRes.steps.length)
      ? vRes.steps[labState.selectedStepIdx]
      : null;
    const prevStep = (vRes && vRes.steps && labState.selectedStepIdx > 0)
      ? vRes.steps[labState.selectedStepIdx - 1]
      : null;
    const stepDeltas = computeRegDeltas(prevStep, activeStep);

    const prog = getProgress();
    const pct = prog.total > 0 ? Math.round((prog.done / prog.total) * 100) : 0;
    const tries = labState.sandboxMode ? 0 : (labState.attemptsByMission[mission.id] || 0);
    const isCleared = !labState.sandboxMode && labState.completed.has(mission.id);
    const canReveal = !labState.sandboxMode && (isCleared || tries >= 2);
    const nextMission = !labState.sandboxMode ? eng.EBPF_MISSIONS.find(m => m.id === mission.id + 1) : null;
    const code = getCode(mission);
    const errLine = vRes && !vRes.ok ? Number(vRes.errorLine || -1) : -1;
    const errPc = vRes && !vRes.ok && Number.isInteger(vRes.errorPc) ? vRes.errorPc : -1;
    const activeLine = activeStep ? Number(activeStep.line || -1) : -1;
    const activePc = activeStep ? Number(activeStep.pc) : -1;
    const cfg = typeof eng.buildControlFlowGraph === 'function' ? eng.buildControlFlowGraph(code) : null;
    const pkts = activePackets(mission);

    clearEl(root);

    // 1. Header Strip + 3-Stage Pipeline
    const hdr = el('div', { class: 'card ebpf-hero' },
      el('div', { class: 'section-title' },
        el('span', { text: 'eBPF Verifier & XDP Packet Filter Lab (Linux Abstract Interpreter)' }),
        el('div', { class: 'u-row' },
          el('span', { class: 'badge green', text: `${prog.done}/${prog.total} Cleared` }),
          el('button', { type: 'button', class: `btn sm${labState.sandboxMode ? ' primary' : ''}`, dataset: { ebpfAction: 'open-sandbox' }, text: labState.sandboxMode ? 'Sandbox Active' : 'Free Sandbox' }),
          el('button', { type: 'button', class: 'btn sm', dataset: { ebpfAction: 'share-url' }, text: labState.shareStatus || 'Share URL' }),
          el('button', { type: 'button', class: 'btn sm', dataset: { ebpfAction: 'reset-progress' }, text: 'Reset Progress' })
        )
      ),
      el('div', { class: 'ebpf-lead', text: 'Simulate Linux kernel register tracking (R0-R10), signed/unsigned scalar intervals, tristate numbers (tnum), the ALU32/ALU64 sub-register trap, helper-call clobbering, and real L2/L3/L4 XDP packet verdicts — 100% client-side in BigInt.' }),
      el('div', { class: 'mod-chips' },
        el('span', { class: 'badge', text: 'BigInt 64/32-bit Domain' }),
        el('span', { class: 'badge muted', text: 'DAG Loop Rejection' }),
        el('span', { class: 'badge muted', text: 'map_value_or_null' }),
        el('span', { class: 'badge green', text: 'Zero Server Execution' }),
        el('span', { class: 'badge green', text: 'Strict CSP' })
      ),
      buildPipelineBanner(vRes, xRes),
      el('div', { class: 'lab-prog-wrap' },
        el('div', { class: 'lab-prog-meta' },
          el('span', { text: 'Lab Completion' }),
          el('span', { text: `${prog.done}/${prog.total} missions (${pct}%)` })
        ),
        el('progress', { class: 'lab-progress ebpf', max: 100, value: pct, 'aria-label': 'eBPF lab completion' })
      )
    );
    root.appendChild(hdr);

    // 2. Mission Selector Strip
    const mBar = el('div', { class: 'ebpf-missions' });
    for (const m of eng.EBPF_MISSIONS) {
      const done = labState.completed.has(m.id);
      const active = !labState.sandboxMode && m.id === mission.id;
      const diffClass = m.difficulty === 'EASY' ? 'green' : (m.difficulty === 'MEDIUM' ? 'amber' : 'red');
      mBar.appendChild(
        el('button', {
          type: 'button',
          class: `ebpf-m-btn${active ? ' active' : ''}${done ? ' done' : ''}`,
          dataset: { ebpfAction: 'select-mission', ebpfArg: String(m.id) },
        },
          el('div', { class: 'ebpf-m-top' },
            el('span', { class: 'ebpf-m-code', text: m.code }),
            el('span', { class: `badge ${done ? 'green' : diffClass}`, text: done ? 'CLEARED' : m.difficulty })
          ),
          el('div', { class: 'ebpf-m-title', text: m.title })
        )
      );
    }
    root.appendChild(mBar);

    // 3. Completion Banner
    if (!labState.sandboxMode && vRes && vRes.ok && xRes && xRes.allPassed) {
      root.appendChild(
        el('div', { class: 'ebpf-win-banner' },
          el('div', {},
            el('strong', { text: `${mission.code} CLEARED — Verifier Accepted & All ${xRes.results.length} XDP Packets Passed` }),
            el('div', { class: 'u-muted-xs', text: mission.takeaway || `Explored ${vRes.exploredInsns} instructions across ${vRes.branchStates} branch fork(s) with zero safety violations.` })
          ),
          nextMission
            ? el('button', { type: 'button', class: 'btn sm green', dataset: { ebpfAction: 'select-mission', ebpfArg: String(nextMission.id) }, text: `Next: ${nextMission.code} ${nextMission.title} →` })
            : el('span', { class: 'badge green', text: 'ALL 6 MISSIONS MASTERED' })
        )
      );
    }

    // 4. Left Column: Brief + Drawers + Editor (with gutter) + Trace
    const briefCard = labState.sandboxMode
      ? el('div', { class: 'card ebpf-card' },
          el('div', { class: 'section-title' },
            el('span', { text: 'Free Sandbox Mode (Compiler Explorer for eBPF)' }),
            el('span', { class: 'badge green', text: 'SHAREABLE #CODE= URL' })
          ),
          el('p', { class: 'ebpf-p', text: 'Write arbitrary XDP eBPF assembly, inspect live R0-R10 abstract-interpretation bounds and CFG branches, test against 4 real wire packets, and click "Share URL" to copy a backend-free permalink.' })
        )
      : el('div', { class: 'card ebpf-card' },
          el('div', { class: 'section-title' },
            el('span', { text: `${mission.code}: ${mission.title}` }),
            el('div', { class: 'u-row' },
              mission.rustBridge
                ? el('button', { type: 'button', class: `btn sm${labState.rustOpen ? ' primary' : ''}`, dataset: { ebpfAction: 'toggle-rust' }, text: labState.rustOpen ? 'Hide Rust/XDP' : 'Real Rust/XDP' })
                : null,
              el('button', { type: 'button', class: `btn sm${labState.cOpen ? ' primary' : ''}`, dataset: { ebpfAction: 'toggle-c' }, text: labState.cOpen ? 'Hide C (libbpf)' : 'Equivalent C (libbpf)' }),
              el('span', { class: `badge ${isCleared ? 'green' : 'amber'}`, text: isCleared ? 'CLEARED' : `${mission.difficulty} • Try ${tries}` })
            )
          ),
          el('div', { class: 'ebpf-brief-block' },
            el('div', { class: 'ebpf-lbl', text: 'Mission Objective' }),
            el('p', { class: 'ebpf-p', text: mission.goal })
          ),
          el('div', { class: 'ebpf-brief-grid' },
            el('div', { class: 'ebpf-brief-sub' },
              el('div', { class: 'ebpf-lbl', text: 'Kernel Verifier Mechanic' }),
              el('p', { class: 'ebpf-p-sm', text: mission.mechanic })
            ),
            el('div', { class: 'ebpf-brief-sub pitfall' },
              el('div', { class: 'ebpf-lbl warn', text: 'Classic Pitfall' }),
              el('p', { class: 'ebpf-p-sm', text: mission.pitfall })
            )
          ),
          labState.rustOpen && mission.rustBridge
            ? el('div', { class: 'ebpf-drawer' },
                el('div', { class: 'u-row-between u-mb-6' },
                  el('div', { class: 'ebpf-lbl', text: mission.rustBridge.title }),
                  el('a', { class: 'btn sm', href: mission.rustBridge.repoUrl, target: '_blank', rel: 'noopener noreferrer', text: 'Author GitHub ↗' })
                ),
                el('p', { class: 'ebpf-p-sm u-mb-6', text: mission.rustBridge.note }),
                el('pre', { class: 'ebpf-c-code', text: mission.rustBridge.code })
              )
            : null,
          labState.cOpen && mission.cEquivalent
            ? el('div', { class: 'ebpf-drawer' },
                el('div', { class: 'ebpf-lbl', text: 'Production libbpf C Equivalent (clang -O2 -target bpf)' }),
                el('pre', { class: 'ebpf-c-code', text: mission.cEquivalent })
              )
            : null,
          labState.hintOpen
            ? el('div', { class: 'ebpf-hint-box' },
                el('strong', { text: 'Hint: ' }),
                el('span', { text: mission.hint })
              )
            : null
        );

    const chipBar = el('div', { class: 'ebpf-snippets' },
      el('span', { class: 'ebpf-lbl-inline', text: 'Insert:' })
    );
    for (const s of eng.SNIPPETS) {
      chipBar.appendChild(
        el('button', {
          type: 'button',
          class: 'chip',
          dataset: { ebpfAction: 'insert-snippet', ebpfArg: s.code },
          text: s.label,
        })
      );
    }

    const gutter = el('div', { id: 'ebpfGutter', class: 'ebpf-gutter', 'aria-hidden': 'true' });
    syncGutterLines(gutter, code, errLine, activeLine);

    const editorShell = el('div', { class: 'ebpf-editor-shell' },
      gutter,
      el('textarea', {
        id: 'ebpfEditor',
        class: 'ebpf-editor',
        rows: 17,
        spellcheck: 'false',
        'aria-label': 'eBPF assembly editor',
        value: code,
      })
    );

    const editorCard = el('div', { class: 'card ebpf-card' },
      el('div', { class: 'section-title' },
        el('span', { text: 'eBPF Assembly Editor (XDP Hook)' }),
        el('div', { class: 'u-row' },
          el('button', { type: 'button', class: `btn sm${labState.isaOpen ? ' primary' : ''}`, dataset: { ebpfAction: 'toggle-isa' }, text: labState.isaOpen ? 'Hide ISA Ref' : 'ISA & Endianness' }),
          el('span', { class: 'badge muted', text: 'Ctrl+Enter = Verify' })
        )
      ),
      labState.isaOpen ? buildIsaDrawer() : null,
      chipBar,
      editorShell,
      el('div', { class: 'ebpf-actions' },
        el('button', { type: 'button', class: 'btn primary sm', dataset: { ebpfAction: 'run' }, text: 'Verify & Run XDP' }),
        el('button', { type: 'button', class: 'btn sm', dataset: { ebpfAction: 'step-prev' }, disabled: !vRes || !vRes.steps.length || labState.selectedStepIdx <= 0, text: '← Step' }),
        el('button', { type: 'button', class: 'btn sm', dataset: { ebpfAction: 'step-next' }, disabled: !vRes || !vRes.steps.length || labState.selectedStepIdx >= vRes.steps.length - 1, text: 'Step →' }),
        el('button', { type: 'button', class: 'btn sm', dataset: { ebpfAction: 'reset-starter' }, text: 'Reset Starter' }),
        el('button', { type: 'button', class: 'btn sm', dataset: { ebpfAction: 'toggle-hint' }, text: labState.hintOpen ? 'Hide Hint' : 'Hint' }),
        el('button', {
          type: 'button',
          class: 'btn sm amber',
          dataset: { ebpfAction: 'reveal' },
          disabled: !canReveal,
          title: canReveal ? 'Load verified reference solution' : 'Try verifying at least twice before revealing the reference solution',
          text: canReveal ? 'Reveal Reference' : `Reference (${Math.min(tries, 2)}/2 tries)`,
        })
      )
    );

    const traceBanner = vRes
      ? el('div', { class: `ebpf-verdict ${vRes.ok ? 'ok' : 'err'}` },
          el('strong', { text: vRes.ok ? `VERIFIED OK — ${vRes.exploredInsns} insn(s) explored, ${vRes.branchStates} fork(s)` : 'VERIFIER REJECTED' }),
          vRes.ok
            ? el('span', { class: 'u-muted-xs', text: 'Click any trace instruction below to inspect R0-R10 bounds at that step.' })
            : el('div', { class: 'ebpf-verdict-err', text: vRes.error })
        )
      : el('div', { class: 'ebpf-verdict', text: 'Click "Verify & Run XDP" to run the abstract interpreter.' });

    const traceList = el('div', { class: 'ebpf-trace', role: 'list' });
    if (vRes && vRes.steps && vRes.steps.length > 0) {
      for (const st of vRes.steps) {
        const isActive = st.stepIdx === labState.selectedStepIdx;
        traceList.appendChild(
          el('button', {
            type: 'button',
            class: `ebpf-trace-row${isActive ? ' active' : ''}${st.status === 'error' ? ' err' : ''}${st.status === 'branch' ? ' branch' : ''}`,
            dataset: { ebpfAction: 'select-step', ebpfArg: String(st.stepIdx) },
          },
            el('span', { class: 'ebpf-t-pc', text: `${String(st.pc).padStart(2, ' ')}:` }),
            el('span', { class: 'ebpf-t-txt', text: st.text }),
            el('span', { class: 'ebpf-t-note', text: `; ${st.note}` })
          )
        );
      }
    } else if (vRes && vRes.log && vRes.log.length > 0) {
      for (const line of vRes.log) {
        traceList.appendChild(el('div', { class: 'ebpf-trace-row err', text: line }));
      }
    }

    const traceCard = el('div', { class: 'card ebpf-card' },
      el('div', { class: 'section-title' },
        el('span', { text: 'Kernel Verifier Trace' }),
        el('span', { class: `badge ${vRes && vRes.ok ? 'green' : 'red'}`, text: vRes && vRes.ok ? 'PASS' : 'REJECT' })
      ),
      traceBanner,
      vRes && !vRes.ok && vRes.diag ? buildDiagnosticCard(vRes.diag) : null,
      traceList
    );

    const leftCol = el('div', { class: 'ebpf-col' }, briefCard, editorCard, traceCard);

    // 5. Right Column: Register Table + Packet Window SVG + Expandable XDP Packet Bench
    const regs = activeStep ? activeStep.regsAfter : null;
    const changed = new Set(activeStep ? activeStep.changedRegs : []);
    const tbody = el('tbody');
    if (regs) {
      for (let r = 0; r < 11; r += 1) {
        const reg = regs[r];
        const rowCls = changed.has(r) ? 'ebpf-reg-changed' : '';
        const roleLabel = r === 0 ? 'ret' : (r === 1 ? 'ctx' : (r <= 5 ? 'arg' : (r <= 9 ? 'save' : 'fp')));
        tbody.appendChild(
          el('tr', { class: rowCls },
            el('td', { class: 'ebpf-reg-name' },
              el('span', { text: `R${r}` }),
              el('span', { class: 'ebpf-reg-role', text: roleLabel })
            ),
            el('td', {}, el('span', { class: `ebpf-type-pill ${regTypeClass(reg.type)}`, text: reg.type })),
            el('td', { class: 'ebpf-mono-cell', text: reg.smin === '-' ? '-' : `[${reg.smin}, ${reg.smax}]` }),
            el('td', { class: 'ebpf-mono-cell', text: reg.umin === '-' ? '-' : `[${reg.umin}, ${reg.umax}]` }),
            el('td', { class: 'ebpf-mono-cell ebpf-info-cell', text: reg.info })
          )
        );
      }
    }

    const deltaBox = stepDeltas.length > 0
      ? el('div', { class: 'ebpf-delta-box' },
          el('div', { class: 'ebpf-lbl', text: `Step Effect (${activeStep ? activeStep.text : ''})` }),
          el('div', { class: 'ebpf-delta-list' },
            ...stepDeltas.map(d => el('span', { class: 'ebpf-delta-pill', text: d.reg >= 0 ? `R${d.reg}: ${d.summary}` : d.summary }))
          )
        )
      : null;

    const regCard = el('div', { class: 'card ebpf-card' },
      el('div', { class: 'section-title' },
        el('span', { text: 'Live Register State (R0-R10)' }),
        el('span', { class: 'badge muted', text: activeStep ? `Step ${activeStep.stepIdx + 1}/${vRes.steps.length} • pc=${activeStep.pc}` : 'no trace' })
      ),
      deltaBox,
      el('div', { class: 'tbl-wrap' },
        el('table', { class: 'ebpf-reg-tbl' },
          el('thead', {},
            el('tr', {},
              el('th', { text: 'Reg' }),
              el('th', { text: 'Type' }),
              el('th', { text: 'Signed [smin, smax]' }),
              el('th', { text: 'Unsigned [umin, umax]' }),
              el('th', { text: 'tnum / Ptr Bounds' })
            )
          ),
          tbody
        )
      )
    );

    const pktCard = el('div', { class: 'card ebpf-card' },
      el('div', { class: 'section-title' },
        el('span', { text: 'Packet Memory Window Visualizer' }),
        el('span', { class: activeStep && activeStep.status === 'error' ? 'badge red' : 'badge green', text: activeStep ? `r=${activeStep.pktWindow.provenBytes}B` : 'r=0B' })
      ),
      buildPacketWindowSvg(activeStep)
    );

    const pktList = el('div', { class: 'ebpf-pkt-list' });
    const rows = (xRes && xRes.results) || pkts.map(p => ({
      name: p.name,
      summary: p.summary,
      len: p.bytes.length,
      expectedName: eng.XDP_VERDICTS[p.expected] || String(p.expected),
      verdictName: 'BLOCKED BY VERIFIER',
      passed: false,
      steps: 0,
    }));
    rows.forEach((r, idx) => {
      const isHexOpen = labState.openPktHexIdx === idx;
      const rawBytes = pkts[idx] ? pkts[idx].bytes : new Uint8Array(0);
      pktList.appendChild(
        el('div', { class: `ebpf-pkt-item${xRes ? (r.passed ? ' ok' : ' err') : ''}` },
          el('button', {
            type: 'button',
            class: 'ebpf-pkt-row',
            dataset: { ebpfAction: 'toggle-pkt-hex', ebpfArg: String(idx) },
          },
            el('div', { class: 'ebpf-pkt-meta' },
              el('strong', { text: `${isHexOpen ? '▾' : '▸'} ${r.name}` }),
              el('div', { class: 'u-muted-xs', text: `${r.summary} • ${r.len}B (click for wire hex)` })
            ),
            el('div', { class: 'ebpf-pkt-res' },
              el('span', { class: 'badge muted', text: `exp: ${r.expectedName}` }),
              el('span', { class: `badge ${xRes ? (r.passed ? 'green' : 'red') : 'amber'}`, text: xRes ? `${r.verdictName} (${r.steps} insns)` : 'BLOCKED' })
            )
          ),
          isHexOpen ? buildPacketHexInspector(rawBytes, eng) : null
        )
      );
    });

    const xdpCard = el('div', { class: 'card ebpf-card' },
      el('div', { class: 'section-title' },
        el('span', { text: 'XDP Packet Test Bench' }),
        el('span', {
          class: `badge ${xRes ? (xRes.allPassed ? 'green' : 'red') : 'muted'}`,
          text: xRes ? (xRes.allPassed ? `${xRes.results.length}/${xRes.results.length} PASS` : 'FAIL') : 'Awaiting Verifier',
        })
      ),
      pktList
    );

    const cfgCard = el('div', { class: 'card ebpf-card' },
      el('div', { class: 'section-title' },
        el('span', { text: 'Verifier Control-Flow Graph (CFG)' }),
        el('span', { class: 'badge muted', text: cfg && cfg.ok ? `${cfg.blocks.length} blocks • ${cfg.edges.length} edges` : 'n/a' })
      ),
      buildCfgSvg(cfg, activePc, errPc)
    );

    const rightCol = el('div', { class: 'ebpf-col' }, regCard, cfgCard, pktCard, xdpCard);
    root.appendChild(el('div', { class: 'ebpf-grid' }, leftCol, rightCol));
    root.appendChild(buildLearningPathStrip());

    // Attach editor listeners directly (no inline handlers, zero .style.)
    const ta = document.getElementById('ebpfEditor');
    const gut = document.getElementById('ebpfGutter');
    if (ta) {
      ta.addEventListener('input', () => {
        if (labState.sandboxMode) {
          labState.sandboxCode = ta.value;
        } else {
          labState.codeByMission[mission.id] = ta.value;
        }
        syncGutterLines(gut, ta.value, -1, -1);
      });
      ta.addEventListener('scroll', () => {
        if (gut) gut.scrollTop = ta.scrollTop;
      });
      ta.addEventListener('keydown', (evt) => {
        if (evt.key === 'Tab') {
          evt.preventDefault();
          insertSnippet('  ');
        } else if ((evt.ctrlKey || evt.metaKey) && evt.key === 'Enter') {
          evt.preventDefault();
          runVerification(true);
        }
      });
    }
  }

  function handleRootClick(event) {
    const btn = event.target.closest('[data-ebpf-action]');
    if (!btn) return;
    const action = btn.dataset.ebpfAction;
    const arg = btn.dataset.ebpfArg || '';

    if (action === 'select-mission') selectMission(Number(arg));
    else if (action === 'open-sandbox') openSandbox();
    else if (action === 'share-url') shareCurrentCode();
    else if (action === 'run') runVerification(true);
    else if (action === 'reset-starter') resetStarter();
    else if (action === 'reset-progress') resetAllProgress();
    else if (action === 'toggle-hint') { labState.hintOpen = !labState.hintOpen; render(); }
    else if (action === 'toggle-isa') { labState.isaOpen = !labState.isaOpen; render(); }
    else if (action === 'toggle-c') { labState.cOpen = !labState.cOpen; render(); }
    else if (action === 'toggle-rust') { labState.rustOpen = !labState.rustOpen; render(); }
    else if (action === 'toggle-pkt-hex') {
      const idx = Number(arg);
      labState.openPktHexIdx = labState.openPktHexIdx === idx ? -1 : idx;
      render();
    } else if (action === 'reveal') revealReference();
    else if (action === 'insert-snippet') insertSnippet(arg);
    else if (action === 'select-step') {
      labState.selectedStepIdx = Number(arg);
      render();
    } else if (action === 'step-prev' && labState.selectedStepIdx > 0) {
      labState.selectedStepIdx -= 1;
      render();
    } else if (action === 'step-next' && labState.lastVerify && labState.selectedStepIdx < labState.lastVerify.steps.length - 1) {
      labState.selectedStepIdx += 1;
      render();
    }
  }

  function mount() {
    const root = document.getElementById('ebpfLabRoot');
    if (!root || !engine()) return;
    if (!labState.mounted) {
      loadProgress();
      const rawHash = window.location.hash || '';
      const decoded = decodeCodeFromHash(rawHash);
      if (decoded) {
        labState.sandboxMode = true;
        labState.sandboxCode = decoded;
      } else {
        const mMatch = /^#m=([1-6])$/.exec(rawHash);
        if (mMatch) labState.missionId = Number(mMatch[1]);
      }
      root.addEventListener('click', handleRootClick);
      labState.mounted = true;
      runVerification(false);
    } else {
      render();
    }
  }

  window.ScopeScanEbpfLab = {
    mount,
    selectMission,
    openSandbox,
    encodeCodeToHash,
    decodeCodeFromHash,
    getProgress,
  };

  // Auto-mount on standalone /labs/ebpf/ page or if #viewEbpf is active
  const standaloneRoot = document.getElementById('ebpfLabRoot');
  const viewEl = document.getElementById('viewEbpf');
  if (standaloneRoot && (!viewEl || viewEl.classList.contains('active'))) {
    mount();
  }
})();
