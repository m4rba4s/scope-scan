'use strict';

(function () {
  const STORAGE_KEY = 'ebpf-xdp-lab-progress';
  const SVG_NS = 'http://www.w3.org/2000/svg';

  const labState = {
    mounted: false,
    missionId: 1,
    completed: new Set(),
    attemptsByMission: {},
    codeByMission: {},
    hintOpen: false,
    lastVerify: null,
    lastXdp: null,
    selectedStepIdx: -1,
  };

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
        } else if (k.startsWith('aria-') || k === 'title' || k === 'type' || k === 'role' || k === 'placeholder' || k === 'id' || k === 'rows') {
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
    if (!mission) return '';
    if (!Object.prototype.hasOwnProperty.call(labState.codeByMission, mission.id)) {
      labState.codeByMission[mission.id] = mission.starterCode;
    }
    return labState.codeByMission[mission.id];
  }

  function runVerification(countAttempt) {
    const eng = engine();
    const mission = currentMission();
    if (!eng || !mission) return;

    const code = getCode(mission);
    if (countAttempt) {
      labState.attemptsByMission[mission.id] = (labState.attemptsByMission[mission.id] || 0) + 1;
    }

    const vRes = eng.verifyProgram(code, { mapSize: 64 });
    labState.lastVerify = vRes;
    if (vRes.steps && vRes.steps.length > 0) {
      // Focus the error step if rejected, else last step
      labState.selectedStepIdx = vRes.ok ? vRes.steps.length - 1 : vRes.steps.length - 1;
    } else {
      labState.selectedStepIdx = -1;
    }

    if (vRes.ok) {
      const xRes = eng.runXdpProgram(code, mission.packets, mission.mapStore);
      labState.lastXdp = xRes;
      if (xRes.allPassed && !labState.completed.has(mission.id)) {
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
    labState.missionId = found.id;
    labState.hintOpen = false;
    runVerification(false);
  }

  function resetStarter() {
    const mission = currentMission();
    if (!mission) return;
    labState.codeByMission[mission.id] = mission.starterCode;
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

  function insertSnippet(snippet) {
    const ta = document.getElementById('ebpfEditor');
    const mission = currentMission();
    if (!ta || !mission) return;
    const start = ta.selectionStart || 0;
    const end = ta.selectionEnd || 0;
    const val = ta.value;
    const next = val.slice(0, start) + snippet + val.slice(end);
    labState.codeByMission[mission.id] = next;
    ta.value = next;
    const pos = start + snippet.length;
    ta.selectionStart = pos;
    ta.selectionEnd = pos;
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

    // Background full frame
    svg.appendChild(svgEl('rect', { x: barX, y: 20, width: barW, height: 22, rx: 4, fill: '#0b1220', stroke: '#223047', 'stroke-width': 1 }));

    // Protocol region guide ticks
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

    // Proven safe range [0..proven)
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

    // Accessed slice overlay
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

    // Bottom legend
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

    const prog = getProgress();
    const pct = prog.total > 0 ? Math.round((prog.done / prog.total) * 100) : 0;
    const tries = labState.attemptsByMission[mission.id] || 0;
    const isCleared = labState.completed.has(mission.id);
    const canReveal = isCleared || tries >= 2;
    const nextMission = eng.EBPF_MISSIONS.find(m => m.id === mission.id + 1);

    // Keep editor caret if user just typed? We only re-render on button/mission clicks.
    clearEl(root);

    // 1. Header Strip
    const hdr = el('div', { class: 'card ebpf-hero' },
      el('div', { class: 'section-title' },
        el('span', { text: 'eBPF Verifier & XDP Packet Filter Lab (Linux Abstract Interpreter)' }),
        el('div', { class: 'u-row' },
          el('span', { class: 'badge green', text: `${prog.done}/${prog.total} Cleared` }),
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
      const active = m.id === mission.id;
      const diffClass = m.difficulty === 'EASY' ? 'green' : (m.difficulty === 'MEDIUM' ? 'amber' : 'red');
      mBar.appendChild(
        el('button', {
          type: 'button',
          class: `ebpf-m-btn${active ? ' active' : ''}${done ? ' done' : ''}`,
          dataset: { ebpfAction: 'select-mission', ebpfArg: String(m.id) },
        },
          el('div', { class: 'ebpf-m-top' },
            el('span', { class: 'ebpf-m-code', text: m.code }),
            el('span', { class: `badge ${diffClass}`, text: done ? 'CLEARED' : m.difficulty })
          ),
          el('div', { class: 'ebpf-m-title', text: m.title })
        )
      );
    }
    root.appendChild(mBar);

    // 3. Completion Banner (if current mission cleared and XDP passed)
    if (vRes && vRes.ok && xRes && xRes.allPassed) {
      root.appendChild(
        el('div', { class: 'ebpf-win-banner' },
          el('div', {},
            el('strong', { text: `${mission.code} CLEARED — Verifier Accepted & All ${xRes.results.length} XDP Packets Passed` }),
            el('div', { class: 'u-muted-xs', text: `Explored ${vRes.exploredInsns} instructions across ${vRes.branchStates} branch fork(s) with zero safety violations.` })
          ),
          nextMission
            ? el('button', { type: 'button', class: 'btn sm green', dataset: { ebpfAction: 'select-mission', ebpfArg: String(nextMission.id) }, text: `Next: ${nextMission.code} ${nextMission.title} →` })
            : el('span', { class: 'badge green', text: 'ALL 6 MISSIONS MASTERED' })
        )
      );
    }

    // 4. Left Column: Brief + Snippets + Editor + Trace
    const briefCard = el('div', { class: 'card ebpf-card' },
      el('div', { class: 'section-title' },
        el('span', { text: `${mission.code}: ${mission.title}` }),
        el('span', { class: `badge ${isCleared ? 'green' : 'amber'}`, text: isCleared ? 'CLEARED' : `${mission.difficulty} • Attempt ${tries}` })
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

    const editorCard = el('div', { class: 'card ebpf-card' },
      el('div', { class: 'section-title' },
        el('span', { text: 'eBPF Assembly Editor (XDP Hook)' }),
        el('span', { class: 'badge muted', text: 'Tab = indent • Ctrl+Enter = Verify' })
      ),
      chipBar,
      el('textarea', {
        id: 'ebpfEditor',
        class: 'ebpf-editor',
        rows: 17,
        spellcheck: 'false',
        'aria-label': 'eBPF assembly editor',
        value: getCode(mission),
      }),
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

    // Verifier Verdict + Clickable Trace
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
      traceList
    );

    const leftCol = el('div', { class: 'ebpf-col' }, briefCard, editorCard, traceCard);

    // 5. Right Column: Register State Table + Packet Window SVG + XDP Packet Bench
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

    const regCard = el('div', { class: 'card ebpf-card' },
      el('div', { class: 'section-title' },
        el('span', { text: 'Live Register State (R0-R10)' }),
        el('span', { class: 'badge muted', text: activeStep ? `Step ${activeStep.stepIdx + 1}/${vRes.steps.length} • pc=${activeStep.pc}` : 'no trace' })
      ),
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
    const rows = (xRes && xRes.results) || mission.packets.map(p => ({
      name: p.name,
      summary: p.summary,
      len: p.bytes.length,
      expectedName: eng.XDP_VERDICTS[p.expected] || String(p.expected),
      verdictName: 'BLOCKED BY VERIFIER',
      passed: false,
      steps: 0,
    }));
    for (const r of rows) {
      pktList.appendChild(
        el('div', { class: `ebpf-pkt-row${xRes ? (r.passed ? ' ok' : ' err') : ''}` },
          el('div', { class: 'ebpf-pkt-meta' },
            el('strong', { text: r.name }),
            el('div', { class: 'u-muted-xs', text: `${r.summary} • ${r.len}B` })
          ),
          el('div', { class: 'ebpf-pkt-res' },
            el('span', { class: 'badge muted', text: `exp: ${r.expectedName}` }),
            el('span', { class: `badge ${xRes ? (r.passed ? 'green' : 'red') : 'amber'}`, text: xRes ? `${r.verdictName} (${r.steps} insns)` : 'BLOCKED' })
          )
        )
      );
    }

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

    const rightCol = el('div', { class: 'ebpf-col' }, regCard, pktCard, xdpCard);
    root.appendChild(el('div', { class: 'ebpf-grid' }, leftCol, rightCol));

    // Attach editor listeners directly (no inline handlers)
    const ta = document.getElementById('ebpfEditor');
    if (ta) {
      ta.addEventListener('input', () => {
        labState.codeByMission[mission.id] = ta.value;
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
    else if (action === 'run') runVerification(true);
    else if (action === 'reset-starter') resetStarter();
    else if (action === 'reset-progress') resetAllProgress();
    else if (action === 'toggle-hint') { labState.hintOpen = !labState.hintOpen; render(); }
    else if (action === 'reveal') revealReference();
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
    getProgress,
  };

  // Handle #ebpf deep-link race where viewEbpf is already active before deferred script ran
  const viewEl = document.getElementById('viewEbpf');
  if (viewEl && viewEl.classList.contains('active')) {
    mount();
  }
})();
