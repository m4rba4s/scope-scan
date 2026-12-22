'use strict';

(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.ScopeScanEbpfEngine = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  // Exact 64-bit / 32-bit BigInt domain constants
  const U64_MASK = 0xffffffffffffffffn;
  const U32_MASK = 0xffffffffn;
  const S64_SIGN = 0x8000000000000000n;
  const S32_SIGN = 0x80000000n;
  const U64_MAX = U64_MASK;
  const S64_MIN = -(1n << 63n);
  const S64_MAX = (1n << 63n) - 1n;
  const U32_MAX = U32_MASK;
  const S32_MIN = -(1n << 31n);
  const S32_MAX = (1n << 31n) - 1n;

  const MAX_INPUT_CHARS = 16384;
  const MAX_LINES = 120;
  const MAX_INSNS = 256;
  const MAX_EXPLORED_INSNS = 1024;
  const MAX_BRANCH_STATES = 256;
  const MAX_PATH_DEPTH = 160;
  const MAX_TRACE_STEPS = 200;
  const MAX_EXEC_STEPS = 512;
  const STACK_SIZE = 512;
  const DEFAULT_MAP_SIZE = 64;

  const XDP_VERDICTS = {
    0: 'XDP_ABORTED',
    1: 'XDP_DROP',
    2: 'XDP_PASS',
    3: 'XDP_TX',
    4: 'XDP_REDIRECT',
  };

  const NAMED_CONSTS = {
    xdp_aborted: 0n,
    xdp_drop: 1n,
    xdp_pass: 2n,
    xdp_tx: 3n,
    xdp_redirect: 4n,
  };

  const HELPERS = {
    bpf_map_lookup_elem: 1,
    map_lookup_elem: 1,
    '1': 1,
  };

  const ALU_OPS = new Set([
    'mov', 'mov64', 'mov32',
    'add', 'add64', 'add32',
    'sub', 'sub64', 'sub32',
    'and', 'and64', 'and32',
    'or', 'or64', 'or32',
    'xor', 'xor64', 'xor32',
    'lsh', 'lsh64', 'lsh32',
    'rsh', 'rsh64', 'rsh32',
    'arsh', 'arsh64',
  ]);

  const LOAD_SIZES = { ldxb: 1, ldxh: 2, ldxw: 4, ldxdw: 8 };
  const STORE_SIZES = { stxb: 1, stxh: 2, stxw: 4, stxdw: 8 };

  const JMP_OPS = new Set([
    'jeq', 'jne', 'jgt', 'jge', 'jlt', 'jle',
    'jsgt', 'jsge', 'jslt', 'jsle',
    'jeq32', 'jne32', 'jgt32', 'jge32', 'jlt32', 'jle32',
    'jsgt32', 'jsge32', 'jslt32', 'jsle32',
  ]);

  function asU64(n) { return BigInt(n) & U64_MASK; }
  function asS64(n) {
    const u = asU64(n);
    return (u & S64_SIGN) !== 0n ? u - (1n << 64n) : u;
  }
  function asU32(n) { return BigInt(n) & U32_MASK; }
  function asS32(n) {
    const u = asU32(n);
    return (u & S32_SIGN) !== 0n ? u - (1n << 32n) : u;
  }

  function bigMin(a, b) { return a < b ? a : b; }
  function bigMax(a, b) { return a > b ? a : b; }

  // Linux kernel tristate number (tnum): known bits have mask=0, value=bit; unknown bits have mask=1, value=0.
  function tnumConst(v) {
    return { value: asU64(v), mask: 0n };
  }
  function tnumUnknown() {
    return { value: 0n, mask: U64_MASK };
  }
  function tnumFromRange(min, max) {
    const umin = asU64(min);
    const umax = asU64(max);
    const chi = umin ^ umax;
    if (chi === 0n) return tnumConst(umin);
    let mask = 0n;
    let bit = 1n << 63n;
    while (bit > 0n) {
      if ((chi & bit) !== 0n) {
        mask = (bit << 1n) - 1n;
        break;
      }
      bit >>= 1n;
    }
    return { value: umin & ~mask, mask };
  }
  function tnumAnd(a, b) {
    const alpha = a.value | a.mask;
    const beta = b.value | b.mask;
    const v = a.value & b.value;
    return { value: v, mask: (alpha & beta) & ~v };
  }
  function tnumOr(a, b) {
    const v = a.value | b.value;
    const mu = a.mask | b.mask;
    return { value: v, mask: mu & ~v };
  }
  function tnumXor(a, b) {
    const v = a.value ^ b.value;
    const mu = a.mask | b.mask;
    return { value: asU64(v & ~mu), mask: asU64(mu) };
  }
  function tnumLsh(a, s) {
    if (s >= 64n) return tnumConst(0n);
    return { value: asU64(a.value << s), mask: asU64(a.mask << s) };
  }
  function tnumRsh(a, s) {
    if (s >= 64n) return tnumConst(0n);
    return { value: a.value >> s, mask: a.mask >> s };
  }
  function tnumAdd(a, b) {
    const sm = asU64(a.mask + b.mask);
    const sv = asU64(a.value + b.value);
    const sigma = asU64(sm + sv);
    const chi = sigma ^ sv;
    const mu = chi | a.mask | b.mask;
    return { value: asU64(sv & ~mu), mask: asU64(mu) };
  }
  function tnumSub(a, b) {
    const dv = asU64(a.value - b.value);
    const alpha = asU64(dv + a.mask);
    const beta = asU64(dv - b.mask);
    const chi = alpha ^ beta;
    const mu = chi | a.mask | b.mask;
    return { value: asU64(dv & ~mu), mask: asU64(mu) };
  }
  function tnumIntersect(a, b) {
    const knownBoth = ~a.mask & ~b.mask & U64_MASK;
    if (((a.value ^ b.value) & knownBoth) !== 0n) return null;
    const v = a.value | b.value;
    const mu = a.mask & b.mask;
    return { value: asU64(v & ~mu), mask: asU64(mu) };
  }
  function tnumSubreg(a) {
    return { value: a.value & U32_MASK, mask: a.mask & U32_MASK };
  }
  function tnumStr(t) {
    if (!t) return '';
    return `(0x${t.value.toString(16)}; 0x${t.mask.toString(16)})`;
  }
  function fmtHex(n) {
    const u = asU64(n);
    return u === 0n ? '0' : `0x${u.toString(16)}`;
  }
  function fmtSigned(n) {
    if (n === S64_MIN) return 'S64_MIN';
    if (n === S64_MAX) return 'S64_MAX';
    return n.toString(10);
  }
  function fmtUnsigned(n) {
    if (n === U64_MAX) return 'U64_MAX';
    if (n >= 0x100000n) return `0x${n.toString(16)}`;
    return n.toString(10);
  }

  // Register constructors
  function makeNotInit() {
    return { type: 'NOT_INIT' };
  }
  function makeScalarConst(val) {
    const u = asU64(val);
    const s = asS64(val);
    const u32 = u & U32_MASK;
    return {
      type: 'SCALAR_VALUE',
      umin: u,
      umax: u,
      smin: s,
      smax: s,
      u32_min: u32,
      u32_max: u32,
      tnum: tnumConst(u),
      u32Bounded: false,
    };
  }
  function makeScalarUnknown(widthBits = 64) {
    if (widthBits === 32) {
      return {
        type: 'SCALAR_VALUE',
        umin: 0n,
        umax: U32_MAX,
        smin: 0n,
        smax: U32_MAX,
        u32_min: 0n,
        u32_max: U32_MAX,
        tnum: { value: 0n, mask: U32_MASK },
        u32Bounded: false,
      };
    }
    if (widthBits === 16) {
      return {
        type: 'SCALAR_VALUE',
        umin: 0n,
        umax: 0xffffn,
        smin: 0n,
        smax: 0xffffn,
        u32_min: 0n,
        u32_max: 0xffffn,
        tnum: { value: 0n, mask: 0xffffn },
        u32Bounded: false,
      };
    }
    if (widthBits === 8) {
      return {
        type: 'SCALAR_VALUE',
        umin: 0n,
        umax: 0xffn,
        smin: 0n,
        smax: 0xffn,
        u32_min: 0n,
        u32_max: 0xffn,
        tnum: { value: 0n, mask: 0xffn },
        u32Bounded: false,
      };
    }
    return {
      type: 'SCALAR_VALUE',
      umin: 0n,
      umax: U64_MAX,
      smin: S64_MIN,
      smax: S64_MAX,
      u32_min: 0n,
      u32_max: U32_MAX,
      tnum: tnumUnknown(),
      u32Bounded: false,
    };
  }
  function makeCtx() {
    return { type: 'PTR_TO_CTX', off: 0 };
  }
  function makeStack(off = 0) {
    return { type: 'PTR_TO_STACK', off };
  }
  function makePkt(pktId, off = 0, range = 0, varOff = null) {
    return { type: 'PTR_TO_PACKET', pktId, off, range, varOff: varOff ? { ...varOff } : null };
  }
  function makePktEnd() {
    return { type: 'PTR_TO_PACKET_END', off: 0 };
  }
  function makeMapValueOrNull(ptrId, mapId, mapSize) {
    return { type: 'PTR_TO_MAP_VALUE_OR_NULL', ptrId, mapId, mapSize, off: 0, varOff: null };
  }
  function makeMapValue(ptrId, mapId, mapSize, off = 0, varOff = null) {
    return { type: 'PTR_TO_MAP_VALUE', ptrId, mapId, mapSize, off, varOff: varOff ? { ...varOff } : null };
  }

  function cloneReg(r) {
    if (!r) return makeNotInit();
    const out = { ...r };
    if (r.tnum) out.tnum = { value: r.tnum.value, mask: r.tnum.mask };
    if (r.varOff) out.varOff = { ...r.varOff };
    return out;
  }

  function isScalarEmpty(r) {
    if (!r || r.type !== 'SCALAR_VALUE') return false;
    if (r.empty) return true;
    if (r.umin > r.umax || r.smin > r.smax || r.u32_min > r.u32_max) return true;
    if (r.tnum && (r.umax < r.tnum.value || r.umin > (r.tnum.value | r.tnum.mask))) return true;
    return false;
  }

  function syncScalarBounds(r) {
    if (r.type !== 'SCALAR_VALUE') return r;
    for (let iter = 0; iter < 2; iter += 1) {
      if (r.umin < 0n) r.umin = 0n;
      if (r.umax > U64_MAX) r.umax = U64_MAX;
      if (r.smin < S64_MIN) r.smin = S64_MIN;
      if (r.smax > S64_MAX) r.smax = S64_MAX;
      if (r.u32_min < 0n) r.u32_min = 0n;
      if (r.u32_max > U32_MAX) r.u32_max = U32_MAX;
      if (isScalarEmpty(r)) {
        r.empty = true;
        return r;
      }
      if (r.tnum) {
        const ti = tnumIntersect(r.tnum, tnumFromRange(r.umin, r.umax));
        if (!ti) {
          r.empty = true;
          return r;
        }
        r.tnum = ti;
        r.umin = bigMax(r.umin, r.tnum.value);
        r.umax = bigMin(r.umax, r.tnum.value | r.tnum.mask);
      }
      if (isScalarEmpty(r)) {
        r.empty = true;
        return r;
      }
      // Cross-domain gap elimination when signed range straddles 0
      if (r.smin < 0n && r.smax >= 0n && r.umin > r.smax) r.smax = -1n;
      if (r.smin < 0n && r.smax >= 0n && r.umax < asU64(r.smin)) r.smin = 0n;
      // Sync signed <-> unsigned for non-negative ranges
      if (r.umax <= S64_MAX) {
        r.smin = bigMax(r.smin, r.umin);
        r.smax = bigMin(r.smax, r.umax);
      }
      if (r.smin >= 0n) {
        r.umin = bigMax(r.umin, r.smin);
        r.umax = bigMin(r.umax, r.smax);
      }
      // Sync signed <-> unsigned for negative ranges
      if (r.smax < 0n) {
        r.umin = bigMax(r.umin, asU64(r.smin));
        r.umax = bigMin(r.umax, asU64(r.smax));
      }
      if (r.umin > S64_MAX) {
        r.smin = bigMax(r.smin, asS64(r.umin));
        r.smax = bigMin(r.smax, asS64(r.umax));
      }
      if (r.umax <= U32_MAX) {
        r.u32_min = bigMax(r.u32_min, r.umin);
        r.u32_max = bigMin(r.u32_max, r.umax);
      }
      if (isScalarEmpty(r)) {
        r.empty = true;
        return r;
      }
    }
    if (r.umin === r.umax) {
      r.tnum = tnumConst(r.umin);
      r.smin = asS64(r.umin);
      r.smax = asS64(r.umin);
      r.u32_min = r.umin & U32_MASK;
      r.u32_max = r.umin & U32_MASK;
    }
    return r;
  }

  function snapshotReg(r) {
    if (!r || r.type === 'NOT_INIT') {
      return { type: 'NOT_INIT', smin: '-', smax: '-', umin: '-', umax: '-', info: 'uninitialized' };
    }
    if (r.type === 'SCALAR_VALUE') {
      let info = `tnum=${tnumStr(r.tnum)}`;
      if (r.u32Bounded && r.umax > U32_MAX) {
        info = `u32=[${r.u32_min}..${r.u32_max}] ${info} (upper32 UNBOUNDED!)`;
      } else if (r.u32_min !== 0n || r.u32_max !== U32_MAX) {
        if (r.umax > U32_MAX) {
          info = `u32=[${r.u32_min}..${r.u32_max}] ${info}`;
        }
      }
      return {
        type: 'SCALAR_VALUE',
        smin: fmtSigned(r.smin),
        smax: fmtSigned(r.smax),
        umin: fmtUnsigned(r.umin),
        umax: fmtUnsigned(r.umax),
        info,
      };
    }
    if (r.type === 'PTR_TO_CTX') {
      return { type: r.type, smin: '-', smax: '-', umin: '-', umax: '-', info: `xdp_md off=${r.off}` };
    }
    if (r.type === 'PTR_TO_STACK') {
      return { type: r.type, smin: '-', smax: '-', umin: '-', umax: '-', info: `fp${r.off >= 0 ? `+${r.off}` : r.off}` };
    }
    if (r.type === 'PTR_TO_PACKET') {
      const vPart = r.varOff ? `,var=[${r.varOff.umin}..${fmtUnsigned(r.varOff.umax)}]` : '';
      return {
        type: r.type,
        smin: '-',
        smax: '-',
        umin: '-',
        umax: '-',
        info: `id=${r.pktId},off=${r.off},r=${r.range}${vPart}`,
      };
    }
    if (r.type === 'PTR_TO_PACKET_END') {
      return { type: r.type, smin: '-', smax: '-', umin: '-', umax: '-', info: 'pkt_end' };
    }
    if (r.type === 'PTR_TO_MAP_VALUE_OR_NULL') {
      return {
        type: r.type,
        smin: '-',
        smax: '-',
        umin: '-',
        umax: '-',
        info: `id=${r.ptrId},map=${r.mapId},sz=${r.mapSize} (nullable)`,
      };
    }
    if (r.type === 'PTR_TO_MAP_VALUE') {
      const vPart = r.varOff ? `,var=[${r.varOff.umin}..${fmtUnsigned(r.varOff.umax)}]` : '';
      return {
        type: r.type,
        smin: '-',
        smax: '-',
        umin: '-',
        umax: '-',
        info: `map=${r.mapId},off=${r.off},sz=${r.mapSize}${vPart}`,
      };
    }
    return { type: String(r.type), smin: '-', smax: '-', umin: '-', umax: '-', info: '' };
  }

  function regEqual(a, b) {
    return a.type === b.type && a.smin === b.smin && a.smax === b.smax && a.umin === b.umin && a.umax === b.umax && a.info === b.info;
  }

  function snapshotRegs(regs) {
    return regs.map(snapshotReg);
  }

  function formatRegSummary(r, idx) {
    const s = snapshotReg(r);
    if (s.type === 'NOT_INIT') return `R${idx}=uninit`;
    if (s.type === 'SCALAR_VALUE') {
      if (r.umin === r.umax) return `R${idx}=${r.umin}`;
      return `R${idx}=scalar(umin=${s.umin},umax=${s.umax},smin=${s.smin},smax=${s.smax})`;
    }
    if (s.type === 'PTR_TO_PACKET') return `R${idx}=pkt(${s.info})`;
    if (s.type === 'PTR_TO_PACKET_END') return `R${idx}=pkt_end`;
    if (s.type === 'PTR_TO_MAP_VALUE_OR_NULL') return `R${idx}=map_value_or_null(${s.info})`;
    if (s.type === 'PTR_TO_MAP_VALUE') return `R${idx}=map_value(${s.info})`;
    if (s.type === 'PTR_TO_CTX') return `R${idx}=ctx(${s.info})`;
    if (s.type === 'PTR_TO_STACK') return `R${idx}=${s.info}`;
    return `R${idx}=${s.type}`;
  }

  function maxPacketRange(regs) {
    let best = 0;
    for (let i = 0; i < regs.length; i += 1) {
      if (regs[i].type === 'PTR_TO_PACKET' && regs[i].range > best) best = regs[i].range;
    }
    return best;
  }

  function cloneState(st) {
    return {
      regs: st.regs.map(cloneReg),
      stackInit: new Set(st.stackInit),
      nextPktId: st.nextPktId,
      nextPtrId: st.nextPtrId,
    };
  }

  // Parsing helpers (zero eval/Function)
  function parseReg(token) {
    const t = token.trim().toLowerCase();
    if (t === 'fp') return 10;
    const m = /^r(\d+)$/.exec(t);
    if (!m) return -1;
    const n = Number(m[1]);
    return n >= 0 && n <= 10 ? n : -1;
  }

  function parseImm(token) {
    const t = token.trim();
    const low = t.toLowerCase();
    if (Object.prototype.hasOwnProperty.call(NAMED_CONSTS, low)) {
      return NAMED_CONSTS[low];
    }
    if (/^[+-]?0x[0-9a-f]+$/i.test(t)) {
      return BigInt(t);
    }
    if (/^[+-]?\d+$/.test(t)) {
      return BigInt(t);
    }
    return null;
  }

  function parseMemOperand(token) {
    const m = /^\[\s*([a-zA-Z0-9]+)\s*(?:([+-])\s*(0x[0-9a-fA-F]+|\d+))?\s*\]$/.exec(token.trim());
    if (!m) return null;
    const reg = parseReg(m[1]);
    if (reg < 0) return null;
    let off = 0;
    if (m[2] && m[3]) {
      const mag = Number(BigInt(m[3]));
      if (!Number.isSafeInteger(mag) || mag > 4096) return null;
      off = m[2] === '-' ? -mag : mag;
    }
    return { reg, off };
  }

  function splitOperands(rest) {
    const parts = [];
    let cur = '';
    let bracketDepth = 0;
    for (let i = 0; i < rest.length; i += 1) {
      const ch = rest[i];
      if (ch === '[') bracketDepth += 1;
      else if (ch === ']') bracketDepth = Math.max(0, bracketDepth - 1);
      if (ch === ',' && bracketDepth === 0) {
        parts.push(cur.trim());
        cur = '';
      } else {
        cur += ch;
      }
    }
    if (cur.trim()) parts.push(cur.trim());
    return parts;
  }

  function stripComment(line) {
    const semi = line.indexOf(';');
    const hash = line.indexOf('#');
    let cut = line.length;
    if (semi !== -1 && semi < cut) cut = semi;
    if (hash !== -1 && hash < cut) cut = hash;
    return line.slice(0, cut).trim();
  }

  function assembleProgram(source) {
    if (typeof source !== 'string') {
      return { ok: false, errors: [{ line: 0, text: '', message: 'Program source must be a string' }] };
    }
    if (source.length > MAX_INPUT_CHARS) {
      return { ok: false, errors: [{ line: 0, text: '', message: `Program exceeds ${MAX_INPUT_CHARS} character limit` }] };
    }

    const rawLines = source.split(/\r?\n/);
    const insns = [];
    const labels = Object.create(null);
    const errors = [];
    let nonEmptyCount = 0;

    for (let i = 0; i < rawLines.length; i += 1) {
      const lineNo = i + 1;
      let clean = stripComment(rawLines[i]);
      if (!clean) continue;
      nonEmptyCount += 1;
      if (nonEmptyCount > MAX_LINES) {
        errors.push({ line: lineNo, text: clean, message: `Program exceeds ${MAX_LINES} non-empty lines limit` });
        break;
      }

      // Support label prefix on its own line or before an instruction
      const lblMatch = /^([a-zA-Z_][a-zA-Z0-9_]*)\s*:\s*(.*)$/.exec(clean);
      if (lblMatch) {
        const lblName = lblMatch[1].toLowerCase();
        if (Object.prototype.hasOwnProperty.call(labels, lblName)) {
          errors.push({ line: lineNo, text: clean, message: `Duplicate label '${lblMatch[1]}'` });
          continue;
        }
        labels[lblName] = insns.length;
        clean = lblMatch[2].trim();
        if (!clean) continue;
      }

      if (insns.length >= MAX_INSNS) {
        errors.push({ line: lineNo, text: clean, message: `Program exceeds ${MAX_INSNS} instruction limit` });
        break;
      }

      const tokMatch = /^([a-zA-Z0-9_]+)(?:\s+(.*))?$/.exec(clean);
      if (!tokMatch) {
        errors.push({ line: lineNo, text: clean, message: `Syntax error: '${clean}'` });
        continue;
      }
      const op = tokMatch[1].toLowerCase();
      const rest = (tokMatch[2] || '').trim();
      const args = rest ? splitOperands(rest) : [];

      if (op === 'exit') {
        if (args.length !== 0) {
          errors.push({ line: lineNo, text: clean, message: 'exit takes no operands' });
          continue;
        }
        insns.push({ op: 'exit', line: lineNo, text: clean });
      } else if (op === 'call') {
        if (args.length !== 1) {
          errors.push({ line: lineNo, text: clean, message: 'call expects 1 helper name (e.g. call bpf_map_lookup_elem)' });
          continue;
        }
        const hName = args[0].toLowerCase();
        if (!Object.prototype.hasOwnProperty.call(HELPERS, hName)) {
          errors.push({ line: lineNo, text: clean, message: `Unsupported helper '${args[0]}' (supported: bpf_map_lookup_elem)` });
          continue;
        }
        insns.push({ op: 'call', helper: 'bpf_map_lookup_elem', helperId: HELPERS[hName], line: lineNo, text: clean });
      } else if (op === 'ja') {
        if (args.length !== 1 || !/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(args[0])) {
          errors.push({ line: lineNo, text: clean, message: 'ja expects a label name' });
          continue;
        }
        insns.push({ op: 'ja', targetLabel: args[0].toLowerCase(), line: lineNo, text: clean });
      } else if (ALU_OPS.has(op)) {
        if (args.length !== 2) {
          errors.push({ line: lineNo, text: clean, message: `${op} expects 2 operands: dst, src` });
          continue;
        }
        const dst = parseReg(args[0]);
        if (dst < 0) {
          errors.push({ line: lineNo, text: clean, message: `Invalid destination register '${args[0]}'` });
          continue;
        }
        const srcReg = parseReg(args[1]);
        if (srcReg >= 0) {
          insns.push({ op, kind: 'alu', dst, srcKind: 'reg', srcReg, line: lineNo, text: clean });
        } else {
          const imm = parseImm(args[1]);
          if (imm === null) {
            errors.push({ line: lineNo, text: clean, message: `Invalid source operand '${args[1]}'` });
            continue;
          }
          insns.push({ op, kind: 'alu', dst, srcKind: 'imm', imm, line: lineNo, text: clean });
        }
      } else if (Object.prototype.hasOwnProperty.call(LOAD_SIZES, op)) {
        if (args.length !== 2) {
          errors.push({ line: lineNo, text: clean, message: `${op} expects: dst, [src + off]` });
          continue;
        }
        const dst = parseReg(args[0]);
        const mem = parseMemOperand(args[1]);
        if (dst < 0 || !mem) {
          errors.push({ line: lineNo, text: clean, message: `Invalid operands for ${op}: expected rD, [rS + off]` });
          continue;
        }
        insns.push({ op, kind: 'load', size: LOAD_SIZES[op], dst, srcReg: mem.reg, off: mem.off, line: lineNo, text: clean });
      } else if (Object.prototype.hasOwnProperty.call(STORE_SIZES, op)) {
        if (args.length !== 2) {
          errors.push({ line: lineNo, text: clean, message: `${op} expects: [dst + off], src` });
          continue;
        }
        const mem = parseMemOperand(args[0]);
        if (!mem) {
          errors.push({ line: lineNo, text: clean, message: `Invalid destination memory operand '${args[0]}'` });
          continue;
        }
        const srcReg = parseReg(args[1]);
        if (srcReg >= 0) {
          insns.push({ op, kind: 'store', size: STORE_SIZES[op], dstReg: mem.reg, off: mem.off, srcKind: 'reg', srcReg, line: lineNo, text: clean });
        } else {
          const imm = parseImm(args[1]);
          if (imm === null) {
            errors.push({ line: lineNo, text: clean, message: `Invalid store value '${args[1]}'` });
            continue;
          }
          insns.push({ op, kind: 'store', size: STORE_SIZES[op], dstReg: mem.reg, off: mem.off, srcKind: 'imm', imm, line: lineNo, text: clean });
        }
      } else if (JMP_OPS.has(op)) {
        if (args.length !== 3) {
          errors.push({ line: lineNo, text: clean, message: `${op} expects 3 operands: dst, src, label` });
          continue;
        }
        const dst = parseReg(args[0]);
        if (dst < 0) {
          errors.push({ line: lineNo, text: clean, message: `Invalid register '${args[0]}'` });
          continue;
        }
        if (!/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(args[2])) {
          errors.push({ line: lineNo, text: clean, message: `Invalid jump target label '${args[2]}'` });
          continue;
        }
        const srcReg = parseReg(args[1]);
        if (srcReg >= 0) {
          insns.push({ op, kind: 'jmp', dst, srcKind: 'reg', srcReg, targetLabel: args[2].toLowerCase(), line: lineNo, text: clean });
        } else {
          const imm = parseImm(args[1]);
          if (imm === null) {
            errors.push({ line: lineNo, text: clean, message: `Invalid comparison operand '${args[1]}'` });
            continue;
          }
          insns.push({ op, kind: 'jmp', dst, srcKind: 'imm', imm, targetLabel: args[2].toLowerCase(), line: lineNo, text: clean });
        }
      } else {
        errors.push({ line: lineNo, text: clean, message: `Unknown instruction '${op}'` });
      }
    }

    if (insns.length === 0 && errors.length === 0) {
      errors.push({ line: 0, text: '', message: 'Program is empty' });
    }

    // Resolve labels
    for (let pc = 0; pc < insns.length; pc += 1) {
      const insn = insns[pc];
      if (insn.targetLabel) {
        if (!Object.prototype.hasOwnProperty.call(labels, insn.targetLabel)) {
          errors.push({ line: insn.line, text: insn.text, message: `Undefined label '${insn.targetLabel}'` });
        } else {
          insn.targetPc = labels[insn.targetLabel];
        }
      }
    }

    if (errors.length > 0) {
      return { ok: false, errors, insns: [], labels };
    }
    return { ok: true, errors: [], insns, labels };
  }

  // Flip relational operators for fall-through branch analysis
  function invertJmpOp(base) {
    switch (base) {
      case 'jeq': return 'jne';
      case 'jne': return 'jeq';
      case 'jgt': return 'jle';
      case 'jge': return 'jlt';
      case 'jlt': return 'jge';
      case 'jle': return 'jgt';
      case 'jsgt': return 'jsle';
      case 'jsge': return 'jslt';
      case 'jslt': return 'jsge';
      case 'jsle': return 'jsgt';
      default: return base;
    }
  }

  function propagatePktRange(regs, pktId, newRange) {
    if (newRange <= 0) return;
    for (let i = 0; i < regs.length; i += 1) {
      if (regs[i].type === 'PTR_TO_PACKET' && regs[i].pktId === pktId && !regs[i].varOff) {
        if (newRange > regs[i].range) regs[i].range = newRange;
      }
    }
  }

  function promoteMapPtr(regs, ptrId) {
    for (let i = 0; i < regs.length; i += 1) {
      if (regs[i].type === 'PTR_TO_MAP_VALUE_OR_NULL' && regs[i].ptrId === ptrId) {
        regs[i] = makeMapValue(regs[i].ptrId, regs[i].mapId, regs[i].mapSize, regs[i].off, regs[i].varOff);
      }
    }
  }

  function isImpossibleBranch(base, is32, reg, immVal) {
    if (reg.type !== 'SCALAR_VALUE') return false;
    const u = is32 ? asU32(immVal) : asU64(immVal);
    const s = is32 ? asS32(immVal) : asS64(immVal);
    if (is32) {
      switch (base) {
        case 'jeq': return u < reg.u32_min || u > reg.u32_max;
        case 'jne': return reg.u32_min === reg.u32_max && reg.u32_min === u;
        case 'jgt': return reg.u32_max <= u;
        case 'jge': return reg.u32_max < u;
        case 'jlt': return reg.u32_min >= u;
        case 'jle': return reg.u32_min > u;
        default: return false;
      }
    }
    switch (base) {
      case 'jeq':
        if (reg.tnum && ((u & ~reg.tnum.mask) !== reg.tnum.value)) return true;
        return u < reg.umin || u > reg.umax || s < reg.smin || s > reg.smax;
      case 'jne': return reg.umin === reg.umax && reg.umin === u;
      case 'jgt': return reg.umax <= u;
      case 'jge': return reg.umax < u;
      case 'jlt': return reg.umin >= u;
      case 'jle': return reg.umin > u;
      case 'jsgt': return reg.smax <= s;
      case 'jsge': return reg.smax < s;
      case 'jslt': return reg.smin >= s;
      case 'jsle': return reg.smin > s;
      default: return false;
    }
  }

  function refineScalarBranch(r, base, is32, immVal) {
    if (r.type !== 'SCALAR_VALUE') return r;
    const reg = cloneReg(r);
    if (is32) {
      const u = asU32(immVal);
      if (base === 'jeq') {
        reg.u32_min = bigMax(reg.u32_min, u);
        reg.u32_max = bigMin(reg.u32_max, u);
        reg.u32Bounded = true;
      } else if (base === 'jgt') {
        reg.u32_min = bigMax(reg.u32_min, bigMin(U32_MAX, u + 1n));
      } else if (base === 'jge') {
        reg.u32_min = bigMax(reg.u32_min, u);
      } else if (base === 'jlt') {
        reg.u32_max = bigMin(reg.u32_max, u > 0n ? u - 1n : 0n);
        reg.u32Bounded = true;
      } else if (base === 'jle') {
        reg.u32_max = bigMin(reg.u32_max, u);
        reg.u32Bounded = true;
      } else if (base === 'jslt') {
        reg.u32Bounded = true;
      } else if (base === 'jsle') {
        reg.u32Bounded = true;
      }
      // KEY KERNEL VERIFIER MECHANIC:
      // Only propagate 32-bit bounds into 64-bit umin/umax if upper 32 bits are PROVEN zero!
      if (reg.umax <= U32_MAX) {
        reg.umin = bigMax(reg.umin, reg.u32_min);
        reg.umax = bigMin(reg.umax, reg.u32_max);
        reg.smin = bigMax(reg.smin, reg.umin);
        reg.smax = bigMin(reg.smax, reg.umax);
        reg.u32Bounded = false;
      }
      return syncScalarBounds(reg);
    }

    // 64-bit comparison
    const u = asU64(immVal);
    const s = asS64(immVal);
    switch (base) {
      case 'jeq':
        if (reg.tnum && ((u & ~reg.tnum.mask) !== reg.tnum.value)) {
          reg.empty = true;
          return reg;
        }
        reg.umin = u;
        reg.umax = u;
        reg.smin = s;
        reg.smax = s;
        reg.tnum = tnumConst(u);
        reg.u32_min = u & U32_MASK;
        reg.u32_max = u & U32_MASK;
        reg.u32Bounded = false;
        break;
      case 'jgt':
        reg.umin = bigMax(reg.umin, bigMin(U64_MAX, u + 1n));
        if (reg.umin <= S64_MAX && reg.umax <= S64_MAX) reg.smin = bigMax(reg.smin, reg.umin);
        reg.u32Bounded = false;
        break;
      case 'jge':
        reg.umin = bigMax(reg.umin, u);
        if (reg.umin <= S64_MAX && reg.umax <= S64_MAX) reg.smin = bigMax(reg.smin, reg.umin);
        reg.u32Bounded = false;
        break;
      case 'jlt':
        reg.umax = bigMin(reg.umax, u > 0n ? u - 1n : 0n);
        if (reg.umax <= S64_MAX) {
          reg.smin = bigMax(reg.smin, 0n);
          reg.smax = bigMin(reg.smax, reg.umax);
        }
        reg.u32Bounded = false;
        break;
      case 'jle':
        reg.umax = bigMin(reg.umax, u);
        if (reg.umax <= S64_MAX) {
          reg.smin = bigMax(reg.smin, 0n);
          reg.smax = bigMin(reg.smax, reg.umax);
        }
        reg.u32Bounded = false;
        break;
      case 'jsgt':
        reg.smin = bigMax(reg.smin, bigMin(S64_MAX, s + 1n));
        if (reg.smin >= 0n) {
          reg.umin = bigMax(reg.umin, reg.smin);
          reg.umax = bigMin(reg.umax, reg.smax);
        }
        break;
      case 'jsge':
        reg.smin = bigMax(reg.smin, s);
        if (reg.smin >= 0n) {
          reg.umin = bigMax(reg.umin, reg.smin);
          reg.umax = bigMin(reg.umax, reg.smax);
        }
        break;
      case 'jslt':
        reg.smax = bigMin(reg.smax, bigMax(S64_MIN, s - 1n));
        // Signed < K intentionally does NOT clamp smin >= 0 unless K <= 0
        break;
      case 'jsle':
        reg.smax = bigMin(reg.smax, s);
        // Signed <= K intentionally leaves smin negative if smin was negative!
        break;
      default:
        break;
    }
    return syncScalarBounds(reg);
  }

  function applyAlu(op, dstReg, srcVal, srcIsImm = false) {
    const is32 = op.endsWith('32');
    const base = op.replace(/(64|32)$/, '');

    if (base === 'mov') {
      if (is32) {
        // ALU32 mov zero-extends the lower 32 bits into the full 64-bit register!
        if (srcVal.type !== 'SCALAR_VALUE') return { error: `mov32 cannot move pointer type ${srcVal.type}` };
        const loMin = srcVal.u32_min;
        const loMax = srcVal.u32_max;
        return {
          reg: syncScalarBounds({
            type: 'SCALAR_VALUE',
            umin: loMin,
            umax: loMax,
            smin: loMin,
            smax: loMax,
            u32_min: loMin,
            u32_max: loMax,
            tnum: tnumSubreg(srcVal.tnum),
            u32Bounded: false,
          }),
        };
      }
      return { reg: cloneReg(srcVal) };
    }

    // Pointer + scalar/const arithmetic
    if (dstReg.type === 'PTR_TO_PACKET') {
      if (base === 'add' || base === 'sub') {
        if (srcVal.type !== 'SCALAR_VALUE') {
          return { error: `Pointer arithmetic requires scalar operand, got ${srcVal.type}` };
        }
        if (srcVal.umin === srcVal.umax) {
          const imm = Number(asS64(srcVal.umin));
          const delta = base === 'add' ? imm : -imm;
          if (!Number.isSafeInteger(delta) || Math.abs(delta) > 0xffff) {
            return { error: `R${dstReg.pktId} packet pointer offset ${delta} exceeds verifier limit` };
          }
          const next = cloneReg(dstReg);
          next.off += delta;
          return { reg: next };
        }
        if (srcVal.smin < 0n) {
          if (srcVal.u32Bounded && srcVal.umax > U32_MAX) {
            return {
              error: `ALU32/ALU64 trap: 32-bit compare bounded u32_max=${srcVal.u32_max}, but 64-bit umax is still unbounded (${fmtHex(srcVal.umax)}) — zero-extend via mov32/and64 or use 64-bit jgt`,
            };
          }
          return { error: `math between pkt pointer and register with negative smin (${fmtSigned(srcVal.smin)}) is not allowed; use unsigned bound or bitmask` };
        }
        if (srcVal.umax > 0xffffn) {
          if (srcVal.u32Bounded && srcVal.umax > U32_MAX) {
            return {
              error: `ALU32/ALU64 trap: 32-bit compare bounded u32_max=${srcVal.u32_max}, but 64-bit umax is still unbounded (${fmtHex(srcVal.umax)}) — zero-extend via mov32/and64 or use 64-bit jgt`,
            };
          }
          return { error: `unbounded umax=${fmtHex(srcVal.umax)} for packet pointer arithmetic; add unsigned upper bound first` };
        }
        const next = cloneReg(dstReg);
        next.varOff = {
          umin: (next.varOff ? next.varOff.umin : 0n) + srcVal.umin,
          umax: (next.varOff ? next.varOff.umax : 0n) + srcVal.umax,
          smin: (next.varOff ? next.varOff.smin : 0n) + srcVal.smin,
          smax: (next.varOff ? next.varOff.smax : 0n) + srcVal.smax,
        };
        return { reg: next };
      }
      return { error: `Unsupported ALU op '${op}' on PTR_TO_PACKET` };
    }

    if (dstReg.type === 'PTR_TO_STACK') {
      if ((base === 'add' || base === 'sub') && srcVal.type === 'SCALAR_VALUE' && srcVal.umin === srcVal.umax) {
        const imm = Number(asS64(srcVal.umin));
        const nextOff = dstReg.off + (base === 'add' ? imm : -imm);
        if (nextOff < -STACK_SIZE || nextOff > 0) {
          return { error: `Invalid stack pointer offset fp${nextOff >= 0 ? `+${nextOff}` : nextOff} (valid range: -${STACK_SIZE}..0)` };
        }
        return { reg: makeStack(nextOff) };
      }
      return { error: `Unsupported pointer arithmetic '${op}' on PTR_TO_STACK` };
    }

    if (dstReg.type === 'PTR_TO_MAP_VALUE_OR_NULL') {
      return { error: `R_map pointer arithmetic on 'map_value_or_null' — check != NULL before offsetting` };
    }

    if (dstReg.type === 'PTR_TO_MAP_VALUE') {
      if (base === 'add' && srcVal.type === 'SCALAR_VALUE') {
        if (srcVal.umin === srcVal.umax) {
          const imm = Number(asS64(srcVal.umin));
          if (dstReg.off + imm < 0 || dstReg.off + imm > dstReg.mapSize) {
            return { error: `map_value offset ${dstReg.off + imm} outside map value size (${dstReg.mapSize}B)` };
          }
          const next = cloneReg(dstReg);
          next.off += imm;
          return { reg: next };
        }
        if (srcVal.u32Bounded && srcVal.umax > U32_MAX) {
          return {
            error: `ALU32/ALU64 trap: jgt32 bounded u32_max=${srcVal.u32_max}, but 64-bit umax is still unbounded (${fmtHex(srcVal.umax)}) — zero-extend via mov32/and64 or use 64-bit jgt`,
          };
        }
        if (srcVal.smin < 0n) {
          return {
            error: `min value is negative (smin=${fmtSigned(srcVal.smin)}), either use unsigned bound (jgt) or 'var &= const'`,
          };
        }
        if (srcVal.umax > BigInt(dstReg.mapSize)) {
          return {
            error: `unbounded map_value offset umax=${fmtHex(srcVal.umax)} (map value size=${dstReg.mapSize}B); add unsigned upper bound before pointer math`,
          };
        }
        const next = cloneReg(dstReg);
        next.varOff = {
          umin: (next.varOff ? next.varOff.umin : 0n) + srcVal.umin,
          umax: (next.varOff ? next.varOff.umax : 0n) + srcVal.umax,
          smin: (next.varOff ? next.varOff.smin : 0n) + srcVal.smin,
          smax: (next.varOff ? next.varOff.smax : 0n) + srcVal.smax,
        };
        return { reg: next };
      }
      return { error: `Unsupported ALU op '${op}' on PTR_TO_MAP_VALUE` };
    }

    if (dstReg.type !== 'SCALAR_VALUE' || srcVal.type !== 'SCALAR_VALUE') {
      return { error: `Invalid ALU op '${op}' between ${dstReg.type} and ${srcVal.type}` };
    }

    // Scalar ALU
    const a = cloneReg(dstReg);
    const b = srcVal;
    const isConstB = b.umin === b.umax;

    if (base === 'add') {
      if (a.umin === a.umax && isConstB) {
        const res = is32 ? asU32(a.umin + b.umin) : asU64(a.umin + b.umin);
        return { reg: makeScalarConst(res) };
      }
      if (is32) {
        return { reg: makeScalarUnknown(32) };
      }
      const noWrap = a.umax + b.umax <= U64_MAX;
      a.umin = noWrap ? a.umin + b.umin : 0n;
      a.umax = noWrap ? a.umax + b.umax : U64_MAX;
      const noSignedWrap = (a.smin + b.smin >= S64_MIN) && (a.smax + b.smax <= S64_MAX);
      a.smin = noSignedWrap ? a.smin + b.smin : S64_MIN;
      a.smax = noSignedWrap ? a.smax + b.smax : S64_MAX;
      a.tnum = tnumAdd(a.tnum, b.tnum);
      a.u32_min = 0n;
      a.u32_max = U32_MAX;
      a.u32Bounded = false;
      return { reg: syncScalarBounds(a) };
    }

    if (base === 'sub') {
      if (a.umin === a.umax && isConstB) {
        const res = is32 ? asU32(a.umin - b.umin) : asU64(a.umin - b.umin);
        return { reg: makeScalarConst(res) };
      }
      if (is32) {
        return { reg: makeScalarUnknown(32) };
      }
      if (a.umin >= b.umax) {
        a.umin = a.umin - b.umax;
        a.umax = a.umax - b.umin;
      } else {
        a.umin = 0n;
        a.umax = U64_MAX;
      }
      const noSignedWrap = (a.smin - b.smax >= S64_MIN) && (a.smax - b.smin <= S64_MAX);
      a.smin = noSignedWrap ? a.smin - b.smax : S64_MIN;
      a.smax = noSignedWrap ? a.smax - b.smin : S64_MAX;
      a.tnum = tnumSub(a.tnum, b.tnum);
      a.u32_min = 0n;
      a.u32_max = U32_MAX;
      a.u32Bounded = false;
      return { reg: syncScalarBounds(a) };
    }

    if (base === 'and') {
      const nt = tnumAnd(a.tnum, b.tnum);
      const t = is32 ? tnumSubreg(nt) : nt;
      const umax = bigMin(is32 ? U32_MAX : a.umax, is32 ? U32_MAX : b.umax);
      const maskMax = t.value | t.mask;
      const newUmax = bigMin(umax, maskMax);
      const newUmin = t.value;
      const out = {
        type: 'SCALAR_VALUE',
        umin: newUmin,
        umax: newUmax,
        smin: newUmax <= S64_MAX ? newUmin : S64_MIN,
        smax: newUmax <= S64_MAX ? newUmax : S64_MAX,
        u32_min: newUmin & U32_MASK,
        u32_max: bigMin(U32_MAX, newUmax),
        tnum: t,
        u32Bounded: false,
      };
      return { reg: syncScalarBounds(out) };
    }

    if (base === 'or') {
      const nt = tnumOr(a.tnum, b.tnum);
      const t = is32 ? tnumSubreg(nt) : nt;
      const maxv = t.value | t.mask;
      return {
        reg: syncScalarBounds({
          type: 'SCALAR_VALUE',
          umin: t.value,
          umax: maxv,
          smin: maxv <= S64_MAX ? t.value : S64_MIN,
          smax: maxv <= S64_MAX ? maxv : S64_MAX,
          u32_min: t.value & U32_MASK,
          u32_max: maxv & U32_MASK,
          tnum: t,
          u32Bounded: false,
        }),
      };
    }

    if (base === 'xor') {
      const nt = tnumXor(a.tnum, b.tnum);
      const t = is32 ? tnumSubreg(nt) : nt;
      const maxv = t.value | t.mask;
      return {
        reg: syncScalarBounds({
          type: 'SCALAR_VALUE',
          umin: t.value,
          umax: maxv,
          smin: maxv <= S64_MAX ? t.value : S64_MIN,
          smax: maxv <= S64_MAX ? maxv : S64_MAX,
          u32_min: t.value & U32_MASK,
          u32_max: maxv & U32_MASK,
          tnum: t,
          u32Bounded: false,
        }),
      };
    }

    if (base === 'lsh') {
      const maxShift = is32 ? 32n : 64n;
      if (srcIsImm && (b.smin < 0n || b.umin >= maxShift)) {
        return { error: `invalid shift ${b.smin}` };
      }
      if (isConstB && b.umin < maxShift) {
        const s = b.umin;
        const nt = tnumLsh(a.tnum, s);
        const t = is32 ? tnumSubreg(nt) : nt;
        const maxv = t.value | t.mask;
        return {
          reg: syncScalarBounds({
            type: 'SCALAR_VALUE',
            umin: t.value,
            umax: maxv,
            smin: maxv <= S64_MAX ? t.value : S64_MIN,
            smax: maxv <= S64_MAX ? maxv : S64_MAX,
            u32_min: t.value & U32_MASK,
            u32_max: maxv & U32_MASK,
            tnum: t,
            u32Bounded: false,
          }),
        };
      }
      return { reg: makeScalarUnknown(is32 ? 32 : 64) };
    }

    if (base === 'rsh') {
      const maxShift = is32 ? 32n : 64n;
      if (srcIsImm && (b.smin < 0n || b.umin >= maxShift)) {
        return { error: `invalid shift ${b.smin}` };
      }
      if (isConstB && b.umin < maxShift) {
        const s = b.umin;
        const baseT = is32 ? tnumSubreg(a.tnum) : a.tnum;
        const t = tnumRsh(baseT, s);
        const umax = (is32 ? a.u32_max : a.umax) >> s;
        const umin = (is32 ? a.u32_min : a.umin) >> s;
        return {
          reg: syncScalarBounds({
            type: 'SCALAR_VALUE',
            umin,
            umax,
            smin: umax <= S64_MAX ? umin : S64_MIN,
            smax: umax <= S64_MAX ? umax : S64_MAX,
            u32_min: umin & U32_MASK,
            u32_max: bigMin(U32_MAX, umax),
            tnum: t,
            u32Bounded: false,
          }),
        };
      }
      return { reg: makeScalarUnknown(is32 ? 32 : 64) };
    }

    if (base === 'arsh') {
      const maxShift = is32 ? 32n : 64n;
      if (srcIsImm && (b.smin < 0n || b.umin >= maxShift)) {
        return { error: `invalid shift ${b.smin}` };
      }
      if (isConstB && b.umin === 0n) return { reg: a };
      if (isConstB && b.umin < 64n) {
        const s = b.umin;
        const newSmin = a.smin >> s;
        const newSmax = a.smax >> s;
        const signKnownNeg = a.smax < 0n;
        const signKnownPos = a.smin >= 0n;
        const fillMask = ((1n << s) - 1n) << (64n - s);
        let tv = a.tnum.value >> s;
        let tm = a.tnum.mask >> s;
        if (signKnownNeg) {
          tv |= fillMask;
        } else if (!signKnownPos) {
          tm |= fillMask;
        }
        const t = { value: asU64(tv), mask: asU64(tm & ~tv) };
        const umin = signKnownPos ? newSmin : (signKnownNeg ? asU64(newSmin) : 0n);
        const umax = signKnownPos ? newSmax : (signKnownNeg ? asU64(newSmax) : U64_MAX);
        return {
          reg: syncScalarBounds({
            type: 'SCALAR_VALUE',
            umin,
            umax,
            smin: newSmin,
            smax: newSmax,
            u32_min: 0n,
            u32_max: U32_MAX,
            tnum: t,
            u32Bounded: false,
          }),
        };
      }
      return { reg: makeScalarUnknown(64) };
    }

    return { error: `Unhandled ALU op '${op}'` };
  }

  function verifyProgram(programOrSource, options = {}) {
    const mapSize = Number.isInteger(options.mapSize) && options.mapSize > 0 ? options.mapSize : DEFAULT_MAP_SIZE;
    const assembled = typeof programOrSource === 'string' ? assembleProgram(programOrSource) : programOrSource;
    if (!assembled || !assembled.ok) {
      const errs = (assembled && assembled.errors) || [{ line: 0, text: '', message: 'Invalid program' }];
      const first = errs[0];
      return {
        ok: false,
        phase: 'assemble',
        error: `Assembly error (line ${first.line}): ${first.message}`,
        errorLine: first.line,
        errorPc: -1,
        diag: {
          kernelFn: 'bpf_parse_asm()',
          category: 'ISA / Syntax Validation',
          summary: first.message,
          whyItMatters: 'The kernel only loads well-formed fixed-width 64-bit eBPF instructions; invalid opcodes, operands, or undefined jump targets are rejected before verification begins.',
          fixHint: `Inspect line ${first.line} and verify mnemonic, register names (R0-R10), memory brackets [rS + off], and label spelling.`,
        },
        errors: errs,
        log: errs.map(e => `line ${e.line}: ${e.message}`),
        steps: [],
        exploredInsns: 0,
        branchStates: 0,
      };
    }

    function buildDiagnostic(msg) {
      const m = String(msg || '');
      if (/read-only/i.test(m)) {
        return {
          kernelFn: 'check_reg_arg()',
          category: 'ABI / Stack Isolation',
          summary: m,
          whyItMatters: 'R10 is the read-only frame pointer that anchors the 512-byte kernel stack; modifying it would break stack boundary isolation across helper calls.',
          fixHint: 'Write return values to R0 and temporary values to R2-R9. Never use R10 as an ALU or load destination.',
        };
      }
      if (/ALU32\/ALU64 trap/i.test(m)) {
        return {
          kernelFn: 'adjust_ptr_min_max_vals()',
          category: 'Sub-Register Bounds (CVE-2020-8835 / CVE-2021-3490 class)',
          summary: m,
          whyItMatters: 'Trusting a 32-bit bound (u32_max) during 64-bit pointer arithmetic lets an attacker set the upper 32 bits non-zero (e.g., 0x1_00000005), bypassing bounds checks for out-of-bounds kernel memory R/W.',
          fixHint: 'Use a full 64-bit unsigned comparison (`jgt`) to reject upper-32-bit poison, or explicitly zero-extend/mask (`and64` / `mov32`) when truncation is intended.',
        };
      }
      if (/negative/i.test(m)) {
        return {
          kernelFn: 'adjust_ptr_min_max_vals()',
          category: 'Signed vs Unsigned Interval',
          summary: m,
          whyItMatters: 'A negative signed offset added to a map or packet pointer walks backward before the base of the allocation, leaking or corrupting adjacent kernel memory.',
          fixHint: 'Replace signed `jsgt` with unsigned `jgt` so the verifier proves both smin >= 0 and umax <= limit in one branch.',
        };
      }
      if (/invalid access to packet/i.test(m)) {
        return {
          kernelFn: 'check_packet_access()',
          category: 'Packet Bounds Proof',
          summary: m,
          whyItMatters: 'NIC DMA ring buffers deliver frames of arbitrary runtime length; reading past `data_end` on a truncated runt packet triggers an out-of-bounds kernel read.',
          fixHint: 'Compute `ptr = data + needed_bytes`, compare `jgt ptr, data_end, drop`, and only read within the proven `[data, data_end)` window.',
        };
      }
      if (/map_value_or_null/i.test(m)) {
        return {
          kernelFn: 'check_mem_access()',
          category: 'Nullable Pointer Refinement',
          summary: m,
          whyItMatters: 'bpf_map_lookup_elem() returns NULL on a key miss; dereferencing the pointer without a NULL branch causes an immediate kernel NULL pointer dereference oops.',
          fixHint: 'Immediately guard with `jeq r0, 0, allow` (or `jne r0, 0, hit`) so the verifier promotes R0 to PTR_TO_MAP_VALUE.',
        };
      }
      if (/back-edge|loop/i.test(m)) {
        return {
          kernelFn: 'check_cfg()',
          category: 'DAG Termination Guarantee',
          summary: m,
          whyItMatters: 'XDP programs run in softirq/NAPI context with preemption disabled; an unbounded backward jump would hang the CPU core and drop all network traffic.',
          fixHint: 'Remove the backward jump or unroll bounded header parsing into a directed acyclic graph (DAG).',
        };
      }
      if (/!read_ok/i.test(m)) {
        return {
          kernelFn: 'check_reg_arg()',
          category: 'Uninitialized / Clobbered Register',
          summary: m,
          whyItMatters: 'Reading an uninitialized register or caller-saved R1-R5 after a helper call leaks undefined kernel state or dereferences garbage pointers.',
          fixHint: 'Initialize R0 before `exit`, and keep pointers that must survive `call bpf_map_lookup_elem` in callee-saved R6-R9.',
        };
      }
      if (/uninitialized key|invalid indirect read from stack/i.test(m)) {
        return {
          kernelFn: 'check_stack_range_initialized()',
          category: 'Stack Key Initialization',
          summary: m,
          whyItMatters: 'Passing uninitialized stack bytes to a BPF helper leaks stale kernel stack contents into map lookups or side channels.',
          fixHint: 'Store a full 4-byte key to `[r10 - 4]` with `stxw` before calling `bpf_map_lookup_elem`.',
        };
      }
      return {
        kernelFn: 'do_check()',
        category: 'Verifier Safety Check',
        summary: m,
        whyItMatters: 'The Linux eBPF verifier statically rejects any path whose memory safety, type discipline, or termination cannot be proven.',
        fixHint: 'Inspect the highlighted trace instruction and R0-R10 bounds table to locate the violated invariant.',
      };
    }

    const { insns } = assembled;
    const traceSteps = [];
    const log = [];
    let exploredInsns = 0;
    let branchStates = 0;
    let rejection = null;

    function pushStep(pc, insn, before, after, note, status, accessedRange = null) {
      if (traceSteps.length >= MAX_TRACE_STEPS) return;
      const changedRegs = [];
      for (let i = 0; i < 11; i += 1) {
        if (!regEqual(before[i], after[i])) changedRegs.push(i);
      }
      traceSteps.push({
        stepIdx: traceSteps.length,
        pc,
        line: insn.line,
        text: insn.text,
        regsBefore: before,
        regsAfter: after,
        changedRegs,
        note,
        pktWindow: {
          provenBytes: maxPacketRange(after),
          accessedRange,
        },
        status,
      });
      if (log.length < 180) {
        log.push(`${pc}: ${insn.text} ; ${note}`);
      }
    }

    function fail(pc, insn, st, before, msg, accessedRange = null) {
      const after = snapshotRegs(st.regs);
      pushStep(pc, insn, before, after, `REJECT: ${msg}`, 'error', accessedRange);
      rejection = {
        ok: false,
        phase: 'verify',
        error: `Insn #${pc} (line ${insn.line}): ${msg}`,
        errorLine: insn.line,
        errorPc: pc,
        diag: buildDiagnostic(msg),
        errors: [{ line: insn.line, text: insn.text, message: msg }],
        log,
        steps: traceSteps,
        exploredInsns,
        branchStates,
      };
    }

    function isStackInitialized(st, off, size) {
      for (let b = 0; b < size; b += 1) {
        if (!st.stackInit.has(off + b)) return false;
      }
      return true;
    }

    function markStackInitialized(st, off, size) {
      for (let b = 0; b < size; b += 1) {
        st.stackInit.add(off + b);
      }
    }

    function dfs(startPc, initialState, pathVisited, depth) {
      let pc = startPc;
      const st = cloneState(initialState);
      const localVisited = new Set(pathVisited);

      while (true) {
        if (rejection) return;
        if (pc < 0 || pc >= insns.length) {
          const last = insns[insns.length - 1];
          const snap = snapshotRegs(st.regs);
          fail(insns.length - 1, last, st, snap, 'program falls off the end without exit');
          return;
        }
        if (depth > MAX_PATH_DEPTH || localVisited.size > MAX_PATH_DEPTH) {
          const insn = insns[pc];
          fail(pc, insn, st, snapshotRegs(st.regs), `complexity limit exceeded (max path depth ${MAX_PATH_DEPTH})`);
          return;
        }
        if (localVisited.has(pc)) {
          const insn = insns[pc];
          fail(pc, insn, st, snapshotRegs(st.regs), `back-edge detected at insn #${pc} (unbounded loop rejected)`);
          return;
        }
        exploredInsns += 1;
        if (exploredInsns > MAX_EXPLORED_INSNS) {
          const insn = insns[pc];
          fail(pc, insn, st, snapshotRegs(st.regs), `verifier complexity limit exceeded (${MAX_EXPLORED_INSNS} insns processed)`);
          return;
        }

        localVisited.add(pc);
        const insn = insns[pc];
        const before = snapshotRegs(st.regs);

        if (insn.op === 'exit') {
          const r0 = st.regs[0];
          if (r0.type === 'NOT_INIT') {
            fail(pc, insn, st, before, 'R0 !read_ok at exit — return value must be initialized');
            return;
          }
          if (r0.type !== 'SCALAR_VALUE') {
            fail(pc, insn, st, before, `R0 leaks pointer type ${r0.type} at exit; return an XDP scalar verdict`);
            return;
          }
          pushStep(pc, insn, before, snapshotRegs(st.regs), `exit OK (${formatRegSummary(r0, 0)})`, 'ok');
          return;
        }

        if (insn.op === 'ja') {
          const target = insn.targetPc;
          if (localVisited.has(target)) {
            fail(pc, insn, st, before, `back-edge from insn #${pc} to #${target} (unbounded loop rejected)`);
            return;
          }
          pushStep(pc, insn, before, snapshotRegs(st.regs), `unconditional jump -> #${target}`, 'branch');
          pc = target;
          continue;
        }

        if (insn.op === 'call') {
          // bpf_map_lookup_elem(map_fd=r1, key_ptr=r2)
          if (st.regs[1].type === 'NOT_INIT') {
            fail(pc, insn, st, before, 'R1 !read_ok — pass map fd in R1 (e.g. mov r1, 1)');
            return;
          }
          if (st.regs[1].type !== 'SCALAR_VALUE' || st.regs[1].umin !== st.regs[1].umax) {
            fail(pc, insn, st, before, `R1 type=${st.regs[1].type} expected=map_ptr (pass constant map fd, e.g. mov r1, 1)`);
            return;
          }
          if (st.regs[2].type !== 'PTR_TO_STACK') {
            fail(pc, insn, st, before, `R2 type=${st.regs[2].type} expected PTR_TO_STACK pointing to 4-byte map key`);
            return;
          }
          const keyOff = st.regs[2].off;
          if (keyOff < -STACK_SIZE || keyOff + 4 > 0) {
            fail(pc, insn, st, before, `invalid stack key pointer off=${keyOff} size=4`);
            return;
          }
          if (!isStackInitialized(st, keyOff, 4)) {
            fail(pc, insn, st, before, `invalid indirect read from stack R2 off=${keyOff} size=4 (uninitialized key bytes)`);
            return;
          }
          const mapId = st.regs[1].type === 'SCALAR_VALUE' && st.regs[1].umin === st.regs[1].umax
            ? Number(st.regs[1].umin)
            : 1;
          const ptrId = st.nextPtrId++;
          // Caller-saved R1..R5 are clobbered by the helper call!
          for (let r = 1; r <= 5; r += 1) {
            st.regs[r] = makeNotInit();
          }
          st.regs[0] = makeMapValueOrNull(ptrId, mapId, mapSize);
          pushStep(
            pc,
            insn,
            before,
            snapshotRegs(st.regs),
            `R0=map_value_or_null(id=${ptrId},map=${mapId},sz=${mapSize}); caller-saved R1-R5 clobbered`,
            'ok'
          );
          pc += 1;
          continue;
        }

        if (insn.kind === 'alu') {
          if (insn.dst === 10) {
            fail(pc, insn, st, before, 'frame pointer R10 is read-only');
            return;
          }
          const isMov = insn.op === 'mov' || insn.op === 'mov64' || insn.op === 'mov32';
          if (!isMov && st.regs[insn.dst].type === 'NOT_INIT') {
            fail(pc, insn, st, before, `R${insn.dst} !read_ok (uninitialized register)`);
            return;
          }
          let srcVal;
          if (insn.srcKind === 'reg') {
            if (st.regs[insn.srcReg].type === 'NOT_INIT') {
              fail(pc, insn, st, before, `R${insn.srcReg} !read_ok (uninitialized register)`);
              return;
            }
            srcVal = st.regs[insn.srcReg];
          } else {
            // In Linux struct bpf_insn, only mov/mov64 uses LD_IMM64; all other ALU immediates are signed 32-bit sign-extended to 64 bits.
            const isMov64 = insn.op === 'mov' || insn.op === 'mov64';
            srcVal = makeScalarConst(isMov64 ? insn.imm : asS32(insn.imm));
          }

          const res = applyAlu(insn.op, isMov ? makeScalarConst(0n) : st.regs[insn.dst], srcVal, insn.srcKind === 'imm');
          if (res.error) {
            fail(pc, insn, st, before, res.error);
            return;
          }
          st.regs[insn.dst] = res.reg;
          pushStep(pc, insn, before, snapshotRegs(st.regs), formatRegSummary(res.reg, insn.dst), 'ok');
          pc += 1;
          continue;
        }

        if (insn.kind === 'load') {
          if (insn.dst === 10) {
            fail(pc, insn, st, before, 'frame pointer R10 is read-only');
            return;
          }
          const base = st.regs[insn.srcReg];
          if (base.type === 'NOT_INIT') {
            fail(pc, insn, st, before, `R${insn.srcReg} !read_ok (uninitialized base pointer)`);
            return;
          }
          if (base.type === 'PTR_TO_CTX') {
            const off = base.off + insn.off;
            if (insn.size === 4 && off === 0) {
              const pid = st.nextPktId++;
              st.regs[insn.dst] = makePkt(pid, 0, 0);
            } else if (insn.size === 4 && off === 4) {
              st.regs[insn.dst] = makePktEnd();
            } else if (insn.size === 4 && off === 8) {
              st.regs[insn.dst] = makeScalarUnknown(32);
            } else {
              fail(pc, insn, st, before, `invalid bpf_context access off=${off} size=${insn.size} (xdp_md: data=+0, data_end=+4, data_meta=+8 as u32)`);
              return;
            }
            pushStep(pc, insn, before, snapshotRegs(st.regs), formatRegSummary(st.regs[insn.dst], insn.dst), 'ok');
            pc += 1;
            continue;
          }
          if (base.type === 'PTR_TO_PACKET') {
            const minOff = base.off + insn.off;
            const maxVar = base.varOff ? Number(base.varOff.umax) : 0;
            const maxEnd = base.off + maxVar + insn.off + insn.size;
            const acc = { start: Math.max(0, minOff), end: Math.max(0, maxEnd), size: insn.size };
            if (minOff < 0 || maxEnd > base.range) {
              fail(
                pc,
                insn,
                st,
                before,
                `invalid access to packet, off=${minOff} size=${insn.size}, R${insn.srcReg}(id=${base.pktId},off=${base.off},r=${base.range}) — guard (data + ${maxEnd}) <= data_end first`,
                acc
              );
              return;
            }
            st.regs[insn.dst] = makeScalarUnknown(insn.size * 8);
            pushStep(pc, insn, before, snapshotRegs(st.regs), `pkt[${minOff}..${maxEnd}) OK -> ${formatRegSummary(st.regs[insn.dst], insn.dst)}`, 'ok', acc);
            pc += 1;
            continue;
          }
          if (base.type === 'PTR_TO_MAP_VALUE_OR_NULL') {
            fail(pc, insn, st, before, `R${insn.srcReg} invalid mem access 'map_value_or_null' — prove R${insn.srcReg} != 0 before dereferencing`);
            return;
          }
          if (base.type === 'PTR_TO_MAP_VALUE') {
            if (base.varOff && base.varOff.smin < 0n) {
              fail(pc, insn, st, before, `R${insn.srcReg} min value is negative (smin=${fmtSigned(base.varOff.smin)}), use unsigned bound`);
              return;
            }
            const minOff = base.off + insn.off;
            const maxVar = base.varOff ? base.varOff.umax : 0n;
            const maxEnd = BigInt(base.off + insn.off + insn.size) + maxVar;
            if (minOff < 0 || maxEnd > BigInt(base.mapSize)) {
              fail(pc, insn, st, before, `invalid access to map value, value_size=${base.mapSize} off=${minOff} size=${insn.size} (maxEnd=${maxEnd})`);
              return;
            }
            st.regs[insn.dst] = makeScalarUnknown(insn.size * 8);
            pushStep(pc, insn, before, snapshotRegs(st.regs), `map[${minOff}..${maxEnd}) OK -> ${formatRegSummary(st.regs[insn.dst], insn.dst)}`, 'ok');
            pc += 1;
            continue;
          }
          if (base.type === 'PTR_TO_STACK') {
            const off = base.off + insn.off;
            if (off < -STACK_SIZE || off + insn.size > 0) {
              fail(pc, insn, st, before, `invalid stack read off=${off} size=${insn.size}`);
              return;
            }
            if (!isStackInitialized(st, off, insn.size)) {
              fail(pc, insn, st, before, `invalid read from uninitialized stack fp${off} size=${insn.size}`);
              return;
            }
            st.regs[insn.dst] = makeScalarUnknown(insn.size * 8);
            pushStep(pc, insn, before, snapshotRegs(st.regs), `stack[${off}..${off + insn.size}) -> ${formatRegSummary(st.regs[insn.dst], insn.dst)}`, 'ok');
            pc += 1;
            continue;
          }
          fail(pc, insn, st, before, `R${insn.srcReg} invalid mem access '${base.type}'`);
          return;
        }

        if (insn.kind === 'store') {
          const base = st.regs[insn.dstReg];
          if (base.type === 'NOT_INIT') {
            fail(pc, insn, st, before, `R${insn.dstReg} !read_ok (uninitialized destination pointer)`);
            return;
          }
          if (insn.srcKind === 'reg' && st.regs[insn.srcReg].type === 'NOT_INIT') {
            fail(pc, insn, st, before, `R${insn.srcReg} !read_ok (uninitialized source register)`);
            return;
          }
          if (base.type === 'PTR_TO_STACK') {
            const off = base.off + insn.off;
            if (off < -STACK_SIZE || off + insn.size > 0) {
              fail(pc, insn, st, before, `invalid stack write off=${off} size=${insn.size}`);
              return;
            }
            markStackInitialized(st, off, insn.size);
            pushStep(pc, insn, before, snapshotRegs(st.regs), `stack[${off}..${off + insn.size}) initialized`, 'ok');
            pc += 1;
            continue;
          }
          if (base.type === 'PTR_TO_MAP_VALUE_OR_NULL') {
            fail(pc, insn, st, before, `R${insn.dstReg} invalid mem access 'map_value_or_null' — missing NULL check`);
            return;
          }
          if (base.type === 'PTR_TO_MAP_VALUE') {
            const minOff = base.off + insn.off;
            const maxVar = base.varOff ? base.varOff.umax : 0n;
            const maxEnd = BigInt(base.off + insn.off + insn.size) + maxVar;
            if (minOff < 0 || maxEnd > BigInt(base.mapSize)) {
              fail(pc, insn, st, before, `invalid write to map value, value_size=${base.mapSize} off=${minOff} size=${insn.size}`);
              return;
            }
            pushStep(pc, insn, before, snapshotRegs(st.regs), `map[${minOff}..${maxEnd}) write OK`, 'ok');
            pc += 1;
            continue;
          }
          fail(pc, insn, st, before, `R${insn.dstReg} store to '${base.type}' is not allowed in this lab`);
          return;
        }

        if (insn.kind === 'jmp') {
          const rA = st.regs[insn.dst];
          if (rA.type === 'NOT_INIT') {
            fail(pc, insn, st, before, `R${insn.dst} !read_ok in branch condition`);
            return;
          }
          const isRegCmp = insn.srcKind === 'reg';
          const rB = isRegCmp ? st.regs[insn.srcReg] : makeScalarConst(asS32(insn.imm));
          if (isRegCmp && rB.type === 'NOT_INIT') {
            fail(pc, insn, st, before, `R${insn.srcReg} !read_ok in branch condition`);
            return;
          }
          const is32 = insn.op.endsWith('32');
          const base = insn.op.replace(/32$/, '');
          const inv = invertJmpOp(base);

          const takenSt = cloneState(st);
          const fallSt = cloneState(st);
          let takenPossible = true;
          let fallPossible = true;
          let note = `branch -> #${insn.targetPc} (taken) / #${pc + 1} (fallthrough)`;

          // Packet pointer bounds proof: try_match_pkt_pointers / find_good_pkt_pointers
          if (rA.type === 'PTR_TO_PACKET' && rB.type === 'PTR_TO_PACKET_END' && !rA.varOff) {
            if (base === 'jgt') {
              propagatePktRange(fallSt.regs, rA.pktId, rA.off);
              note = `fallthrough proves pkt range >= ${rA.off}B (id=${rA.pktId})`;
            } else if (base === 'jge') {
              const rStrict = rA.off >= 0 ? rA.off + 1 : 0;
              propagatePktRange(fallSt.regs, rA.pktId, rStrict);
              note = `fallthrough proves pkt range >= ${rStrict}B (id=${rA.pktId})`;
            } else if (base === 'jle') {
              propagatePktRange(takenSt.regs, rA.pktId, rA.off);
              note = `taken branch proves pkt range >= ${rA.off}B (id=${rA.pktId})`;
            } else if (base === 'jlt') {
              const rStrict = rA.off >= 0 ? rA.off + 1 : 0;
              propagatePktRange(takenSt.regs, rA.pktId, rStrict);
              note = `taken branch proves pkt range >= ${rStrict}B (id=${rA.pktId})`;
            }
          } else if (rA.type === 'PTR_TO_PACKET_END' && rB.type === 'PTR_TO_PACKET' && !rB.varOff) {
            if (base === 'jlt') {
              propagatePktRange(fallSt.regs, rB.pktId, rB.off);
              note = `fallthrough proves pkt range >= ${rB.off}B (id=${rB.pktId})`;
            } else if (base === 'jle') {
              const rStrict = rB.off >= 0 ? rB.off + 1 : 0;
              propagatePktRange(fallSt.regs, rB.pktId, rStrict);
              note = `fallthrough proves pkt range >= ${rStrict}B (id=${rB.pktId})`;
            } else if (base === 'jge') {
              propagatePktRange(takenSt.regs, rB.pktId, rB.off);
              note = `taken branch proves pkt range >= ${rB.off}B (id=${rB.pktId})`;
            } else if (base === 'jgt') {
              const rStrict = rB.off >= 0 ? rB.off + 1 : 0;
              propagatePktRange(takenSt.regs, rB.pktId, rStrict);
              note = `taken branch proves pkt range >= ${rStrict}B (id=${rB.pktId})`;
            }
          } else if (rA.type === 'PTR_TO_MAP_VALUE_OR_NULL' && rB.type === 'SCALAR_VALUE' && rB.umin === 0n && rB.umax === 0n) {
            if (base === 'jeq') {
              promoteMapPtr(fallSt.regs, rA.ptrId);
              takenSt.regs[insn.dst] = makeScalarConst(0n);
              note = `NULL check: fallthrough refines R${insn.dst} -> PTR_TO_MAP_VALUE`;
            } else if (base === 'jne') {
              promoteMapPtr(takenSt.regs, rA.ptrId);
              fallSt.regs[insn.dst] = makeScalarConst(0n);
              note = `NULL check: taken branch refines R${insn.dst} -> PTR_TO_MAP_VALUE`;
            }
          } else if (rA.type === 'SCALAR_VALUE' && rB.type === 'SCALAR_VALUE' && rB.umin === rB.umax) {
            takenPossible = !isImpossibleBranch(base, is32, rA, rB.umin);
            fallPossible = !isImpossibleBranch(inv, is32, rA, rB.umin);
            if (takenPossible) {
              takenSt.regs[insn.dst] = refineScalarBranch(takenSt.regs[insn.dst], base, is32, rB.umin);
              if (takenSt.regs[insn.dst].empty) takenPossible = false;
            }
            if (fallPossible) {
              fallSt.regs[insn.dst] = refineScalarBranch(fallSt.regs[insn.dst], inv, is32, rB.umin);
              if (fallSt.regs[insn.dst].empty) fallPossible = false;
            }
            if (is32 && fallPossible) {
              note = `ALU32 cmp: fallthrough u32=[${fallSt.regs[insn.dst].u32_min}..${fallSt.regs[insn.dst].u32_max}], 64-bit umax=${fmtUnsigned(fallSt.regs[insn.dst].umax)}`;
            } else if (fallPossible) {
              note = `fallthrough: ${formatRegSummary(fallSt.regs[insn.dst], insn.dst)}`;
            } else if (takenPossible) {
              note = `always taken -> #${insn.targetPc}`;
            } else {
              note = 'unreachable branch pruned';
            }
          } else if (rA.type === 'SCALAR_VALUE' && rB.type === 'SCALAR_VALUE' && rA.umin === rA.umax) {
            // Immediate on left side isn't standard BPF, leave conservative
            note = 'scalar reg/reg compare';
          }

          if (takenPossible && localVisited.has(insn.targetPc)) {
            fail(pc, insn, st, before, `back-edge from insn #${pc} to #${insn.targetPc} (unbounded loop rejected)`);
            return;
          }

          pushStep(pc, insn, before, snapshotRegs(fallPossible ? fallSt.regs : takenSt.regs), note, 'branch');

          if (takenPossible && fallPossible) {
            branchStates += 1;
            if (branchStates > MAX_BRANCH_STATES) {
              fail(pc, insn, st, before, `verifier complexity limit exceeded (${MAX_BRANCH_STATES} branch states)`);
              return;
            }
            dfs(insn.targetPc, takenSt, localVisited, depth + 1);
            if (rejection) return;
            // Continue fall-through inline
            dfs(pc + 1, fallSt, localVisited, depth + 1);
            return;
          }
          if (takenPossible) {
            dfs(insn.targetPc, takenSt, localVisited, depth + 1);
            return;
          }
          if (fallPossible) {
            dfs(pc + 1, fallSt, localVisited, depth + 1);
            return;
          }
          return;
        }
      }
    }

    const init = {
      regs: [
        makeNotInit(),
        makeCtx(),
        makeNotInit(),
        makeNotInit(),
        makeNotInit(),
        makeNotInit(),
        makeNotInit(),
        makeNotInit(),
        makeNotInit(),
        makeNotInit(),
        makeStack(0),
      ],
      stackInit: new Set(),
      nextPktId: 1,
      nextPtrId: 1,
    };

    dfs(0, init, new Set(), 0);

    if (rejection) return rejection;
    return {
      ok: true,
      phase: 'done',
      error: null,
      errorLine: -1,
      errorPc: -1,
      diag: null,
      errors: [],
      log,
      steps: traceSteps,
      exploredInsns,
      branchStates,
    };
  }

  // Concrete XDP packet builder (produces real big-endian wire frames)
  function parseIp4(ip) {
    return ip.split('.').map(x => Number(x) & 0xff);
  }

  function buildPacket(spec = {}) {
    const ethType = spec.ethType !== undefined ? spec.ethType : 0x0800;
    const proto = spec.proto !== undefined ? spec.proto : 6;
    const srcIp = parseIp4(spec.srcIp || '203.0.113.10');
    const dstIp = parseIp4(spec.dstIp || '192.0.2.1');
    const srcPort = spec.srcPort !== undefined ? spec.srcPort : 51234;
    const dstPort = spec.dstPort !== undefined ? spec.dstPort : 443;
    const totalLen = Math.max(14, spec.length || 54);

    const bytes = new Uint8Array(totalLen);
    // Dst MAC: 02:00:00:00:00:01, Src MAC: 02:00:00:00:00:02
    bytes[0] = 0x02; bytes[5] = 0x01;
    bytes[6] = 0x02; bytes[11] = 0x02;
    bytes[12] = (ethType >> 8) & 0xff;
    bytes[13] = ethType & 0xff;

    if (spec.rawU64At14 !== undefined && totalLen >= 22) {
      let v = BigInt(spec.rawU64At14) & U64_MASK;
      for (let i = 0; i < 8; i += 1) {
        bytes[14 + i] = Number((v >> BigInt(i * 8)) & 0xffn);
      }
    } else if (ethType === 0x0800 && totalLen >= 34) {
      bytes[14] = 0x45; // IPv4, IHL=5 (20B)
      bytes[15] = 0x00;
      const ipLen = totalLen - 14;
      bytes[16] = (ipLen >> 8) & 0xff;
      bytes[17] = ipLen & 0xff;
      bytes[22] = 64; // TTL
      bytes[23] = proto & 0xff;
      bytes[26] = srcIp[0]; bytes[27] = srcIp[1]; bytes[28] = srcIp[2]; bytes[29] = srcIp[3];
      bytes[30] = dstIp[0]; bytes[31] = dstIp[1]; bytes[32] = dstIp[2]; bytes[33] = dstIp[3];
      if (totalLen >= 38) {
        bytes[34] = (srcPort >> 8) & 0xff;
        bytes[35] = srcPort & 0xff;
        bytes[36] = (dstPort >> 8) & 0xff;
        bytes[37] = dstPort & 0xff;
      }
    }

    if (spec.truncateTo !== undefined && spec.truncateTo < bytes.length) {
      return bytes.slice(0, Math.max(0, spec.truncateTo));
    }
    return bytes;
  }

  function ip4ToLeU32(ip) {
    const o = parseIp4(ip);
    return ((o[0]) | (o[1] << 8) | (o[2] << 16) | (o[3] << 24)) >>> 0;
  }

  function readMemLe(buf, off, size) {
    if (off < 0 || off + size > buf.length) return null;
    let out = 0n;
    for (let i = 0; i < size; i += 1) {
      out |= BigInt(buf[off + i]) << BigInt(i * 8);
    }
    return out;
  }

  function writeMemLe(buf, off, size, val) {
    if (off < 0 || off + size > buf.length) return false;
    const u = asU64(val);
    for (let i = 0; i < size; i += 1) {
      buf[off + i] = Number((u >> BigInt(i * 8)) & 0xffn);
    }
    return true;
  }

  function evalCond(base, is32, a, b) {
    const ua = is32 ? asU32(a) : asU64(a);
    const ub = is32 ? asU32(b) : asU64(b);
    const sa = is32 ? asS32(a) : asS64(a);
    const sb = is32 ? asS32(b) : asS64(b);
    switch (base) {
      case 'jeq': return ua === ub;
      case 'jne': return ua !== ub;
      case 'jgt': return ua > ub;
      case 'jge': return ua >= ub;
      case 'jlt': return ua < ub;
      case 'jle': return ua <= ub;
      case 'jsgt': return sa > sb;
      case 'jsge': return sa >= sb;
      case 'jslt': return sa < sb;
      case 'jsle': return sa <= sb;
      default: return false;
    }
  }

  function runSinglePacket(insns, pktBytes, mapStore = {}) {
    const CTX_BASE = 0x1000n;
    const PKT_BASE = 0x10000n;
    const PKT_END = PKT_BASE + BigInt(pktBytes.length);
    const STACK_BASE = 0x200000n; // fp = top of 512B stack
    const MAP_BASE = 0x300000n;
    const MAP_STRIDE = 0x1000n;

    const stackBuf = new Uint8Array(STACK_SIZE);
    const activeMaps = [];

    const regs = new Array(11).fill(0n);
    regs[1] = CTX_BASE;
    regs[10] = STACK_BASE;

    let pc = 0;
    let steps = 0;

    function readAddr(addr, size) {
      if (addr >= CTX_BASE && addr < CTX_BASE + 16n) {
        const off = Number(addr - CTX_BASE);
        if (off === 0 && size === 4) return PKT_BASE;
        if (off === 4 && size === 4) return PKT_END;
        if (off === 8 && size === 4) return PKT_BASE;
        return null;
      }
      if (addr >= PKT_BASE && addr + BigInt(size) <= PKT_END) {
        return readMemLe(pktBytes, Number(addr - PKT_BASE), size);
      }
      if (addr >= STACK_BASE - BigInt(STACK_SIZE) && addr + BigInt(size) <= STACK_BASE) {
        return readMemLe(stackBuf, Number(addr - (STACK_BASE - BigInt(STACK_SIZE))), size);
      }
      if (addr >= MAP_BASE) {
        const idx = Number((addr - MAP_BASE) / MAP_STRIDE);
        const off = Number((addr - MAP_BASE) % MAP_STRIDE);
        const buf = activeMaps[idx];
        if (!buf) return null;
        return readMemLe(buf, off, size);
      }
      return null;
    }

    function writeAddr(addr, size, val) {
      if (addr >= STACK_BASE - BigInt(STACK_SIZE) && addr + BigInt(size) <= STACK_BASE) {
        return writeMemLe(stackBuf, Number(addr - (STACK_BASE - BigInt(STACK_SIZE))), size, val);
      }
      if (addr >= MAP_BASE) {
        const idx = Number((addr - MAP_BASE) / MAP_STRIDE);
        const off = Number((addr - MAP_BASE) % MAP_STRIDE);
        const buf = activeMaps[idx];
        if (!buf) return false;
        return writeMemLe(buf, off, size, val);
      }
      return false;
    }

    while (steps < MAX_EXEC_STEPS) {
      if (pc < 0 || pc >= insns.length) return { verdict: 0, steps, fault: 'fell off end' };
      const insn = insns[pc];
      steps += 1;

      if (insn.op === 'exit') {
        const v = Number(asU32(regs[0]));
        return { verdict: v, steps, fault: null };
      }
      if (insn.op === 'ja') {
        pc = insn.targetPc;
        continue;
      }
      if (insn.op === 'call') {
        const mapId = String(Number(asU32(regs[1])));
        const keyRaw = readAddr(regs[2], 4);
        const table = mapStore[mapId] || {};
        const keyHex = keyRaw === null ? '' : String(Number(asU32(keyRaw)));
        if (Object.prototype.hasOwnProperty.call(table, keyHex)) {
          const valArr = table[keyHex];
          const valBuf = new Uint8Array(DEFAULT_MAP_SIZE);
          if (Array.isArray(valArr)) {
            for (let i = 0; i < Math.min(valArr.length, DEFAULT_MAP_SIZE); i += 1) {
              valBuf[i] = valArr[i] & 0xff;
            }
          } else {
            valBuf[0] = Number(valArr) & 0xff;
          }
          const idx = activeMaps.length;
          activeMaps.push(valBuf);
          regs[0] = MAP_BASE + BigInt(idx) * MAP_STRIDE;
        } else {
          regs[0] = 0n;
        }
        // Clobber caller-saved R1..R5 with poison to surface bugs even concretely
        for (let r = 1; r <= 5; r += 1) regs[r] = 0xdeadbeefdeadbeefn;
        pc += 1;
        continue;
      }
      if (insn.kind === 'alu') {
        const is32 = insn.op.endsWith('32');
        const base = insn.op.replace(/(64|32)$/, '');
        const a = regs[insn.dst];
        const isMov64 = insn.op === 'mov' || insn.op === 'mov64';
        const b = insn.srcKind === 'reg' ? regs[insn.srcReg] : asU64(isMov64 ? insn.imm : asS32(insn.imm));
        let res = a;
        if (base === 'mov') res = is32 ? asU32(b) : asU64(b);
        else if (base === 'add') res = is32 ? asU32(a + b) : asU64(a + b);
        else if (base === 'sub') res = is32 ? asU32(a - b) : asU64(a - b);
        else if (base === 'and') res = is32 ? asU32(a & b) : asU64(a & b);
        else if (base === 'or') res = is32 ? asU32(a | b) : asU64(a | b);
        else if (base === 'xor') res = is32 ? asU32(a ^ b) : asU64(a ^ b);
        else if (base === 'lsh') res = is32 ? asU32(asU32(a) << (b & 31n)) : asU64(a << (b & 63n));
        else if (base === 'rsh') res = is32 ? asU32(asU32(a) >> (b & 31n)) : asU64(a >> (b & 63n));
        else if (base === 'arsh') res = asU64(asS64(a) >> (b & 63n));
        regs[insn.dst] = res;
        pc += 1;
        continue;
      }
      if (insn.kind === 'load') {
        const addr = asU64(regs[insn.srcReg] + BigInt(insn.off));
        const val = readAddr(addr, insn.size);
        if (val === null) return { verdict: 0, steps, fault: `OOB read at ${fmtHex(addr)} size=${insn.size}` };
        regs[insn.dst] = val;
        pc += 1;
        continue;
      }
      if (insn.kind === 'store') {
        const addr = asU64(regs[insn.dstReg] + BigInt(insn.off));
        const val = insn.srcKind === 'reg' ? regs[insn.srcReg] : asU64(insn.imm);
        if (!writeAddr(addr, insn.size, val)) return { verdict: 0, steps, fault: `OOB write at ${fmtHex(addr)} size=${insn.size}` };
        pc += 1;
        continue;
      }
      if (insn.kind === 'jmp') {
        const is32 = insn.op.endsWith('32');
        const base = insn.op.replace(/32$/, '');
        const b = insn.srcKind === 'reg' ? regs[insn.srcReg] : asU64(asS32(insn.imm));
        if (evalCond(base, is32, regs[insn.dst], b)) {
          pc = insn.targetPc;
        } else {
          pc += 1;
        }
        continue;
      }
    }
    return { verdict: 0, steps, fault: 'execution step limit exceeded' };
  }

  function runXdpProgram(programOrSource, packets, mapStore = {}) {
    const assembled = typeof programOrSource === 'string' ? assembleProgram(programOrSource) : programOrSource;
    if (!assembled || !assembled.ok) {
      return {
        allPassed: false,
        results: (packets || []).map(p => ({
          name: p.name,
          summary: p.summary,
          len: p.bytes.length,
          verdict: -1,
          verdictName: 'ASSEMBLE_ERR',
          expected: p.expected,
          expectedName: XDP_VERDICTS[p.expected] || String(p.expected),
          passed: false,
          steps: 0,
        })),
      };
    }

    const results = (packets || []).map(p => {
      const exec = runSinglePacket(assembled.insns, p.bytes, mapStore);
      const verdictName = exec.fault ? `FAULT (${exec.fault})` : (XDP_VERDICTS[exec.verdict] || `RET(${exec.verdict})`);
      return {
        name: p.name,
        summary: p.summary,
        len: p.bytes.length,
        verdict: exec.verdict,
        verdictName,
        expected: p.expected,
        expectedName: XDP_VERDICTS[p.expected] || String(p.expected),
        passed: !exec.fault && exec.verdict === p.expected,
        steps: exec.steps,
      };
    });

    return {
      allPassed: results.length > 0 && results.every(r => r.passed),
      results,
    };
  }

  function byteRegion(offset, len) {
    if (offset >= 12 && offset <= 13) return 'ethtype';
    if (offset < 14) return 'eth';
    if (len >= 34 && offset === 23) return 'proto';
    if (len >= 34 && offset >= 26 && offset <= 29) return 'srcip';
    if (len >= 38 && offset >= 34 && offset <= 37) return 'l4';
    if (len >= 22 && offset < 34) return 'l3';
    return 'payload';
  }

  function formatPacketHex(bytes) {
    const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || []);
    const rows = [];
    for (let off = 0; off < arr.length; off += 16) {
      const cells = [];
      for (let i = 0; i < 16 && off + i < arr.length; i += 1) {
        const idx = off + i;
        cells.push({
          offset: idx,
          hex: arr[idx].toString(16).padStart(2, '0'),
          region: byteRegion(idx, arr.length),
        });
      }
      rows.push({
        offset: off.toString(16).padStart(4, '0'),
        cells,
      });
    }
    return rows;
  }

  // 6 Progressive Hands-On eBPF Verifier & XDP Missions
  const BLOCKED_IP = '198.51.100.66';
  const BLOCKED_IP_KEY = String(ip4ToLeU32(BLOCKED_IP));

  const EBPF_MISSIONS = [
    {
      id: 1,
      code: 'M1',
      title: 'Register ABI & R10 Discipline',
      difficulty: 'EASY',
      shortDesc: 'Fix a read-only frame pointer write and uninitialized R0 return value.',
      goal: 'Make the minimal XDP program pass the verifier and return XDP_PASS (2) in R0 without modifying R10.',
      mechanic: 'eBPF exposes 11 64-bit registers: R0 (return value), R1-R5 (args/caller-saved), R6-R9 (callee-saved), and R10 (read-only frame pointer). Every register except R1 and R10 starts as NOT_INIT.',
      pitfall: 'Writing to R10 is always illegal because it guards stack isolation, and exiting with R0=NOT_INIT leaks undefined stack/register garbage back to the kernel driver.',
      hint: 'Remove `mov r10, 2` and initialize `mov r0, 2` (or `mov r0, XDP_PASS`) before `exit`.',
      takeaway: 'Every XDP path must exit with a proven scalar verdict in R0 while leaving the frame pointer R10 untouched.',
      cEquivalent: [
        'SEC("xdp")',
        'int xdp_pass_all(struct xdp_md *ctx) {',
        '    return XDP_PASS; /* lowered to: mov r0, 2; exit */',
        '}',
      ].join('\n'),
      expectedRejectPattern: 'read-only|R0 !read_ok',
      mapStore: {},
      starterCode: [
        '; Mission 1: Minimal XDP program',
        '; Bug: tries to write read-only R10 and leaves R0 uninitialized',
        'mov r10, 2',
        'exit',
      ].join('\n'),
      solutionCode: [
        '; Return XDP_PASS (2) cleanly in R0',
        'mov r0, XDP_PASS',
        'exit',
      ].join('\n'),
      packets: [
        {
          name: 'HTTPS TCP:443',
          summary: 'IPv4 TCP 203.0.113.10 -> 192.0.2.1:443',
          bytes: buildPacket({ ethType: 0x0800, proto: 6, dstPort: 443, length: 54 }),
          expected: 2,
        },
      ],
    },
    {
      id: 2,
      code: 'M2',
      title: 'Packet Bounds Proof (data / data_end)',
      difficulty: 'EASY',
      shortDesc: 'Prove the 14-byte Ethernet header lies inside [data, data_end) before reading EtherType.',
      goal: 'Guard the 14-byte Ethernet read, pass IPv4 packets (LE EtherType 0x0008), and drop non-IPv4 or truncated runt frames.',
      mechanic: 'Loading xdp_md+0 yields PTR_TO_PACKET with proven range r=0. Comparing (data + 14) against data_end with `jgt` lets the verifier execute try_match_pkt_pointers() and raise r=14 on the fallthrough path.',
      pitfall: 'Network byte order on little-endian x86_64 means wire EtherType 0x0800 (IPv4) reads via ldxh as 0x0008. Reading [r2+12] without proving r=14 fails even on valid frames.',
      hint: 'Before `ldxh r3, [r2 + 12]`, add:\nmov r3, r2\nadd r3, 14\njgt r3, r4, drop',
      takeaway: 'Every packet dereference must sit strictly inside the proven [data, data + r) window established by comparing against data_end.',
      cEquivalent: [
        'SEC("xdp")',
        'int xdp_ipv4_only(struct xdp_md *ctx) {',
        '    void *data = (void *)(long)ctx->data;',
        '    void *data_end = (void *)(long)ctx->data_end;',
        '    struct ethhdr *eth = data;',
        '    if ((void *)(eth + 1) > data_end)',
        '        return XDP_DROP;',
        '    if (eth->h_proto != bpf_htons(ETH_P_IP))',
        '        return XDP_DROP;',
        '    return XDP_PASS;',
        '}',
      ].join('\n'),
      expectedRejectPattern: 'invalid access to packet',
      mapStore: {},
      starterCode: [
        '; Mission 2: Parse Ethernet EtherType safely',
        '; xdp_md: [r1+0]=data, [r1+4]=data_end',
        'ldxw r2, [r1 + 0]',
        'ldxw r4, [r1 + 4]',
        '; Missing bounds check proving r2 + 14 <= r4!',
        'ldxh r3, [r2 + 12]',
        'jne r3, 0x0008, drop',
        'mov r0, XDP_PASS',
        'exit',
        'drop:',
        'mov r0, XDP_DROP',
        'exit',
      ].join('\n'),
      solutionCode: [
        'ldxw r2, [r1 + 0]',
        'ldxw r4, [r1 + 4]',
        'mov r3, r2',
        'add r3, 14',
        'jgt r3, r4, drop',
        'ldxh r3, [r2 + 12]',
        'jne r3, 0x0008, drop',
        'mov r0, XDP_PASS',
        'exit',
        'drop:',
        'mov r0, XDP_DROP',
        'exit',
      ].join('\n'),
      packets: [
        {
          name: 'Valid IPv4 Frame',
          summary: 'EthType 0x0800 (IPv4) TCP:443',
          bytes: buildPacket({ ethType: 0x0800, proto: 6, dstPort: 443, length: 54 }),
          expected: 2,
        },
        {
          name: 'IPv6 Frame',
          summary: 'EthType 0x86dd (IPv6) — drop in M2',
          bytes: buildPacket({ ethType: 0x86dd, length: 54 }),
          expected: 1,
        },
        {
          name: 'Truncated Runt (10B)',
          summary: 'Shorter than 14B Ethernet header',
          bytes: buildPacket({ ethType: 0x0800, truncateTo: 10 }),
          expected: 1,
        },
      ],
    },
    {
      id: 3,
      code: 'M3',
      title: 'Signed vs Unsigned Scalar Bounds',
      difficulty: 'MEDIUM',
      shortDesc: 'Why `jsgt` fails to prove non-negative map offsets while unsigned `jgt` succeeds.',
      goal: 'Validate the untrusted 64-bit packet index at [r2+14] so the verifier proves 0 <= index <= 31 before indexing a 64B BPF map value. Pass safe offsets (<= 31) and drop negative or > 31 offsets.',
      mechanic: 'The verifier tracks BOTH signed [smin, smax] and unsigned [umin, umax] intervals. A signed compare `jsgt r3, 31, drop` caps smax=31 on fallthrough but leaves smin=S64_MIN (still possibly negative!).',
      pitfall: 'In C, `int idx = ...; if (idx > 31) return;` looks safe to humans who forget negative numbers — or rely on undefined behavior. Using unsigned `jgt r3, 31, drop` proves both smin >= 0 and umax <= 31 in one instruction.',
      hint: 'Replace `jsgt r3, 31, drop` with unsigned `jgt r3, 31, drop`.',
      takeaway: 'Always use unsigned comparisons (or bitmasks) before pointer math so smin >= 0 and umax stay provably in bounds.',
      cEquivalent: [
        'SEC("xdp")',
        'int xdp_map_index(struct xdp_md *ctx) {',
        '    /* ... bounds check data + 22 <= data_end & lookup key=0 ... */',
        '    __u64 idx = *(__u64 *)(data + 14); /* unsigned, NOT __s64! */',
        '    if (idx > 31) /* emits unsigned jgt r3, 31, drop */',
        '        return XDP_DROP;',
        '    __u8 flag = map_val[idx];',
        '    return XDP_PASS;',
        '}',
      ].join('\n'),
      expectedRejectPattern: 'negative',
      mapStore: {
        '1': { '0': [2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2] },
      },
      starterCode: [
        '; Mission 3: Signed vs Unsigned bounds on BPF map indexing',
        'ldxw r6, [r1 + 0]',
        'ldxw r7, [r1 + 4]',
        'mov r3, r6',
        'add r3, 22',
        'jgt r3, r7, drop',
        '; Setup stack key=0 and fetch 64B map value',
        'stxw [r10 - 4], 0',
        'mov r1, 1',
        'mov r2, r10',
        'add r2, -4',
        'call bpf_map_lookup_elem',
        'jeq r0, 0, drop',
        '; Load untrusted 64-bit index from packet [14..21]',
        'ldxdw r3, [r6 + 14]',
        '; TRAP: signed compare leaves smin=S64_MIN (negative)!',
        'jsgt r3, 31, drop',
        'add r0, r3',
        'ldxb r4, [r0 + 0]',
        'mov r0, XDP_PASS',
        'exit',
        'drop:',
        'mov r0, XDP_DROP',
        'exit',
      ].join('\n'),
      solutionCode: [
        'ldxw r6, [r1 + 0]',
        'ldxw r7, [r1 + 4]',
        'mov r3, r6',
        'add r3, 22',
        'jgt r3, r7, drop',
        'stxw [r10 - 4], 0',
        'mov r1, 1',
        'mov r2, r10',
        'add r2, -4',
        'call bpf_map_lookup_elem',
        'jeq r0, 0, drop',
        'ldxdw r3, [r6 + 14]',
        '; Unsigned compare proves 0 <= r3 <= 31 (smin=0, umax=31)',
        'jgt r3, 31, drop',
        'add r0, r3',
        'ldxb r4, [r0 + 0]',
        'mov r0, XDP_PASS',
        'exit',
        'drop:',
        'mov r0, XDP_DROP',
        'exit',
      ].join('\n'),
      packets: [
        {
          name: 'Safe Index (8)',
          summary: 'u64 offset=8 (in [0..31])',
          bytes: buildPacket({ ethType: 0x0800, rawU64At14: 8n, length: 40 }),
          expected: 2,
        },
        {
          name: 'Negative Signed Index (-20)',
          summary: 'u64 0xffffffffffffffec — jsgt misses this!',
          bytes: buildPacket({ ethType: 0x0800, rawU64At14: 0xffffffffffffffecn, length: 40 }),
          expected: 1,
        },
        {
          name: 'Truncated Runt (16B)',
          summary: 'Shorter than 22B metadata header',
          bytes: buildPacket({ ethType: 0x0800, truncateTo: 16 }),
          expected: 1,
        },
      ],
    },
    {
      id: 4,
      code: 'M4',
      title: 'ALU32 vs ALU64 Sub-Register Trap',
      difficulty: 'HARD',
      shortDesc: 'Escape the classic verifier trap where `jgt32` leaves the upper 32 bits unconstrained.',
      goal: 'Fix the 32-bit bounds check so 64-bit value 0x0000000100000005 (whose low 32 bits look like 5!) is proven out-of-range and dropped, while 0x0000000000000005 passes.',
      mechanic: 'Linux eBPF separates 32-bit sub-register bounds (u32_min/max) from 64-bit bounds (umin/umax). Running `jgt32 r3, 15, drop` only constrains bits [31:0]; bits [63:32] remain completely unknown unless zero-extended.',
      pitfall: 'If the verifier trusted `u32_max=15` for a 64-bit `add64 r0, r3` pointer offset, an attacker sending 0x0000000100000005 would pass the 32-bit check and read 4 GiB out-of-bounds in kernel memory. (Do NOT blindly use `mov32 r3, r3` here — that truncates the poisoned upper bits instead of dropping the packet!)',
      hint: 'Replace `jgt32 r3, 15, drop` with full 64-bit unsigned `jgt r3, 15, drop`.',
      takeaway: 'Never mix 32-bit sub-register bounds checks with 64-bit pointer math — this exact mismatch drove CVE-2020-8835 and CVE-2021-3490.',
      cEquivalent: [
        'SEC("xdp")',
        'int xdp_alu64_bound(struct xdp_md *ctx) {',
        '    /* ... bounds check data + 22 <= data_end & lookup key=0 ... */',
        '    __u64 off = *(__u64 *)(data + 14);',
        '    /* BAD:  if ((__u32)off > 15) return XDP_DROP;  (jgt32) */',
        '    /* GOOD: check full 64-bit width (jgt) */',
        '    if (off > 15)',
        '        return XDP_DROP;',
        '    volatile __u8 v = map_val[off];',
        '    return XDP_PASS;',
        '}',
      ].join('\n'),
      expectedRejectPattern: 'ALU32/ALU64 trap',
      mapStore: {
        '1': { '0': [2, 2, 2, 2, 2, 2, 2, 2] },
      },
      starterCode: [
        '; Mission 4: Classic ALU32/ALU64 verifier bounds trap',
        'ldxw r6, [r1 + 0]',
        'ldxw r7, [r1 + 4]',
        'mov r3, r6',
        'add r3, 22',
        'jgt r3, r7, drop',
        'stxw [r10 - 4], 0',
        'mov r1, 1',
        'mov r2, r10',
        'add r2, -4',
        'call bpf_map_lookup_elem',
        'jeq r0, 0, drop',
        'ldxdw r3, [r6 + 14]',
        '; TRAP: jgt32 bounds ONLY lower 32 bits (u32_max=15)!',
        '; Upper 32 bits stay unconstrained -> umax=U64_MAX',
        'jgt32 r3, 15, drop',
        'add64 r0, r3',
        'ldxb r5, [r0 + 0]',
        'mov r0, XDP_PASS',
        'exit',
        'drop:',
        'mov r0, XDP_DROP',
        'exit',
      ].join('\n'),
      solutionCode: [
        'ldxw r6, [r1 + 0]',
        'ldxw r7, [r1 + 4]',
        'mov r3, r6',
        'add r3, 22',
        'jgt r3, r7, drop',
        'stxw [r10 - 4], 0',
        'mov r1, 1',
        'mov r2, r10',
        'add r2, -4',
        'call bpf_map_lookup_elem',
        'jeq r0, 0, drop',
        'ldxdw r3, [r6 + 14]',
        '; Full 64-bit unsigned bound rejects upper-32-bit poison too',
        'jgt r3, 15, drop',
        'add64 r0, r3',
        'ldxb r5, [r0 + 0]',
        'mov r0, XDP_PASS',
        'exit',
        'drop:',
        'mov r0, XDP_DROP',
        'exit',
      ].join('\n'),
      packets: [
        {
          name: 'Valid u64 (0x5)',
          summary: '0x0000000000000005 <= 15',
          bytes: buildPacket({ ethType: 0x0800, rawU64At14: 0x5n, length: 40 }),
          expected: 2,
        },
        {
          name: 'Poisoned Upper32 (0x1_00000005)',
          summary: 'Low32=5 passes jgt32, full 64-bit=4294967301!',
          bytes: buildPacket({ ethType: 0x0800, rawU64At14: 0x100000005n, length: 40 }),
          expected: 1,
        },
        {
          name: 'Truncated Runt (12B)',
          summary: 'Shorter than 22B header',
          bytes: buildPacket({ ethType: 0x0800, truncateTo: 12 }),
          expected: 1,
        },
      ],
    },
    {
      id: 5,
      code: 'M5',
      title: 'Helper Calls, R6-R9 & map_value_or_null',
      difficulty: 'HARD',
      shortDesc: 'Survive caller-saved register clobbering and prove a BPF map lookup pointer is non-NULL.',
      goal: 'Query map #1 by IPv4 source address ([data+26]). Drop blocklisted source 198.51.100.66 (map value byte 0 == 1) and runts (<34B); pass clean IPv4 and IPv6 traffic.',
      mechanic: 'Every `call` clobbers R1-R5 to NOT_INIT — only R6-R9 survive. Helper `bpf_map_lookup_elem` returns PTR_TO_MAP_VALUE_OR_NULL, which cannot be dereferenced until `jeq/jne r0, 0` refines it to PTR_TO_MAP_VALUE.',
      pitfall: 'Forgetting the NULL check crashes the kernel with a NULL-ptr dereference. Keeping `data` in R2 across `call` loses the packet pointer.',
      hint: 'Check `jeq r0, 0, allow` right after `call bpf_map_lookup_elem`. Save `data`/`data_end` in R6/R7 and return XDP_DROP if `[r0+0] != 0`.',
      takeaway: 'Treat helper calls as full R1-R5 clobbers, keep live pointers in R6-R9, and NULL-check every map_value_or_null before reading.',
      cEquivalent: [
        'SEC("xdp")',
        'int xdp_ip_blocklist(struct xdp_md *ctx) {',
        '    /* ... prove Eth (14B) + IPv4 (34B) ... */',
        '    __u32 src_ip = iph->saddr;',
        '    __u8 *action = bpf_map_lookup_elem(&blocked_ips, &src_ip);',
        '    if (action && *action != 0)',
        '        return XDP_DROP;',
        '    return XDP_PASS;',
        '}',
      ].join('\n'),
      expectedRejectPattern: 'map_value_or_null|!read_ok',
      mapStore: {
        '1': {
          [BLOCKED_IP_KEY]: [1],
        },
      },
      starterCode: [
        '; Mission 5: IPv4 blocklist lookup via bpf_map_lookup_elem',
        '; Bugs: R2 is clobbered by call, AND R0 lacks NULL check!',
        'ldxw r2, [r1 + 0]',
        'ldxw r3, [r1 + 4]',
        'mov r4, r2',
        'add r4, 34',
        'jgt r4, r3, drop',
        'ldxh r5, [r2 + 12]',
        'jne r5, 0x0008, allow',
        'ldxw r4, [r2 + 26]',
        'stxw [r10 - 4], r4',
        'mov r1, 1',
        'mov r2, r10',
        'add r2, -4',
        'call bpf_map_lookup_elem',
        '; BUG 1: dereferencing map_value_or_null without NULL check!',
        'ldxb r4, [r0 + 0]',
        'jne r4, 0, drop',
        '; BUG 2: reading R2 after helper call (clobbered)!',
        'ldxh r5, [r2 + 12]',
        'allow:',
        'mov r0, XDP_PASS',
        'exit',
        'drop:',
        'mov r0, XDP_DROP',
        'exit',
      ].join('\n'),
      solutionCode: [
        '; Save data/data_end in callee-saved R6/R7',
        'ldxw r6, [r1 + 0]',
        'ldxw r7, [r1 + 4]',
        'mov r3, r6',
        'add r3, 14',
        'jgt r3, r7, drop',
        'ldxh r4, [r6 + 12]',
        'jne r4, 0x0008, allow',
        'mov r3, r6',
        'add r3, 34',
        'jgt r3, r7, drop',
        'ldxw r4, [r6 + 26]',
        'stxw [r10 - 4], r4',
        'mov r1, 1',
        'mov r2, r10',
        'add r2, -4',
        'call bpf_map_lookup_elem',
        '; Refine PTR_TO_MAP_VALUE_OR_NULL -> PTR_TO_MAP_VALUE',
        'jeq r0, 0, allow',
        'ldxb r4, [r0 + 0]',
        'jne r4, 0, drop',
        'allow:',
        'mov r0, XDP_PASS',
        'exit',
        'drop:',
        'mov r0, XDP_DROP',
        'exit',
      ].join('\n'),
      packets: [
        {
          name: 'Blocked Source IP',
          summary: 'IPv4 198.51.100.66 -> 192.0.2.1:443',
          bytes: buildPacket({ ethType: 0x0800, proto: 6, srcIp: BLOCKED_IP, dstPort: 443, length: 54 }),
          expected: 1,
        },
        {
          name: 'Allowed Source IP',
          summary: 'IPv4 203.0.113.10 -> 192.0.2.1:443',
          bytes: buildPacket({ ethType: 0x0800, proto: 6, srcIp: '203.0.113.10', dstPort: 443, length: 54 }),
          expected: 2,
        },
        {
          name: 'IPv6 Traffic',
          summary: 'EthType 0x86dd (bypass IPv4 map)',
          bytes: buildPacket({ ethType: 0x86dd, length: 54 }),
          expected: 2,
        },
        {
          name: 'Truncated Runt (20B)',
          summary: 'Too short for IPv4 header (34B)',
          bytes: buildPacket({ ethType: 0x0800, truncateTo: 20 }),
          expected: 1,
        },
      ],
    },
    {
      id: 6,
      code: 'M6',
      title: 'Production XDP DDoS Filter',
      difficulty: 'EXPERT',
      shortDesc: 'Write a verified L2/L3/L4 XDP filter dropping UDP DNS (53) & NTP (123) amplification floods.',
      goal: 'Drop malformed runts (<14B or truncated IPv4 <38B), pass non-IPv4 and non-UDP traffic, drop UDP dst port 53 (LE 0x3500) and 123 (LE 0x7b00), and pass QUIC UDP:443 (LE 0xbb01).',
      mechanic: 'Real XDP DDoS filters use layered packet bounds proofs: first prove 14B Ethernet header, check EtherType == IPv4 (0x0008 LE), then prove 38B (14B Eth + 20B IPv4 + 4B L4 ports) before inspecting protocol (+23) and UDP dst port (+36).',
      pitfall: 'In little-endian wire layout: UDP port 53 (0x0035) reads via ldxh as 0x3500, and port 123 (0x007b) reads as 0x7b00. Proving only 14B allows reading +12, NOT +23 or +36.',
      hint: 'After checking `jne r3, 0x0008, pass`, add:\nmov r3, r2\nadd r3, 38\njgt r3, r4, drop\nThen read proto at [r2+23] (UDP=17) and dst port at [r2+36] (0x3500, 0x7b00).',
      takeaway: 'Layered L2 -> L3 -> L4 bounds checks drop amplification floods at NIC driver speed before sk_buff allocation.',
      rustBridge: {
        title: 'Production Rust / Aya-eBPF Equivalent (XDP)',
        repoUrl: 'https://github.com/m4rba4s',
        note: 'In production Rust XDP (aya-ebpf), the same bounds proofs live inside a #[inline(always)] ptr_at<T>() helper before unsafe pointer reads. The LLVM BPF backend lowers this directly to the exact jgt r3, r4, drop instruction sequence you verified above.',
        code: [
          '#[inline(always)]',
          'fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {',
          '    let start = ctx.data();',
          '    let end = ctx.data_end();',
          '    let len = core::mem::size_of::<T>();',
          '    if start + offset + len > end { return Err(()); }',
          '    Ok((start + offset) as *const T)',
          '}',
          '',
          '#[xdp]',
          'pub fn xdp_ddos_filter(ctx: XdpContext) -> u32 {',
          '    let eth: *const EthHdr = match ptr_at(&ctx, 0) { Ok(p) => p, Err(_) => return XDP_DROP };',
          '    if unsafe { (*eth).ether_type } != EtherType::Ipv4 { return XDP_PASS; }',
          '    let ip: *const Ipv4Hdr = match ptr_at(&ctx, EthHdr::LEN) { Ok(p) => p, Err(_) => return XDP_DROP };',
          '    if unsafe { (*ip).proto } != IpProto::Udp { return XDP_PASS; }',
          '    let udp: *const UdpHdr = match ptr_at(&ctx, EthHdr::LEN + Ipv4Hdr::LEN) { Ok(p) => p, Err(_) => return XDP_DROP };',
          '    match u16::from_be(unsafe { (*udp).dest }) {',
          '        53 | 123 => XDP_DROP,',
          '        _ => XDP_PASS,',
          '    }',
          '}',
        ].join('\n'),
      },
      cEquivalent: [
        'SEC("xdp")',
        'int xdp_ddos_filter(struct xdp_md *ctx) {',
        '    void *data = (void *)(long)ctx->data;',
        '    void *end  = (void *)(long)ctx->data_end;',
        '    struct ethhdr *eth = data;',
        '    if ((void *)(eth + 1) > end) return XDP_DROP;',
        '    if (eth->h_proto != bpf_htons(ETH_P_IP)) return XDP_PASS;',
        '    if (data + 38 > end) return XDP_DROP;',
        '    struct iphdr *ip = data + sizeof(*eth);',
        '    if (ip->protocol != IPPROTO_UDP) return XDP_PASS;',
        '    struct udphdr *udp = (void *)ip + 20;',
        '    __u16 dport = bpf_ntohs(udp->dest);',
        '    if (dport == 53 || dport == 123) return XDP_DROP;',
        '    return XDP_PASS;',
        '}',
      ].join('\n'),
      expectedRejectPattern: 'invalid access to packet',
      mapStore: {},
      starterCode: [
        '; Mission 6: XDP DNS/NTP Amplification Mitigation Filter',
        '; Bug: only proves 14B Ethernet header before reading L3/L4!',
        'ldxw r2, [r1 + 0]',
        'ldxw r4, [r1 + 4]',
        'mov r3, r2',
        'add r3, 14',
        'jgt r3, r4, drop',
        'ldxh r3, [r2 + 12]',
        'jne r3, 0x0008, pass',
        '; Missing proof that r2 + 38 <= r4!',
        'ldxb r3, [r2 + 23]',
        'jne r3, 17, pass',
        'ldxh r3, [r2 + 36]',
        'jeq r3, 0x3500, drop',
        'jeq r3, 0x7b00, drop',
        'pass:',
        'mov r0, XDP_PASS',
        'exit',
        'drop:',
        'mov r0, XDP_DROP',
        'exit',
      ].join('\n'),
      solutionCode: [
        '; Layer 1: Ethernet header (14B)',
        'ldxw r2, [r1 + 0]',
        'ldxw r4, [r1 + 4]',
        'mov r3, r2',
        'add r3, 14',
        'jgt r3, r4, drop',
        'ldxh r3, [r2 + 12]',
        'jne r3, 0x0008, pass',
        '; Layer 2/3: IPv4 (20B) + L4 ports (4B) = 38B',
        'mov r3, r2',
        'add r3, 38',
        'jgt r3, r4, drop',
        '; UDP protocol = 17',
        'ldxb r3, [r2 + 23]',
        'jne r3, 17, pass',
        '; Drop DNS (53 -> 0x3500 LE) and NTP (123 -> 0x7b00 LE)',
        'ldxh r3, [r2 + 36]',
        'jeq r3, 0x3500, drop',
        'jeq r3, 0x7b00, drop',
        'pass:',
        'mov r0, XDP_PASS',
        'exit',
        'drop:',
        'mov r0, XDP_DROP',
        'exit',
      ].join('\n'),
      packets: [
        {
          name: 'HTTPS TCP:443',
          summary: 'IPv4 TCP dst=443 (54B)',
          bytes: buildPacket({ ethType: 0x0800, proto: 6, dstPort: 443, length: 54 }),
          expected: 2,
        },
        {
          name: 'QUIC UDP:443',
          summary: 'IPv4 UDP dst=443 (64B)',
          bytes: buildPacket({ ethType: 0x0800, proto: 17, dstPort: 443, length: 64 }),
          expected: 2,
        },
        {
          name: 'DNS Amp UDP:53',
          summary: 'IPv4 UDP dst=53 (LE 0x3500)',
          bytes: buildPacket({ ethType: 0x0800, proto: 17, dstPort: 53, length: 64 }),
          expected: 1,
        },
        {
          name: 'NTP Flood UDP:123',
          summary: 'IPv4 UDP dst=123 (LE 0x7b00)',
          bytes: buildPacket({ ethType: 0x0800, proto: 17, dstPort: 123, length: 64 }),
          expected: 1,
        },
        {
          name: 'Legitimate IPv6',
          summary: 'EthType 0x86dd (64B)',
          bytes: buildPacket({ ethType: 0x86dd, length: 64 }),
          expected: 2,
        },
        {
          name: 'Malformed Runt (10B)',
          summary: 'Shorter than 14B Ethernet header',
          bytes: buildPacket({ ethType: 0x0800, truncateTo: 10 }),
          expected: 1,
        },
      ],
    },
  ];

  const SNIPPETS = [
    { label: 'data/data_end guard (14B)', code: 'mov r3, r2\nadd r3, 14\njgt r3, r4, drop\n' },
    { label: 'L4 guard (38B)', code: 'mov r3, r2\nadd r3, 38\njgt r3, r4, drop\n' },
    { label: 'unsigned bound (jgt)', code: 'jgt r3, 31, drop\n' },
    { label: 'and64 mask (0x1f)', code: 'and r3, 31\n' },
    { label: 'mov32 zero-ext', code: 'mov32 r3, r3\n' },
    { label: 'map lookup + NULL check', code: 'stxw [r10 - 4], 0\nmov r1, 1\nmov r2, r10\nadd r2, -4\ncall bpf_map_lookup_elem\njeq r0, 0, allow\n' },
  ];

  const SANDBOX_PRESETS = {
    defaultCode: [
      '; Free Sandbox Mode — edit & share via URL hash (#code=...)',
      '; Packets: IPv4 TCP:443, IPv4 UDP:53, IPv6 TCP, 10B Runt',
      'ldxw r2, [r1 + 0]',
      'ldxw r4, [r1 + 4]',
      'mov r3, r2',
      'add r3, 14',
      'jgt r3, r4, drop',
      'ldxh r3, [r2 + 12]',
      'jne r3, 0x0008, pass',
      'mov r3, r2',
      'add r3, 38',
      'jgt r3, r4, drop',
      'ldxb r3, [r2 + 23]',
      'jne r3, 17, pass',
      'ldxh r3, [r2 + 36]',
      'jeq r3, 0x3500, drop',
      'pass:',
      'mov r0, XDP_PASS',
      'exit',
      'drop:',
      'mov r0, XDP_DROP',
      'exit',
    ].join('\n'),
    packets: [
      {
        name: 'IPv4 TCP:443',
        summary: 'Standard HTTPS traffic (54B)',
        bytes: buildPacket({ ethType: 0x0800, proto: 6, dstPort: 443, length: 54 }),
        expected: 2,
      },
      {
        name: 'IPv4 UDP:53',
        summary: 'DNS amplification packet (64B)',
        bytes: buildPacket({ ethType: 0x0800, proto: 17, dstPort: 53, length: 64 }),
        expected: 1,
      },
      {
        name: 'IPv6 TCP:443',
        summary: 'EthType 0x86dd (64B)',
        bytes: buildPacket({ ethType: 0x86dd, length: 64 }),
        expected: 2,
      },
      {
        name: 'Malformed Runt (10B)',
        summary: 'Shorter than 14B Ethernet header',
        bytes: buildPacket({ ethType: 0x0800, truncateTo: 10 }),
        expected: 1,
      },
    ],
  };

  function buildControlFlowGraph(source) {
    const assembled = typeof source === 'string' ? assembleProgram(source) : source;
    if (!assembled || !assembled.ok || !assembled.insns || !assembled.insns.length) {
      return { ok: false, blocks: [], edges: [] };
    }
    const insns = assembled.insns;
    const labelsByPc = Object.create(null);
    if (assembled.labels) {
      for (const [name, pc] of Object.entries(assembled.labels)) {
        if (!labelsByPc[pc]) labelsByPc[pc] = name;
      }
    }
    const leaderSet = new Set([0]);
    for (let pc = 0; pc < insns.length; pc += 1) {
      const insn = insns[pc];
      if (insn.kind === 'jmp' || insn.op === 'ja') {
        if (Number.isInteger(insn.targetPc) && insn.targetPc >= 0 && insn.targetPc < insns.length) {
          leaderSet.add(insn.targetPc);
        }
        if (pc + 1 < insns.length) leaderSet.add(pc + 1);
      } else if (insn.op === 'exit' && pc + 1 < insns.length) {
        leaderSet.add(pc + 1);
      }
    }
    const leaders = Array.from(leaderSet).sort((a, b) => a - b);
    const blockByStart = Object.create(null);
    const blocks = [];
    for (let i = 0; i < leaders.length; i += 1) {
      const startPc = leaders[i];
      const endPc = (i + 1 < leaders.length ? leaders[i + 1] : insns.length) - 1;
      const slice = insns.slice(startPc, endPc + 1);
      const last = slice[slice.length - 1];
      const b = {
        id: i,
        startPc,
        endPc,
        label: labelsByPc[startPc] || `BB${i}`,
        insns: slice.map((x, idx) => ({ pc: startPc + idx, text: x.text, op: x.op })),
        termOp: last ? last.op : 'exit',
      };
      blocks.push(b);
      blockByStart[startPc] = i;
    }
    const edges = [];
    for (const b of blocks) {
      const last = insns[b.endPc];
      if (!last || last.op === 'exit') continue;
      if (last.op === 'ja') {
        if (blockByStart[last.targetPc] !== undefined) {
          edges.push({ from: b.id, to: blockByStart[last.targetPc], kind: 'uncond', cond: 'ja' });
        }
      } else if (last.kind === 'jmp') {
        if (blockByStart[last.targetPc] !== undefined) {
          edges.push({ from: b.id, to: blockByStart[last.targetPc], kind: 'taken', cond: last.op });
        }
        if (blockByStart[b.endPc + 1] !== undefined) {
          edges.push({ from: b.id, to: blockByStart[b.endPc + 1], kind: 'fall', cond: 'fall' });
        }
      } else if (blockByStart[b.endPc + 1] !== undefined) {
        edges.push({ from: b.id, to: blockByStart[b.endPc + 1], kind: 'fall', cond: '' });
      }
    }
    return { ok: true, blocks, edges };
  }

  return {
    XDP_VERDICTS,
    EBPF_MISSIONS,
    SANDBOX_PRESETS,
    SNIPPETS,
    MAX_INSNS,
    MAX_LINES,
    assembleProgram,
    buildControlFlowGraph,
    verifyProgram,
    runXdpProgram,
    buildPacket,
    formatPacketHex,
    ip4ToLeU32,
  };
});
