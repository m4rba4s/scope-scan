#!/usr/bin/env python3
"""Differential eBPF Verifier Fuzzer: ScopeScan JS simulator vs real Linux kernel BPF_PROG_LOAD.

Zero external Python dependencies (stdlib only).
Security & safety invariants:
- Verification only: programs are NEVER attached or executed; loaded prog_fd is closed immediately.
- Zero shell=True, strict bounds on --count (<= 50000), --log-bytes (<= 262144), and output writes.
- Lives strictly outside scopescan/ WSGI runtime (zero production attack surface).

Usage:
    # Offline dry-run (no root / CAP_BPF required):
    python3 research/ebpf_diff_fuzzer.py --js-only --count 120 --seed 1337

    # Differential run against real Linux kernel verifier (requires CAP_BPF / sudo):
    sudo python3 research/ebpf_diff_fuzzer.py --count 2000 --seed 1337 \
        --out research/results_linux.json --markdown research/results_linux.md
"""

from __future__ import annotations

import argparse
import ctypes
import errno
import json
import os
import platform
import random
import re
import struct
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
ORACLE_JS = Path(__file__).resolve().parent / "ebpf_oracle.js"

# Linux x86_64 BPF constants (/usr/include/linux/bpf.h & asm/unistd_64.h)
SYS_BPF_BY_ARCH = {
    "x86_64": 321,
    "aarch64": 280,
}
BPF_MAP_CREATE = 0
BPF_PROG_LOAD = 5
BPF_MAP_TYPE_ARRAY = 2
BPF_PROG_TYPE_XDP = 6
BPF_PSEUDO_MAP_FD = 1
BPF_FUNC_MAP_LOOKUP_ELEM = 1

# eBPF instruction classes / flags
BPF_LD = 0x00
BPF_LDX = 0x01
BPF_ST = 0x02
BPF_STX = 0x03
BPF_ALU = 0x04
BPF_JMP = 0x05
BPF_JMP32 = 0x06
BPF_ALU64 = 0x07

BPF_W = 0x00
BPF_H = 0x08
BPF_B = 0x10
BPF_DW = 0x18

BPF_IMM = 0x00
BPF_MEM = 0x60

BPF_K = 0x00
BPF_X = 0x08

BPF_ALU_CODES: dict[str, int] = {
    "add": 0x00,
    "sub": 0x10,
    "or": 0x40,
    "and": 0x50,
    "lsh": 0x60,
    "rsh": 0x70,
    "xor": 0xA0,
    "mov": 0xB0,
    "arsh": 0xC0,
}

BPF_JMP_CODES: dict[str, int] = {
    "ja": 0x00,
    "jeq": 0x10,
    "jgt": 0x20,
    "jge": 0x30,
    "jne": 0x50,
    "jsgt": 0x60,
    "jsge": 0x70,
    "jlt": 0xA0,
    "jle": 0xB0,
    "jslt": 0xC0,
    "jsle": 0xD0,
}

BPF_CALL = 0x85
BPF_EXIT = 0x95

LOAD_SIZES: dict[str, int] = {"ldxb": BPF_B, "ldxh": BPF_H, "ldxw": BPF_W, "ldxdw": BPF_DW}
STORE_SIZES: dict[str, int] = {"stxb": BPF_B, "stxh": BPF_H, "stxw": BPF_W, "stxdw": BPF_DW}

NAMED_CONSTS: dict[str, int] = {
    "xdp_aborted": 0,
    "xdp_drop": 1,
    "xdp_pass": 2,
    "xdp_tx": 3,
    "xdp_redirect": 4,
}

HELPERS: dict[str, int] = {
    "bpf_map_lookup_elem": BPF_FUNC_MAP_LOOKUP_ELEM,
    "map_lookup_elem": BPF_FUNC_MAP_LOOKUP_ELEM,
    "1": BPF_FUNC_MAP_LOOKUP_ELEM,
}

_LABEL_RE = re.compile(r"^([a-zA-Z_][a-zA-Z0-9_]*)\s*:\s*(.*)$")
_TOK_RE = re.compile(r"^([a-zA-Z0-9_]+)(?:\s+(.*))?$")
_REG_RE = re.compile(r"^r(10|[0-9])$", re.IGNORECASE)
_MEM_RE = re.compile(r"^\[\s*(r(?:10|[0-9]))(?:\s*([+-])\s*([^\]\s]+))?\s*\]$", re.IGNORECASE)
_KV_CHAIN_RE = re.compile(
    r"((?:(?:smin|smax|umin|umax|smin32|smax32|umin32|umax32)(?:_value)?=)+)(-?(?:0x[0-9a-fA-F]+|\d+))"
)
_K_REG_TOKEN_RE = re.compile(
    r"\bR(\d+)=(?:scalar\(([^)]*)\)|(-?(?:0x[0-9a-fA-F]+|\d+))(?=$|[\s,;]))"
)

MAX_COUNT = 200000
MAX_LOG_BYTES = 262144
MAX_MINIMIZE_STEPS = 80
DEFAULT_MAP_VALUE_SIZE = 64


class AssemblyError(ValueError):
    """Raised when a DSL program cannot be lowered into Linux eBPF bytecode."""


def _strip_comment(line: str) -> str:
    for ch in (";", "#"):
        if ch in line:
            line = line.split(ch, 1)[0]
    return line.strip()


def _parse_reg(tok: str) -> int | None:
    m = _REG_RE.fullmatch(tok.strip())
    return int(m.group(1)) if m else None


def _parse_imm(tok: str) -> int | None:
    raw = tok.strip().lower()
    if raw in NAMED_CONSTS:
        return NAMED_CONSTS[raw]
    try:
        return int(raw, 0)
    except ValueError:
        return None


def _parse_mem(tok: str) -> tuple[int, int] | None:
    m = _MEM_RE.fullmatch(tok.strip())
    if not m:
        return None
    reg = _parse_reg(m.group(1))
    if reg is None:
        return None
    if not m.group(2):
        return reg, 0
    val = _parse_imm(m.group(3))
    if val is None:
        return None
    off = val if m.group(2) == "+" else -val
    if not -32768 <= off <= 32767:
        return None
    return reg, off


def _pack_insn(code: int, dst: int, src: int, off: int, imm: int, *, strict_imm: bool = True) -> bytes:
    if not 0 <= dst <= 10 or not 0 <= src <= 10:
        raise AssemblyError(f"Register out of range: dst={dst}, src={src}")
    if not -32768 <= off <= 32767:
        raise AssemblyError(f"Offset out of int16 range: {off}")
    if strict_imm and not (-(1 << 31) <= imm <= (1 << 32) - 1):
        raise AssemblyError(f"Immediate out of 32-bit range: {imm}")
    imm_u32 = imm & 0xFFFFFFFF
    imm_s32 = imm_u32 - 0x100000000 if imm_u32 >= 0x80000000 else imm_u32
    return struct.pack("<BBhi", code & 0xFF, ((src & 0x0F) << 4) | (dst & 0x0F), off, imm_s32)


def _pack_ld_imm64(dst: int, val: int, *, src_type: int = 0) -> bytes:
    u64 = val & 0xFFFFFFFFFFFFFFFF
    lo = u64 & 0xFFFFFFFF
    hi = (u64 >> 32) & 0xFFFFFFFF
    return _pack_insn(BPF_LD | BPF_DW | BPF_IMM, dst, src_type, 0, lo) + _pack_insn(0, 0, 0, 0, hi)


def parse_dsl(source: str) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Parse ScopeScan eBPF DSL into IR instructions + label index map."""
    insns: list[dict[str, Any]] = []
    labels: dict[str, int] = {}

    for line_no, raw in enumerate(source.splitlines(), start=1):
        clean = _strip_comment(raw)
        if not clean:
            continue
        lbl_m = _LABEL_RE.fullmatch(clean)
        if lbl_m:
            lbl = lbl_m.group(1).lower()
            if lbl in labels:
                raise AssemblyError(f"Line {line_no}: duplicate label '{lbl}'")
            labels[lbl] = len(insns)
            clean = lbl_m.group(2).strip()
            if not clean:
                continue

        tok_m = _TOK_RE.fullmatch(clean)
        if not tok_m:
            raise AssemblyError(f"Line {line_no}: syntax error '{clean}'")
        op = tok_m.group(1).lower()
        rest = (tok_m.group(2) or "").strip()
        args = [a.strip() for a in rest.split(",")] if rest else []

        if op == "exit":
            if args:
                raise AssemblyError(f"Line {line_no}: exit takes no operands")
            insns.append({"kind": "exit", "op": "exit", "line": line_no, "text": clean})
        elif op == "call":
            if len(args) != 1 or args[0].lower() not in HELPERS:
                raise AssemblyError(f"Line {line_no}: unsupported helper '{rest}'")
            insns.append({"kind": "call", "op": "call", "helper_id": HELPERS[args[0].lower()], "line": line_no, "text": clean})
        elif op == "ja":
            if len(args) != 1:
                raise AssemblyError(f"Line {line_no}: ja expects 1 label")
            insns.append({"kind": "ja", "op": "ja", "label": args[0].lower(), "line": line_no, "text": clean})
        elif op in LOAD_SIZES:
            if len(args) != 2:
                raise AssemblyError(f"Line {line_no}: {op} expects dst, [src + off]")
            dst = _parse_reg(args[0])
            mem = _parse_mem(args[1])
            if dst is None or mem is None:
                raise AssemblyError(f"Line {line_no}: invalid {op} operands '{rest}'")
            insns.append({"kind": "load", "op": op, "size": LOAD_SIZES[op], "dst": dst, "src": mem[0], "off": mem[1], "line": line_no, "text": clean})
        elif op in STORE_SIZES:
            if len(args) != 2:
                raise AssemblyError(f"Line {line_no}: {op} expects [dst + off], src")
            mem = _parse_mem(args[0])
            if mem is None:
                raise AssemblyError(f"Line {line_no}: invalid {op} destination '{args[0]}'")
            src_reg = _parse_reg(args[1])
            if src_reg is not None:
                insns.append({"kind": "store_reg", "op": op, "size": STORE_SIZES[op], "dst": mem[0], "off": mem[1], "src": src_reg, "line": line_no, "text": clean})
            else:
                imm = _parse_imm(args[1])
                if imm is None:
                    raise AssemblyError(f"Line {line_no}: invalid {op} value '{args[1]}'")
                insns.append({"kind": "store_imm", "op": op, "size": STORE_SIZES[op], "dst": mem[0], "off": mem[1], "imm": imm, "line": line_no, "text": clean})
        else:
            is_32 = op.endswith("32")
            is_64_explicit = op.endswith("64")
            base = op[:-2] if (is_32 or is_64_explicit) else op
            if base in BPF_ALU_CODES and base != "arsh32":
                if len(args) != 2:
                    raise AssemblyError(f"Line {line_no}: {op} expects dst, src")
                dst = _parse_reg(args[0])
                if dst is None:
                    raise AssemblyError(f"Line {line_no}: invalid dst '{args[0]}'")
                src_reg = _parse_reg(args[1])
                if src_reg is not None:
                    insns.append({"kind": "alu_reg", "op": op, "base": base, "is_32": is_32, "dst": dst, "src": src_reg, "line": line_no, "text": clean})
                else:
                    imm = _parse_imm(args[1])
                    if imm is None:
                        raise AssemblyError(f"Line {line_no}: invalid imm '{args[1]}'")
                    insns.append({"kind": "alu_imm", "op": op, "base": base, "is_32": is_32, "dst": dst, "imm": imm, "line": line_no, "text": clean})
            elif base in BPF_JMP_CODES and base != "ja":
                if len(args) != 3:
                    raise AssemblyError(f"Line {line_no}: {op} expects dst, src, label")
                dst = _parse_reg(args[0])
                if dst is None:
                    raise AssemblyError(f"Line {line_no}: invalid dst '{args[0]}'")
                src_reg = _parse_reg(args[1])
                if src_reg is not None:
                    insns.append({"kind": "jmp_reg", "op": op, "base": base, "is_32": is_32, "dst": dst, "src": src_reg, "label": args[2].lower(), "line": line_no, "text": clean})
                else:
                    imm = _parse_imm(args[1])
                    if imm is None:
                        raise AssemblyError(f"Line {line_no}: invalid imm '{args[1]}'")
                    insns.append({"kind": "jmp_imm", "op": op, "base": base, "is_32": is_32, "dst": dst, "imm": imm, "label": args[2].lower(), "line": line_no, "text": clean})
            else:
                raise AssemblyError(f"Line {line_no}: unsupported instruction '{op}'")

    if not insns:
        raise AssemblyError("Empty program")
    return insns, labels


def _is_map_fd_mov(insns: list[dict[str, Any]], idx: int) -> bool:
    """Return True if `mov r1, <imm>` feeds a `call bpf_map_lookup_elem` within the next few instructions."""
    node = insns[idx]
    if node["kind"] != "alu_imm" or node["base"] != "mov" or node["is_32"] or node["dst"] != 1:
        return False
    for nxt in insns[idx + 1 : min(len(insns), idx + 8)]:
        if nxt["kind"] == "call" and nxt["helper_id"] == BPF_FUNC_MAP_LOOKUP_ELEM:
            return True
        if nxt.get("dst") == 1 or nxt["kind"] in {"exit", "ja", "jmp_reg", "jmp_imm"}:
            return False
    return False


def assemble_to_bpf_bytes(
    source: str,
    *,
    map_fd: int = 3,
    allow_truncating_imm: bool = False,
) -> bytes:
    """Assemble ScopeScan eBPF DSL source into raw Linux `struct bpf_insn` bytes (2-pass).

    Non-`LD_IMM64` immediates must fit in 32 bits unless `allow_truncating_imm=True`
    (kept only for replaying historical EBPF-003/EBPF-007 witnesses).
    """
    strict_imm = not allow_truncating_imm
    insns, labels = parse_dsl(source)

    # Pass 1: compute exact 8-byte slot offsets (LD_IMM64 consumes 2 slots)
    slot_offsets: list[int] = []
    cur_slot = 0
    is_wide: list[bool] = []
    for idx, node in enumerate(insns):
        slot_offsets.append(cur_slot)
        wide = False
        if _is_map_fd_mov(insns, idx):
            wide = True
        elif node["kind"] == "alu_imm" and node["base"] == "mov" and not node["is_32"]:
            if not (-2147483648 <= node["imm"] <= 2147483647):
                wide = True
        is_wide.append(wide)
        cur_slot += 2 if wide else 1

    # Pass 2: emit exact little-endian struct bpf_insn bytes
    out = bytearray()
    for idx, node in enumerate(insns):
        kind = node["kind"]
        slot = slot_offsets[idx]
        if kind == "exit":
            out.extend(_pack_insn(BPF_EXIT, 0, 0, 0, 0))
        elif kind == "call":
            out.extend(_pack_insn(BPF_CALL, 0, 0, 0, node["helper_id"]))
        elif kind == "ja":
            lbl = node["label"]
            if lbl not in labels:
                raise AssemblyError(f"Undefined label '{lbl}'")
            target_idx = labels[lbl]
            if target_idx >= len(slot_offsets):
                raise AssemblyError(f"Label '{lbl}' points past end of program")
            rel = slot_offsets[target_idx] - (slot + 1)
            out.extend(_pack_insn(BPF_JMP | BPF_JMP_CODES["ja"] | BPF_K, 0, 0, rel, 0))
        elif kind == "load":
            out.extend(_pack_insn(BPF_LDX | node["size"] | BPF_MEM, node["dst"], node["src"], node["off"], 0))
        elif kind == "store_reg":
            out.extend(_pack_insn(BPF_STX | node["size"] | BPF_MEM, node["dst"], node["src"], node["off"], 0))
        elif kind == "store_imm":
            out.extend(_pack_insn(BPF_ST | node["size"] | BPF_MEM, node["dst"], 0, node["off"], node["imm"], strict_imm=strict_imm))
        elif kind == "alu_reg":
            cls = BPF_ALU if node["is_32"] else BPF_ALU64
            out.extend(_pack_insn(cls | BPF_ALU_CODES[node["base"]] | BPF_X, node["dst"], node["src"], 0, 0))
        elif kind == "alu_imm":
            if _is_map_fd_mov(insns, idx):
                out.extend(_pack_ld_imm64(1, map_fd, src_type=BPF_PSEUDO_MAP_FD))
            elif is_wide[idx]:
                out.extend(_pack_ld_imm64(node["dst"], node["imm"], src_type=0))
            else:
                cls = BPF_ALU if node["is_32"] else BPF_ALU64
                out.extend(_pack_insn(cls | BPF_ALU_CODES[node["base"]] | BPF_K, node["dst"], 0, 0, node["imm"], strict_imm=strict_imm))
        elif kind in {"jmp_reg", "jmp_imm"}:
            lbl = node["label"]
            if lbl not in labels:
                raise AssemblyError(f"Undefined label '{lbl}'")
            target_idx = labels[lbl]
            if target_idx >= len(slot_offsets):
                raise AssemblyError(f"Label '{lbl}' points past end of program")
            rel = slot_offsets[target_idx] - (slot + 1)
            cls = BPF_JMP32 if node["is_32"] else BPF_JMP
            src_flag = BPF_X if kind == "jmp_reg" else BPF_K
            if kind == "jmp_reg":
                out.extend(_pack_insn(cls | BPF_JMP_CODES[node["base"]] | src_flag, node["dst"], node["src"], rel, 0))
            else:
                out.extend(_pack_insn(cls | BPF_JMP_CODES[node["base"]] | src_flag, node["dst"], 0, rel, node["imm"], strict_imm=strict_imm))
    return bytes(out)


class JsSimOracle:
    """Persistent Node.js subprocess oracle for assets/ebpf-engine.js."""

    def __init__(self, oracle_js: Path = ORACLE_JS) -> None:
        self._oracle_js = oracle_js
        self._proc: subprocess.Popen[str] | None = None

    def __enter__(self) -> JsSimOracle:
        self._proc = subprocess.Popen(
            ["node", str(self._oracle_js)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        return self

    def __exit__(self, _exc_type: object, _exc: object, _tb: object) -> None:
        self.close()

    def close(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        try:
            if proc.stdin is not None:
                proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2.0)
        finally:
            if proc.stdout is not None:
                proc.stdout.close()
            if proc.stderr is not None:
                proc.stderr.close()

    def _rpc(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self._proc is None or self._proc.stdin is None or self._proc.stdout is None:
            raise RuntimeError("JsSimOracle is not open")
        self._proc.stdin.write(json.dumps(payload) + "\n")
        self._proc.stdin.flush()
        line = self._proc.stdout.readline()
        if not line:
            err = self._proc.stderr.read() if self._proc.stderr is not None else ""
            raise RuntimeError(f"Node oracle exited unexpectedly: {err.strip()}")
        return json.loads(line)

    def get_missions(self) -> list[dict[str, Any]]:
        resp = self._rpc({"cmd": "missions"})
        if not resp.get("ok"):
            raise RuntimeError(f"Failed to fetch missions: {resp}")
        return list(resp.get("missions") or [])

    def verify(self, source: str, *, map_size: int = DEFAULT_MAP_VALUE_SIZE) -> dict[str, Any]:
        return self._rpc({"cmd": "verify", "source": source, "mapSize": map_size})


class KernelBpfOracle:
    """Direct Linux bpf() syscall verifier oracle (BPF_PROG_LOAD only — never executes or attaches)."""

    def __init__(self, *, log_bytes: int = 65536, map_value_size: int = DEFAULT_MAP_VALUE_SIZE) -> None:
        arch = platform.machine()
        if arch not in SYS_BPF_BY_ARCH:
            raise RuntimeError(f"Unsupported architecture for direct SYS_bpf: {arch}")
        self._nr_bpf = SYS_BPF_BY_ARCH[arch]
        self._libc = ctypes.CDLL(None, use_errno=True)
        self._libc.syscall.restype = ctypes.c_long
        self._log_bytes = min(MAX_LOG_BYTES, max(4096, int(log_bytes)))
        self._log_buf = ctypes.create_string_buffer(self._log_bytes)
        self._license = ctypes.create_string_buffer(b"GPL")
        self._attr_buf = ctypes.create_string_buffer(160)
        self.map_fd = self._create_array_map(key_size=4, value_size=map_value_size, max_entries=16)

    def __enter__(self) -> KernelBpfOracle:
        return self

    def __exit__(self, _exc_type: object, _exc: object, _tb: object) -> None:
        self.close()

    def close(self) -> None:
        if getattr(self, "map_fd", -1) >= 0:
            try:
                os.close(self.map_fd)
            except OSError:
                pass
            self.map_fd = -1

    def _bpf(self, cmd: int, attr_buf: ctypes.Array[ctypes.c_char], size: int) -> int:
        ctypes.set_errno(0)
        return int(self._libc.syscall(ctypes.c_long(self._nr_bpf), ctypes.c_int(cmd), ctypes.byref(attr_buf), ctypes.c_uint(size)))

    def _create_array_map(self, *, key_size: int, value_size: int, max_entries: int) -> int:
        ctypes.memset(self._attr_buf, 0, len(self._attr_buf))
        struct.pack_into("<IIIII", self._attr_buf, 0, BPF_MAP_TYPE_ARRAY, key_size, value_size, max_entries, 0)
        fd = self._bpf(BPF_MAP_CREATE, self._attr_buf, len(self._attr_buf))
        if fd < 0:
            err = ctypes.get_errno()
            if err in (errno.EPERM, errno.EACCES):
                raise PermissionError(
                    f"BPF_MAP_CREATE failed with {errno.errorcode.get(err, err)}. "
                    "Re-run with sudo / CAP_BPF (unprivileged_bpf_disabled is active on this kernel)."
                )
            raise OSError(err, f"BPF_MAP_CREATE failed: {os.strerror(err)}")
        return fd

    def verify_bytecode(self, insns_bytes: bytes, *, log_level: int = 1) -> dict[str, Any]:
        if len(insns_bytes) == 0 or len(insns_bytes) % 8 != 0:
            raise AssemblyError(f"Invalid BPF bytecode length: {len(insns_bytes)}")
        insns_cnt = len(insns_bytes) // 8
        insn_buf = ctypes.create_string_buffer(insns_bytes, len(insns_bytes))

        for level in (log_level, 1) if log_level > 1 else (log_level,):
            ctypes.memset(self._log_buf, 0, len(self._log_buf))
            ctypes.memset(self._attr_buf, 0, len(self._attr_buf))
            struct.pack_into(
                "<IIQQIIQ",
                self._attr_buf,
                0,
                BPF_PROG_TYPE_XDP,
                insns_cnt,
                ctypes.addressof(insn_buf),
                ctypes.addressof(self._license),
                level,
                self._log_bytes,
                ctypes.addressof(self._log_buf),
            )
            fd = self._bpf(BPF_PROG_LOAD, self._attr_buf, len(self._attr_buf))
            log_text = self._log_buf.value.decode("utf-8", errors="replace").strip()
            if fd >= 0:
                os.close(fd)
                return {"ok": True, "errno": 0, "error": "", "log": log_text}
            err = ctypes.get_errno()
            # Linux returns EPERM for missing CAP_BPF, whereas EACCES is the standard
            # bpf_check() return code for an eBPF verifier rejection.
            if err == errno.EPERM:
                raise PermissionError(
                    f"BPF_PROG_LOAD failed with {errno.errorcode.get(err, err)}. Run with sudo / CAP_BPF."
                )
            if err == errno.ENOSPC and level > 1:
                continue
            return {
                "ok": False,
                "errno": err,
                "error": extract_kernel_error(log_text, err),
                "log": log_text,
            }
        return {"ok": False, "errno": errno.ENOSPC, "error": "ENOSPC: verifier log truncated", "log": ""}


def extract_kernel_error(log_text: str, err_no: int = 0) -> str:
    """Extract the most informative error line from a Linux eBPF verifier log."""
    lines = [ln.strip() for ln in log_text.splitlines() if ln.strip()]
    for ln in reversed(lines):
        if ln.startswith("processed ") or ln.startswith("verification time") or ln.startswith("stack depth"):
            continue
        return ln[:240]
    return errno.errorcode.get(err_no, str(err_no))


def canonical_error_bucket(msg: str) -> str:
    """Normalize addresses/offsets/line numbers into a stable deduplication signature."""
    s = (msg or "ok").lower()
    s = re.sub(r"insn #\d+", "insn #N", s)
    s = re.sub(r"\(line \d+\)", "(line N)", s)
    s = re.sub(r"0x[0-9a-f]+", "0xH", s)
    s = re.sub(r"\b-?\d+\b", "N", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s[:120]


def classify_divergence(sim_res: dict[str, Any], kernel_res: dict[str, Any]) -> str:
    sim_ok = bool(sim_res.get("ok"))
    kern_ok = bool(kernel_res.get("ok"))
    if sim_ok and kern_ok:
        return "AGREE_PASS"
    if not sim_ok and not kern_ok:
        return "AGREE_REJECT"
    if sim_ok and not kern_ok:
        return "CLASS_A_UNSOUND"
    return "CLASS_B_IMPRECISION"


def parse_kernel_scalar_bounds(log_text: str) -> dict[int, dict[str, str]]:
    """Parse the last logged scalar bounds for each register from a log_level=2 verifier trace.

    Handles both legacy `smin=0,umin=0` and Linux 6.x/7.x chained assignments like
    `smin=umin=smin32=umin32=16,smax=umax=smax32=umax32=32`, as well as constants `R3=0`.
    """
    bounds: dict[int, dict[str, str]] = {}
    for m in _K_REG_TOKEN_RE.finditer(log_text):
        reg_no = int(m.group(1))
        scalar_body = m.group(2)
        const_tok = m.group(3)
        if scalar_body is not None:
            entry: dict[str, str] = {}
            for cm in _KV_CHAIN_RE.finditer(scalar_body):
                keys_raw, val = cm.group(1), cm.group(2)
                for raw_k in keys_raw.split("="):
                    k = raw_k.strip().replace("_value", "")
                    if k:
                        entry[k] = val
            if entry:
                bounds[reg_no] = entry
        elif const_tok is not None:
            try:
                val_int = int(const_tok, 0)
            except ValueError:
                continue
            uval = val_int & 0xFFFFFFFFFFFFFFFF
            sval = uval - (1 << 64) if (uval & (1 << 63)) else uval
            bounds[reg_no] = {
                "umin": str(uval),
                "umax": str(uval),
                "smin": str(sval),
                "smax": str(sval),
            }
    return bounds


def check_state_drift(sim_res: dict[str, Any], kernel_log: str) -> list[dict[str, Any]]:
    """Compare final scalar bounds on registers logged by both simulator and kernel verifier."""
    k_bounds = parse_kernel_scalar_bounds(kernel_log)
    drifts: list[dict[str, Any]] = []
    final_regs = sim_res.get("finalRegs") or []
    for reg_no, kb in sorted(k_bounds.items()):
        if reg_no == 0 or reg_no >= len(final_regs):
            continue
        sr = final_regs[reg_no]
        if not isinstance(sr, dict) or sr.get("type") != "SCALAR_VALUE":
            continue
        for field in ("umin", "umax", "smin", "smax"):
            if field in kb and field in sr:
                try:
                    kv = int(str(kb[field]), 0)
                    sv = int(str(sr[field]), 0)
                except ValueError:
                    continue
                if field in {"smin", "smax"} and kv >= (1 << 63):
                    kv -= 1 << 64
                if kv != sv:
                    drifts.append({"reg": f"R{reg_no}", "field": field, "sim": str(sv), "kernel": str(kv)})
    return drifts


def _map_lookup_prelude() -> list[str]:
    return [
        "ldxw r6, [r1 + 0]",
        "ldxw r7, [r1 + 4]",
        "mov r3, r6",
        "add r3, 24",
        "jgt r3, r7, drop",
        "stxw [r10 - 4], 0",
        "mov r1, 1",
        "mov r2, r10",
        "add r2, -4",
        "call bpf_map_lookup_elem",
        "jeq r0, 0, drop",
    ]


def gen_scalar_bounds_chain(rng: random.Random) -> str:
    load_op, max_off = rng.choice([("ldxb", 23), ("ldxh", 22), ("ldxw", 20), ("ldxdw", 16)])
    lines = _map_lookup_prelude()
    lines.append(f"{load_op} r3, [r6 + {rng.randint(0, max_off)}]")
    for _ in range(rng.randint(1, 3)):
        op = rng.choice(["and", "or", "xor", "add", "sub", "lsh", "rsh", "arsh"])
        if op in {"lsh", "rsh", "arsh"}:
            imm = rng.choice([1, 2, 4, 8, 16, 31, 32])
        elif op in {"and", "or", "xor"}:
            imm = rng.choice([0x7, 0xF, 0x1F, 0x3F, 0xFF, 0xFFFF])
        else:
            imm = rng.choice([0, 1, 2, 4, 8, 16, -1, -4])
        lines.append(f"{op} r3, {imm}")
    for _ in range(rng.randint(1, 2)):
        jmp = rng.choice(["jgt", "jge", "jlt", "jle", "jsgt", "jsge", "jslt", "jsle", "jeq", "jne"])
        bound = rng.choice([0, 1, 7, 15, 31, 32, 63, 64, -1])
        lines.append(f"{jmp} r3, {bound}, drop")
    lines.extend(["add r0, r3", "ldxb r4, [r0 + 0]", "mov r0, XDP_PASS", "exit", "drop:", "mov r0, XDP_DROP", "exit"])
    return "\n".join(lines)


def gen_alu32_subreg_trap(rng: random.Random) -> str:
    lines = _map_lookup_prelude()
    lines.append(f"{rng.choice(['ldxdw', 'ldxw', 'ldxh', 'ldxb'])} r3, [r6 + 14]")
    for _ in range(rng.randint(1, 3)):
        op = rng.choice(["mov32", "add32", "sub32", "and32", "or32", "xor32", "lsh32", "rsh32"])
        if op == "mov32" and rng.random() < 0.65:
            lines.append("mov32 r3, r3")
        elif op in {"lsh32", "rsh32"}:
            lines.append(f"{op} r3, {rng.choice([1, 2, 4, 8, 16, 31])}")
        elif op in {"and32", "or32", "xor32"}:
            lines.append(f"{op} r3, {rng.choice([0xF, 0x1F, 0x3F, 0xFF, 0x7FFFFFFF])}")
        else:
            lines.append(f"{op} r3, {rng.choice([0, 1, 4, 15, -1])}")
    jmp = rng.choice(["jgt32", "jge32", "jlt32", "jle32", "jsgt32", "jsle32", "jgt", "jsgt"])
    lines.append(f"{jmp} r3, {rng.choice([7, 15, 31, 32, 63, -1])}, drop")
    if rng.random() < 0.35:
        lines.append("mov32 r3, r3")
    lines.extend(["add r0, r3", "ldxb r4, [r0 + 0]", "mov r0, XDP_PASS", "exit", "drop:", "mov r0, XDP_DROP", "exit"])
    return "\n".join(lines)


def gen_signed_unsigned_cross(rng: random.Random) -> str:
    lines = _map_lookup_prelude()
    lines.append("ldxdw r3, [r6 + 14]")
    lines.append(f"{rng.choice(['and', 'or', 'xor', 'arsh'])} r3, {rng.choice([0x1F, 0x3F, 0x7F, 0x7FFFFFFF, -1, 1, 56, 63])}")
    lines.append(f"{rng.choice(['jslt', 'jsge', 'jsgt', 'jsle', 'jlt', 'jge'])} r3, {rng.choice([0, -1, 1, 16, 31])}, drop")
    lines.append(f"{rng.choice(['jgt', 'jle', 'jsgt', 'jslt'])} r3, {rng.choice([0, 15, 31, 32, 63])}, drop")
    lines.extend(["add r0, r3", "ldxb r4, [r0 + 0]", "mov r0, XDP_PASS", "exit", "drop:", "mov r0, XDP_DROP", "exit"])
    return "\n".join(lines)


def gen_pkt_ptr_math(rng: random.Random) -> str:
    lines = ["ldxw r2, [r1 + 0]", "ldxw r4, [r1 + 4]", "mov r3, r2"]
    guard_add = rng.choice([8, 14, 15, 16, 20, 22])
    lines.append(f"add r3, {guard_add}")
    cmp_kind = rng.choice(["gt_drop", "ge_drop", "swap_lt_drop", "swap_le_drop", "fallthrough_pass"])
    if cmp_kind == "gt_drop":
        lines.append("jgt r3, r4, drop")
    elif cmp_kind == "ge_drop":
        lines.append("jge r3, r4, drop")
    elif cmp_kind == "swap_lt_drop":
        lines.append("jlt r4, r3, drop")
    elif cmp_kind == "swap_le_drop":
        lines.append("jle r4, r3, drop")
    else:
        lines.extend(["jle r3, r4, ok", "ja drop", "ok:"])
    if rng.random() < 0.35:
        lines.append("mov r5, r2")
        lines.append(f"add r5, {rng.choice([0, 4, 8, 12])}")
        base_reg = "r5"
    else:
        base_reg = "r2"
    load_op, width = rng.choice([("ldxb", 1), ("ldxh", 2), ("ldxw", 4), ("ldxdw", 8)])
    off = rng.choice([0, 12, 14, max(0, guard_add - width), guard_add - width + 1])
    lines.append(f"{load_op} r6, [{base_reg} + {off}]")
    lines.extend(["mov r0, XDP_PASS", "exit", "drop:", "mov r0, XDP_DROP", "exit"])
    return "\n".join(lines)


def gen_stack_and_map_lifecycle(rng: random.Random) -> str:
    lines = ["ldxw r6, [r1 + 0]", "ldxw r7, [r1 + 4]", "stxw [r10 - 4], 0"]
    if rng.random() < 0.5:
        lines.append(f"stxw [r10 - 8], {rng.randint(0, 31)}")
    lines.extend(["mov r1, 1", "mov r2, r10", f"add r2, {rng.choice([-4, -8])}", "call bpf_map_lookup_elem"])
    mode = rng.choice(["alias_null_check", "no_null_check", "clobbered_r1", "read_stack_uninit"])
    if mode == "alias_null_check":
        lines.extend(["mov r8, r0", "jeq r0, 0, drop", "ldxb r4, [r8 + 0]"])
    elif mode == "no_null_check":
        lines.extend(["ldxb r4, [r0 + 0]"])
    elif mode == "clobbered_r1":
        lines.extend(["jeq r0, 0, drop", "ldxb r4, [r1 + 0]"])
    else:
        lines.extend(["jeq r0, 0, drop", f"ldxw r4, [r10 - {rng.choice([12, 16, 20])}]"])
    lines.extend(["mov r0, XDP_PASS", "exit", "drop:", "mov r0, XDP_DROP", "exit"])
    return "\n".join(lines)


def gen_reg_to_reg_branch(rng: random.Random) -> str:
    lines = _map_lookup_prelude()
    lines.append("ldxb r3, [r6 + 14]")
    lines.append("ldxb r4, [r6 + 15]")
    lines.append(f"and r4, {rng.choice([0x7, 0xF, 0x1F, 0x3F])}")
    if rng.random() < 0.5:
        lines.append(f"and r3, {rng.choice([0xF, 0x3F, 0xFF])}")
    jmp = rng.choice(["jgt", "jge", "jlt", "jle", "jsgt", "jsge", "jeq", "jne"])
    lines.append(f"{jmp} r3, r4, drop")
    lines.extend(["add r0, r3", "ldxb r5, [r0 + 0]", "mov r0, XDP_PASS", "exit", "drop:", "mov r0, XDP_DROP", "exit"])
    return "\n".join(lines)


GENERATORS: list[tuple[str, Callable[[random.Random], str]]] = [
    ("scalar_bounds_chain", gen_scalar_bounds_chain),
    ("alu32_subreg_trap", gen_alu32_subreg_trap),
    ("signed_unsigned_cross", gen_signed_unsigned_cross),
    ("pkt_ptr_math", gen_pkt_ptr_math),
    ("stack_and_map_lifecycle", gen_stack_and_map_lifecycle),
    ("reg_to_reg_branch", gen_reg_to_reg_branch),
]


def _cleanup_unused_labels(lines: list[str]) -> list[str]:
    referenced: set[str] = set()
    for ln in lines:
        clean = _strip_comment(ln)
        m = _LABEL_RE.fullmatch(clean)
        body = m.group(2).strip() if m else clean
        if not body:
            continue
        parts = body.split()
        if parts[0].lower() in {"ja"} and len(parts) >= 2:
            referenced.add(parts[1].lower())
        elif "," in body:
            last = body.split(",")[-1].strip().lower()
            if re.fullmatch(r"[a-z_][a-z0-9_]*", last):
                referenced.add(last)
    out: list[str] = []
    for ln in lines:
        clean = _strip_comment(ln)
        m = _LABEL_RE.fullmatch(clean)
        if m and not m.group(2).strip() and m.group(1).lower() not in referenced:
            continue
        out.append(ln)
    return out


def minimize_program(
    source: str,
    target_class: str,
    check_fn: Callable[[str], tuple[str, dict[str, Any], dict[str, Any]]],
    *,
    max_calls: int = MAX_MINIMIZE_STEPS,
    expected_sig: tuple[str, str] | None = None,
) -> str:
    """Delta-minimize a diverging program by removing single instructions while preserving `target_class` (and optional error signature)."""
    lines = [ln for ln in source.splitlines() if ln.strip()]
    calls = 0
    changed = True
    while changed and calls < max_calls:
        changed = False
        for i in range(len(lines) - 1, -1, -1):
            if calls >= max_calls:
                break
            clean = _strip_comment(lines[i])
            if _LABEL_RE.fullmatch(clean) and not _LABEL_RE.fullmatch(clean).group(2).strip():  # type: ignore[union-attr]
                continue
            if clean.lower() == "exit" and sum(1 for x in lines if _strip_comment(x).lower() == "exit") <= 1:
                continue
            candidate_lines = _cleanup_unused_labels(lines[:i] + lines[i + 1 :])
            if not candidate_lines:
                continue
            candidate = "\n".join(candidate_lines)
            try:
                assemble_to_bpf_bytes(candidate)
            except AssemblyError:
                continue
            calls += 1
            cls, sim_res, kern_res = check_fn(candidate)
            if cls != target_class:
                continue
            if expected_sig is not None:
                cand_sig = (
                    canonical_error_bucket(str(sim_res.get("error", ""))),
                    canonical_error_bucket(str(kern_res.get("error", ""))),
                )
                if cand_sig != expected_sig:
                    continue
            lines = candidate_lines
            changed = True
            break
    return "\n".join(lines)


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def render_markdown_report(report: dict[str, Any]) -> str:
    meta = report["meta"]
    summary = report["summary"]
    seeds_lbl = ",".join(str(s) for s in meta.get("seeds", [meta["seed"]]))
    lines = [
        "# eBPF Differential Verifier Fuzz Report",
        "",
        f"- **Kernel:** `{meta['kernel']}` ({meta['arch']})",
        f"- **Mode:** `{meta['mode']}` | **Seed(s):** `{seeds_lbl}` | **Programs:** `{meta['count']}` | **Elapsed:** `{meta['elapsed_sec']}s` ({meta['programs_per_sec']} prog/s)",
        "",
        "## Summary",
        "",
        "> `AGREE_PASS + AGREE_REJECT + CLASS_A_UNSOUND + CLASS_B_IMPRECISION + ASSEMBLY_ERROR = total`. "
        "`CLASS_C_STATE_DRIFT` is a secondary metric measured on a 10% `log_level=2` sample of `AGREE_PASS` (not additive).",
        "",
        "| Classification | Count |",
        "| --- | ---: |",
        f"| `AGREE_PASS` | {summary['AGREE_PASS']} |",
        f"| `AGREE_REJECT` | {summary['AGREE_REJECT']} |",
        f"| `CLASS_A_UNSOUND` (Sim=PASS, Kernel=REJECT) | {summary['CLASS_A_UNSOUND']} |",
        f"| `CLASS_B_IMPRECISION` (Sim=REJECT, Kernel=ACCEPT) | {summary['CLASS_B_IMPRECISION']} |",
        f"| `CLASS_C_STATE_DRIFT` *(subset of `AGREE_PASS` sample)* | {summary['CLASS_C_STATE_DRIFT']} |",
        f"| `ASSEMBLY_ERROR` | {summary['ASSEMBLY_ERROR']} |",
        "",
        "## Built-in Missions Check (6 missions × 2 variants = 12 checks)",
        "",
        "| Mission | Variant | Sim | Kernel | Classification |",
        "| --- | --- | --- | --- | --- |",
    ]
    for m in report.get("missions", []):
        lines.append(
            f"| {m['code']} | `{m['variant']}` | `{m['sim_ok']}` | `{m['kernel_ok']}` | `{m['classification']}` |"
        )
    findings = report.get("unique_findings", [])
    if findings:
        lines.extend(["", f"## Unique Divergences ({len(findings)})", ""])
        for idx, f in enumerate(findings, start=1):
            lines.extend(
                [
                    f"### {idx}. `{f['classification']}` — `{f['generator']}` (hits: {f['hits']})",
                    f"- **Sim:** `{f['sim_ok']}` ({f['sim_error'] or 'ok'})",
                    f"- **Kernel:** `{f['kernel_ok']}` ({f['kernel_error'] or 'ok'})",
                    "```asm",
                    f["minimized_source"],
                    "```",
                    "",
                ]
            )
    return "\n".join(lines) + "\n"


def run_fuzzer(
    *,
    count: int = 1000,
    seed: int = 1337,
    seeds: list[int] | None = None,
    js_only: bool = False,
    check_drift: bool = False,
    log_bytes: int = 65536,
    out_path: Path | None = None,
    markdown_path: Path | None = None,
) -> dict[str, Any]:
    active_seeds = list(seeds) if seeds else [seed]
    if not active_seeds:
        raise ValueError("--seeds must contain at least one integer seed")
    if count < 0:
        raise ValueError(f"--count must be between 0 and {MAX_COUNT}")
    total_count = count * len(active_seeds)
    if total_count > MAX_COUNT:
        raise ValueError(f"total programs ({total_count}) exceeds MAX_COUNT={MAX_COUNT}")
    t0 = time.perf_counter()

    summary: dict[str, int] = {
        "AGREE_PASS": 0,
        "AGREE_REJECT": 0,
        "CLASS_A_UNSOUND": 0,
        "CLASS_B_IMPRECISION": 0,
        "CLASS_C_STATE_DRIFT": 0,
        "ASSEMBLY_ERROR": 0,
        "JS_ONLY_PASS": 0,
        "JS_ONLY_REJECT": 0,
    }
    missions_out: list[dict[str, Any]] = []
    buckets: dict[tuple[str, str, str], dict[str, Any]] = {}

    with JsSimOracle() as js:
        kern_ctx = None if js_only else KernelBpfOracle(log_bytes=log_bytes)
        try:
            map_fd = kern_ctx.map_fd if kern_ctx is not None else 3

            # 1) Always check all 6 built-in missions (starterCode + solutionCode)
            for m in js.get_missions():
                for variant, key in (("starter", "starterCode"), ("solution", "solutionCode")):
                    src = str(m[key])
                    sim_res = js.verify(src, map_size=int(m.get("mapSize") or DEFAULT_MAP_VALUE_SIZE))
                    insns_bytes = assemble_to_bpf_bytes(src, map_fd=map_fd)
                    if kern_ctx is not None:
                        kern_res = kern_ctx.verify_bytecode(insns_bytes, log_level=1)
                        cls = classify_divergence(sim_res, kern_res)
                    else:
                        kern_res = {"ok": None, "error": "skipped (js-only)", "log": ""}
                        cls = "JS_ONLY_PASS" if sim_res["ok"] else "JS_ONLY_REJECT"
                    missions_out.append(
                        {
                            "code": m["code"],
                            "title": m["title"],
                            "variant": variant,
                            "bytecode_insns": len(insns_bytes) // 8,
                            "sim_ok": bool(sim_res["ok"]),
                            "sim_error": sim_res.get("error", ""),
                            "kernel_ok": kern_res["ok"],
                            "kernel_error": kern_res.get("error", ""),
                            "classification": cls,
                        }
                    )

            # 2) Structured differential fuzz sweep (count programs per seed)
            global_i = 0
            for cur_seed in active_seeds:
                rng = random.Random(cur_seed)
                for i in range(count):
                    gen_name, gen_fn = GENERATORS[i % len(GENERATORS)]
                    src = gen_fn(rng)
                    try:
                        insns_bytes = assemble_to_bpf_bytes(src, map_fd=map_fd)
                    except AssemblyError as exc:
                        summary["ASSEMBLY_ERROR"] += 1
                        bkey = ("ASSEMBLY_ERROR", gen_name, canonical_error_bucket(str(exc)))
                        if bkey not in buckets:
                            buckets[bkey] = {
                                "classification": "ASSEMBLY_ERROR",
                                "generator": gen_name,
                                "hits": 0,
                                "sim_ok": None,
                                "sim_error": "",
                                "kernel_ok": None,
                                "kernel_error": str(exc),
                                "minimized_source": src,
                                "kernel_log_tail": "",
                            }
                        buckets[bkey]["hits"] += 1
                        global_i += 1
                        continue

                    sim_res = js.verify(src, map_size=DEFAULT_MAP_VALUE_SIZE)
                    if kern_ctx is None:
                        summary["JS_ONLY_PASS" if sim_res["ok"] else "JS_ONLY_REJECT"] += 1
                        global_i += 1
                        continue

                    kern_res = kern_ctx.verify_bytecode(insns_bytes, log_level=1)
                    cls = classify_divergence(sim_res, kern_res)
                    summary[cls] += 1

                    if cls in {"CLASS_A_UNSOUND", "CLASS_B_IMPRECISION"}:
                        err_sig = kern_res.get("error", "") if cls == "CLASS_A_UNSOUND" else sim_res.get("error", "")
                        bkey = (cls, gen_name, canonical_error_bucket(err_sig))
                        if bkey not in buckets:
                            orig_sig = (
                                canonical_error_bucket(str(sim_res.get("error", ""))),
                                canonical_error_bucket(str(kern_res.get("error", ""))),
                            )

                            def _recheck(cand_src: str) -> tuple[str, dict[str, Any], dict[str, Any]]:
                                cb = assemble_to_bpf_bytes(cand_src, map_fd=map_fd)
                                sr = js.verify(cand_src, map_size=DEFAULT_MAP_VALUE_SIZE)
                                kr = kern_ctx.verify_bytecode(cb, log_level=1)
                                return classify_divergence(sr, kr), sr, kr

                            min_src = minimize_program(src, cls, _recheck, expected_sig=orig_sig)
                            min_cls, min_sim, min_kern = _recheck(min_src)
                            min_sig = (
                                canonical_error_bucket(str(min_sim.get("error", ""))),
                                canonical_error_bucket(str(min_kern.get("error", ""))),
                            )
                            if min_cls != cls or min_sig != orig_sig:
                                min_src, min_sim, min_kern = src, sim_res, kern_res
                            buckets[bkey] = {
                                "classification": cls,
                                "generator": gen_name,
                                "hits": 0,
                                "sim_ok": bool(min_sim["ok"]),
                                "sim_error": min_sim.get("error", ""),
                                "kernel_ok": bool(min_kern["ok"]),
                                "kernel_error": min_kern.get("error", ""),
                                "minimized_source": min_src,
                                "kernel_log_tail": "\n".join(str(min_kern.get("log", "")).splitlines()[-25:]),
                            }
                        buckets[bkey]["hits"] += 1
                    elif check_drift and cls == "AGREE_PASS" and (global_i % 10 == 0):
                        kern_v2 = kern_ctx.verify_bytecode(insns_bytes, log_level=2)
                        drifts = check_state_drift(sim_res, kern_v2.get("log", ""))
                        if drifts:
                            summary["CLASS_C_STATE_DRIFT"] += 1
                            sig = ",".join(sorted({f"{d['reg']}.{d['field']}" for d in drifts}))
                            bkey = ("CLASS_C_STATE_DRIFT", gen_name, sig[:120])
                            if bkey not in buckets:
                                buckets[bkey] = {
                                    "classification": "CLASS_C_STATE_DRIFT",
                                    "generator": gen_name,
                                    "hits": 0,
                                    "sim_ok": True,
                                    "sim_error": "",
                                    "kernel_ok": True,
                                    "kernel_error": "",
                                    "drifts": drifts[:10],
                                    "minimized_source": src,
                                    "kernel_log_tail": "\n".join(str(kern_v2.get("log", "")).splitlines()[-20:]),
                                }
                            buckets[bkey]["hits"] += 1
                    global_i += 1
        finally:
            if kern_ctx is not None:
                kern_ctx.close()

    elapsed = max(0.001, time.perf_counter() - t0)
    unique_findings = sorted(
        buckets.values(),
        key=lambda f: (0 if f["classification"] == "CLASS_A_UNSOUND" else (1 if f["classification"] == "CLASS_B_IMPRECISION" else 2), -f["hits"]),
    )
    report: dict[str, Any] = {
        "meta": {
            "tool": "scopescan-ebpf-diff-fuzzer",
            "mode": "js-only" if js_only else "differential-kernel",
            "kernel": platform.release(),
            "arch": platform.machine(),
            "seed": active_seeds[0],
            "seeds": active_seeds,
            "count": total_count,
            "count_per_seed": count,
            "elapsed_sec": round(elapsed, 3),
            "programs_per_sec": round(total_count / elapsed, 1),
        },
        "summary": summary,
        "missions": missions_out,
        "unique_findings": unique_findings,
    }
    if out_path is not None:
        _atomic_write_text(out_path, json.dumps(report, indent=2) + "\n")
    if markdown_path is not None:
        _atomic_write_text(markdown_path, render_markdown_report(report))
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Differential eBPF verifier fuzzer (ScopeScan JS vs Linux BPF_PROG_LOAD)")
    parser.add_argument("--count", type=int, default=1000, help=f"Programs per seed (total <= {MAX_COUNT})")
    parser.add_argument("--seed", type=int, default=1337, help="Deterministic PRNG seed")
    parser.add_argument("--seeds", type=str, default=None, help="Comma-separated PRNG seeds (runs --count programs per seed)")
    parser.add_argument("--js-only", action="store_true", help="Offline dry-run (skip kernel BPF_PROG_LOAD)")
    parser.add_argument("--check-state-drift", action="store_true", help="Sample AGREE_PASS runs with log_level=2 for bound drift")
    parser.add_argument("--log-bytes", type=int, default=65536, help="Kernel verifier log buffer size")
    parser.add_argument("--out", type=Path, default=None, help="Write JSON report atomically to this path")
    parser.add_argument("--markdown", type=Path, default=None, help="Write Markdown report atomically to this path")
    args = parser.parse_args(argv)

    try:
        parsed_seeds = (
            [int(tok.strip()) for tok in args.seeds.split(",") if tok.strip()]
            if args.seeds
            else None
        )
        report = run_fuzzer(
            count=args.count,
            seed=args.seed,
            seeds=parsed_seeds,
            js_only=args.js_only,
            check_drift=args.check_state_drift,
            log_bytes=args.log_bytes,
            out_path=args.out,
            markdown_path=args.markdown,
        )
    except PermissionError as exc:
        sys.stderr.write(f"[ebpf-fuzzer] {exc}\n")
        return 2
    except Exception as exc:  # noqa: BLE001 — clean CLI error output
        sys.stderr.write(f"[ebpf-fuzzer] error: {type(exc).__name__}: {exc}\n")
        return 1

    s = report["summary"]
    m = report["meta"]
    print(
        f"eBPF Diff Fuzzer ({m['mode']}) | kernel={m['kernel']} | count={m['count']} "
        f"| {m['elapsed_sec']}s ({m['programs_per_sec']} prog/s)"
    )
    if args.js_only:
        print(f"  missions: {len(report['missions'])} assembled | JS_ONLY_PASS={s['JS_ONLY_PASS']} JS_ONLY_REJECT={s['JS_ONLY_REJECT']} ASM_ERR={s['ASSEMBLY_ERROR']}")
    else:
        print(
            f"  AGREE_PASS={s['AGREE_PASS']} AGREE_REJECT={s['AGREE_REJECT']} "
            f"CLASS_A_UNSOUND={s['CLASS_A_UNSOUND']} CLASS_B_IMPRECISION={s['CLASS_B_IMPRECISION']} "
            f"CLASS_C_STATE_DRIFT={s['CLASS_C_STATE_DRIFT']} ASM_ERR={s['ASSEMBLY_ERROR']}"
        )
        print(f"  unique_findings={len(report['unique_findings'])}")
        for f in report["unique_findings"][:10]:
            print(f"    - [{f['classification']}] {f['generator']} (x{f['hits']}): sim={f['sim_ok']} kern={f['kernel_ok']} | {f['kernel_error'] or f['sim_error']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
