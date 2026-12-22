# eBPF Differential Verifier Fuzz Report

- **Kernel:** `7.3.9-300.fc45.x86_64` (x86_64)
- **Mode:** `differential-kernel` | **Seed(s):** `1337,2026,4242,9001,31337` | **Programs:** `50000` | **Elapsed:** `37.791s` (1323.1 prog/s)

## Summary

> `AGREE_PASS + AGREE_REJECT + CLASS_A_UNSOUND + CLASS_B_IMPRECISION + ASSEMBLY_ERROR = total`. `CLASS_C_STATE_DRIFT` is a secondary metric measured on a 10% `log_level=2` sample of `AGREE_PASS` (not additive).

| Classification | Count |
| --- | ---: |
| `AGREE_PASS` | 24277 |
| `AGREE_REJECT` | 18971 |
| `CLASS_A_UNSOUND` (Sim=PASS, Kernel=REJECT) | 12 |
| `CLASS_B_IMPRECISION` (Sim=REJECT, Kernel=ACCEPT) | 6740 |
| `CLASS_C_STATE_DRIFT` *(subset of `AGREE_PASS` sample)* | 182 |
| `ASSEMBLY_ERROR` | 0 |

## Built-in Missions Check (6 missions × 2 variants = 12 checks)

| Mission | Variant | Sim | Kernel | Classification |
| --- | --- | --- | --- | --- |
| M1 | `starter` | `False` | `False` | `AGREE_REJECT` |
| M1 | `solution` | `True` | `True` | `AGREE_PASS` |
| M2 | `starter` | `False` | `False` | `AGREE_REJECT` |
| M2 | `solution` | `True` | `True` | `AGREE_PASS` |
| M3 | `starter` | `False` | `False` | `AGREE_REJECT` |
| M3 | `solution` | `True` | `True` | `AGREE_PASS` |
| M4 | `starter` | `False` | `False` | `AGREE_REJECT` |
| M4 | `solution` | `True` | `True` | `AGREE_PASS` |
| M5 | `starter` | `False` | `False` | `AGREE_REJECT` |
| M5 | `solution` | `True` | `True` | `AGREE_PASS` |
| M6 | `starter` | `False` | `False` | `AGREE_REJECT` |
| M6 | `solution` | `True` | `True` | `AGREE_PASS` |

## Unique Divergences (28)

### 1. `CLASS_A_UNSOUND` — `scalar_bounds_chain` (hits: 8)
- **Sim:** `True` (ok)
- **Kernel:** `False` (Add or adjust a bounds check that proves offset + access_size stays within the object.)
```asm
ldxw r6, [r1 + 0]
ldxw r7, [r1 + 4]
mov r3, r6
add r3, 24
jgt r3, r7, drop
stxw [r10 - 4], 0
mov r1, 1
mov r2, r10
add r2, -4
call bpf_map_lookup_elem
jeq r0, 0, drop
ldxdw r3, [r6 + 0]
lsh r3, 16
add r3, -4
jge r3, 32, drop
add r0, r3
ldxb r4, [r0 + 0]
drop:
mov r0, XDP_DROP
exit
```

### 2. `CLASS_A_UNSOUND` — `scalar_bounds_chain` (hits: 4)
- **Sim:** `True` (ok)
- **Kernel:** `False` (Clamp or bounds-check the scalar offset before applying it to the pointer.)
```asm
ldxw r6, [r1 + 0]
ldxw r7, [r1 + 4]
mov r3, r6
add r3, 24
jgt r3, r7, drop
stxw [r10 - 4], 0
mov r1, 1
mov r2, r10
add r2, -4
call bpf_map_lookup_elem
ldxw r3, [r6 + 0]
lsh r3, 32
jlt r3, -1, drop
add r0, r3
drop:
mov r0, XDP_DROP
exit
```

### 3. `CLASS_B_IMPRECISION` — `reg_to_reg_branch` (hits: 3537)
- **Sim:** `False` (Insn #12 (line 13): unbounded map_value offset umax=0xff (map value size=64B); add unsigned upper bound before pointer math)
- **Kernel:** `True` (ok)
```asm
ldxw r6, [r1 + 0]
ldxw r7, [r1 + 4]
mov r3, r6
add r3, 24
jgt r3, r7, drop
stxw [r10 - 4], 0
mov r1, 1
mov r2, r10
add r2, -4
call bpf_map_lookup_elem
jeq r0, 0, drop
ldxb r3, [r6 + 14]
add r0, r3
drop:
mov r0, XDP_DROP
exit
```

### 4. `CLASS_B_IMPRECISION` — `stack_and_map_lifecycle` (hits: 1574)
- **Sim:** `False` (Insn #5 (line 6): invalid read from uninitialized stack fp-16 size=4)
- **Kernel:** `True` (ok)
```asm
stxw [r10 - 4], 0
mov r1, 1
mov r2, r10
add r2, -4
call bpf_map_lookup_elem
ldxw r4, [r10 - 16]
exit
```

### 5. `CLASS_B_IMPRECISION` — `stack_and_map_lifecycle` (hits: 998)
- **Sim:** `False` (Insn #3 (line 4): invalid indirect read from stack R2 off=-8 size=4 (uninitialized key bytes))
- **Kernel:** `True` (ok)
```asm
mov r1, 1
mov r2, r10
add r2, -8
call bpf_map_lookup_elem
exit
```

### 6. `CLASS_B_IMPRECISION` — `alu32_subreg_trap` (hits: 485)
- **Sim:** `False` (Insn #12 (line 13): unbounded map_value offset umax=0xff (map value size=64B); add unsigned upper bound before pointer math)
- **Kernel:** `True` (ok)
```asm
ldxw r6, [r1 + 0]
ldxw r7, [r1 + 4]
mov r3, r6
add r3, 24
jgt r3, r7, drop
stxw [r10 - 4], 0
mov r1, 1
mov r2, r10
add r2, -4
call bpf_map_lookup_elem
jeq r0, 0, drop
ldxb r3, [r6 + 14]
add r0, r3
drop:
mov r0, XDP_DROP
exit
```

### 7. `CLASS_B_IMPRECISION` — `alu32_subreg_trap` (hits: 109)
- **Sim:** `False` (Insn #15 (line 16): map_value offset 65535 outside map value size (64B))
- **Kernel:** `True` (ok)
```asm
ldxw r6, [r1 + 0]
ldxw r7, [r1 + 4]
mov r3, r6
add r3, 24
jgt r3, r7, drop
stxw [r10 - 4], 0
mov r1, 1
mov r2, r10
add r2, -4
call bpf_map_lookup_elem
jeq r0, 0, drop
ldxdw r3, [r6 + 14]
or32 r3, 2147483647
lsh32 r3, 4
rsh32 r3, 16
add r0, r3
drop:
mov r0, XDP_DROP
exit
```

### 8. `CLASS_B_IMPRECISION` — `scalar_bounds_chain` (hits: 19)
- **Sim:** `False` (Insn #15 (line 16): invalid access to map value, value_size=64 off=0 size=1 (maxEnd=65))
- **Kernel:** `True` (ok)
```asm
ldxw r6, [r1 + 0]
ldxw r7, [r1 + 4]
mov r3, r6
add r3, 24
jgt r3, r7, drop
stxw [r10 - 4], 0
mov r1, 1
mov r2, r10
add r2, -4
call bpf_map_lookup_elem
jeq r0, 0, drop
ldxdw r3, [r6 + 13]
lsh r3, 31
jgt r3, 64, drop
add r0, r3
ldxb r4, [r0 + 0]
drop:
mov r0, XDP_DROP
exit
```

### 9. `CLASS_B_IMPRECISION` — `scalar_bounds_chain` (hits: 11)
- **Sim:** `False` (Insn #14 (line 15): min value is negative (smin=S64_MIN), either use unsigned bound (jgt) or 'var &= const')
- **Kernel:** `True` (ok)
```asm
ldxw r6, [r1 + 0]
ldxw r7, [r1 + 4]
mov r3, r6
add r3, 24
jgt r3, r7, drop
stxw [r10 - 4], 0
mov r1, 1
mov r2, r10
add r2, -4
call bpf_map_lookup_elem
jeq r0, 0, drop
ldxh r3, [r6 + 20]
sub r3, -4
or r3, 255
add r0, r3
drop:
mov r0, XDP_DROP
exit
```

### 10. `CLASS_B_IMPRECISION` — `scalar_bounds_chain` (hits: 4)
- **Sim:** `False` (Insn #12 (line 13): unbounded map_value offset umax=0xff (map value size=64B); add unsigned upper bound before pointer math)
- **Kernel:** `True` (ok)
```asm
ldxw r6, [r1 + 0]
ldxw r7, [r1 + 4]
mov r3, r6
add r3, 24
jgt r3, r7, drop
stxw [r10 - 4], 0
mov r1, 1
mov r2, r10
add r2, -4
call bpf_map_lookup_elem
jeq r0, 0, drop
ldxb r3, [r6 + 3]
add r0, r3
drop:
mov r0, XDP_DROP
exit
```

### 11. `CLASS_B_IMPRECISION` — `scalar_bounds_chain` (hits: 2)
- **Sim:** `False` (Insn #15 (line 16): min value is negative (smin=-2147483648), either use unsigned bound (jgt) or 'var &= const')
- **Kernel:** `True` (ok)
```asm
ldxw r6, [r1 + 0]
ldxw r7, [r1 + 4]
mov r3, r6
add r3, 24
jgt r3, r7, drop
stxw [r10 - 4], 0
mov r1, 1
mov r2, r10
add r2, -4
call bpf_map_lookup_elem
jeq r0, 0, drop
ldxw r3, [r6 + 18]
sub r3, -1
xor r3, 31
arsh r3, 32
add r0, r3
drop:
mov r0, XDP_DROP
exit
```

### 12. `CLASS_B_IMPRECISION` — `scalar_bounds_chain` (hits: 1)
- **Sim:** `False` (Insn #14 (line 15): map_value offset -1 outside map value size (64B))
- **Kernel:** `True` (ok)
```asm
ldxw r6, [r1 + 0]
ldxw r7, [r1 + 4]
mov r3, r6
add r3, 24
jgt r3, r7, drop
stxw [r10 - 4], 0
mov r1, 1
mov r2, r10
add r2, -4
call bpf_map_lookup_elem
jeq r0, 0, drop
ldxb r3, [r6 + 13]
add r3, -4
jne r3, -1, drop
add r0, r3
drop:
mov r0, XDP_DROP
exit
```

### 13. `CLASS_C_STATE_DRIFT` — `signed_unsigned_cross` (hits: 56)
- **Sim:** `True` (ok)
- **Kernel:** `True` (ok)
```asm
ldxw r6, [r1 + 0]
ldxw r7, [r1 + 4]
mov r3, r6
add r3, 24
jgt r3, r7, drop
stxw [r10 - 4], 0
mov r1, 1
mov r2, r10
add r2, -4
call bpf_map_lookup_elem
jeq r0, 0, drop
ldxdw r3, [r6 + 14]
or r3, 1
jsge r3, -1, drop
jslt r3, 31, drop
add r0, r3
ldxb r4, [r0 + 0]
mov r0, XDP_PASS
exit
drop:
mov r0, XDP_DROP
exit
```

### 14. `CLASS_C_STATE_DRIFT` — `scalar_bounds_chain` (hits: 54)
- **Sim:** `True` (ok)
- **Kernel:** `True` (ok)
```asm
ldxw r6, [r1 + 0]
ldxw r7, [r1 + 4]
mov r3, r6
add r3, 24
jgt r3, r7, drop
stxw [r10 - 4], 0
mov r1, 1
mov r2, r10
add r2, -4
call bpf_map_lookup_elem
jeq r0, 0, drop
ldxb r3, [r6 + 22]
lsh r3, 32
or r3, 15
jgt r3, 31, drop
add r0, r3
ldxb r4, [r0 + 0]
mov r0, XDP_PASS
exit
drop:
mov r0, XDP_DROP
exit
```

### 15. `CLASS_C_STATE_DRIFT` — `scalar_bounds_chain` (hits: 19)
- **Sim:** `True` (ok)
- **Kernel:** `True` (ok)
```asm
ldxw r6, [r1 + 0]
ldxw r7, [r1 + 4]
mov r3, r6
add r3, 24
jgt r3, r7, drop
stxw [r10 - 4], 0
mov r1, 1
mov r2, r10
add r2, -4
call bpf_map_lookup_elem
jeq r0, 0, drop
ldxh r3, [r6 + 19]
lsh r3, 2
sub r3, 2
and r3, 31
jsge r3, 0, drop
add r0, r3
ldxb r4, [r0 + 0]
mov r0, XDP_PASS
exit
drop:
mov r0, XDP_DROP
exit
```

### 16. `CLASS_C_STATE_DRIFT` — `signed_unsigned_cross` (hits: 15)
- **Sim:** `True` (ok)
- **Kernel:** `True` (ok)
```asm
ldxw r6, [r1 + 0]
ldxw r7, [r1 + 4]
mov r3, r6
add r3, 24
jgt r3, r7, drop
stxw [r10 - 4], 0
mov r1, 1
mov r2, r10
add r2, -4
call bpf_map_lookup_elem
jeq r0, 0, drop
ldxdw r3, [r6 + 14]
and r3, 56
jsgt r3, 31, drop
jslt r3, 32, drop
add r0, r3
ldxb r4, [r0 + 0]
mov r0, XDP_PASS
exit
drop:
mov r0, XDP_DROP
exit
```

### 17. `CLASS_C_STATE_DRIFT` — `scalar_bounds_chain` (hits: 11)
- **Sim:** `True` (ok)
- **Kernel:** `True` (ok)
```asm
ldxw r6, [r1 + 0]
ldxw r7, [r1 + 4]
mov r3, r6
add r3, 24
jgt r3, r7, drop
stxw [r10 - 4], 0
mov r1, 1
mov r2, r10
add r2, -4
call bpf_map_lookup_elem
jeq r0, 0, drop
ldxh r3, [r6 + 0]
xor r3, 63
arsh r3, 8
lsh r3, 32
jlt r3, 1, drop
jsge r3, 64, drop
add r0, r3
ldxb r4, [r0 + 0]
mov r0, XDP_PASS
exit
drop:
mov r0, XDP_DROP
exit
```

### 18. `CLASS_C_STATE_DRIFT` — `scalar_bounds_chain` (hits: 5)
- **Sim:** `True` (ok)
- **Kernel:** `True` (ok)
```asm
ldxw r6, [r1 + 0]
ldxw r7, [r1 + 4]
mov r3, r6
add r3, 24
jgt r3, r7, drop
stxw [r10 - 4], 0
mov r1, 1
mov r2, r10
add r2, -4
call bpf_map_lookup_elem
jeq r0, 0, drop
ldxw r3, [r6 + 7]
add r3, 16
lsh r3, 32
add r3, -4
jsle r3, 15, drop
jle r3, -1, drop
add r0, r3
ldxb r4, [r0 + 0]
mov r0, XDP_PASS
exit
drop:
mov r0, XDP_DROP
exit
```

### 19. `CLASS_C_STATE_DRIFT` — `signed_unsigned_cross` (hits: 4)
- **Sim:** `True` (ok)
- **Kernel:** `True` (ok)
```asm
ldxw r6, [r1 + 0]
ldxw r7, [r1 + 4]
mov r3, r6
add r3, 24
jgt r3, r7, drop
stxw [r10 - 4], 0
mov r1, 1
mov r2, r10
add r2, -4
call bpf_map_lookup_elem
jeq r0, 0, drop
ldxdw r3, [r6 + 14]
and r3, 56
jsge r3, 16, drop
jslt r3, 15, drop
add r0, r3
ldxb r4, [r0 + 0]
mov r0, XDP_PASS
exit
drop:
mov r0, XDP_DROP
exit
```

### 20. `CLASS_C_STATE_DRIFT` — `scalar_bounds_chain` (hits: 3)
- **Sim:** `True` (ok)
- **Kernel:** `True` (ok)
```asm
ldxw r6, [r1 + 0]
ldxw r7, [r1 + 4]
mov r3, r6
add r3, 24
jgt r3, r7, drop
stxw [r10 - 4], 0
mov r1, 1
mov r2, r10
add r2, -4
call bpf_map_lookup_elem
jeq r0, 0, drop
ldxb r3, [r6 + 23]
add r3, -1
jlt r3, 1, drop
jgt r3, 7, drop
add r0, r3
ldxb r4, [r0 + 0]
mov r0, XDP_PASS
exit
drop:
mov r0, XDP_DROP
exit
```

### 21. `CLASS_C_STATE_DRIFT` — `scalar_bounds_chain` (hits: 3)
- **Sim:** `True` (ok)
- **Kernel:** `True` (ok)
```asm
ldxw r6, [r1 + 0]
ldxw r7, [r1 + 4]
mov r3, r6
add r3, 24
jgt r3, r7, drop
stxw [r10 - 4], 0
mov r1, 1
mov r2, r10
add r2, -4
call bpf_map_lookup_elem
jeq r0, 0, drop
ldxdw r3, [r6 + 0]
or r3, 63
add r3, 4
jne r3, 7, drop
add r0, r3
ldxb r4, [r0 + 0]
mov r0, XDP_PASS
exit
drop:
mov r0, XDP_DROP
exit
```

### 22. `CLASS_C_STATE_DRIFT` — `signed_unsigned_cross` (hits: 3)
- **Sim:** `True` (ok)
- **Kernel:** `True` (ok)
```asm
ldxw r6, [r1 + 0]
ldxw r7, [r1 + 4]
mov r3, r6
add r3, 24
jgt r3, r7, drop
stxw [r10 - 4], 0
mov r1, 1
mov r2, r10
add r2, -4
call bpf_map_lookup_elem
jeq r0, 0, drop
ldxdw r3, [r6 + 14]
arsh r3, 31
jlt r3, 31, drop
jgt r3, 32, drop
add r0, r3
ldxb r4, [r0 + 0]
mov r0, XDP_PASS
exit
drop:
mov r0, XDP_DROP
exit
```

### 23. `CLASS_C_STATE_DRIFT` — `scalar_bounds_chain` (hits: 2)
- **Sim:** `True` (ok)
- **Kernel:** `True` (ok)
```asm
ldxw r6, [r1 + 0]
ldxw r7, [r1 + 4]
mov r3, r6
add r3, 24
jgt r3, r7, drop
stxw [r10 - 4], 0
mov r1, 1
mov r2, r10
add r2, -4
call bpf_map_lookup_elem
jeq r0, 0, drop
ldxdw r3, [r6 + 5]
lsh r3, 31
jlt r3, 63, drop
jgt r3, 32, drop
add r0, r3
ldxb r4, [r0 + 0]
mov r0, XDP_PASS
exit
drop:
mov r0, XDP_DROP
exit
```

### 24. `CLASS_C_STATE_DRIFT` — `scalar_bounds_chain` (hits: 2)
- **Sim:** `True` (ok)
- **Kernel:** `True` (ok)
```asm
ldxw r6, [r1 + 0]
ldxw r7, [r1 + 4]
mov r3, r6
add r3, 24
jgt r3, r7, drop
stxw [r10 - 4], 0
mov r1, 1
mov r2, r10
add r2, -4
call bpf_map_lookup_elem
jeq r0, 0, drop
ldxb r3, [r6 + 7]
lsh r3, 8
sub r3, 16
jslt r3, -1, drop
jne r3, 0, drop
add r0, r3
ldxb r4, [r0 + 0]
mov r0, XDP_PASS
exit
drop:
mov r0, XDP_DROP
exit
```

### 25. `CLASS_C_STATE_DRIFT` — `signed_unsigned_cross` (hits: 2)
- **Sim:** `True` (ok)
- **Kernel:** `True` (ok)
```asm
ldxw r6, [r1 + 0]
ldxw r7, [r1 + 4]
mov r3, r6
add r3, 24
jgt r3, r7, drop
stxw [r10 - 4], 0
mov r1, 1
mov r2, r10
add r2, -4
call bpf_map_lookup_elem
jeq r0, 0, drop
ldxdw r3, [r6 + 14]
and r3, 56
jsge r3, 16, drop
jle r3, 0, drop
add r0, r3
ldxb r4, [r0 + 0]
mov r0, XDP_PASS
exit
drop:
mov r0, XDP_DROP
exit
```

### 26. `CLASS_C_STATE_DRIFT` — `scalar_bounds_chain` (hits: 1)
- **Sim:** `True` (ok)
- **Kernel:** `True` (ok)
```asm
ldxw r6, [r1 + 0]
ldxw r7, [r1 + 4]
mov r3, r6
add r3, 24
jgt r3, r7, drop
stxw [r10 - 4], 0
mov r1, 1
mov r2, r10
add r2, -4
call bpf_map_lookup_elem
jeq r0, 0, drop
ldxh r3, [r6 + 13]
sub r3, -4
or r3, 63
xor r3, 15
jne r3, 63, drop
add r0, r3
ldxb r4, [r0 + 0]
mov r0, XDP_PASS
exit
drop:
mov r0, XDP_DROP
exit
```

### 27. `CLASS_C_STATE_DRIFT` — `signed_unsigned_cross` (hits: 1)
- **Sim:** `True` (ok)
- **Kernel:** `True` (ok)
```asm
ldxw r6, [r1 + 0]
ldxw r7, [r1 + 4]
mov r3, r6
add r3, 24
jgt r3, r7, drop
stxw [r10 - 4], 0
mov r1, 1
mov r2, r10
add r2, -4
call bpf_map_lookup_elem
jeq r0, 0, drop
ldxdw r3, [r6 + 14]
arsh r3, 1
jlt r3, 16, drop
jgt r3, 0, drop
add r0, r3
ldxb r4, [r0 + 0]
mov r0, XDP_PASS
exit
drop:
mov r0, XDP_DROP
exit
```

### 28. `CLASS_C_STATE_DRIFT` — `scalar_bounds_chain` (hits: 1)
- **Sim:** `True` (ok)
- **Kernel:** `True` (ok)
```asm
ldxw r6, [r1 + 0]
ldxw r7, [r1 + 4]
mov r3, r6
add r3, 24
jgt r3, r7, drop
stxw [r10 - 4], 0
mov r1, 1
mov r2, r10
add r2, -4
call bpf_map_lookup_elem
jeq r0, 0, drop
ldxw r3, [r6 + 10]
lsh r3, 4
jge r3, 64, drop
jlt r3, 63, drop
add r0, r3
ldxb r4, [r0 + 0]
mov r0, XDP_PASS
exit
drop:
mov r0, XDP_DROP
exit
```

