# eBPF Differential Verifier Fuzz Report

- **Kernel:** `7.3.9-300.fc45.x86_64` (x86_64)
- **Mode:** `differential-kernel` | **Seed:** `1337` | **Programs:** `2000` | **Elapsed:** `1.656s` (1207.5 prog/s)

## Summary

| Classification | Count |
| --- | ---: |
| `AGREE_PASS` | 947 |
| `AGREE_REJECT` | 789 |
| `CLASS_A_UNSOUND` (Sim=PASS, Kernel=REJECT) | 2 |
| `CLASS_B_IMPRECISION` (Sim=REJECT, Kernel=ACCEPT) | 262 |
| `CLASS_C_STATE_DRIFT` | 44 |
| `ASSEMBLY_ERROR` | 0 |

## Built-in Missions Check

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

## Unique Divergences (19)

### 1. `CLASS_A_UNSOUND` — `signed_unsigned_cross` (hits: 2)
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
jeq r0, 0, drop
ldxdw r3, [r6 + 14]
and r3, 9223372036854775807
jsgt r3, 15, drop
add r0, r3
drop:
mov r0, XDP_DROP
exit
```

### 2. `CLASS_B_IMPRECISION` — `reg_to_reg_branch` (hits: 138)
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

### 3. `CLASS_B_IMPRECISION` — `stack_and_map_lifecycle` (hits: 58)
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

### 4. `CLASS_B_IMPRECISION` — `stack_and_map_lifecycle` (hits: 34)
- **Sim:** `False` (Insn #3 (line 4): invalid indirect read from stack R2 off=-8 size=4 (uninitialized key bytes))
- **Kernel:** `True` (ok)
```asm
mov r1, 1
mov r2, r10
add r2, -8
call bpf_map_lookup_elem
exit
```

### 5. `CLASS_B_IMPRECISION` — `alu32_subreg_trap` (hits: 21)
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

### 6. `CLASS_B_IMPRECISION` — `signed_unsigned_cross` (hits: 7)
- **Sim:** `False` (Insn #14 (line 15): map_value offset 9223372036854776000 outside map value size (64B))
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
or r3, 9223372036854775807
jslt r3, 31, drop
add r0, r3
drop:
mov r0, XDP_DROP
exit
```

### 7. `CLASS_B_IMPRECISION` — `alu32_subreg_trap` (hits: 2)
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

### 8. `CLASS_B_IMPRECISION` — `scalar_bounds_chain` (hits: 1)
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

### 9. `CLASS_B_IMPRECISION` — `signed_unsigned_cross` (hits: 1)
- **Sim:** `False` (Insn #13 (line 14): min value is negative (smin=S64_MIN), either use unsigned bound (jgt) or 'var &= const')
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
or r3, 9223372036854775807
add r0, r3
drop:
mov r0, XDP_DROP
exit
```

### 10. `CLASS_C_STATE_DRIFT` — `signed_unsigned_cross` (hits: 19)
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
xor r3, 9223372036854775807
jslt r3, 16, drop
jsgt r3, 32, drop
add r0, r3
ldxb r4, [r0 + 0]
mov r0, XDP_PASS
exit
drop:
mov r0, XDP_DROP
exit
```

### 11. `CLASS_C_STATE_DRIFT` — `scalar_bounds_chain` (hits: 13)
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
ldxw r3, [r6 + 2]
xor r3, 15
xor r3, 65535
xor r3, 7
jsge r3, 31, drop
add r0, r3
ldxb r4, [r0 + 0]
mov r0, XDP_PASS
exit
drop:
mov r0, XDP_DROP
exit
```

### 12. `CLASS_C_STATE_DRIFT` — `signed_unsigned_cross` (hits: 3)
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

### 13. `CLASS_C_STATE_DRIFT` — `scalar_bounds_chain` (hits: 2)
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

### 14. `CLASS_C_STATE_DRIFT` — `signed_unsigned_cross` (hits: 2)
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

### 15. `CLASS_C_STATE_DRIFT` — `signed_unsigned_cross` (hits: 1)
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
jsge r3, 16, drop
jslt r3, 32, drop
add r0, r3
ldxb r4, [r0 + 0]
mov r0, XDP_PASS
exit
drop:
mov r0, XDP_DROP
exit
```

### 16. `CLASS_C_STATE_DRIFT` — `scalar_bounds_chain` (hits: 1)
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

### 17. `CLASS_C_STATE_DRIFT` — `signed_unsigned_cross` (hits: 1)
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
jslt r3, 16, drop
jgt r3, 31, drop
add r0, r3
ldxb r4, [r0 + 0]
mov r0, XDP_PASS
exit
drop:
mov r0, XDP_DROP
exit
```

### 18. `CLASS_C_STATE_DRIFT` — `scalar_bounds_chain` (hits: 1)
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
ldxdw r3, [r6 + 15]
or r3, 15
xor r3, 63
lsh r3, 8
jgt r3, 7, drop
jne r3, 7, drop
add r0, r3
ldxb r4, [r0 + 0]
mov r0, XDP_PASS
exit
drop:
mov r0, XDP_DROP
exit
```

### 19. `CLASS_C_STATE_DRIFT` — `scalar_bounds_chain` (hits: 1)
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
ldxh r3, [r6 + 12]
xor r3, 65535
add r3, 16
lsh r3, 31
jsgt r3, 31, drop
jsgt r3, 0, drop
add r0, r3
ldxb r4, [r0 + 0]
mov r0, XDP_PASS
exit
drop:
mov r0, XDP_DROP
exit
```

