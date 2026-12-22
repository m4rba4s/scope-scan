# eBPF Differential Verifier Fuzz Report

- **Kernel:** `7.3.9-300.fc45.x86_64` (x86_64)
- **Mode:** `differential-kernel` | **Seed:** `1337` | **Programs:** `2000` | **Elapsed:** `1.778s` (1125.0 prog/s)

## Summary

| Classification | Count |
| --- | ---: |
| `AGREE_PASS` | 905 |
| `AGREE_REJECT` | 770 |
| `CLASS_A_UNSOUND` (Sim=PASS, Kernel=REJECT) | 21 |
| `CLASS_B_IMPRECISION` (Sim=REJECT, Kernel=ACCEPT) | 304 |
| `CLASS_C_STATE_DRIFT` | 25 |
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

## Unique Divergences (27)

### 1. `CLASS_A_UNSOUND` — `signed_unsigned_cross` (hits: 12)
- **Sim:** `True` (ok)
- **Kernel:** `False` (invalid shift -1)
```asm
ldxw r6, [r1 + 0]
ldxw r7, [r1 + 4]
mov r3, r6
add r3, 24
jgt r3, r7, drop
ldxdw r3, [r6 + 14]
arsh r3, 9223372036854775807
drop:
mov r0, XDP_DROP
exit
```

### 2. `CLASS_A_UNSOUND` — `signed_unsigned_cross` (hits: 7)
- **Sim:** `True` (ok)
- **Kernel:** `False` (invalid shift 127)
```asm
ldxw r6, [r1 + 0]
ldxw r7, [r1 + 4]
mov r3, r6
add r3, 24
jgt r3, r7, drop
ldxdw r3, [r6 + 14]
arsh r3, 127
drop:
mov r0, XDP_DROP
exit
```

### 3. `CLASS_A_UNSOUND` — `signed_unsigned_cross` (hits: 2)
- **Sim:** `True` (ok)
- **Kernel:** `False` (Pass a value with one of the accepted pointer or scalar types for this call.)
```asm
stxw [r10 - 4], 0
mov r2, r10
add r2, -4
call bpf_map_lookup_elem
mov r0, XDP_DROP
exit
```

### 4. `CLASS_B_IMPRECISION` — `reg_to_reg_branch` (hits: 138)
- **Sim:** `False` (Insn #11 (line 12): R_map pointer arithmetic on 'map_value_or_null' — check != NULL before offsetting)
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
ldxb r3, [r6 + 14]
add r0, r3
drop:
mov r0, XDP_DROP
exit
```

### 5. `CLASS_B_IMPRECISION` — `stack_and_map_lifecycle` (hits: 58)
- **Sim:** `False` (Insn #3 (line 4): invalid indirect read from stack R2 off=-4 size=4 (uninitialized key bytes))
- **Kernel:** `True` (ok)
```asm
mov r1, 1
mov r2, r10
add r2, -4
call bpf_map_lookup_elem
exit
```

### 6. `CLASS_B_IMPRECISION` — `stack_and_map_lifecycle` (hits: 34)
- **Sim:** `False` (Insn #3 (line 4): invalid indirect read from stack R2 off=-8 size=4 (uninitialized key bytes))
- **Kernel:** `True` (ok)
```asm
mov r1, 1
mov r2, r10
add r2, -8
call bpf_map_lookup_elem
exit
```

### 7. `CLASS_B_IMPRECISION` — `alu32_subreg_trap` (hits: 21)
- **Sim:** `False` (Insn #11 (line 12): R_map pointer arithmetic on 'map_value_or_null' — check != NULL before offsetting)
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
ldxb r3, [r6 + 14]
add r0, r3
drop:
mov r0, XDP_DROP
exit
```

### 8. `CLASS_B_IMPRECISION` — `pkt_ptr_math` (hits: 18)
- **Sim:** `False` (Insn #5 (line 6): invalid access to packet, off=11 size=4, R2(id=1,off=0,r=14) — guard (data + 15) <= data_end first)
- **Kernel:** `True` (ok)
```asm
ldxw r2, [r1 + 0]
ldxw r4, [r1 + 4]
mov r3, r2
add r3, 14
jge r3, r4, drop
ldxw r6, [r2 + 11]
drop:
mov r0, XDP_DROP
exit
```

### 9. `CLASS_B_IMPRECISION` — `scalar_bounds_chain` (hits: 11)
- **Sim:** `False` (Insn #11 (line 12): R_map pointer arithmetic on 'map_value_or_null' — check != NULL before offsetting)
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
ldxb r3, [r6 + 5]
add r0, r3
drop:
mov r0, XDP_DROP
exit
```

### 10. `CLASS_B_IMPRECISION` — `signed_unsigned_cross` (hits: 7)
- **Sim:** `False` (Insn #12 (line 13): R_map pointer arithmetic on 'map_value_or_null' — check != NULL before offsetting)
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
ldxdw r3, [r6 + 14]
or r3, 9223372036854775807
add r0, r3
drop:
mov r0, XDP_DROP
exit
```

### 11. `CLASS_B_IMPRECISION` — `scalar_bounds_chain` (hits: 7)
- **Sim:** `False` (Insn #11 (line 12): R_map pointer arithmetic on 'map_value_or_null' — check != NULL before offsetting)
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
ldxh r3, [r6 + 13]
add r0, r3
drop:
mov r0, XDP_DROP
exit
```

### 12. `CLASS_B_IMPRECISION` — `signed_unsigned_cross` (hits: 4)
- **Sim:** `False` (Insn #12 (line 13): R_map pointer arithmetic on 'map_value_or_null' — check != NULL before offsetting)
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
ldxdw r3, [r6 + 14]
arsh r3, 63
add r0, r3
drop:
mov r0, XDP_DROP
exit
```

### 13. `CLASS_B_IMPRECISION` — `alu32_subreg_trap` (hits: 2)
- **Sim:** `False` (Insn #12 (line 13): R_map pointer arithmetic on 'map_value_or_null' — check != NULL before offsetting)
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
ldxdw r3, [r6 + 14]
rsh32 r3, 16
add r0, r3
drop:
mov r0, XDP_DROP
exit
```

### 14. `CLASS_B_IMPRECISION` — `scalar_bounds_chain` (hits: 1)
- **Sim:** `False` (Insn #11 (line 12): R_map pointer arithmetic on 'map_value_or_null' — check != NULL before offsetting)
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
ldxb r3, [r6 + 18]
add r0, r3
drop:
mov r0, XDP_DROP
exit
```

### 15. `CLASS_B_IMPRECISION` — `scalar_bounds_chain` (hits: 1)
- **Sim:** `False` (Insn #11 (line 12): R_map pointer arithmetic on 'map_value_or_null' — check != NULL before offsetting)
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
ldxw r3, [r6 + 17]
add r0, r3
drop:
mov r0, XDP_DROP
exit
```

### 16. `CLASS_B_IMPRECISION` — `pkt_ptr_math` (hits: 1)
- **Sim:** `False` (Insn #6 (line 7): invalid access to packet, off=14 size=2, R5(id=1,off=0,r=15) — guard (data + 16) <= data_end first)
- **Kernel:** `True` (ok)
```asm
ldxw r2, [r1 + 0]
ldxw r4, [r1 + 4]
mov r3, r2
add r3, 15
jle r4, r3, drop
mov r5, r2
ldxh r6, [r5 + 14]
drop:
mov r0, XDP_DROP
exit
```

### 17. `CLASS_B_IMPRECISION` — `signed_unsigned_cross` (hits: 1)
- **Sim:** `False` (Insn #12 (line 13): R_map pointer arithmetic on 'map_value_or_null' — check != NULL before offsetting)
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
ldxdw r3, [r6 + 14]
or r3, 9223372036854775807
add r0, r3
drop:
mov r0, XDP_DROP
exit
```

### 18. `CLASS_C_STATE_DRIFT` — `scalar_bounds_chain` (hits: 9)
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
ldxw r3, [r6 + 18]
xor r3, 31
rsh r3, 31
lsh r3, 4
jle r3, 32, drop
jge r3, 63, drop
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

### 20. `CLASS_C_STATE_DRIFT` — `signed_unsigned_cross` (hits: 3)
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

### 21. `CLASS_C_STATE_DRIFT` — `scalar_bounds_chain` (hits: 2)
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
ldxw r3, [r6 + 20]
add r3, 2
xor r3, 15
and r3, 7
jlt r3, 1, drop
add r0, r3
ldxb r4, [r0 + 0]
mov r0, XDP_PASS
exit
drop:
mov r0, XDP_DROP
exit
```

### 22. `CLASS_C_STATE_DRIFT` — `scalar_bounds_chain` (hits: 2)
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
ldxdw r3, [r6 + 2]
rsh r3, 16
sub r3, 1
jge r3, 15, drop
jle r3, 32, drop
add r0, r3
ldxb r4, [r0 + 0]
mov r0, XDP_PASS
exit
drop:
mov r0, XDP_DROP
exit
```

### 23. `CLASS_C_STATE_DRIFT` — `signed_unsigned_cross` (hits: 1)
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
jge r3, 1, drop
jgt r3, 32, drop
add r0, r3
ldxb r4, [r0 + 0]
mov r0, XDP_PASS
exit
drop:
mov r0, XDP_DROP
exit
```

### 24. `CLASS_C_STATE_DRIFT` — `signed_unsigned_cross` (hits: 1)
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
or r3, 127
jsgt r3, 31, drop
jslt r3, 0, drop
add r0, r3
ldxb r4, [r0 + 0]
mov r0, XDP_PASS
exit
drop:
mov r0, XDP_DROP
exit
```

### 25. `CLASS_C_STATE_DRIFT` — `signed_unsigned_cross` (hits: 1)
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
xor r3, 31
jsge r3, -1, drop
jgt r3, 0, drop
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

### 27. `CLASS_C_STATE_DRIFT` — `scalar_bounds_chain` (hits: 1)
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

