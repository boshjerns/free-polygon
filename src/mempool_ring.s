.intel_syntax noprefix

# Bounded High-Speed Mempool Ring, Circular Payload Arena & 131k O(1) Dedup Engine
#
# Entry layout (256 bytes = 0x100, cache-line aligned, first 80B compat with pending_entries):
#   0x00 (32B): tx_hash[32]
#   0x20 (8B):  raw_ptr (0 when inactive/evicted/confirmed)
#   0x28 (8B):  raw_len
#   0x30 (8B):  arena_voff (monotonic 64-bit virtual arena offset)
#   0x38 (8B):  seq_u64 (1-based monotonic sequence)
#   0x40 (8B):  detected_head_block (eth_head_number at moment of detection)
#   0x48 (4B):  tx_type (0, 1, 2, 4)
#   0x4c (2B):  rule_idx (i16, -1 if unmatched)
#   0x4e (2B):  rule_sel_idx (i16, -1 if unmatched)
#   0x50 (8B):  detected_at_ms (u64)
#   0x58 (8B):  nonce (u64)
#   0x60 (8B):  gas_limit (u64)
#   0x68 (20B): to[20]
#   0x7c (1B):  has_to (0/1)
#   0x7d (1B):  has_from (0/1, lazy secp256k1 recovery)
#   0x7e (1B):  has_selector (0/1)
#   0x7f (1B):  active_flag (0/1)
#   0x80 (20B): from[20]
#   0x94 (4B):  selector[4]
#   0x98 (2B):  input_off (u16)
#   0x9a (2B):  input_len (u16)
#   0x9c (4B):  matched_rules_mask (u32)
#   0xa0 (32B): value_u256[32] (BE256)
#   0xc0 (32B): max_fee[32] (BE256)
#   0xe0 (32B): max_priority_fee[32] (BE256)

.equ DEDUP_RING_CAP,  131072
.equ DEDUP_RING_MASK, 131071
.equ DEDUP_HASH_CAP,  262144
.equ DEDUP_HASH_MASK, 262143
.equ DEDUP_MMAP_SIZE, (DEDUP_RING_CAP * 32) + (DEDUP_HASH_CAP * 4)

.equ AUX_RULES_OFF,   0x000000
.equ AUX_SUBS_OFF,    0x032000
.equ AUX_ANN_OFF,     0x152000
.equ AUX_CONF_OFF,    0x192000
.equ AUX_SCRATCH_OFF, 0x1d2000
.equ AUX_MMAP_SIZE,   0x2d2000

.equ MEMPOOL_TTL_MS,  600000

.section .text
.global mempool_init, mempool_shutdown, mempool_tick, mempool_status_json
.global mempool_ensure_init, mempool_now_ms
.global mempool_dedup_has, mempool_dedup_insert
.global mempool_ring_insert, mempool_ring_find_active, mempool_ring_remove_active
.global mempool_ring_find_compat, mempool_ring_remove_hash
.global mempool_tick_from_pending

.global mempool_initialized, mempool_mode_disabled, mempool_clock_override_ms
.global mempool_ring_base, mempool_ring_cap, mempool_ring_mask, mempool_max_active
.global mempool_ring_head_seq, mempool_ring_write_seq, mempool_active_count
.global mempool_active_buckets, mempool_active_mask
.global mempool_arena_base, mempool_arena_cap, mempool_arena_mask, mempool_arena_write_voff
.global mempool_dedup_ring, mempool_dedup_buckets, mempool_dedup_seq
.global mempool_aux_base, mempool_rules_ptr, mempool_subs_ptr, mempool_ann_ptr
.global mempool_recent_conf_ptr, mempool_scratch_ptr
.global mempool_mapped_bytes
.global mempool_stat_seen_total, mempool_stat_matched_total, mempool_stat_confirmed_total
.global mempool_stat_ecrecover_total, mempool_stat_ecrecover_skipped

# Current unix epoch milliseconds via clock_gettime(CLOCK_REALTIME),
# clamped monotonically so NTP steps never move detected/confirmed timestamps backwards
# (or mempool_clock_override_ms when non-zero in deterministic unit tests).
mempool_now_ms:
    mov rax, [rip+mempool_clock_override_ms]
    test rax, rax
    jnz .mn_ret
.mn_realtime:
    sub rsp, 24
    mov eax, 228
    xor edi, edi
    mov rsi, rsp
    syscall
    test eax, eax
    js .mn_fallback
    mov rax, [rsp+8]
    xor edx, edx
    mov ecx, 1000000
    div rcx
    imul rcx, [rsp], 1000
    add rax, rcx
    cmp rax, [rip+mempool_last_wall_ms]
    jae .mn_store_wall
    mov rax, [rip+mempool_last_wall_ms]
    add rsp, 24
    ret
.mn_store_wall:
    mov [rip+mempool_last_wall_ms], rax
    add rsp, 24
    ret
.mn_fallback:
    add rsp, 24
    jmp io_now
.mn_ret:
    ret

# Normalize caller-supplied `now_ms` (rdi):
# - In live runtime (mempool_clock_override_ms == 0): if rdi == 0 or rdi < 1_000_000_000_000
#   (e.g. monotonic io_now() ms passed by peer_pool), sample live CLOCK_REALTIME unix ms right now!
# - In deterministic unit tests (mempool_clock_override_ms != 0): keep explicit non-zero rdi verbatim.
.global mempool_normalize_ms
mempool_normalize_ms:
    test rdi, rdi
    jz mempool_now_ms
    cmp qword ptr [rip+mempool_clock_override_ms], 0
    jne .mnm_keep
    mov rax, 1000000000000
    cmp rdi, rax
    jb mempool_now_ms
.mnm_keep:
    mov rax, rdi
    ret

# Ensure mempool is initialized when not in rpc-only mode.
# -> 0 ready, -1 disabled or error.
mempool_ensure_init:
    cmp qword ptr [rip+fp_cfg_mode], 1
    je .mei_disabled
    cmp qword ptr [rip+mempool_initialized], 1
    je .mei_ok
    jmp mempool_init
.mei_ok:
    xor eax, eax
    ret
.mei_disabled:
    mov qword ptr [rip+mempool_mode_disabled], 1
    mov rax, -1
    ret

# mempool_init() -> rax (0 ok, -1 err)
mempool_init:
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 8
    cmp qword ptr [rip+fp_cfg_mode], 1
    jne .mi_check_init
    mov qword ptr [rip+mempool_mode_disabled], 1
    xor eax, eax
    jmp .mi_done
.mi_check_init:
    mov qword ptr [rip+mempool_mode_disabled], 0
    cmp qword ptr [rip+mempool_initialized], 1
    je .mi_ok

    # Clamp fp_cfg_mempool_cap to [256, 32768] and compute power-of-two ring_cap.
    mov rax, [rip+fp_cfg_mempool_cap]
    cmp rax, 256
    jae .mi_cap_hi
    mov eax, 256
.mi_cap_hi:
    cmp rax, 32768
    jbe .mi_cap_ok
    mov eax, 32768
.mi_cap_ok:
    mov [rip+mempool_max_active], rax
    lea rcx, [rax-1]
    bsr rcx, rcx
    inc ecx
    mov r12d, 1
    shl r12, cl
    mov [rip+mempool_ring_cap], r12
    lea rax, [r12-1]
    mov [rip+mempool_ring_mask], rax
    lea rax, [r12*2-1]
    mov [rip+mempool_active_mask], rax

    # 1. mmap 131k dedup ring + 262k bucket table (5 MiB)
    mov rsi, DEDUP_MMAP_SIZE
    call .mi_mmap
    test rax, rax
    jz .mi_fail
    mov [rip+mempool_dedup_ring], rax
    mov qword ptr [rip+mempool_dedup_mmap_size], DEDUP_MMAP_SIZE
    lea rdx, [rax + DEDUP_RING_CAP*32]
    mov [rip+mempool_dedup_buckets], rdx

    # 2. mmap active ring entries (ring_cap * 256) + active hash table (ring_cap * 8)
    mov r13, r12
    shl r13, 8
    lea rsi, [r13 + r12*8 + 4095]
    and rsi, -4096
    mov [rip+mempool_ring_mmap_size], rsi
    call .mi_mmap
    test rax, rax
    jz .mi_fail
    mov [rip+mempool_ring_base], rax
    lea rdx, [rax + r13]
    mov [rip+mempool_active_buckets], rdx

    # 3. mmap circular raw tx payload arena (power-of-two in [4 MiB, 32 MiB])
    mov rsi, r12
    shl rsi, 12
    cmp rsi, 4194304
    jae .mi_arena_hi
    mov esi, 4194304
.mi_arena_hi:
    cmp rsi, 33554432
    jbe .mi_arena_ok
    mov esi, 33554432
.mi_arena_ok:
    mov [rip+mempool_arena_cap], rsi
    lea rax, [rsi-1]
    mov [rip+mempool_arena_mask], rax
    call .mi_mmap
    test rax, rax
    jz .mi_fail
    mov [rip+mempool_arena_base], rax

    # 4. mmap auxiliary tables (rules, WS subs, hash announcements, recent conf, scratch)
    mov esi, AUX_MMAP_SIZE
    call .mi_mmap
    test rax, rax
    jz .mi_fail
    mov [rip+mempool_aux_base], rax
    lea rdx, [rax + AUX_RULES_OFF]
    mov [rip+mempool_rules_ptr], rdx
    lea rdx, [rax + AUX_SUBS_OFF]
    mov [rip+mempool_subs_ptr], rdx
    lea rdx, [rax + AUX_ANN_OFF]
    mov [rip+mempool_ann_ptr], rdx
    lea rdx, [rax + AUX_CONF_OFF]
    mov [rip+mempool_recent_conf_ptr], rdx
    lea rdx, [rax + AUX_SCRATCH_OFF]
    mov [rip+mempool_scratch_ptr], rdx

    # Reset cursors & stats
    mov qword ptr [rip+mempool_ring_head_seq], 1
    mov qword ptr [rip+mempool_ring_write_seq], 1
    mov qword ptr [rip+mempool_active_count], 0
    mov qword ptr [rip+mempool_arena_write_voff], 0
    mov qword ptr [rip+mempool_dedup_seq], 0
    mov qword ptr [rip+mempool_stat_seen_total], 0
    mov qword ptr [rip+mempool_stat_matched_total], 0
    mov qword ptr [rip+mempool_stat_confirmed_total], 0
    mov qword ptr [rip+mempool_stat_ecrecover_total], 0
    mov qword ptr [rip+mempool_stat_ecrecover_skipped], 0
    mov qword ptr [rip+mempool_ws_subs_count], 0
    mov qword ptr [rip+mempool_rules_count], 0
    mov qword ptr [rip+mempool_last_wall_ms], 0
    mov qword ptr [rip+mempool_initialized], 1

    # Load optional --rules JSON file if configured
    mov rdi, [rip+fp_cfg_rules_path]
    test rdi, rdi
    jz .mi_ok
    cmp byte ptr [rdi], 0
    je .mi_ok
    call mempool_rules_load
    test rax, rax
    js .mi_fail

.mi_ok:
    xor eax, eax
    jmp .mi_done
.mi_fail:
    call mempool_shutdown
    mov rax, -1
.mi_done:
    add rsp, 8
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.mi_mmap:
    push r12
    mov r12, rsi
    xor edi, edi
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
    cmp rax, -4095
    jae .mi_mmap_bad
    add [rip+mempool_mapped_bytes], r12
    pop r12
    ret
.mi_mmap_bad:
    xor eax, eax
    pop r12
    ret

# mempool_shutdown() -> void
mempool_shutdown:
    push r12
    mov rdi, [rip+mempool_dedup_ring]
    mov rsi, [rip+mempool_dedup_mmap_size]
    call .ms_unmap
    mov qword ptr [rip+mempool_dedup_ring], 0
    mov qword ptr [rip+mempool_dedup_buckets], 0
    mov qword ptr [rip+mempool_dedup_mmap_size], 0

    mov rdi, [rip+mempool_ring_base]
    mov rsi, [rip+mempool_ring_mmap_size]
    call .ms_unmap
    mov qword ptr [rip+mempool_ring_base], 0
    mov qword ptr [rip+mempool_active_buckets], 0
    mov qword ptr [rip+mempool_ring_mmap_size], 0

    mov rdi, [rip+mempool_arena_base]
    mov rsi, [rip+mempool_arena_cap]
    call .ms_unmap
    mov qword ptr [rip+mempool_arena_base], 0
    mov qword ptr [rip+mempool_arena_cap], 0

    mov rdi, [rip+mempool_aux_base]
    mov esi, AUX_MMAP_SIZE
    call .ms_unmap
    mov qword ptr [rip+mempool_aux_base], 0
    mov qword ptr [rip+mempool_rules_ptr], 0
    mov qword ptr [rip+mempool_subs_ptr], 0
    mov qword ptr [rip+mempool_ann_ptr], 0
    mov qword ptr [rip+mempool_recent_conf_ptr], 0
    mov qword ptr [rip+mempool_scratch_ptr], 0

    mov qword ptr [rip+mempool_mapped_bytes], 0
    mov qword ptr [rip+mempool_active_count], 0
    mov qword ptr [rip+mempool_ws_subs_count], 0
    mov qword ptr [rip+mempool_rules_count], 0
    mov qword ptr [rip+mempool_initialized], 0
    pop r12
    ret

.ms_unmap:
    test rdi, rdi
    jz .ms_unmap_noop
    test rsi, rsi
    jz .ms_unmap_noop
    mov eax, 11
    syscall
.ms_unmap_noop:
    ret

# mempool_dedup_has(rdi=hash32_ptr) -> rax (1 seen, 0 unseen)
mempool_dedup_has:
    cmp qword ptr [rip+mempool_initialized], 1
    jne .mdh_no
    mov r8, [rip+mempool_dedup_buckets]
    mov r9, [rip+mempool_dedup_ring]
    mov eax, [rdi]
    xor eax, [rdi+4]
    and eax, DEDUP_HASH_MASK
.mdh_probe:
    mov ecx, [r8 + rax*4]
    test ecx, ecx
    jz .mdh_no
    dec ecx
    shl rcx, 5
    add rcx, r9
    mov rdx, [rdi]
    cmp rdx, [rcx]
    jne .mdh_next
    mov rdx, [rdi+8]
    cmp rdx, [rcx+8]
    jne .mdh_next
    mov rdx, [rdi+16]
    cmp rdx, [rcx+16]
    jne .mdh_next
    mov rdx, [rdi+24]
    cmp rdx, [rcx+24]
    je .mdh_yes
.mdh_next:
    inc eax
    and eax, DEDUP_HASH_MASK
    jmp .mdh_probe
.mdh_yes:
    mov eax, 1
    ret
.mdh_no:
    xor eax, eax
    ret

# mempool_dedup_insert(rdi=hash32_ptr) -> rax (1 already_present, 0 newly_inserted)
mempool_dedup_insert:
    cmp qword ptr [rip+mempool_initialized], 1
    jne .mdi_noop
    push rbx
    push r12
    push r13
    mov r12, rdi
    call mempool_dedup_has
    test eax, eax
    jnz .mdi_exists

    # Determine FIFO ring slot = dedup_seq & DEDUP_RING_MASK
    mov r13, [rip+mempool_dedup_seq]
    mov ebx, r13d
    and ebx, DEDUP_RING_MASK
    cmp r13, DEDUP_RING_CAP
    jb .mdi_write_slot

    # Evict old hash at ring_idx = ebx from dedup_buckets via backward-shift deletion
    mov r8, [rip+mempool_dedup_buckets]
    mov r9, [rip+mempool_dedup_ring]
    mov rcx, rbx
    shl rcx, 5
    add rcx, r9
    mov eax, [rcx]
    xor eax, [rcx+4]
    and eax, DEDUP_HASH_MASK
    lea edx, [ebx + 1]
.mdi_find_old:
    mov esi, [r8 + rax*4]
    test esi, esi
    jz .mdi_write_slot
    cmp esi, edx
    je .mdi_del_old
    inc eax
    and eax, DEDUP_HASH_MASK
    jmp .mdi_find_old
.mdi_del_old:
    mov ecx, eax
    mov edx, eax
.mdi_shift_loop:
    inc edx
    and edx, DEDUP_HASH_MASK
    mov esi, [r8 + rdx*4]
    test esi, esi
    jz .mdi_shift_end
    lea edi, [esi - 1]
    shl rdi, 5
    add rdi, r9
    mov r10d, [rdi]
    xor r10d, [rdi+4]
    and r10d, DEDUP_HASH_MASK
    mov r11d, edx
    sub r11d, r10d
    and r11d, DEDUP_HASH_MASK
    mov eax, edx
    sub eax, ecx
    and eax, DEDUP_HASH_MASK
    cmp r11d, eax
    jb .mdi_shift_loop
    mov [r8 + rcx*4], esi
    mov ecx, edx
    jmp .mdi_shift_loop
.mdi_shift_end:
    mov dword ptr [r8 + rcx*4], 0

.mdi_write_slot:
    mov r8, [rip+mempool_dedup_buckets]
    mov r9, [rip+mempool_dedup_ring]
    mov rdi, rbx
    shl rdi, 5
    add rdi, r9
    mov rsi, r12
    mov ecx, 4
    rep movsq

    mov eax, [r12]
    xor eax, [r12+4]
    and eax, DEDUP_HASH_MASK
.mdi_ins_probe:
    cmp dword ptr [r8 + rax*4], 0
    je .mdi_ins_put
    inc eax
    and eax, DEDUP_HASH_MASK
    jmp .mdi_ins_probe
.mdi_ins_put:
    lea edx, [ebx + 1]
    mov [r8 + rax*4], edx
    inc qword ptr [rip+mempool_dedup_seq]
    xor eax, eax
    jmp .mdi_ret
.mdi_exists:
    mov eax, 1
.mdi_ret:
    pop r13
    pop r12
    pop rbx
    ret
.mdi_noop:
    xor eax, eax
    ret

# mempool_ring_find_active(rdi=hash32_ptr) -> rax (entry256_ptr or 0)
mempool_ring_find_active:
mempool_ring_find_compat:
    cmp qword ptr [rip+mempool_initialized], 1
    jne .mrfa_none
    mov r8, [rip+mempool_active_buckets]
    mov r9, [rip+mempool_ring_base]
    mov r10, [rip+mempool_active_mask]
    mov eax, [rdi]
    xor eax, [rdi+8]
    and rax, r10
.mrfa_probe:
    mov ecx, [r8 + rax*4]
    test ecx, ecx
    jz .mrfa_none
    dec ecx
    shl rcx, 8
    add rcx, r9
    cmp byte ptr [rcx+0x7f], 1
    jne .mrfa_next
    mov rdx, [rdi]
    cmp rdx, [rcx]
    jne .mrfa_next
    mov rdx, [rdi+8]
    cmp rdx, [rcx+8]
    jne .mrfa_next
    mov rdx, [rdi+16]
    cmp rdx, [rcx+16]
    jne .mrfa_next
    mov rdx, [rdi+24]
    cmp rdx, [rcx+24]
    je .mrfa_found
.mrfa_next:
    inc rax
    and rax, r10
    jmp .mrfa_probe
.mrfa_found:
    mov rax, rcx
    ret
.mrfa_none:
    xor eax, eax
    ret

# mempool_ring_remove_active(rdi=entry256_ptr) -> void
mempool_ring_remove_active:
    cmp qword ptr [rip+mempool_initialized], 1
    jne .mrra_ret
    test rdi, rdi
    jz .mrra_ret
    cmp byte ptr [rdi+0x7f], 1
    jne .mrra_ret

    mov byte ptr [rdi+0x7f], 0
    mov qword ptr [rdi+0x20], 0
    dec qword ptr [rip+mempool_active_count]

    mov r8, [rip+mempool_active_buckets]
    mov r9, [rip+mempool_ring_base]
    mov r10, [rip+mempool_active_mask]
    mov rcx, rdi
    sub rcx, r9
    shr rcx, 8
    inc ecx
    mov eax, [rdi]
    xor eax, [rdi+8]
    and rax, r10
.mrra_find:
    mov esi, [r8 + rax*4]
    test esi, esi
    jz .mrra_ret
    cmp esi, ecx
    je .mrra_del
    inc rax
    and rax, r10
    jmp .mrra_find
.mrra_del:
    mov rcx, rax
    mov rdx, rax
.mrra_shift:
    inc rdx
    and rdx, r10
    mov esi, [r8 + rdx*4]
    test esi, esi
    jz .mrra_end
    lea edi, [esi - 1]
    shl rdi, 8
    add rdi, r9
    mov eax, [rdi]
    xor eax, [rdi+8]
    and rax, r10
    mov r11, rdx
    sub r11, rax
    and r11, r10
    mov rax, rdx
    sub rax, rcx
    and rax, r10
    cmp r11, rax
    jb .mrra_shift
    mov [r8 + rcx*4], esi
    mov rcx, rdx
    jmp .mrra_shift
.mrra_end:
    mov dword ptr [r8 + rcx*4], 0
.mrra_ret:
    ret

# mempool_ring_remove_hash(rdi=hash32_ptr) -> rax (1 removed, 0 absent)
mempool_ring_remove_hash:
    sub rsp, 8
    call mempool_ring_find_active
    test rax, rax
    jz .mrrh_none
    mov rdi, rax
    call mempool_ring_remove_active
    mov eax, 1
    add rsp, 8
    ret
.mrrh_none:
    xor eax, eax
    add rsp, 8
    ret

# Insert prepared 256-byte entry template + copy raw bytes into circular arena.
# mempool_ring_insert(rdi=template256_ptr, rsi=raw_ptr, rdx=raw_len) -> rax (entry_ptr or 0)
mempool_ring_insert:
    cmp qword ptr [rip+mempool_initialized], 1
    jne .mri_bad
    test rdx, rdx
    jz .mri_bad
    cmp rdx, 60000
    ja .mri_bad

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8

    mov r12, rdi
    mov r13, rsi
    mov r14, rdx

    # Compute virtual & physical arena start offset for raw_len (r14)
    mov r15, [rip+mempool_arena_write_voff]
    mov rax, [rip+mempool_arena_mask]
    mov rbx, r15
    and rbx, rax
    lea rcx, [rbx + r14]
    cmp rcx, [rip+mempool_arena_cap]
    jbe .mri_voff_ready
    add r15, rax
    not rax
    and r15, rax
    xor ebx, ebx
.mri_voff_ready:
    lea rbp, [r15 + r14]

    # Evict FIFO head entries while capacity, ring wrap, or arena overlap demands it
.mri_evict_loop:
    mov rax, [rip+mempool_ring_head_seq]
    mov rcx, [rip+mempool_ring_write_seq]
    cmp rax, rcx
    jae .mri_space_ok

    mov rdx, [rip+mempool_active_count]
    cmp rdx, [rip+mempool_max_active]
    jae .mri_do_evict

    mov rdx, rcx
    sub rdx, rax
    cmp rdx, [rip+mempool_ring_cap]
    jae .mri_do_evict

    and rax, [rip+mempool_ring_mask]
    shl rax, 8
    add rax, [rip+mempool_ring_base]
    cmp byte ptr [rax+0x7f], 1
    jne .mri_advance_head
    mov rdx, rbp
    sub rdx, [rax+0x30]
    cmp rdx, [rip+mempool_arena_cap]
    ja .mri_do_evict
    jmp .mri_space_ok

.mri_do_evict:
    mov rax, [rip+mempool_ring_head_seq]
    and rax, [rip+mempool_ring_mask]
    shl rax, 8
    add rax, [rip+mempool_ring_base]
    mov rdi, rax
    call mempool_ring_remove_active
.mri_advance_head:
    inc qword ptr [rip+mempool_ring_head_seq]
    jmp .mri_evict_loop

.mri_space_ok:
    # Copy raw payload into circular arena at physical offset rbx
    mov rdi, [rip+mempool_arena_base]
    add rdi, rbx
    mov r8, rdi
    mov rsi, r13
    mov rcx, r14
    rep movsb
    mov [rip+mempool_arena_write_voff], rbp

    # Populate ring slot at seq = mempool_ring_write_seq
    mov r9, [rip+mempool_ring_write_seq]
    mov r10, r9
    and r10, [rip+mempool_ring_mask]
    mov r11, r10
    shl r11, 8
    add r11, [rip+mempool_ring_base]

    mov rdi, r11
    mov rsi, r12
    mov ecx, 32
    rep movsq

    mov [r11+0x20], r8
    mov [r11+0x28], r14
    mov [r11+0x30], r15
    mov [r11+0x38], r9
    mov byte ptr [r11+0x7f], 1

    # Insert (slot + 1) into active_buckets
    mov r8, [rip+mempool_active_buckets]
    mov rcx, [rip+mempool_active_mask]
    mov eax, [r11]
    xor eax, [r11+8]
    and rax, rcx
.mri_bucket_probe:
    cmp dword ptr [r8 + rax*4], 0
    je .mri_bucket_put
    inc rax
    and rax, rcx
    jmp .mri_bucket_probe
.mri_bucket_put:
    lea edx, [r10d + 1]
    mov [r8 + rax*4], edx
    inc qword ptr [rip+mempool_active_count]
    inc qword ptr [rip+mempool_ring_write_seq]

    mov rax, r11
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.mri_bad:
    xor eax, eax
    ret

# mempool_tick_from_pending() -> void (lightweight bridge from pending_tick)
mempool_tick_from_pending:
    cmp qword ptr [rip+mempool_initialized], 1
    jne .mtfp_ret
    xor edi, edi
    jmp mempool_tick
.mtfp_ret:
    ret

# mempool_tick(rdi=now_ms) -> void
mempool_tick:
    cmp qword ptr [rip+mempool_initialized], 1
    jne .mt_ret
    cmp qword ptr [rip+mempool_mode_disabled], 1
    je .mt_ret
    push rbx
    push r12
    sub rsp, 8
    mov r12, rdi
    mov rdi, r12
    call mempool_normalize_ms
    mov r12, rax
.mt_have_now:
    cmp r12, [rip+mempool_last_tick_ms]
    je .mt_done
    mov [rip+mempool_last_tick_ms], r12

    # Evict expired FIFO head entries (TTL 10 minutes)
    mov ebx, 256
.mt_ttl_loop:
    test ebx, ebx
    jz .mt_ann
    mov rax, [rip+mempool_ring_head_seq]
    cmp rax, [rip+mempool_ring_write_seq]
    jae .mt_ann
    and rax, [rip+mempool_ring_mask]
    shl rax, 8
    add rax, [rip+mempool_ring_base]
    cmp byte ptr [rax+0x7f], 1
    jne .mt_ttl_adv
    mov rdx, [rax+0x50]
    add rdx, MEMPOOL_TTL_MS
    cmp r12, rdx
    jb .mt_ann
    mov rdi, rax
    call mempool_ring_remove_active
.mt_ttl_adv:
    inc qword ptr [rip+mempool_ring_head_seq]
    dec ebx
    jmp .mt_ttl_loop

.mt_ann:
    mov rdi, r12
    call mempool_ann_tick

.mt_done:
    add rsp, 8
    pop r12
    pop rbx
.mt_ret:
    ret

# mempool_status_json(rdi=buf, rsi=cap) -> rax (bytes_written)
# Preserves caller's global j_* writer state completely.
mempool_status_json:
    push rbx
    push r12
    push r13
    sub rsp, 32
    mov r12, rdi
    mov r13, rsi
    mov rdi, rsp
    call j_state_save

    mov rdi, r12
    mov rsi, r13
    call j_init

    cmp qword ptr [rip+fp_cfg_mode], 1
    je .msj_disabled
    cmp qword ptr [rip+mempool_initialized], 1
    jne .msj_uninit

    lea rdi, [rip+msj_enabled_true]
    call j_text
    mov rdi, [rip+mempool_active_count]
    call .msj_dec
    lea rdi, [rip+msj_cap]
    call j_text
    mov rdi, [rip+mempool_max_active]
    call .msj_dec
    lea rdi, [rip+msj_seen]
    call j_text
    mov rdi, [rip+mempool_stat_seen_total]
    call .msj_dec
    lea rdi, [rip+msj_matched]
    call j_text
    mov rdi, [rip+mempool_stat_matched_total]
    call .msj_dec
    lea rdi, [rip+msj_confirmed]
    call j_text
    mov rdi, [rip+mempool_stat_confirmed_total]
    call .msj_dec
    lea rdi, [rip+msj_ecrecover]
    call j_text
    mov rdi, [rip+mempool_stat_ecrecover_total]
    call .msj_dec
    lea rdi, [rip+msj_ecskip]
    call j_text
    mov rdi, [rip+mempool_stat_ecrecover_skipped]
    call .msj_dec
    lea rdi, [rip+msj_subs]
    call j_text
    mov rdi, [rip+mempool_ws_subs_count]
    call .msj_dec
    lea rdi, [rip+msj_rules]
    call j_text
    mov rdi, [rip+mempool_rules_count]
    call .msj_dec
    lea rdi, [rip+msj_mapped]
    call j_text
    mov rdi, [rip+mempool_mapped_bytes]
    call .msj_dec
    mov edi, 125
    call j_char
    jmp .msj_finish

.msj_uninit:
    lea rdi, [rip+msj_enabled_idle]
    call j_text
    mov rdi, [rip+fp_cfg_mempool_cap]
    call .msj_dec
    lea rdi, [rip+msj_idle_tail]
    call j_text
    jmp .msj_finish

.msj_disabled:
    lea rdi, [rip+msj_disabled_str]
    call j_text

.msj_finish:
    call j_finish
    test rax, rax
    jns .msj_restore
    xor eax, eax
.msj_restore:
    mov rbx, rax
    mov rdi, rsp
    call j_state_restore
    mov rax, rbx
    add rsp, 32
    pop r13
    pop r12
    pop rbx
    ret

.msj_dec:
    sub rsp, 40
    mov rsi, rsp
    call u64_decimal
    mov byte ptr [rsp+rax], 0
    mov rdi, rsp
    call j_text
    add rsp, 40
    ret

.section .rodata
msj_enabled_true: .asciz "{\"enabled\":true,\"pending_count\":"
msj_cap:          .asciz ",\"cap\":"
msj_seen:         .asciz ",\"seen_total\":"
msj_matched:      .asciz ",\"matched_total\":"
msj_confirmed:    .asciz ",\"confirmed_total\":"
msj_ecrecover:    .asciz ",\"ecrecover_total\":"
msj_ecskip:       .asciz ",\"ecrecover_skipped\":"
msj_subs:         .asciz ",\"ws_subs\":"
msj_rules:        .asciz ",\"rules_count\":"
msj_mapped:       .asciz ",\"mapped_bytes\":"
msj_enabled_idle: .asciz "{\"enabled\":true,\"pending_count\":0,\"cap\":"
msj_idle_tail:    .asciz ",\"seen_total\":0,\"matched_total\":0,\"confirmed_total\":0,\"ecrecover_total\":0,\"ecrecover_skipped\":0,\"ws_subs\":0,\"rules_count\":0,\"mapped_bytes\":0}"
msj_disabled_str: .asciz "{\"enabled\":false,\"pending_count\":0,\"seen_total\":0,\"matched_total\":0,\"confirmed_total\":0,\"ws_subs\":0,\"rules_count\":0,\"mapped_bytes\":0}"

.section .bss
.balign 16
mempool_initialized:            .quad 0
mempool_mode_disabled:          .quad 0
mempool_clock_override_ms:      .quad 0
mempool_last_wall_ms:           .quad 0
mempool_last_tick_ms:           .quad 0

mempool_ring_base:              .quad 0
mempool_ring_mmap_size:         .quad 0
mempool_ring_cap:               .quad 0
mempool_ring_mask:              .quad 0
mempool_max_active:             .quad 0
mempool_ring_head_seq:          .quad 0
mempool_ring_write_seq:         .quad 0
mempool_active_count:           .quad 0
mempool_active_buckets:         .quad 0
mempool_active_mask:            .quad 0

mempool_arena_base:             .quad 0
mempool_arena_cap:              .quad 0
mempool_arena_mask:             .quad 0
mempool_arena_write_voff:       .quad 0

mempool_dedup_ring:             .quad 0
mempool_dedup_buckets:          .quad 0
mempool_dedup_mmap_size:        .quad 0
mempool_dedup_seq:              .quad 0

mempool_aux_base:               .quad 0
mempool_rules_ptr:              .quad 0
mempool_subs_ptr:               .quad 0
mempool_ann_ptr:                .quad 0
mempool_recent_conf_ptr:        .quad 0
mempool_scratch_ptr:            .quad 0

mempool_mapped_bytes:           .quad 0
mempool_stat_seen_total:        .quad 0
mempool_stat_matched_total:     .quad 0
mempool_stat_confirmed_total:   .quad 0
mempool_stat_ecrecover_total:   .quad 0
mempool_stat_ecrecover_skipped: .quad 0

.section .note.GNU-stack,"",@progbits
