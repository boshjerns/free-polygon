.intel_syntax noprefix

# Configurable Mempool Subscription Filter Parser & Fast Pre-Ecrecover Matcher
#
# Subscription struct layout (4,608 bytes = 0x1200 per sub, max 256 subs in mempool_subs_ptr):
#   0x0000 (8B):    ws_token (0 = empty slot)
#   0x0008 (8B):    sub_seq (u64)
#   0x0010 (32B):   id_str[32] ("mp_...")
#   0x0030 (4B):    channel_kind (1=pending_txs, 2=status_updates, 3=blocks, 4=logs, 5=mempool)
#   0x0034 (4B):    status_mask (1=pending, 2=confirmed, 3=all; default 3)
#   0x0038 (1B):    include_input (default 1)
#   0x0039 (1B):    include_raw (default 0)
#   0x003a (1B):    has_min_val (0/1)
#   0x003b (1B):    has_max_val (0/1)
#   0x003c (4B):    rules_mask (u32 bitmask, 0 = any)
#   0x0040 (8B):    since_ms (u64)
#   0x0048 (8B):    snapshot_count (u64, 0..200)
#   0x0050 (4B):    to_count (0..64)
#   0x0054 (4B):    from_count (0..64)
#   0x0058 (4B):    addr_count (0..64)
#   0x005c (4B):    sel_count (0..64)
#   0x0060 (32B):   min_val_be32[32]
#   0x0080 (32B):   max_val_be32[32]
#   0x00a0 (1280B): to_list[64][20]
#   0x05a0 (1280B): from_list[64][20]
#   0x0aa0 (1280B): addr_list[64][20]
#   0x0fa0 (256B):  sel_list[64][4]
#   0x10a0 (16B):   log_topic_counts[4] (u32[4], each 0..2; 0xffffffff = explicit empty array -> impossible)
#   0x10b0 (256B):  log_topics[4][2][32]

.section .text
.global mempool_be256_cmp, mempool_addr20_in_list
.global mempool_parse_u256_be, mempool_parse_u64_any
.global mempool_filter_init_defaults, mempool_filter_parse
.global mempool_filter_match_tx, mempool_filter_match_log

# Compare two 32-byte big-endian unsigned integers:
# (rdi=a_be32, rsi=b_be32) -> eax (-1 if a < b, 0 if a == b, 1 if a > b)
mempool_be256_cmp:
    xor ecx, ecx
.mbc_loop:
    mov rax, [rdi + rcx]
    mov rdx, [rsi + rcx]
    bswap rax
    bswap rdx
    cmp rax, rdx
    jb .mbc_lt
    ja .mbc_gt
    add ecx, 8
    cmp ecx, 32
    jb .mbc_loop
    xor eax, eax
    ret
.mbc_lt:
    mov eax, -1
    ret
.mbc_gt:
    mov eax, 1
    ret

# Fast 20-byte address lookup in contiguous list[count][20].
# (rdi=addr20_ptr, rsi=list_ptr, edx=count) -> eax (1 found, 0 absent)
mempool_addr20_in_list:
    test edx, edx
    jz .mail_no
    mov r8, [rdi]
    mov r9, [rdi+8]
    mov r10d, [rdi+16]
.mail_loop:
    cmp r8, [rsi]
    jne .mail_next
    cmp r9, [rsi+8]
    jne .mail_next
    cmp r10d, [rsi+16]
    je .mail_yes
.mail_next:
    add rsi, 20
    dec edx
    jnz .mail_loop
.mail_no:
    xor eax, eax
    ret
.mail_yes:
    mov eax, 1
    ret

# Parse u64 from JSON integer token (1234), hex string ("0x4d2"), or decimal string ("1234").
# (rdi=json_tok) -> rax=value, edx=(0 ok, -1 err)
mempool_parse_u64_any:
    test rdi, rdi
    jz .mp64_bad
    mov rax, [rdi]
    cmp rax, 35
    je .mp64_num_tok
    cmp rax, 34
    jne .mp64_bad
    mov r8, [rdi+8]
    mov r9, [rdi+16]
    cmp r9, 3
    jb .mp64_bad
    inc r8
    sub r9, 2
    cmp r9, 2
    jb .mp64_dec_chars
    cmp byte ptr [r8], 48
    jne .mp64_dec_chars
    mov al, [r8+1]
    or al, 32
    cmp al, 120
    je .mp64_hex_str
    jmp .mp64_dec_chars
.mp64_hex_str:
    add r8, 2
    sub r9, 2
    test r9, r9
    jz .mp64_bad
    cmp r9, 16
    ja .mp64_bad
    xor eax, eax
.mp64_hex_loop:
    movzx ecx, byte ptr [r8]
    sub ecx, 48
    cmp ecx, 9
    jbe .mp64_hex_dig
    or ecx, 32
    sub ecx, 49
    cmp ecx, 5
    ja .mp64_bad
    add ecx, 10
.mp64_hex_dig:
    shl rax, 4
    or rax, rcx
    inc r8
    dec r9
    jnz .mp64_hex_loop
    xor edx, edx
    ret

.mp64_num_tok:
    mov r8, [rdi+8]
    mov r9, [rdi+16]
    test r9, r9
    jz .mp64_bad
.mp64_dec_chars:
    cmp r9, 20
    ja .mp64_bad
    xor eax, eax
    mov ecx, 10
.mp64_dec_loop:
    movzx esi, byte ptr [r8]
    sub esi, 48
    cmp esi, 9
    ja .mp64_bad
    mul rcx
    test rdx, rdx
    jnz .mp64_bad
    add rax, rsi
    jc .mp64_bad
    inc r8
    dec r9
    jnz .mp64_dec_loop
    xor edx, edx
    ret
.mp64_bad:
    xor eax, eax
    mov edx, -1
    ret

# Parse u256 into 32-byte big-endian buffer from "0x..." hex string, decimal string, or JSON int.
# (rdi=json_tok, rsi=out_be32) -> rax (0 ok, -1 err)
mempool_parse_u256_be:
    test rdi, rdi
    jz .mp256_bad
    push rbx
    push r12
    push r13
    mov r12, rdi
    mov r13, rsi
    mov rax, [r12]
    cmp rax, 35
    je .mp256_num_tok
    cmp rax, 34
    jne .mp256_fail
    mov r8, [r12+8]
    mov r9, [r12+16]
    cmp r9, 3
    jb .mp256_fail
    cmp r9, 4
    jb .mp256_str_dec
    cmp byte ptr [r8+1], 48
    jne .mp256_str_dec
    mov al, [r8+2]
    or al, 32
    cmp al, 120
    jne .mp256_str_dec
    mov rdi, r12
    mov rsi, r13
    call json_word
    movsxd rax, eax
    jmp .mp256_ret

.mp256_str_dec:
    inc r8
    sub r9, 2
    jmp .mp256_dec_run

.mp256_num_tok:
    mov r8, [r12+8]
    mov r9, [r12+16]
.mp256_dec_run:
    test r9, r9
    jz .mp256_fail
    cmp r9, 78
    ja .mp256_fail
    sub rsp, 32
    xor eax, eax
    mov [rsp], rax
    mov [rsp+8], rax
    mov [rsp+16], rax
    mov [rsp+24], rax
.mp256_dloop:
    movzx ebx, byte ptr [r8]
    sub ebx, 48
    cmp ebx, 9
    ja .mp256_dfail

    # Multiply 256-bit LE [rsp..rsp+24] by 10 and add rbx
    mov ecx, 10
    mov rax, [rsp]
    mul rcx
    add rax, rbx
    adc rdx, 0
    mov [rsp], rax
    mov rbx, rdx

    mov rax, [rsp+8]
    mul rcx
    add rax, rbx
    adc rdx, 0
    mov [rsp+8], rax
    mov rbx, rdx

    mov rax, [rsp+16]
    mul rcx
    add rax, rbx
    adc rdx, 0
    mov [rsp+16], rax
    mov rbx, rdx

    mov rax, [rsp+24]
    mul rcx
    add rax, rbx
    adc rdx, 0
    test rdx, rdx
    jnz .mp256_dfail
    mov [rsp+24], rax

    inc r8
    dec r9
    jnz .mp256_dloop

    mov rax, [rsp+24]
    bswap rax
    mov [r13], rax
    mov rax, [rsp+16]
    bswap rax
    mov [r13+8], rax
    mov rax, [rsp+8]
    bswap rax
    mov [r13+16], rax
    mov rax, [rsp]
    bswap rax
    mov [r13+24], rax
    add rsp, 32
    xor eax, eax
    jmp .mp256_ret

.mp256_dfail:
    add rsp, 32
.mp256_fail:
    mov rax, -1
.mp256_ret:
    pop r13
    pop r12
    pop rbx
    ret
.mp256_bad:
    mov rax, -1
    ret

# Initialize default filter settings on a zeroed subscription slot.
mempool_filter_init_defaults:
    mov dword ptr [rdi+0x34], 3
    mov byte ptr [rdi+0x38], 1
    mov byte ptr [rdi+0x39], 0
    ret

# Parse address token (single "0x..." or array ["0x...", ...]) into list[64][20].
.mfp_addrs:
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 8
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    cmp qword ptr [r12], 34
    je .mfpa_one
    cmp qword ptr [r12], 91
    jne .mfpa_bad
    mov rbx, [r12+24]
    add r12, 32
.mfpa_loop:
    cmp r12, rbx
    jae .mfpa_ok
    mov eax, [r14]
    cmp eax, 64
    jae .mfpa_bad
    imul eax, eax, 20
    lea rsi, [r13 + rax]
    mov rdi, r12
    mov edx, 20
    call json_hex
    cmp rax, 20
    jne .mfpa_bad
    inc dword ptr [r14]
    mov r12, [r12+24]
    jmp .mfpa_loop
.mfpa_one:
    mov eax, [r14]
    cmp eax, 64
    jae .mfpa_bad
    imul eax, eax, 20
    lea rsi, [r13 + rax]
    mov rdi, r12
    mov edx, 20
    call json_hex
    cmp rax, 20
    jne .mfpa_bad
    inc dword ptr [r14]
.mfpa_ok:
    xor eax, eax
    jmp .mfpa_ret
.mfpa_bad:
    mov rax, -1
.mfpa_ret:
    add rsp, 8
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# Parse selectors token (single "0x12345678", array ["0x..."], or object {"0x...":"label"}).
.mfp_sels:
    push rbx
    push r12
    push r13
    mov r12, rdi
    mov r13, rsi
    cmp qword ptr [r12], 34
    je .mfps_one
    cmp qword ptr [r12], 91
    je .mfps_arr
    cmp qword ptr [r12], 123
    je .mfps_obj
    jmp .mfps_bad
.mfps_one:
    mov eax, [r13+0x5c]
    cmp eax, 64
    jae .mfps_bad
    lea rsi, [r13 + rax*4 + 0xfa0]
    mov rdi, r12
    mov edx, 4
    call json_hex
    cmp rax, 4
    jne .mfps_bad
    inc dword ptr [r13+0x5c]
    jmp .mfps_ok
.mfps_arr:
    mov rbx, [r12+24]
    add r12, 32
.mfps_arr_loop:
    cmp r12, rbx
    jae .mfps_ok
    mov eax, [r13+0x5c]
    cmp eax, 64
    jae .mfps_bad
    lea rsi, [r13 + rax*4 + 0xfa0]
    mov rdi, r12
    mov edx, 4
    call json_hex
    cmp rax, 4
    jne .mfps_bad
    inc dword ptr [r13+0x5c]
    mov r12, [r12+24]
    jmp .mfps_arr_loop
.mfps_obj:
    mov rbx, [r12+24]
    add r12, 32
.mfps_obj_loop:
    cmp r12, rbx
    jae .mfps_ok
    mov eax, [r13+0x5c]
    cmp eax, 64
    jae .mfps_bad
    lea rsi, [r13 + rax*4 + 0xfa0]
    mov rdi, r12
    mov edx, 4
    call json_hex
    cmp rax, 4
    jne .mfps_bad
    inc dword ptr [r13+0x5c]
    mov rax, [r12+24]
    mov r12, [rax+24]
    jmp .mfps_obj_loop
.mfps_ok:
    xor eax, eax
    jmp .mfps_ret
.mfps_bad:
    mov rax, -1
.mfps_ret:
    pop r13
    pop r12
    pop rbx
    ret

# Parse rules filter ("rule_name" or ["rule1", "rule2"]) into sub->rules_mask.
.mfp_rules:
    push rbx
    push r12
    push r13
    mov r12, rdi
    mov r13, rsi
    cmp qword ptr [r12], 34
    je .mfpr_one
    cmp qword ptr [r12], 91
    jne .mfpr_bad
    mov rbx, [r12+24]
    add r12, 32
    cmp r12, rbx
    jae .mfpr_ok
.mfpr_loop:
    cmp r12, rbx
    jae .mfpr_ok
    mov rdi, r12
    call mempool_rules_find_by_name
    test rax, rax
    js .mfpr_bad
    mov ecx, eax
    mov eax, 1
    shl eax, cl
    or [r13+0x3c], eax
    mov r12, [r12+24]
    jmp .mfpr_loop
.mfpr_one:
    mov rdi, r12
    call mempool_rules_find_by_name
    test rax, rax
    js .mfpr_bad
    mov ecx, eax
    mov eax, 1
    shl eax, cl
    or [r13+0x3c], eax
.mfpr_ok:
    xor eax, eax
    jmp .mfpr_ret
.mfpr_bad:
    mov rax, -1
.mfpr_ret:
    pop r13
    pop r12
    pop rbx
    ret

# Parse log topics array [topic0, topic1, ...] (up to 4 positions, up to 2 alternatives each)
.mfp_topics:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rsi
    cmp qword ptr [r12], 91
    jne .mfpt_bad
    mov rbx, [r12+24]
    add r12, 32
    xor ebp, ebp
.mfpt_pos:
    cmp r12, rbx
    jae .mfpt_ok
    cmp ebp, 4
    jae .mfpt_bad
    cmp qword ptr [r12], 110
    je .mfpt_next
    cmp qword ptr [r12], 34
    je .mfpt_single
    cmp qword ptr [r12], 91
    jne .mfpt_bad
    mov r14, r12
    add r14, 32
.mfpt_alt:
    cmp r14, [r12+24]
    jae .mfpt_next
    cmp qword ptr [r14], 110
    je .mfpt_wild
    mov eax, [r13 + rbp*4 + 0x10a0]
    cmp eax, 2
    jae .mfpt_bad
    mov ecx, ebp
    shl ecx, 6
    shl eax, 5
    add ecx, eax
    lea rsi, [r13 + rcx + 0x10b0]
    mov rdi, r14
    mov edx, 32
    call json_hex
    cmp rax, 32
    jne .mfpt_bad
    inc dword ptr [r13 + rbp*4 + 0x10a0]
    mov r14, [r14+24]
    jmp .mfpt_alt
.mfpt_wild:
    mov dword ptr [r13 + rbp*4 + 0x10a0], 0
    jmp .mfpt_next
.mfpt_single:
    mov ecx, ebp
    shl ecx, 6
    lea rsi, [r13 + rcx + 0x10b0]
    mov rdi, r12
    mov edx, 32
    call json_hex
    cmp rax, 32
    jne .mfpt_bad
    mov dword ptr [r13 + rbp*4 + 0x10a0], 1
.mfpt_next:
    inc ebp
    mov r12, [r12+24]
    jmp .mfpt_pos
.mfpt_ok:
    xor eax, eax
    jmp .mfpt_ret
.mfpt_bad:
    mov rax, -1
.mfpt_ret:
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# mempool_filter_parse(rdi=filters_json_tok, rsi=sub_ptr) -> rax (0 ok, -1 err)
mempool_filter_parse:
    test rdi, rdi
    jz .mfp_empty_ok
    cmp qword ptr [rdi], 110
    je .mfp_empty_ok
    cmp qword ptr [rdi], 123
    jne .mfp_bad_early

    push rbx
    push r12
    push r13
    push r14
    sub rsp, 8
    mov r12, rdi
    mov r13, rsi
    mov rbx, [r12+24]
    add r12, 32

.mfp_field:
    cmp r12, rbx
    jae .mfp_validate_range
    mov r14, [r12+24]
    cmp qword ptr [r14], 110
    je .mfp_next

    mov rdi, r12
    lea rsi, [rip+fk_to]
    call json_streq
    test eax, eax
    jnz .mfp_f_to

    mov rdi, r12
    lea rsi, [rip+fk_from]
    call json_streq
    test eax, eax
    jnz .mfp_f_from

    mov rdi, r12
    lea rsi, [rip+fk_addresses]
    call json_streq
    test eax, eax
    jnz .mfp_f_addrs

    mov rdi, r12
    lea rsi, [rip+fk_address]
    call json_streq
    test eax, eax
    jnz .mfp_f_addrs

    mov rdi, r12
    lea rsi, [rip+fk_selectors]
    call json_streq
    test eax, eax
    jnz .mfp_f_sels

    mov rdi, r12
    lea rsi, [rip+fk_rules]
    call json_streq
    test eax, eax
    jnz .mfp_f_rules

    mov rdi, r12
    lea rsi, [rip+fk_min_val]
    call json_streq
    test eax, eax
    jnz .mfp_f_min_val

    mov rdi, r12
    lea rsi, [rip+fk_max_val]
    call json_streq
    test eax, eax
    jnz .mfp_f_max_val

    mov rdi, r12
    lea rsi, [rip+fk_status]
    call json_streq
    test eax, eax
    jnz .mfp_f_status

    mov rdi, r12
    lea rsi, [rip+fk_inc_input]
    call json_streq
    test eax, eax
    jnz .mfp_f_inc_input

    mov rdi, r12
    lea rsi, [rip+fk_inc_raw]
    call json_streq
    test eax, eax
    jnz .mfp_f_inc_raw

    mov rdi, r12
    lea rsi, [rip+fk_since]
    call json_streq
    test eax, eax
    jnz .mfp_f_since

    mov rdi, r12
    lea rsi, [rip+fk_snapshot]
    call json_streq
    test eax, eax
    jnz .mfp_f_snapshot

    mov rdi, r12
    lea rsi, [rip+fk_topics]
    call json_streq
    test eax, eax
    jnz .mfp_f_topics

    jmp .mfp_fail

.mfp_f_to:
    mov rdi, r14
    lea rsi, [r13+0xa0]
    lea rdx, [r13+0x50]
    call .mfp_addrs
    test rax, rax
    js .mfp_fail
    jmp .mfp_next

.mfp_f_from:
    mov rdi, r14
    lea rsi, [r13+0x5a0]
    lea rdx, [r13+0x54]
    call .mfp_addrs
    test rax, rax
    js .mfp_fail
    jmp .mfp_next

.mfp_f_addrs:
    mov rdi, r14
    lea rsi, [r13+0xaa0]
    lea rdx, [r13+0x58]
    call .mfp_addrs
    test rax, rax
    js .mfp_fail
    jmp .mfp_next

.mfp_f_sels:
    mov rdi, r14
    mov rsi, r13
    call .mfp_sels
    test rax, rax
    js .mfp_fail
    jmp .mfp_next

.mfp_f_rules:
    mov rdi, r14
    mov rsi, r13
    call .mfp_rules
    test rax, rax
    js .mfp_fail
    jmp .mfp_next

.mfp_f_min_val:
    mov rdi, r14
    lea rsi, [r13+0x60]
    call mempool_parse_u256_be
    test rax, rax
    js .mfp_fail
    mov byte ptr [r13+0x3a], 1
    jmp .mfp_next

.mfp_f_max_val:
    mov rdi, r14
    lea rsi, [r13+0x80]
    call mempool_parse_u256_be
    test rax, rax
    js .mfp_fail
    mov byte ptr [r13+0x3b], 1
    jmp .mfp_next

.mfp_f_status:
    mov rdi, r14
    lea rsi, [rip+fv_all]
    call json_streq
    test eax, eax
    jz .mfp_status_pend
    mov dword ptr [r13+0x34], 3
    jmp .mfp_next
.mfp_status_pend:
    mov rdi, r14
    lea rsi, [rip+fv_pending]
    call json_streq
    test eax, eax
    jz .mfp_status_conf
    mov dword ptr [r13+0x34], 1
    jmp .mfp_next
.mfp_status_conf:
    mov rdi, r14
    lea rsi, [rip+fv_confirmed]
    call json_streq
    test eax, eax
    jz .mfp_fail
    mov dword ptr [r13+0x34], 2
    jmp .mfp_next

.mfp_f_inc_input:
    mov rax, [r14]
    cmp rax, 116
    je .mfp_ii_true
    cmp rax, 102
    jne .mfp_fail
    mov byte ptr [r13+0x38], 0
    jmp .mfp_next
.mfp_ii_true:
    mov byte ptr [r13+0x38], 1
    jmp .mfp_next

.mfp_f_inc_raw:
    mov rax, [r14]
    cmp rax, 116
    je .mfp_ir_true
    cmp rax, 102
    jne .mfp_fail
    mov byte ptr [r13+0x39], 0
    jmp .mfp_next
.mfp_ir_true:
    mov byte ptr [r13+0x39], 1
    jmp .mfp_next

.mfp_f_since:
    mov rdi, r14
    call mempool_parse_u64_any
    test edx, edx
    js .mfp_fail
    mov [r13+0x40], rax
    mov byte ptr [r13+0x11c0], 1
    jmp .mfp_next

.mfp_f_snapshot:
    mov rdi, r14
    call mempool_parse_u64_any
    test edx, edx
    js .mfp_fail
    cmp rax, 200
    jbe .mfp_snap_store
    mov eax, 200
.mfp_snap_store:
    mov [r13+0x48], rax
    jmp .mfp_next

.mfp_f_topics:
    mov rdi, r14
    mov rsi, r13
    call .mfp_topics
    test rax, rax
    js .mfp_fail

.mfp_next:
    mov r12, [r14+24]
    jmp .mfp_field

.mfp_validate_range:
    cmp byte ptr [r13+0x3a], 0
    je .mfp_ok
    cmp byte ptr [r13+0x3b], 0
    je .mfp_ok
    lea rdi, [r13+0x60]
    lea rsi, [r13+0x80]
    call mempool_be256_cmp
    cmp eax, 1
    je .mfp_fail
.mfp_ok:
    xor eax, eax
    jmp .mfp_ret
.mfp_fail:
    mov rax, -1
.mfp_ret:
    add rsp, 8
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
.mfp_empty_ok:
    xor eax, eax
    ret
.mfp_bad_early:
    mov rax, -1
    ret

# Fast Pre-Ecrecover + Lazy Post-Ecrecover Transaction Filter Matcher
# mempool_filter_match_tx(rdi=sub_ptr, rsi=entry256_ptr, rdx=is_confirmed_flag)
# -> rax (1 match, 0 no_match, -1 invalid_signature)
mempool_filter_match_tx:
    push r12
    push r13
    sub rsp, 8
    mov r12, rdi
    mov r13, rsi

    # 1. status check (bit 0 = pending, bit 1 = confirmed)
    mov eax, 1
    test edx, edx
    jz .mfmt_status_test
    mov eax, 2
.mfmt_status_test:
    test [r12+0x34], eax
    jz .mfmt_no

    # 2. rules_mask check
    mov eax, [r12+0x3c]
    test eax, eax
    jz .mfmt_sel
    test [r13+0x9c], eax
    jz .mfmt_no

    # 3. 4-byte selectors check (pre-ecrecover!)
.mfmt_sel:
    mov ecx, [r12+0x5c]
    test ecx, ecx
    jz .mfmt_min_val
    cmp byte ptr [r13+0x7e], 1
    jne .mfmt_no
    mov eax, [r13+0x94]
    xor edx, edx
.mfmt_sel_loop:
    cmp eax, [r12 + rdx*4 + 0xfa0]
    je .mfmt_min_val
    inc edx
    cmp edx, ecx
    jb .mfmt_sel_loop
    jmp .mfmt_no

    # 4. min_value_wei check (pre-ecrecover!)
.mfmt_min_val:
    cmp byte ptr [r12+0x3a], 0
    je .mfmt_max_val
    lea rdi, [r13+0xa0]
    lea rsi, [r12+0x60]
    call mempool_be256_cmp
    test eax, eax
    js .mfmt_no

    # 5. max_value_wei check (pre-ecrecover!)
.mfmt_max_val:
    cmp byte ptr [r12+0x3b], 0
    je .mfmt_to
    lea rdi, [r13+0xa0]
    lea rsi, [r12+0x80]
    call mempool_be256_cmp
    cmp eax, 1
    je .mfmt_no

    # 6. `to` filter check (pre-ecrecover!)
.mfmt_to:
    mov edx, [r12+0x50]
    test edx, edx
    jz .mfmt_addrs
    cmp byte ptr [r13+0x7c], 1
    jne .mfmt_no
    lea rdi, [r13+0x68]
    lea rsi, [r12+0xa0]
    call mempool_addr20_in_list
    test eax, eax
    jz .mfmt_no

    # 7. `addresses` filter check (check `to` FIRST without ecrecover; lazy ecrecover ONLY if `to` misses!)
.mfmt_addrs:
    mov edx, [r12+0x58]
    test edx, edx
    jz .mfmt_from
    cmp byte ptr [r13+0x7c], 1
    jne .mfmt_addrs_from
    lea rdi, [r13+0x68]
    lea rsi, [r12+0xaa0]
    call mempool_addr20_in_list
    test eax, eax
    jnz .mfmt_from
.mfmt_addrs_from:
    mov rdi, r13
    call mempool_ensure_sender
    test eax, eax
    js .mfmt_bad_sig
    lea rdi, [r13+0x80]
    lea rsi, [r12+0xaa0]
    mov edx, [r12+0x58]
    call mempool_addr20_in_list
    test eax, eax
    jz .mfmt_no

    # 8. `from` filter check (lazy ecrecover)
.mfmt_from:
    mov edx, [r12+0x54]
    test edx, edx
    jz .mfmt_matched
    mov rdi, r13
    call mempool_ensure_sender
    test eax, eax
    js .mfmt_bad_sig
    lea rdi, [r13+0x80]
    lea rsi, [r12+0x5a0]
    mov edx, [r12+0x54]
    call mempool_addr20_in_list
    test eax, eax
    jz .mfmt_no

.mfmt_matched:
    # Ensure sender is recovered & valid for JSON serialization of matched event
    mov rdi, r13
    call mempool_ensure_sender
    test eax, eax
    js .mfmt_bad_sig
    mov eax, 1
    jmp .mfmt_ret
.mfmt_no:
    xor eax, eax
    jmp .mfmt_ret
.mfmt_bad_sig:
    mov rax, -1
.mfmt_ret:
    add rsp, 8
    pop r13
    pop r12
    ret

# Match log64 (from receipt_log_next) against subscription log filters.
# log64: [0]=address20_ptr, [8]=topics_rlp_ptr, [16]=topics_rlp_len, [24]=topic_count
mempool_filter_match_log:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rsi

    mov edx, [r12+0x58]
    test edx, edx
    jz .mfml_topics
    mov rdi, [r13]
    lea rsi, [r12+0xaa0]
    call mempool_addr20_in_list
    test eax, eax
    jz .mfml_no

.mfml_topics:
    xor ebp, ebp
    mov r14, [r13+8]
    mov rbx, [r13+16]
.mfml_pos:
    cmp ebp, 4
    jae .mfml_yes
    mov ecx, [r12 + rbp*4 + 0x10a0]
    test ecx, ecx
    jz .mfml_advance_topic
    cmp rbp, [r13+24]
    jae .mfml_no

    mov rdi, r14
    mov rsi, rbx
    call rlp_view
    test rax, rax
    jz .mfml_no
    add r14, rcx
    sub rbx, rcx

    # Compare topic32 at rax against alternatives at sub + 0x10b0 + rbp*64
    mov ecx, ebp
    shl ecx, 6
    lea rsi, [r12 + rcx + 0x10b0]
    mov edx, [r12 + rbp*4 + 0x10a0]
.mfml_alt:
    mov r8, [rax]
    cmp r8, [rsi]
    jne .mfml_alt_next
    mov r8, [rax+8]
    cmp r8, [rsi+8]
    jne .mfml_alt_next
    mov r8, [rax+16]
    cmp r8, [rsi+16]
    jne .mfml_alt_next
    mov r8, [rax+24]
    cmp r8, [rsi+24]
    je .mfml_next_pos
.mfml_alt_next:
    add rsi, 32
    dec edx
    jnz .mfml_alt
    jmp .mfml_no

.mfml_advance_topic:
    cmp rbp, [r13+24]
    jae .mfml_next_pos
    mov rdi, r14
    mov rsi, rbx
    call rlp_view
    add r14, rcx
    sub rbx, rcx
.mfml_next_pos:
    inc ebp
    jmp .mfml_pos

.mfml_yes:
    mov eax, 1
    jmp .mfml_ret
.mfml_no:
    xor eax, eax
.mfml_ret:
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.section .rodata
fk_to:        .asciz "to"
fk_from:      .asciz "from"
fk_addresses: .asciz "addresses"
fk_address:   .asciz "address"
fk_selectors: .asciz "selectors"
fk_rules:     .asciz "rules"
fk_min_val:   .asciz "min_value_wei"
fk_max_val:   .asciz "max_value_wei"
fk_status:    .asciz "status"
fk_inc_input: .asciz "include_input"
fk_inc_raw:   .asciz "include_raw"
fk_since:     .asciz "since"
fk_snapshot:  .asciz "snapshot_count"
fk_topics:    .asciz "topics"

fv_all:       .asciz "all"
fv_pending:   .asciz "pending"
fv_confirmed: .asciz "confirmed"

.section .note.GNU-stack,"",@progbits
