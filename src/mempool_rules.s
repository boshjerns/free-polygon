.intel_syntax noprefix

# Pure x86-64 Assembly JSON --rules Loader & Pre-Ecrecover Rule Evaluator
#
# Rule struct layout (6,400 bytes = 0x1900 per rule, max 32 rules in mempool_rules_ptr):
#   0x0000 (64B):   name[64] (NUL-terminated ASCII)
#   0x0040 (4B):    addr_count (u32, matches to OR from)
#   0x0044 (4B):    to_count (u32, matches to only)
#   0x0048 (4B):    from_count (u32, matches from only)
#   0x004c (4B):    sel_count (u32)
#   0x0050 (4B):    has_min_val (u32)
#   0x0060 (32B):   min_val_be32[32]
#   0x0080 (1280B): addrs[64][20]
#   0x0580 (1280B): to_addrs[64][20]
#   0x0a80 (1280B): from_addrs[64][20]
#   0x0f80 (256B):  selectors[64][4]
#   0x1080 (2048B): sel_labels[64][32]

.equ MAX_RULES, 32
.equ RULE_STRIDE, 0x1900
.equ RULES_FILE_MAX, 65536

.section .text
.global mempool_rules_load, mempool_rules_find_by_name, mempool_rules_eval
.global mempool_rules_get_name, mempool_rules_get_method_label
.global mempool_rules_count

# Copy unescaped ASCII JSON string token into NUL-terminated dst[cap].
# (rdi=json_str_tok, rsi=dst, rdx=cap) -> rax (len or -1)
.rules_copy_str:
    test rdi, rdi
    jz .rcs_bad
    cmp qword ptr [rdi], 34
    jne .rcs_bad
    mov r8, [rdi+8]
    mov r9, [rdi+16]
    cmp r9, 2
    jb .rcs_bad
    sub r9, 2
    cmp r9, rdx
    jae .rcs_bad
    inc r8
    xor ecx, ecx
.rcs_loop:
    cmp rcx, r9
    jae .rcs_done
    mov al, [r8 + rcx]
    cmp al, 32
    jb .rcs_bad
    cmp al, 126
    ja .rcs_bad
    cmp al, 34
    je .rcs_bad
    cmp al, 92
    je .rcs_bad
    mov [rsi + rcx], al
    inc rcx
    jmp .rcs_loop
.rcs_done:
    mov byte ptr [rsi + rcx], 0
    mov rax, rcx
    ret
.rcs_bad:
    mov rax, -1
    ret

# Parse string or array of 20-byte hex addresses into dst_list[64][20].
# (rdi=tok, rsi=dst_list, rdx=count_u32_ptr) -> rax (0 ok, -1 err)
.rules_parse_addr_list:
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 8
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    cmp qword ptr [r12], 34
    je .rpal_single
    cmp qword ptr [r12], 91
    jne .rpal_bad
    mov rbx, [r12+24]
    add r12, 32
.rpal_loop:
    cmp r12, rbx
    jae .rpal_ok
    mov eax, [r14]
    cmp eax, 64
    jae .rpal_bad
    imul eax, eax, 20
    lea rsi, [r13 + rax]
    mov rdi, r12
    mov edx, 20
    call json_hex
    cmp rax, 20
    jne .rpal_bad
    inc dword ptr [r14]
    mov r12, [r12+24]
    jmp .rpal_loop
.rpal_single:
    mov eax, [r14]
    cmp eax, 64
    jae .rpal_bad
    imul eax, eax, 20
    lea rsi, [r13 + rax]
    mov rdi, r12
    mov edx, 20
    call json_hex
    cmp rax, 20
    jne .rpal_bad
    inc dword ptr [r14]
.rpal_ok:
    xor eax, eax
    jmp .rpal_ret
.rpal_bad:
    mov rax, -1
.rpal_ret:
    add rsp, 8
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# Parse selectors from {"0xa9059cbb":"transfer",...} OR ["0xa9059cbb",...].
# (rdi=tok, rsi=rule_ptr) -> rax (0 ok, -1 err)
.rules_parse_selectors:
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 8
    mov r12, rdi
    mov r13, rsi
    cmp qword ptr [r12], 123
    je .rps_obj
    cmp qword ptr [r12], 91
    jne .rps_bad

    # Array of "0x12345678"
    mov rbx, [r12+24]
    add r12, 32
.rps_arr_loop:
    cmp r12, rbx
    jae .rps_ok
    mov eax, [r13+0x4c]
    cmp eax, 64
    jae .rps_bad
    mov r14d, eax
    lea rsi, [r13 + r14*4 + 0xf80]
    mov rdi, r12
    mov edx, 4
    call json_hex
    cmp rax, 4
    jne .rps_bad
    mov rax, r14
    shl rax, 5
    mov byte ptr [r13 + rax + 0x1080], 0
    inc dword ptr [r13+0x4c]
    mov r12, [r12+24]
    jmp .rps_arr_loop

.rps_obj:
    mov rbx, [r12+24]
    add r12, 32
.rps_obj_loop:
    cmp r12, rbx
    jae .rps_ok
    mov eax, [r13+0x4c]
    cmp eax, 64
    jae .rps_bad
    mov r14d, eax
    lea rsi, [r13 + r14*4 + 0xf80]
    mov rdi, r12
    mov edx, 4
    call json_hex
    cmp rax, 4
    jne .rps_bad

    # Value token is at [r12+24]
    mov rdi, [r12+24]
    mov rax, r14
    shl rax, 5
    lea rsi, [r13 + rax + 0x1080]
    mov edx, 32
    call .rules_copy_str
    test rax, rax
    js .rps_bad
    inc dword ptr [r13+0x4c]
    mov rax, [r12+24]
    mov r12, [rax+24]
    jmp .rps_obj_loop

.rps_ok:
    xor eax, eax
    jmp .rps_ret
.rps_bad:
    mov rax, -1
.rps_ret:
    add rsp, 8
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# Parse one rule object into rule_ptr.
# (rdi=obj_tok, rsi=rule_ptr) -> rax (0 ok, -1 err)
.rules_parse_one:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rsi
    cmp qword ptr [r12], 123
    jne .rpo_bad

    # Zero rule slot
    mov rdi, r13
    xor eax, eax
    mov ecx, RULE_STRIDE / 8
    rep stosq

    mov rbx, [r12+24]
    add r12, 32
    xor ebp, ebp
.rpo_field:
    cmp r12, rbx
    jae .rpo_done
    mov r14, [r12+24]

    mov rdi, r12
    lea rsi, [rip+rk_name]
    call json_streq
    test eax, eax
    jnz .rpo_name

    mov rdi, r12
    lea rsi, [rip+rk_addresses]
    call json_streq
    test eax, eax
    jnz .rpo_addresses

    mov rdi, r12
    lea rsi, [rip+rk_to]
    call json_streq
    test eax, eax
    jnz .rpo_to

    mov rdi, r12
    lea rsi, [rip+rk_from]
    call json_streq
    test eax, eax
    jnz .rpo_from

    mov rdi, r12
    lea rsi, [rip+rk_selectors]
    call json_streq
    test eax, eax
    jnz .rpo_selectors

    mov rdi, r12
    lea rsi, [rip+rk_min_value]
    call json_streq
    test eax, eax
    jnz .rpo_min_value

    mov rdi, r12
    lea rsi, [rip+rk_method_lbl]
    call json_streq
    test eax, eax
    jnz .rpo_method_lbl
    jmp .rpo_next

.rpo_name:
    mov rdi, r14
    mov rsi, r13
    mov edx, 64
    call .rules_copy_str
    test rax, rax
    jle .rpo_bad
    mov ebp, 1
    jmp .rpo_next

.rpo_addresses:
    mov rdi, r14
    lea rsi, [r13+0x80]
    lea rdx, [r13+0x40]
    call .rules_parse_addr_list
    test rax, rax
    js .rpo_bad
    jmp .rpo_next

.rpo_to:
    mov rdi, r14
    lea rsi, [r13+0x580]
    lea rdx, [r13+0x44]
    call .rules_parse_addr_list
    test rax, rax
    js .rpo_bad
    jmp .rpo_next

.rpo_from:
    mov rdi, r14
    lea rsi, [r13+0xa80]
    lea rdx, [r13+0x48]
    call .rules_parse_addr_list
    test rax, rax
    js .rpo_bad
    jmp .rpo_next

.rpo_selectors:
    mov rdi, r14
    mov rsi, r13
    call .rules_parse_selectors
    test rax, rax
    js .rpo_bad
    jmp .rpo_next

.rpo_min_value:
    mov rdi, r14
    lea rsi, [r13+0x60]
    call mempool_parse_u256_be
    test rax, rax
    js .rpo_bad
    mov dword ptr [r13+0x50], 1
    jmp .rpo_next

.rpo_method_lbl:
    mov rdi, r14
    lea rsi, [r13+0x1880]
    mov edx, 32
    call .rules_copy_str
    test rax, rax
    js .rpo_bad

.rpo_next:
    mov r12, [r14+24]
    jmp .rpo_field

.rpo_done:
    test ebp, ebp
    jz .rpo_bad
    xor eax, eax
    jmp .rpo_ret
.rpo_bad:
    mov rax, -1
.rpo_ret:
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# mempool_rules_load(rdi=file_path_cstr) -> rax (0 ok, -1 err)
mempool_rules_load:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov r12, rdi
    cmp qword ptr [rip+mempool_rules_ptr], 0
    je .mrl_bad_no_map

    # Allocate temporary 64 KiB buffer for reading JSON file
    xor edi, edi
    mov esi, RULES_FILE_MAX
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
    cmp rax, -4095
    jae .mrl_bad_no_map
    mov r13, rax

    # openat(AT_FDCWD=-100, path, O_RDONLY=0, 0)
    mov eax, 257
    mov rdi, -100
    mov rsi, r12
    xor edx, edx
    xor r10d, r10d
    syscall
    test rax, rax
    js .mrl_bad_unmap
    mov r14, rax

    # Read file loop up to RULES_FILE_MAX - 1
    xor r15d, r15d
.mrl_read_loop:
    mov rdx, RULES_FILE_MAX - 1
    sub rdx, r15
    jz .mrl_close_bad
    mov eax, 0
    mov rdi, r14
    lea rsi, [r13 + r15]
    syscall
    cmp rax, -4
    je .mrl_read_loop
    test rax, rax
    js .mrl_close_bad
    jz .mrl_read_done
    add r15, rax
    jmp .mrl_read_loop

.mrl_close_bad:
    mov eax, 3
    mov rdi, r14
    syscall
    jmp .mrl_bad_unmap

.mrl_read_done:
    mov eax, 3
    mov rdi, r14
    syscall
    test r15, r15
    jz .mrl_bad_unmap

    mov rdi, r13
    mov rsi, r15
    call json_parse
    test eax, eax
    js .mrl_bad_unmap

    # Root must be object containing "rules": [ ... ]
    lea r12, [rip+json_tokens]
    cmp qword ptr [r12], 123
    jne .mrl_bad_unmap
    mov rbx, [r12+24]
    add r12, 32
    xor r14d, r14d
.mrl_root_scan:
    cmp r12, rbx
    jae .mrl_root_checked
    mov rdi, r12
    lea rsi, [rip+rk_rules]
    call json_streq
    mov rdx, [r12+24]
    test eax, eax
    jz .mrl_root_next
    mov r14, rdx
    jmp .mrl_root_checked
.mrl_root_next:
    mov r12, [rdx+24]
    jmp .mrl_root_scan

.mrl_root_checked:
    test r14, r14
    jz .mrl_bad_unmap
    cmp qword ptr [r14], 91
    jne .mrl_bad_unmap

    mov qword ptr [rip+mempool_rules_count], 0
    mov rbx, [r14+24]
    lea r12, [r14+32]
    xor ebp, ebp
.mrl_rule_loop:
    cmp r12, rbx
    jae .mrl_success
    cmp ebp, MAX_RULES
    jae .mrl_bad_unmap
    imul rax, rbp, RULE_STRIDE
    add rax, [rip+mempool_rules_ptr]
    mov rdi, r12
    mov rsi, rax
    call .rules_parse_one
    test rax, rax
    js .mrl_bad_unmap
    inc ebp
    mov r12, [r12+24]
    jmp .mrl_rule_loop

.mrl_success:
    mov [rip+mempool_rules_count], rbp
    mov rdi, r13
    mov esi, RULES_FILE_MAX
    mov eax, 11
    syscall
    xor eax, eax
    jmp .mrl_ret

.mrl_bad_unmap:
    mov qword ptr [rip+mempool_rules_count], 0
    mov rdi, r13
    mov esi, RULES_FILE_MAX
    mov eax, 11
    syscall
.mrl_bad_no_map:
    mov rax, -1
.mrl_ret:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# mempool_rules_find_by_name(rdi=json_str_tok) -> rax (rule_idx 0..31 or -1)
mempool_rules_find_by_name:
    cmp qword ptr [rip+mempool_rules_count], 0
    je .mrfn_none
    push rbx
    push r12
    push r13
    mov r12, rdi
    mov r13, [rip+mempool_rules_ptr]
    xor ebx, ebx
.mrfn_loop:
    cmp rbx, [rip+mempool_rules_count]
    jae .mrfn_not_found
    mov rdi, r12
    mov rsi, r13
    call json_streq
    test eax, eax
    jnz .mrfn_found
    add r13, RULE_STRIDE
    inc ebx
    jmp .mrfn_loop
.mrfn_found:
    mov eax, ebx
    pop r13
    pop r12
    pop rbx
    ret
.mrfn_not_found:
    pop r13
    pop r12
    pop rbx
.mrfn_none:
    mov rax, -1
    ret

# mempool_rules_get_name(rdi=rule_idx) -> rax (cstr_ptr or 0)
mempool_rules_get_name:
    cmp rdi, [rip+mempool_rules_count]
    jae .mrgn_none
    imul rax, rdi, RULE_STRIDE
    add rax, [rip+mempool_rules_ptr]
    ret
.mrgn_none:
    xor eax, eax
    ret

# mempool_rules_get_method_label(rdi=rule_idx, rsi=sel_idx) -> rax (cstr_ptr or 0)
mempool_rules_get_method_label:
    cmp rdi, [rip+mempool_rules_count]
    jae .mrgm_none
    imul r8, rdi, RULE_STRIDE
    add r8, [rip+mempool_rules_ptr]
    cmp rsi, 64
    jae .mrgm_fallback
    mov edx, [r8+0x4c]
    cmp rsi, rdx
    jae .mrgm_fallback
    shl rsi, 5
    lea rax, [r8 + rsi + 0x1080]
    cmp byte ptr [rax], 0
    jne .mrgm_ret
.mrgm_fallback:
    lea rax, [r8 + 0x1880]
    cmp byte ptr [rax], 0
    je .mrgm_none
.mrgm_ret:
    ret
.mrgm_none:
    xor eax, eax
    ret

# Evaluate all loaded rules against entry256_ptr (pre-ecrecover first!).
# Sets entry->rule_idx (+0x4c), entry->rule_sel_idx (+0x4e), entry->matched_rules_mask (+0x9c).
mempool_rules_eval:
    mov word ptr [rdi+0x4c], -1
    mov word ptr [rdi+0x4e], -1
    mov dword ptr [rdi+0x9c], 0
    cmp qword ptr [rip+mempool_rules_count], 0
    je .mre_ret

    push rbx
    push rbp
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, [rip+mempool_rules_ptr]
    xor ebx, ebx
.mre_rule_loop:
    cmp rbx, [rip+mempool_rules_count]
    jae .mre_done
    mov r14d, -1

    # 1. Selectors check (4-byte exact match, zero ecrecover!)
    mov ecx, [r13+0x4c]
    test ecx, ecx
    jz .mre_min_val
    cmp byte ptr [r12+0x7e], 1
    jne .mre_next
    mov eax, [r12+0x94]
    xor edx, edx
.mre_sel_scan:
    cmp eax, [r13 + rdx*4 + 0xf80]
    je .mre_sel_hit
    inc edx
    cmp edx, ecx
    jb .mre_sel_scan
    jmp .mre_next
.mre_sel_hit:
    mov r14d, edx

    # 2. min_value_wei check (256-bit BE compare, zero ecrecover!)
.mre_min_val:
    cmp dword ptr [r13+0x50], 0
    je .mre_to_check
    lea rdi, [r12+0xa0]
    lea rsi, [r13+0x60]
    call mempool_be256_cmp
    test eax, eax
    js .mre_next

    # 3. to_addrs check (zero ecrecover!)
.mre_to_check:
    mov ecx, [r13+0x44]
    test ecx, ecx
    jz .mre_addrs_check
    cmp byte ptr [r12+0x7c], 1
    jne .mre_next
    lea rdi, [r12+0x68]
    lea rsi, [r13+0x580]
    mov edx, ecx
    call mempool_addr20_in_list
    test eax, eax
    jz .mre_next

    # 4. addresses check (try `to` FIRST without ecrecover; lazy ecrecover ONLY if needed!)
.mre_addrs_check:
    mov ecx, [r13+0x40]
    test ecx, ecx
    jz .mre_from_check
    cmp byte ptr [r12+0x7c], 1
    jne .mre_addrs_try_from
    lea rdi, [r12+0x68]
    lea rsi, [r13+0x80]
    mov edx, ecx
    call mempool_addr20_in_list
    test eax, eax
    jnz .mre_from_check
.mre_addrs_try_from:
    mov rdi, r12
    call mempool_ensure_sender
    test eax, eax
    js .mre_done
    lea rdi, [r12+0x80]
    lea rsi, [r13+0x80]
    mov edx, [r13+0x40]
    call mempool_addr20_in_list
    test eax, eax
    jz .mre_next

    # 5. from_addrs check (lazy ecrecover)
.mre_from_check:
    mov ecx, [r13+0x48]
    test ecx, ecx
    jz .mre_matched
    mov rdi, r12
    call mempool_ensure_sender
    test eax, eax
    js .mre_done
    lea rdi, [r12+0x80]
    lea rsi, [r13+0xa80]
    mov edx, [r13+0x48]
    call mempool_addr20_in_list
    test eax, eax
    jz .mre_next

.mre_matched:
    mov ecx, ebx
    mov eax, 1
    shl eax, cl
    or [r12+0x9c], eax
    cmp word ptr [r12+0x4c], -1
    jne .mre_next
    mov [r12+0x4c], bx
    mov [r12+0x4e], r14w

.mre_next:
    add r13, RULE_STRIDE
    inc ebx
    jmp .mre_rule_loop

.mre_done:
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
.mre_ret:
    ret

.section .rodata
rk_rules:     .asciz "rules"
rk_name:      .asciz "name"
rk_addresses: .asciz "addresses"
rk_to:        .asciz "to"
rk_from:      .asciz "from"
rk_selectors: .asciz "selectors"
rk_min_value: .asciz "min_value_wei"
rk_method_lbl:.asciz "method_label"

.section .bss
.balign 8
mempool_rules_count: .quad 0

.section .note.GNU-stack,"",@progbits
