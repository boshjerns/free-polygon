.intel_syntax noprefix
.section .text
.global receipt_fetch, receipt_release, receipt_at, receipt_log_iter_init, receipt_log_next
.global receipt_count, receipt_meta_ptr, receipt_valid, receipt_block_hash
.global receipt_verify
.global receipt_verify_extended, receipt_bloom_add
.global receipt_committed_count, receipt_virtual_present, receipt_source_version, receipt_virtual_hash

receipt_release:
    mov rdi, [rip+receipt_data_ptr]
    test rdi, rdi
    jz .rr_meta
    mov rsi, [rip+receipt_data_size]
    mov eax, 11
    syscall
.rr_meta:
    mov rdi, [rip+receipt_meta_ptr]
    test rdi, rdi
    jz .rr_clear
    mov rsi, [rip+receipt_meta_size]
    mov eax, 11
    syscall
.rr_clear:
    mov qword ptr [rip+receipt_data_ptr], 0
    mov qword ptr [rip+receipt_data_size], 0
    mov qword ptr [rip+receipt_meta_ptr], 0
    mov qword ptr [rip+receipt_meta_size], 0
    mov qword ptr [rip+receipt_count], 0
    mov qword ptr [rip+receipt_valid], 0
    mov qword ptr [rip+receipt_committed_count], 0
    mov qword ptr [rip+receipt_virtual_present], 0
    mov qword ptr [rip+receipt_source_version], 0
    ret

# Selected header/body -> normalized receipts. Canonical entries are root-proven;
# a pre-Madhugiri ETH69 extra Bor receipt is explicitly marked uncommitted.
receipt_fetch:
    push r12
    push r13
    sub rsp, 88
    call receipt_release
    cmp qword ptr [rip+block_valid], 1
    jne .rf_bad
    cmp qword ptr [rip+block_body_valid], 1
    je .rf_body
    call block_body
    test eax, eax
    js .rf_bad
.rf_body:
    call block_next_id
    mov r12, rax
    mov rdi, rax
    lea rsi, [rsp+1]
    call rlp_u64
    lea rdi, [rsp+rax+1]
    mov word ptr [rdi], 0xa0e1
    add rdi, 2
    lea rsi, [rip+block_hash]
    mov ecx, 4
    rep movsq
    mov rcx, rdi
    sub rcx, rsp
    lea eax, [ecx+0xbf]
    mov [rsp], al
    mov rdi, [rip+peer_fd]
    mov esi, 0x1f
    mov rdx, rsp
    call eth_send
    test eax, eax
    js .rf_bad
    mov rdi, [rip+peer_fd]
    mov esi, 0x20
    call eth_receive
    test rax, rax
    js .rf_bad
    mov rdi, r12
    mov rsi, rax
    call block_response
    test rax, rax
    jz .rf_bad
    mov r13, rdx
    mov rdi, rax
    mov rsi, rdx
    call rlp_view
    test rax, rax
    jz .rf_bad
    cmp r8d, 1
    jne .rf_bad
    cmp rcx, r13
    jne .rf_bad
    lea rdi, [rax+rdx]
    sub rdi, rcx
    mov rsi, rcx
    mov rdx, [rip+peer_eth_version]
    call receipt_wire_verify
    test eax, eax
    js .rf_return
    cmp qword ptr [rip+receipt_virtual_present], 1
    jne .rf_return
    lea rdi, [rip+receipt_virtual_hash]
    lea rsi, [rip+block_hash]
    mov rdx, [rip+block_number]
    mov rcx, [rip+block_tx_count]
    call tx_locator_put
    xor eax, eax
    jmp .rf_return
.rf_bad:
    call receipt_release
    mov eax, -1
.rf_return:
    add rsp, 88
    pop r13
    pop r12
    ret

# receipt_verify(encoded_receipts_list,len) ->0/-1. Selected body/header required.
# Separate entry supports independent oracles; network path still authenticates.
receipt_verify:
    xor edx, edx
receipt_verify_extended:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 24
    mov r12, rdi
    mov r13, rsi
    mov [rsp+16], rdx
    call receipt_release
    cmp qword ptr [rip+block_valid], 1
    jne .rv_bad
    cmp qword ptr [rip+block_body_valid], 1
    jne .rv_bad
    cmp r13, 13107200
    ja .rv_bad
    mov rdi, r12
    mov rsi, r13
    call rlp_validate
    test eax, eax
    js .rv_bad
    mov eax, 9
    xor edi, edi
    mov rsi, r13
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    syscall
    cmp rax, -4095
    jae .rv_bad
    mov [rip+receipt_data_ptr], rax
    mov [rip+receipt_data_size], r13
    mov rdi, rax
    mov rsi, r12
    mov rcx, r13
    rep movsb
    mov rdi, [rip+receipt_data_ptr]
    mov rsi, r13
    call rlp_view
    cmp r8d, 1
    jne .rv_bad
    mov rdi, rax
    mov rsi, rdx
    lea rdx, [rip+receipt_entries]
    mov ecx, 8193
    mov r8d, 1
    call block_indexed_values
    test rax, rax
    js .rv_bad
    cmp rax, [rip+block_tx_count]
    je .rv_count
    cmp qword ptr [rsp+16], 1
    jne .rv_bad
    cmp qword ptr [rip+block_number], 80084800
    jae .rv_bad
    mov rcx, [rip+block_tx_count]
    inc rcx
    cmp rax, rcx
    jne .rv_bad
    mov qword ptr [rip+receipt_virtual_present], 1
.rv_count:
    mov [rip+receipt_count], rax
    mov rsi, [rip+block_tx_count]
    mov [rip+receipt_committed_count], rsi
    lea rdi, [rip+receipt_entries]
    lea rdx, [rip+receipt_root]
    call trie_root
    test eax, eax
    js .rv_bad
    lea rdi, [rip+receipt_root]
    mov rsi, [rip+block_fields+5*16]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jz .rv_bad
    lea rdi, [rip+receipt_total_bloom]
    xor eax, eax
    mov ecx, 32
    rep stosq
    mov qword ptr [rip+receipt_last_gas], 0
    mov qword ptr [rip+receipt_next_log], 0
    imul rsi, [rip+receipt_count], 96
    test rsi, rsi
    jz .rv_totals
    mov [rip+receipt_meta_size], rsi
    mov eax, 9
    xor edi, edi
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    syscall
    cmp rax, -4095
    jae .rv_bad
    mov [rip+receipt_meta_ptr], rax
    xor ebp, ebp
    mov r14, rax
    lea r12, [rip+receipt_entries]
    lea r13, [rip+block_tx_entries]
    cmp qword ptr [rip+receipt_committed_count], 0
    je .rv_totals
.rv_receipt:
    mov rdi, [r12]
    mov rsi, [r12+8]
    mov rdx, r14
    mov rcx, [r13]
    call .receipt_parse_one
    test eax, eax
    js .rv_bad
    add r12, 16
    add r13, 16
    add r14, 96
    inc rbp
    cmp rbp, [rip+receipt_committed_count]
    jb .rv_receipt
.rv_totals:
    mov rdi, [rip+block_fields+10*16]
    mov rsi, [rip+block_fields+10*16+8]
    call be_u64
    cmp rax, [rip+receipt_last_gas]
    jne .rv_bad
    lea rdi, [rip+receipt_total_bloom]
    mov rsi, [rip+block_fields+6*16]
    mov edx, 256
    call bytes_equal
    test eax, eax
    jz .rv_bad
    cmp qword ptr [rip+receipt_virtual_present], 0
    je .rv_finish
    mov rax, [rip+receipt_committed_count]
    imul rdx, rax, 96
    add rdx, [rip+receipt_meta_ptr]
    mov qword ptr [rdx+88], 1
    shl rax, 4
    lea rcx, [rip+receipt_entries]
    mov rdi, [rcx+rax]
    mov rsi, [rcx+rax+8]
    lea rcx, [rip+receipt_virtual_type]
    call .receipt_parse_one
    test eax, eax
    js .rv_bad
    lea rdi, [rip+receipt_virtual_hash]
    call bor_virtual_hash
    test eax, eax
    js .rv_bad
.rv_finish:
    lea rdi, [rip+receipt_block_hash]
    lea rsi, [rip+block_hash]
    mov ecx, 4
    rep movsq
    mov qword ptr [rip+receipt_valid], 1
    mov qword ptr [rip+receipt_source_version], 68
    xor eax, eax
    jmp .rv_return
.rv_bad:
    call receipt_release
    mov eax, -1
.rv_return:
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# raw,len,meta,corresponding_raw_tx ->0/-1; all RLP is recursively validated.
.receipt_parse_one:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 360
    mov r12, rdx
    mov [r12+72], rdi
    mov [r12+80], rsi
    xor eax, eax
    cmp byte ptr [rdi], 0xc0
    jae .rpo_type
    movzx eax, byte ptr [rdi]
    inc rdi
    dec rsi
    cmp eax, 1
    je .rpo_type
    cmp eax, 2
    je .rpo_type
    cmp eax, 4
    je .rpo_type
    cmp eax, 0x7f
    jne .rpo_bad
.rpo_type:
    mov [r12], rax
    movzx edx, byte ptr [rcx]
    cmp edx, 0xc0
    jb .rpo_match_type
    xor edx, edx
.rpo_match_type:
    cmp eax, edx
    jne .rpo_bad
    call rlp_view
    cmp r8d, 1
    jne .rpo_bad
    mov r13, rax
    mov r14, rdx
    xor edx, edx
    call .rpo_field
    test rax, rax
    jz .rpo_bad
    test r8d, r8d
    jnz .rpo_bad
    xor ebx, ebx
    test rdx, rdx
    jz .rpo_status
    cmp rdx, 1
    jne .rpo_bad
    cmp byte ptr [rax], 1
    jne .rpo_bad
    inc ebx
.rpo_status:
    mov [r12+8], rbx
    mov edx, 1
    call .rpo_field
    test rax, rax
    jz .rpo_bad
    test r8d, r8d
    jnz .rpo_bad
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .rpo_bad
    test qword ptr [r12+88], 1
    jnz .rpo_virtual_gas
    cmp rax, [rip+receipt_last_gas]
    jb .rpo_bad
    mov [r12+16], rax
    mov rdx, rax
    sub rdx, [rip+receipt_last_gas]
    mov [r12+24], rdx
    mov [rip+receipt_last_gas], rax
    jmp .rpo_bloom
.rpo_virtual_gas:
    test rax, rax
    jz .rpo_virtual_cumulative
    cmp rax, [rip+receipt_last_gas]
    jne .rpo_bad
.rpo_virtual_cumulative:
    mov rax, [rip+receipt_last_gas]
    mov [r12+16], rax
    mov qword ptr [r12+24], 0
.rpo_bloom:
    mov edx, 2
    call .rpo_field
    test r8d, r8d
    jnz .rpo_bad
    cmp rdx, 256
    jne .rpo_bad
    mov [r12+32], rax
    mov edx, 3
    call .rpo_field
    test rax, rax
    jz .rpo_bad
    cmp r8d, 1
    jne .rpo_bad
    mov [r12+40], rax
    mov [r12+48], rdx
    mov rax, [rip+receipt_next_log]
    mov [r12+64], rax
    mov edx, 4
    call .rpo_field
    test rax, rax
    jnz .rpo_bad
    mov rdi, rsp
    xor eax, eax
    mov ecx, 32
    rep stosq
    mov rdi, r12
    lea rsi, [rsp+256]
    call receipt_log_iter_init
    xor ebp, ebp
.rpo_log:
    lea rdi, [rsp+256]
    lea rsi, [rsp+288]
    call receipt_log_next
    test eax, eax
    js .rpo_bad
    jz .rpo_bloom_done
    mov rdi, [rsp+288]
    mov esi, 20
    mov rdx, rsp
    call .receipt_bloom_add
    mov r13, [rsp+296]
    mov r14, [rsp+304]
.rpo_topic:
    test r14, r14
    jz .rpo_next_log
    mov rdi, r13
    mov rsi, r14
    call rlp_view
    add r13, rcx
    sub r14, rcx
    mov rdi, rax
    mov esi, 32
    mov rdx, rsp
    call .receipt_bloom_add
    jmp .rpo_topic
.rpo_next_log:
    inc rbp
    jmp .rpo_log
.rpo_bloom_done:
    mov [r12+56], rbp
    add [rip+receipt_next_log], rbp
    mov rdi, rsp
    mov rsi, [r12+32]
    mov edx, 256
    call bytes_equal
    test eax, eax
    jz .rpo_bad
    test qword ptr [r12+88], 1
    jnz .rpo_bloom_uncommitted
    lea rdi, [rip+receipt_total_bloom]
    xor ecx, ecx
.rpo_bloom_or:
    mov rax, [rsp+rcx]
    or [rdi+rcx], rax
    add ecx, 8
    cmp ecx, 256
    jb .rpo_bloom_or
.rpo_bloom_uncommitted:
    xor eax, eax
    jmp .rpo_return
.rpo_field:
    mov rdi, r13
    mov rsi, r14
    jmp rlp_nth
.rpo_bad:
    mov eax, -1
.rpo_return:
    add rsp, 360
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

.receipt_bloom_add:
receipt_bloom_add:
    push r12
    sub rsp, 32
    mov r12, rdx
    mov rdx, rsp
    call keccak256
    xor r8d, r8d
.rba_loop:
    movzx eax, word ptr [rsp+r8]
    rol ax, 8
    and eax, 2047
    mov ecx, eax
    and ecx, 7
    shr eax, 3
    mov edx, 255
    sub edx, eax
    mov eax, 1
    shl eax, cl
    or [r12+rdx], al
    add r8d, 2
    cmp r8d, 6
    jb .rba_loop
    add rsp, 32
    pop r12
    ret

receipt_at:
    cmp qword ptr [rip+receipt_valid], 1
    jne .ra_bad
    cmp qword ptr [rip+block_body_valid], 1
    jne .ra_bad
    cmp rdi, [rip+receipt_count]
    jae .ra_bad
    push rdi
    lea rdi, [rip+receipt_block_hash]
    lea rsi, [rip+block_hash]
    mov edx, 32
    call bytes_equal
    pop rdi
    test eax, eax
    jz .ra_bad
    imul rax, rdi, 96
    add rax, [rip+receipt_meta_ptr]
    ret
.ra_bad:
    xor eax, eax
    ret

receipt_log_iter_init:
    mov rax, [rdi+40]
    mov [rsi], rax
    mov rax, [rdi+48]
    mov [rsi+8], rax
    mov rax, [rdi+64]
    mov [rsi+16], rax
    mov qword ptr [rsi+24], 0
    ret

receipt_log_next:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13, rsi
    cmp qword ptr [r12+8], 0
    je .rln_end
    mov rdi, [r12]
    mov rsi, [r12+8]
    call rlp_view
    test rax, rax
    jz .rln_bad
    cmp r8d, 1
    jne .rln_bad
    add [r12], rcx
    sub [r12+8], rcx
    mov r14, rax
    mov r15, rdx
    xor edx, edx
    call .rln_field
    test rax, rax
    jz .rln_bad
    test r8d, r8d
    jnz .rln_bad
    cmp rdx, 20
    jne .rln_bad
    mov [r13], rax
    mov edx, 2
    call .rln_field
    test rax, rax
    jz .rln_bad
    test r8d, r8d
    jnz .rln_bad
    mov [r13+32], rax
    mov [r13+40], rdx
    mov edx, 3
    call .rln_field
    test rax, rax
    jnz .rln_bad
    mov edx, 1
    call .rln_field
    test rax, rax
    jz .rln_bad
    cmp r8d, 1
    jne .rln_bad
    mov [r13+8], rax
    mov [r13+16], rdx
    mov r14, rax
    mov r15, rdx
    xor ebx, ebx
.rln_topic:
    test r15, r15
    jz .rln_done
    cmp ebx, 4
    jae .rln_bad
    mov rdi, r14
    mov rsi, r15
    call rlp_view
    test rax, rax
    jz .rln_bad
    test r8d, r8d
    jnz .rln_bad
    cmp rdx, 32
    jne .rln_bad
    add r14, rcx
    sub r15, rcx
    inc ebx
    jmp .rln_topic
.rln_done:
    mov [r13+24], rbx
    mov rax, [r12+16]
    mov [r13+48], rax
    inc qword ptr [r12+16]
    mov qword ptr [r13+56], 0
    mov eax, 1
    jmp .rln_return
.rln_field:
    mov rdi, r14
    mov rsi, r15
    jmp rlp_nth
.rln_end:
    xor eax, eax
    jmp .rln_return
.rln_bad:
    mov eax, -1
.rln_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.section .bss
.align 16
receipt_data_ptr: .quad 0
receipt_data_size: .quad 0
receipt_meta_ptr: .quad 0
receipt_meta_size: .quad 0
receipt_count: .quad 0
receipt_valid: .quad 0
receipt_committed_count: .quad 0
receipt_virtual_present: .quad 0
receipt_source_version: .quad 0
receipt_virtual_hash: .skip 32
receipt_last_gas: .quad 0
receipt_next_log: .quad 0
receipt_block_hash: .skip 32
receipt_root: .skip 32
receipt_total_bloom: .skip 256
receipt_entries: .skip 8193*16
.section .rodata
receipt_virtual_type: .byte 0xc0
.section .note.GNU-stack,"",@progbits
