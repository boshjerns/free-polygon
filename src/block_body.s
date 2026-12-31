.intel_syntax noprefix
.section .text
.global block_body, block_body_release, block_indexed_values
.global block_body_ptr, block_body_size, block_body_valid, block_encoded_size
.global block_tx_count, block_tx_entries, block_tx_hashes
.global block_uncle_count, block_uncle_entries, block_uncle_hashes
.global block_withdrawal_count, block_withdrawal_entries

# Convert an RLP list payload into raw indexed values without copying them.
# payload,len,out{ptr,len}[],capacity,allow_typed -> count/-1.
# Legacy values are lists; typed values are byte-string-wrapped type || RLP list.
block_indexed_values:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 24
    mov r12, rdi
    lea r13, [rdi+rsi]
    mov r14, rdx
    mov r15, rcx
    mov rbx, r8
    xor ebp, ebp
.iv_loop:
    cmp r12, r13
    jae .iv_done
    cmp rbp, r15
    jae .iv_bad
    mov rdi, r12
    mov rsi, r13
    sub rsi, r12
    call rlp_view
    test rax, rax
    jz .iv_bad
    mov rdi, r12
    add r12, rcx
    test r8d, r8d
    jnz .iv_legacy
    test ebx, ebx
    jz .iv_bad
    cmp rdx, 2
    jb .iv_bad
    cmp byte ptr [rax], 0
    je .iv_bad
    cmp byte ptr [rax], 0x80
    jae .iv_bad
    mov [rsp], rax
    mov [rsp+8], rdx
    lea rdi, [rax+1]
    lea rsi, [rdx-1]
    call rlp_validate
    test eax, eax
    js .iv_bad
    mov rdi, [rsp]
    mov rsi, [rsp+8]
    inc rdi
    dec rsi
    call rlp_view
    cmp r8d, 1
    jne .iv_bad
    mov rdi, [rsp]
    mov rcx, [rsp+8]
.iv_legacy:
    mov [r14], rdi
    mov [r14+8], rcx
    add r14, 16
    inc rbp
    jmp .iv_loop
.iv_done:
    mov rax, rbp
    jmp .iv_return
.iv_bad:
    mov rax, -1
.iv_return:
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

block_body_release:
    mov rdi, [rip+block_body_ptr]
    test rdi, rdi
    jz .bbr_done
    mov rsi, [rip+block_body_size]
    mov eax, 11
    syscall
.bbr_done:
    mov qword ptr [rip+block_body_ptr], 0
    mov qword ptr [rip+block_body_size], 0
    mov qword ptr [rip+block_body_valid], 0
    mov qword ptr [rip+block_tx_count], 0
    mov qword ptr [rip+block_uncle_count], 0
    mov qword ptr [rip+block_withdrawal_count], 0
    ret

# Fetch exactly the selected block body; prove all body roots before success.
# 0 success / -1 unavailable, malformed, oversized, or commitment mismatch.
block_body:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 88
    call block_body_release
    cmp qword ptr [rip+block_valid], 1
    jne .bb_bad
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
    mov esi, 0x15
    mov rdx, rsp
    call eth_send
    test eax, eax
    js .bb_bad
    mov rdi, [rip+peer_fd]
    mov esi, 0x16
    call eth_receive
    test rax, rax
    js .bb_bad
    mov rdi, r12
    mov rsi, rax
    call block_response
    test rax, rax
    jz .bb_bad
    mov r13, rdx
    mov rdi, rax
    mov rsi, rdx
    call rlp_view
    test rax, rax
    jz .bb_bad
    cmp r8d, 1
    jne .bb_bad
    cmp rcx, r13
    jne .bb_bad
    mov r14, rcx
    lea r15, [rax+rdx]
    sub r15, rcx
    # Copy only this body's actual bytes into an owned bounded mapping.
    mov eax, 9
    xor edi, edi
    mov rsi, r14
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    syscall
    cmp rax, -4095
    jae .bb_bad
    mov [rip+block_body_ptr], rax
    mov [rip+block_body_size], r14
    mov rdi, rax
    mov rsi, r15
    mov rcx, r14
    rep movsb
    mov rdi, [rip+block_body_ptr]
    mov rsi, r14
    call rlp_view
    mov r12, rax
    mov r13, rdx
    mov rax, [rip+block_header_size]
    add rax, r13
    mov [rip+block_encoded_size], rax
    # Only [transactions,uncles,withdrawals?] is accepted.
    mov edx, 3
    call .bb_field
    test rax, rax
    jnz .bb_bad
    xor edx, edx
    call .bb_field
    test rax, rax
    jz .bb_bad
    cmp r8d, 1
    jne .bb_bad
    mov rdi, rax
    mov rsi, rdx
    lea rdx, [rip+block_tx_entries]
    mov ecx, 8192
    mov r8d, 1
    call block_indexed_values
    test rax, rax
    js .bb_bad
    mov [rip+block_tx_count], rax
    mov rsi, rax
    lea rdi, [rip+block_tx_entries]
    lea rdx, [rip+body_root]
    call trie_root
    test eax, eax
    js .bb_bad
    lea rdi, [rip+body_root]
    mov rsi, [rip+block_fields+4*16]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jz .bb_bad
.bb_uncles:
    mov edx, 1
    call .bb_field
    test rax, rax
    jz .bb_bad
    cmp r8d, 1
    jne .bb_bad
    mov r14, rax
    mov r15, rdx
    lea rdi, [rax+rdx]
    sub rdi, rcx
    mov rsi, rcx
    lea rdx, [rip+body_root]
    call keccak256
    lea rdi, [rip+body_root]
    mov rsi, [rip+block_fields+1*16]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jz .bb_bad
    mov rdi, r14
    mov rsi, r15
    lea rdx, [rip+block_uncle_entries]
    mov ecx, 2
    xor r8d, r8d
    call block_indexed_values
    test rax, rax
    js .bb_bad
    mov [rip+block_uncle_count], rax
    mov edx, 2
    call .bb_field
    test rax, rax
    jnz .bb_withdrawals
    cmp qword ptr [rip+block_field_count], 17
    jae .bb_bad
    jmp .bb_hashes
.bb_withdrawals:
    cmp qword ptr [rip+block_field_count], 17
    jb .bb_bad
    cmp r8d, 1
    jne .bb_bad
    mov rdi, rax
    mov rsi, rdx
    lea rdx, [rip+block_withdrawal_entries]
    mov ecx, 16
    xor r8d, r8d
    call block_indexed_values
    test rax, rax
    js .bb_bad
    mov [rip+block_withdrawal_count], rax
    mov rsi, rax
    lea rdi, [rip+block_withdrawal_entries]
    lea rdx, [rip+body_root]
    call trie_root
    test eax, eax
    js .bb_bad
    lea rdi, [rip+body_root]
    mov rsi, [rip+block_fields+16*16]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jz .bb_bad
    xor ebp, ebp
    lea rbx, [rip+block_withdrawal_entries]
.bb_check_withdrawal:
    cmp rbp, [rip+block_withdrawal_count]
    jae .bb_hashes
    mov rdi, [rbx]
    mov rsi, [rbx+8]
    call .bb_check_withdrawal_value
    test eax, eax
    js .bb_bad
    add rbx, 16
    inc rbp
    jmp .bb_check_withdrawal
.bb_hashes:
    lea rdi, [rip+block_tx_entries]
    mov rsi, [rip+block_tx_count]
    lea rdx, [rip+block_tx_hashes]
    call .bb_hash_values
    lea rdi, [rip+block_uncle_entries]
    mov rsi, [rip+block_uncle_count]
    lea rdx, [rip+block_uncle_hashes]
    call .bb_hash_values
    mov rdi, [rip+block_encoded_size]
    mov esi, 1
    mov rdx, rsp
    call rlp_prefix
    add [rip+block_encoded_size], rax
    mov qword ptr [rip+block_body_valid], 1
    xor ebp, ebp
.bb_locator:
    cmp rbp, [rip+block_tx_count]
    jae .bb_locators_done
    mov rdi, rbp
    shl rdi, 5
    lea rax, [rip+block_tx_hashes]
    add rdi, rax
    lea rsi, [rip+block_hash]
    mov rdx, [rip+block_number]
    mov rcx, rbp
    call tx_locator_put
    inc rbp
    jmp .bb_locator
.bb_locators_done:
    xor eax, eax
    jmp .bb_return
.bb_field:
    mov rdi, r12
    mov rsi, r13
    jmp rlp_nth
.bb_bad:
    call block_body_release
    mov rax, -1
.bb_return:
    add rsp, 88
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

.bb_hash_values:
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
.bhv_loop:
    test r13, r13
    jz .bhv_done
    mov rdi, [r12]
    mov rsi, [r12+8]
    mov rdx, r14
    call keccak256
    add r12, 16
    add r14, 32
    dec r13
    jmp .bhv_loop
.bhv_done:
    pop r14
    pop r13
    pop r12
    ret

.bb_check_withdrawal_value:
    push r12
    push r13
    push r14
    call rlp_view
    mov r12, rax
    mov r13, rdx
    xor r14d, r14d
.bcw_field:
    mov rdi, r12
    mov rsi, r13
    mov rdx, r14
    call rlp_nth
    test rax, rax
    jz .bcw_bad
    test r8d, r8d
    jnz .bcw_bad
    cmp r14d, 2
    je .bcw_address
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .bcw_bad
    jmp .bcw_next
.bcw_address:
    cmp edx, 20
    jne .bcw_bad
.bcw_next:
    inc r14d
    cmp r14d, 4
    jb .bcw_field
    mov rdi, r12
    mov rsi, r13
    mov edx, 4
    call rlp_nth
    test rax, rax
    jnz .bcw_bad
    xor eax, eax
    jmp .bcw_return
.bcw_bad:
    mov eax, -1
.bcw_return:
    pop r14
    pop r13
    pop r12
    ret

.section .bss
.align 16
block_body_ptr: .quad 0
block_body_size: .quad 0
block_body_valid: .quad 0
block_encoded_size: .quad 0
block_tx_count: .quad 0
block_tx_entries: .skip 8192*16
block_tx_hashes: .skip 8192*32
block_uncle_count: .quad 0
block_uncle_entries: .skip 2*16
block_uncle_hashes: .skip 2*32
block_withdrawal_count: .quad 0
block_withdrawal_entries: .skip 16*16
body_root: .skip 32
.section .note.GNU-stack,"",@progbits
