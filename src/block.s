.intel_syntax noprefix
.section .text
.global block_by_number, block_by_hash, block_header_decode, block_response
.global block_header, block_header_size, block_fields, block_field_count
.global block_hash, block_number, block_valid, block_next_id
.global block_by_number_remote

# A selected header is copied before any subsequent peer read. Its hash commits
# to body/state roots; this does not itself establish consensus/canonicality.
# block_header_decode(raw,len<=128KiB) -> 1 valid / -1 invalid.
block_header_decode:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    mov qword ptr [rip+block_valid], 0
    mov r12, rdi
    mov r13, rsi
    call block_body_release
    mov rdi, r12
    mov rsi, r13
    cmp rsi, 131072
    ja .bh_bad
    call rlp_validate
    test eax, eax
    js .bh_bad
    mov rsi, r12
    lea rdi, [rip+block_header]
    mov rcx, r13
    rep movsb
    lea rdi, [rip+block_header]
    mov rsi, r13
    call rlp_view
    test rax, rax
    jz .bh_bad
    cmp r8d, 1
    jne .bh_bad
    mov r12, rax
    lea r13, [rax+rdx]
    mov [rip+block_header_size], rcx
    lea r14, [rip+block_fields]
    xor ebp, ebp
.bh_field:
    cmp r12, r13
    jae .bh_fields_done
    cmp ebp, 21
    jae .bh_bad
    mov rdi, r12
    mov rsi, r13
    sub rsi, r12
    call rlp_view
    test rax, rax
    jz .bh_bad
    test r8d, r8d
    jnz .bh_bad
    add r12, rcx
    mov [r14], rax
    mov [r14+8], rdx
    lea rbx, [rip+block_field_widths]
    movsx ecx, word ptr [rbx+rbp*2]
    test ecx, ecx
    js .bh_integer
    jz .bh_extra
    cmp rdx, rcx
    jne .bh_bad
    jmp .bh_next
.bh_extra:
    cmp rdx, 102400
    ja .bh_bad
    jmp .bh_next
.bh_integer:
    neg ecx
    cmp rdx, rcx
    ja .bh_bad
    test rdx, rdx
    jz .bh_next
    cmp byte ptr [rax], 0
    je .bh_bad
.bh_next:
    add r14, 16
    inc ebp
    jmp .bh_field
.bh_fields_done:
    cmp ebp, 15
    jb .bh_bad
    mov [rip+block_field_count], rbp
    lea rbx, [rip+block_fields]
    mov rdi, [rbx+8*16]
    mov rsi, [rbx+8*16+8]
    call be_u64
    test edx, edx
    js .bh_bad
    mov [rip+block_number], rax
    mov rdi, [rbx+9*16]
    mov rsi, [rbx+9*16+8]
    call be_u64
    mov r12, rax
    mov rdi, [rbx+10*16]
    mov rsi, [rbx+10*16+8]
    call be_u64
    cmp rax, r12
    ja .bh_bad
    lea rdi, [rip+block_header]
    mov rsi, [rip+block_header_size]
    lea rdx, [rip+block_hash]
    call keccak256
    mov qword ptr [rip+block_valid], 1
    mov eax, 1
    jmp .bh_return
.bh_bad:
    mov rax, -1
.bh_return:
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# Monotonically increasing request IDs, kept distinct from startup/SNAP IDs.
block_next_id:
    mov rax, [rip+block_request_counter]
    inc rax
    cmp rax, 16
    jae .bid_ok
    mov eax, 16
.bid_ok:
    mov [rip+block_request_counter], rax
    ret

# Unwrap exactly [matching_id, list]. RLP canonicality was checked by transport.
# request_id, received_length -> rax=list payload or 0, rdx=payload length.
block_response:
    push r12
    push r13
    push r14
    mov r12, rdi
    lea rdi, [rip+eth_payload]
    call rlp_view
    test rax, rax
    jz .br_bad
    cmp r8d, 1
    jne .br_bad
    mov r13, rax
    mov r14, rdx
    mov rdi, r13
    mov rsi, r14
    xor edx, edx
    call rlp_nth
    test rax, rax
    jz .br_bad
    test r8d, r8d
    jnz .br_bad
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .br_bad
    cmp rax, r12
    jne .br_bad
    mov rdi, r13
    mov rsi, r14
    mov edx, 2
    call rlp_nth
    test rax, rax
    jnz .br_bad
    mov rdi, r13
    mov rsi, r14
    mov edx, 1
    call rlp_nth
    cmp r8d, 1
    jne .br_bad
    jmp .br_return
.br_bad:
    xor eax, eax
.br_return:
    pop r14
    pop r13
    pop r12
    ret

# Select an explicit block number/hash. 1 found, 0 peer returned no header,
# -1 transport/malformed/mismatched response. 'Not found' is not proof of absence.
block_by_number:
    mov qword ptr [rip+block_selector_kind], 0
    mov [rip+block_selector_number], rdi
    cmp rdi, [rip+eth_head_number]
    jne .bf_fetch
    cmp qword ptr [rip+chain_active], 1
    jne .bf_fetch
    jmp .bf_cached
block_by_number_remote:
    mov qword ptr [rip+block_selector_kind], 0
    mov [rip+block_selector_number], rdi
    jmp .bf_fetch
block_by_hash:
    push r12
    mov r12, rdi
    lea rsi, [rip+block_selector_hash]
    mov rdx, rdi
    mov rdi, rsi
    mov rsi, rdx
    mov ecx, 4
    rep movsq
    mov qword ptr [rip+block_selector_kind], 1
    mov rdi, r12
    lea rsi, [rip+eth_head_hash]
    mov edx, 32
    call bytes_equal
    pop r12
    test eax, eax
    jz .bf_fetch
    cmp qword ptr [rip+chain_active], 1
    jne .bf_fetch
.bf_cached:
    lea rdi, [rip+eth_header_raw]
    mov rsi, [rip+eth_header_size]
    jmp block_header_decode
.bf_fetch:
    push r12
    push r13
    sub rsp, 88
    cmp qword ptr [rip+chain_active], 1
    jne .bf_bad
    mov qword ptr [rip+block_valid], 0
    call block_next_id
    mov r12, rax
    mov rdi, rax
    lea rsi, [rsp+1]
    call rlp_u64
    lea r13, [rsp+rax+1]
    cmp qword ptr [rip+block_selector_kind], 0
    jne .bf_hash_selector
    mov rdi, [rip+block_selector_number]
    lea rsi, [r13+1]
    call rlp_u64
    jmp .bf_request_tail
.bf_hash_selector:
    mov byte ptr [r13+1], 0xa0
    lea rdi, [r13+2]
    lea rsi, [rip+block_selector_hash]
    mov ecx, 4
    rep movsq
    mov eax, 33
.bf_request_tail:
    lea rdx, [r13+rax+1]
    mov byte ptr [rdx], 1
    mov word ptr [rdx+1], 0x8080
    lea ecx, [eax+0xc3]
    mov [r13], cl
    lea rcx, [rdx+3]
    sub rcx, rsp
    lea eax, [ecx+0xbf]
    mov [rsp], al
    mov rdi, [rip+peer_fd]
    mov esi, 0x13
    mov rdx, rsp
    call eth_send
    test eax, eax
    js .bf_bad
    mov rdi, [rip+peer_fd]
    mov esi, 0x14
    call eth_receive
    test rax, rax
    js .bf_bad
    mov rsi, rax
    mov rdi, r12
    call block_response
    test rax, rax
    jz .bf_bad
    test rdx, rdx
    jz .bf_empty
    mov r13, rdx
    mov rdi, rax
    mov rsi, rdx
    call rlp_view
    cmp r8d, 1
    jne .bf_bad
    cmp rcx, r13
    jne .bf_bad
    lea rdi, [rax+rdx]
    sub rdi, rcx
    mov rsi, rcx
    call block_header_decode
    test rax, rax
    js .bf_bad
    cmp qword ptr [rip+block_selector_kind], 0
    jne .bf_check_hash
    mov rax, [rip+block_number]
    cmp rax, [rip+block_selector_number]
    jne .bf_bad
    jmp .bf_good
.bf_check_hash:
    lea rdi, [rip+block_hash]
    lea rsi, [rip+block_selector_hash]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jz .bf_bad
.bf_good:
    mov eax, 1
    jmp .bf_return
.bf_empty:
    xor eax, eax
    jmp .bf_return
.bf_bad:
    mov qword ptr [rip+block_valid], 0
    mov rax, -1
.bf_return:
    add rsp, 88
    pop r13
    pop r12
    ret

.section .rodata
# Positive = exact byte count, negative = canonical integer maximum, zero=extra.
block_field_widths:
    .word 32,32,20,32,32,32,256,-32,-8,-8,-8,-8,0,32,8,-32,32,-8,-8,32,32
.section .bss
.align 16
block_valid: .quad 0
block_header_size: .quad 0
block_field_count: .quad 0
block_header: .skip 131072
block_fields: .skip 21*16
block_hash: .skip 32
block_number: .quad 0
block_request_counter: .quad 0
block_selector_kind: .quad 0
block_selector_number: .quad 0
block_selector_hash: .skip 32
.section .note.GNU-stack,"",@progbits
