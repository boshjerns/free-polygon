.intel_syntax noprefix
.section .text
.global mpt_verify, mpt_value_ptr, mpt_value_len
.global mpt_path, mpt_path_count

# Verify a fixed 32-byte secure-trie key against a supplied root.
# (root32,key32,RLP list of proof-node byte strings,proof_bytes)
# -> 1 present, 0 proven absence, -1 invalid/incomplete proof.
# Present value is a slice into the proof; exported pointer/length remain valid
# only while that proof storage is alive. Bounded, single-threaded scratch.
mpt_verify:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 32
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
    mov qword ptr [rip+mpt_value_ptr], 0
    mov qword ptr [rip+mpt_value_len], 0
    mov qword ptr [rip+mpt_path_count], 0
    cmp r15, 1048576
    ja .mp_bad
    mov rdi, r14
    mov rsi, r15
    call rlp_validate
    test eax, eax
    js .mp_bad
    mov rdi, r14
    mov rsi, r15
    call rlp_view
    test rax, rax
    jz .mp_bad
    cmp r8d, 1
    jne .mp_bad
    mov r14, rax
    mov r15, rdx
    mov rdi, r12
    lea rsi, [rip+mpt_empty_root]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jnz .mp_absent
    xor ebp, ebp
    lea rbx, [rip+mpt_nodes]
.mp_index:
    test r15, r15
    jz .mp_index_done
    cmp ebp, 128
    jae .mp_bad
    mov rdi, r14
    mov rsi, r15
    call rlp_view
    test rax, rax
    jz .mp_bad
    test r8d, r8d
    jnz .mp_bad
    cmp rdx, 16384
    ja .mp_bad
    test rdx, rdx
    jz .mp_bad
    add r14, rcx
    sub r15, rcx
    mov [rbx+32], rax
    mov [rbx+40], rdx
    mov rdi, rax
    mov rsi, rdx
    call rlp_validate
    test eax, eax
    js .mp_bad
    mov rdi, [rbx+32]
    mov rsi, [rbx+40]
    mov rdx, rbx
    call keccak256
    inc ebp
    add rbx, 48
    jmp .mp_index
.mp_index_done:
    mov [rip+mpt_node_count], rbp
    mov r14, r12
    mov r15d, 32
    xor ebp, ebp
    mov qword ptr [rsp], 96
.mp_resolve_hash:
    mov r12, r14
    lea rbx, [rip+mpt_nodes]
    xor r15d, r15d
.mp_find:
    cmp r15, [rip+mpt_node_count]
    jae .mp_bad
    mov rdi, r12
    mov rsi, rbx
    mov edx, 32
    call bytes_equal
    test eax, eax
    jnz .mp_resolved
    inc r15
    add rbx, 48
    jmp .mp_find
.mp_resolved:
    mov r14, [rbx+32]
    mov r15, [rbx+40]
    mov rax, [rip+mpt_path_count]
    cmp rax, 96
    jae .mp_bad
    mov rdx, rax
    shl rdx, 4
    lea rcx, [rip+mpt_path]
    mov [rcx+rdx], r14
    mov [rcx+rdx+8], r15
    inc rax
    mov [rip+mpt_path_count], rax
.mp_node:
    dec qword ptr [rsp]
    jz .mp_bad
    mov rdi, r14
    mov rsi, r15
    call rlp_view
    test rax, rax
    jz .mp_bad
    cmp r8d, 1
    jne .mp_bad
    cmp rcx, r15
    jne .mp_bad
    mov r14, rax
    mov r15, rdx
    mov edx, 16
    call .mp_field
    test rax, rax
    jz .mp_short
    mov edx, 17
    call .mp_field
    test rax, rax
    jnz .mp_bad
    cmp ebp, 64
    ja .mp_bad
    je .mp_branch_value
    mov rdi, r13
    mov esi, ebp
    call .mp_nibble
    mov edx, eax
    call .mp_field
    inc ebp
    jmp .mp_reference
.mp_branch_value:
    mov edx, 16
    call .mp_field
    test r8d, r8d
    jnz .mp_bad
    test rdx, rdx
    jz .mp_absent
    jmp .mp_present
.mp_short:
    mov edx, 2
    call .mp_field
    test rax, rax
    jnz .mp_bad
    xor edx, edx
    call .mp_field
    test rax, rax
    jz .mp_bad
    test r8d, r8d
    jnz .mp_bad
    test rdx, rdx
    jz .mp_bad
    cmp rdx, 33
    ja .mp_bad
    mov r12, rax
    movzx eax, byte ptr [r12]
    mov ecx, eax
    shr ecx, 4
    cmp ecx, 3
    ja .mp_bad
    mov [rsp+8], rcx
    lea rbx, [rdx*2-2]
    test ecx, 1
    jnz .mp_odd
    and eax, 15
    jnz .mp_bad
    mov qword ptr [rsp+16], 2
    jmp .mp_path_length
.mp_odd:
    inc rbx
    mov qword ptr [rsp+16], 1
.mp_path_length:
    lea rax, [rbp+rbx]
    cmp rax, 64
    ja .mp_bad
    test ecx, 2
    jz .mp_extension_length
    cmp rax, 64
    jne .mp_bad
    jmp .mp_path_start
.mp_extension_length:
    test rbx, rbx
    jz .mp_bad
    cmp rax, 64
    jae .mp_bad
.mp_path_start:
    mov qword ptr [rsp+24], 0
.mp_path:
    cmp qword ptr [rsp+24], rbx
    jae .mp_path_matched
    mov rdi, r12
    mov rsi, [rsp+24]
    add rsi, [rsp+16]
    call .mp_nibble
    mov r10d, eax
    mov rdi, r13
    mov rsi, [rsp+24]
    add rsi, rbp
    call .mp_nibble
    cmp eax, r10d
    jne .mp_absent
    inc qword ptr [rsp+24]
    jmp .mp_path
.mp_path_matched:
    add rbp, rbx
    mov edx, 1
    call .mp_field
    test rax, rax
    jz .mp_bad
    test qword ptr [rsp+8], 2
    jz .mp_reference
    test r8d, r8d
    jnz .mp_bad
    test rdx, rdx
    jz .mp_bad
    jmp .mp_present
.mp_reference:
    test rax, rax
    jz .mp_bad
    test r8d, r8d
    jnz .mp_embedded
    test rdx, rdx
    jz .mp_absent
    cmp rdx, 32
    jne .mp_bad
    mov r14, rax
    jmp .mp_resolve_hash
.mp_embedded:
    cmp rcx, 32
    jae .mp_bad
    lea r14, [rax+rdx]
    sub r14, rcx
    mov r15, rcx
    jmp .mp_node
.mp_present:
    mov [rip+mpt_value_ptr], rax
    mov [rip+mpt_value_len], rdx
    mov eax, 1
    jmp .mp_return
.mp_absent:
    xor eax, eax
    jmp .mp_return
.mp_bad:
    mov rax, -1
.mp_return:
    add rsp, 32
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.mp_field:
    mov rdi, r14
    mov rsi, r15
    jmp rlp_nth
.mp_nibble:
    mov rax, rsi
    shr rax, 1
    movzx eax, byte ptr [rdi+rax]
    test sil, 1
    jnz .mp_low
    shr eax, 4
.mp_low:
    and eax, 15
    ret
.section .rodata
mpt_empty_root:
    .byte 0x56,0xe8,0x1f,0x17,0x1b,0xcc,0x55,0xa6,0xff,0x83,0x45,0xe6,0x92,0xc0,0xf8,0x6e
    .byte 0x5b,0x48,0xe0,0x1b,0x99,0x6c,0xad,0xc0,0x01,0x62,0x2f,0xb5,0xe3,0x63,0xb4,0x21
.section .bss
mpt_nodes: .skip 128*48
mpt_node_count: .quad 0
mpt_value_ptr: .quad 0
mpt_value_len: .quad 0
mpt_path_count: .quad 0
mpt_path: .skip 96*16
.section .note.GNU-stack,"",@progbits
