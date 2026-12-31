.intel_syntax noprefix
.section .text
.global trie_root

# Derive Ethereum's indexed transaction/receipt trie root.
# trie_root(array of {value_ptr,value_len}, count<=8192, root32) -> 0/-1.
# Values are raw legacy RLP or typed envelopes, not wire-wrapped strings.
# No source values are copied. Sorted RLP(index) keys have at most 6 nibbles
# under this bound; node recursion uses bounded machine-stack scratch.
trie_root:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 24
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    cmp r13, 8192
    ja .tr_bad
    test r13, r13
    jz .tr_empty
    xor ebp, ebp
    lea r15, [rip+trie_entries]
.tr_entry:
    # Lexical RLP integer order: 1..127, 0, 128..N-1.
    mov rbx, r13
    dec rbx
    cmp rbx, 127
    jbe .tr_zero_position
    mov ebx, 127
.tr_zero_position:
    cmp rbp, rbx
    je .tr_index_zero
    mov rbx, rbp
    ja .tr_index_ready
    inc rbx
    jmp .tr_index_ready
.tr_index_zero:
    xor ebx, ebx
.tr_index_ready:
    mov rdi, rbx
    mov rsi, rsp
    call rlp_u64
    lea rcx, [rax*2]
    mov [r15], rcx
    xor ecx, ecx
.tr_nibbles:
    movzx edx, byte ptr [rsp+rcx]
    mov esi, edx
    shr esi, 4
    and edx, 15
    mov [r15+rcx*2+8], sil
    mov [r15+rcx*2+9], dl
    inc ecx
    cmp rcx, rax
    jb .tr_nibbles
    shl rbx, 4
    mov rax, [r12+rbx]
    mov rdx, [r12+rbx+8]
    test rdx, rdx
    jz .tr_bad
    cmp rdx, 10485760
    ja .tr_bad
    mov [r15+32], rax
    mov [r15+40], rdx
    add r15, 48
    inc rbp
    cmp rbp, r13
    jb .tr_entry
    lea rdi, [rip+trie_entries]
    mov rsi, r13
    xor edx, edx
    lea rcx, [rip+trie_root_ref]
    call .tr_node
    test rax, rax
    js .tr_bad
    cmp eax, 33
    jne .tr_root_inline
    lea rsi, [rip+trie_root_ref+1]
    mov rdi, r14
    mov ecx, 4
    rep movsq
    jmp .tr_good
.tr_root_inline:
    lea rdi, [rip+trie_root_ref]
    mov rsi, rax
    mov rdx, r14
    call keccak256
    jmp .tr_good
.tr_empty:
    lea rdi, [rip+trie_empty]
    mov esi, 1
    mov rdx, r14
    call keccak256
.tr_good:
    xor eax, eax
    jmp .tr_return
.tr_bad:
    mov rax, -1
.tr_return:
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# Node(start_entry,count,depth,out_ref33) -> encoded reference length/-1.
# Scratch: payload [0,600), prefix at 608, compact path at 640,
# child reference at 672, Keccak context at 720, locals at 960.
.tr_node:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 1032
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
    cmp r14, 18
    ja .tn_bad
    cmp r13, 1
    je .tn_leaf
    mov rbp, r14
.tn_common:
    cmp rbp, [r12]
    jae .tn_bad
    movzx ebx, byte ptr [r12+rbp+8]
    lea r8, [r12+48]
    mov rcx, 1
.tn_common_scan:
    cmp rcx, r13
    jae .tn_common_next
    cmp rbp, [r8]
    jae .tn_branch_or_extension
    cmp bl, [r8+rbp+8]
    jne .tn_branch_or_extension
    add r8, 48
    inc rcx
    jmp .tn_common_scan
.tn_common_next:
    inc rbp
    jmp .tn_common
.tn_branch_or_extension:
    cmp rbp, r14
    je .tn_branch
    mov rdi, r12
    mov rsi, r13
    mov rdx, rbp
    lea rcx, [rsp+672]
    call .tr_node
    test rax, rax
    js .tn_bad
    mov [rsp+960], rax
    mov rcx, rbp
    sub rcx, r14
    xor r8d, r8d
    call .tn_path
    mov rsi, rax
    lea rdi, [rsp+640]
    mov rdx, rsp
    call rlp_bytes
    mov rbp, rax
    lea rdi, [rsp+rbp]
    lea rsi, [rsp+672]
    mov rcx, [rsp+960]
    add rbp, rcx
    rep movsb
    jmp .tn_finish_list
.tn_branch:
    # Partition the already sorted range by its next nibble.
    mov [rsp+960], r12
    mov [rsp+968], r13
    xor ebx, ebx
    xor ebp, ebp
.tn_child:
    mov r8, [rsp+960]
    mov r9, [rsp+968]
    xor ecx, ecx
.tn_child_count:
    cmp rcx, r9
    jae .tn_child_ready
    cmp r14, [r8]
    jae .tn_bad
    cmp bl, [r8+r14+8]
    jne .tn_child_ready
    inc rcx
    add r8, 48
    jmp .tn_child_count
.tn_child_ready:
    test rcx, rcx
    jz .tn_no_child
    mov rdi, [rsp+960]
    mov [rsp+960], r8
    sub [rsp+968], rcx
    mov rsi, rcx
    lea rdx, [r14+1]
    lea rcx, [rsp+672]
    call .tr_node
    test rax, rax
    js .tn_bad
    lea rdi, [rsp+rbp]
    lea rsi, [rsp+672]
    mov rcx, rax
    add rbp, rax
    rep movsb
    jmp .tn_next_child
.tn_no_child:
    mov byte ptr [rsp+rbp], 0x80
    inc rbp
.tn_next_child:
    inc ebx
    cmp ebx, 16
    jb .tn_child
    cmp qword ptr [rsp+968], 0
    jne .tn_bad
    mov byte ptr [rsp+rbp], 0x80
    inc rbp
.tn_finish_list:
    # Header is written immediately before the existing payload by moving the
    # short bounded node into a contiguous local region.
    mov rdi, rbp
    mov esi, 1
    lea rdx, [rsp+608]
    call rlp_prefix
    mov [rsp+976], rax
    # Destination overlaps scratch for a large branch; copy into the original
    # payload with a backward shift instead, keeping the whole node below 600.
    mov rcx, rbp
    lea rsi, [rsp+rbp-1]
    lea rdi, [rsp+rbp-1]
    add rdi, rax
    std
    rep movsb
    cld
    mov rdi, rsp
    lea rsi, [rsp+608]
    mov rcx, [rsp+976]
    add rbp, rcx
    rep movsb
    mov rdi, rsp
    mov rsi, rbp
    mov rdx, r15
    call .tn_reference
    jmp .tn_return
.tn_leaf:
    mov rcx, [r12]
    sub rcx, r14
    jb .tn_bad
    mov r8d, 2
    call .tn_path
    lea rdi, [rsp+640]
    mov rsi, rax
    mov rdx, rsp
    call rlp_bytes
    mov rbp, rax
    # Build only prefixes; stream large value bytes straight into Keccak.
    mov rbx, [r12+40]
    mov [rsp+960], rbx
    mov qword ptr [rsp+968], 0
    cmp rbx, 1
    jne .tn_value_prefix
    mov rax, [r12+32]
    cmp byte ptr [rax], 128
    jb .tn_leaf_length
.tn_value_prefix:
    mov rdi, rbx
    xor esi, esi
    lea rdx, [rsp+rbp]
    call rlp_prefix
    add rbp, rax
    mov [rsp+968], rax
.tn_leaf_length:
    lea rdi, [rbp+rbx]
    mov esi, 1
    lea rdx, [rsp+608]
    call rlp_prefix
    mov [rsp+976], rax
    lea rdx, [rbp+rbx]
    add rdx, rax
    cmp rdx, 32
    jae .tn_leaf_hash
    mov rdi, r15
    lea rsi, [rsp+608]
    mov rcx, rax
    rep movsb
    mov rsi, rsp
    mov rcx, rbp
    rep movsb
    mov rsi, [r12+32]
    mov rcx, rbx
    rep movsb
    mov rax, rdx
    jmp .tn_return
.tn_leaf_hash:
    lea rdi, [rsp+720]
    call keccak_init
    lea rdi, [rsp+720]
    lea rsi, [rsp+608]
    mov rdx, [rsp+976]
    call keccak_update
    lea rdi, [rsp+720]
    mov rsi, rsp
    mov rdx, rbp
    call keccak_update
    lea rdi, [rsp+720]
    mov rsi, [r12+32]
    mov rdx, rbx
    call keccak_update
    mov byte ptr [r15], 0xa0
    lea rdi, [rsp+720]
    lea rsi, [r15+1]
    call keccak_digest
    mov eax, 33
    jmp .tn_return
.tn_bad:
    mov rax, -1
.tn_return:
    add rsp, 1032
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# Compact path from entry r12, offset r14, length rcx, flags r8=0/2.
# Called inside node: its frame is at rsp+8 here; outputs there at +640.
.tn_path:
    lea rdi, [rsp+648]
    lea rsi, [r12+r14+8]
    mov r9, rcx
    and r9d, 1
    or r8d, r9d
    shl r8d, 4
    test r9d, r9d
    jz .tn_path_even
    or r8b, [rsi]
    inc rsi
    dec rcx
.tn_path_even:
    mov [rdi], r8b
    inc rdi
    mov eax, 1
.tn_path_loop:
    test rcx, rcx
    jz .tn_path_done
    mov dl, [rsi]
    shl dl, 4
    or dl, [rsi+1]
    mov [rdi], dl
    add rsi, 2
    inc rdi
    inc eax
    sub rcx, 2
    jmp .tn_path_loop
.tn_path_done:
    ret

.tn_reference:
    cmp rsi, 32
    jae .tn_ref_hash
    mov rax, rsi
    mov rcx, rsi
    mov rsi, rdi
    mov rdi, rdx
    rep movsb
    ret
.tn_ref_hash:
    mov byte ptr [rdx], 0xa0
    inc rdx
    call keccak256
    mov eax, 33
    ret
.section .rodata
trie_empty: .byte 0x80
.section .bss
.align 16
trie_entries: .skip 8192*48
trie_root_ref: .skip 33
.section .note.GNU-stack,"",@progbits
