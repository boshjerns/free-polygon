.intel_syntax noprefix
.section .text
.global rlp_validate
# Validate exactly one canonical, bounded-depth RLP item. No integer-context
# semantics are inferred from byte strings. rdi=bytes, rsi=size -> 0/-1.
rlp_validate:
    push rbp
    push rbx
    push r12
    push r13
    mov r12, rdi
    lea r13, [rdi+rsi]
    xor ebp, ebp
    call .rlp_item
    test eax, eax
    js .rlp_exit
    cmp r12, r13
    jne .rlp_outer_bad
    xor eax, eax
    jmp .rlp_exit
.rlp_outer_bad:
    mov eax, -1
.rlp_exit:
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.rlp_item:
    push rbp
    push rbx
    push r13
    inc ebp
    cmp ebp, 32
    ja .rlp_bad
    cmp r12, r13
    jae .rlp_bad
    movzx eax, byte ptr [r12]
    inc r12
    cmp eax, 0x7f
    jbe .rlp_good
    xor ebx, ebx
    cmp eax, 0xb7
    jbe .rlp_short_string
    cmp eax, 0xbf
    jbe .rlp_long_string
    mov ebx, 1
    cmp eax, 0xf7
    jbe .rlp_short_list
    sub eax, 0xf7
    jmp .rlp_long
.rlp_short_string:
    sub eax, 0x80
    cmp eax, 1
    jne .rlp_payload
    cmp r12, r13
    jae .rlp_bad
    cmp byte ptr [r12], 0x80
    jb .rlp_bad
    jmp .rlp_payload
.rlp_long_string:
    sub eax, 0xb7
    jmp .rlp_long
.rlp_short_list:
    sub eax, 0xc0
    jmp .rlp_payload
.rlp_long:
    mov ecx, eax
    mov rdx, r13
    sub rdx, r12
    cmp rdx, rcx
    jb .rlp_bad
    cmp byte ptr [r12], 0
    je .rlp_bad
    xor eax, eax
.rlp_len_loop:
    shl rax, 8
    mov al, [r12]
    inc r12
    dec ecx
    jnz .rlp_len_loop
    cmp rax, 56
    jb .rlp_bad
.rlp_payload:
    mov rdx, r13
    sub rdx, r12
    cmp rax, rdx
    ja .rlp_bad
    test ebx, ebx
    jnz .rlp_list
    add r12, rax
    jmp .rlp_good
.rlp_list:
    lea r13, [r12+rax]
.rlp_child:
    cmp r12, r13
    jae .rlp_good
    call .rlp_item
    test eax, eax
    js .rlp_bad
    jmp .rlp_child
.rlp_good:
    xor eax, eax
    jmp .rlp_return
.rlp_bad:
    mov eax, -1
.rlp_return:
    pop r13
    pop rbx
    pop rbp
    ret

# rlp_view(bytes,available) -> rax=payload pointer (0 invalid), rdx=payload
# length, rcx=total encoded length, r8=1 list / 0 string. No recursive check.
.global rlp_view, rlp_nth
rlp_view:
    test rsi, rsi
    jz .rv_bad
    mov r9, rdi
    lea r10, [rdi+rsi]
    movzx eax, byte ptr [rdi]
    inc rdi
    xor r8d, r8d
    cmp eax, 0x7f
    jbe .rv_single
    cmp eax, 0xb7
    jbe .rv_short_string
    cmp eax, 0xbf
    jbe .rv_long_string
    mov r8d, 1
    cmp eax, 0xf7
    jbe .rv_short_list
    sub eax, 0xf7
    jmp .rv_long
.rv_short_string:
    sub eax, 0x80
    mov edx, eax
    cmp eax, 1
    jne .rv_payload
    cmp rdi, r10
    jae .rv_bad
    cmp byte ptr [rdi], 0x80
    jb .rv_bad
    jmp .rv_payload
.rv_short_list:
    sub eax, 0xc0
    mov edx, eax
    jmp .rv_payload
.rv_long_string:
    sub eax, 0xb7
.rv_long:
    mov ecx, eax
    mov rdx, r10
    sub rdx, rdi
    cmp rdx, rcx
    jb .rv_bad
    cmp byte ptr [rdi], 0
    je .rv_bad
    xor edx, edx
.rv_len:
    shl rdx, 8
    mov dl, [rdi]
    inc rdi
    dec ecx
    jnz .rv_len
    cmp rdx, 56
    jb .rv_bad
.rv_payload:
    mov rax, r10
    sub rax, rdi
    cmp rdx, rax
    ja .rv_bad
    mov rax, rdi
    lea rcx, [rdi+rdx]
    sub rcx, r9
    ret
.rv_single:
    mov rax, r9
    mov edx, 1
    mov ecx, 1
    ret
.rv_bad:
    xor eax, eax
    ret
# rlp_nth(list payload, payload len, index) -> rlp_view results.
rlp_nth:
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
.rn_loop:
    mov rdi, r12
    mov rsi, r13
    call rlp_view
    test rax, rax
    jz .rn_done
    test r14, r14
    jz .rn_done
    add r12, rcx
    sub r13, rcx
    dec r14
    jmp .rn_loop
.rn_done:
    pop r14
    pop r13
    pop r12
    ret
.section .note.GNU-stack,"",@progbits
