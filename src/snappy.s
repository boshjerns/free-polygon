.intel_syntax noprefix
.section .text
.global snappy_decode
# Raw Snappy block format, not framed stream format.
# rdi=input, rsi=size, rdx=output, rcx=capacity -> decoded length or -1.
# Enforces encoded length, offsets, destination bounds, exact input use.
snappy_decode:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    lea r13, [rdi+rsi]
    mov r14, rdx
    mov r15, rdx
    mov rbx, rcx
    xor r8d, r8d
    xor ecx, ecx
.sn_varint:
    cmp r12, r13
    jae .sn_bad
    cmp ecx, 28
    ja .sn_bad
    movzx eax, byte ptr [r12]
    inc r12
    mov edx, eax
    and edx, 127
    shl rdx, cl
    or r8, rdx
    test al, 128
    jz .sn_length
    add ecx, 7
    jmp .sn_varint
.sn_length:
    cmp r8, rbx
    ja .sn_bad
    lea rbx, [r14+r8]
.sn_tag:
    cmp r15, rbx
    je .sn_done
    cmp r12, r13
    jae .sn_bad
    movzx eax, byte ptr [r12]
    inc r12
    mov edx, eax
    and edx, 3
    test edx, edx
    jz .sn_literal
    cmp edx, 1
    je .sn_copy1
    shr eax, 2
    lea r8, [rax+1]
    cmp edx, 2
    je .sn_copy2
    lea rax, [r12+4]
    cmp rax, r13
    ja .sn_bad
    mov r9d, [r12]
    add r12, 4
    jmp .sn_copy
.sn_copy2:
    lea rax, [r12+2]
    cmp rax, r13
    ja .sn_bad
    movzx r9d, word ptr [r12]
    add r12, 2
    jmp .sn_copy
.sn_copy1:
    cmp r12, r13
    jae .sn_bad
    mov r8d, eax
    shr r8d, 2
    and r8d, 7
    add r8d, 4
    and eax, 0xe0
    shl eax, 3
    movzx r9d, byte ptr [r12]
    or r9d, eax
    inc r12
.sn_copy:
    test r9, r9
    jz .sn_bad
    mov rax, r15
    sub rax, r14
    cmp r9, rax
    ja .sn_bad
    mov rax, rbx
    sub rax, r15
    cmp r8, rax
    ja .sn_bad
    mov rsi, r15
    sub rsi, r9
    mov rdi, r15
    mov rcx, r8
    rep movsb
    mov r15, rdi
    jmp .sn_tag
.sn_literal:
    shr eax, 2
    cmp eax, 60
    jae .sn_literal_long
    lea r8, [rax+1]
    jmp .sn_literal_copy
.sn_literal_long:
    sub eax, 59
    mov r9d, eax
    lea rax, [r12+r9]
    cmp rax, r13
    ja .sn_bad
    xor r8d, r8d
    xor ecx, ecx
.sn_literal_len:
    movzx eax, byte ptr [r12]
    inc r12
    shl rax, cl
    or r8, rax
    add ecx, 8
    dec r9d
    jnz .sn_literal_len
    inc r8
.sn_literal_copy:
    mov rax, r13
    sub rax, r12
    cmp r8, rax
    ja .sn_bad
    mov rax, rbx
    sub rax, r15
    cmp r8, rax
    ja .sn_bad
    mov rcx, r8
    mov rsi, r12
    mov rdi, r15
    rep movsb
    mov r12, rsi
    mov r15, rdi
    jmp .sn_tag
.sn_done:
    cmp r12, r13
    jne .sn_bad
    mov rax, r15
    sub rax, r14
    jmp .sn_return
.sn_bad:
    mov rax, -1
.sn_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
.section .note.GNU-stack,"",@progbits
