.intel_syntax noprefix
.section .text
.global rlp_prefix, rlp_bytes, rlp_u64

# rlp_prefix(payload_length, list_flag, out9) -> prefix length.
# Caller owns payload and capacity. Byte strings of one byte <0x80 use rlp_bytes.
rlp_prefix:
    mov r8d, 0x80
    test esi, esi
    jz .re_kind
    mov r8d, 0xc0
.re_kind:
    cmp rdi, 56
    jae .re_long
    add r8, rdi
    mov [rdx], r8b
    mov eax, 1
    ret
.re_long:
    bsr rcx, rdi
    shr ecx, 3
    inc ecx
    lea eax, [r8+rcx+55]
    mov [rdx], al
    lea rax, [rcx+1]
.re_length:
    mov [rdx+rcx], dil
    shr rdi, 8
    dec ecx
    jnz .re_length
    ret

# rlp_bytes(bytes,len,out with len+9 capacity) -> total encoded bytes.
rlp_bytes:
    cmp rsi, 1
    jne .rb_prefixed
    cmp byte ptr [rdi], 128
    jae .rb_prefixed
    mov al, [rdi]
    mov [rdx], al
    mov eax, 1
    ret
.rb_prefixed:
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov rdi, rsi
    xor esi, esi
    call rlp_prefix
    lea rdi, [r14+rax]
    mov rsi, r12
    mov rcx, r13
    add rax, r13
    rep movsb
    pop r14
    pop r13
    pop r12
    ret

# rlp_u64(value,out9) -> total encoded bytes, canonical big-endian integer.
rlp_u64:
    test rdi, rdi
    jz .ru_zero
    cmp rdi, 128
    jae .ru_long
    mov [rsi], dil
    mov eax, 1
    ret
.ru_zero:
    mov byte ptr [rsi], 0x80
    mov eax, 1
    ret
.ru_long:
    bsr rcx, rdi
    shr ecx, 3
    inc ecx
    lea eax, [rcx+0x80]
    mov [rsi], al
    lea eax, [rcx+1]
.ru_loop:
    mov [rsi+rcx], dil
    shr rdi, 8
    dec ecx
    jnz .ru_loop
    ret
.section .note.GNU-stack,"",@progbits
