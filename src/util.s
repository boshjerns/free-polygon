.intel_syntax noprefix
.section .text
.global hex_decode, hex_encode, u64_decimal, bytes_equal

# hex_decode(rdi=ASCII, rsi=chars, rdx=output) -> byte length, -1 invalid.
# Caller supplies enough output space. Accepts digits in either case.
hex_decode:
    test rsi, 1
    jnz .hd_bad
    xor r8d, r8d
.hd_loop:
    cmp r8, rsi
    jae .hd_done
    movzx eax, byte ptr [rdi+r8]
    call .hd_nibble
    test eax, eax
    js .hd_bad
    shl eax, 4
    mov r9d, eax
    movzx eax, byte ptr [rdi+r8+1]
    call .hd_nibble
    test eax, eax
    js .hd_bad
    or eax, r9d
    mov byte ptr [rdx], al
    inc rdx
    add r8, 2
    jmp .hd_loop
.hd_done:
    mov rax, rsi
    shr rax, 1
    ret
.hd_bad:
    mov rax, -1
    ret
.hd_nibble:
    sub eax, 48
    cmp eax, 9
    jbe .hd_nibble_done
    sub eax, 17
    cmp eax, 5
    jbe .hd_alpha
    sub eax, 32
    cmp eax, 5
    ja .hd_nibble_bad
.hd_alpha:
    add eax, 10
.hd_nibble_done:
    ret
.hd_nibble_bad:
    mov eax, -1
    ret

# hex_encode(rdi=bytes, rsi=count, rdx=destination) -> 2*count.
hex_encode:
    lea r10, [rip+hex_digits]
    xor r8d, r8d
.he_loop:
    cmp r8, rsi
    jae .he_done
    movzx eax, byte ptr [rdi+r8]
    mov ecx, eax
    shr eax, 4
    and ecx, 15
    mov al, [r10+rax]
    mov cl, [r10+rcx]
    mov [rdx+r8*2], al
    mov [rdx+r8*2+1], cl
    inc r8
    jmp .he_loop
.he_done:
    lea rax, [rsi*2]
    ret

# u64_decimal(rdi=value, rsi=destination) -> byte count; no NUL.
u64_decimal:
    sub rsp, 32
    mov rax, rdi
    mov r9, rsi
    mov r8, rsp
    mov ecx, 10
    xor edi, edi
.ud_div:
    xor edx, edx
    div rcx
    add dl, 48
    mov [r8+rdi], dl
    inc edi
    test rax, rax
    jnz .ud_div
    mov eax, edi
    xor ecx, ecx
.ud_copy:
    dec edi
    mov dl, [r8+rdi]
    mov [r9+rcx], dl
    inc ecx
    test edi, edi
    jnz .ud_copy
    add rsp, 32
    ret

# bytes_equal(rdi, rsi, rdx=len) -> 1 or 0.
bytes_equal:
    mov rcx, rdx
    repe cmpsb
    sete al
    movzx eax, al
    ret

.section .rodata
hex_digits: .ascii "0123456789abcdef"
.section .note.GNU-stack,"",@progbits
