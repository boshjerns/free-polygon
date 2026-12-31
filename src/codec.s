.intel_syntax noprefix
.section .text
.global j_init, j_text, j_char, j_data, j_quantity, j_u64, j_finish
.global j_state_save, j_state_restore
.global json_param, json_hex, json_u64, json_word, be_u64, c_streq

c_streq:
    xor eax, eax
.cs_loop:
    mov dl, [rdi]
    cmp dl, [rsi]
    jne .cs_done
    inc rdi
    inc rsi
    test dl, dl
    jnz .cs_loop
    inc eax
.cs_done:
    ret

# Bounded JSON-result writer. Single-threaded; callers own output storage.
# Save/restore a nested writer without changing the caller's output bytes.
j_state_save:
    mov rax, [rip+j_begin]
    mov [rdi], rax
    mov rax, [rip+j_cursor]
    mov [rdi+8], rax
    mov rax, [rip+j_end]
    mov [rdi+16], rax
    mov rax, [rip+j_failed]
    mov [rdi+24], rax
    ret
j_state_restore:
    mov rax, [rdi]
    mov [rip+j_begin], rax
    mov rax, [rdi+8]
    mov [rip+j_cursor], rax
    mov rax, [rdi+16]
    mov [rip+j_end], rax
    mov rax, [rdi+24]
    mov [rip+j_failed], rax
    ret
j_init:
    mov [rip+j_begin], rdi
    mov [rip+j_cursor], rdi
    add rsi, rdi
    mov [rip+j_end], rsi
    mov qword ptr [rip+j_failed], 0
    ret
j_text:
    mov rsi, rdi
    xor ecx, ecx
.jt_len:
    cmp byte ptr [rsi+rcx], 0
    je .jt_copy
    inc rcx
    jmp .jt_len
.jt_copy:
    mov rdi, [rip+j_cursor]
    lea rax, [rdi+rcx]
    cmp rax, [rip+j_end]
    ja .j_overflow
    mov [rip+j_cursor], rax
    rep movsb
    ret
j_char:
    mov rax, [rip+j_cursor]
    cmp rax, [rip+j_end]
    jae .j_overflow
    mov [rax], dil
    inc rax
    mov [rip+j_cursor], rax
    ret
j_data:
    mov rdx, [rip+j_cursor]
    lea rax, [rdx+rsi*2+4]
    cmp rax, [rip+j_end]
    ja .j_overflow
    mov [rip+j_cursor], rax
    mov byte ptr [rdx], 34
    mov word ptr [rdx+1], 0x7830
    mov byte ptr [rax-1], 34
    add rdx, 3
    jmp hex_encode
j_quantity:
    test rsi, rsi
    jz .jq_zero
    cmp byte ptr [rdi], 0
    jne .jq_nonzero
    inc rdi
    dec rsi
    jmp j_quantity
.jq_zero:
    lea rdi, [rip+j_zero]
    jmp j_text
.jq_nonzero:
    push r12
    push r13
    mov r12, rdi
    mov r13, rsi
    mov rdx, [rip+j_cursor]
    lea rax, [rdx+rsi*2+4]
    xor ecx, ecx
    cmp byte ptr [rdi], 16
    setb cl
    sub rax, rcx
    cmp rax, [rip+j_end]
    ja .jq_overflow
    mov [rip+j_cursor], rax
    mov byte ptr [rax-1], 34
    mov byte ptr [rdx], 34
    mov word ptr [rdx+1], 0x7830
    add rdx, 3
    test ecx, ecx
    jz .jq_encode
    movzx eax, byte ptr [rdi]
    lea rcx, [rip+j_hex]
    mov al, [rcx+rax]
    mov [rdx], al
    inc rdx
    inc rdi
    dec rsi
.jq_encode:
    call hex_encode
    pop r13
    pop r12
    ret
.jq_overflow:
    pop r13
    pop r12
.j_overflow:
    mov qword ptr [rip+j_failed], 1
    ret
j_u64:
    sub rsp, 8
    bswap rdi
    mov [rsp], rdi
    mov rdi, rsp
    mov esi, 8
    call j_quantity
    add rsp, 8
    ret
j_finish:
    cmp qword ptr [rip+j_failed], 0
    jne .jf_bad
    mov rax, [rip+j_cursor]
    sub rax, [rip+j_begin]
    ret
.jf_bad:
    mov rax, -1
    ret

# JSON positional parameter lookup: params token, index -> token/0.
json_param:
    test rdi, rdi
    jz .jp_bad
    cmp qword ptr [rdi], 91
    jne .jp_bad
    mov rdx, [rdi+24]
    lea rax, [rdi+32]
.jp_loop:
    cmp rax, rdx
    jae .jp_bad
    test rsi, rsi
    jz .jp_done
    mov rax, [rax+24]
    dec rsi
    jmp .jp_loop
.jp_done:
    ret
.jp_bad:
    xor eax, eax
    ret

# Token string -> raw hex data. rdi token,rsi output,rdx capacity -> len/-1.
json_hex:
    test rdi, rdi
    jz .jh_bad
    cmp qword ptr [rdi], 34
    jne .jh_bad
    mov rcx, [rdi+16]
    cmp rcx, 4
    jb .jh_bad
    sub rcx, 4
    test rcx, 1
    jnz .jh_bad
    lea r8, [rdx*2]
    cmp rcx, r8
    ja .jh_bad
    mov rdi, [rdi+8]
    cmp word ptr [rdi+1], 0x7830
    jne .jh_bad
    add rdi, 3
    mov rdx, rsi
    mov rsi, rcx
    jmp hex_decode
.jh_bad:
    mov rax, -1
    ret

# Hex storage word, 1..64 digits (quantity or padded DATA) -> 32-byte BE.
json_word:
    push r12
    sub rsp, 64
    mov r12, rsi
    test rdi, rdi
    jz .jw_bad
    cmp qword ptr [rdi], 34
    jne .jw_bad
    mov rcx, [rdi+16]
    sub rcx, 4
    cmp rcx, 1
    jb .jw_bad
    cmp rcx, 64
    ja .jw_bad
    mov rsi, [rdi+8]
    cmp word ptr [rsi+1], 0x7830
    jne .jw_bad
    add rsi, 3
    mov r8, rcx
    mov r9, rsi
    mov rdi, rsp
    mov ecx, 64
    mov al, 48
    rep stosb
    sub rdi, r8
    mov rcx, r8
    mov rsi, r9
    rep movsb
    mov rdi, rsp
    mov esi, 64
    mov rdx, r12
    call hex_decode
    cmp eax, 32
    jne .jw_bad
    xor eax, eax
    jmp .jw_done
.jw_bad:
    mov eax, -1
.jw_done:
    add rsp, 64
    pop r12
    ret

# JSON quantity, canonical up to u64. rax value, edx 0/-1.
json_u64:
    test rdi, rdi
    jz .ju_bad
    cmp qword ptr [rdi], 34
    jne .ju_bad
    mov rcx, [rdi+16]
    sub rcx, 4
    cmp rcx, 1
    jb .ju_bad
    cmp rcx, 16
    ja .ju_bad
    mov rdi, [rdi+8]
    cmp word ptr [rdi+1], 0x7830
    jne .ju_bad
    add rdi, 3
    cmp rcx, 1
    je .ju_start
    cmp byte ptr [rdi], 48
    je .ju_bad
.ju_start:
    xor eax, eax
.ju_loop:
    movzx edx, byte ptr [rdi]
    sub edx, 48
    cmp edx, 9
    jbe .ju_digit
    or edx, 32
    sub edx, 49
    cmp edx, 5
    ja .ju_bad
    add edx, 10
.ju_digit:
    shl rax, 4
    or rax, rdx
    inc rdi
    dec rcx
    jnz .ju_loop
    xor edx, edx
    ret
.ju_bad:
    mov edx, -1
    ret

# Canonical RLP integer payload -> u64, edx 0/-1.
be_u64:
    xor eax, eax
    cmp rsi, 8
    ja .ju_bad
    test rsi, rsi
    jz .bu_done
    cmp byte ptr [rdi], 0
    je .ju_bad
.bu_loop:
    shl rax, 8
    mov al, [rdi]
    inc rdi
    dec rsi
    jnz .bu_loop
.bu_done:
    xor edx, edx
    ret
.section .rodata
j_zero: .asciz "\"0x0\""
j_hex: .ascii "0123456789abcdef"
.section .bss
j_begin: .quad 0
j_cursor: .quad 0
j_end: .quad 0
j_failed: .quad 0
.section .note.GNU-stack,"",@progbits
