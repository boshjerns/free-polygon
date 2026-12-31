.intel_syntax noprefix
.section .bss
.align 16
.global json_tokens, json_token_end
json_tokens: .skip 32768
json_token_end: .quad 0
.section .text
.global json_parse, json_streq

# Token: type (8), pointer to original bytes (8), byte length (8),
# pointer past this token AND its descendants (8). Max 1024 tokens/depth 32.
# json_parse(rdi=bytes,rsi=len) -> 0 valid, -1 invalid.
json_parse:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    lea r13, [rdi+rsi]
    mov r14, rdi
    lea r15, [rip+json_tokens]
    xor ebp, ebp
    call .j_ws
    call .j_value
    test eax, eax
    js .j_parse_done
    call .j_ws
    cmp r14, r13
    jne .j_parse_bad
    mov [rip+json_token_end], r15
    xor eax, eax
    jmp .j_parse_done
.j_parse_bad:
    mov eax, -1
.j_parse_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.j_ws:
    cmp r14, r13
    jae .j_ws_done
    mov al, [r14]
    cmp al, 32
    je .j_ws_next
    cmp al, 9
    je .j_ws_next
    cmp al, 10
    je .j_ws_next
    cmp al, 13
    jne .j_ws_done
.j_ws_next:
    inc r14
    jmp .j_ws
.j_ws_done:
    ret
.j_value:
    push rbp
    push rbx
    inc ebp
    cmp ebp, 32
    ja .j_bad
    cmp r14, r13
    jae .j_bad
    lea rax, [rip+json_tokens+32768]
    cmp r15, rax
    jae .j_bad
    mov rbx, r15
    add r15, 32
    mov [rbx+8], r14
    movzx eax, byte ptr [r14]
    mov [rbx], rax
    cmp al, 123
    je .j_object
    cmp al, 91
    je .j_array
    cmp al, 34
    je .j_string
    cmp al, 110
    je .j_null
    cmp al, 116
    je .j_true
    cmp al, 102
    je .j_false
    mov qword ptr [rbx], 35
    jmp .j_number
.j_object:
    inc r14
    call .j_ws
    cmp r14, r13
    jae .j_bad
    cmp byte ptr [r14], 125
    je .j_container_end
.j_obj_loop:
    cmp r14, r13
    jae .j_bad
    cmp byte ptr [r14], 34
    jne .j_bad
    call .j_value
    test eax, eax
    js .j_bad
    call .j_ws
    cmp r14, r13
    jae .j_bad
    cmp byte ptr [r14], 58
    jne .j_bad
    inc r14
    call .j_ws
    call .j_value
    test eax, eax
    js .j_bad
    call .j_ws
    cmp r14, r13
    jae .j_bad
    cmp byte ptr [r14], 125
    je .j_container_end
    cmp byte ptr [r14], 44
    jne .j_bad
    inc r14
    call .j_ws
    jmp .j_obj_loop
.j_array:
    inc r14
    call .j_ws
    cmp r14, r13
    jae .j_bad
    cmp byte ptr [r14], 93
    je .j_container_end
.j_arr_loop:
    call .j_value
    test eax, eax
    js .j_bad
    call .j_ws
    cmp r14, r13
    jae .j_bad
    cmp byte ptr [r14], 93
    je .j_container_end
    cmp byte ptr [r14], 44
    jne .j_bad
    inc r14
    call .j_ws
    jmp .j_arr_loop
.j_container_end:
    inc r14
    jmp .j_good
.j_null:
    lea rax, [r14+4]
    cmp rax, r13
    ja .j_bad
    cmp dword ptr [r14], 0x6c6c756e
    jne .j_bad
    mov r14, rax
    jmp .j_good
.j_true:
    lea rax, [r14+4]
    cmp rax, r13
    ja .j_bad
    cmp dword ptr [r14], 0x65757274
    jne .j_bad
    mov r14, rax
    jmp .j_good
.j_false:
    lea rax, [r14+5]
    cmp rax, r13
    ja .j_bad
    cmp dword ptr [r14], 0x736c6166
    jne .j_bad
    cmp byte ptr [r14+4], 101
    jne .j_bad
    mov r14, rax
    jmp .j_good
.j_number:
    cmp byte ptr [r14], 45
    jne .j_num_first
    inc r14
    cmp r14, r13
    jae .j_bad
.j_num_first:
    mov al, [r14]
    cmp al, 48
    je .j_num_zero
    cmp al, 49
    jb .j_bad
    cmp al, 57
    ja .j_bad
.j_num_int:
    inc r14
    cmp r14, r13
    jae .j_good
    mov al, [r14]
    cmp al, 48
    jb .j_num_dot
    cmp al, 57
    jbe .j_num_int
    jmp .j_num_dot
.j_num_zero:
    inc r14
    cmp r14, r13
    jae .j_good
    mov al, [r14]
.j_num_dot:
    cmp al, 46
    jne .j_num_exp
    inc r14
    cmp r14, r13
    jae .j_bad
    mov al, [r14]
    sub al, 48
    cmp al, 9
    ja .j_bad
.j_num_frac:
    inc r14
    cmp r14, r13
    jae .j_good
    mov al, [r14]
    cmp al, 48
    jb .j_num_exp
    cmp al, 57
    jbe .j_num_frac
.j_num_exp:
    or al, 32
    cmp al, 101
    jne .j_good
    inc r14
    cmp r14, r13
    jae .j_bad
    mov al, [r14]
    cmp al, 43
    je .j_num_sign
    cmp al, 45
    jne .j_exp_first
.j_num_sign:
    inc r14
    cmp r14, r13
    jae .j_bad
.j_exp_first:
    mov al, [r14]
    sub al, 48
    cmp al, 9
    ja .j_bad
.j_exp_loop:
    inc r14
    cmp r14, r13
    jae .j_good
    mov al, [r14]
    sub al, 48
    cmp al, 9
    jbe .j_exp_loop
    jmp .j_good
.j_string:
    inc r14
.j_str_loop:
    cmp r14, r13
    jae .j_bad
    movzx eax, byte ptr [r14]
    inc r14
    cmp al, 34
    je .j_good
    cmp al, 32
    jb .j_bad
    cmp al, 128
    jae .j_utf8
    cmp al, 92
    jne .j_str_loop
    cmp r14, r13
    jae .j_bad
    mov al, [r14]
    inc r14
    cmp al, 34
    je .j_str_loop
    cmp al, 92
    je .j_str_loop
    cmp al, 47
    je .j_str_loop
    cmp al, 98
    je .j_str_loop
    cmp al, 102
    je .j_str_loop
    cmp al, 110
    je .j_str_loop
    cmp al, 114
    je .j_str_loop
    cmp al, 116
    je .j_str_loop
    cmp al, 117
    jne .j_bad
    call .j_hex4
    test eax, eax
    js .j_bad
    cmp eax, 0xd800
    jb .j_str_loop
    cmp eax, 0xdfff
    ja .j_str_loop
    cmp eax, 0xdbff
    ja .j_bad
    lea rax, [r14+2]
    cmp rax, r13
    ja .j_bad
    cmp word ptr [r14], 0x755c
    jne .j_bad
    add r14, 2
    call .j_hex4
    cmp eax, 0xdc00
    jb .j_bad
    cmp eax, 0xdfff
    ja .j_bad
    jmp .j_str_loop
.j_utf8:
    # Reject overlong forms, surrogates, and codepoints > U+10FFFF.
    mov r8d, eax
    mov ecx, 1
    cmp eax, 0xc2
    jb .j_bad
    cmp eax, 0xdf
    jbe .j_utf_cont
    inc ecx
    cmp eax, 0xef
    jbe .j_utf_three
    inc ecx
    cmp eax, 0xf4
    ja .j_bad
    cmp r14, r13
    jae .j_bad
    cmp r8d, 0xf0
    jne .j_utf_four_hi
    cmp byte ptr [r14], 0x90
    jb .j_bad
.j_utf_four_hi:
    cmp r8d, 0xf4
    jne .j_utf_cont
    cmp byte ptr [r14], 0x8f
    ja .j_bad
    jmp .j_utf_cont
.j_utf_three:
    cmp r14, r13
    jae .j_bad
    cmp r8d, 0xe0
    jne .j_utf_three_hi
    cmp byte ptr [r14], 0xa0
    jb .j_bad
.j_utf_three_hi:
    cmp r8d, 0xed
    jne .j_utf_cont
    cmp byte ptr [r14], 0x9f
    ja .j_bad
.j_utf_cont:
    cmp r14, r13
    jae .j_bad
    movzx eax, byte ptr [r14]
    and eax, 0xc0
    cmp eax, 0x80
    jne .j_bad
    inc r14
    dec ecx
    jnz .j_utf_cont
    jmp .j_str_loop
.j_good:
    mov rax, r14
    sub rax, [rbx+8]
    mov [rbx+16], rax
    mov [rbx+24], r15
    xor eax, eax
    pop rbx
    pop rbp
    ret
.j_bad:
    mov eax, -1
    pop rbx
    pop rbp
    ret
.j_hex4:
    lea rax, [r14+4]
    cmp rax, r13
    ja .j_hex_bad
    xor r9d, r9d
    mov ecx, 4
.j_hex_loop:
    movzx eax, byte ptr [r14]
    inc r14
    sub eax, 48
    cmp eax, 9
    jbe .j_hex_digit
    or eax, 32
    sub eax, 49
    cmp eax, 5
    ja .j_hex_bad
    add eax, 10
.j_hex_digit:
    shl r9d, 4
    or r9d, eax
    dec ecx
    jnz .j_hex_loop
    mov eax, r9d
    ret
.j_hex_bad:
    mov eax, -1
    ret

# Compare a validated JSON string token to a zero-terminated ASCII name.
# Supports JSON escapes in keys and method names.
json_streq:
    cmp qword ptr [rdi], 34
    jne .js_false
    mov r8, [rdi+8]
    mov r9, [rdi+16]
    lea r9, [r8+r9-1]
    inc r8
.js_loop:
    cmp r8, r9
    jae .js_end
    movzx eax, byte ptr [r8]
    inc r8
    cmp al, 92
    jne .js_compare
    movzx eax, byte ptr [r8]
    inc r8
    cmp al, 117
    je .js_unicode
    cmp al, 98
    jne .js_f
    mov eax, 8
    jmp .js_compare
.js_f:
    cmp al, 102
    jne .js_n
    mov eax, 12
    jmp .js_compare
.js_n:
    cmp al, 110
    jne .js_r
    mov eax, 10
    jmp .js_compare
.js_r:
    cmp al, 114
    jne .js_t
    mov eax, 13
    jmp .js_compare
.js_t:
    cmp al, 116
    jne .js_compare
    mov eax, 9
    jmp .js_compare
.js_unicode:
    xor r10d, r10d
    mov ecx, 4
.js_hex:
    movzx eax, byte ptr [r8]
    inc r8
    sub eax, 48
    cmp eax, 9
    jbe .js_digit
    or eax, 32
    sub eax, 39
.js_digit:
    shl r10d, 4
    or r10d, eax
    dec ecx
    jnz .js_hex
    mov eax, r10d
    cmp eax, 127
    ja .js_false
.js_compare:
    cmp al, [rsi]
    jne .js_false
    cmp byte ptr [rsi], 0
    je .js_false
    inc rsi
    jmp .js_loop
.js_end:
    cmp byte ptr [rsi], 0
    sete al
    movzx eax, al
    ret
.js_false:
    xor eax, eax
    ret
.section .note.GNU-stack,"",@progbits
