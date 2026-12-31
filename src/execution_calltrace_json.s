.intel_syntax noprefix
.section .text
.global execution_calltrace_json, execution_json_string

# Recursive bounded tree formatting; failed ancestors suppress reverted logs.
execution_calltrace_json:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rsi
    cmp qword ptr [r12+96], 0
    je .xcj_start
    mov r13d, 1
.xcj_start:
    lea rdi, [rip+xcj_type]
    call j_text
    mov rax, [r12+56]
    lea rdi, [rip+xcj_types]
    movsxd rax, dword ptr [rdi+rax*4]
    add rdi, rax
    call j_text
    lea rdi, [rip+xcj_from]
    call j_text
    lea rdi, [r12+104]
    mov esi, 20
    call j_data
    cmp qword ptr [r12+56], 4
    jb .xcj_to
    cmp qword ptr [r12+56], 5
    ja .xcj_to
    cmp qword ptr [r12+96], 0
    jne .xcj_value
.xcj_to:
    lea rdi, [rip+xcj_to_text]
    call j_text
    lea rdi, [r12+128]
    mov esi, 20
    call j_data
.xcj_value:
    cmp qword ptr [r12+56], 3
    je .xcj_gas
    lea rdi, [rip+xcj_value_text]
    call j_text
    lea rdi, [r12+176]
    mov esi, 32
    call j_quantity
.xcj_gas:
    lea rdi, [rip+xcj_gas_text]
    call j_text
    mov rdi, [r12+80]
    call j_u64
    lea rdi, [rip+xcj_gas_used]
    call j_text
    mov rdi, [r12+88]
    call j_u64
    lea rdi, [rip+xcj_input]
    call j_text
    mov rdi, [r12+208]
    mov rsi, [r12+216]
    call j_data
    cmp qword ptr [r12+232], 0
    je .xcj_error
    lea rdi, [rip+xcj_output]
    call j_text
    mov rdi, [r12+224]
    mov rsi, [r12+232]
    call j_data
.xcj_error:
    cmp qword ptr [r12+96], 0
    je .xcj_children
    lea rdi, [rip+xcj_error_text]
    call j_text
    mov rdi, [r12+96]
    mov rsi, [r12+64]
    mov edx, [r12+124]
    call execution_trace_error
    mov edi, 34
    call j_char
    cmp qword ptr [r12+96], 1
    jne .xcj_children
    mov rdi, [r12+224]
    mov rsi, [r12+232]
    call .xcj_reason
.xcj_children:
    mov rbx, [r12+8]
    test rbx, rbx
    jz .xcj_logs
    lea rdi, [rip+xcj_calls]
    call j_text
    xor ebp, ebp
.xcj_child:
    test rbx, rbx
    jz .xcj_children_end
    test rbp, rbp
    jz .xcj_child_value
    mov edi, ','
    call j_char
.xcj_child_value:
    inc rbp
    mov rdi, rbx
    mov rsi, r13
    call execution_calltrace_json
    mov rbx, [rbx]
    jmp .xcj_child
.xcj_children_end:
    mov edi, ']'
    call j_char
.xcj_logs:
    test r13, r13
    jnz .xcj_end
    mov rbx, [r12+40]
    test rbx, rbx
    jz .xcj_end
    lea rdi, [rip+xcj_logs_text]
    call j_text
    xor ebp, ebp
.xcj_log:
    test rbx, rbx
    jz .xcj_logs_end
    test rbp, rbp
    jz .xcj_log_value
    mov edi, ','
    call j_char
.xcj_log_value:
    inc rbp
    lea rdi, [rip+xcj_log_address]
    call j_text
    lea rdi, [rbx+8]
    mov esi, 20
    call j_data
    lea rdi, [rip+xcj_log_topics]
    call j_text
    xor r14d, r14d
.xcj_log_topic:
    cmp r14, [rbx+32]
    jae .xcj_log_data
    test r14, r14
    jz .xcj_log_topic_value
    mov edi, ','
    call j_char
.xcj_log_topic_value:
    mov rdi, r14
    shl rdi, 5
    lea rdi, [rbx+rdi+64]
    mov esi, 32
    call j_data
    inc r14
    jmp .xcj_log_topic
.xcj_log_data:
    lea rdi, [rip+xcj_log_data_text]
    call j_text
    mov rdi, [rbx+40]
    mov rsi, [rbx+48]
    call j_data
    lea rdi, [rip+xcj_log_position]
    call j_text
    mov rdi, [rbx+56]
    call j_u64
    mov edi, '}'
    call j_char
    mov rbx, [rbx]
    jmp .xcj_log
.xcj_logs_end:
    mov edi, ']'
    call j_char
.xcj_end:
    mov edi, '}'
    call j_char
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# ABI Error(string)/Panic(uint256), matching Bor's optional revertReason.
.xcj_reason:
    push rbx
    push r12
    push r13
    sub rsp, 80
    mov r12, rdi
    mov r13, rsi
    cmp rsi, 36
    jb .xcjr_done
    cmp dword ptr [rdi], 0xa079c308
    je .xcjr_error
    cmp dword ptr [rdi], 0x717b484e
    jne .xcjr_done
    mov rax, [r12+4]
    or rax, [r12+12]
    or rax, [r12+20]
    jnz .xcjr_unknown_panic
    mov rax, [r12+28]
    bswap rax
    lea rbx, [rip+xcj_panics]
.xcjr_panic_find:
    cmp qword ptr [rbx], -1
    je .xcjr_unknown_panic
    cmp [rbx], rax
    je .xcjr_known_panic
    add rbx, 16
    jmp .xcjr_panic_find
.xcjr_known_panic:
    lea rdi, [rip+xcj_reason_text]
    call j_text
    mov rdi, [rbx+8]
    call j_text
    mov edi, 34
    call j_char
    jmp .xcjr_done
.xcjr_unknown_panic:
    lea rdi, [r12+4]
    mov esi, 32
    mov rdx, rsp
    call hex_encode
    xor ebx, ebx
.xcjr_panic_strip:
    cmp ebx, 63
    jae .xcjr_panic_value
    cmp byte ptr [rsp+rbx], 48
    jne .xcjr_panic_value
    inc ebx
    jmp .xcjr_panic_strip
.xcjr_panic_value:
    lea rdi, [rip+xcj_unknown_panic]
    call j_text
    mov byte ptr [rsp+64], 0
    lea rdi, [rsp+rbx]
    call j_text
    mov edi, 34
    call j_char
    jmp .xcjr_done
.xcjr_error:
    mov rax, [r12+4]
    or rax, [r12+12]
    or rax, [r12+20]
    jnz .xcjr_done
    mov rax, [r12+28]
    bswap rax
    lea rcx, [rax+36]
    cmp rcx, rax
    jb .xcjr_done
    cmp rcx, r13
    ja .xcjr_done
    lea rbx, [r12+rax+4]
    mov rax, [rbx]
    or rax, [rbx+8]
    or rax, [rbx+16]
    jnz .xcjr_done
    mov rax, [rbx+24]
    bswap rax
    sub r13, rcx
    cmp rax, r13
    ja .xcjr_done
    test rax, rax
    jz .xcjr_done
    mov r13, rax
    add rbx, 32
    lea rdi, [rip+xcj_reason_key]
    call j_text
    mov rdi, rbx
    mov rsi, r13
    call execution_json_string
.xcjr_done:
    add rsp, 80
    pop r13
    pop r12
    pop rbx
    ret

# JSON string escaping, valid UTF-8 retained and invalid bytes replaced U+FFFD.
execution_json_string:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13, rsi
    mov edi, 34
    call j_char
.xjs_byte:
    test r13, r13
    jz .xjs_done
    movzx ebx, byte ptr [r12]
    cmp ebx, 32
    jb .xjs_control
    cmp ebx, 34
    je .xjs_escape
    cmp ebx, 92
    je .xjs_escape
    cmp ebx, 128
    jae .xjs_utf8
    mov edi, ebx
    call j_char
    jmp .xjs_next
.xjs_escape:
    mov edi, 92
    call j_char
    mov edi, ebx
    call j_char
    jmp .xjs_next
.xjs_control:
    lea rdi, [rip+xcj_u00]
    call j_text
    mov edi, ebx
    shr edi, 4
    lea rax, [rip+xcj_hex]
    movzx edi, byte ptr [rax+rdi]
    call j_char
    and ebx, 15
    lea rax, [rip+xcj_hex]
    movzx edi, byte ptr [rax+rbx]
    call j_char
    jmp .xjs_next
.xjs_utf8:
    cmp ebx, 0xc2
    jb .xjs_invalid_utf8
    mov r14d, 2
    cmp ebx, 0xdf
    jbe .xjs_utf8_length
    inc r14
    cmp ebx, 0xef
    jbe .xjs_utf8_length
    inc r14
    cmp ebx, 0xf4
    ja .xjs_invalid_utf8
.xjs_utf8_length:
    cmp r13, r14
    jb .xjs_invalid_utf8
    mov r15d, 1
.xjs_continuation:
    movzx eax, byte ptr [r12+r15]
    cmp eax, 0x80
    jb .xjs_invalid_utf8
    cmp eax, 0xbf
    ja .xjs_invalid_utf8
    inc r15
    cmp r15, r14
    jb .xjs_continuation
    movzx eax, byte ptr [r12+1]
    cmp ebx, 0xe0
    jne .xjs_surrogate
    cmp eax, 0xa0
    jb .xjs_invalid_utf8
.xjs_surrogate:
    cmp ebx, 0xed
    jne .xjs_low_four
    cmp eax, 0x9f
    ja .xjs_invalid_utf8
.xjs_low_four:
    cmp ebx, 0xf0
    jne .xjs_high_four
    cmp eax, 0x90
    jb .xjs_invalid_utf8
.xjs_high_four:
    cmp ebx, 0xf4
    jne .xjs_utf8_copy
    cmp eax, 0x8f
    ja .xjs_invalid_utf8
.xjs_utf8_copy:
    xor r15d, r15d
.xjs_utf8_copy_byte:
    movzx edi, byte ptr [r12+r15]
    call j_char
    inc r15
    cmp r15, r14
    jb .xjs_utf8_copy_byte
    add r12, r14
    sub r13, r14
    jmp .xjs_byte
.xjs_invalid_utf8:
    lea rdi, [rip+xcj_replacement]
    call j_text
.xjs_next:
    inc r12
    dec r13
    jmp .xjs_byte
.xjs_done:
    mov edi, 34
    call j_char
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.section .rodata
xcj_type: .asciz "{\"type\":\""
xcj_from: .asciz "\",\"from\":"
xcj_to_text: .asciz ",\"to\":"
xcj_value_text: .asciz ",\"value\":"
xcj_gas_text: .asciz ",\"gas\":"
xcj_gas_used: .asciz ",\"gasUsed\":"
xcj_input: .asciz ",\"input\":"
xcj_output: .asciz ",\"output\":"
xcj_error_text: .asciz ",\"error\":\""
xcj_calls: .asciz ",\"calls\":["
xcj_logs_text: .asciz ",\"logs\":["
xcj_log_address: .asciz "{\"address\":"
xcj_log_topics: .asciz ",\"topics\":["
xcj_log_data_text: .asciz "],\"data\":"
xcj_log_position: .asciz ",\"position\":"
xcj_reason_key: .asciz ",\"revertReason\":"
xcj_reason_text: .asciz ",\"revertReason\":\""
xcj_unknown_panic: .asciz ",\"revertReason\":\"unknown panic code: 0x"
xcj_u00: .asciz "\\u00"
xcj_replacement: .asciz "\\ufffd"
xcj_hex: .ascii "0123456789abcdef"
xcj_types:
    .long xcj_CALL-xcj_types,xcj_CALLCODE-xcj_types,xcj_DELEGATECALL-xcj_types
    .long xcj_STATICCALL-xcj_types,xcj_CREATE-xcj_types,xcj_CREATE2-xcj_types,xcj_SELFDESTRUCT-xcj_types
xcj_CALL: .asciz "CALL"
xcj_CALLCODE: .asciz "CALLCODE"
xcj_DELEGATECALL: .asciz "DELEGATECALL"
xcj_STATICCALL: .asciz "STATICCALL"
xcj_CREATE: .asciz "CREATE"
xcj_CREATE2: .asciz "CREATE2"
xcj_SELFDESTRUCT: .asciz "SELFDESTRUCT"
xcj_panic0: .asciz "generic panic"
xcj_panic1: .asciz "assert(false)"
xcj_panic11: .asciz "arithmetic underflow or overflow"
xcj_panic12: .asciz "division or modulo by zero"
xcj_panic21: .asciz "enum overflow"
xcj_panic22: .asciz "invalid encoded storage byte array accessed"
xcj_panic31: .asciz "out-of-bounds array access; popping on an empty array"
xcj_panic32: .asciz "out-of-bounds access of an array or bytesN"
xcj_panic41: .asciz "out of memory"
xcj_panic51: .asciz "uninitialized function"
.section .data.rel.ro
xcj_panics:
    .quad 0,xcj_panic0,1,xcj_panic1,0x11,xcj_panic11,0x12,xcj_panic12
    .quad 0x21,xcj_panic21,0x22,xcj_panic22,0x31,xcj_panic31,0x32,xcj_panic32
    .quad 0x41,xcj_panic41,0x51,xcj_panic51,-1,0
.section .note.GNU-stack,"",@progbits
