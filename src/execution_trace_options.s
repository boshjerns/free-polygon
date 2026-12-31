.intel_syntax noprefix
.section .text
.global execution_trace_reset, execution_trace_timeout, execution_trace_duration
.global execution_trace_check, execution_trace_context
.global execution_trace_block_hash, execution_trace_block_number
.global execution_trace_transaction_hash, execution_trace_tx_index
.global execution_trace_deadline

# Monotonic nanoseconds. Deadline spans state fetch and replay prefix as well as
# the selected execution; a configured timeout can shorten the 10-second cap.
.xto_now:
    sub rsp, 24
    mov eax, 228
    mov edi, 1
    mov rsi, rsp
    syscall
    test eax, eax
    js .xto_clock_bad
    imul rax, [rsp], 1000000000
    add rax, [rsp+8]
    add rsp, 24
    ret
.xto_clock_bad:
    mov rax, -1
    add rsp, 24
    ret
execution_trace_reset:
    sub rsp, 8
    call .xto_now
    add rsp, 8
    mov [rip+xto_start], rax
    mov rcx, 10000000000
    add rcx, rax
    mov [rip+execution_trace_deadline], rcx
    lea rdi, [rip+execution_trace_block_hash]
    xor eax, eax
    mov ecx, 10
    rep stosq
    ret
execution_trace_check:
    sub rsp, 8
    call .xto_now
    add rsp, 8
    test rax, rax
    js .xto_expired
    cmp rax, [rip+execution_trace_deadline]
    jae .xto_expired
    xor eax, eax
    ret
.xto_expired:
    mov eax, 1
    ret
execution_trace_timeout:
    sub rsp, 8
    call execution_trace_duration
    add rsp, 8
    test rax, rax
    jle .xto_invalid
    mov rcx, 10000000000
    cmp rax, rcx
    cmova rax, rcx
    mov rdi, rax
    add rax, [rip+xto_start]
    mov [rip+execution_trace_deadline], rax
    mov rax, rdi
    add rax, 999999
    xor edx, edx
    mov ecx, 1000000
    div rcx
    mov rdi, rax
    sub rsp, 8
    call io_shorten
    add rsp, 8
    test eax, eax
    jnz .xto_resource
    xor eax, eax
    ret
.xto_resource:
    mov eax, -32005
    ret
.xto_invalid:
    mov eax, -32602
    ret

# JSON duration token -> positive nanoseconds/-1. Go duration units and decimal
# fractions, including concatenated components and both Unicode micro symbols.
# Input is validated JSON; bounded to128 decoded characters, signed64 duration.
execution_trace_duration:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 168
    test rdi, rdi
    jz .xtd_bad
    cmp qword ptr [rdi], 34
    jne .xtd_bad
    mov r12, [rdi+8]
    mov r13, [rdi+16]
    lea r13, [r12+r13-1]
    inc r12
    xor ebx, ebx
.xtd_decode:
    cmp r12, r13
    jae .xtd_decoded
    cmp ebx, 128
    jae .xtd_bad
    movzx eax, byte ptr [r12]
    inc r12
    cmp eax, 92
    je .xtd_escape
    cmp eax, 0xc2
    je .xtd_micro_latin
    cmp eax, 0xce
    je .xtd_micro_greek
    cmp eax, 127
    ja .xtd_bad
    jmp .xtd_char
.xtd_micro_latin:
    cmp r12, r13
    jae .xtd_bad
    cmp byte ptr [r12], 0xb5
    jne .xtd_bad
    inc r12
    mov eax, 'u'
    jmp .xtd_char
.xtd_micro_greek:
    cmp r12, r13
    jae .xtd_bad
    cmp byte ptr [r12], 0xbc
    jne .xtd_bad
    inc r12
    mov eax, 'u'
    jmp .xtd_char
.xtd_escape:
    cmp byte ptr [r12], 'u'
    jne .xtd_bad
    inc r12
    xor eax, eax
    mov ecx, 4
.xtd_hex:
    movzx edx, byte ptr [r12]
    inc r12
    sub edx, '0'
    cmp edx, 9
    jbe .xtd_hex_digit
    or edx, 32
    sub edx, 39
    cmp edx, 15
    ja .xtd_bad
.xtd_hex_digit:
    shl eax, 4
    or eax, edx
    dec ecx
    jnz .xtd_hex
    cmp eax, 0xb5
    je .xtd_micro_char
    cmp eax, 0x3bc
    jne .xtd_char
.xtd_micro_char:
    mov eax, 'u'
.xtd_char:
    test eax, eax
    jz .xtd_bad
    cmp eax, 127
    ja .xtd_bad
    mov [rsp+rbx], al
    inc ebx
    jmp .xtd_decode
.xtd_decoded:
    mov byte ptr [rsp+rbx], 0
    mov r12, rsp
    lea r13, [rsp+rbx]
    xor r15d, r15d
    cmp byte ptr [r12], '+'
    jne .xtd_component
    inc r12
.xtd_component:
    cmp r12, r13
    jae .xtd_done
    xor ebp, ebp
    xor ebx, ebx
.xtd_integer:
    movzx ecx, byte ptr [r12]
    sub ecx, '0'
    cmp ecx, 9
    ja .xtd_fraction_start
    mov rax, rbp
    mov edx, 10
    mul rdx
    test rdx, rdx
    jnz .xtd_bad
    add rax, rcx
    jc .xtd_bad
    mov rbp, rax
    inc r12
    inc ebx
    jmp .xtd_integer
.xtd_fraction_start:
    xor r14d, r14d
    mov qword ptr [rsp+136], 1
    cmp byte ptr [r12], '.'
    jne .xtd_unit
    inc r12
.xtd_fraction:
    movzx ecx, byte ptr [r12]
    sub ecx, '0'
    cmp ecx, 9
    ja .xtd_unit
    inc ebx
    inc r12
    mov rax, 1000000000000000000
    cmp [rsp+136], rax
    jae .xtd_fraction
    imul r14, r14, 10
    add r14, rcx
    imul rax, [rsp+136], 10
    mov [rsp+136], rax
    jmp .xtd_fraction
.xtd_unit:
    test ebx, ebx
    jz .xtd_bad
    movzx eax, byte ptr [r12]
    inc r12
    mov ebx, 1
    cmp eax, 'n'
    je .xtd_unit_s
    mov ebx, 1000
    cmp eax, 'u'
    je .xtd_unit_s
    mov ebx, 1000000000
    cmp eax, 's'
    je .xtd_scale
    mov rbx, 3600000000000
    cmp eax, 'h'
    je .xtd_scale
    cmp eax, 'm'
    jne .xtd_bad
    mov rbx, 60000000000
    cmp byte ptr [r12], 's'
    jne .xtd_scale
    mov ebx, 1000000
.xtd_unit_s:
    cmp byte ptr [r12], 's'
    jne .xtd_bad
    inc r12
.xtd_scale:
    mov rax, rbp
    mul rbx
    test rdx, rdx
    jnz .xtd_bad
    test rax, rax
    js .xtd_bad
    mov rbp, rax
    mov rax, r14
    mul rbx
    div qword ptr [rsp+136]
    add rbp, rax
    jo .xtd_bad
    add r15, rbp
    jo .xtd_bad
    jmp .xtd_component
.xtd_done:
    mov rax, r15
    test rax, rax
    jle .xtd_bad
    jmp .xtd_return
.xtd_bad:
    mov rax, -1
.xtd_return:
    add rsp, 168
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# Real traceCall context; replay supplies its target before pinning parent state.
execution_trace_context:
    cmp qword ptr [rdi], 43
    jne .xto_context_done
    lea rsi, [rip+chain_state_hash]
    lea rdi, [rip+execution_trace_block_hash]
    mov ecx, 4
    rep movsq
    mov rax, [rip+chain_state_number]
    mov [rip+execution_trace_block_number], rax
.xto_context_done:
    ret
.section .bss
.balign 16
xto_start: .quad 0
execution_trace_deadline: .quad 0
execution_trace_block_hash: .skip 32
execution_trace_block_number: .quad 0
execution_trace_transaction_hash: .skip 32
execution_trace_tx_index: .quad 0
.section .note.GNU-stack,"",@progbits
