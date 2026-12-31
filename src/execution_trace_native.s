.intel_syntax noprefix
.section .text
.global execution_nativetrace_call_with

# Stateless noop tracer and bounded four-byte selector aggregation. Every EVM
# and proof-backed host transition still runs, including failed calls.
execution_nativetrace_call_with:
    push rbx
    push r12
    push r13
    mov r12, rdi
    mov r13, rsi
    mov qword ptr [rip+xnt_table], 0
    mov qword ptr [rip+xnt_count], 0
    cmp qword ptr [rip+execution_trace_mode], 3
    jne .xnt_hooks
    xor edi, edi
    mov esi, 131072
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
    cmp rax, -4095
    jae .xnt_limit
    mov [rip+xnt_table], rax
    lea rax, [rip+.xnt_enter]
    mov [rip+evm_call_trace_callback], rax
.xnt_hooks:
    lea rax, [rip+execution_trace_check]
    mov [rip+evm_trace_callback], rax
    mov [rip+evm_trace_user], r12
    mov rdi, r12
    mov rsi, [r12+16]
    call r13
    mov ebx, eax
    mov qword ptr [rip+evm_trace_callback], 0
    mov qword ptr [rip+evm_trace_user], 0
    mov qword ptr [rip+evm_call_trace_callback], 0
    mov [rip+execution_error_status], rax
    call execution_trace_check
    test eax, eax
    jnz .xnt_limit
    cmp ebx, 64
    jae .xnt_fatal
    cmp ebx, 15
    je .xnt_precheck
    cmp ebx, 16
    je .xnt_precheck
    mov edi, '{'
    call j_char
    xor r13d, r13d
.xnt_entry:
    cmp r13, [rip+xnt_count]
    jae .xnt_json_end
    test r13, r13
    jz .xnt_entry_start
    mov edi, ','
    call j_char
.xnt_entry_start:
    mov rax, r13
    shl rax, 5
    mov rbx, [rip+xnt_table]
    add rbx, rax
    lea rdi, [rip+xnt_key]
    call j_text
    sub rsp, 16
    mov rdi, rbx
    mov esi, 4
    mov rdx, rsp
    call hex_encode
    mov byte ptr [rsp+8], 0
    mov rdi, rsp
    call j_text
    add rsp, 16
    mov edi, '-'
    call j_char
    mov rdi, [rbx+8]
    call execution_trace_number
    lea rdi, [rip+xnt_colon]
    call j_text
    mov rdi, [rbx+16]
    call execution_trace_number
    inc r13
    jmp .xnt_entry
.xnt_json_end:
    mov edi, '}'
    call j_char
    call j_finish
    test rax, rax
    js .xnt_limit
    xor ebx, ebx
    jmp .xnt_release
.xnt_fatal:
    cmp ebx, 67
    jb .xnt_unavailable
    cmp ebx, 69
    jbe .xnt_limit
.xnt_unavailable:
    mov ebx, -32000
    jmp .xnt_release
.xnt_precheck:
    mov ebx, -32004
    jmp .xnt_release
.xnt_limit:
    mov ebx, -32005
.xnt_release:
    mov rdi, [rip+xnt_table]
    test rdi, rdi
    jz .xnt_return
    mov esi, 131072
    mov eax, 11
    syscall
    mov qword ptr [rip+xnt_table], 0
.xnt_return:
    mov eax, ebx
    pop r13
    pop r12
    pop rbx
    ret

.xnt_enter:
    test ecx, ecx
    jnz .xnt_hook_ok
    cmp qword ptr [rsi], 3
    ja .xnt_hook_ok
    cmp qword ptr [rsi+144], 4
    jb .xnt_hook_ok
    push rbx
    push r12
    push r13
    mov r12, rdi
    mov r13, rsi
    call execution_trace_check
    test eax, eax
    jnz .xnt_hook_bad
    mov rdi, r12
    lea rsi, [r13+80]
    call evm_precompile_builtin_id
    test eax, eax
    jnz .xnt_hook_done
    mov rdx, [r13+136]
    mov edx, [rdx]
    mov rcx, [r13+144]
    sub rcx, 4
    mov rbx, [rip+xnt_table]
    xor eax, eax
.xnt_find:
    cmp rax, [rip+xnt_count]
    jae .xnt_new
    cmp [rbx], edx
    jne .xnt_find_next
    cmp [rbx+8], rcx
    je .xnt_found
.xnt_find_next:
    inc rax
    add rbx, 32
    jmp .xnt_find
.xnt_new:
    cmp rax, 4096
    jae .xnt_hook_bad
    mov [rbx], edx
    mov [rbx+8], rcx
    inc qword ptr [rip+xnt_count]
.xnt_found:
    inc qword ptr [rbx+16]
.xnt_hook_done:
    xor eax, eax
    jmp .xnt_hook_return
.xnt_hook_bad:
    mov eax, 1
.xnt_hook_return:
    pop r13
    pop r12
    pop rbx
    ret
.xnt_hook_ok:
    xor eax, eax
    ret
.section .rodata
xnt_key: .asciz "\"0x"
xnt_colon: .asciz "\":"
.section .bss
xnt_table: .quad 0
xnt_count: .quad 0
.section .note.GNU-stack,"",@progbits
