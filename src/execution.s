.intel_syntax noprefix
.section .text
.global execution_rpc, execution_release_error, execution_error_data_ptr
.global execution_error_data_len, execution_error_status
.global execution_ctx

# Initialized JSON writer belongs to the caller. This serialized wrapper owns
# only its temporary EVM arenas and copied revert bytes. No state is persisted.
# Error sentinels: -32003=revert (code3+data), -32004=real EVM halt/status.
execution_rpc:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov ebp, edi
    mov r13, rsi
    lea r12, [rip+execution_ctx]
    call execution_release_error
    call execution_overrides_reset
    call execution_block_reset
    mov qword ptr [rip+execution_error_status], 0
    cmp ebp, 40
    jb .xr_unavailable
    cmp ebp, 43
    ja .xr_unavailable
    mov rdi, r13
    xor esi, esi
    call json_param
    mov rdi, rax
    mov rsi, r12
    call execution_parse
    test eax, eax
    jnz .xr_return
    mov [r12], rbp
    mov rdi, r13
    mov esi, 3
    call json_param
    cmp ebp, 41
    jbe .xr_block_override
    test rax, rax
    jnz .xr_invalid
    jmp .xr_state_override
.xr_block_override:
    mov rdi, rax
    call execution_block_parse
    test eax, eax
    jnz .xr_return
    mov rdi, r13
    mov esi, 4
    call json_param
    test rax, rax
    jnz .xr_invalid
.xr_state_override:
    mov rdi, r13
    mov esi, 2
    call json_param
    cmp ebp, 43
    je .xr_trace_options
    mov rdi, rax
    call execution_overrides_parse
    test eax, eax
    jnz .xr_return
    jmp .xr_selector
.xr_trace_options:
    mov rdi, rax
    call execution_trace_parse
    test eax, eax
    jnz .xr_return
.xr_selector:
    mov rdi, r13
    mov esi, 1
    call json_param
    test rax, rax
    jz .xr_latest
    cmp qword ptr [rax], 110
    jne .xr_pin
.xr_latest:
    lea rax, [rip+xr_latest_token]
.xr_pin:
    mov rdi, rax
    call chain_select_state
    test eax, eax
    jnz .xr_return
    mov rdi, r12
    call execution_environment
    test eax, eax
    jnz .xr_return
    mov rdi, r12
    call execution_overrides_validate
    test eax, eax
    jnz .xr_return
    cmp ebp, 41
    je .xr_estimate
    cmp ebp, 42
    je .xr_access
    cmp ebp, 43
    je .xr_trace
    mov rdi, r12
    mov rsi, [r12+16]
    call execution_simulate
    test eax, eax
    jnz .xr_status
    mov rdi, [r12+536]
    mov rsi, [r12+544]
    call j_data
    jmp .xr_done
.xr_estimate:
    cmp qword ptr [r12+912], 0
    jne .xr_estimate_funds
    mov rax, [r12+416]
    cmp rax, [r12+16]
    jae .xr_estimate_funds
    mov [r12+16], rax
.xr_estimate_funds:
    mov rdi, r12
    call execution_affordable
    test eax, eax
    jnz .xr_status
    mov r14, [r12+16]
    mov rdi, r12
    mov rsi, r14
    call execution_simulate
    test eax, eax
    jnz .xr_status
    mov r15, [r12+232]
    cmp r15, [r12+240]
    cmovb r15, [r12+240]
    dec r15
    xor ebx, ebx
.xr_estimate_next:
    mov rax, r14
    sub rax, r15
    cmp rax, 1
    jbe .xr_estimate_done
    cmp ebx, 27
    jae .xr_limit
    shr rax, 1
    add rax, r15
    mov [rsp], rax
    mov rdi, r12
    mov rsi, rax
    call execution_simulate
    inc ebx
    cmp eax, 64
    jae .xr_status
    test eax, eax
    jnz .xr_estimate_low
    mov r14, [rsp]
    jmp .xr_estimate_next
.xr_estimate_low:
    mov r15, [rsp]
    jmp .xr_estimate_next
.xr_estimate_done:
    mov rdi, r14
    call j_u64
    jmp .xr_done
.xr_access:
    # The next module performs fresh-host access-set fixed-point iteration.
    mov rdi, r12
    call execution_access_list
    test eax, eax
    jnz .xr_return_free
    jmp .xr_done
.xr_trace:
    mov rdi, r12
    call execution_trace_call
    test eax, eax
    jnz .xr_return_free
    jmp .xr_done
.xr_status:
    mov [rip+execution_error_status], rax
    cmp eax, 1
    je .xr_revert
    cmp eax, 64
    jb .xr_halt
    cmp eax, 67
    jb .xr_unavailable_free
    cmp eax, 69
    jbe .xr_limit
    jmp .xr_unavailable_free
.xr_revert:
    mov rbx, [r12+544]
    test rbx, rbx
    jz .xr_revert_ready
    xor edi, edi
    mov rsi, rbx
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
    cmp rax, -4095
    jae .xr_limit
    mov [rip+execution_error_data_ptr], rax
    mov [rip+execution_error_data_len], rbx
    mov rdi, rax
    mov rsi, [r12+536]
    mov rcx, rbx
    rep movsb
.xr_revert_ready:
    mov eax, -32003
    jmp .xr_return_free
.xr_halt:
    mov eax, -32004
    jmp .xr_return_free
.xr_done:
    call j_finish
    test rax, rax
    js .xr_limit
    xor eax, eax
    jmp .xr_return_free
.xr_limit:
    mov eax, -32005
    jmp .xr_return_free
.xr_unavailable_free:
    mov eax, -32000
.xr_return_free:
    mov ebx, eax
    mov rdi, r12
    call execution_simulation_free
    mov eax, ebx
    jmp .xr_return
.xr_invalid:
    mov eax, -32602
    jmp .xr_return
.xr_unavailable:
    mov eax, -32000
.xr_return:
    mov ebx, eax
    call execution_overrides_release
    movsxd rax, ebx
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

execution_release_error:
    mov rdi, [rip+execution_error_data_ptr]
    test rdi, rdi
    jz .xre_done
    mov rsi, [rip+execution_error_data_len]
    mov eax, 11
    syscall
.xre_done:
    mov qword ptr [rip+execution_error_data_ptr], 0
    mov qword ptr [rip+execution_error_data_len], 0
    ret

.section .rodata
xr_latest_text: .ascii "\"latest\""
.section .data
.balign 8
xr_latest_token: .quad 34,xr_latest_text,8,xr_latest_token+32
.section .bss
.balign 16
execution_ctx: .skip 1024
execution_error_data_ptr: .quad 0
execution_error_data_len: .quad 0
execution_error_status: .quad 0
.section .note.GNU-stack,"",@progbits
