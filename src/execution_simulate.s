.intel_syntax noprefix
.section .text
.global execution_simulate, execution_simulation_free, execution_affordable
.global execution_simulate_on_host

# Fresh arena for every independent gas candidate. Returns real EVM status,
# keeps host/output alive until simulation_free. Never converts backend failure
# into an empty account or a successful low-gas candidate.
execution_simulate:
    xor edx, edx
    jmp .xs_enter
# Same transaction-local execution on an existing journaled host. The caller
# owns transaction validation, final fee settlement, and boundary finalization.
execution_simulate_on_host:
    mov edx, 1
.xs_enter:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 72
    mov r12, rdi
    mov r13, rsi
    mov [rsp+56], rdx
    test edx, edx
    jnz .xs_reset
    call execution_simulation_free
.xs_reset:
    mov qword ptr [r12+520], 0
    mov qword ptr [r12+528], 0
    mov qword ptr [r12+536], 0
    mov qword ptr [r12+544], 0
    mov qword ptr [r12+864], 0
    cmp r13, [r12+232]
    jb .xs_oog
    cmp r13, [r12+240]
    jb .xs_oog
    cmp qword ptr [rsp+56], 0
    jne .xs_existing
    mov qword ptr [r12+448], 0
    lea rax, [rip+execution_backend_callbacks]
    mov [r12+456], rax
    lea rax, [r12+256]
    mov [r12+464], rax
    mov rax, [r12+248]
    mov [r12+472], rax
    mov qword ptr [r12+480], 4194304
    mov qword ptr [r12+488], 8388608
    mov qword ptr [r12+496], 1000000
    mov eax, 24576
    cmp qword ptr [r12+400], 62278656
    jb .xs_code_limit
    mov eax, 32768
.xs_code_limit:
    mov [r12+504], rax
    lea rdi, [r12+448]
    call evm_host_new
    test rax, rax
    jz .xs_memory
    mov r14, rax
    mov [r12+512], rax
    jmp .xs_host_ready
.xs_existing:
    mov r14, [r12+512]
    test r14, r14
    jz .xs_bad_context
.xs_host_ready:
    mov rdi, r14
    lea rsi, [r12+32]
    call evm_host_account
    test rdx, rdx
    jnz .xs_backend
    mov r15, rax
    lea rdi, [r12+144]
    mov rsi, r13
    mov rdx, rsp
    call execution_u256_mul64
    test eax, eax
    jnz .xs_balance
    mov rdi, rsp
    lea rsi, [r12+80]
    mov rdx, rsp
    call execution_u256_add
    test eax, eax
    jnz .xs_balance
    lea rsi, [r15+48]
    mov rdi, rsp
    mov ecx, 32
    repe cmpsb
    jb .xs_balance
    # Debit the actual upfront gas charge, visible to BALANCE/SELFBALANCE.
    lea rdi, [r12+112]
    mov rsi, r13
    mov rdx, rsp
    call execution_u256_mul64
    test eax, eax
    jnz .xs_balance
    mov rdi, r14
    lea rsi, [r15+40]
    mov edx, 40
    call evm_host_journal
    test rax, rax
    jnz .xs_status
    lea rdi, [r15+48]
    mov rsi, rsp
    mov rdx, rdi
    call execution_u256_sub
    test eax, eax
    jnz .xs_balance
    cmp qword ptr [r12+840], 0
    jne .xs_warm_sender
    cmp qword ptr [r15+40], -1
    je .xs_nonce
    inc qword ptr [r15+40]
.xs_warm_sender:
    cmp qword ptr [r12+248], 2
    jb .xs_message
    mov rdi, r14
    lea rsi, [r12+32]
    lea rdx, [rsp+64]
    call evm_host_account_access
    test rax, rax
    jnz .xs_status
    cmp qword ptr [r12+840], 0
    jne .xs_warm_coinbase
    mov rdi, r14
    lea rsi, [r12+56]
    lea rdx, [rsp+64]
    call evm_host_account_access
    test rax, rax
    jnz .xs_status
.xs_warm_coinbase:
    cmp qword ptr [r12+248], 4
    jb .xs_access
    mov rdi, r14
    lea rsi, [r12+280]
    lea rdx, [rsp+64]
    call evm_host_account_access
    test rax, rax
    jnz .xs_status
.xs_access:
    xor ebx, ebx
    lea rbp, [rip+execution_access_entries]
.xs_access_address:
    cmp rbx, [r12+224]
    jae .xs_delegation
    mov rdi, r14
    mov rsi, rbp
    lea rdx, [rsp+64]
    call evm_host_account_access
    test rax, rax
    jnz .xs_status
    mov qword ptr [rsp+32], 0
    mov r15, [rbp+24]
.xs_access_key:
    mov rax, [rsp+32]
    cmp rax, [rbp+32]
    jae .xs_access_next
    mov rdi, r14
    mov rsi, rbp
    mov rdx, r15
    lea rcx, [rsp+64]
    call evm_host_storage_access
    test rax, rax
    jnz .xs_status
    inc qword ptr [rsp+32]
    add r15, 32
    jmp .xs_access_key
.xs_access_next:
    inc rbx
    add rbp, 48
    jmp .xs_access_address
.xs_delegation:
    mov rdi, r12
    call execution_auth_apply
    test rax, rax
    jnz .xs_status
    cmp qword ptr [r12+248], 6
    jb .xs_message
    cmp qword ptr [r12+840], 0
    jne .xs_message
    mov rdi, r14
    lea rsi, [r12+56]
    call evm_precompile_id
    test rax, rax
    jnz .xs_message
    mov rdi, r14
    lea rsi, [r12+56]
    call evm_host_account
    test rdx, rdx
    jnz .xs_backend
    mov r15, rax
    mov rdi, r14
    mov rsi, r15
    call evm_host_code
    test rax, rax
    jnz .xs_status
    cmp qword ptr [r15+152], 23
    jne .xs_message
    mov rsi, [r15+144]
    cmp word ptr [rsi], 0x01ef
    jne .xs_message
    cmp byte ptr [rsi+2], 0
    jne .xs_message
    add rsi, 3
    mov rdi, r14
    lea rdx, [rsp+64]
    call evm_host_account_access
    test rax, rax
    jnz .xs_status
.xs_message:
    lea rdi, [r12+640]
    xor eax, eax
    mov ecx, 23
    rep stosq
    cmp qword ptr [r12+840], 0
    je .xs_message_gas
    mov qword ptr [r12+640], 4
.xs_message_gas:
    mov rax, r13
    sub rax, [r12+232]
    mov [r12+664], rax
    lea rdi, [r12+672]
    lea rsi, [r12+56]
    mov ecx, 20
    rep movsb
    lea rdi, [r12+696]
    lea rsi, [r12+32]
    mov ecx, 20
    rep movsb
    lea rdi, [r12+720]
    lea rsi, [r12+56]
    mov ecx, 20
    rep movsb
    lea rdi, [r12+744]
    lea rsi, [r12+80]
    mov ecx, 4
    rep movsq
    mov rax, [r12+208]
    mov [r12+776], rax
    mov rax, [r12+216]
    mov [r12+784], rax
    mov rdi, r14
    lea rsi, [r12+640]
    lea rdx, [r12+552]
    call evm_host_call
    test rax, rax
    jnz .xs_status
    mov rax, [r12+576]
    mov [r12+536], rax
    mov rax, [r12+584]
    mov [r12+544], rax
    mov rbx, r13
    sub rbx, [r12+560]
    jc .xs_bad_context
    mov r15, [r12+864]
    cmp qword ptr [r12+552], 0
    jne .xs_refund
    add r15, [r12+568]
.xs_refund:
    mov rax, rbx
    xor edx, edx
    mov ecx, 5
    cmp qword ptr [r12+248], 3
    jae .xs_refund_div
    mov ecx, 2
.xs_refund_div:
    div rcx
    cmp rax, r15
    cmova rax, r15
    sub rbx, rax
.xs_floor:
    cmp rbx, [r12+240]
    cmovb rbx, [r12+240]
    mov [r12+520], rbx
    mov rax, [r12+552]
    jmp .xs_status
.xs_backend:
    mov [r12+616], rdx
    mov eax, 64
    jmp .xs_status
.xs_oog:
    mov eax, 2
    jmp .xs_status
.xs_balance:
    mov eax, 15
    jmp .xs_status
.xs_nonce:
    mov eax, 16
    jmp .xs_status
.xs_memory:
    mov eax, 69
    jmp .xs_status
.xs_bad_context:
    mov eax, 70
.xs_status:
    mov [r12+528], rax
    add rsp, 72
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

execution_simulation_free:
    push r12
    mov r12, rdi
    mov rdi, [r12+512]
    call evm_host_free
    mov qword ptr [r12+512], 0
    mov qword ptr [r12+536], 0
    mov qword ptr [r12+544], 0
    pop r12
    ret

# Estimation's upper gas bound is min(request cap,(balance-value)/feeCap).
# All values come from the same pinned, proven root; this is a read-only fetch.
execution_affordable:
    push r12
    sub rsp, 256
    mov r12, rdi
    xor edi, edi
    lea rsi, [r12+32]
    mov rdx, rsp
    call qword ptr [rip+execution_backend_callbacks]
    test rax, rax
    jnz .xaf_backend
    lea rdi, [rsp+16]
    lea rsi, [r12+80]
    lea rdx, [rsp+112]
    call execution_u256_sub
    test eax, eax
    jnz .xaf_balance
    mov rax, [r12+144]
    or rax, [r12+152]
    or rax, [r12+160]
    or rax, [r12+168]
    jz .xaf_ok
    lea rdi, [rsp+112]
    lea rsi, [rsp+144]
    call be256_to_le
    lea rdi, [r12+144]
    lea rsi, [rsp+176]
    call be256_to_le
    lea rdi, [rsp+144]
    lea rsi, [rsp+176]
    lea rdx, [rsp+208]
    lea rcx, [rsp+112]
    call evm_u256_divmod
    mov rax, [rsp+216]
    or rax, [rsp+224]
    or rax, [rsp+232]
    jnz .xaf_ok
    mov rax, [rsp+208]
    cmp rax, [r12+16]
    jae .xaf_ok
    mov [r12+16], rax
.xaf_ok:
    xor eax, eax
    jmp .xaf_return
.xaf_backend:
    mov eax, 64
    jmp .xaf_return
.xaf_balance:
    mov eax, 15
.xaf_return:
    add rsp, 256
    pop r12
    ret
.section .note.GNU-stack,"",@progbits
