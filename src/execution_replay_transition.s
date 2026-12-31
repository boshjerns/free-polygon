.intel_syntax noprefix
.section .text
.global execution_replay_run, execution_replay_verify
.global execution_replay_receipt, execution_replay_gas_remaining, execution_replay_gas_used
.global execution_replay_diag_reset, execution_replay_stage, execution_replay_index
.global execution_replay_phase, execution_replay_status, execution_replay_verify_reason
.global execution_replay_actual, execution_replay_expected, execution_replay_log_index
.global execution_replay_vm_status, execution_replay_gas_left
.global execution_replay_refund, execution_replay_auth_refund

# Serialized private diagnostics, preserved after request cleanup. They expose
# no RPC surface and do not replace authenticated receipt/proof checks.
execution_replay_diag_reset:
    lea rdi, [rip+execution_replay_stage]
    xor eax, eax
    mov ecx, 12
    rep stosq
    mov qword ptr [rip+execution_replay_index], -1
    mov qword ptr [rip+execution_replay_log_index], -1
    ret

# ctx,gas -> actual EVM status / fatal. Real transaction validation and full
# Bor fee settlement around the shared EVM transition on one persistent host.
# Expected receipt is commitment-verified by the RPC driver before execution.
execution_replay_run:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 168
    mov r12, rdi
    mov r13, [rdi+512]
    mov r14, rsi
    mov qword ptr [rip+execution_replay_phase], 1
    call execution_replay_check
    test rax, rax
    jnz .err_status
    mov rsi, r14
    cmp rsi, [rip+execution_replay_gas_remaining]
    ja .err_bad
    cmp qword ptr [rip+execution_replay_gas_used], 50000000
    jae .err_limit
    mov qword ptr [rip+execution_replay_phase], 2
    mov rdi, r13
    lea rsi, [r12+32]
    call evm_host_account
    test rdx, rdx
    jnz .err_backend
    mov r15, rax
    mov qword ptr [rip+execution_replay_phase], 3
    mov rax, [r12+24]
    mov [rip+execution_replay_expected], rax
    mov rdx, [r15+40]
    mov [rip+execution_replay_actual], rdx
    cmp rax, [r15+40]
    jne .err_bad
    cmp rax, -1
    je .err_bad
    mov qword ptr [rip+execution_replay_phase], 4
    mov rdi, r13
    mov rsi, r15
    call evm_host_code
    test rax, rax
    jnz .err_status
    cmp qword ptr [r15+152], 0
    je .err_sender
    cmp qword ptr [r12+248], 6
    jb .err_bad
    cmp qword ptr [r15+152], 23
    jne .err_bad
    mov rax, [r15+144]
    cmp word ptr [rax], 0x01ef
    jne .err_bad
    cmp byte ptr [rax+2], 0
    jne .err_bad
.err_sender:
    mov qword ptr [rip+execution_replay_phase], 5
    lea rdi, [rsp]
    lea rsi, [r15+48]
    mov ecx, 4
    rep movsq
    mov rdi, r13
    lea rsi, [r12+280]
    call evm_host_account
    test rdx, rdx
    jnz .err_backend
    mov rbp, rax
    lea rdi, [rsp+32]
    lea rsi, [rbp+48]
    mov ecx, 4
    rep movsq
    mov qword ptr [rip+execution_replay_phase], 6
    mov rdi, r12
    mov rsi, r14
    call execution_simulate_on_host
    mov rdx, [r12+552]
    mov [rip+execution_replay_vm_status], rdx
    mov rdx, [r12+560]
    mov [rip+execution_replay_gas_left], rdx
    mov rdx, [r12+568]
    mov [rip+execution_replay_refund], rdx
    mov rdx, [r12+864]
    mov [rip+execution_replay_auth_refund], rdx
    cmp rax, 64
    jae .err_status
    # Real block transactions must pass upfront/nonce validation. These are
    # pre-execution errors, never failed but consensus-valid transactions.
    cmp eax, 15
    je .err_bad
    cmp eax, 16
    je .err_bad
    mov rbx, rax
    mov qword ptr [rip+execution_replay_phase], 7
    call execution_replay_check
    test rax, rax
    jnz .err_status
    # Return unused gas, including capped refund/floor adjustment.
    lea rdi, [r12+112]
    mov rsi, r14
    sub rsi, [r12+520]
    jc .err_bad
    lea rdx, [rsp+64]
    call execution_u256_mul64
    test eax, eax
    jnz .err_bad
    lea rdi, [r15+48]
    lea rsi, [rsp+64]
    mov rdx, rdi
    call execution_u256_add
    test eax, eax
    jnz .err_bad
    mov qword ptr [r15+184], 1
    # effectiveTip = GASPRICE - baseFee on London+, GASPRICE before London.
    mov qword ptr [rip+execution_replay_phase], 8
    lea rsi, [r12+112]
    lea rdi, [rsp+64]
    mov ecx, 4
    rep movsq
    cmp qword ptr [r12+248], 3
    jb .err_tip
    lea rdi, [rsp+64]
    lea rsi, [r12+368]
    mov rdx, rdi
    call execution_u256_sub
    test eax, eax
    jnz .err_bad
    lea rdi, [r12+368]
    mov rsi, [r12+520]
    lea rdx, [rsp+96]
    call execution_u256_mul64
    test eax, eax
    jnz .err_bad
    lea rsi, [rip+err_burn_london]
    cmp qword ptr [r12+400], 50523000
    jb .err_burn_address
    lea rsi, [rip+err_burn_shanghai]
    cmp qword ptr [r12+400], 83756500
    jb .err_burn_address
    lea rsi, [rip+err_burn_lisovo]
.err_burn_address:
    mov qword ptr [rip+execution_replay_phase], 9
    mov rdi, r13
    call evm_host_account
    test rdx, rdx
    jnz .err_backend
    mov [rsp+128], rax
    mov qword ptr [rip+execution_replay_phase], 10
    lea rdi, [rax+48]
    lea rsi, [rsp+96]
    mov rdx, rdi
    call execution_u256_add
    test eax, eax
    jnz .err_bad
    mov rax, [rsp+128]
    mov qword ptr [rax+32], 1
    mov qword ptr [rax+184], 1
.err_tip:
    mov qword ptr [rip+execution_replay_phase], 11
    lea rdi, [rsp+64]
    mov rsi, [r12+520]
    mov rdx, rdi
    call execution_u256_mul64
    test eax, eax
    jnz .err_bad
    lea rdi, [rbp+48]
    lea rsi, [rsp+64]
    mov rdx, rdi
    call execution_u256_add
    test eax, eax
    jnz .err_bad
    mov qword ptr [rbp+32], 1
    mov qword ptr [rbp+184], 1
    mov qword ptr [rip+execution_replay_phase], 12
    mov rdi, r13
    mov rsi, r12
    mov rdx, rsp
    lea rcx, [rsp+64]
    call .err_fee_log
    test rax, rax
    jnz .err_status
    mov rax, [r12+520]
    sub [rip+execution_replay_gas_remaining], rax
    jc .err_bad
    add [rip+execution_replay_gas_used], rax
    jc .err_limit
    cmp qword ptr [rip+execution_replay_gas_used], 50000000
    ja .err_limit
    mov rdi, r12
    mov rsi, [rip+execution_replay_receipt]
    test rsi, rsi
    jz .err_success
    mov qword ptr [rip+execution_replay_phase], 13
    call execution_replay_verify
    test rax, rax
    jnz .err_status
.err_success:
    mov rax, rbx
    jmp .err_status
.err_backend:
    mov rax, rdx
    cmp rax, 67
    je .err_status
.err_bad:
    mov eax, 64
    jmp .err_status
.err_limit:
    mov eax, 67
.err_status:
    mov [rip+execution_replay_status], rax
    mov [r12+528], rax
    add rsp, 168
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# host,ctx,beforeBalances64,feeBE32. Fee log intentionally uses Bor's deprecated
# synthetic after balances: initial +/- tip, not the actual final balances.
.err_fee_log:
    mov rax, [rcx]
    or rax, [rcx+8]
    or rax, [rcx+16]
    or rax, [rcx+24]
    jz .erfl_zero
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 288
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
    mov rdi, rsp
    xor eax, eax
    mov ecx, 36
    rep stosq
    lea rsi, [rip+err_fee_signature]
    mov rdi, rsp
    mov ecx, 4
    rep movsq
    mov word ptr [rsp+62], 0x1010
    lea rdi, [rsp+76]
    lea rsi, [r13+32]
    mov ecx, 20
    rep movsb
    lea rdi, [rsp+108]
    lea rsi, [r13+280]
    mov ecx, 20
    rep movsb
    lea rdi, [rsp+128]
    mov rsi, r15
    mov ecx, 4
    rep movsq
    mov rsi, r14
    mov ecx, 8
    rep movsq
    mov rdi, r14
    mov rsi, r15
    lea rdx, [rsp+224]
    call execution_u256_sub
    # Big.Int.Bytes is absolute magnitude. Normally the sender can pay the tip;
    # guard rather than invent a wrapped log for an impossible transition.
    test eax, eax
    jnz .erfl_bad
    lea rdi, [r14+32]
    mov rsi, r15
    lea rdx, [rsp+256]
    call execution_u256_add
    test eax, eax
    jnz .erfl_bad
    mov rdi, r12
    lea rsi, [rip+err_fee_address]
    lea rdx, [rsp+128]
    mov ecx, 160
    mov r8, rsp
    mov r9d, 4
    call evm_host_emit_log
    test rax, rax
    jnz .erfl_return
    mov rax, [rip+evm_bor_trace_callback]
    test rax, rax
    jz .erfl_return
    mov rdi, r12
    mov rsi, [r12+112]
    call rax
    test rax, rax
    jz .erfl_return
    mov eax, 68
    jmp .erfl_return
.erfl_bad:
    mov eax, 64
.erfl_return:
    add rsp, 288
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
.erfl_zero:
    ret

# ctx,receiptMeta96 ->0/64(mismatch)/67(limit). Full log order/data must match
# the authenticated receipt, not just successful status or gas.
execution_replay_verify:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 120
    mov r12, rdi
    mov r13, rsi
    mov r14, [rdi+512]
    mov qword ptr [rip+execution_replay_verify_reason], 1
    mov rax, [rdi+520]
    mov [rip+execution_replay_actual], rax
    mov rcx, [r13+24]
    mov [rip+execution_replay_expected], rcx
    cmp rax, [r13+24]
    jne .erv_bad
    xor eax, eax
    cmp qword ptr [rdi+552], 0
    sete al
    mov qword ptr [rip+execution_replay_verify_reason], 2
    mov [rip+execution_replay_actual], rax
    mov rcx, [r13+8]
    mov [rip+execution_replay_expected], rcx
    cmp rax, [r13+8]
    jne .erv_bad
    mov r15, [r14+120]
    mov qword ptr [rip+execution_replay_verify_reason], 3
    mov [rip+execution_replay_actual], r15
    mov rcx, [r13+56]
    mov [rip+execution_replay_expected], rcx
    cmp r15, [r13+56]
    jne .erv_bad
    cmp r15, 8192
    ja .erv_limit
    test r15, r15
    jz .erv_good
    mov rdi, r14
    lea rsi, [r15*8]
    call evm_host_alloc
    test rax, rax
    jz .erv_limit
    mov rbp, rax
    mov rcx, r15
    mov rax, [r14+112]
    mov qword ptr [rip+execution_replay_verify_reason], 4
.erv_reverse:
    test rax, rax
    jz .erv_bad
    dec rcx
    mov [rbp+rcx*8], rax
    mov rax, [rax]
    test rcx, rcx
    jnz .erv_reverse
    test rax, rax
    jnz .erv_bad
    mov rdi, r13
    mov rsi, rsp
    call receipt_log_iter_init
    xor ebx, ebx
.erv_log:
    cmp rbx, r15
    jae .erv_good
    mov [rip+execution_replay_log_index], rbx
    mov qword ptr [rip+execution_replay_verify_reason], 5
    mov rdi, rsp
    lea rsi, [rsp+32]
    call receipt_log_next
    cmp eax, 1
    jne .erv_bad
    mov r14, [rbp+rbx*8]
    mov qword ptr [rip+execution_replay_verify_reason], 6
    lea rdi, [r14+8]
    mov rsi, [rsp+32]
    mov edx, 20
    call bytes_equal
    test eax, eax
    jz .erv_bad
    mov qword ptr [rip+execution_replay_verify_reason], 7
    mov rax, [r14+40]
    cmp rax, [rsp+72]
    jne .erv_bad
    test rax, rax
    jz .erv_topics
    mov qword ptr [rip+execution_replay_verify_reason], 8
    mov rdi, [r14+48]
    mov rsi, [rsp+64]
    mov rdx, rax
    call bytes_equal
    test eax, eax
    jz .erv_bad
.erv_topics:
    mov qword ptr [rsp+96], 0
.erv_topic:
    mov qword ptr [rip+execution_replay_verify_reason], 9
    mov rax, [rsp+96]
    cmp rax, [r14+32]
    jae .erv_topic_end
    mov rdi, [rsp+40]
    mov rsi, [rsp+48]
    call rlp_view
    test rax, rax
    jz .erv_bad
    cmp rdx, 32
    jne .erv_bad
    add [rsp+40], rcx
    sub [rsp+48], rcx
    jc .erv_bad
    mov qword ptr [rip+execution_replay_verify_reason], 10
    mov rdi, [rsp+96]
    shl rdi, 5
    lea rdi, [r14+rdi+56]
    mov rsi, rax
    mov edx, 32
    call bytes_equal
    test eax, eax
    jz .erv_bad
    inc qword ptr [rsp+96]
    jmp .erv_topic
.erv_topic_end:
    mov qword ptr [rip+execution_replay_verify_reason], 11
    cmp qword ptr [rsp+48], 0
    jne .erv_bad
    inc rbx
    jmp .erv_log
.erv_good:
    mov qword ptr [rip+execution_replay_verify_reason], 0
    xor eax, eax
    jmp .erv_return
.erv_bad:
    mov eax, 64
    jmp .erv_return
.erv_limit:
    mov eax, 67
.erv_return:
    add rsp, 120
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.section .rodata
err_fee_signature:
    .byte 0x4d,0xfe,0x1b,0xbb,0xcf,0x07,0x7d,0xdc,0x3e,0x01,0x29,0x1e,0xea,0x2d,0x5c,0x70
    .byte 0xc2,0xb4,0x22,0xb4,0x15,0xd9,0x56,0x45,0xb9,0xad,0xcf,0xd6,0x78,0xcb,0x1d,0x63
err_fee_address: .zero 18
    .byte 0x10,0x10
err_burn_london:
    .byte 0x70,0xbc,0xa5,0x7f,0x45,0x79,0xf5,0x86,0x70,0xab,0x2d,0x18,0xef,0x16,0xe0,0x2c,0x17,0x55,0x3c,0x38
err_burn_shanghai:
    .byte 0x7a,0x8e,0xd2,0x7f,0x4c,0x30,0x51,0x23,0x26,0x87,0x86,0x52,0xd2,0x0f,0xc8,0x57,0x27,0x40,0x18,0x54
err_burn_lisovo:
    .byte 0x3e,0xf5,0x7d,0xef,0x66,0x80,0x54,0xdd,0x75,0x0b,0xd2,0x60,0x52,0x61,0x05,0xc4,0xee,0xef,0x10,0x4f
.section .bss
.balign 8
execution_replay_receipt: .quad 0
execution_replay_gas_remaining: .quad 0
execution_replay_gas_used: .quad 0
execution_replay_stage: .quad 0
execution_replay_index: .quad 0
execution_replay_phase: .quad 0
execution_replay_status: .quad 0
execution_replay_verify_reason: .quad 0
execution_replay_actual: .quad 0
execution_replay_expected: .quad 0
execution_replay_log_index: .quad 0
execution_replay_vm_status: .quad 0
execution_replay_gas_left: .quad 0
execution_replay_refund: .quad 0
execution_replay_auth_refund: .quad 0
.section .note.GNU-stack,"",@progbits
