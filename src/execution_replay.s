.intel_syntax noprefix
.section .text
.global execution_replay_rpc

# debug_traceTransaction(hash,{blockNumber|blockHash,...traceOptions}). Seen
# hashes use the bounded in-memory body locator. No historical disk index.
# Replay at most 512 transactions (indices0..511), with a50M total executed-gas
# bound and64MiB state arena. Missing proofs or any receipt disagreement fails.
execution_replay_rpc:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 104
    mov r12, rsi
    call chain_state_capture_release
    call execution_replay_diag_reset
    mov qword ptr [rip+execution_replay_stage], 10
    mov qword ptr [rip+er_host], 0
    mov qword ptr [rip+er_copy], 0
    mov qword ptr [rip+execution_replay_receipt], 0
    mov qword ptr [rip+execution_replay_gas_used], 0
    call execution_replay_now
    test rax, rax
    js .er_limit
    add rax, 10000
    mov [rip+execution_replay_deadline], rax
    call execution_release_error
    call execution_overrides_reset
    call execution_block_reset
    cmp qword ptr [rip+chain_active], 1
    jne .er_unavailable
    mov rdi, r12
    mov esi, 2
    call json_param
    test rax, rax
    jnz .er_params
    mov rdi, r12
    xor esi, esi
    call json_param
    mov rdi, rax
    mov rsi, rsp
    mov edx, 32
    call json_hex
    cmp rax, 32
    jne .er_params
    mov rdi, r12
    mov esi, 1
    call json_param
    mov r13, rax
    xor r14d, r14d
    xor r15d, r15d
    test r13, r13
    jz .er_trace_options
    cmp qword ptr [r13], 110
    je .er_trace_options
    cmp qword ptr [r13], 123
    jne .er_params
    mov rbp, [r13+24]
    lea rbx, [r13+32]
.er_option:
    cmp rbx, rbp
    jae .er_trace_options
    mov rdi, rbx
    lea rsi, [rip+er_opt_number]
    call json_streq
    test eax, eax
    jnz .er_number
    mov rdi, rbx
    lea rsi, [rip+er_opt_hash]
    call json_streq
    test eax, eax
    jnz .er_hash
    mov rdi, rbx
    lea rsi, [rip+er_opt_state]
    call json_streq
    test eax, eax
    jnz .er_forbid
    mov rdi, rbx
    lea rsi, [rip+er_opt_block]
    call json_streq
    test eax, eax
    jnz .er_forbid
    jmp .er_option_next
.er_forbid:
    # A transaction trace may not change the selected transaction's reality.
    mov rax, [rbx+24]
    cmp qword ptr [rax], 110
    jne .er_params
    jmp .er_option_next
.er_hash:
    mov r15d, 1
.er_number:
    test r14, r14
    jnz .er_params
    mov r14, [rbx+24]
    cmp qword ptr [r14], 34
    jne .er_params
.er_option_next:
    mov rax, [rbx+24]
    mov rbx, [rax+24]
    jmp .er_option
.er_trace_options:
    mov rdi, r13
    call execution_trace_parse
    test eax, eax
    jnz .er_signed_return
    test r14, r14
    jnz .er_hint
    mov rdi, rsp
    lea rsi, [rsp+32]
    call tx_locator_get
    test eax, eax
    jz .er_unavailable
    mov rdi, [rsp+64]
    call block_by_number_remote
    cmp rax, 1
    jne .er_unavailable
    lea rdi, [rsp+32]
    lea rsi, [rip+block_hash]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jz .er_unavailable
    jmp .er_body
.er_hint:
    mov rdi, r14
    mov rsi, r15
    call block_select
    test rax, rax
    js .er_return
    jz .er_unavailable
.er_body:
    mov qword ptr [rip+execution_replay_stage], 20
    call block_body
    test eax, eax
    js .er_unavailable
    xor ebx, ebx
    lea r14, [rip+block_tx_hashes]
.er_find:
    cmp rbx, [rip+block_tx_count]
    jae .er_unavailable
    mov rdi, rsp
    mov rsi, r14
    mov edx, 32
    call bytes_equal
    test eax, eax
    jnz .er_found
    inc rbx
    add r14, 32
    jmp .er_find
.er_found:
    cmp rbx, 511
    ja .er_limit
    mov [rip+er_target], rbx
    mov [rip+execution_trace_tx_index], rbx
    mov rsi, rsp
    lea rdi, [rip+execution_trace_transaction_hash]
    mov ecx, 4
    rep movsq
    lea rsi, [rip+block_hash]
    lea rdi, [rip+execution_trace_block_hash]
    mov ecx, 4
    rep movsq
    mov rax, [rip+block_number]
    test rax, rax
    jz .er_unavailable
    mov [rip+execution_replay_number], rax
    mov [rip+execution_trace_block_number], rax
    mov qword ptr [rip+execution_replay_stage], 30
    call receipt_fetch
    test eax, eax
    js .er_unavailable
    # Save authenticated metadata before selecting the exact parent header.
    mov rsi, [rip+receipt_meta_ptr]
    lea rdi, [rip+er_receipts]
    lea rcx, [rbx+1]
    imul rcx, rcx, 96
    rep movsb
    mov rsi, [rip+block_fields]
    lea rdi, [rip+execution_replay_parent_hash]
    mov ecx, 4
    rep movsq
    lea rsi, [rip+block_header]
    lea rdi, [rip+er_header]
    mov rcx, [rip+block_header_size]
    rep movsb
    mov rax, [rip+block_field_count]
    mov [rip+er_field_count], rax
    lea rsi, [rip+block_fields]
    lea rdi, [rip+er_fields]
    lea rdx, [rip+er_header]
    lea rcx, [rip+block_header]
    sub rdx, rcx
.er_field_copy:
    mov rcx, [rsi]
    add rcx, rdx
    mov [rdi], rcx
    mov rcx, [rsi+8]
    mov [rdi+8], rcx
    add rdi, 16
    add rsi, 16
    dec rax
    jnz .er_field_copy
    lea rdi, [rip+er_fields]
    mov rsi, [rip+er_field_count]
    mov rdx, [rip+execution_replay_number]
    lea rcx, [rip+er_env]
    mov qword ptr [rip+execution_replay_stage], 40
    call execution_replay_environment
    test rax, rax
    js .er_unavailable
    mov [rip+er_revision], rax
    mov rax, [rip+er_env+160]
    mov [rip+execution_replay_gas_remaining], rax
    xor edi, edi
    mov esi, 16777216
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
    cmp rax, -4095
    jae .er_limit
    mov [rip+er_copy], rax
    mov r14, rax
    lea r15, [rax+16777216]
    lea r12, [rip+block_tx_entries]
    lea r13, [rip+er_entries]
    xor ebp, ebp
    mov qword ptr [rip+execution_replay_stage], 50
.er_tx_copy:
    mov rcx, [r12+8]
    mov rax, r14
    add rax, rcx
    jc .er_limit
    cmp rax, r15
    ja .er_limit
    mov [r13], r14
    mov [r13+8], rcx
    mov rdi, r14
    mov rsi, [r12]
    cmp byte ptr [rsi], 0x7f
    je .er_unavailable
    rep movsb
    mov r14, rdi
    add r12, 16
    add r13, 16
    inc rbp
    cmp rbp, [rip+er_target]
    jbe .er_tx_copy
    mov qword ptr [rip+execution_replay_stage], 60
    lea rdi, [rip+execution_replay_parent_hash]
    call block_by_hash
    cmp rax, 1
    jne .er_unavailable
    mov rax, [rip+block_number]
    inc rax
    cmp rax, [rip+execution_replay_number]
    jne .er_unavailable
    # by_hash verifies the requested hash. Recheck to keep the pin invariant
    # explicit across future block-selector/cache changes.
    lea rdi, [rip+block_hash]
    lea rsi, [rip+execution_replay_parent_hash]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jz .er_unavailable
    call chain_pin_selected
    mov qword ptr [rip+execution_replay_stage], 70
    lea rdi, [rip+er_host_config]
    lea rax, [rip+execution_replay_backend]
    mov [rdi+8], rax
    lea rax, [rip+er_env]
    mov [rdi+16], rax
    mov rax, [rip+er_revision]
    mov [rdi+24], rax
    mov qword ptr [rdi+32], 67108864
    mov qword ptr [rdi+40], 8388608
    mov qword ptr [rdi+48], 1000000
    mov eax, 24576
    cmp qword ptr [rip+execution_replay_number], 62278656
    jb .er_host_code
    mov eax, 32768
.er_host_code:
    mov [rdi+56], rax
    call evm_host_new
    test rax, rax
    jz .er_limit
    mov [rip+er_host], rax
    mov [rax+24], rax
    mov rdi, rax
    lea rsi, [rip+er_fields]
    mov rdx, [rip+er_field_count]
    mov qword ptr [rip+execution_replay_stage], 80
    call execution_replay_prelude
    test rax, rax
    jnz .er_fatal
    call execution_replay_check
    test rax, rax
    jnz .er_fatal
    xor ebp, ebp
.er_replay:
    mov [rip+execution_replay_index], rbp
    mov qword ptr [rip+execution_replay_stage], 90
    mov qword ptr [rip+execution_replay_phase], 0
    mov qword ptr [rip+execution_replay_verify_reason], 0
    call execution_trace_check
    test eax, eax
    jnz .er_limit
    mov rax, rbp
    shl rax, 4
    lea rdx, [rip+er_entries]
    mov rdi, [rdx+rax]
    mov rsi, [rdx+rax+8]
    lea rdx, [rip+er_txctx]
    call tx_decode
    test eax, eax
    jnz .er_unavailable
    lea rdi, [rip+er_txctx]
    lea rsi, [rip+er_ctx]
    lea rdx, [rip+er_env]
    mov rcx, [rip+er_revision]
    mov qword ptr [rip+execution_replay_stage], 100
    call execution_replay_prepare
    test rax, rax
    jnz .er_return
    mov rax, [rip+er_host]
    mov [rip+er_ctx+512], rax
    lea rdx, [rip+er_ctx+256]
    mov [rax+40], rdx
    imul rax, rbp, 96
    lea rdx, [rip+er_receipts]
    add rax, rdx
    mov [rip+execution_replay_receipt], rax
    cmp rbp, [rip+er_target]
    je .er_selected
    lea rdi, [rip+er_ctx]
    mov rsi, [rip+er_ctx+16]
    mov qword ptr [rip+execution_replay_stage], 110
    call execution_replay_run
    cmp rax, 64
    jae .er_fatal
    mov qword ptr [rip+execution_replay_stage], 130
    mov rdi, [rip+er_host]
    call execution_replay_finalize
    inc rbp
    jmp .er_replay
.er_selected:
    mov qword ptr [rip+execution_replay_stage], 120
    lea rdi, [rip+er_ctx]
    lea rsi, [rip+execution_replay_run]
    call execution_trace_call_with
    test eax, eax
    jnz .er_signed_return
    mov qword ptr [rip+execution_replay_stage], 200
.er_signed_return:
    movsxd rax, eax
    jmp .er_return
.er_fatal:
    mov [rip+execution_error_status], rax
    cmp eax, 67
    jb .er_unavailable
    cmp eax, 69
    jbe .er_limit
.er_unavailable:
    mov rax, -32000
    jmp .er_return
.er_params:
    mov rax, -32602
    jmp .er_return
.er_limit:
    mov rax, -32005
.er_return:
    mov r12, rax
    mov qword ptr [rip+evm_trace_callback], 0
    mov qword ptr [rip+evm_trace_user], 0
    mov qword ptr [rip+evm_call_trace_callback], 0
    mov qword ptr [rip+evm_bor_trace_callback], 0
    mov qword ptr [rip+evm_precompile_override_callback], 0
    mov rdi, [rip+er_host]
    call evm_host_free
    mov qword ptr [rip+er_host], 0
    mov qword ptr [rip+er_ctx+512], 0
    mov rdi, [rip+er_copy]
    test rdi, rdi
    jz .er_release
    mov esi, 16777216
    mov eax, 11
    syscall
    mov qword ptr [rip+er_copy], 0
.er_release:
    call receipt_release
    call execution_overrides_release
    mov qword ptr [rip+execution_auth_count], 0
    mov qword ptr [rip+execution_replay_receipt], 0
    mov qword ptr [rip+execution_replay_deadline], 0
    mov rax, r12
    add rsp, 104
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret


.section .rodata
er_opt_number: .asciz "blockNumber"
er_opt_hash: .asciz "blockHash"
er_opt_state: .asciz "stateOverrides"
er_opt_block: .asciz "blockOverrides"

.section .bss
.balign 16
er_host: .quad 0
er_copy: .quad 0
er_target: .quad 0
er_revision: .quad 0
er_field_count: .quad 0
er_host_config: .skip 64
er_env: .skip 192
er_ctx: .skip 1024
er_txctx: .skip 1280
er_entries: .skip 512*16
er_receipts: .skip 512*96
er_fields: .skip 21*16
er_header: .skip 131072
.section .note.GNU-stack,"",@progbits
