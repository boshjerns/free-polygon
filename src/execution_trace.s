.intel_syntax noprefix
.section .text
.global execution_trace_parse, execution_trace_call, execution_trace_call_with
.global execution_trace_error, execution_opcode_name, execution_trace_number
.global execution_trace_mode, execution_trace_config

# Bounded default Bor struct logger. Events are copied before effects. Bor's
# current struct logger subscribes to OnOpcode, not OnFault; phase1 amendments
# remain available to other core consumers but do not alter these JSON entries.
# No traces are invented for unavailable host data or incomplete execution.
execution_trace_parse:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov qword ptr [rip+xt_flags], 0
    mov qword ptr [rip+xt_json_limit], 100000
    mov qword ptr [rip+xt_tracer_mode], 0
    mov qword ptr [rip+xt_tracer_config], 0
    push rdi
    sub rsp, 8
    call execution_trace_reset
    add rsp, 8
    pop rdi
    test rdi, rdi
    jz .xtp_ok
    cmp qword ptr [rdi], 110
    je .xtp_ok
    cmp qword ptr [rdi], 123
    jne .xtp_invalid
    mov r13, [rdi+24]
    lea r12, [rdi+32]
    xor r15d, r15d
.xtp_field:
    cmp r12, r13
    jae .xtp_ok
    mov r14, [r12+24]
    xor ebx, ebx
.xtp_find:
    mov rdi, r12
    lea rax, [rip+xt_option_names]
    movsxd rsi, dword ptr [rax+rbx*4]
    add rsi, rax
    call json_streq
    test eax, eax
    jnz .xtp_found
    inc ebx
    cmp ebx, 12
    jb .xtp_find
    jmp .xtp_next
.xtp_found:
    bt r15, rbx
    jc .xtp_invalid
    bts r15, rbx
    cmp qword ptr [r14], 110
    je .xtp_next
    cmp ebx, 4
    jae .xtp_other
    cmp qword ptr [r14], 102
    je .xtp_next
    cmp qword ptr [r14], 116
    jne .xtp_invalid
    bts [rip+xt_flags], rbx
    jmp .xtp_next
.xtp_other:
    cmp ebx, 5
    je .xtp_named
    cmp ebx, 11
    je .xtp_named_config
    cmp ebx, 8
    je .xtp_state_overrides
    cmp ebx, 9
    je .xtp_block_overrides
    cmp ebx, 6
    je .xtp_timeout
    cmp ebx, 4
    jne .xtp_unavailable
    cmp qword ptr [r14], 35
    jne .xtp_invalid
    mov rsi, [r14+8]
    mov rcx, [r14+16]
    xor r8d, r8d
    cmp byte ptr [rsi], '-'
    jne .xtp_limit_start
    inc r8d
    inc rsi
    dec rcx
.xtp_limit_start:
    xor eax, eax
.xtp_limit_digit:
    test rcx, rcx
    jz .xtp_limit_done
    movzx r9d, byte ptr [rsi]
    sub r9d, 48
    cmp r9d, 9
    ja .xtp_invalid
    mov edx, 10
    mul rdx
    test rdx, rdx
    jnz .xtp_invalid
    add rax, r9
    jc .xtp_invalid
    mov rdx, 0x7fffffffffffffff
    add rdx, r8
    cmp rax, rdx
    ja .xtp_invalid
    inc rsi
    dec rcx
    jmp .xtp_limit_digit
.xtp_limit_done:
    test r8, r8
    jnz .xtp_next
    test rax, rax
    jz .xtp_next
    cmp rax, 100000
    ja .xtp_next
    mov [rip+xt_json_limit], rax
    jmp .xtp_next
.xtp_timeout:
    mov rdi, r14
    call execution_trace_timeout
    test eax, eax
    jnz .xtp_return
    jmp .xtp_next
.xtp_state_overrides:
    mov rdi, r14
    call execution_overrides_parse
    test eax, eax
    jnz .xtp_return
    jmp .xtp_next
.xtp_block_overrides:
    mov rdi, r14
    call execution_block_parse
    test eax, eax
    jnz .xtp_return
    jmp .xtp_next
.xtp_named:
    mov rdi, r14
    lea rsi, [rip+xt_calltracer]
    call json_streq
    test eax, eax
    jnz .xtp_call_mode
    mov rdi, r14
    lea rsi, [rip+xt_nooptracer]
    call json_streq
    test eax, eax
    jnz .xtp_noop_mode
    mov rdi, r14
    lea rsi, [rip+xt_fourtracer]
    call json_streq
    test eax, eax
    jnz .xtp_four_mode
    mov rdi, r14
    lea rsi, [rip+xt_flattracer]
    call json_streq
    test eax, eax
    jz .xtp_unavailable
    mov qword ptr [rip+xt_tracer_mode], 4
    jmp .xtp_next
.xtp_call_mode:
    mov qword ptr [rip+xt_tracer_mode], 1
    jmp .xtp_next
.xtp_noop_mode:
    mov qword ptr [rip+xt_tracer_mode], 2
    jmp .xtp_next
.xtp_four_mode:
    mov qword ptr [rip+xt_tracer_mode], 3
    jmp .xtp_next
.xtp_named_config:
    mov [rip+xt_tracer_config], r14
.xtp_next:
    mov r12, [r14+24]
    jmp .xtp_field
.xtp_ok:
    mov rax, [rip+xt_tracer_mode]
    test rax, rax
    jz .xtp_default
    cmp rax, 4
    je .xtp_flat_config
    cmp rax, 1
    jne .xtp_default
    mov rdi, [rip+xt_tracer_config]
    call execution_calltrace_parse
    jmp .xtp_return
.xtp_flat_config:
    mov rdi, [rip+xt_tracer_config]
    call execution_flattrace_parse
    jmp .xtp_return
.xtp_default:
    xor eax, eax
    jmp .xtp_return
.xtp_invalid:
    mov eax, -32602
    jmp .xtp_return
.xtp_unavailable:
    mov eax, -32000
    jmp .xtp_return
.xtp_resource:
    mov eax, -32005
.xtp_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

execution_trace_call:
    lea rsi, [rip+execution_simulate]
# Replay supplies a real persistent transaction transition, with the same
# execution ctx/result ABI. Formatting and trace bounds are shared verbatim.
execution_trace_call_with:
    push rdi
    push rsi
    sub rsp, 8
    call execution_trace_context
    call execution_trace_check
    add rsp, 8
    pop rsi
    pop rdi
    test eax, eax
    jnz .xtc_budget_return
    mov rax, [rip+xt_tracer_mode]
    cmp eax, 1
    je execution_calltrace_call_with
    cmp eax, 4
    je execution_calltrace_call_with
    test eax, eax
    jnz execution_nativetrace_call_with
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 56
    mov r12, rdi
    mov [rsp+40], rsi
    xor eax, eax
    lea rdi, [rip+xt_frames]
    mov ecx, 2050
    rep stosq
    mov [rip+xt_count], rax
    mov [rip+xt_head], rax
    mov [rip+xt_tail], rax
    mov [rip+xt_used], rax
    mov [rip+xt_storage_count], rax
    mov [rip+xt_host_error], rax
    mov [rip+xt_result_size], rax
    xor edi, edi
    mov esi, 16777216
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
    cmp rax, -4095
    jae .xtc_limit_no_map
    mov [rip+xt_arena], rax
    lea rax, [rip+.xt_capture]
    mov [rip+evm_trace_callback], rax
    mov [rip+evm_trace_user], r12
    mov rdi, r12
    mov rsi, [r12+16]
    call qword ptr [rsp+40]
    mov qword ptr [rip+evm_trace_callback], 0
    mov qword ptr [rip+evm_trace_user], 0
    mov r15, rax
    call execution_trace_check
    test eax, eax
    jnz .xtc_limit
    mov rax, r15
    cmp qword ptr [rip+xt_host_error], 0
    jne .xtc_unavailable
    cmp eax, 64
    jae .xtc_fatal
    cmp eax, 15
    je .xtc_precheck
    cmp qword ptr [rip+xt_count], 0
    jne .xtc_json
    cmp eax, 2
    je .xtc_precheck
.xtc_json:
    lea rdi, [rip+xt_result_start]
    call j_text
    mov rdi, [r12+520]
    call .xt_number
    lea rdi, [rip+xt_failed]
    call j_text
    lea rdi, [rip+xt_false]
    test r15, r15
    jz .xtc_failed_value
    lea rdi, [rip+xt_true]
.xtc_failed_value:
    call j_text
    lea rdi, [rip+xt_return_value]
    call j_text
    mov rdi, [r12+536]
    mov rsi, [r12+544]
    call j_data
    lea rdi, [rip+xt_structlogs]
    call j_text
    mov r13, [rip+xt_head]
    xor ebx, ebx
    call j_finish
    mov [rsp+32], rax
.xtc_record:
    test r13, r13
    jz .xtc_end
    test rbx, rbx
    jz .xtc_record_start
    mov edi, ','
    call j_char
.xtc_record_start:
    inc rbx
    mov rdi, r13
    call .xt_record_json
    call j_finish
    test rax, rax
    js .xtc_limit
.xtc_next_record:
    mov r13, [r13]
    jmp .xtc_record
.xtc_end:
    lea rdi, [rip+xt_end]
    call j_text
    xor ebx, ebx
    jmp .xtc_release
.xtc_fatal:
    mov [rip+execution_error_status], r15
    cmp r15, 67
    jb .xtc_unavailable
    cmp r15, 69
    jbe .xtc_limit
.xtc_unavailable:
    mov ebx, -32000
    jmp .xtc_release
.xtc_precheck:
    mov [rip+execution_error_status], r15
    mov ebx, -32004
    jmp .xtc_release
.xtc_limit:
    mov ebx, -32005
.xtc_release:
    mov rdi, [rip+xt_arena]
    mov esi, 16777216
    mov eax, 11
    syscall
    mov qword ptr [rip+xt_arena], 0
    mov eax, ebx
    jmp .xtc_return
.xtc_limit_no_map:
    mov eax, -32005
.xtc_return:
    add rsp, 56
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# Serialize exactly one compact legacy log. Also used while capturing to
# enforce Bor's byte-based configured collection limit without halting the EVM.
.xt_record_json:
    push r13
    push r14
    sub rsp, 40
    mov r13, rdi
    lea rdi, [rip+xt_pc]
    call j_text
    mov rdi, [r13+8]
    call .xt_number
    lea rdi, [rip+xt_op]
    call j_text
    mov rdi, [r13+16]
    call .xt_opcode
    lea rdi, [rip+xt_gas]
    call j_text
    mov rdi, [r13+24]
    call .xt_number
    lea rdi, [rip+xt_cost]
    call j_text
    mov rdi, [r13+32]
    call .xt_number
    lea rdi, [rip+xt_depth]
    call j_text
    mov rdi, [r13+40]
    inc rdi
    call .xt_number
    cmp qword ptr [r13+48], 0
    je .xtr_refund
    lea rdi, [rip+xt_error]
    call j_text
    mov rdi, [r13+48]
    mov rsi, [r13+16]
    mov rdx, [r13+72]
    call execution_trace_error
    mov edi, 34
    call j_char
.xtr_refund:
    cmp qword ptr [r13+56], 0
    je .xtr_stack
    lea rdi, [rip+xt_refund]
    call j_text
    mov rdi, [r13+56]
    call .xt_number
.xtr_stack:
    test qword ptr [rip+xt_flags], 1
    jnz .xtr_memory
    lea rdi, [rip+xt_stack]
    call j_text
    xor r14d, r14d
.xtr_stack_word:
    cmp r14, [r13+72]
    jae .xtr_stack_end
    test r14, r14
    jz .xtr_stack_value
    mov edi, ','
    call j_char
.xtr_stack_value:
    mov rdi, r14
    shl rdi, 5
    add rdi, [r13+64]
    mov rsi, rsp
    call le256_to_be
    mov rdi, rsp
    mov esi, 32
    call j_quantity
    inc r14
    jmp .xtr_stack_word
.xtr_stack_end:
    mov edi, ']'
    call j_char
.xtr_memory:
    cmp qword ptr [r13+88], 0
    je .xtr_storage
    lea rdi, [rip+xt_memory]
    call j_text
    xor r14d, r14d
.xtr_memory_word:
    cmp r14, [r13+88]
    jae .xtr_memory_end
    test r14, r14
    jz .xtr_memory_value
    mov edi, ','
    call j_char
.xtr_memory_value:
    mov rdi, [r13+80]
    add rdi, r14
    mov esi, 32
    call .xt_hex
    add r14, 32
    jmp .xtr_memory_word
.xtr_memory_end:
    mov edi, ']'
    call j_char
.xtr_storage:
    cmp qword ptr [r13+104], 0
    je .xtr_return_data
    lea rdi, [rip+xt_storage]
    call j_text
    xor r14d, r14d
.xtr_storage_word:
    cmp r14, [r13+104]
    jae .xtr_storage_end
    test r14, r14
    jz .xtr_storage_key
    mov edi, ','
    call j_char
.xtr_storage_key:
    mov rdi, r14
    shl rdi, 6
    add rdi, [r13+96]
    mov esi, 32
    call .xt_hex
    mov edi, ':'
    call j_char
    mov rdi, r14
    shl rdi, 6
    add rdi, [r13+96]
    add rdi, 32
    mov esi, 32
    call .xt_hex
    inc r14
    jmp .xtr_storage_word
.xtr_storage_end:
    mov edi, '}'
    call j_char
.xtr_return_data:
    cmp qword ptr [r13+120], 0
    je .xtr_record_end
    lea rdi, [rip+xt_return_data]
    call j_text
    mov rdi, [r13+112]
    mov rsi, [r13+120]
    call j_data
.xtr_record_end:
    mov edi, '}'
    call j_char
    add rsp, 40
    pop r14
    pop r13
    ret
.xtc_budget_return:
    mov eax, -32005
    ret

.xt_alloc:
    add rdi, 15
    and rdi, -16
    mov rax, [rip+xt_used]
    add rdi, rax
    jc .xt_alloc_bad
    cmp rdi, 16777216
    ja .xt_alloc_bad
    mov [rip+xt_used], rdi
    mov rcx, rdi
    sub rcx, rax
    add rax, [rip+xt_arena]
    mov rdx, rax
    mov rdi, rax
    xor eax, eax
    rep stosb
    mov rax, rdx
    ret
.xt_alloc_bad:
    xor eax, eax
    ret

.xt_capture:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 72
    mov r12, rdi
    call execution_trace_check
    test eax, eax
    jnz .xt_capture_fail
    mov rbx, [r12+72]
    cmp rbx, 1024
    ja .xt_capture_fail
    cmp qword ptr [r12+80], 0
    jne .xt_capture_ok
    mov rax, [rip+xt_result_size]
    cmp rax, [rip+xt_json_limit]
    ja .xt_capture_ok
    cmp qword ptr [rip+xt_count], 16384
    jae .xt_capture_fail
    mov edi, 128
    call .xt_alloc
    test rax, rax
    jz .xt_capture_fail
    mov r13, rax
    mov rax, [rip+xt_tail]
    test rax, rax
    jz .xt_capture_first
    mov [rax], r13
    jmp .xt_capture_linked
.xt_capture_first:
    mov [rip+xt_head], r13
.xt_capture_linked:
    mov [rip+xt_tail], r13
    inc qword ptr [rip+xt_count]
    lea rax, [rip+xt_frames]
    mov [rax+rbx*8], r13
    mov rax, [r12+8]
    mov [r13+8], rax
    mov rax, [r12+16]
    mov [r13+16], rax
    mov rax, [r12+24]
    mov [r13+24], rax
    mov rax, [r12+32]
    mov [r13+32], rax
    mov [r13+40], rbx
    mov rax, [r12+88]
    # INVALID/undefined opcodes execute after Bor's normal OnOpcode(nil).
    # The core's early classification is observable only as overall failure.
    cmp eax, 3
    je .xt_capture_no_fault
    cmp eax, 4
    jne .xt_capture_status
.xt_capture_no_fault:
    xor eax, eax
.xt_capture_status:
    mov [r13+48], rax
    mov rax, [r12+48]
    mov [r13+72], rax
    mov r14, [r12]
    # Refund is transaction-global in Bor traces, including a caller's prior
    # refunds while a child frame is active. ctx.refund is frame-local.
    lea rdx, [rip+xt_refund_bases]
    cmp qword ptr [r12+8], 0
    jne .xt_capture_refund
    xor eax, eax
    test rbx, rbx
    jnz .xt_capture_parent_refund
    mov rax, [r12+96]
    mov rax, [rax+864]
    jmp .xt_capture_refund_base
.xt_capture_parent_refund:
    lea rcx, [rip+xt_frames]
    mov rcx, [rcx+rbx*8-8]
    test rcx, rcx
    jz .xt_capture_refund_base
    mov rax, [rcx+56]
.xt_capture_refund_base:
    mov [rdx+rbx*8], rax
.xt_capture_refund:
    mov rax, [r14+32]
    add rax, [rdx+rbx*8]
    mov [r13+56], rax
    test qword ptr [rip+xt_flags], 1
    jnz .xt_capture_memory
    mov rbx, [r12+48]
    mov [r13+72], rbx
    shl rbx, 5
    mov rdi, rbx
    call .xt_alloc
    test rax, rax
    jz .xt_capture_fail
    mov [r13+64], rax
    mov rdi, rax
    mov rsi, [r12+40]
    mov rcx, rbx
    rep movsb
.xt_capture_memory:
    test qword ptr [rip+xt_flags], 2
    jz .xt_capture_return_data
    mov rbx, [r12+64]
    test rbx, rbx
    jz .xt_capture_return_data
    mov rdi, rbx
    call .xt_alloc
    test rax, rax
    jz .xt_capture_fail
    mov [r13+80], rax
    mov [r13+88], rbx
    mov rdi, rax
    mov rsi, [r12+56]
    mov rcx, rbx
    rep movsb
.xt_capture_return_data:
    test qword ptr [rip+xt_flags], 8
    jz .xt_capture_storage
    mov rbx, [r12+112]
    test rbx, rbx
    jz .xt_capture_storage
    mov rdi, rbx
    call .xt_alloc
    test rax, rax
    jz .xt_capture_fail
    mov [r13+112], rax
    mov [r13+120], rbx
    mov rdi, rax
    mov rsi, [r12+104]
    mov rcx, rbx
    rep movsb
.xt_capture_storage:
    test qword ptr [rip+xt_flags], 4
    jnz .xt_capture_recorded
    mov rax, [r12+16]
    cmp eax, 0x54
    je .xt_storage_load
    cmp eax, 0x55
    jne .xt_capture_recorded
    cmp qword ptr [r12+48], 2
    jb .xt_capture_recorded
    jmp .xt_storage_key
.xt_storage_load:
    cmp qword ptr [r12+48], 1
    jb .xt_capture_recorded
.xt_storage_key:
    mov rdi, [r12+48]
    dec rdi
    shl rdi, 5
    add rdi, [r12+40]
    mov rsi, rsp
    call le256_to_be
    xor ebx, ebx
    lea r15, [rip+xt_storage_records]
.xt_storage_find:
    cmp rbx, [rip+xt_storage_count]
    jae .xt_storage_new
    lea rdi, [r14+104]
    mov rsi, r15
    mov edx, 20
    call bytes_equal
    test eax, eax
    jz .xt_storage_find_next
    mov rdi, rsp
    lea rsi, [r15+24]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jnz .xt_storage_found
.xt_storage_find_next:
    inc rbx
    add r15, 96
    jmp .xt_storage_find
.xt_storage_new:
    cmp rbx, 512
    jae .xt_capture_fail
    mov rdi, r15
    lea rsi, [r14+104]
    mov ecx, 20
    rep movsb
    lea rdi, [r15+24]
    mov rsi, rsp
    mov ecx, 4
    rep movsq
    inc qword ptr [rip+xt_storage_count]
.xt_storage_found:
    cmp qword ptr [r12+16], 0x54
    je .xt_storage_read
    mov rdi, [r12+48]
    sub rdi, 2
    shl rdi, 5
    add rdi, [r12+40]
    lea rsi, [r15+56]
    call le256_to_be
    jmp .xt_storage_snapshot
.xt_storage_read:
    mov rdi, [r14+160]
    lea rsi, [r14+104]
    mov rdx, rsp
    lea rcx, [r15+56]
    lea r8, [rsp+32]
    call evm_host_get_storage
    test rax, rax
    jz .xt_storage_snapshot
    mov [rip+xt_host_error], rax
    jmp .xt_capture_fail
.xt_storage_snapshot:
    xor ebx, ebx
    xor ebp, ebp
    lea r15, [rip+xt_storage_records]
.xt_storage_count_address:
    cmp rbx, [rip+xt_storage_count]
    jae .xt_storage_allocate
    lea rdi, [r14+104]
    mov rsi, r15
    mov edx, 20
    call bytes_equal
    add rbp, rax
    inc rbx
    add r15, 96
    jmp .xt_storage_count_address
.xt_storage_allocate:
    mov [r13+104], rbp
    mov rdi, rbp
    shl rdi, 6
    call .xt_alloc
    test rax, rax
    jz .xt_capture_fail
    mov [r13+96], rax
    mov rbp, rax
    xor ebx, ebx
    lea r15, [rip+xt_storage_records]
.xt_storage_copy:
    cmp rbx, [rip+xt_storage_count]
    jae .xt_capture_recorded
    lea rdi, [r14+104]
    mov rsi, r15
    mov edx, 20
    call bytes_equal
    test eax, eax
    jz .xt_storage_copy_next
    lea rsi, [r15+24]
    mov rdi, rbp
    mov ecx, 8
    rep movsq
    add rbp, 64
.xt_storage_copy_next:
    inc rbx
    add r15, 96
    jmp .xt_storage_copy
.xt_capture_recorded:
    mov rdi, rsp
    call j_state_save
    mov rdi, [rip+xt_arena]
    add rdi, [rip+xt_used]
    mov esi, 16777216
    sub rsi, [rip+xt_used]
    call j_init
    mov rdi, r13
    call .xt_record_json
    call j_finish
    mov rbx, rax
    mov rdi, rsp
    call j_state_restore
    test rbx, rbx
    js .xt_capture_fail
    add [rip+xt_result_size], rbx
.xt_capture_ok:
    xor eax, eax
    jmp .xt_capture_return
.xt_capture_fail:
    mov eax, 1
.xt_capture_return:
    add rsp, 72
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# JSON decimal and unprefixed DATA helpers; no dynamic allocation.
.xt_number:
execution_trace_number:
    sub rsp, 40
    mov byte ptr [rsp+39], 0
    lea rsi, [rsp+39]
    mov rax, rdi
    mov ecx, 10
.xt_number_digit:
    xor edx, edx
    div rcx
    add dl, 48
    dec rsi
    mov [rsi], dl
    test rax, rax
    jnz .xt_number_digit
    mov rdi, rsi
    call j_text
    add rsp, 40
    ret
.xt_hex:
    push rbx
    push r12
    push r13
    mov r12, rdi
    mov r13, rsi
    mov edi, 34
    call j_char
.xt_hex_byte:
    test r13, r13
    jz .xt_hex_end
    movzx ebx, byte ptr [r12]
    mov edi, ebx
    shr edi, 4
    lea rax, [rip+xt_hex_digits]
    movzx edi, byte ptr [rax+rdi]
    call j_char
    and ebx, 15
    lea rax, [rip+xt_hex_digits]
    movzx edi, byte ptr [rax+rbx]
    call j_char
    inc r12
    dec r13
    jmp .xt_hex_byte
.xt_hex_end:
    mov edi, 34
    call j_char
    pop r13
    pop r12
    pop rbx
    ret
.xt_opcode:
execution_opcode_name:
    push rbx
    mov rbx, rdi
    cmp edi, 0x60
    jb .xto_lookup
    cmp edi, 0x7f
    jbe .xto_push
    cmp edi, 0x8f
    jbe .xto_dup
    cmp edi, 0x9f
    jbe .xto_swap
    cmp edi, 0xa4
    jbe .xto_log
.xto_lookup:
    lea rax, [rip+xt_op_table]
.xto_next:
    mov ecx, [rax]
    cmp ecx, ebx
    je .xto_found
    cmp ecx, -1
    je .xto_unknown
    add rax, 8
    jmp .xto_next
.xto_found:
    movsxd rdi, dword ptr [rax+4]
    add rdi, rax
    call j_text
    jmp .xto_end
.xto_push:
    lea rdi, [rip+xt_push]
    sub ebx, 0x5f
    jmp .xto_index
.xto_dup:
    lea rdi, [rip+xt_dup]
    sub ebx, 0x7f
    jmp .xto_index
.xto_swap:
    lea rdi, [rip+xt_swap]
    sub ebx, 0x8f
    jmp .xto_index
.xto_log:
    lea rdi, [rip+xt_log]
    sub ebx, 0xa0
.xto_index:
    call j_text
    mov rdi, rbx
    call .xt_number
    jmp .xto_end
.xto_unknown:
    lea rdi, [rip+xt_unknown]
    call j_text
    cmp ebx, 16
    jb .xto_unknown_low
    mov edi, ebx
    shr edi, 4
    lea rax, [rip+xt_hex_digits]
    movzx edi, byte ptr [rax+rdi]
    call j_char
.xto_unknown_low:
    and ebx, 15
    lea rax, [rip+xt_hex_digits]
    movzx edi, byte ptr [rax+rbx]
    call j_char
    lea rdi, [rip+xt_unknown_end]
    call j_text
.xto_end:
    pop rbx
    ret

# status,opcode,pre-op stack count -> raw JSON-safe Bor error string.
# Unlike generic RPC errors, traces retain exact failing opcode/stack context.
execution_trace_error:
    push rbx
    push r12
    push r13
    mov rbx, rdi
    mov r12, rsi
    mov r13, rdx
    cmp edi, 3
    je .xte_opcode
    cmp edi, 4
    je .xte_opcode
    cmp edi, 5
    je .xte_overflow
    cmp edi, 6
    je .xte_underflow
    lea rdi, [rip+xte_balance]
    cmp ebx, 15
    je .xte_text
    lea rdi, [rip+xte_prefix]
    cmp ebx, 13
    je .xte_text
    lea rdi, [rip+xte_nonce]
    cmp ebx, 16
    je .xte_text
    mov rdi, rbx
    call execution_status_text
    mov rdi, rax
.xte_text:
    call j_text
    jmp .xte_return
.xte_opcode:
    lea rdi, [rip+xte_invalid]
    call j_text
    mov rdi, r12
    call execution_opcode_name
    jmp .xte_return
.xte_underflow:
    lea rdi, [rip+xte_under]
    call j_text
    mov rdi, r13
    call .xt_number
    lea rdi, [rip+xte_under_sep]
    call j_text
    lea rax, [rip+xte_min_stack]
    and r12d, 255
    movzx edi, byte ptr [rax+r12]
    call .xt_number
    mov edi, ')'
    call j_char
    jmp .xte_return
.xte_overflow:
    lea rdi, [rip+xte_over]
    call j_text
    mov rdi, r13
    call .xt_number
    lea rdi, [rip+xte_over_limit]
    call j_text
.xte_return:
    pop r13
    pop r12
    pop rbx
    ret

.section .rodata
xte_invalid: .asciz "invalid opcode: "
xte_under: .asciz "stack underflow ("
xte_under_sep: .asciz " <=> "
xte_over: .asciz "stack limit reached "
xte_over_limit: .asciz " (1023)"
xte_balance: .asciz "insufficient balance for transfer"
xte_prefix: .asciz "invalid code: must not begin with 0xef"
xte_nonce: .asciz "nonce uint64 overflow"
xte_min_stack:
    .byte 0,2,2,2,2,2,2,2,3,3,2,2,0,0,0,0
    .byte 2,2,2,2,2,1,2,2,2,1,2,2,2,2,1,0
    .byte 2,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
    .byte 0,1,0,0,0,1,0,3,0,3,0,1,4,0,3,1
    .byte 1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
    .byte 1,1,2,2,1,2,1,2,0,0,0,0,1,2,3,0
    .zero 32
    .byte 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16
    .byte 2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17
    .byte 2,3,4,5,6,0,0,0,0,0,0,0,0,0,0,0
    .zero 64
    .byte 3,7,7,2,6,4,0,0,0,0,6,0,0,2,0,1
xt_option_names:
    .long xt_disable_stack-xt_option_names,xt_enable_memory-xt_option_names,xt_disable_storage-xt_option_names,xt_enable_return-xt_option_names
    .long xt_limit_name-xt_option_names,xt_tracer_name-xt_option_names,xt_timeout_name-xt_option_names,xt_reexec_name-xt_option_names
    .long xt_state_overrides-xt_option_names,xt_block_overrides-xt_option_names,xt_tx_index-xt_option_names
    .long xt_tracer_config_name-xt_option_names
xt_disable_stack: .asciz "disableStack"
xt_enable_memory: .asciz "enableMemory"
xt_disable_storage: .asciz "disableStorage"
xt_enable_return: .asciz "enableReturnData"
xt_limit_name: .asciz "limit"
xt_tracer_name: .asciz "tracer"
xt_timeout_name: .asciz "timeout"
xt_reexec_name: .asciz "reexec"
xt_state_overrides: .asciz "stateOverrides"
xt_block_overrides: .asciz "blockOverrides"
xt_tx_index: .asciz "txIndex"
xt_tracer_config_name: .asciz "tracerConfig"
xt_calltracer: .asciz "callTracer"
xt_nooptracer: .asciz "noopTracer"
xt_fourtracer: .asciz "4byteTracer"
xt_flattracer: .asciz "flatCallTracer"
xt_result_start: .asciz "{\"gas\":"
xt_failed: .asciz ",\"failed\":"
xt_true: .asciz "true"
xt_false: .asciz "false"
xt_return_value: .asciz ",\"returnValue\":"
xt_structlogs: .asciz ",\"structLogs\":["
xt_pc: .asciz "{\"pc\":"
xt_op: .asciz ",\"op\":\""
xt_gas: .asciz "\",\"gas\":"
xt_cost: .asciz ",\"gasCost\":"
xt_depth: .asciz ",\"depth\":"
xt_error: .asciz ",\"error\":\""
xt_refund: .asciz ",\"refund\":"
xt_stack: .asciz ",\"stack\":["
xt_memory: .asciz ",\"memory\":["
xt_storage: .asciz ",\"storage\":{"
xt_return_data: .asciz ",\"returnData\":"
xt_end: .asciz "]}"
xt_hex_digits: .ascii "0123456789abcdef"
xt_push: .asciz "PUSH"
xt_dup: .asciz "DUP"
xt_swap: .asciz "SWAP"
xt_log: .asciz "LOG"
xt_unknown: .asciz "opcode 0x"
xt_unknown_end: .asciz " not defined"
.macro xt_entry byte,name
1: .long \byte,xt_name_\name-1b
.endm
xt_op_table:
    xt_entry 0x00,STOP
    xt_entry 0x01,ADD
    xt_entry 0x02,MUL
    xt_entry 0x03,SUB
    xt_entry 0x04,DIV
    xt_entry 0x05,SDIV
    xt_entry 0x06,MOD
    xt_entry 0x07,SMOD
    xt_entry 0x08,ADDMOD
    xt_entry 0x09,MULMOD
    xt_entry 0x0a,EXP
    xt_entry 0x0b,SIGNEXTEND
    xt_entry 0x10,LT
    xt_entry 0x11,GT
    xt_entry 0x12,SLT
    xt_entry 0x13,SGT
    xt_entry 0x14,EQ
    xt_entry 0x15,ISZERO
    xt_entry 0x16,AND
    xt_entry 0x17,OR
    xt_entry 0x18,XOR
    xt_entry 0x19,NOT
    xt_entry 0x1a,BYTE
    xt_entry 0x1b,SHL
    xt_entry 0x1c,SHR
    xt_entry 0x1d,SAR
    xt_entry 0x1e,CLZ
    xt_entry 0x20,KECCAK256
    xt_entry 0x30,ADDRESS
    xt_entry 0x31,BALANCE
    xt_entry 0x32,ORIGIN
    xt_entry 0x33,CALLER
    xt_entry 0x34,CALLVALUE
    xt_entry 0x35,CALLDATALOAD
    xt_entry 0x36,CALLDATASIZE
    xt_entry 0x37,CALLDATACOPY
    xt_entry 0x38,CODESIZE
    xt_entry 0x39,CODECOPY
    xt_entry 0x3a,GASPRICE
    xt_entry 0x3b,EXTCODESIZE
    xt_entry 0x3c,EXTCODECOPY
    xt_entry 0x3d,RETURNDATASIZE
    xt_entry 0x3e,RETURNDATACOPY
    xt_entry 0x3f,EXTCODEHASH
    xt_entry 0x40,BLOCKHASH
    xt_entry 0x41,COINBASE
    xt_entry 0x42,TIMESTAMP
    xt_entry 0x43,NUMBER
    xt_entry 0x44,DIFFICULTY
    xt_entry 0x45,GASLIMIT
    xt_entry 0x46,CHAINID
    xt_entry 0x47,SELFBALANCE
    xt_entry 0x48,BASEFEE
    xt_entry 0x49,BLOBHASH
    xt_entry 0x4a,BLOBBASEFEE
    xt_entry 0x50,POP
    xt_entry 0x51,MLOAD
    xt_entry 0x52,MSTORE
    xt_entry 0x53,MSTORE8
    xt_entry 0x54,SLOAD
    xt_entry 0x55,SSTORE
    xt_entry 0x56,JUMP
    xt_entry 0x57,JUMPI
    xt_entry 0x58,PC
    xt_entry 0x59,MSIZE
    xt_entry 0x5a,GAS
    xt_entry 0x5b,JUMPDEST
    xt_entry 0x5c,TLOAD
    xt_entry 0x5d,TSTORE
    xt_entry 0x5e,MCOPY
    xt_entry 0x5f,PUSH0
    xt_entry 0xf0,CREATE
    xt_entry 0xf1,CALL
    xt_entry 0xf2,CALLCODE
    xt_entry 0xf3,RETURN
    xt_entry 0xf4,DELEGATECALL
    xt_entry 0xf5,CREATE2
    xt_entry 0xfa,STATICCALL
    xt_entry 0xfd,REVERT
    xt_entry 0xfe,INVALID
    xt_entry 0xff,SELFDESTRUCT
    .long -1,0
.irp name,STOP,ADD,MUL,SUB,DIV,SDIV,MOD,SMOD,ADDMOD,MULMOD,EXP,SIGNEXTEND,LT,GT,SLT,SGT,EQ,ISZERO,AND,OR,XOR,NOT,BYTE,SHL,SHR,SAR,CLZ,KECCAK256,ADDRESS,BALANCE,ORIGIN,CALLER,CALLVALUE,CALLDATALOAD,CALLDATASIZE,CALLDATACOPY,CODESIZE,CODECOPY,GASPRICE,EXTCODESIZE,EXTCODECOPY,RETURNDATASIZE,RETURNDATACOPY,EXTCODEHASH,BLOCKHASH,COINBASE,TIMESTAMP,NUMBER,DIFFICULTY,GASLIMIT,CHAINID,SELFBALANCE,BASEFEE,BLOBHASH,BLOBBASEFEE,POP,MLOAD,MSTORE,MSTORE8,SLOAD,SSTORE,JUMP,JUMPI,PC,MSIZE,GAS,JUMPDEST,TLOAD,TSTORE,MCOPY,PUSH0,CREATE,CALL,CALLCODE,RETURN,DELEGATECALL,CREATE2,STATICCALL,REVERT,INVALID,SELFDESTRUCT
xt_name_\name: .asciz "\name"
.endr
.section .bss
.balign 16
xt_flags: .quad 0
xt_json_limit: .quad 0
execution_trace_mode:
xt_tracer_mode: .quad 0
execution_trace_config:
xt_tracer_config: .quad 0
xt_arena: .quad 0
xt_used: .quad 0
xt_count: .quad 0
xt_head: .quad 0
xt_tail: .quad 0
xt_host_error: .quad 0
xt_result_size: .quad 0
xt_storage_count: .quad 0
xt_frames: .skip 1025*8
xt_refund_bases: .skip 1025*8
xt_storage_records: .skip 512*96
.section .note.GNU-stack,"",@progbits
