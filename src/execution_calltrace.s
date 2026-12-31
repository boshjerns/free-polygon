.intel_syntax noprefix
.section .text
.global execution_calltrace_parse, execution_calltrace_call, execution_calltrace_flags
.global execution_calltrace_call_with

# callTracer records256: sibling0,firstChild8,lastChild16,parent24,children32,
# logs40/48,kind56,depth72,gas80,gasUsed88,status96,from104,to128,
# executingAddress152,value176,input208/216,output224/232.
execution_calltrace_parse:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov qword ptr [rip+execution_calltrace_flags], 0
    test rdi, rdi
    jz .xcc_ok
    cmp qword ptr [rdi], 110
    je .xcc_ok
    cmp qword ptr [rdi], 123
    jne .xcc_invalid
    mov r13, [rdi+24]
    lea r12, [rdi+32]
    xor r15d, r15d
.xcc_field:
    cmp r12, r13
    jae .xcc_ok
    mov r14, [r12+24]
    mov rdi, r12
    lea rsi, [rip+xcc_only_top]
    call json_streq
    xor ebx, ebx
    test eax, eax
    jnz .xcc_found
    mov rdi, r12
    lea rsi, [rip+xcc_with_log]
    call json_streq
    mov ebx, 1
    test eax, eax
    jz .xcc_next
.xcc_found:
    bt r15, rbx
    jc .xcc_invalid
    bts r15, rbx
    cmp qword ptr [r14], 110
    je .xcc_next
    cmp qword ptr [r14], 102
    je .xcc_next
    cmp qword ptr [r14], 116
    jne .xcc_invalid
    bts [rip+execution_calltrace_flags], rbx
.xcc_next:
    mov r12, [r14+24]
    jmp .xcc_field
.xcc_ok:
    xor eax, eax
    jmp .xcc_return
.xcc_invalid:
    mov eax, -32602
.xcc_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

execution_calltrace_call:
    lea rsi, [rip+execution_simulate]
execution_calltrace_call_with:
    push rbx
    push r12
    push r13
    mov r12, rdi
    mov r13, rsi
    mov [rip+xcr_context], rdi
    lea rdi, [rip+xcr_frames]
    xor eax, eax
    mov ecx, 1026
    rep stosq
    mov [rip+xcr_head], rax
    mov [rip+xcr_used], rax
    mov [rip+xcr_count], rax
    mov [rip+xcr_host_error], rax
    mov [rip+xcr_depth], rax
    xor edi, edi
    mov esi, 16777216
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
    cmp rax, -4095
    jae .xcr_limit_no_map
    mov [rip+xcr_arena], rax
    lea rax, [rip+.xcr_call]
    mov [rip+evm_call_trace_callback], rax
    lea rax, [rip+.xcr_opcode]
    mov [rip+evm_trace_callback], rax
    mov [rip+evm_trace_user], r12
    lea rax, [rip+.xcr_bor]
    mov [rip+evm_bor_trace_callback], rax
    mov rdi, r12
    mov rsi, [r12+16]
    call r13
    mov qword ptr [rip+evm_call_trace_callback], 0
    mov qword ptr [rip+evm_trace_callback], 0
    mov qword ptr [rip+evm_trace_user], 0
    mov qword ptr [rip+evm_bor_trace_callback], 0
    mov [rip+execution_error_status], rax
    mov ebx, eax
    call execution_trace_check
    test eax, eax
    jnz .xcr_limit
    mov eax, ebx
    cmp qword ptr [rip+xcr_host_error], 0
    jne .xcr_unavailable
    cmp eax, 64
    jae .xcr_fatal
    cmp qword ptr [rip+xcr_head], 0
    je .xcr_precheck
    mov r13, [rip+xcr_head]
    mov rax, [r12+16]
    mov [r13+80], rax
    mov rax, [r12+520]
    mov [r13+88], rax
    mov rdi, r13
    xor esi, esi
    cmp qword ptr [rip+execution_trace_mode], 4
    je .xcr_flat_json
    call execution_calltrace_json
    jmp .xcr_json_done
.xcr_flat_json:
    call execution_flattrace_json
.xcr_json_done:
    call j_finish
    test rax, rax
    js .xcr_limit
    xor ebx, ebx
    jmp .xcr_release
.xcr_fatal:
    cmp eax, 67
    jb .xcr_unavailable
    cmp eax, 69
    jbe .xcr_limit
.xcr_unavailable:
    mov ebx, -32000
    jmp .xcr_release
.xcr_precheck:
    mov ebx, -32004
    jmp .xcr_release
.xcr_limit:
    mov ebx, -32005
.xcr_release:
    mov rdi, [rip+xcr_arena]
    mov esi, 16777216
    mov eax, 11
    syscall
    mov qword ptr [rip+xcr_arena], 0
    mov eax, ebx
    jmp .xcr_return
.xcr_limit_no_map:
    mov eax, -32005
.xcr_return:
    pop r13
    pop r12
    pop rbx
    ret

.xcr_alloc:
    add rdi, 15
    jc .xcr_alloc_bad
    and rdi, -16
    mov rax, [rip+xcr_used]
    add rdi, rax
    jc .xcr_alloc_bad
    cmp rdi, 16777216
    ja .xcr_alloc_bad
    mov [rip+xcr_used], rdi
    add rax, [rip+xcr_arena]
    ret
.xcr_alloc_bad:
    xor eax, eax
    ret
# newrecord(parent) allocates and links a zeroed call node.
.xcr_new:
    push rbx
    mov rbx, rdi
    cmp qword ptr [rip+xcr_count], 4096
    jae .xcr_new_bad
    mov edi, 256
    call .xcr_alloc
    test rax, rax
    jz .xcr_new_bad
    inc qword ptr [rip+xcr_count]
    mov [rax+24], rbx
    test rbx, rbx
    jz .xcr_new_root
    mov rdx, [rbx+16]
    test rdx, rdx
    jz .xcr_new_first
    mov [rdx], rax
    jmp .xcr_new_linked
.xcr_new_first:
    mov [rbx+8], rax
.xcr_new_linked:
    mov [rbx+16], rax
    inc qword ptr [rbx+32]
    jmp .xcr_new_done
.xcr_new_root:
    mov [rip+xcr_head], rax
    jmp .xcr_new_done
.xcr_new_bad:
    xor eax, eax
.xcr_new_done:
    pop rbx
    ret

# Actual host call entry/exit, including empty code and precompiles.
.xcr_call:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov [rsp], rdi
    mov r12, rsi
    mov r13, rdx
    mov ebp, ecx
    call execution_trace_check
    test eax, eax
    jnz .xcr_hook_fail
    mov ecx, ebp
    mov r14, [r12+16]
    cmp r14, 1025
    ja .xcr_hook_fail
    mov rax, r14
    test ecx, ecx
    jz .xcr_depth_set
    test rax, rax
    jz .xcr_depth_set
    dec rax
.xcr_depth_set:
    mov [rip+xcr_depth], rax
    test r14, r14
    jz .xcr_call_phase
    test qword ptr [rip+execution_calltrace_flags], 1
    jnz .xcr_hook_ok
.xcr_call_phase:
    test ecx, ecx
    jnz .xcr_exit
    xor edi, edi
    test r14, r14
    jz .xcr_entry_new
    lea rax, [rip+xcr_frames]
    mov rdi, [rax+r14*8-8]
    test rdi, rdi
    jz .xcr_hook_fail
.xcr_entry_new:
    call .xcr_new
    test rax, rax
    jz .xcr_hook_fail
    mov r15, rax
    lea rax, [rip+xcr_frames]
    mov [rax+r14*8], r15
    mov [r15+72], r14
    mov rdi, [rsp]
    lea rsi, [r12+80]
    call evm_precompile_builtin_id
    mov [r15+240], rax
    mov rax, [r12]
    mov [r15+56], rax
    mov rax, [r12+24]
    mov [r15+80], rax
    lea rsi, [r12+56]
    cmp qword ptr [r12], 2
    jne .xcr_entry_from
    mov rax, [r15+24]
    test rax, rax
    jz .xcr_entry_from
    lea rsi, [rax+152]
.xcr_entry_from:
    lea rdi, [r15+104]
    mov ecx, 20
    rep movsb
    lea rsi, [r12+80]
    lea rdi, [r15+128]
    mov ecx, 20
    rep movsb
    lea rsi, [r12+32]
    lea rdi, [r15+152]
    mov ecx, 20
    rep movsb
    lea rsi, [r12+104]
    lea rdi, [r15+176]
    mov ecx, 4
    rep movsq
    mov rbx, [r12+144]
    mov [r15+216], rbx
    mov rdi, rbx
    call .xcr_alloc
    test rax, rax
    jz .xcr_hook_fail
    mov [r15+208], rax
    mov rdi, rax
    mov rsi, [r12+136]
    mov rcx, rbx
    rep movsb
    jmp .xcr_hook_ok
.xcr_exit:
    lea rax, [rip+xcr_frames]
    mov r15, [rax+r14*8]
    test r15, r15
    jz .xcr_hook_fail
    mov qword ptr [rax+r14*8], 0
    mov rax, [r13]
    mov [r15+96], rax
    mov rax, [r12+24]
    sub rax, [r13+8]
    jc .xcr_hook_fail
    mov [r15+88], rax
    cmp qword ptr [r12], 4
    jb .xcr_exit_output
    lea rdi, [r15+128]
    lea rsi, [r13+40]
    mov ecx, 20
    rep movsb
.xcr_exit_output:
    cmp qword ptr [r13], 1
    ja .xcr_hook_ok
    mov rbx, [r13+32]
    mov [r15+232], rbx
    mov rdi, rbx
    call .xcr_alloc
    test rax, rax
    jz .xcr_hook_fail
    mov [r15+224], rax
    mov rdi, rax
    mov rsi, [r13+24]
    mov rcx, rbx
    rep movsb
.xcr_hook_ok:
    xor eax, eax
    jmp .xcr_hook_return
.xcr_hook_fail:
    mov eax, 1
.xcr_hook_return:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# Opcode hook captures actual LOG operands/data and SELFDESTRUCT before effects.
# Frame-failure propagation later discards logs from any reverted subtree.
.xcr_opcode:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40
    mov r12, rdi
    call execution_trace_check
    test eax, eax
    jnz .xcr_op_fail
    cmp qword ptr [r12+80], 0
    jne .xcr_op_ok
    mov rax, [r12+72]
    cmp rax, 1024
    ja .xcr_op_fail
    lea rcx, [rip+xcr_frames]
    mov r13, [rcx+rax*8]
    test r13, r13
    jz .xcr_op_ok
    mov rax, [r12+16]
    mov [r13+64], rax
    mov rax, [r12+48]
    mov [r13+124], eax
    cmp qword ptr [r12+88], 0
    jne .xcr_op_ok
    mov r14, [r12]
    lea rsi, [r14+104]
    lea rdi, [r13+152]
    mov ecx, 20
    rep movsb
    mov rax, [r12+16]
    cmp eax, 0xff
    je .xcr_self
    test qword ptr [rip+execution_calltrace_flags], 2
    jz .xcr_op_ok
    sub eax, 0xa0
    cmp eax, 4
    ja .xcr_op_ok
    mov rbp, rax
    lea rax, [rbp+2]
    cmp [r12+48], rax
    jb .xcr_op_ok
    mov rbx, [r12+48]
    shl rbx, 5
    add rbx, [r12+40]
    mov rax, [rbx-64]
    mov [rsp], rax
    test rax, rax
    jz .xcr_log_new
    mov rdx, [rbx-56]
    or rdx, [rbx-48]
    or rdx, [rbx-40]
    jnz .xcr_op_fail
    mov rdx, [rbx-24]
    or rdx, [rbx-16]
    or rdx, [rbx-8]
    jnz .xcr_op_fail
.xcr_log_new:
    mov edi, 192
    call .xcr_alloc
    test rax, rax
    jz .xcr_op_fail
    mov r15, rax
    mov rcx, [r13+48]
    test rcx, rcx
    jz .xcr_log_first
    mov [rcx], r15
    jmp .xcr_log_linked
.xcr_log_first:
    mov [r13+40], r15
.xcr_log_linked:
    mov [r13+48], r15
    lea rsi, [r14+104]
    lea rdi, [r15+8]
    mov ecx, 20
    rep movsb
    mov [r15+32], rbp
    mov rax, [r13+32]
    mov [r15+56], rax
    xor r14d, r14d
.xcr_log_topic:
    cmp r14, rbp
    jae .xcr_log_data
    mov rax, r14
    shl rax, 5
    mov rdi, rbx
    sub rdi, rax
    sub rdi, 96
    lea rsi, [r15+rax+64]
    call le256_to_be
    inc r14
    jmp .xcr_log_topic
.xcr_log_data:
    mov rdi, [rsp]
    mov [r15+48], rdi
    call .xcr_alloc
    test rax, rax
    jz .xcr_op_fail
    mov [r15+40], rax
    mov rcx, [rsp]
    test rcx, rcx
    jz .xcr_op_ok
    mov rdi, rax
    mov rsi, [r12+56]
    add rsi, [rbx-32]
    rep movsb
    jmp .xcr_op_ok
.xcr_self:
    test qword ptr [r14+8], 1
    jnz .xcr_op_ok
    test qword ptr [rip+execution_calltrace_flags], 1
    jnz .xcr_op_ok
    cmp qword ptr [r12+48], 1
    jb .xcr_op_ok
    mov rdi, r13
    call .xcr_new
    test rax, rax
    jz .xcr_op_fail
    mov r15, rax
    mov qword ptr [r15+56], 6
    lea rsi, [r14+104]
    lea rdi, [r15+104]
    mov ecx, 20
    rep movsb
    mov rdi, [r12+48]
    dec rdi
    shl rdi, 5
    add rdi, [r12+40]
    mov rsi, rsp
    call le256_to_be
    lea rdi, [r15+128]
    lea rsi, [rsp+12]
    mov ecx, 20
    rep movsb
    mov rdi, [r14+160]
    lea rsi, [r14+104]
    lea rdx, [r15+176]
    call evm_host_get_balance
    test rax, rax
    jz .xcr_op_ok
    mov [rip+xcr_host_error], rax
.xcr_op_fail:
    mov eax, 1
    jmp .xcr_op_return
.xcr_op_ok:
    xor eax, eax
.xcr_op_return:
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# Native Bor Transfer/FeeTransfer records already contain validated BE topics.
# They do not pass through LOG opcodes. Top-level fee logs arrive after OnExit,
# while Bor's root call frame remains logically active until OnTxEnd.
.xcr_bor:
    test qword ptr [rip+execution_calltrace_flags], 2
    jz .xcr_bor_skip
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rsi
    mov rax, [rip+xcr_depth]
    test rax, rax
    jz .xcr_bor_frame
    test qword ptr [rip+execution_calltrace_flags], 1
    jnz .xcr_bor_ok
.xcr_bor_frame:
    lea rdx, [rip+xcr_frames]
    mov r13, [rdx+rax*8]
    test r13, r13
    jnz .xcr_bor_new
    test rax, rax
    jnz .xcr_bor_fail
    mov r13, [rip+xcr_head]
    test r13, r13
    jz .xcr_bor_fail
.xcr_bor_new:
    mov edi, 192
    call .xcr_alloc
    test rax, rax
    jz .xcr_bor_fail
    mov r14, rax
    mov rdx, [r13+48]
    test rdx, rdx
    jz .xcr_bor_first
    mov [rdx], r14
    jmp .xcr_bor_linked
.xcr_bor_first:
    mov [r13+40], r14
.xcr_bor_linked:
    mov [r13+48], r14
    mov rax, [r13+32]
    mov [r14+56], rax
    lea rdi, [r14+8]
    lea rsi, [r12+8]
    mov ecx, 20
    rep movsb
    mov rax, [r12+32]
    cmp rax, 4
    ja .xcr_bor_fail
    mov [r14+32], rax
    shl rax, 5
    mov rcx, rax
    lea rdi, [r14+64]
    lea rsi, [r12+56]
    rep movsb
    mov rbx, [r12+40]
    mov [r14+48], rbx
    mov rdi, rbx
    call .xcr_alloc
    test rax, rax
    jz .xcr_bor_fail
    mov [r14+40], rax
    mov rdi, rax
    mov rsi, [r12+48]
    mov rcx, rbx
    rep movsb
.xcr_bor_ok:
    xor eax, eax
    jmp .xcr_bor_return
.xcr_bor_fail:
    mov eax, 1
.xcr_bor_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
.xcr_bor_skip:
    xor eax, eax
    ret
.section .rodata
xcc_only_top: .asciz "onlyTopCall"
xcc_with_log: .asciz "withLog"
.section .bss
.balign 16
execution_calltrace_flags: .quad 0
xcr_arena: .quad 0
xcr_used: .quad 0
xcr_count: .quad 0
xcr_head: .quad 0
xcr_context: .quad 0
xcr_host_error: .quad 0
xcr_depth: .quad 0
xcr_frames: .skip 1026*8
.section .note.GNU-stack,"",@progbits
