.intel_syntax noprefix
.section .text
.global execution_flattrace_parse, execution_flattrace_json

# Parity-style flat projection of actual captured call frames. No state or EVM
# events are inferred from output. Fork-active CALL/STATICCALL precompiles are
# omitted by default, including their subtrees, as in Bor's native tracer.
execution_flattrace_parse:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov qword ptr [rip+xft_flags], 0
    mov qword ptr [rip+execution_calltrace_flags], 0
    test rdi, rdi
    jz .xft_parse_ok
    cmp qword ptr [rdi], 110
    je .xft_parse_ok
    cmp qword ptr [rdi], 123
    jne .xft_parse_bad
    mov r13, [rdi+24]
    lea r12, [rdi+32]
    xor r15d, r15d
.xft_parse_next:
    cmp r12, r13
    jae .xft_parse_ok
    mov r14, [r12+24]
    mov rdi, r12
    lea rsi, [rip+xft_convert_name]
    call json_streq
    xor ebx, ebx
    test eax, eax
    jnz .xft_parse_found
    mov rdi, r12
    lea rsi, [rip+xft_include_name]
    call json_streq
    mov ebx, 1
    test eax, eax
    jz .xft_parse_advance
.xft_parse_found:
    bt r15, rbx
    jc .xft_parse_bad
    bts r15, rbx
    cmp qword ptr [r14], 110
    je .xft_parse_advance
    cmp qword ptr [r14], 102
    je .xft_parse_advance
    cmp qword ptr [r14], 116
    jne .xft_parse_bad
    bts [rip+xft_flags], rbx
.xft_parse_advance:
    mov r12, [r14+24]
    jmp .xft_parse_next
.xft_parse_ok:
    xor eax, eax
    jmp .xft_parse_return
.xft_parse_bad:
    mov eax, -32602
.xft_parse_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.macro XFT_TEXT name
    lea rdi, [rip+\name]
    call j_text
.endm
execution_flattrace_json:
    push r12
    mov r12, rdi
    mov qword ptr [rip+xft_emitted], 0
    mov edi, '['
    call j_char
    mov rdi, r12
    xor esi, esi
    call .xft_walk
    mov edi, ']'
    call j_char
    pop r12
    ret

.xft_visible:
    cmp qword ptr [rdi+24], 0
    je .xft_visible_yes
    test qword ptr [rip+xft_flags], 2
    jnz .xft_visible_yes
    cmp qword ptr [rdi+240], 0
    je .xft_visible_yes
    cmp qword ptr [rdi+56], 0
    je .xft_visible_no
    cmp qword ptr [rdi+56], 3
    jne .xft_visible_yes
.xft_visible_no:
    xor eax, eax
    ret
.xft_visible_yes:
    mov eax, 1
    ret
.xft_walk:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rsi
    call .xft_visible
    test eax, eax
    jz .xft_walk_return
    cmp qword ptr [rip+xft_emitted], 0
    je .xft_start
    mov edi, ','
    call j_char
.xft_start:
    inc qword ptr [rip+xft_emitted]
    XFT_TEXT xft_action
    cmp qword ptr [r12+56], 6
    je .xft_self
    cmp qword ptr [r12+56], 4
    jae .xft_create
    XFT_TEXT xft_call_type
    mov rax, [r12+56]
    lea rdi, [rip+xft_types]
    movsxd rax, dword ptr [rdi+rax*4]
    add rdi, rax
    call j_text
    mov edi, '"'
    call j_char
    jmp .xft_from
.xft_create:
    XFT_TEXT xft_creation_method
    lea rdi, [rip+xft_create_name]
    cmp qword ptr [r12+56], 4
    je .xft_creation_text
    lea rdi, [rip+xft_create2_name]
.xft_creation_text:
    call j_text
    mov edi, '"'
    call j_char
.xft_from:
    XFT_TEXT xft_from
    lea rdi, [r12+104]
    mov esi, 20
    call j_data
    XFT_TEXT xft_gas
    mov rdi, [r12+80]
    call j_u64
    lea rdi, [rip+xft_input]
    cmp qword ptr [r12+56], 4
    jb .xft_input_key
    lea rdi, [rip+xft_init]
.xft_input_key:
    call j_text
    mov rdi, [r12+208]
    mov rsi, [r12+216]
    call j_data
    cmp qword ptr [r12+56], 4
    jae .xft_value
    XFT_TEXT xft_to
    lea rdi, [r12+128]
    mov esi, 20
    call j_data
.xft_value:
    XFT_TEXT xft_value
    lea rdi, [r12+176]
    mov esi, 32
    call j_quantity
    jmp .xft_action_end
.xft_self:
    XFT_TEXT xft_address
    lea rdi, [r12+104]
    mov esi, 20
    call j_data
    XFT_TEXT xft_balance
    lea rdi, [r12+176]
    mov esi, 32
    call j_quantity
    XFT_TEXT xft_refund_address
    lea rdi, [r12+128]
    mov esi, 20
    call j_data
.xft_action_end:
    XFT_TEXT xft_block_hash
    lea rdi, [rip+execution_trace_block_hash]
    call .xft_hash
    XFT_TEXT xft_block_number
    mov rdi, [rip+execution_trace_block_number]
    call execution_trace_number
    cmp qword ptr [r12+96], 0
    je .xft_result
    XFT_TEXT xft_error
    mov rdi, r12
    call .xft_error_text
    mov edi, '"'
    call j_char
.xft_result:
    cmp qword ptr [r12+56], 6
    je .xft_subtraces
    cmp qword ptr [r12+96], 1
    ja .xft_subtraces
    XFT_TEXT xft_result
    mov rdi, [r12+88]
    call j_u64
    cmp qword ptr [r12+56], 4
    jb .xft_output
    cmp qword ptr [r12+96], 0
    jne .xft_code
    XFT_TEXT xft_to_address
    lea rdi, [r12+128]
    mov esi, 20
    call j_data
.xft_code:
    XFT_TEXT xft_code
    jmp .xft_output_data
.xft_output:
    XFT_TEXT xft_output
.xft_output_data:
    mov rdi, [r12+224]
    mov rsi, [r12+232]
    call j_data
    mov edi, '}'
    call j_char
.xft_subtraces:
    xor ebp, ebp
    mov rbx, [r12+8]
.xft_count_child:
    test rbx, rbx
    jz .xft_counted
    mov rdi, rbx
    call .xft_visible
    add rbp, rax
    mov rbx, [rbx]
    jmp .xft_count_child
.xft_counted:
    XFT_TEXT xft_subtraces
    mov rdi, rbp
    call execution_trace_number
    XFT_TEXT xft_trace_address
    xor ebx, ebx
.xft_path:
    cmp rbx, r13
    jae .xft_path_end
    test rbx, rbx
    jz .xft_path_value
    mov edi, ','
    call j_char
.xft_path_value:
    lea rax, [rip+xft_path]
    mov rdi, [rax+rbx*8]
    call execution_trace_number
    inc rbx
    jmp .xft_path
.xft_path_end:
    XFT_TEXT xft_transaction_hash
    lea rdi, [rip+execution_trace_transaction_hash]
    call .xft_hash
    XFT_TEXT xft_transaction_position
    mov rdi, [rip+execution_trace_tx_index]
    call execution_trace_number
    XFT_TEXT xft_type
    lea rdi, [rip+xft_call_name]
    cmp qword ptr [r12+56], 4
    jb .xft_type_text
    lea rdi, [rip+xft_create_name]
    cmp qword ptr [r12+56], 6
    jb .xft_type_text
    lea rdi, [rip+xft_suicide_name]
.xft_type_text:
    call j_text
    XFT_TEXT xft_end
    mov r14, [r12+8]
    xor ebp, ebp
.xft_children:
    test r14, r14
    jz .xft_walk_return
    mov rdi, r14
    call .xft_visible
    test eax, eax
    jz .xft_next_child
    lea rax, [rip+xft_path]
    mov [rax+r13*8], rbp
    mov rdi, r14
    lea rsi, [r13+1]
    call .xft_walk
    inc rbp
.xft_next_child:
    mov r14, [r14]
    jmp .xft_children
.xft_walk_return:
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.xft_hash:
    mov rax, [rdi]
    or rax, [rdi+8]
    or rax, [rdi+16]
    or rax, [rdi+24]
    jz .xft_hash_null
    mov esi, 32
    jmp j_data
.xft_hash_null:
    lea rdi, [rip+xft_null]
    jmp j_text
.xft_error_text:
    mov r8, rdi
    mov rdi, [r8+96]
    test qword ptr [rip+xft_flags], 1
    jz .xft_error_native
    lea rax, [rip+xft_parity_errors]
    mov ecx, 9
.xft_error_lookup:
    cmp edi, [rax]
    je .xft_error_found
    add rax, 8
    dec ecx
    jnz .xft_error_lookup
.xft_error_native:
    mov rsi, [r8+64]
    mov edx, [r8+124]
    jmp execution_trace_error
.xft_error_found:
    movsxd rdi, dword ptr [rax+4]
    lea rax, [rip+xft_parity_errors]
    add rdi, rax
    jmp j_text
.section .rodata
xft_convert_name: .asciz "convertParityErrors"
xft_include_name: .asciz "includePrecompiles"
xft_action: .asciz "{\"action\":{"
xft_call_type: .asciz "\"callType\":\""
xft_creation_method: .asciz "\"creationMethod\":\""
xft_from: .asciz ",\"from\":"
xft_gas: .asciz ",\"gas\":"
xft_input: .asciz ",\"input\":"
xft_init: .asciz ",\"init\":"
xft_to: .asciz ",\"to\":"
xft_value: .asciz ",\"value\":"
xft_address: .asciz "\"address\":"
xft_balance: .asciz ",\"balance\":"
xft_refund_address: .asciz ",\"refundAddress\":"
xft_block_hash: .asciz "},\"blockHash\":"
xft_block_number: .asciz ",\"blockNumber\":"
xft_error: .asciz ",\"error\":\""
xft_result: .asciz ",\"result\":{\"gasUsed\":"
xft_output: .asciz ",\"output\":"
xft_code: .asciz ",\"code\":"
xft_to_address: .asciz ",\"address\":"
xft_subtraces: .asciz ",\"subtraces\":"
xft_trace_address: .asciz ",\"traceAddress\":["
xft_transaction_hash: .asciz "],\"transactionHash\":"
xft_transaction_position: .asciz ",\"transactionPosition\":"
xft_type: .asciz ",\"type\":\""
xft_end: .asciz "\"}"
xft_null: .asciz "null"
xft_types:
    .long xft_call_name-xft_types,xft_callcode_name-xft_types,xft_delegate_name-xft_types,xft_static_name-xft_types
xft_call_name: .asciz "call"
xft_callcode_name: .asciz "callcode"
xft_delegate_name: .asciz "delegatecall"
xft_static_name: .asciz "staticcall"
xft_create_name: .asciz "create"
xft_create2_name: .asciz "create2"
xft_suicide_name: .asciz "suicide"
.balign 8
xft_parity_errors:
    .long 1,xft_reverted-xft_parity_errors,2,xft_oog-xft_parity_errors
    .long 3,xft_instruction-xft_parity_errors,4,xft_instruction-xft_parity_errors
    .long 5,xft_stack-xft_parity_errors,6,xft_underflow-xft_parity_errors
    .long 7,xft_jump-xft_parity_errors,8,xft_bounds-xft_parity_errors,12,xft_oog-xft_parity_errors
xft_reverted: .asciz "Reverted"
xft_oog: .asciz "Out of gas"
xft_instruction: .asciz "Bad instruction"
xft_stack: .asciz "Out of stack"
xft_underflow: .asciz "Stack underflow"
xft_jump: .asciz "Bad jump destination"
xft_bounds: .asciz "Out of bounds"
.section .bss
xft_flags: .quad 0
xft_emitted: .quad 0
xft_path: .skip 1026*8
.section .note.GNU-stack,"",@progbits
