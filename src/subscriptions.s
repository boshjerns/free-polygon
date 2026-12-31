.intel_syntax noprefix
.section .text
.global subscriptions_rpc, subscriptions_clear, subscriptions_count
.global subscriptions_entries, subscriptions_filter_call, subscriptions_id_params
.global ws_on_close
.weak mempool_ws_on_close
mempool_ws_on_close:
    ret

# Connection-owned subscriptions: max32 entries64. ID16@0, WS token@16,
# hidden polling filterID@24, kind@32(1heads,2logs,3pending). Token0 is empty.
# Subscription IDs and hidden polling IDs are separate namespaces.
subscriptions_rpc:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 88
    mov r12, [rip+ws_current_token]
    test r12, r12
    jz .sr_unavailable
    mov r13, rsi
    cmp edi, 91
    je .sr_unsubscribe
    cmp edi, 90
    jne .sr_params
    mov rdi, r13
    mov esi, 2
    call json_param
    test rax, rax
    jnz .sr_params
    mov rdi, r13
    xor esi, esi
    call json_param
    test rax, rax
    jz .sr_params
    mov rbp, rax
    mov rdi, rax
    lea rsi, [rip+sub_heads]
    call json_streq
    test eax, eax
    jnz .sr_heads
    mov rdi, rbp
    lea rsi, [rip+sub_logs]
    call json_streq
    test eax, eax
    jnz .sr_logs
    mov rdi, rbp
    lea rsi, [rip+sub_pending]
    call json_streq
    test eax, eax
    jz .sr_params
    mov r14d, 3
    mov r15d, 82
    jmp .sr_argument
.sr_heads:
    mov r14d, 1
    mov r15d, 81
    jmp .sr_argument
.sr_logs:
    mov r14d, 2
    mov r15d, 80
.sr_argument:
    mov rdi, r13
    mov esi, 1
    call json_param
    cmp r14d, 1
    jne .sr_make_params
    test rax, rax
    jnz .sr_params
.sr_make_params:
    mov rdi, rax
    mov rsi, r14
    call .subscriptions_params
    test rax, rax
    js .sr_return
    mov r13, rax
    cmp qword ptr [rip+subscriptions_count], 32
    jae .sr_limit
    lea rbx, [rip+subscriptions_entries]
.sr_slot:
    cmp qword ptr [rbx+16], 0
    je .sr_random_begin
    add rbx, 64
    jmp .sr_slot
.sr_random_begin:
    mov ebp, 16
.sr_random:
    dec ebp
    js .sr_limit
    mov eax, 318
    mov rdi, rsp
    mov esi, 16
    xor edx, edx
    syscall
    cmp rax, 16
    jne .sr_limit
    lea rdi, [rip+subscriptions_entries]
    lea rsi, [rip+subscriptions_entries+32*64]
.sr_unique:
    cmp qword ptr [rdi+16], 0
    je .sr_unique_next
    mov rax, [rsp]
    cmp rax, [rdi]
    jne .sr_unique_next
    mov rax, [rsp+8]
    cmp rax, [rdi+8]
    je .sr_random
.sr_unique_next:
    add rdi, 64
    cmp rdi, rsi
    jb .sr_unique
    # Check outer result space before allocating a hidden polling filter.
    mov rdi, rsp
    mov esi, 16
    call j_data
    call j_finish
    test rax, rax
    js .sr_limit
    mov rdi, r15
    mov rsi, r13
    lea rdx, [rip+subscriptions_small_output]
    mov ecx, 128
    call subscriptions_filter_call
    test rax, rax
    js .sr_return
    mov qword ptr [rsp+16], 34
    lea rax, [rip+subscriptions_small_output]
    mov [rsp+24], rax
    mov [rsp+32], rdx
    lea rax, [rsp+48]
    mov [rsp+40], rax
    lea rdi, [rsp+16]
    call json_u64
    test edx, edx
    js .sr_unavailable
    mov [rbx+24], rax
    mov rax, [rsp]
    mov [rbx], rax
    mov rax, [rsp+8]
    mov [rbx+8], rax
    mov [rbx+16], r12
    mov [rbx+32], r14
    inc qword ptr [rip+subscriptions_count]
    jmp .sr_good
.sr_unsubscribe:
    mov rdi, r13
    mov esi, 1
    call json_param
    test rax, rax
    jnz .sr_params
    mov rdi, r13
    xor esi, esi
    call json_param
    mov rdi, rax
    mov rsi, rsp
    mov edx, 16
    call json_hex
    cmp rax, 16
    jne .sr_params
    lea rbx, [rip+subscriptions_entries]
    lea r13, [rip+subscriptions_entries+32*64]
.sr_find:
    cmp [rbx+16], r12
    jne .sr_find_next
    mov rax, [rsp]
    cmp [rbx], rax
    jne .sr_find_next
    mov rax, [rsp+8]
    cmp [rbx+8], rax
    je .sr_found
.sr_find_next:
    add rbx, 64
    cmp rbx, r13
    jb .sr_find
    lea rdi, [rip+sub_false]
    call j_text
    jmp .sr_finish
.sr_found:
    lea rdi, [rip+sub_true]
    call j_text
    call j_finish
    test rax, rax
    js .sr_limit
    mov rdi, rbx
    call .subscriptions_drop
.sr_good:
    xor eax, eax
    jmp .sr_return
.sr_finish:
    call j_finish
    test rax, rax
    jns .sr_good
.sr_limit:
    mov rax, -32005
    jmp .sr_return
.sr_params:
    mov rax, -32602
    jmp .sr_return
.sr_unavailable:
    mov rax, -32000
.sr_return:
    add rsp, 88
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# Argument tree -> one-item params array, or an empty default. Clone only token
# storage; the caller's source bytes live until filters_rpc clones log criteria.
.subscriptions_params:
    lea rax, [rip+subscriptions_args]
    mov qword ptr [rax], 91
    mov qword ptr [rax+8], 0
    mov qword ptr [rax+16], 0
    lea rdx, [rax+32]
    mov [rax+24], rdx
    test rdi, rdi
    jnz .sp_copy
    cmp esi, 2
    jne .sp_done
    lea rcx, [rax+64]
    mov [rax+24], rcx
    mov qword ptr [rdx], 123
    lea rsi, [rip+sub_empty_object]
    mov [rdx+8], rsi
    mov qword ptr [rdx+16], 2
    mov [rdx+24], rcx
.sp_done:
    ret
.sp_copy:
    mov rcx, [rdi+24]
    sub rcx, rdi
    cmp rcx, 32768
    ja .sp_bad
    test rcx, rcx
    jz .sp_bad
    lea r8, [rdx+rcx]
    mov [rax+24], r8
    mov r9, rdx
    sub r9, rdi
    mov rsi, rdi
    mov rdi, rdx
    rep movsb
.sp_relocate:
    add [rdx+24], r9
    add rdx, 32
    cmp rdx, r8
    jb .sp_relocate
    ret
.sp_bad:
    mov rax, -32005
    ret

# Invoke a hidden filter with independent writer storage and restore caller's
# complete writer, including its overflow flag. Returns rc in rax, length rdx.
subscriptions_filter_call:
    push r12
    push r13
    sub rsp, 72
    mov r12, rdi
    mov r13, rsi
    mov [rsp+32], rdx
    mov [rsp+40], rcx
    mov rdi, rsp
    call j_state_save
    mov rdi, [rsp+32]
    mov rsi, [rsp+40]
    call j_init
    mov rax, [rip+filters_internal_call]
    mov [rsp+56], rax
    mov qword ptr [rip+filters_internal_call], 1
    mov rdi, r12
    mov rsi, r13
    call filters_rpc
    mov [rsp+48], rax
    # Restore for every success and error before returning to any user RPC.
    mov rax, [rsp+56]
    mov [rip+filters_internal_call], rax
    call j_finish
    mov [rsp+40], rax
    mov rdi, rsp
    call j_state_restore
    mov rax, [rsp+48]
    mov rdx, [rsp+40]
    add rsp, 72
    pop r13
    pop r12
    ret

# Build ["0x<hidden id>"] tokens without reparsing or changing current writer.
subscriptions_id_params:
    push r12
    sub rsp, 32
    mov r12, rdi
    mov rdi, rsp
    call j_state_save
    lea rdi, [rip+subscriptions_id_text]
    mov esi, 32
    call j_init
    mov rdi, r12
    call j_u64
    call j_finish
    lea rdx, [rip+subscriptions_id_tokens]
    mov qword ptr [rdx], 91
    mov qword ptr [rdx+16], 0
    lea rcx, [rdx+64]
    mov [rdx+24], rcx
    mov qword ptr [rdx+32], 34
    lea rsi, [rip+subscriptions_id_text]
    mov [rdx+8], rsi
    mov [rdx+40], rsi
    mov [rdx+48], rax
    mov [rdx+56], rcx
    mov rdi, rsp
    call j_state_restore
    lea rax, [rip+subscriptions_id_tokens]
    add rsp, 32
    pop r12
    ret

.subscriptions_drop:
    push r12
    mov r12, rdi
    cmp qword ptr [r12+16], 0
    je .sd_done
    mov qword ptr [r12+16], 0
    dec qword ptr [rip+subscriptions_count]
    mov rdi, [r12+24]
    call subscriptions_id_params
    mov rsi, rax
    mov edi, 85
    lea rdx, [rip+subscriptions_small_output]
    mov ecx, 128
    call subscriptions_filter_call
    mov rdi, r12
    xor eax, eax
    mov ecx, 8
    rep stosq
.sd_done:
    pop r12
    ret

# Transport calls exactly once after dropping the connection. The tick also
# calls this immediately on its own failure; repeated close cleanup is safe.
ws_on_close:
    push r12
    push r13
    sub rsp, 8
    mov r12, rdi
    test r12, r12
    jz .sc_done
    mov rdi, r12
    call mempool_ws_on_close
    lea r13, [rip+subscriptions_entries]
.sc_next:
    cmp [r13+16], r12
    jne .sc_skip
    mov rdi, r13
    call .subscriptions_drop
.sc_skip:
    add r13, 64
    lea rax, [rip+subscriptions_entries+32*64]
    cmp r13, rax
    jb .sc_next
.sc_done:
    add rsp, 8
    pop r13
    pop r12
    ret

subscriptions_clear:
    push r12
    lea r12, [rip+subscriptions_entries]
.sclr_next:
    mov rdi, r12
    call .subscriptions_drop
    add r12, 64
    lea rax, [rip+subscriptions_entries+32*64]
    cmp r12, rax
    jb .sclr_next
    pop r12
    ret
.section .rodata
sub_heads: .asciz "newHeads"
sub_logs: .asciz "logs"
sub_pending: .asciz "newPendingTransactions"
sub_empty_object: .asciz "{}"
sub_true: .asciz "true"
sub_false: .asciz "false"
.section .bss
.balign 16
subscriptions_count: .quad 0
subscriptions_entries: .skip 32*64
subscriptions_args: .skip 32800
subscriptions_small_output: .skip 128
subscriptions_id_text: .skip 32
subscriptions_id_tokens: .skip 64
.section .note.GNU-stack,"",@progbits
