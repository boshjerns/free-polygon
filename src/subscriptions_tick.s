.intel_syntax noprefix
.section .text
.global ws_on_tick, subscriptions_item_end

# Safe boundary hook only. No subscribers => no allocation, peer I/O or work.
# Each active tick has one2-second absolute I/O/work budget. Polling cursor
# consumption is followed by queueing every item; any loss closes that token.
ws_on_tick:
    cmp qword ptr [rip+subscriptions_count], 0
    je .st_return_leaf
    cmp qword ptr [rip+subscriptions_busy], 0
    jne .st_return_leaf
    mov qword ptr [rip+subscriptions_busy], 1
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 72
    mov qword ptr [rsp+32], 0
    mov rdi, rsp
    call j_state_save
    mov edi, 2000
    call io_begin
    call io_now
    add rax, 2000
    mov [rsp+56], rax
    mov eax, 9
    xor edi, edi
    mov esi, 16781312
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    syscall
    cmp rax, -4095
    jae .st_allocation_failed
    mov [rsp+32], rax
    mov r12, rax
    lea r13, [rax+8388608]
    lea rbx, [rip+subscriptions_entries]
    lea rbp, [rip+subscriptions_entries+32*64]
.st_subscriber:
    cmp qword ptr [rbx+16], 0
    je .st_next
    call io_now
    cmp rax, [rsp+56]
    jae .st_done
    mov rdi, [rbx+24]
    call subscriptions_id_params
    mov rsi, rax
    mov edi, 83
    mov rdx, r12
    mov ecx, 8388608
    call subscriptions_filter_call
    test rax, rax
    js .st_failed
    cmp rdx, 2
    jb .st_failed
    cmp rdx, 8388608
    ja .st_failed
    cmp byte ptr [r12], 91
    jne .st_failed
    lea r15, [r12+rdx-1]
    cmp byte ptr [r15], 93
    jne .st_failed
    lea r14, [r12+1]
.st_item:
    cmp r14, r15
    je .st_next
    call io_now
    cmp rax, [rsp+56]
    jae .st_timed_out
    mov rdi, r14
    mov rsi, r15
    call subscriptions_item_end
    test rax, rax
    jz .st_failed
    mov [rsp+64], rax
    mov rdx, rax
    sub rdx, r14
    mov rdi, rbx
    mov rsi, r14
    mov rcx, r13
    call .subscriptions_notify
    test eax, eax
    js .st_notify_failed
    mov r14, [rsp+64]
    cmp r14, r15
    je .st_next
    cmp byte ptr [r14], 44
    jne .st_failed
    inc r14
    cmp r14, r15
    jae .st_failed
    jmp .st_item
.st_notify_failed:
    cmp eax, -2
    je .st_capacity
.st_failed:
    mov esi, 1011
    jmp .st_close
.st_capacity:
    mov esi, 1013
.st_close:
    mov rdi, [rbx+16]
    call .subscriptions_fail
.st_next:
    add rbx, 64
    cmp rbx, rbp
    jb .st_subscriber
    jmp .st_done
.st_timed_out:
    mov rdi, [rbx+16]
    mov esi, 1013
    call .subscriptions_fail
    jmp .st_done
.st_allocation_failed:
    lea rbx, [rip+subscriptions_entries]
    lea rbp, [rip+subscriptions_entries+32*64]
.st_alloc_next:
    mov rdi, [rbx+16]
    test rdi, rdi
    jz .st_alloc_skip
    mov esi, 1013
    call .subscriptions_fail
.st_alloc_skip:
    add rbx, 64
    cmp rbx, rbp
    jb .st_alloc_next
.st_done:
    mov rdi, [rsp+32]
    test rdi, rdi
    jz .st_restore
    mov esi, 16781312
    mov eax, 11
    syscall
.st_restore:
    call io_end
    mov rdi, rsp
    call j_state_restore
    mov qword ptr [rip+subscriptions_busy], 0
    add rsp, 72
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
.st_return_leaf:
    ret
.subscriptions_fail:
    push r12
    mov r12, rdi
    call ws_close
    mov rdi, r12
    call ws_on_close
    pop r12
    ret

# Locate one item in trusted generated JSON, without using the global parser.
# Handles strings/escapes and nested object/array delimiters; returns past-item
# pointer/0. No token limit or parse-state mutation is hidden in this splitter.
subscriptions_item_end:
    cmp rdi, rsi
    jae .sie_bad
    mov al, [rdi]
    cmp al, 34
    je .sie_begin
    cmp al, 123
    je .sie_begin
    cmp al, 91
    jne .sie_bad
.sie_begin:
    xor r8d, r8d
    xor r9d, r9d
    xor r10d, r10d
.sie_byte:
    cmp rdi, rsi
    jae .sie_bad
    mov al, [rdi]
    inc rdi
    test r9d, r9d
    jz .sie_outside
    test r10d, r10d
    jnz .sie_unescape
    cmp al, 92
    je .sie_escape
    cmp al, 34
    jne .sie_byte
    xor r9d, r9d
    test r8, r8
    jz .sie_good
    jmp .sie_byte
.sie_unescape:
    xor r10d, r10d
    jmp .sie_byte
.sie_escape:
    mov r10d, 1
    jmp .sie_byte
.sie_outside:
    cmp al, 34
    je .sie_string
    cmp al, 123
    je .sie_open
    cmp al, 91
    je .sie_open
    cmp al, 125
    je .sie_close
    cmp al, 93
    je .sie_close
    jmp .sie_byte
.sie_string:
    mov r9d, 1
    jmp .sie_byte
.sie_open:
    inc r8
    jmp .sie_byte
.sie_close:
    test r8, r8
    jz .sie_bad
    dec r8
    jnz .sie_byte
.sie_good:
    mov rax, rdi
    ret
.sie_bad:
    xor eax, eax
    ret

# entry64,item bytes,length,notification buffer8388864. Header subscriptions
# decode a hash and fetch header only. Other items are already verified JSON.
# Returns0 queued,-1 stale/closed,-2 backpressure,-3 unavailable/format error.
.subscriptions_notify:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 88
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
    mov rdi, rcx
    mov esi, 8388864
    call j_init
    lea rdi, [rip+sub_notification]
    call j_text
    mov rdi, r12
    mov esi, 16
    call j_data
    lea rdi, [rip+sub_result]
    call j_text
    cmp qword ptr [r12+32], 1
    je .sn_header
    mov al, [r13+r14]
    mov [rsp+64], al
    mov byte ptr [r13+r14], 0
    mov rdi, r13
    call j_text
    mov al, [rsp+64]
    mov [r13+r14], al
    jmp .sn_finish
.sn_header:
    mov qword ptr [rsp], 34
    mov [rsp+8], r13
    mov [rsp+16], r14
    lea rax, [rsp+32]
    mov [rsp+24], rax
    mov rdi, rsp
    lea rsi, [rsp+32]
    mov edx, 32
    call json_hex
    cmp rax, 32
    jne .sn_bad
    lea rdi, [rsp+32]
    call block_by_hash
    cmp rax, 1
    jne .sn_bad
    call subscriptions_header_json
    test rax, rax
    js .sn_bad
.sn_finish:
    lea rdi, [rip+sub_end]
    call j_text
    call j_finish
    test rax, rax
    js .sn_bad
    mov rdi, [r12+16]
    mov rsi, r15
    mov rdx, rax
    call ws_send
    jmp .sn_return
.sn_bad:
    mov eax, -3
.sn_return:
    add rsp, 88
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.section .rodata
sub_notification: .asciz "{\"jsonrpc\":\"2.0\",\"method\":\"eth_subscription\",\"params\":{\"subscription\":"
sub_result: .asciz ",\"result\":"
sub_end: .asciz "}}"
.section .bss
subscriptions_busy: .quad 0
.section .note.GNU-stack,"",@progbits
