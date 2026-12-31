.intel_syntax noprefix
.section .text
.global evm_host_call, evm_host_selfdestruct, evm_host_transfer, evm_host_transfer_raw, evm_host_touch

# transfer(host,from-record,to-record,valueBE32) -> 0/15(insufficient)/fatal.
# CALLCODE and DELEGATECALL never invoke this; their value is apparent only.
evm_host_transfer:
    xor r8d, r8d
    jmp .eht_begin
evm_host_transfer_raw:
    mov r8d, 1
.eht_begin:
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 80
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
    mov [rsp+64], r8
    mov rax, [rcx]
    or rax, [rcx+8]
    or rax, [rcx+16]
    or rax, [rcx+24]
    jz .eht_touch
    lea rdi, [r13+48]
    mov rsi, r15
    mov ecx, 32
    repe cmpsb
    ja .eht_insufficient
    mov rdi, rsp
    lea rsi, [r13+48]
    mov ecx, 4
    rep movsq
    lea rsi, [r14+48]
    mov ecx, 4
    rep movsq
    cmp r13, r14
    je .eht_log
    mov rdi, r12
    lea rsi, [r13+48]
    mov edx, 32
    call evm_host_journal
    test rax, rax
    jnz .eht_done
    mov rdi, r12
    lea rsi, [r14+32]
    mov edx, 48
    call evm_host_journal
    test rax, rax
    jnz .eht_done
    lea rsi, [r13+79]
    lea rdi, [r15+31]
    mov ecx, 32
    clc
.eht_sub:
    mov al, [rsi]
    sbb al, [rdi]
    mov [rsi], al
    dec rsi
    dec rdi
    loop .eht_sub
    lea rsi, [r14+79]
    lea rdi, [r15+31]
    mov ecx, 32
    clc
.eht_add:
    mov al, [rsi]
    adc al, [rdi]
    mov [rsi], al
    dec rsi
    dec rdi
    loop .eht_add
    jc .eht_overflow
    mov qword ptr [r14+32], 1
.eht_log:
    cmp qword ptr [rsp+64], 0
    jne .eht_touch
    mov rdi, r12
    mov rsi, r13
    mov rdx, r14
    mov rcx, r15
    mov r8, rsp
    call evm_bor_transfer_log
    test rax, rax
    jnz .eht_done
.eht_touch:
    mov rdi, r12
    mov rsi, r14
    call evm_host_touch
    jmp .eht_done
.eht_ok:
    xor eax, eax
    jmp .eht_done
.eht_insufficient:
    mov eax, 15
    jmp .eht_done
.eht_overflow:
    mov eax, 70
.eht_done:
    add rsp, 80
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    ret

# Mark an existing/created account for transaction-end EIP161 processing.
evm_host_touch:
    cmp qword ptr [rsi+32], 0
    je .eh_touch_no
    cmp qword ptr [rsi+184], 1
    je .eh_touch_no
    push r12
    mov r12, rsi
    add rsi, 184
    mov edx, 8
    call evm_host_journal
    test rax, rax
    jnz .eh_touch_done
    mov qword ptr [r12+184], 1
.eh_touch_done:
    pop r12
    ret
.eh_touch_no:
    xor eax, eax
    ret

evm_host_selfdestruct:
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 32
    mov r12, rdi
    mov r13, rdx
    mov r14, rcx
    call evm_host_account
    test rdx, rdx
    jnz .ehsd_error
    mov r15, rax
    mov rdi, r12
    mov rsi, r13
    call evm_host_account
    test rdx, rdx
    jnz .ehsd_error
    mov rbp, rax
    xor eax, eax
    cmp qword ptr [r15+176], 0
    sete al
    mov [r14], rax
    mov rdi, r12
    lea rsi, [r15+176]
    mov edx, 8
    call evm_host_journal
    test rax, rax
    jnz .ehsd_done
    mov qword ptr [r15+176], 1
    lea rsi, [r15+48]
    mov rdi, rsp
    mov ecx, 4
    rep movsq
    mov rdi, r12
    mov rsi, r15
    mov rdx, rbp
    mov rcx, rsp
    call evm_host_transfer_raw
    test rax, rax
    jnz .ehsd_done
    cmp r15, rbp
    jne .ehsd_ok
    cmp qword ptr [r12+48], 5
    jb .ehsd_burn
    cmp qword ptr [r15+168], 0
    je .ehsd_ok
.ehsd_burn:
    mov rdi, r12
    lea rsi, [r15+48]
    mov edx, 32
    call evm_host_journal
    test rax, rax
    jnz .ehsd_done
    lea rdi, [r15+48]
    mov ecx, 4
    xor eax, eax
    rep stosq
.ehsd_ok:
    xor eax, eax
    jmp .ehsd_done
.ehsd_error:
    mov rax, rdx
.ehsd_done:
    add rsp, 32
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    ret

# call(host,msg,result) owns child snapshots and copied return data.
# Frame-local stack: ctx[256], scratch[160], recipient ptr416, code ptr424,
# creator ptr432, create flag440, snapshot448, ctx-live456.
evm_host_call:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 488
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov rdi, rsp
    xor eax, eax
    mov ecx, 61
    rep stosq
    mov rdi, r14
    mov ecx, 9
    rep stosq
    mov r15, [r12+104]
    mov [rsp+448], r15
    mov rax, [rip+evm_call_trace_callback]
    test rax, rax
    jz .ehcall_validate
    mov rdi, r12
    mov rsi, r13
    mov rdx, r14
    xor ecx, ecx
    call rax
    test rax, rax
    jz .ehcall_validate
    mov eax, 68
    jmp .ehcall_fatal
.ehcall_validate:
    mov rax, [r13]
    cmp rax, 5
    ja .ehcall_bad
    cmp qword ptr [r13+8], 1
    ja .ehcall_bad
    cmp qword ptr [r13+16], 1024
    ja .ehcall_depth
    mov rax, [r13+24]
    mov [r14+8], rax
    test rax, rax
    js .ehcall_bad
    mov rdx, 1
    shl rdx, 44
    cmp rax, rdx
    ja .ehcall_bad
    mov r15, [r12+104]
    mov [rsp+448], r15
    cmp qword ptr [r13], 4
    jae .ehcall_create
    lea rax, [r13+32]
    mov [rsp+416], rax
    # Host may be used directly by top-level eth_call; touch the code address.
    mov rdi, r12
    lea rsi, [r13+80]
    lea rdx, [rsp+408]
    call evm_host_account_access
    test rax, rax
    jnz .ehcall_fatal
    mov r15, [r12+104]
    mov [rsp+448], r15
    cmp qword ptr [r13], 0
    jne .ehcall_get_code
    mov rax, [r13+104]
    or rax, [r13+112]
    or rax, [r13+120]
    or rax, [r13+128]
    jz .ehcall_get_code
    cmp qword ptr [r13+8], 0
    jne .ehcall_static
    mov rdi, r12
    lea rsi, [r13+56]
    call evm_host_account
    test rdx, rdx
    jnz .ehcall_backend_error
    mov rbp, rax
    mov rdi, r12
    lea rsi, [r13+32]
    call evm_host_account
    test rdx, rdx
    jnz .ehcall_backend_error
    mov rdi, r12
    mov rsi, rbp
    mov rdx, rax
    lea rcx, [r13+104]
    call evm_host_transfer
    cmp rax, 15
    je .ehcall_balance
    test rax, rax
    jnz .ehcall_fatal
.ehcall_get_code:
    mov rdi, r12
    lea rsi, [r13+80]
    call evm_precompile_id
    test rax, rax
    jz .ehcall_ordinary
    mov rdi, r12
    mov rsi, rax
    mov rdx, r13
    mov rcx, r14
    call evm_precompile
    test rax, rax
    jnz .ehcall_fatal
    jmp .ehcall_finish
.ehcall_ordinary:
    mov rdi, r12
    lea rsi, [r13+80]
    call evm_host_account
    test rdx, rdx
    jnz .ehcall_backend_error
    mov rbx, rax
    cmp qword ptr [r13], 0
    je .ehcall_touch
    cmp qword ptr [r13], 3
    jne .ehcall_ordinary_code
.ehcall_touch:
    mov rdi, r12
    mov rsi, rbx
    call evm_host_touch
    test rax, rax
    jnz .ehcall_fatal
.ehcall_ordinary_code:
    mov rdi, r12
    mov rsi, rbx
    call evm_host_code
    test rax, rax
    jnz .ehcall_fatal
    cmp qword ptr [r12+48], 6
    jb .ehcall_code_ready
    cmp qword ptr [rbx+152], 23
    jne .ehcall_code_ready
    mov rax, [rbx+144]
    cmp word ptr [rax], 0x01ef
    jne .ehcall_code_ready
    cmp byte ptr [rax+2], 0
    jne .ehcall_code_ready
    lea rbp, [rax+3]
    mov rdi, r12
    mov rsi, rbp
    call evm_precompile_id
    test rax, rax
    jnz .ehcall_finish
    mov rdi, r12
    mov rsi, rbp
    call evm_host_account
    test rdx, rdx
    jnz .ehcall_backend_error
    mov rbx, rax
    mov rdi, r12
    mov rsi, rbx
    call evm_host_code
    test rax, rax
    jnz .ehcall_fatal
.ehcall_code_ready:
    mov rax, [rbx+144]
    mov [rsp+40], rax
    mov rax, [rbx+152]
    mov [rsp+48], rax
    test rax, rax
    jz .ehcall_finish
    mov rax, [r13+136]
    mov [rsp+56], rax
    mov rax, [r13+144]
    mov [rsp+64], rax
    jmp .ehcall_run

.ehcall_create:
    mov qword ptr [rsp+440], 1
    cmp qword ptr [r13+8], 0
    jne .ehcall_static
    cmp qword ptr [r12+48], 4
    jb .ehcall_create_sender
    cmp qword ptr [r13+144], 49152
    ja .ehcall_init_size
.ehcall_create_sender:
    mov rdi, r12
    lea rsi, [r13+56]
    call evm_host_account
    test rdx, rdx
    jnz .ehcall_backend_error
    mov rbp, rax
    mov [rsp+432], rbp
    lea rdi, [rbp+48]
    lea rsi, [r13+104]
    mov ecx, 32
    repe cmpsb
    ja .ehcall_balance
    cmp qword ptr [rbp+40], -1
    je .ehcall_nonce
    mov rdi, r12
    lea rsi, [rbp+40]
    mov edx, 8
    call evm_host_journal
    test rax, rax
    jnz .ehcall_fatal
    mov rbx, [rbp+40]
    inc qword ptr [rbp+40]
    cmp qword ptr [r13], 5
    je .ehcall_create2_addr
    mov byte ptr [rsp+257], 0x94
    lea rdi, [rsp+258]
    lea rsi, [r13+56]
    mov ecx, 20
    rep movsb
    mov rdi, rbx
    lea rsi, [rsp+278]
    call rlp_u64
    lea rsi, [rax+22]
    add eax, 0xd5
    mov [rsp+256], al
    lea rdi, [rsp+256]
    lea rdx, [rsp+368]
    call keccak256
    jmp .ehcall_created_address
.ehcall_create2_addr:
    mov byte ptr [rsp+256], 0xff
    lea rdi, [rsp+257]
    lea rsi, [r13+56]
    mov ecx, 20
    rep movsb
    lea rsi, [r13+152]
    mov ecx, 32
    rep movsb
    mov rdi, [r13+136]
    mov rsi, [r13+144]
    lea rdx, [rsp+309]
    call keccak256
    lea rdi, [rsp+256]
    mov esi, 85
    lea rdx, [rsp+368]
    call keccak256
.ehcall_created_address:
    lea rax, [rsp+380]
    mov [rsp+416], rax
    lea rdi, [r14+40]
    mov rsi, rax
    mov ecx, 20
    rep movsb
    mov rdi, r12
    mov rsi, [rsp+416]
    lea rdx, [rsp+408]
    call evm_host_account_access
    test rax, rax
    jnz .ehcall_fatal
    # The creator nonce and created-address warmth survive a failed creation.
    mov r15, [r12+104]
    mov [rsp+448], r15
    mov rdi, r12
    mov rsi, [rsp+416]
    call evm_host_account
    test rdx, rdx
    jnz .ehcall_backend_error
    mov rbx, rax
    mov [rsp+424], rbx
    cmp qword ptr [rbx+40], 0
    jne .ehcall_collision
    cmp qword ptr [rbx+32], 0
    je .ehcall_create_prepare
    lea rdi, [rbx+112]
    lea rsi, [rip+evm_empty_code_hash]
    mov ecx, 32
    repe cmpsb
    jne .ehcall_collision
    lea rdi, [rbx+80]
    lea rsi, [rip+.eh_empty_trie]
    mov ecx, 32
    repe cmpsb
    jne .ehcall_collision
.ehcall_create_prepare:
    mov rdi, r12
    lea rsi, [rbx+32]
    mov edx, 160
    call evm_host_journal
    test rax, rax
    jnz .ehcall_fatal
    mov qword ptr [rbx+32], 1
    mov qword ptr [rbx+40], 1
    mov qword ptr [rbx+144], 0
    mov qword ptr [rbx+152], 0
    mov qword ptr [rbx+168], 1
    mov qword ptr [rbx+184], 1
    lea rdi, [rbx+112]
    lea rsi, [rip+evm_empty_code_hash]
    mov ecx, 4
    rep movsq
    mov rdi, r12
    mov rsi, [rsp+432]
    mov rdx, rbx
    lea rcx, [r13+104]
    call evm_host_transfer
    test rax, rax
    jnz .ehcall_fatal
    mov rax, [r13+136]
    mov [rsp+40], rax
    mov rax, [r13+144]
    mov [rsp+48], rax

.ehcall_run:
    mov rax, [r12+48]
    mov [rsp], rax
    mov rax, [r13+8]
    mov [rsp+8], rax
    mov rax, [r13+16]
    mov [rsp+16], rax
    mov rax, [r13+24]
    mov [rsp+24], rax
    lea rdi, [rsp+72]
    lea rsi, [r13+104]
    mov ecx, 4
    rep movsq
    lea rdi, [rsp+104]
    mov rsi, [rsp+416]
    mov ecx, 20
    rep movsb
    lea rdi, [rsp+128]
    lea rsi, [r13+56]
    mov ecx, 20
    rep movsb
    mov rax, [r12+40]
    mov [rsp+152], rax
    mov [rsp+160], r12
    lea rax, [rip+evm_host_callbacks]
    mov [rsp+168], rax
    mov rax, [r12+56]
    mov [rsp+176], rax
    mov rax, [r12+64]
    mov [rsp+184], rax
    mov qword ptr [rsp+456], 1
    mov rdi, rsp
    call evm_run
    mov [r14], rax
    mov rax, [rsp+24]
    mov [r14+8], rax
    mov rax, [rsp+32]
    mov [r14+16], rax
    mov rax, [rsp+216]
    mov [r14+64], rax
    cmp qword ptr [r14], 0
    jne .ehcall_copy_output
    cmp qword ptr [rsp+440], 0
    je .ehcall_copy_output
    mov rbx, [rsp+208]
    cmp rbx, [r12+72]
    ja .ehcall_code_size
    test rbx, rbx
    jz .ehcall_deposit
    cmp qword ptr [r12+48], 3
    jb .ehcall_deposit
    mov rax, [rsp+200]
    cmp byte ptr [rax], 0xef
    je .ehcall_invalid_code
.ehcall_deposit:
    imul rax, rbx, 200
    cmp [r14+8], rax
    jb .ehcall_oog
    sub [r14+8], rax
.ehcall_copy_output:
    cmp qword ptr [r14], 1
    ja .ehcall_release
    mov rbx, [rsp+208]
    test rbx, rbx
    jz .ehcall_set_created
    mov rdi, r12
    mov rsi, rbx
    call evm_host_alloc
    test rax, rax
    jz .ehcall_memory
    mov [r14+24], rax
    mov [r14+32], rbx
    mov rdi, rax
    mov rsi, [rsp+200]
    mov rcx, rbx
    rep movsb
.ehcall_set_created:
    cmp qword ptr [rsp+440], 0
    je .ehcall_release
    cmp qword ptr [r14], 0
    jne .ehcall_release
    mov rbx, [rsp+424]
    mov rax, [r14+24]
    mov [rbx+144], rax
    mov rax, [r14+32]
    mov [rbx+152], rax
    mov rdi, [r14+24]
    mov rsi, rax
    lea rdx, [rbx+112]
    call keccak256
    lea rdi, [r14+40]
    mov rsi, [rsp+416]
    mov ecx, 20
    rep movsb
.ehcall_release:
    mov rdi, rsp
    call evm_release
    mov qword ptr [rsp+456], 0
.ehcall_finish:
    cmp qword ptr [r14], 0
    je .ehcall_done
    mov rdi, r12
    mov rsi, [rsp+448]
    call evm_host_rollback
    test rax, rax
    jnz .ehcall_fatal_without_rollback
    jmp .ehcall_done

.ehcall_depth:
    mov qword ptr [r14], 17
    mov rax, [r13+24]
    mov [r14+8], rax
    jmp .ehcall_done
.ehcall_balance:
    mov qword ptr [r14], 15
    jmp .ehcall_finish
.ehcall_nonce:
    mov qword ptr [r14], 16
    jmp .ehcall_finish
.ehcall_collision:
    mov qword ptr [r14], 11
    jmp .ehcall_exception
.ehcall_static:
    mov qword ptr [r14], 9
    jmp .ehcall_exception
.ehcall_init_size:
    mov qword ptr [r14], 10
    jmp .ehcall_exception
.ehcall_code_size:
    mov qword ptr [r14], 12
    jmp .ehcall_exception
.ehcall_invalid_code:
    mov qword ptr [r14], 13
    jmp .ehcall_exception
.ehcall_oog:
    mov qword ptr [r14], 2
.ehcall_exception:
    mov qword ptr [r14+8], 0
    mov qword ptr [r14+16], 0
    cmp qword ptr [rsp+456], 0
    jne .ehcall_release
    jmp .ehcall_finish
.ehcall_bad:
    mov eax, 70
    jmp .ehcall_fatal
.ehcall_memory:
    mov eax, 67
    jmp .ehcall_fatal
.ehcall_backend_error:
    mov rax, rdx
.ehcall_fatal:
    mov [r14+64], rax
    cmp rax, 64
    jb .ehcall_host_error
    cmp rax, 70
    jbe .ehcall_set_fatal
.ehcall_host_error:
    mov eax, 64
.ehcall_set_fatal:
    mov [r14], rax
    mov qword ptr [r14+8], 0
    mov qword ptr [r14+16], 0
    mov qword ptr [r14+24], 0
    mov qword ptr [r14+32], 0
    cmp qword ptr [rsp+456], 0
    jne .ehcall_release
    jmp .ehcall_finish
.ehcall_fatal_without_rollback:
    mov qword ptr [r14], 70
    mov [r14+64], rax
.ehcall_done:
    mov rax, [rip+evm_call_trace_callback]
    test rax, rax
    jz .ehcall_return
    mov rdi, r12
    mov rsi, r13
    mov rdx, r14
    mov ecx, 1
    call rax
    test rax, rax
    jz .ehcall_return
    mov qword ptr [r14], 68
    mov qword ptr [r14+8], 0
    mov qword ptr [r14+16], 0
    mov qword ptr [r14+24], 0
    mov qword ptr [r14+32], 0
    mov qword ptr [r14+64], 68
    mov rdi, r12
    mov rsi, [rsp+448]
    call evm_host_rollback
    test rax, rax
    jz .ehcall_return
    mov qword ptr [r14], 70
    mov [r14+64], rax
.ehcall_return:
    xor eax, eax
    add rsp, 488
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

.section .data.rel.ro
.balign 8
.global evm_host_callbacks
evm_host_callbacks:
    .quad evm_host_account_access,evm_host_storage_access,evm_host_get_balance
    .quad evm_host_get_code_size,evm_host_get_code_hash,evm_host_copy_code
    .quad evm_host_is_empty,evm_host_get_storage,evm_host_set_storage
    .quad evm_host_get_transient,evm_host_set_transient,evm_host_emit_log
    .quad evm_host_selfdestruct,evm_host_call,evm_host_get_block_hash
.section .rodata
.eh_empty_trie:
    .byte 0x56,0xe8,0x1f,0x17,0x1b,0xcc,0x55,0xa6
    .byte 0xff,0x83,0x45,0xe6,0x92,0xc0,0xf8,0x6e
    .byte 0x5b,0x48,0xe0,0x1b,0x99,0x6c,0xad,0xc0
    .byte 0x01,0x62,0x2f,0xb5,0xe3,0x63,0xb4,0x21
.section .note.GNU-stack,"",@progbits
