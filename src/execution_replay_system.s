.intel_syntax noprefix
.section .text
.global execution_replay_prelude
# host,targetFields,targetCount -> 0/fatal. These are real system EVM calls on
# the parent overlay, no sender nonce or gas purchase. Bor Finalize changes occur
# after ordinary txs and therefore are not part of their prefix prestate.
execution_replay_prelude:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 272
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, [r12+40]
    lea rsi, [rip+er_system]
    mov rdi, r15
    mov ecx, 20
    rep movsb
    lea rdi, [r15+48]
    xor eax, eax
    mov ecx, 4
    rep stosq
    cmp r14, 20
    jb .ersys_history
    mov rdx, [r13+19*16]
    cmp qword ptr [r13+19*16+8], 32
    jne .ersys_bad
    lea rsi, [rip+er_beacon]
    call .ersys_call
    cmp rax, 64
    jae .ersys_return
    mov rdi, r12
    call execution_replay_finalize
.ersys_history:
    cmp qword ptr [r12+48], 6
    jb .ersys_good
    mov rdx, [r13]
    lea rsi, [rip+er_history]
    call .ersys_call
    test rax, rax
    jnz .ersys_error
    mov rdi, r12
    call execution_replay_finalize
.ersys_good:
    xor eax, eax
    jmp .ersys_return
.ersys_error:
    cmp rax, 64
    jae .ersys_return
.ersys_bad:
    mov eax, 64
.ersys_return:
    add rsp, 272
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
# Uses parent frame rsp+8 as msg after this private call's return address.
.ersys_call:
    push rbx
    sub rsp, 16
    mov rbx, rsi
    mov [rsp], rdx
    lea rdi, [rsp+32]
    xor eax, eax
    mov ecx, 32
    rep stosq
    mov qword ptr [rsp+32+24], 30000000
    lea rdi, [rsp+32+32]
    mov rsi, rbx
    mov ecx, 20
    rep movsb
    lea rdi, [rsp+32+56]
    lea rsi, [rip+er_system]
    mov ecx, 20
    rep movsb
    lea rdi, [rsp+32+80]
    mov rsi, rbx
    mov ecx, 20
    rep movsb
    mov rax, [rsp]
    mov [rsp+32+136], rax
    mov qword ptr [rsp+32+144], 32
    mov rdi, r12
    mov rsi, rbx
    lea rdx, [rsp+32+256]
    call evm_host_account_access
    test rax, rax
    jnz .ersys_call_return
    mov rdi, r12
    lea rsi, [rsp+32]
    lea rdx, [rsp+32+184]
    call evm_host_call
    test rax, rax
    jnz .ersys_call_return
    mov rax, [rsp+32+184]
.ersys_call_return:
    add rsp, 16
    pop rbx
    ret

.section .rodata
er_system: .fill 19,1,255
    .byte 254
er_beacon: .byte 0x00,0x0f,0x3d,0xf6,0xd7,0x32,0x80,0x7e,0xf1,0x31,0x9f,0xb7,0xb8,0xbb,0x85,0x22,0xd0,0xbe,0xac,0x02
er_history: .byte 0x00,0x00,0xf9,0x08,0x27,0xf1,0xc5,0x3a,0x10,0xcb,0x7a,0x02,0x33,0x5b,0x17,0x53,0x20,0x00,0x29,0x35
.section .note.GNU-stack,"",@progbits
