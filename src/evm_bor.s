.intel_syntax noprefix
.section .text
.global evm_bor_transfer_log, evm_bor_trace_callback

# (host,from-record,to-record,valueBE32,beforeBalances64) -> 0/fatal.
# Polygon native transfer log; balance snapshots are public execution state.
# Called only for CALL/CREATE movements, never SELFDESTRUCT or fee settlement.
evm_bor_transfer_log:
    mov rax, [rdi+40]
    test rax, rax
    jz .ebt_no
    cmp qword ptr [rax+168], 137
    jne .ebt_no
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 296
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
    mov rbp, r8
    mov rdi, rsp
    xor eax, eax
    mov ecx, 36
    rep stosq
    mov rdi, rsp
    lea rsi, [rip+ebt_signature]
    mov ecx, 4
    rep movsq
    mov word ptr [rsp+62], 0x1010
    lea rdi, [rsp+76]
    lea rsi, [r13+8]
    mov ecx, 20
    rep movsb
    lea rdi, [rsp+108]
    lea rsi, [r14+8]
    mov ecx, 20
    rep movsb
    lea rdi, [rsp+128]
    mov rsi, r15
    mov ecx, 4
    rep movsq
    mov rsi, rbp
    mov ecx, 8
    rep movsq
    lea rsi, [r13+48]
    mov ecx, 4
    rep movsq
    lea rsi, [r14+48]
    mov ecx, 4
    rep movsq
    mov rdi, r12
    lea rsi, [rip+ebt_address]
    lea rdx, [rsp+128]
    mov ecx, 160
    mov r8, rsp
    mov r9d, 4
    call evm_host_emit_log
    test rax, rax
    jnz .ebt_done
    mov rax, [rip+evm_bor_trace_callback]
    test rax, rax
    jz .ebt_no_hook
    mov rdi, r12
    mov rsi, [r12+112]
    call rax
    test rax, rax
    jz .ebt_done
    mov eax, 68
    jmp .ebt_done
.ebt_no_hook:
    xor eax, eax
.ebt_done:
    add rsp, 296
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.ebt_no:
    xor eax, eax
    ret
.section .rodata
ebt_signature:
    .byte 0xe6,0x49,0x7e,0x3e,0xe5,0x48,0xa3,0x37
    .byte 0x21,0x36,0xaf,0x2f,0xcb,0x06,0x96,0xdb
    .byte 0x31,0xfc,0x6c,0xf2,0x02,0x60,0x70,0x76
    .byte 0x45,0x06,0x8b,0xd3,0xfe,0x97,0xf3,0xc4
ebt_address: .zero 18
    .byte 0x10,0x10
.section .bss
.balign 8
# Optional serialized hook, only for native Bor logs (not opcode LOG).
# (host,logrecord*)->0/nonzero work abort. Borrowed pointer lifetime is host.
evm_bor_trace_callback: .skip 8
.section .note.GNU-stack,"",@progbits
