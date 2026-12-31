.intel_syntax noprefix
.section .text
.global execution_block_reset, execution_block_parse, execution_block_apply
.global execution_block_flags
execution_block_reset:
    mov qword ptr [rip+execution_block_flags], 0
    ret
execution_block_parse:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 32
    test rdi, rdi
    jz .xbp_ok
    cmp qword ptr [rdi], 110
    je .xbp_ok
    cmp qword ptr [rdi], 123
    jne .xbp_invalid
    mov r13, [rdi+24]
    lea r12, [rdi+32]
    xor r15d, r15d
.xbp_field:
    cmp r12, r13
    jae .xbp_ok
    mov r14, [r12+24]
    xor ebx, ebx
.xbp_find:
    mov rdi, r12
    lea rax, [rip+xbp_names]
    movsxd rsi, dword ptr [rax+rbx*4]
    add rsi, rax
    call json_streq
    test eax, eax
    jnz .xbp_found
    inc ebx
    cmp ebx, 10
    jb .xbp_find
    jmp .xbp_next
.xbp_found:
    bt r15, rbx
    jc .xbp_invalid
    bts r15, rbx
    cmp qword ptr [r14], 110
    je .xbp_next
    cmp ebx, 8
    jae .xbp_unsupported
    cmp ebx, 4
    je .xbp_address
    cmp ebx, 6
    je .xbp_random
    cmp ebx, 0
    je .xbp_u64
    cmp ebx, 2
    je .xbp_u64
    cmp ebx, 3
    je .xbp_u64
    mov rdi, r14
    mov rsi, rbx
    shl rsi, 5
    lea rax, [rip+xbp_values]
    add rsi, rax
    call execution_quantity
    test eax, eax
    jnz .xbp_invalid
    jmp .xbp_mark
.xbp_u64:
    mov rdi, r14
    call json_u64
    test edx, edx
    jnz .xbp_invalid
    mov rcx, rbx
    shl rcx, 5
    lea rdx, [rip+xbp_values]
    mov [rdx+rcx], rax
    jmp .xbp_mark
.xbp_address:
    mov edx, 20
    jmp .xbp_hex
.xbp_random:
    mov edx, 32
.xbp_hex:
    mov [rsp], rdx
    mov rdi, r14
    mov rsi, rbx
    shl rsi, 5
    lea rax, [rip+xbp_values]
    add rsi, rax
    call json_hex
    cmp rax, [rsp]
    jne .xbp_invalid
.xbp_mark:
    bts [rip+execution_block_flags], rbx
.xbp_next:
    mov r12, [r14+24]
    jmp .xbp_field
.xbp_ok:
    xor eax, eax
    jmp .xbp_return
.xbp_invalid:
    mov eax, -32602
    jmp .xbp_return
.xbp_unsupported:
    mov eax, -32000
.xbp_return:
    add rsp, 32
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# Number,difficulty,time,gasLimit,feeRecipient,baseFee. Polygon deliberately
# retains DIFFICULTY and has no blob opcodes; prevRandao/blobBaseFee are parsed
# context properties with no observable opcode effect on this chain.
execution_block_apply:
    mov r8, rdi
    xor r9d, r9d
    lea r10, [rip+xbp_offsets]
    lea r11, [rip+xbp_sizes]
    lea rdx, [rip+xbp_values]
.xba_next:
    cmp r9, 6
    jae .xba_done
    bt [rip+execution_block_flags], r9
    jnc .xba_advance
    mov rsi, r9
    shl rsi, 5
    add rsi, rdx
    movzx edi, word ptr [r10+r9*2]
    add rdi, r8
    movzx ecx, byte ptr [r11+r9]
    rep movsb
.xba_advance:
    inc r9
    jmp .xba_next
.xba_done:
    ret
.section .rodata
xbp_names:
    .long xbp_number-xbp_names,xbp_difficulty-xbp_names,xbp_time-xbp_names,xbp_gas-xbp_names
    .long xbp_recipient-xbp_names,xbp_basefee-xbp_names,xbp_random-xbp_names,xbp_blobfee-xbp_names
    .long xbp_beacon-xbp_names,xbp_withdrawals-xbp_names
xbp_number: .asciz "number"
xbp_difficulty: .asciz "difficulty"
xbp_time: .asciz "time"
xbp_gas: .asciz "gasLimit"
xbp_recipient: .asciz "feeRecipient"
xbp_basefee: .asciz "baseFeePerGas"
xbp_random: .asciz "prevRandao"
xbp_blobfee: .asciz "blobBaseFee"
xbp_beacon: .asciz "beaconRoot"
xbp_withdrawals: .asciz "withdrawals"
xbp_offsets: .word 400,336,408,416,280,368
xbp_sizes: .byte 8,32,8,8,20,32
.section .bss
.balign 16
execution_block_flags: .quad 0
xbp_values: .skip 8*32
.section .note.GNU-stack,"",@progbits
