.intel_syntax noprefix
.section .text
.global bor_virtual_hash, bor_virtual_tx_json, bor_virtual_tx_raw, bor_virtual_tx_raw_len

# Derive the conventional legacy Bor hash from the selected header. This is a
# naming rule only, never an inclusion/existence proof for a virtual record.
bor_virtual_hash:
    cmp qword ptr [rip+block_valid], 1
    jne .bv_hash_bad
    push r12
    sub rsp, 64
    mov r12, rdi
    mov rdi, rsp
    lea rsi, [rip+bv_prefix]
    mov ecx, 18
    rep movsb
    mov rax, [rip+block_number]
    bswap rax
    stosq
    lea rsi, [rip+block_hash]
    mov ecx, 4
    rep movsq
    mov rdi, rsp
    mov esi, 58
    mov rdx, r12
    call keccak256
    xor eax, eax
    add rsp, 64
    pop r12
    ret
.bv_hash_bad:
    mov eax, -1
    ret

# j_* output of the historical zero legacy transaction, after a matching
# ETH69 Bor record has been fetched. Return0/-1 unavailable/-2 output bound.
bor_virtual_tx_json:
    sub rsp, 8
    cmp qword ptr [rip+receipt_virtual_present], 1
    jne .bv_json_bad
    mov rdi, [rip+block_tx_count]
    call receipt_at
    test rax, rax
    jz .bv_json_bad
    test qword ptr [rax+88], 1
    jz .bv_json_bad
    lea rdi, [rip+bv_json_prefix]
    call j_text
    lea rdi, [rip+receipt_virtual_hash]
    mov esi, 32
    call j_data
    lea rdi, [rip+bv_blockhash]
    call j_text
    lea rdi, [rip+block_hash]
    mov esi, 32
    call j_data
    lea rdi, [rip+bv_blocknumber]
    call j_text
    mov rdi, [rip+block_number]
    call j_u64
    lea rdi, [rip+bv_index]
    call j_text
    mov rdi, [rip+block_tx_count]
    call j_u64
    mov edi, 125
    call j_char
    call j_finish
    test rax, rax
    js .bv_json_limit
    xor eax, eax
    jmp .bv_json_return
.bv_json_bad:
    mov eax, -1
    jmp .bv_json_return
.bv_json_limit:
    mov eax, -2
.bv_json_return:
    add rsp, 8
    ret

.section .rodata
bv_prefix: .ascii "matic-bor-receipt-"
bv_json_prefix: .asciz "{\"type\":\"0x0\",\"nonce\":\"0x0\",\"gasPrice\":\"0x0\",\"gas\":\"0x0\",\"value\":\"0x0\",\"input\":\"0x\",\"from\":\"0x0000000000000000000000000000000000000000\",\"to\":\"0x0000000000000000000000000000000000000000\",\"v\":\"0x0\",\"r\":\"0x0\",\"s\":\"0x0\",\"hash\":"
bv_blockhash: .asciz ",\"blockHash\":"
bv_blocknumber: .asciz ",\"blockNumber\":"
bv_index: .asciz ",\"transactionIndex\":"
bor_virtual_tx_raw:
    .byte 0xdd,0x80,0x80,0x80,0x94
    .zero 20
    .byte 0x80,0x80,0x80,0x80,0x80
bor_virtual_tx_raw_len: .quad 30
.section .note.GNU-stack,"",@progbits
