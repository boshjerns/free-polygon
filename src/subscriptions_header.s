.intel_syntax noprefix
.section .text
.global subscriptions_header_json

# Format the selected, validated header only. No block body is required or
# fabricated. Bor Header.MarshalJSON includes null for absent optional fields.
subscriptions_header_json:
    push r12
    push r13
    push r14
    cmp qword ptr [rip+block_valid], 1
    jne .sh_bad
    lea rdi, [rip+sh_start]
    call j_text
    lea rdi, [rip+block_hash]
    mov esi, 32
    call j_data
    xor r12d, r12d
    lea r13, [rip+block_fields]
    lea r14, [rip+sh_fields]
.sh_field:
    movsxd rdi, dword ptr [r14+r12*8]
    add rdi, r14
    call j_text
    cmp r12, [rip+block_field_count]
    jae .sh_null
    mov rax, r12
    shl rax, 4
    mov rdi, [r13+rax]
    mov rsi, [r13+rax+8]
    cmp dword ptr [r14+r12*8+4], 0
    jne .sh_quantity
    call j_data
    jmp .sh_next
.sh_quantity:
    call j_quantity
    jmp .sh_next
.sh_null:
    lea rdi, [rip+sh_null]
    call j_text
.sh_next:
    inc r12
    cmp r12, 21
    jb .sh_field
    mov edi, 125
    call j_char
    call j_finish
    test rax, rax
    js .sh_limit
    xor eax, eax
    jmp .sh_return
.sh_bad:
    mov rax, -32000
    jmp .sh_return
.sh_limit:
    mov rax, -32005
.sh_return:
    pop r14
    pop r13
    pop r12
    ret
.section .rodata
sh_start: .asciz "{\"hash\":"
sh_null: .asciz "null"
.macro SH symbol,name
\symbol: .asciz ",\"\name\":"
.endm
SH sh_parent,parentHash
SH sh_uncles,sha3Uncles
SH sh_miner,miner
SH sh_state,stateRoot
SH sh_txs,transactionsRoot
SH sh_receipts,receiptsRoot
SH sh_bloom,logsBloom
SH sh_difficulty,difficulty
SH sh_number,number
SH sh_gaslimit,gasLimit
SH sh_gasused,gasUsed
SH sh_time,timestamp
SH sh_extra,extraData
SH sh_mix,mixHash
SH sh_nonce,nonce
SH sh_basefee,baseFeePerGas
SH sh_withdrawal,withdrawalsRoot
SH sh_blobused,blobGasUsed
SH sh_blobexcess,excessBlobGas
SH sh_beacon,parentBeaconBlockRoot
SH sh_requests,requestsHash
.balign 8
sh_fields:
    .long sh_parent-sh_fields,0,sh_uncles-sh_fields,0,sh_miner-sh_fields,0
    .long sh_state-sh_fields,0,sh_txs-sh_fields,0,sh_receipts-sh_fields,0
    .long sh_bloom-sh_fields,0,sh_difficulty-sh_fields,1,sh_number-sh_fields,1
    .long sh_gaslimit-sh_fields,1,sh_gasused-sh_fields,1,sh_time-sh_fields,1
    .long sh_extra-sh_fields,0,sh_mix-sh_fields,0,sh_nonce-sh_fields,0
    .long sh_basefee-sh_fields,1,sh_withdrawal-sh_fields,0,sh_blobused-sh_fields,1
    .long sh_blobexcess-sh_fields,1,sh_beacon-sh_fields,0,sh_requests-sh_fields,0
.section .note.GNU-stack,"",@progbits
