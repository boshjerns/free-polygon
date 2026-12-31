.intel_syntax noprefix
.section .text
.global block_rpc, block_select, block_json, block_transaction_json, block_virtual_prepare

# block_select(JSON selector, hash_flag) -> 1 found, 0 absent,
# -32602 invalid selector, -32000 peer/finality unavailable.
block_select:
    push r12
    mov r12, rdi
    test esi, esi
    jz .bs_number
    lea rsi, [rip+select_hash]
    mov edx, 32
    call json_hex
    cmp eax, 32
    jne .bs_params
    lea rdi, [rip+select_hash]
    call block_by_hash
    jmp .bs_result
.bs_number:
    lea rsi, [rip+bs_latest]
    call json_streq
    test eax, eax
    jnz .bs_latest
    mov rdi, r12
    lea rsi, [rip+bs_earliest]
    call json_streq
    test eax, eax
    jnz .bs_genesis
    mov rdi, r12
    lea rsi, [rip+bs_pending]
    call json_streq
    test eax, eax
    # Match the disk-free reference: pending selects the latest mined root.
    jnz .bs_latest
    mov rdi, r12
    lea rsi, [rip+bs_safe]
    call json_streq
    test eax, eax
    jnz .bs_unavailable
    mov rdi, r12
    lea rsi, [rip+bs_finalized]
    call json_streq
    test eax, eax
    jnz .bs_unavailable
    mov rdi, r12
    call json_u64
    test edx, edx
    js .bs_params
    mov rdi, rax
    jmp .bs_fetch_number
.bs_latest:
    call chain_fresh
    test eax, eax
    js .bs_unavailable
    mov rdi, [rip+eth_head_number]
    jmp .bs_fetch_number
.bs_genesis:
    xor edi, edi
.bs_fetch_number:
    call block_by_number
.bs_result:
    test rax, rax
    js .bs_unavailable
    pop r12
    ret
.bs_params:
    mov rax, -32602
    pop r12
    ret
.bs_unavailable:
    mov rax, -32000
    pop r12
    ret

# Called with initialized j_* writer. Kinds 20/21=block number/hash,
# 22/23=transaction count, 24/25=uncle count. Returns 0 or JSON-RPC error.
block_rpc:
    push rbp
    push rbx
    push r12
    push r13
    mov r12, rdi
    mov r13, rsi
    xor ebp, ebp
    cmp qword ptr [rip+chain_active], 1
    jne .bq_unavailable
    mov ebx, 1
    cmp r12d, 26
    jae .bq_index_param
    cmp r12d, 22
    jae .bq_count_params
    mov rdi, r13
    mov esi, 1
    call json_param
    test rax, rax
    jz .bq_params
    cmp qword ptr [rax], 102
    je .bq_boolean_ok
    cmp qword ptr [rax], 116
    jne .bq_params
    mov ebp, 1
.bq_boolean_ok:
    mov ebx, 2
    jmp .bq_count_params
.bq_index_param:
    mov rdi, r13
    mov esi, 1
    call json_param
    mov rdi, rax
    call json_u64
    test edx, edx
    js .bq_params
    mov rbp, rax
    mov ebx, 2
.bq_count_params:
    mov rdi, r13
    mov esi, ebx
    call json_param
    test rax, rax
    jnz .bq_params
    mov rdi, r13
    xor esi, esi
    call json_param
    test rax, rax
    jz .bq_params
    mov rdi, rax
    mov rsi, r12
    and esi, 1
    call block_select
    test rax, rax
    js .bq_return
    jz .bq_null
    call block_body
    test eax, eax
    js .bq_unavailable
    cmp r12d, 24
    jb .bq_prepare_virtual
    cmp r12d, 26
    jb .bq_dispatch
    cmp rbp, [rip+block_tx_count]
    jb .bq_dispatch
.bq_prepare_virtual:
    call block_virtual_prepare
    test eax, eax
    js .bq_unavailable
.bq_dispatch:
    cmp r12d, 26
    jae .bq_transaction
    cmp r12d, 22
    jb .bq_block
    cmp r12d, 24
    jae .bq_uncle_count
    mov rdi, [rip+block_tx_count]
    add rdi, [rip+receipt_virtual_present]
    jmp .bq_count
.bq_uncle_count:
    mov rdi, [rip+block_uncle_count]
.bq_count:
    call j_u64
    jmp .bq_good
.bq_block:
    mov rdi, rbp
    call block_json
    test rax, rax
    js .bq_unavailable
    jmp .bq_good
.bq_transaction:
    cmp rbp, [rip+block_tx_count]
    jb .bq_canonical_transaction
    ja .bq_null
    cmp qword ptr [rip+receipt_virtual_present], 1
    jne .bq_null
    cmp r12d, 28
    jb .bq_virtual_json
    lea rdi, [rip+bor_virtual_tx_raw]
    mov rsi, [rip+bor_virtual_tx_raw_len]
    call j_data
    jmp .bq_good
.bq_virtual_json:
    call bor_virtual_tx_json
    test eax, eax
    js .bq_unavailable
    jmp .bq_good
.bq_canonical_transaction:
    cmp r12d, 28
    jae .bq_raw_transaction
    mov rdi, rbp
    call block_transaction_json
    test eax, eax
    js .bq_unavailable
    jmp .bq_good
.bq_raw_transaction:
    mov rax, rbp
    shl rax, 4
    lea rdx, [rip+block_tx_entries]
    mov rdi, [rdx+rax]
    mov rsi, [rdx+rax+8]
    call j_data
    jmp .bq_good
.bq_null:
    lea rdi, [rip+block_null]
    call j_text
.bq_good:
    xor eax, eax
    jmp .bq_return
.bq_params:
    mov rax, -32602
    jmp .bq_return
.bq_unavailable:
    mov rax, -32000
.bq_return:
    mov r12, rax
    call receipt_release
    mov rax, r12
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# Ordinary body commitments exclude the pre-Madhugiri virtual transaction.
# Complete legacy block JSON/counts therefore require the ETH69 peer record.
# The genesis block has no state-sync events. Modern bodies include type0x7f.
block_virtual_prepare:
    sub rsp, 8
    call receipt_release
    cmp qword ptr [rip+block_number], 80084800
    jae .bvp_good
    cmp qword ptr [rip+block_number], 0
    je .bvp_good
    cmp qword ptr [rip+peer_eth_version], 69
    jne .bvp_bad
    call receipt_fetch
    jmp .bvp_return
.bvp_good:
    xor eax, eax
    jmp .bvp_return
.bvp_bad:
    mov eax, -1
.bvp_return:
    add rsp, 8
    ret

# Append a block with transaction hashes or decoded transaction objects.
block_json:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    mov rbp, rdi
    cmp qword ptr [rip+block_body_valid], 1
    jne .bj_bad
.bj_begin:
    lea rdi, [rip+block_start]
    call j_text
    lea rdi, [rip+block_hash]
    mov esi, 32
    call j_data
    xor r12d, r12d
    lea r13, [rip+block_fields]
    lea r14, [rip+block_json_fields]
.bj_field:
    mov rdi, [r14]
    call j_text
    mov rdi, [r13]
    mov rsi, [r13+8]
    cmp qword ptr [r14+8], 0
    jne .bj_quantity
    call j_data
    jmp .bj_next
.bj_quantity:
    call j_quantity
.bj_next:
    add r13, 16
    add r14, 16
    inc r12
    cmp r12, [rip+block_field_count]
    jb .bj_field
    lea rdi, [rip+block_size_key]
    call j_text
    mov rdi, [rip+block_encoded_size]
    call j_u64
    lea rdi, [rip+block_tx_key]
    call j_text
.bj_full_transactions:
    mov edi, '['
    call j_char
    xor r12d, r12d
.bj_full_tx:
    cmp r12, [rip+block_tx_count]
    jae .bj_full_done
    test r12, r12
    jz .bj_full_value
    mov edi, ','
    call j_char
.bj_full_value:
    test rbp, rbp
    jnz .bj_full_decode
    mov rax, r12
    shl rax, 5
    lea rdi, [rip+block_tx_hashes]
    add rdi, rax
    mov esi, 32
    call j_data
    jmp .bj_full_next
.bj_full_decode:
    mov rdi, r12
    call block_transaction_json
    test eax, eax
    js .bj_bad
.bj_full_next:
    inc r12
    jmp .bj_full_tx
.bj_full_done:
    cmp qword ptr [rip+receipt_virtual_present], 1
    jne .bj_transactions_done
    test r12, r12
    jz .bj_virtual
    mov edi, ','
    call j_char
.bj_virtual:
    test rbp, rbp
    jnz .bj_virtual_full
    lea rdi, [rip+receipt_virtual_hash]
    mov esi, 32
    call j_data
    jmp .bj_transactions_done
.bj_virtual_full:
    call bor_virtual_tx_json
    test eax, eax
    js .bj_bad
.bj_transactions_done:
    mov edi, ']'
    call j_char
.bj_uncles:
    lea rdi, [rip+block_uncle_key]
    call j_text
    lea rdi, [rip+block_uncle_hashes]
    mov rsi, [rip+block_uncle_count]
    call .bj_hash_array
    cmp qword ptr [rip+block_field_count], 17
    jb .bj_end
    lea rdi, [rip+block_withdrawal_key]
    call j_text
    xor r12d, r12d
    lea r13, [rip+block_withdrawal_entries]
.bj_withdrawal:
    cmp r12, [rip+block_withdrawal_count]
    jae .bj_withdrawals_done
    test r12, r12
    jz .bj_withdrawal_value
    mov edi, ','
    call j_char
.bj_withdrawal_value:
    mov rdi, [r13]
    mov rsi, [r13+8]
    call rlp_view
    mov rbp, rax
    mov r14, rdx
    xor ebx, ebx
.bj_withdrawal_field:
    lea rax, [rip+withdrawal_keys]
    mov rdi, [rax+rbx*8]
    call j_text
    mov rdi, rbp
    mov rsi, r14
    mov edx, ebx
    call rlp_nth
    mov rdi, rax
    mov rsi, rdx
    cmp ebx, 2
    je .bj_withdrawal_address
    call j_quantity
    jmp .bj_withdrawal_next
.bj_withdrawal_address:
    call j_data
.bj_withdrawal_next:
    inc ebx
    cmp ebx, 4
    jb .bj_withdrawal_field
    mov edi, '}'
    call j_char
    add r13, 16
    inc r12
    jmp .bj_withdrawal
.bj_withdrawals_done:
    mov edi, ']'
    call j_char
.bj_end:
    mov edi, '}'
    call j_char
    xor eax, eax
    jmp .bj_return
.bj_bad:
    mov rax, -1
.bj_return:
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.bj_hash_array:
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rsi
    xor r14d, r14d
    mov edi, '['
    call j_char
.bha_loop:
    cmp r14, r13
    jae .bha_end
    test r14, r14
    jz .bha_value
    mov edi, ','
    call j_char
.bha_value:
    mov rdi, r12
    mov esi, 32
    call j_data
    add r12, 32
    inc r14
    jmp .bha_loop
.bha_end:
    mov edi, ']'
    call j_char
    pop r14
    pop r13
    pop r12
    ret

# Decode a transaction from the verified selected body, then append its JSON.
# Caller must bounds-check index. Public sender fields of StateSync are handled
# by tx_json according to Bor's system transaction representation.
block_transaction_json:
    cmp rdi, [rip+block_tx_count]
    je bor_virtual_tx_json
    ja .btj_oob
    push r12
    mov r12, rdi
    shl rdi, 4
    lea rax, [rip+block_tx_entries]
    mov rsi, [rax+rdi+8]
    mov rdi, [rax+rdi]
    lea rdx, [rip+block_tx_context]
    call tx_decode
    test eax, eax
    js .btj_bad
    lea rsi, [rip+block_hash]
    lea rdi, [rip+block_tx_location]
    mov ecx, 4
    rep movsq
    mov rax, [rip+block_number]
    mov [rip+block_tx_location+32], rax
    mov [rip+block_tx_location+40], r12
    mov qword ptr [rip+block_tx_location+48], 0
    cmp qword ptr [rip+block_field_count], 16
    jb .btj_render
    lea rdi, [rip+block_basefee]
    xor eax, eax
    mov ecx, 4
    rep stosq
    mov rcx, [rip+block_fields+15*16+8]
    sub rdi, rcx
    mov rsi, [rip+block_fields+15*16]
    rep movsb
    lea rax, [rip+block_basefee]
    mov [rip+block_tx_location+48], rax
.btj_render:
    lea rdi, [rip+block_tx_context]
    lea rsi, [rip+block_tx_location]
    call tx_json
    pop r12
    ret
.btj_bad:
    mov eax, -1
    pop r12
    ret
.btj_oob:
    mov eax, -1
    ret

.section .rodata
bs_latest: .asciz "latest"
bs_earliest: .asciz "earliest"
bs_pending: .asciz "pending"
bs_safe: .asciz "safe"
bs_finalized: .asciz "finalized"
block_null: .asciz "null"
block_start: .asciz "{\"hash\":"
block_size_key: .asciz ",\"size\":"
block_tx_key: .asciz ",\"transactions\":"
block_uncle_key: .asciz ",\"uncles\":"
block_withdrawal_key: .asciz ",\"withdrawals\":["
.macro BF symbol, name
\symbol: .asciz ",\"\name\":"
.endm
BF bf_parent, parentHash
BF bf_uncles, sha3Uncles
BF bf_miner, miner
BF bf_state, stateRoot
BF bf_txs, transactionsRoot
BF bf_receipts, receiptsRoot
BF bf_bloom, logsBloom
BF bf_difficulty, difficulty
BF bf_number, number
BF bf_gaslimit, gasLimit
BF bf_gasused, gasUsed
BF bf_timestamp, timestamp
BF bf_extra, extraData
BF bf_mix, mixHash
BF bf_nonce, nonce
BF bf_basefee, baseFeePerGas
BF bf_withdrawal, withdrawalsRoot
BF bf_blobused, blobGasUsed
BF bf_blobexcess, excessBlobGas
BF bf_beacon, parentBeaconBlockRoot
BF bf_requests, requestsHash
withdrawal_index: .asciz "{\"index\":"
withdrawal_validator: .asciz ",\"validatorIndex\":"
withdrawal_address: .asciz ",\"address\":"
withdrawal_amount: .asciz ",\"amount\":"
.align 8
withdrawal_keys: .quad withdrawal_index,withdrawal_validator,withdrawal_address,withdrawal_amount
block_json_fields:
    .quad bf_parent,0,bf_uncles,0,bf_miner,0,bf_state,0,bf_txs,0,bf_receipts,0
    .quad bf_bloom,0,bf_difficulty,1,bf_number,1,bf_gaslimit,1,bf_gasused,1
    .quad bf_timestamp,1,bf_extra,0,bf_mix,0,bf_nonce,0,bf_basefee,1
    .quad bf_withdrawal,0,bf_blobused,1,bf_blobexcess,1,bf_beacon,0,bf_requests,0
.section .bss
select_hash: .skip 32
block_tx_context: .skip 0x500
block_tx_location: .skip 56
block_basefee: .skip 32
.section .note.GNU-stack,"",@progbits
