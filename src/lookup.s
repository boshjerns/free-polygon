.intel_syntax noprefix
.section .text
.global lookup_rpc

# Kinds 50 transaction, 51 receipt, 52 raw transaction by hash.
# An optional second parameter supplies a containing block number/hash.
# Without an explicit block hint:
#   1. check warm commitment-verified tx_locator_get cache;
#   2. check active mempool pending_find;
#   3. if --tx-index is open (txindex_is_open == 1), query txindex_lookup for
#      candidate block numbers, fetch each candidate block from peers, verify
#      transactionsRoot via block_body, and compare the FULL 32-byte tx hash
#      before returning (discarding any 64-bit fingerprint collisions).
lookup_rpc:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 168
    mov r12, rdi
    mov r13, rsi
    cmp qword ptr [rip+chain_active], 1
    je .lq_chain_ok
    call pool_active_count
    test rax, rax
    jz .lq_unavailable
.lq_chain_ok:
    mov rdi, r13
    mov esi, 2
    call json_param
    test rax, rax
    jnz .lq_params
    mov rdi, r13
    xor esi, esi
    call json_param
    mov rdi, rax
    mov rsi, rsp
    mov edx, 32
    call json_hex
    cmp eax, 32
    jne .lq_params
    mov rdi, r13
    mov esi, 1
    call json_param
    test rax, rax
    jnz .lq_explicit
    mov rdi, rsp
    lea rsi, [rsp+32]
    call tx_locator_get
    test eax, eax
    jz .lq_pending
    mov rdi, [rsp+64]
    call .lq_fetch_block_header
    cmp rax, 1
    jne .lq_warm_miss
    lea rdi, [rsp+32]
    lea rsi, [rip+block_hash]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jz .lq_warm_miss
    jmp .lq_body
.lq_warm_miss:
    call txindex_is_open
    test eax, eax
    jz .lq_unavailable
.lq_pending:
    mov rdi, rsp
    call pending_find
    test rax, rax
    jz .lq_txindex
    cmp r12d, 51
    je .lq_null
    cmp r12d, 52
    je .lq_pending_raw
    mov rdi, rsp
    call pending_json
    cmp rax, 1
    jne .lq_limit
    jmp .lq_good
.lq_pending_raw:
    mov rdi, rsp
    call pending_raw
    test rax, rax
    jz .lq_unavailable
    mov rdi, rax
    mov rsi, rdx
    call j_data
    jmp .lq_good

.lq_txindex:
    call txindex_is_open
    test eax, eax
    jz .lq_unavailable
    mov rdi, rsp
    lea rsi, [rsp+104]
    mov edx, 8
    call txindex_lookup
    test rax, rax
    js .lq_unavailable
    jz .lq_null
    mov [rsp+80], rax
    mov qword ptr [rsp+88], 0
    mov qword ptr [rsp+96], 0
.lq_idx_loop:
    mov rbx, [rsp+88]
    cmp rbx, [rsp+80]
    jae .lq_idx_exhausted
    mov rdi, [rsp+104+rbx*8]
    call .lq_fetch_block_header
    test rax, rax
    js .lq_unavailable
    jz .lq_idx_missing_blk
    cmp qword ptr [rip+block_body_valid], 1
    je .lq_idx_scan
    call block_body
    test eax, eax
    js .lq_unavailable
.lq_idx_scan:
    xor ebp, ebp
    lea r14, [rip+block_tx_hashes]
.lq_idx_find:
    cmp rbp, [rip+block_tx_count]
    jae .lq_idx_virtual
    mov rdi, rsp
    mov rsi, r14
    mov edx, 32
    call bytes_equal
    test eax, eax
    jnz .lq_found
    add r14, 32
    inc rbp
    jmp .lq_idx_find
.lq_idx_virtual:
    cmp qword ptr [rip+block_number], 80084800
    jae .lq_idx_next
    lea rdi, [rsp+32]
    call bor_virtual_hash
    test eax, eax
    js .lq_idx_next
    mov rdi, rsp
    lea rsi, [rsp+32]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jz .lq_idx_next
    cmp qword ptr [rip+peer_eth_version], 69
    jne .lq_idx_missing_blk
    call receipt_fetch
    test eax, eax
    js .lq_unavailable
    cmp qword ptr [rip+receipt_virtual_present], 1
    je .lq_virtual_dispatch
    call receipt_release
    jmp .lq_idx_next
.lq_idx_missing_blk:
    mov qword ptr [rsp+96], 1
.lq_idx_next:
    inc qword ptr [rsp+88]
    jmp .lq_idx_loop
.lq_idx_exhausted:
    cmp qword ptr [rsp+96], 0
    jne .lq_unavailable
    jmp .lq_null

.lq_explicit:
    mov rdi, rax
    xor esi, esi
    cmp qword ptr [rax], 34
    jne .lq_params
    cmp qword ptr [rax+16], 68
    sete sil
    call block_select
    test rax, rax
    js .lq_return
    jz .lq_null
.lq_body:
    cmp qword ptr [rip+block_body_valid], 1
    je .lq_body_ready
    call block_body
    test eax, eax
    js .lq_unavailable
.lq_body_ready:
    xor ebp, ebp
    lea r14, [rip+block_tx_hashes]
.lq_find:
    cmp rbp, [rip+block_tx_count]
    jae .lq_virtual
    mov rdi, rsp
    mov rsi, r14
    mov edx, 32
    call bytes_equal
    test eax, eax
    jnz .lq_found
    add r14, 32
    inc rbp
    jmp .lq_find
.lq_virtual:
    cmp qword ptr [rip+block_number], 80084800
    jae .lq_null
    lea rdi, [rsp+32]
    call bor_virtual_hash
    test eax, eax
    js .lq_unavailable
    mov rdi, rsp
    lea rsi, [rsp+32]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jz .lq_null
    cmp qword ptr [rip+peer_eth_version], 69
    jne .lq_unavailable
    call receipt_fetch
    test eax, eax
    js .lq_unavailable
    cmp qword ptr [rip+receipt_virtual_present], 1
    jne .lq_null
.lq_virtual_dispatch:
    cmp r12d, 51
    je .lq_receipt_ready
    cmp r12d, 52
    je .lq_virtual_raw
    call bor_virtual_tx_json
    test eax, eax
    js .lq_unavailable
    jmp .lq_good
.lq_virtual_raw:
    lea rdi, [rip+bor_virtual_tx_raw]
    mov rsi, [rip+bor_virtual_tx_raw_len]
    call j_data
    jmp .lq_good
.lq_found:
    cmp r12d, 51
    je .lq_receipt
    cmp r12d, 52
    je .lq_raw
    mov rdi, rbp
    call block_transaction_json
    test eax, eax
    js .lq_unavailable
    jmp .lq_good
.lq_raw:
    mov rax, rbp
    shl rax, 4
    lea rdx, [rip+block_tx_entries]
    mov rdi, [rdx+rax]
    mov rsi, [rdx+rax+8]
    call j_data
    jmp .lq_good
.lq_receipt:
    call receipt_fetch
    test eax, eax
    js .lq_unavailable
.lq_receipt_ready:
    mov rdi, rbp
    call receipt_at
    test rax, rax
    jz .lq_unavailable
    mov rdi, rax
    mov rsi, rbp
    call receipt_json
    cmp eax, -2
    je .lq_limit
    test eax, eax
    js .lq_unavailable
    jmp .lq_good
.lq_null:
    lea rdi, [rip+lq_null]
    call j_text
.lq_good:
    xor eax, eax
    jmp .lq_return
.lq_params:
    mov rax, -32602
    jmp .lq_return
.lq_unavailable:
    mov rax, -32000
    jmp .lq_return
.lq_limit:
    mov rax, -32005
.lq_return:
    mov r12, rax
    call receipt_release
    mov rax, r12
    add rsp, 168
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# .lq_fetch_block_header(rdi=block_num) -> rax (1 found, 0 missing, -1 err)
# When chain_active == 1 AND peer_fd >= 0 (including inside pool_chain_rpc's
# borrowed peer), use block_by_number_remote directly so peer_fd remains
# borrowed for receipt_fetch. When peer_fd < 0 (unborrowed multi-peer pool),
# delegate to pool_fetch_block_by_number.
.lq_fetch_block_header:
    cmp qword ptr [rip+chain_active], 1
    jne .lq_fbh_pool
    cmp qword ptr [rip+peer_fd], 0
    jge block_by_number_remote
.lq_fbh_pool:
    push r12
    mov r12, rdi
    call pool_active_count
    test rax, rax
    jz .lq_fbh_none
    mov rdi, r12
    call pool_fetch_block_by_number
    pop r12
    ret
.lq_fbh_none:
    mov rax, -1
    pop r12
    ret

.section .rodata
lq_null: .asciz "null"
.section .note.GNU-stack,"",@progbits
