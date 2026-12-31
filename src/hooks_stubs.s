.intel_syntax noprefix
# Weak cross-module stubs so Core (Carbon 1), Mempool (Carbon 2), and
# Tx-Index (Carbon 3) assemble and link cleanly in parallel. Strong
# definitions in each owning module override these automatically.

.section .data
.weak fp_cfg_mode, fp_cfg_listen_ip, fp_cfg_listen_port
.weak fp_cfg_mempool_ip, fp_cfg_mempool_port
.weak fp_cfg_max_peers, fp_cfg_max_peers_per_ip
.weak fp_cfg_no_discovery, fp_cfg_mempool_cap
.weak fp_cfg_tx_index_dir, fp_cfg_tx_index_tail
.weak fp_cfg_rules_path, fp_cfg_log_level, fp_cfg_cors

.balign 8
fp_cfg_mode:             .quad 0
fp_cfg_listen_ip:        .long 0x0100007f
fp_cfg_listen_port:      .word 8545
.balign 4
fp_cfg_mempool_ip:       .long 0x0100007f
fp_cfg_mempool_port:     .word 0
.balign 8
fp_cfg_max_peers:        .quad 24
fp_cfg_max_peers_per_ip: .quad 2
fp_cfg_no_discovery:     .quad 0
fp_cfg_mempool_cap:      .quad 8192
fp_cfg_tx_index_dir:     .quad 0
fp_cfg_tx_index_tail:    .quad 0
fp_cfg_rules_path:       .quad 0
fp_cfg_log_level:        .quad 1
fp_cfg_cors:             .quad 1

.section .rodata
stub_mempool_json: .ascii "{\"enabled\":false}"
.equ stub_mempool_json_len, . - stub_mempool_json
stub_txindex_json: .ascii "{\"loaded\":false}"
.equ stub_txindex_json_len, . - stub_txindex_json

.section .text
# Carbon 2 weak hooks
.weak mempool_init, mempool_shutdown, mempool_on_peer_txs
.weak mempool_on_peer_hashes, mempool_on_block_confirmed
.weak mempool_ws_handle_msg, mempool_ws_on_close, mempool_tick
.weak mempool_status_json

# Carbon 1 weak pool callbacks
.weak pool_request_pooled_txs, pool_active_count, pool_snap_count
.weak pool_receipt_count, pool_broadcast_tx, pool_fetch_block_by_number

# Carbon 3 weak hooks
.weak txindex_open, txindex_close, txindex_is_open, txindex_lookup
.weak txindex_on_confirmed_block, txindex_cli_main, txindex_status_json

mempool_init:
mempool_on_peer_txs:
mempool_on_peer_hashes:
mempool_on_block_confirmed:
mempool_ws_handle_msg:
pool_active_count:
pool_snap_count:
pool_receipt_count:
pool_broadcast_tx:
txindex_is_open:
txindex_lookup:
txindex_on_confirmed_block:
    xor eax, eax
    ret

mempool_shutdown:
mempool_ws_on_close:
mempool_tick:
txindex_close:
    ret

pool_request_pooled_txs:
pool_fetch_block_by_number:
txindex_open:
txindex_cli_main:
    mov rax, -1
    ret

mempool_status_json:
    cmp rsi, stub_mempool_json_len
    jb .stub_zero
    push rsi
    lea rsi, [rip+stub_mempool_json]
    mov ecx, stub_mempool_json_len
    rep movsb
    pop rsi
    mov eax, stub_mempool_json_len
    ret

txindex_status_json:
    cmp rsi, stub_txindex_json_len
    jb .stub_zero
    push rsi
    lea rsi, [rip+stub_txindex_json]
    mov ecx, stub_txindex_json_len
    rep movsb
    pop rsi
    mov eax, stub_txindex_json_len
    ret

.stub_zero:
    xor eax, eax
    ret

.section .note.GNU-stack,"",@progbits
