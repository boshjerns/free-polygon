.intel_syntax noprefix

# Multi-Peer Mempool Fan-In, Pre-Ecrecover Fast Parser, Pooled-Hash Deduplicator
# & Lazy secp256k1 Sender Recovery

.equ ANN_CAP, 4096
.equ ANN_SET_MASK, 4092
.equ ANN_STRIDE, 64
.equ ANN_HEDGE_MS, 75
.equ ANN_EXPIRY_MS, 10000

.section .text
.global mempool_on_peer_txs, mempool_on_peer_hashes
.global mempool_ingest_raw_tx, mempool_on_local_tx
.global mempool_ensure_sender, mempool_ann_tick, mempool_ann_clear
.global mempool_last_wire_ptr, mempool_last_wire_len

# Clear hash32 from in-flight NewPooledTransactionHashes announcement table.
mempool_ann_clear:
    cmp qword ptr [rip+mempool_ann_ptr], 0
    je .mac_ret
    mov eax, [rdi]
    and eax, ANN_SET_MASK
    shl rax, 6
    add rax, [rip+mempool_ann_ptr]
    mov ecx, 4
.mac_loop:
    cmp byte ptr [rax+0x31], 1
    jne .mac_next
    mov rdx, [rdi]
    cmp rdx, [rax]
    jne .mac_next
    mov rdx, [rdi+8]
    cmp rdx, [rax+8]
    jne .mac_next
    mov rdx, [rdi+16]
    cmp rdx, [rax+16]
    jne .mac_next
    mov rdx, [rdi+24]
    cmp rdx, [rax+24]
    jne .mac_next
    mov byte ptr [rax+0x31], 0
.mac_next:
    add rax, ANN_STRIDE
    dec ecx
    jnz .mac_loop
.mac_ret:
    ret

# Lazy secp256k1 sender recovery: only executed when a rule or matched subscriber
# actually needs `from`, caching result in both entry->from[20] and tx_sender_cache.
# mempool_ensure_sender(rdi=entry256_ptr) -> rax (0 ok, -1 invalid_sig)
mempool_ensure_sender:
    cmp byte ptr [rdi+0x7d], 1
    je .mes_fast_ok
    cmp qword ptr [rdi+0x20], 0
    je .mes_bad

    push r12
    mov r12, rdi
    lea rsi, [r12+0x80]
    call tx_sender_get
    test eax, eax
    jnz .mes_cache_hit

    sub rsp, 0x500
    mov rdi, [r12+0x20]
    mov rsi, [r12+0x28]
    mov rdx, rsp
    call tx_decode
    inc qword ptr [rip+mempool_stat_ecrecover_total]
    test eax, eax
    js .mes_decode_failed

    lea rsi, [rsp+0xa0]
    lea rdi, [r12+0x80]
    mov ecx, 20
    rep movsb
    mov byte ptr [r12+0x7d], 1
    add rsp, 0x500
    xor eax, eax
    pop r12
    ret

.mes_decode_failed:
    add rsp, 0x500
    mov rdi, r12
    call mempool_ring_remove_active
    mov rax, -1
    pop r12
    ret

.mes_cache_hit:
    mov byte ptr [r12+0x7d], 1
    xor eax, eax
    pop r12
    ret
.mes_fast_ok:
    xor eax, eax
    ret
.mes_bad:
    mov rax, -1
    ret

# Canonical RLP integer field -> right-aligned BE32 destination.
# rdi = field_slot24 {payload_ptr@0, payload_len@8, item_ptr@16}, rsi = out_be32
.mpf_uint256:
    mov r8, [rdi]
    mov r9, [rdi+8]
    mov rax, [rdi+16]
    cmp byte ptr [rax], 0xc0
    jae .mpfu_bad
    cmp r9, 32
    ja .mpfu_bad
    test r9, r9
    jz .mpfu_zero
    cmp byte ptr [r8], 0
    je .mpfu_bad
.mpfu_zero:
    mov rdi, rsi
    xor eax, eax
    mov ecx, 4
    rep stosq
    sub rdi, r9
    mov rsi, r8
    mov rcx, r9
    rep movsb
    xor eax, eax
    ret
.mpfu_bad:
    mov eax, -1
    ret

.mpf_u64:
    mov rax, [rdi+16]
    cmp byte ptr [rax], 0xc0
    jae .mpf64_bad
    mov rsi, [rdi+8]
    mov rdi, [rdi]
    jmp be_u64
.mpf64_bad:
    xor eax, eax
    mov edx, -1
    ret

# Fast Pre-Ecrecover Transaction Parser (NO secp256k1 point recovery!)
# Validates canonical RLP, Polygon chainId=137, fork activation, signature bounds,
# and extracts all fields into template256 (whose hash32 at +0x00 is already filled).
# .mpf_parse_pre(rdi=raw_ptr, rsi=raw_len, rdx=template256_ptr) -> eax (0 ok, -1 bad)
.mpf_parse_pre:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 488
    mov r12, rdx
    mov r13, rdi
    mov r14, rsi
    mov [rsp+464], rdi
    mov [rsp+472], rsi

    test r14, r14
    jz .mpp_bad
    cmp r14, 60000
    ja .mpp_bad

    # Zero template fields 0x20..0xff (preserve tx_hash[32] at 0x00..0x1f!)
    lea rdi, [r12+0x20]
    xor eax, eax
    mov ecx, 28
    rep stosq
    mov word ptr [r12+0x4c], -1
    mov word ptr [r12+0x4e], -1

    movzx eax, byte ptr [r13]
    lea r15, [rip+mpf_legacy_map]
    cmp eax, 0xc0
    jae .mpp_type_ready_legacy
    cmp eax, 1
    je .mpp_type1
    cmp eax, 2
    je .mpp_type2
    cmp eax, 4
    je .mpp_type4
    jmp .mpp_bad

.mpp_type_ready_legacy:
    mov dword ptr [r12+0x48], 0
    jmp .mpp_rlp

.mpp_type1:
    mov rdx, [rip+eth_head_number]
    test rdx, rdx
    jz .mpp_t1_ok
    cmp rdx, 14750000
    jb .mpp_bad
.mpp_t1_ok:
    lea r15, [rip+mpf_access_map]
    jmp .mpp_typed_adv

.mpp_type2:
    mov rdx, [rip+eth_head_number]
    test rdx, rdx
    jz .mpp_t2_ok
    cmp rdx, 23850000
    jb .mpp_bad
.mpp_t2_ok:
    lea r15, [rip+mpf_dynamic_map]
    jmp .mpp_typed_adv

.mpp_type4:
    mov rdx, [rip+eth_head_number]
    test rdx, rdx
    jz .mpp_t4_ok
    cmp rdx, 73440256
    jb .mpp_bad
.mpp_t4_ok:
    lea r15, [rip+mpf_setcode_map]

.mpp_typed_adv:
    mov [r12+0x48], eax
    inc r13
    dec r14
    jz .mpp_bad

.mpp_rlp:
    cmp qword ptr [rip+mempool_from_local_bridge], 1
    je .mpp_rlp_view_only
    mov rdi, r13
    mov rsi, r14
    call rlp_validate
    test eax, eax
    js .mpp_bad
.mpp_rlp_view_only:
    mov rdi, r13
    mov rsi, r14
    call rlp_view
    test rax, rax
    jz .mpp_bad
    cmp r8d, 1
    jne .mpp_bad
    cmp rcx, r14
    jne .mpp_bad

    mov r13, rax
    mov r14, rdx
    xor ebp, ebp
.mpp_fields:
    test r14, r14
    jz .mpp_fields_done
    cmp ebp, 13
    jae .mpp_bad
    mov rdi, r13
    mov rsi, r14
    call rlp_view
    test rax, rax
    jz .mpp_bad
    mov ebx, ebp
    shl ebx, 5
    mov [rsp + rbx], rax
    mov [rsp + rbx + 8], rdx
    mov [rsp + rbx + 16], r13
    mov [rsp + rbx + 24], rcx
    add r13, rcx
    sub r14, rcx
    inc ebp
    jmp .mpp_fields

.mpp_fields_done:
    movzx eax, byte ptr [r15+13]
    add eax, 3
    cmp eax, ebp
    jne .mpp_bad

    # Nonce (col 1) -> [r12+0x58]
    movzx eax, byte ptr [r15+1]
    shl eax, 5
    lea rdi, [rsp + rax]
    call .mpf_u64
    test edx, edx
    js .mpp_bad
    mov [r12+0x58], rax

    # Gas limit (col 4) -> [r12+0x60]
    movzx eax, byte ptr [r15+4]
    shl eax, 5
    lea rdi, [rsp + rax]
    call .mpf_u64
    test edx, edx
    js .mpp_bad
    mov [r12+0x60], rax

    # Max fee / gasPrice (col 2) -> [r12+0xc0]
    movzx eax, byte ptr [r15+2]
    shl eax, 5
    lea rdi, [rsp + rax]
    lea rsi, [r12+0xc0]
    call .mpf_uint256
    test eax, eax
    js .mpp_bad

    # Value (col 6) -> [r12+0xa0]
    movzx eax, byte ptr [r15+6]
    shl eax, 5
    lea rdi, [rsp + rax]
    lea rsi, [r12+0xa0]
    call .mpf_uint256
    test eax, eax
    js .mpp_bad

    # Destination `to` (col 5) -> [r12+0x68], has_to [r12+0x7c]
    movzx eax, byte ptr [r15+5]
    shl eax, 5
    lea rbx, [rsp + rax]
    mov rax, [rbx+16]
    cmp byte ptr [rax], 0xc0
    jae .mpp_bad
    mov rcx, [rbx+8]
    test rcx, rcx
    jnz .mpp_dest_addr
    cmp dword ptr [r12+0x48], 4
    je .mpp_bad
    mov byte ptr [r12+0x7c], 0
    jmp .mpp_input
.mpp_dest_addr:
    cmp rcx, 20
    jne .mpp_bad
    mov rsi, [rbx]
    lea rdi, [r12+0x68]
    rep movsb
    mov byte ptr [r12+0x7c], 1

    # Calldata `input` (col 7) -> input_off, input_len, selector[4]
.mpp_input:
    movzx eax, byte ptr [r15+7]
    shl eax, 5
    lea rbx, [rsp + rax]
    mov rax, [rbx+16]
    cmp byte ptr [rax], 0xc0
    jae .mpp_bad
    mov rcx, [rbx+8]
    cmp rcx, 60000
    ja .mpp_bad
    mov [r12+0x9a], cx
    test rcx, rcx
    jz .mpp_chain_check
    mov rax, [rbx]
    mov rdx, rax
    sub rdx, [rsp+464]
    mov [r12+0x98], dx
    cmp rcx, 4
    jb .mpp_chain_check
    mov edx, [rax]
    mov [r12+0x94], edx
    mov byte ptr [r12+0x7e], 1

    # ChainId == 137 & type-specific fee/v checks
.mpp_chain_check:
    cmp dword ptr [r12+0x48], 0
    je .mpp_legacy_chain

    # Typed tx: col 0 is chainId (must be 137), col 10 is yParity (0 or 1)
    movzx eax, byte ptr [r15]
    shl eax, 5
    lea rdi, [rsp + rax]
    call .mpf_u64
    test edx, edx
    js .mpp_bad
    cmp rax, 137
    jne .mpp_bad

    movzx eax, byte ptr [r15+10]
    shl eax, 5
    lea rdi, [rsp + rax]
    call .mpf_u64
    test edx, edx
    js .mpp_bad
    cmp rax, 1
    ja .mpp_bad

    # Access list (col 8) must be RLP list
    movzx eax, byte ptr [r15+8]
    shl eax, 5
    mov rax, [rsp + rax + 16]
    cmp byte ptr [rax], 0xc0
    jb .mpp_bad

    cmp dword ptr [r12+0x48], 1
    je .mpp_copy_fee_to_tip

    # Type 2 / 4: priority fee (col 3) -> [r12+0xe0], must be <= max_fee
    movzx eax, byte ptr [r15+3]
    shl eax, 5
    lea rdi, [rsp + rax]
    lea rsi, [r12+0xe0]
    call .mpf_uint256
    test eax, eax
    js .mpp_bad
    lea rdi, [r12+0xe0]
    lea rsi, [r12+0xc0]
    call mempool_be256_cmp
    cmp eax, 1
    je .mpp_bad

    cmp dword ptr [r12+0x48], 4
    jne .mpp_sig_bounds
    movzx eax, byte ptr [r15+9]
    shl eax, 5
    lea rbx, [rsp + rax]
    mov rax, [rbx+16]
    cmp byte ptr [rax], 0xc0
    jb .mpp_bad
    cmp qword ptr [rbx+8], 0
    je .mpp_bad
    jmp .mpp_sig_bounds

.mpp_legacy_chain:
    # EIP-155 Polygon chainId 137 => v in {309, 310}
    movzx eax, byte ptr [r15+10]
    shl eax, 5
    lea rdi, [rsp + rax]
    call .mpf_u64
    test edx, edx
    js .mpp_bad
    sub rax, 309
    cmp rax, 1
    ja .mpp_bad

.mpp_copy_fee_to_tip:
    lea rsi, [r12+0xc0]
    lea rdi, [r12+0xe0]
    mov ecx, 4
    rep movsq

    # Signature r (col 11) and s (col 12) non-zero & low-s bounds check (zero curve math!)
.mpp_sig_bounds:
    movzx eax, byte ptr [r15+11]
    shl eax, 5
    lea rdi, [rsp + rax]
    cmp qword ptr [rdi+8], 0
    je .mpp_bad
    lea rsi, [rsp+416]
    call .mpf_uint256
    test eax, eax
    js .mpp_bad
    lea rdi, [rsp+416]
    lea rsi, [rip+mpf_secp_n_be]
    call mempool_be256_cmp
    test eax, eax
    jns .mpp_bad

    movzx eax, byte ptr [r15+12]
    shl eax, 5
    lea rdi, [rsp + rax]
    cmp qword ptr [rdi+8], 0
    je .mpp_bad
    lea rsi, [rsp+416]
    call .mpf_uint256
    test eax, eax
    js .mpp_bad
    lea rdi, [rsp+416]
    lea rsi, [rip+mpf_half_n_be]
    call mempool_be256_cmp
    cmp eax, 1
    je .mpp_bad

    # Opportunistic O(1) sender cache probe (free if already recovered earlier)
    mov rdi, r12
    lea rsi, [r12+0x80]
    call tx_sender_get
    test eax, eax
    jz .mpp_ok
    mov byte ptr [r12+0x7d], 1

.mpp_ok:
    xor eax, eax
    jmp .mpp_ret
.mpp_bad:
    mov eax, -1
.mpp_ret:
    add rsp, 488
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# Core single-transaction ingestion pipeline:
# mempool_ingest_raw_tx(rdi=raw_ptr, rsi=raw_len, rdx=now_ms) -> rax (1 new, 0 dup/invalid, -1 err)
mempool_ingest_raw_tx:
    cmp qword ptr [rip+fp_cfg_mode], 1
    je .mirt_zero
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 264
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx

    call mempool_ensure_init
    test rax, rax
    js .mirt_err

    test r13, r13
    jz .mirt_zero_out
    cmp r13, 60000
    ja .mirt_zero_out

    # 1. Keccak256(raw_ptr, raw_len) -> rsp[0..31] (reuse precomputed hash when from local bridge!)
    cmp qword ptr [rip+mempool_from_local_bridge], 1
    jne .mirt_do_hash
    mov rsi, [rip+mempool_local_hash_ptr]
    test rsi, rsi
    jz .mirt_do_hash
    mov rdi, rsp
    mov ecx, 4
    rep movsq
    jmp .mirt_after_hash
.mirt_do_hash:
    mov rdi, r12
    mov rsi, r13
    mov rdx, rsp
    call keccak256
.mirt_after_hash:

    # Clear from announced-hash tracker
    mov rdi, rsp
    call mempool_ann_clear

    # 2. O(1) 131,072-entry Dedup Check + tx_locator already-mined guard FIRST!
    mov rdi, rsp
    call mempool_dedup_has
    test eax, eax
    jnz .mirt_zero_out
    mov rdi, rsp
    lea rsi, [rsp+0x80]
    call tx_locator_get
    test eax, eax
    jz .mirt_not_mined
    mov rdi, rsp
    call mempool_dedup_insert
    jmp .mirt_zero_out
.mirt_not_mined:

    # 3. Pre-ecrecover structural & field parse (zero curve math!)
    mov rdi, r12
    mov rsi, r13
    mov rdx, rsp
    call .mpf_parse_pre
    test eax, eax
    js .mirt_zero_out

    # 4. Record normalized wall-clock timestamp, current eth_head_number, & mark hash in 131k dedup ring
    mov rdi, r14
    call mempool_normalize_ms
    mov r14, rax
    mov [rsp+0x50], r14
    mov rax, [rip+eth_head_number]
    mov [rsp+0x40], rax
    mov rdi, rsp
    call mempool_dedup_insert
    inc qword ptr [rip+mempool_stat_seen_total]

    # 5. Insert into bounded ring + circular raw payload arena
    mov rdi, rsp
    mov rsi, r12
    mov rdx, r13
    call mempool_ring_insert
    test rax, rax
    jz .mirt_err
    mov rbx, rax

    # 6. Evaluate --rules (pre-ecrecover first, lazy ecrecover only if rule requires `from`)
    mov rdi, rbx
    call mempool_rules_eval
    cmp byte ptr [rbx+0x7f], 1
    jne .mirt_zero_out

    # 7. Fan out to matching Free Polygon streaming mempool WS subscribers!
    mov rdi, rbx
    call mempool_ws_fanout_pending
    cmp byte ptr [rbx+0x7f], 1
    jne .mirt_zero_out

    # 8. If any standard JSON-RPC pending filter / eth_subscribe("newPendingTransactions")
    # is active, verify sender and publish event to pending_events ring too!
    cmp qword ptr [rip+filters_count], 0
    je .mirt_count_skip
    cmp qword ptr [rip+mempool_from_local_bridge], 1
    je .mirt_count_skip
    mov rdi, rbx
    call mempool_ensure_sender
    test eax, eax
    js .mirt_zero_out
    mov rdi, rbx
    call pending_notify_external_tx

.mirt_count_skip:
    cmp byte ptr [rbx+0x7d], 0
    jne .mirt_new_ok
    inc qword ptr [rip+mempool_stat_ecrecover_skipped]

.mirt_new_ok:
    mov eax, 1
    jmp .mirt_ret
.mirt_zero_out:
    xor eax, eax
    jmp .mirt_ret
.mirt_err:
    mov rax, -1
.mirt_ret:
    add rsp, 264
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
.mirt_zero:
    xor eax, eax
    ret

# Bridge called when local pending_cache_add (eth_sendRawTransaction or single-peer
# pending_observe) adds a new transaction while mempool engine is active.
mempool_on_local_tx:
    cmp qword ptr [rip+mempool_initialized], 1
    jne .molt_ret
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov rdi, rdx
    call mempool_dedup_has
    test eax, eax
    jnz .molt_done
    mov [rip+mempool_local_hash_ptr], r14
    mov qword ptr [rip+mempool_from_local_bridge], 1
    mov rdi, r12
    mov rsi, r13
    xor edx, edx
    call mempool_ingest_raw_tx
    mov qword ptr [rip+mempool_from_local_bridge], 0
    mov qword ptr [rip+mempool_local_hash_ptr], 0
.molt_done:
    pop r14
    pop r13
    pop r12
.molt_ret:
    ret

# mempool_on_peer_txs(rdi=peer_idx, rsi=rlp_ptr, rdx=rlp_len, rcx=now_ms)
# -> rax (count_new or -1)
# Accepts BOTH ETH Transactions (0x12: [tx0, tx1, ...]) AND
# PooledTransactions (0x1a: [request_id, [tx0, tx1, ...]]).
mempool_on_peer_txs:
    cmp qword ptr [rip+fp_cfg_mode], 1
    je .mopt_disabled
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 24

    mov r12, rsi
    mov r13, rdx
    mov r14, rcx
    mov [rip+mempool_last_wire_ptr], rsi
    mov [rip+mempool_last_wire_len], rdx

    test r13, r13
    jz .mopt_bad
    cmp r13, 8388608
    ja .mopt_bad

    call mempool_ensure_init
    test rax, rax
    js .mopt_bad

    mov rdi, r14
    call mempool_normalize_ms
    mov r14, rax

    mov rdi, r12
    mov rsi, r13
    call rlp_validate
    test eax, eax
    js .mopt_bad

    mov rdi, r12
    mov rsi, r13
    call rlp_view
    test rax, rax
    jz .mopt_bad
    cmp r8d, 1
    jne .mopt_bad
    cmp rcx, r13
    jne .mopt_bad

    mov r12, rax
    mov r13, rdx
    test r13, r13
    jz .mopt_empty

    # Detect PooledTransactions [req_id (bytes len <= 8), tx_list (list)] envelope
    mov rdi, r12
    mov rsi, r13
    call rlp_view
    test rax, rax
    jz .mopt_bad
    test r8d, r8d
    jnz .mopt_walk_txs
    cmp rdx, 8
    ja .mopt_walk_txs
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .mopt_bad
    mov rdi, r12
    mov rsi, r13
    mov edx, 2
    call rlp_nth
    test rax, rax
    jnz .mopt_bad
    mov rdi, r12
    mov rsi, r13
    mov edx, 1
    call rlp_nth
    test rax, rax
    jz .mopt_bad
    cmp r8d, 1
    jne .mopt_bad
    mov r12, rax
    mov r13, rdx

.mopt_walk_txs:
    xor ebp, ebp
    xor r15d, r15d
.mopt_loop:
    test r13, r13
    jz .mopt_done
    cmp r15d, 4096
    jae .mopt_done

    mov rdi, r12
    mov rsi, r13
    call rlp_view
    test rax, rax
    jz .mopt_bad
    mov rbx, rcx
    test r8d, r8d
    jz .mopt_typed_item
    mov rdi, r12
    mov rsi, rcx
    jmp .mopt_have_raw
.mopt_typed_item:
    test rdx, rdx
    jz .mopt_bad
    cmp byte ptr [rax], 0x80
    jae .mopt_bad
    mov rdi, rax
    mov rsi, rdx
.mopt_have_raw:
    mov rdx, r14
    call mempool_ingest_raw_tx
    cmp rax, 1
    jne .mopt_next
    inc rbp
.mopt_next:
    add r12, rbx
    sub r13, rbx
    inc r15d
    jmp .mopt_loop

.mopt_empty:
    xor ebp, ebp
.mopt_done:
    mov rax, rbp
    jmp .mopt_ret
.mopt_bad:
    mov rax, -1
.mopt_ret:
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.mopt_disabled:
    xor eax, eax
    ret

# mempool_on_peer_hashes(rdi=peer_idx, rsi=rlp_ptr, rdx=rlp_len, rcx=now_ms)
# -> rax (0 ok, -1 err)
# Parses ETH/68-69 NewPooledTransactionHashes [types_bytes, sizes_list, hashes_list],
# deduplicates in O(1), tracks up to 2 announcing peers per hash, and calls
# pool_request_pooled_txs(peer_idx, hashes32_ptr, count) in batches of up to 64.
mempool_on_peer_hashes:
    cmp qword ptr [rip+fp_cfg_mode], 1
    je .moph_disabled
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 2152

    mov [rsp], rdi
    mov r12, rsi
    mov r13, rdx
    mov r14, rcx

    test r13, r13
    jz .moph_bad
    cmp r13, 4194304
    ja .moph_bad

    call mempool_ensure_init
    test rax, rax
    js .moph_bad

    mov rdi, r14
    call mempool_normalize_ms
    mov r14, rax

    mov rdi, r12
    mov rsi, r13
    call rlp_validate
    test eax, eax
    js .moph_bad

    mov rdi, r12
    mov rsi, r13
    call rlp_view
    test rax, rax
    jz .moph_bad
    cmp r8d, 1
    jne .moph_bad
    cmp rcx, r13
    jne .moph_bad
    mov r12, rax
    mov r13, rdx

    # Verify exactly 3 fields: [types, sizes, hashes]
    mov rdi, r12
    mov rsi, r13
    mov edx, 3
    call rlp_nth
    test rax, rax
    jnz .moph_bad

    mov rdi, r12
    mov rsi, r13
    xor edx, edx
    call rlp_nth
    test rax, rax
    jz .moph_bad
    test r8d, r8d
    jnz .moph_bad
    cmp rdx, 65536
    ja .moph_bad
    mov [rsp+8], rax
    mov [rsp+16], rdx

    mov rdi, r12
    mov rsi, r13
    mov edx, 1
    call rlp_nth
    test rax, rax
    jz .moph_bad
    cmp r8d, 1
    jne .moph_bad
    mov [rsp+24], rax
    mov [rsp+32], rdx

    mov rdi, r12
    mov rsi, r13
    mov edx, 2
    call rlp_nth
    test rax, rax
    jz .moph_bad
    cmp r8d, 1
    jne .moph_bad
    mov [rsp+40], rax
    mov [rsp+48], rdx

    mov qword ptr [rsp+56], 0
    mov qword ptr [rsp+64], 0
    xor ebp, ebp

.moph_item:
    cmp rbp, [rsp+16]
    jae .moph_finish_items

    # Validate type byte in {0, 1, 2, 4}
    mov rax, [rsp+8]
    movzx eax, byte ptr [rax + rbp]
    cmp eax, 0
    je .moph_size
    cmp eax, 1
    je .moph_size
    cmp eax, 2
    je .moph_size
    cmp eax, 4
    jne .moph_bad

.moph_size:
    mov rdi, [rsp+24]
    mov rsi, [rsp+32]
    call rlp_view
    test rax, rax
    jz .moph_bad
    test r8d, r8d
    jnz .moph_bad
    add [rsp+24], rcx
    sub [rsp+32], rcx
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .moph_bad
    test rax, rax
    jz .moph_bad
    mov edx, -1
    cmp rax, rdx
    ja .moph_bad
    mov r15, rax

    mov rdi, [rsp+40]
    mov rsi, [rsp+48]
    call rlp_view
    test rax, rax
    jz .moph_bad
    test r8d, r8d
    jnz .moph_bad
    cmp rdx, 32
    jne .moph_bad
    add [rsp+40], rcx
    sub [rsp+48], rcx
    mov rbx, rax

    # Cap total fetches per packet at 512 (8 batches of 64) and skip >60000B blobs
    cmp r15, 60000
    ja .moph_next_item
    cmp qword ptr [rsp+64], 512
    jae .moph_next_item

    # O(1) check against 131k dedup ring!
    mov rdi, rbx
    call mempool_dedup_has
    test eax, eax
    jnz .moph_next_item

    # Check/update 4-way set in ann_table (up to 2 announcing peers tracked per hash)
    mov eax, [rbx]
    and eax, ANN_SET_MASK
    shl rax, 6
    add rax, [rip+mempool_ann_ptr]
    mov r8, rax
    xor ecx, ecx
    xor r9d, r9d
    mov r10, [rsp]
    inc r10d

.moph_ann_scan:
    cmp byte ptr [rax+0x31], 1
    jne .moph_ann_free
    mov rdx, [rbx]
    cmp rdx, [rax]
    jne .moph_ann_check_exp
    mov rdx, [rbx+8]
    cmp rdx, [rax+8]
    jne .moph_ann_check_exp
    mov rdx, [rbx+16]
    cmp rdx, [rax+16]
    jne .moph_ann_check_exp
    mov rdx, [rbx+24]
    cmp rdx, [rax+24]
    je .moph_ann_found

.moph_ann_check_exp:
    mov rdx, r14
    sub rdx, [rax+0x20]
    cmp rdx, ANN_EXPIRY_MS
    jb .moph_ann_step
.moph_ann_free:
    test r9, r9
    jnz .moph_ann_step
    mov r9, rax
.moph_ann_step:
    add rax, ANN_STRIDE
    inc ecx
    cmp ecx, 4
    jb .moph_ann_scan

    # New unseen announced hash! Record peer1 and add to request batch.
    test r9, r9
    jnz .moph_ann_write
    mov r9, r8
.moph_ann_write:
    mov rdi, r9
    mov rsi, rbx
    mov ecx, 4
    rep movsq
    mov [r9+0x20], r14
    mov [r9+0x28], r10d
    mov dword ptr [r9+0x2c], 0
    mov byte ptr [r9+0x30], 1
    mov byte ptr [r9+0x31], 1
    jmp .moph_queue_req

.moph_ann_found:
    # Already announced by peer1: if different peer, record as peer2!
    cmp [rax+0x28], r10d
    je .moph_next_item
    cmp byte ptr [rax+0x30], 2
    jae .moph_next_item
    mov [rax+0x2c], r10d
    cmp byte ptr [rax+0x30], 0
    je .moph_hedge_now
    mov rdx, r14
    sub rdx, [rax+0x20]
    cmp rdx, ANN_HEDGE_MS
    jb .moph_next_item
.moph_hedge_now:
    mov byte ptr [rax+0x30], 2

.moph_queue_req:
    mov rax, [rsp+56]
    shl rax, 5
    lea rdi, [rsp + rax + 80]
    mov rsi, rbx
    mov ecx, 4
    rep movsq
    inc qword ptr [rsp+56]
    inc qword ptr [rsp+64]
    cmp qword ptr [rsp+56], 64
    jb .moph_next_item

    mov rdi, [rsp]
    lea rsi, [rsp+80]
    mov edx, 64
    call pool_request_pooled_txs
    mov qword ptr [rsp+56], 0

.moph_next_item:
    inc rbp
    jmp .moph_item

.moph_finish_items:
    cmp qword ptr [rsp+32], 0
    jne .moph_bad
    cmp qword ptr [rsp+48], 0
    jne .moph_bad

    mov rdx, [rsp+56]
    test rdx, rdx
    jz .moph_ok
    mov rdi, [rsp]
    lea rsi, [rsp+80]
    call pool_request_pooled_txs
    test rax, rax
    jns .moph_ok
    # If peer1 was busy (-1), mark queued entries req_count=0 so peer2 fetches immediately
    mov rbp, [rsp+56]
    lea r12, [rsp+80]
.moph_mark_busy:
    mov eax, [r12]
    and eax, ANN_SET_MASK
    shl rax, 6
    add rax, [rip+mempool_ann_ptr]
    mov ecx, 4
.moph_mb_slot:
    cmp byte ptr [rax+0x31], 1
    jne .moph_mb_next
    mov rdx, [r12]
    cmp rdx, [rax]
    jne .moph_mb_next
    mov byte ptr [rax+0x30], 0
.moph_mb_next:
    add rax, ANN_STRIDE
    dec ecx
    jnz .moph_mb_slot
    add r12, 32
    dec rbp
    jnz .moph_mark_busy

.moph_ok:
    xor eax, eax
    jmp .moph_ret
.moph_bad:
    mov rax, -1
.moph_ret:
    add rsp, 2152
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.moph_disabled:
    xor eax, eax
    ret

# Periodic hedge/expiry sweep over 4,096 announced-hash slots.
mempool_ann_tick:
    cmp qword ptr [rip+mempool_ann_ptr], 0
    je .mat_ret
    push rbx
    push r12
    push r13
    mov r12, rdi
    mov r13, [rip+mempool_ann_ptr]
    mov ebx, ANN_CAP
.mat_loop:
    cmp byte ptr [r13+0x31], 1
    jne .mat_next
    mov rdi, r13
    call mempool_dedup_has
    test eax, eax
    jnz .mat_clear
    mov rax, r12
    sub rax, [r13+0x20]
    cmp rax, ANN_EXPIRY_MS
    jae .mat_clear
    cmp rax, ANN_HEDGE_MS
    jb .mat_next
    cmp byte ptr [r13+0x30], 2
    jae .mat_next
    mov edi, [r13+0x2c]
    test edi, edi
    jz .mat_next
    dec edi
    mov rsi, r13
    mov edx, 1
    call pool_request_pooled_txs
    mov byte ptr [r13+0x30], 2
    jmp .mat_next
.mat_clear:
    mov byte ptr [r13+0x31], 0
.mat_next:
    add r13, ANN_STRIDE
    dec ebx
    jnz .mat_loop
    pop r13
    pop r12
    pop rbx
.mat_ret:
    ret

.section .rodata
# chain,nonce,fee,tip,gas,to,value,input,access,auth,v,r,s,unsigned_count
mpf_legacy_map:  .byte 255,0,1,255,2,3,4,5,255,255,6,7,8,6
mpf_access_map:  .byte 0,1,2,255,3,4,5,6,7,255,8,9,10,8
mpf_dynamic_map: .byte 0,1,3,2,4,5,6,7,8,255,9,10,11,9
mpf_setcode_map: .byte 0,1,3,2,4,5,6,7,8,9,10,11,12,10

mpf_secp_n_be:
    .byte 0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff
    .byte 0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xfe
    .byte 0xba,0xae,0xdc,0xe6,0xaf,0x48,0xa0,0x3b
    .byte 0xbf,0xd2,0x5e,0x8c,0xd0,0x36,0x41,0x41
mpf_half_n_be:
    .byte 0x7f,0xff,0xff,0xff,0xff,0xff,0xff,0xff
    .byte 0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff
    .byte 0x5d,0x57,0x6e,0x73,0x57,0xa4,0x50,0x1d
    .byte 0xdf,0xe9,0x2f,0x46,0x68,0x1b,0x20,0xa0

.section .bss
.balign 8
mempool_from_local_bridge: .quad 0
mempool_local_hash_ptr:    .quad 0
mempool_last_wire_ptr:     .quad 0
mempool_last_wire_len:     .quad 0

.section .note.GNU-stack,"",@progbits
