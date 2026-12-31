.intel_syntax noprefix

# Pending -> Confirmed Lifecycle Tracker & Shallow Reorg Handler
#
# Recent confirmed tx ring (2,048 entries x 128 bytes in mempool_recent_conf_ptr):
#   0x00 (32B): tx_hash[32]
#   0x20 (32B): block_hash[32]
#   0x40 (8B):  block_num
#   0x48 (8B):  detected_at_ms
#   0x50 (8B):  tx_index
#   0x58 (1B):  state (0=empty, 1=confirmed, 2=reorged)
#   0x60 (8B):  detected_head_block

.equ RECENT_CONF_CAP,  2048
.equ RECENT_CONF_MASK, 2047

.section .text
.global mempool_on_block_confirmed, mempool_on_pending_mined_bridge

# Bridge from single-peer `pending_mined` (head.s) when mempool engine is active.
mempool_on_pending_mined_bridge:
    cmp qword ptr [rip+mempool_initialized], 1
    jne .mpb_ret
    cmp qword ptr [rip+block_valid], 1
    jne .mpb_prune_only
    push r12
    push r13
    sub rsp, 8
    mov r12, rdi
    mov r13, rsi
    mov rdi, [rip+block_number]
    lea rsi, [rip+block_hash]
    mov rdx, r12
    mov rcx, r13
    mov r8, [rip+receipt_valid]
    xor r9d, r9d
    call mempool_on_block_confirmed
    add rsp, 8
    pop r13
    pop r12
    ret
.mpb_prune_only:
    push r12
    push r13
    sub rsp, 8
    mov r12, rdi
    mov r13, rsi
.mpb_p_loop:
    test r13, r13
    jz .mpb_p_done
    mov rdi, r12
    call mempool_ring_remove_hash
    add r12, 32
    dec r13
    jmp .mpb_p_loop
.mpb_p_done:
    add rsp, 8
    pop r13
    pop r12
.mpb_ret:
    ret

# mempool_on_block_confirmed(
#   rdi = block_num,
#   rsi = block_hash32,
#   rdx = tx_hashes_ptr,
#   rcx = tx_count,
#   r8  = receipts_avail,
#   r9  = now_ms
# ) -> rax (matched_count)
mempool_on_block_confirmed:
    cmp qword ptr [rip+fp_cfg_mode], 1
    je .mobc_zero
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 120

    mov [rsp], rdi
    mov [rsp+8], rsi
    mov [rsp+16], rdx
    mov [rsp+24], rcx
    mov [rsp+32], r8
    mov [rsp+40], r9

    cmp rcx, 16384
    ja .mobc_zero_pop

    call mempool_ensure_init
    test rax, rax
    js .mobc_zero_pop

    # Deduplicate identical block_hash32 confirmation call
    cmp qword ptr [rip+mempool_has_last_block], 0
    je .mobc_record_last
    mov rdi, [rsp+8]
    lea rsi, [rip+mempool_last_block_hash]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jnz .mobc_zero_pop

.mobc_record_last:
    mov qword ptr [rip+mempool_has_last_block], 1
    lea rdi, [rip+mempool_last_block_hash]
    mov rsi, [rsp+8]
    mov ecx, 4
    rep movsq

    mov rdi, [rsp+40]
    call mempool_normalize_ms
    mov [rsp+40], rax

    # Check for shallow reorg (new block_num <= max_confirmed_block_num)
    mov rax, [rsp]
    cmp qword ptr [rip+mempool_max_conf_block], 0
    je .mobc_set_max_blk
    cmp rax, [rip+mempool_max_conf_block]
    ja .mobc_set_max_blk

    # Shallow reorg at height >= rax: scan recent_conf entries at height >= block_num
    mov r12, [rip+mempool_recent_conf_ptr]
    test r12, r12
    jz .mobc_set_max_blk
    xor ebx, ebx
.mobc_reorg_scan:
    cmp ebx, RECENT_CONF_CAP
    jae .mobc_set_max_blk
    mov r13, rbx
    shl r13, 7
    add r13, r12
    cmp byte ptr [r13+0x58], 1
    jne .mobc_reorg_next
    mov rdx, [r13+0x40]
    cmp rdx, [rsp]
    jb .mobc_reorg_next
    # Check if block_hash actually changed
    lea rdi, [r13+0x20]
    mov rsi, [rsp+8]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jnz .mobc_reorg_next

    # Check whether this tx is re-included in the new block's tx_hashes
    mov r14, [rsp+16]
    mov r15, [rsp+24]
    xor ebp, ebp
.mobc_reorg_find_new:
    cmp rbp, r15
    jae .mobc_emit_reorged
    mov rdi, r13
    mov rsi, r14
    mov edx, 32
    call bytes_equal
    test eax, eax
    jnz .mobc_reconfirmed
    add r14, 32
    inc rbp
    jmp .mobc_reorg_find_new

.mobc_emit_reorged:
    mov byte ptr [r13+0x58], 2
    mov rdi, r13
    call mempool_ws_fanout_reorged
    jmp .mobc_reorg_next

.mobc_reconfirmed:
    # Update recent_conf to new block and emit fresh confirmed status_update
    lea rdi, [r13+0x20]
    mov rsi, [rsp+8]
    mov ecx, 4
    rep movsq
    mov rax, [rsp]
    mov [r13+0x40], rax
    mov [r13+0x50], rbp
    mov rdi, r13
    mov rsi, [rsp+40]
    call mempool_ws_fanout_reconfirmed

.mobc_reorg_next:
    inc ebx
    jmp .mobc_reorg_scan

.mobc_set_max_blk:
    mov rax, [rsp]
    mov [rip+mempool_max_conf_block], rax

    # Verify whether receipt metadata is genuinely valid and matches this block
    mov qword ptr [rsp+48], 0
    cmp qword ptr [rsp+32], 0
    je .mobc_scan_start
    cmp qword ptr [rip+receipt_valid], 1
    jne .mobc_scan_start
    cmp qword ptr [rip+receipt_meta_ptr], 0
    je .mobc_scan_start
    mov qword ptr [rsp+48], 1

.mobc_scan_start:
    xor ebp, ebp
    xor r15d, r15d
    mov r12, [rsp+16]
    mov r13, [rsp+24]

.mobc_tx_loop:
    cmp rbp, r13
    jae .mobc_after_txs

    # Always add mined tx hash to 131k dedup table so late peer gossip is dropped
    mov rdi, r12
    call mempool_dedup_insert
    mov rdi, r12
    call mempool_ann_clear

    # O(1) lookup in active pending ring
    mov rdi, r12
    call mempool_ring_find_active
    test rax, rax
    jz .mobc_tx_next
    mov r14, rax

    inc r15
    inc qword ptr [rip+mempool_stat_confirmed_total]

    # Populate conf_ctx at [rsp+56 .. rsp+119]:
    #   +0  block_num
    #   +8  block_hash32_ptr
    #   +16 tx_index
    #   +24 confirmed_at_ms
    #   +32 has_receipt
    #   +40 receipt_status
    #   +48 gas_used
    #   +56 log_count
    mov rax, [rsp]
    mov [rsp+56], rax
    mov rax, [rsp+8]
    mov [rsp+64], rax
    mov [rsp+72], rbp
    mov rax, [rsp+40]
    mov [rsp+80], rax
    mov qword ptr [rsp+88], 0
    mov qword ptr [rsp+96], 0
    mov qword ptr [rsp+104], 0
    mov qword ptr [rsp+112], 0

    cmp qword ptr [rsp+48], 1
    jne .mobc_no_rcpt
    cmp rbp, [rip+receipt_count]
    jae .mobc_no_rcpt
    imul rax, rbp, 96
    add rax, [rip+receipt_meta_ptr]
    mov qword ptr [rsp+88], 1
    mov rdx, [rax+8]
    mov [rsp+96], rdx
    mov rdx, [rax+24]
    mov [rsp+104], rdx
    mov rdx, [rax+56]
    mov [rsp+112], rdx

.mobc_no_rcpt:
    # Save into recent_conf ring for shallow reorg tracking
    mov rax, [rip+mempool_recent_conf_seq]
    inc qword ptr [rip+mempool_recent_conf_seq]
    and eax, RECENT_CONF_MASK
    shl rax, 7
    add rax, [rip+mempool_recent_conf_ptr]
    mov rbx, rax
    mov rdi, rbx
    mov rsi, r14
    mov ecx, 4
    rep movsq
    lea rdi, [rbx+0x20]
    mov rsi, [rsp+8]
    mov ecx, 4
    rep movsq
    mov rax, [rsp]
    mov [rbx+0x40], rax
    mov rax, [r14+0x50]
    mov [rbx+0x48], rax
    mov [rbx+0x50], rbp
    mov byte ptr [rbx+0x58], 1
    mov rax, [r14+0x40]
    mov [rbx+0x60], rax

    # Fan out status_update JSON event to matching subscribers
    mov rdi, r14
    lea rsi, [rsp+56]
    call mempool_ws_fanout_confirmed

    # Remove from active pending table (stays in 131k dedup ring!) & sync pending_cache
    mov rdi, r14
    call mempool_ring_remove_active
    mov rdi, r12
    call pending_remove_hash_silent

.mobc_tx_next:
    add r12, 32
    inc rbp
    jmp .mobc_tx_loop

.mobc_after_txs:
    # Fan out "blocks" channel event
    mov rdi, [rsp]
    mov rsi, [rsp+8]
    mov rdx, [rsp+24]
    mov rcx, [rsp+40]
    call mempool_ws_fanout_block

    # Fan out "logs" channel events if receipts are loaded
    cmp qword ptr [rsp+48], 1
    jne .mobc_done
    mov rdi, [rsp]
    mov rsi, [rsp+8]
    call mempool_ws_fanout_logs

.mobc_done:
    mov rax, r15
    jmp .mobc_ret
.mobc_zero_pop:
    xor eax, eax
.mobc_ret:
    add rsp, 120
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.mobc_zero:
    xor eax, eax
    ret

.section .bss
.balign 16
mempool_has_last_block:  .quad 0
mempool_last_block_hash: .skip 32
mempool_max_conf_block:  .quad 0
mempool_recent_conf_seq: .quad 0

.section .note.GNU-stack,"",@progbits
