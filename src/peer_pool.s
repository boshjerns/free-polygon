.intel_syntax noprefix
# Concurrent non-blocking ETH/68-69 + SNAP/1 multi-peer pool (up to 64 peers).
#
# PeerSlot layout (4,096 bytes = 0x1000 per slot):
#   0x000  fd               (i64, -1 when free)
#   0x008  state            (u64: 0=FREE, 1=CONNECTING, 2=SEND_AUTH, 3=READ_ACK_HDR,
#                                 4=READ_ACK_BODY, 5=SEND_HELLO, 6=WAIT_HELLO,
#                                 7=SEND_STATUS, 8=WAIT_STATUS, 9=SEND_GETHEAD,
#                                 10=WAIT_HEAD, 11=ACTIVE)
#   0x010  ip_nbo           (u32)
#   0x014  port_hbo         (u16)
#   0x016  is_pinned        (u8: 1 if static --peer)
#   0x017  is_snap          (u8: 1 if snap/1 negotiated)
#   0x018  eth_version      (u64: 68 or 69)
#   0x020  snap_base        (u64: 33 or 34)
#   0x028  earliest_block   (u64)
#   0x030  latest_block     (u64)
#   0x038  cand_ref         (i64: >=0 discv4 idx, <=-2 -(static_idx+2), -1 none)
#   0x040  deadline_ms      (u64)
#   0x048  connected_ms     (u64)
#   0x050  last_rx_ms       (u64)
#   0x058  last_ping_ms     (u64)
#   0x060  receipt_score    (i64: 0 untested, 100 verified, -1 non-serving)
#   0x068  snap_score       (i64: 0 none, 100 snap-capable, -1 failed)
#   0x070  probe_req_id     (u64)
#   0x078  reserved         (u64)
#   0x080  remote_pubkey    (64 bytes)
#   0x0c0  head_hash        (32 bytes)
#   0x0e0  state_root       (32 bytes)
#   0x100  local_ephemeral  (32 bytes)
#   0x120  local_nonce      (32 bytes)
#   0x140  sig_nonce        (32 bytes)
#   0x160  auth_packet      (384 bytes)
#   0x2e0  aes_keys         (240 bytes)
#   0x3d0  mac_keys         (240 bytes)
#   0x4c0  in_counter       (16 bytes)
#   0x4d0  out_counter      (16 bytes)
#   0x4e0  egress_mac       (208 bytes)
#   0x5b0  ingress_mac      (208 bytes)
#   0x680  tx_off           (u64)
#   0x688  tx_len           (u64)
#   0x690  rx_off           (u64)
#   0x698  rx_need          (u64)
#   0x6a0  rx_frame_state   (u64: 0=boundary, 1=hdr32, 2=body)
#   0x6a8  rx_plain_len     (u64)
#   0x6b0  rx_padded_len    (u64)
#   0x6b8  rx_buf_ptr       (u64)
#   0x6c0  rx_mmap_size     (u64)
#   0x6c8  tx_mmap_ptr      (u64)
#   0x6d0  tx_mmap_size     (u64)
#   0x6e0  io_buf           (2336 bytes -> ends at 0x1000)

.equ POOL_MAX_PEERS,   64
.equ POOL_SLOT_SHIFT,  12
.equ POOL_SLOT_SIZE,   4096
.equ POOL_IOBUF_OFF,   0x6e0
.equ POOL_IOBUF_CAP,   2336

.equ ST_FREE,          0
.equ ST_CONNECTING,    1
.equ ST_SEND_AUTH,     2
.equ ST_READ_ACK_HDR,  3
.equ ST_READ_ACK_BODY, 4
.equ ST_SEND_HELLO,    5
.equ ST_WAIT_HELLO,    6
.equ ST_SEND_STATUS,   7
.equ ST_WAIT_STATUS,   8
.equ ST_SEND_GETHEAD,  9
.equ ST_WAIT_HEAD,     10
.equ ST_ACTIVE,        11

.section .data
.balign 8
.global pool_enabled
pool_enabled:       .quad 0
pool_pooled_req_id: .quad 100000
pool_batch_peer:    .quad -1

.section .bss
.balign 16
.global pool_slots
pool_slots:           .skip POOL_MAX_PEERS * POOL_SLOT_SIZE
pool_static_count:    .quad 0
pool_static_cursor:   .quad 0
# Static peer record (96 bytes): ip_nbo(4), port_hbo(2), connected(2), eligible_ms(8), backoff_ms(8), reserved(8), pubkey(64)
pool_static_peers:    .skip POOL_MAX_PEERS * 96

pool_last_dial_ms:    .quad 0
pool_last_maint_ms:   .quad 0
pool_last_tip_poll_ms:.quad 0
pool_tip_poll_cursor: .quad 0
pool_rr_cursor:       .quad 0

pool_cand_pending:    .quad 0
pool_cand_number:     .quad 0
pool_cand_peer:       .quad 0
pool_cand_hash:       .skip 32

pool_work_number:     .quad 0
pool_work_peer:       .quad 0
pool_work_hash:       .skip 32
pool_saved_hdr_size:  .quad 0
pool_saved_hdr:       .skip 131072
pool_anc_new_num:     .quad 0
pool_anc_old_num:     .quad 0
pool_anc_new_hash:    .skip 32
pool_anc_old_hash:    .skip 32

# Temporary scratch for single-threaded handshake / frame crypto steps
pool_tmp_cand:        .skip 72
pool_tmp_pub:         .skip 64
pool_tmp_shared:      .skip 64
pool_tmp_sign_in:     .skip 32
pool_tmp_auth_plain:  .skip 269
pool_tmp_ack_plain:   .skip 1024
pool_tmp_rem_eph:     .skip 64
pool_tmp_rem_nonce:   .skip 32
pool_tmp_hash_mat:    .skip 64
pool_tmp_aes_sec:     .skip 32
pool_tmp_mac_sec:     .skip 32
pool_tmp_mac_dig:     .skip 32
pool_tmp_mac_seed:    .skip 16
pool_tmp_mac_tag:     .skip 16
pool_tmp_hello:       .skip 128
pool_tmp_hdr_req:     .skip 48
pool_tmp_hash32:      .skip 32
pool_tmp_snappy_out:  .skip 65536
pool_tmp_frame_wire:  .skip 65600
pool_tmp_pooled_rlp:  .skip 9000
pool_tmp_tx_wire:     .skip 60064
pool_wait_pfds:       .skip 64 * 8
pool_wait_compact:    .skip 64 * 8
pool_wait_idx:        .skip 64 * 4

.section .text
.global pool_add_static_peer, pool_init, pool_shutdown
.global pool_fill_pollfds, pool_on_poll, pool_tick
.global pool_ip_can_dial, pool_chain_rpc, pool_batch_begin, pool_batch_end
.global pool_request_pooled_txs, pool_active_count, pool_snap_count
.global pool_receipt_count, pool_broadcast_tx, pool_fetch_block_by_number
.global pool_eth68_count, pool_eth69_count, pool_connecting_count

# .slot_ptr(rdi=idx) -> rax = &pool_slots[idx]
.slot_ptr:
    mov rax, rdi
    shl rax, POOL_SLOT_SHIFT
    lea rdx, [rip+pool_slots]
    add rax, rdx
    ret

# pool_add_static_peer(edi=ip_nbo, esi=port_hbo, rdx=pub64_ptr) -> 0/-1
pool_add_static_peer:
    mov rax, [rip+pool_static_count]
    cmp rax, POOL_MAX_PEERS
    jae .pasp_bad
    imul rax, rax, 96
    lea r8, [rip+pool_static_peers]
    add r8, rax
    mov [r8], edi
    mov [r8+4], si
    mov word ptr [r8+6], 0
    mov qword ptr [r8+8], 0
    mov qword ptr [r8+16], 0
    mov qword ptr [r8+24], 0
    lea rdi, [r8+32]
    mov rsi, rdx
    mov ecx, 8
    rep movsq
    inc qword ptr [rip+pool_static_count]
    xor eax, eax
    ret
.pasp_bad:
    mov eax, -1
    ret

# pool_ip_can_dial(edi=ip_nbo, esi=is_pinned) -> eax (1 allowed, 0 cap reached)
pool_ip_can_dial:
    test esi, esi
    jz .picd_count
    mov eax, edi
    and eax, 0xff
    cmp eax, 127
    jne .picd_count
    cmp qword ptr [rip+fp_cfg_max_peers_per_ip_explicit], 1
    je .picd_count
    mov eax, 1
    ret
.picd_count:
    xor ecx, ecx
    xor edx, edx
    lea r8, [rip+pool_slots]
.picd_loop:
    cmp qword ptr [r8+8], ST_FREE
    je .picd_next
    cmp [r8+0x10], edi
    jne .picd_next
    inc rcx
.picd_next:
    add r8, POOL_SLOT_SIZE
    inc edx
    cmp edx, POOL_MAX_PEERS
    jb .picd_loop
    cmp rcx, [rip+fp_cfg_max_peers_per_ip]
    setb al
    movzx eax, al
    ret

# Count helpers
pool_active_count:
    cmp qword ptr [rip+pool_enabled], 1
    je .pac_pool
    mov rax, [rip+chain_active]
    ret
.pac_pool:
    xor eax, eax
    xor ecx, ecx
    lea rdx, [rip+pool_slots]
.pac_loop:
    cmp qword ptr [rdx+8], ST_ACTIVE
    jne .pac_next
    inc rax
.pac_next:
    add rdx, POOL_SLOT_SIZE
    inc ecx
    cmp ecx, POOL_MAX_PEERS
    jb .pac_loop
    ret

pool_snap_count:
    cmp qword ptr [rip+pool_enabled], 1
    je .psc_pool
    xor eax, eax
    cmp qword ptr [rip+chain_active], 1
    jne .psc_ret
    mov rax, [rip+peer_snap]
.psc_ret:
    ret
.psc_pool:
    xor eax, eax
    xor ecx, ecx
    lea rdx, [rip+pool_slots]
.psc_loop:
    cmp qword ptr [rdx+8], ST_ACTIVE
    jne .psc_next
    cmp byte ptr [rdx+0x17], 1
    jne .psc_next
    cmp qword ptr [rdx+0x68], 0
    jle .psc_next
    inc rax
.psc_next:
    add rdx, POOL_SLOT_SIZE
    inc ecx
    cmp ecx, POOL_MAX_PEERS
    jb .psc_loop
    ret

pool_receipt_count:
    cmp qword ptr [rip+pool_enabled], 1
    je .prc_pool
    mov rax, [rip+chain_active]
    ret
.prc_pool:
    xor eax, eax
    xor ecx, ecx
    lea rdx, [rip+pool_slots]
.prc_loop:
    cmp qword ptr [rdx+8], ST_ACTIVE
    jne .prc_next
    cmp qword ptr [rdx+0x60], 0
    jg .prc_inc
    cmp byte ptr [rdx+0x16], 1
    jne .prc_next
    cmp qword ptr [rdx+0x60], 0
    jl .prc_next
.prc_inc:
    inc rax
.prc_next:
    add rdx, POOL_SLOT_SIZE
    inc ecx
    cmp ecx, POOL_MAX_PEERS
    jb .prc_loop
    ret

pool_eth68_count:
    cmp qword ptr [rip+pool_enabled], 1
    je .pe68_pool
    xor eax, eax
    cmp qword ptr [rip+chain_active], 1
    jne .pe68_ret
    cmp qword ptr [rip+peer_eth_version], 68
    sete al
.pe68_ret:
    ret
.pe68_pool:
    xor eax, eax
    xor ecx, ecx
    lea rdx, [rip+pool_slots]
.pe68_loop:
    cmp qword ptr [rdx+8], ST_ACTIVE
    jne .pe68_next
    cmp qword ptr [rdx+0x18], 68
    jne .pe68_next
    inc rax
.pe68_next:
    add rdx, POOL_SLOT_SIZE
    inc ecx
    cmp ecx, POOL_MAX_PEERS
    jb .pe68_loop
    ret

pool_eth69_count:
    cmp qword ptr [rip+pool_enabled], 1
    je .pe69_pool
    xor eax, eax
    cmp qword ptr [rip+chain_active], 1
    jne .pe69_ret
    cmp qword ptr [rip+peer_eth_version], 69
    sete al
.pe69_ret:
    ret
.pe69_pool:
    xor eax, eax
    xor ecx, ecx
    lea rdx, [rip+pool_slots]
.pe69_loop:
    cmp qword ptr [rdx+8], ST_ACTIVE
    jne .pe69_next
    cmp qword ptr [rdx+0x18], 69
    jne .pe69_next
    inc rax
.pe69_next:
    add rdx, POOL_SLOT_SIZE
    inc ecx
    cmp ecx, POOL_MAX_PEERS
    jb .pe69_loop
    ret

pool_connecting_count:
    cmp qword ptr [rip+pool_enabled], 1
    je .pcc_pool
    xor eax, eax
    ret
.pcc_pool:
    xor eax, eax
    xor ecx, ecx
    lea rdx, [rip+pool_slots]
.pcc_loop:
    mov r8, [rdx+8]
    test r8, r8
    jz .pcc_next
    cmp r8, ST_ACTIVE
    jae .pcc_next
    inc rax
.pcc_next:
    add rdx, POOL_SLOT_SIZE
    inc ecx
    cmp ecx, POOL_MAX_PEERS
    jb .pcc_loop
    ret

# .pool_total_in_use() -> rax (connecting + active)
.pool_total_in_use:
    xor eax, eax
    xor ecx, ecx
    lea rdx, [rip+pool_slots]
.ptiu_loop:
    cmp qword ptr [rdx+8], ST_FREE
    je .ptiu_next
    inc rax
.ptiu_next:
    add rdx, POOL_SLOT_SIZE
    inc ecx
    cmp ecx, POOL_MAX_PEERS
    jb .ptiu_loop
    ret

# RLPx per-slot MAC helpers
# .slot_mac_header(rdi=mac_ctx208, rsi=mac_keys240, rdx=hdr_cipher16, rcx=tag16_out)
.slot_mac_header:
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
    lea rsi, [rip+pool_tmp_mac_dig]
    call keccak_digest
    lea rdi, [rip+pool_tmp_mac_dig]
    mov rsi, r13
    lea rdx, [rip+pool_tmp_mac_seed]
    mov ecx, 14
    call aes_encrypt
    mov rax, [r14]
    mov rdx, [r14+8]
    xor [rip+pool_tmp_mac_seed], rax
    xor [rip+pool_tmp_mac_seed+8], rdx
    mov rdi, r12
    lea rsi, [rip+pool_tmp_mac_seed]
    mov edx, 16
    call keccak_update
    mov rdi, r12
    lea rsi, [rip+pool_tmp_mac_dig]
    call keccak_digest
    mov rax, [rip+pool_tmp_mac_dig]
    mov rdx, [rip+pool_tmp_mac_dig+8]
    mov [r15], rax
    mov [r15+8], rdx
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    ret

# .slot_mac_body(rdi=mac_ctx208, rsi=mac_keys240, rdx=body_cipher, rcx=padded_len, r8=tag16_out)
.slot_mac_body:
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rsi
    mov r14, r8
    mov rsi, rdx
    mov rdx, rcx
    call keccak_update
    mov rdi, r12
    lea rsi, [rip+pool_tmp_mac_dig]
    call keccak_digest
    lea rdi, [rip+pool_tmp_mac_dig]
    mov rsi, r13
    lea rdx, [rip+pool_tmp_mac_seed]
    mov ecx, 14
    call aes_encrypt
    mov rax, [rip+pool_tmp_mac_dig]
    mov rdx, [rip+pool_tmp_mac_dig+8]
    xor [rip+pool_tmp_mac_seed], rax
    xor [rip+pool_tmp_mac_seed+8], rdx
    mov rdi, r12
    lea rsi, [rip+pool_tmp_mac_seed]
    mov edx, 16
    call keccak_update
    mov rdi, r12
    lea rsi, [rip+pool_tmp_mac_dig]
    call keccak_digest
    mov rax, [rip+pool_tmp_mac_dig]
    mov rdx, [rip+pool_tmp_mac_dig+8]
    mov [r14], rax
    mov [r14+8], rdx
    pop r14
    pop r13
    pop r12
    ret

# .slot_encrypt_frame(rdi=slot_ptr, rsi=raw_msg, rdx=raw_len, rcx=out_wire) -> rax=wire_len
.slot_encrypt_frame:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
    cmp r14, 65536
    ja .sef_bad
    mov rdi, r15
    xor eax, eax
    mov ecx, 4
    rep stosq
    mov rax, r14
    mov [r15+2], al
    shr rax, 8
    mov [r15+1], al
    shr rax, 8
    mov [r15], al
    mov byte ptr [r15+3], 0xc2
    mov word ptr [r15+4], 0x8080
    mov rdi, r15
    mov esi, 16
    mov rdx, r15
    lea rcx, [r12+0x2e0]
    mov r8d, 14
    lea r9, [r12+0x4d0]
    call aes_ctr
    lea rdi, [r12+0x4e0]
    lea rsi, [r12+0x3d0]
    mov rdx, r15
    lea rcx, [r15+16]
    call .slot_mac_header
    lea rbp, [r14+15]
    and rbp, -16
    lea rdi, [r15+32]
    mov rsi, r13
    mov rcx, r14
    rep movsb
    mov rcx, rbp
    sub rcx, r14
    xor eax, eax
    rep stosb
    lea rdi, [r15+32]
    mov rsi, rbp
    mov rdx, rdi
    lea rcx, [r12+0x2e0]
    mov r8d, 14
    lea r9, [r12+0x4d0]
    call aes_ctr
    lea rdi, [r12+0x4e0]
    lea rsi, [r12+0x3d0]
    lea rdx, [r15+32]
    mov rcx, rbp
    lea r8, [r15+rbp+32]
    call .slot_mac_body
    lea rax, [rbp+48]
    jmp .sef_ret
.sef_bad:
    mov rax, -1
.sef_ret:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# .slot_queue_wire(rdi=slot_ptr, rsi=wire_ptr, rdx=wire_len) -> 0/-1
# Attempts immediate non-blocking send; buffers any unsent remainder in slot.
.slot_queue_wire:
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    cmp qword ptr [r12+0x688], 0
    jne .sqw_bad
    mov eax, 44
    mov rdi, [r12]
    mov rsi, r13
    mov rdx, r14
    mov r10d, 0x4040
    xor r8d, r8d
    xor r9d, r9d
    syscall
    cmp rax, -11
    je .sqw_zero_sent
    cmp rax, -4
    je .sqw_zero_sent
    test rax, rax
    js .sqw_bad
    cmp rax, r14
    je .sqw_ok
    add r13, rax
    sub r14, rax
    jmp .sqw_buffer
.sqw_zero_sent:
    # Buffer all r14 bytes
.sqw_buffer:
    # If rx_frame_state == 0 and r14 <= POOL_IOBUF_CAP, use inline io_buf; else mmap
    cmp qword ptr [r12+0x6a0], 0
    jne .sqw_mmap
    cmp r14, POOL_IOBUF_CAP
    ja .sqw_mmap
    lea rdi, [r12+POOL_IOBUF_OFF]
    cmp rdi, r13
    je .sqw_inline_set
    mov rsi, r13
    mov rcx, r14
    rep movsb
.sqw_inline_set:
    mov qword ptr [r12+0x680], 0
    mov [r12+0x688], r14
    jmp .sqw_ok
.sqw_mmap:
    lea rsi, [r14+4095]
    and rsi, -4096
    push rsi
    mov eax, 9
    xor edi, edi
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    syscall
    pop rdx
    cmp rax, -4095
    jae .sqw_bad
    mov [r12+0x6c8], rax
    mov [r12+0x6d0], rdx
    mov rdi, rax
    mov rsi, r13
    mov rcx, r14
    rep movsb
    mov qword ptr [r12+0x680], 0
    mov [r12+0x688], r14
.sqw_ok:
    xor eax, eax
    jmp .sqw_ret
.sqw_bad:
    mov eax, -1
.sqw_ret:
    pop r14
    pop r13
    pop r12
    ret

# .slot_flush_tx(rdi=slot_ptr) -> eax (1 completely flushed, 0 partial, -1 err)
.slot_flush_tx:
    push r12
    mov r12, rdi
    mov rdx, [r12+0x688]
    test rdx, rdx
    jz .sft_done_ok
    sub rdx, [r12+0x680]
    jz .sft_clear
    lea rsi, [r12+POOL_IOBUF_OFF]
    cmp qword ptr [r12+0x6c8], 0
    je .sft_ptr_ok
    mov rsi, [r12+0x6c8]
.sft_ptr_ok:
    add rsi, [r12+0x680]
    mov eax, 44
    mov rdi, [r12]
    mov r10d, 0x4040
    xor r8d, r8d
    xor r9d, r9d
    syscall
    cmp rax, -11
    je .sft_partial
    cmp rax, -4
    je .sft_partial
    test rax, rax
    jle .sft_err
    add [r12+0x680], rax
    mov rax, [r12+0x680]
    cmp rax, [r12+0x688]
    jb .sft_partial
.sft_clear:
    mov qword ptr [r12+0x680], 0
    mov qword ptr [r12+0x688], 0
    mov rdi, [r12+0x6c8]
    test rdi, rdi
    jz .sft_done_ok
    mov rsi, [r12+0x6d0]
    mov qword ptr [r12+0x6c8], 0
    mov qword ptr [r12+0x6d0], 0
    mov eax, 11
    syscall
.sft_done_ok:
    mov eax, 1
    pop r12
    ret
.sft_partial:
    xor eax, eax
    pop r12
    ret
.sft_err:
    mov eax, -1
    pop r12
    ret

# .slot_send_eth(rdi=slot_ptr, esi=msg_code, rdx=rlp_ptr, rcx=rlp_len) -> 0/-1
# Wraps RLP payload in Snappy raw literal + msg_code, RLPx-encrypts, non-blocking sends.
.slot_send_eth:
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rdx
    mov r14, rcx
    cmp qword ptr [r12+0x688], 0
    jne .sse_bad
    test rcx, rcx
    jz .sse_bad
    cmp rcx, 65520
    ja .sse_bad
    lea rdi, [rip+pool_tmp_snappy_out]
    mov [rdi], sil
    inc rdi
    mov rax, r14
.sse_varint:
    mov edx, eax
    and edx, 127
    shr eax, 7
    jz .sse_varint_end
    or edx, 128
    mov [rdi], dl
    inc rdi
    jmp .sse_varint
.sse_varint_end:
    mov [rdi], dl
    inc rdi
    lea eax, [r14-1]
    cmp r14, 60
    ja .sse_long_lit
    shl eax, 2
    mov [rdi], al
    inc rdi
    jmp .sse_copy
.sse_long_lit:
    cmp r14, 256
    ja .sse_lit16
    mov byte ptr [rdi], 0xf0
    mov [rdi+1], al
    add rdi, 2
    jmp .sse_copy
.sse_lit16:
    mov byte ptr [rdi], 0xf4
    mov [rdi+1], ax
    add rdi, 3
.sse_copy:
    mov rsi, r13
    mov rcx, r14
    rep movsb
    lea rsi, [rip+pool_tmp_snappy_out]
    mov rdx, rdi
    sub rdx, rsi
    mov rdi, r12
    lea rcx, [rip+pool_tmp_frame_wire]
    call .slot_encrypt_frame
    test rax, rax
    js .sse_bad
    mov rdi, r12
    lea rsi, [rip+pool_tmp_frame_wire]
    mov rdx, rax
    call .slot_queue_wire
    jmp .sse_ret
.sse_bad:
    mov eax, -1
.sse_ret:
    pop r14
    pop r13
    pop r12
    ret

# .pool_close_slot(rdi=slot_idx, rsi=penalize 0/1, rdx=now_ms)
.pool_close_slot:
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    call .slot_ptr
    mov r8, rax
    cmp qword ptr [r8+8], ST_FREE
    je .pcs_done

    push r8
    mov rdi, [r8]
    test rdi, rdi
    js .pcs_fd_done
    cmp rdi, [rip+peer_fd]
    jne .pcs_close_sys
    mov qword ptr [rip+peer_fd], -1
.pcs_close_sys:
    mov eax, 3
    syscall
.pcs_fd_done:
    mov r8, [rsp]
    mov rdi, [r8+0x6b8]
    cmp qword ptr [r8+0x6c0], 0
    je .pcs_no_rxmap
    mov rsi, [r8+0x6c0]
    mov eax, 11
    syscall
.pcs_no_rxmap:
    mov r8, [rsp]
    cmp qword ptr [r8+0x6d0], 0
    je .pcs_no_txmap
    mov rdi, [r8+0x6c8]
    mov rsi, [r8+0x6d0]
    mov eax, 11
    syscall
.pcs_no_txmap:
    mov r8, [rsp]
    mov rax, [r8+0x38]
    cmp rax, -1
    je .pcs_clear
    js .pcs_static_ref

    # discv4 candidate reference
    test r13, r13
    jz .pcs_dv4_unmark
    mov rdi, rax
    mov rsi, r14
    call discv4_mark_failed
    jmp .pcs_clear
.pcs_dv4_unmark:
    mov rdi, rax
    xor esi, esi
    call discv4_mark_connected
    jmp .pcs_clear

.pcs_static_ref:
    # static_idx = -(rax + 2)
    not rax
    dec rax
    cmp rax, [rip+pool_static_count]
    jae .pcs_clear
    imul rax, rax, 96
    lea r9, [rip+pool_static_peers]
    add r9, rax
    mov word ptr [r9+6], 0
    test r13, r13
    jz .pcs_clear
    mov rcx, [r9+16]
    test rcx, rcx
    jnz .pcs_st_dbl
    mov ecx, 1000
    jmp .pcs_st_set
.pcs_st_dbl:
    shl rcx, 1
    mov eax, 30000
    cmp rcx, rax
    cmova rcx, rax
.pcs_st_set:
    mov [r9+16], rcx
    lea rax, [r14+rcx]
    mov [r9+8], rax

.pcs_clear:
    pop r8
    mov rdi, r8
    xor eax, eax
    mov ecx, 230
    rep stosq
    mov qword ptr [r8], -1

    # Recompute chain_active
    call pool_active_count
    test rax, rax
    jnz .pcs_done
    mov qword ptr [rip+chain_active], 0
.pcs_done:
    pop r14
    pop r13
    pop r12
    ret

# .pool_start_dial(edi=ip_nbo, esi=port_hbo, rdx=pub64_ptr, rcx=cand_ref, r8d=is_pinned, r9=now_ms) -> 0/-1
.pool_start_dial:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40
    mov [rsp], edi
    mov [rsp+4], si
    mov [rsp+8], rdx
    mov [rsp+16], rcx
    mov [rsp+24], r8d
    mov [rsp+32], r9

    # Find free slot
    xor ebx, ebx
    lea r12, [rip+pool_slots]
.psd_find:
    cmp qword ptr [r12+8], ST_FREE
    je .psd_found
    inc ebx
    add r12, POOL_SLOT_SIZE
    cmp ebx, POOL_MAX_PEERS
    jb .psd_find
    jmp .psd_bad

.psd_found:
    # Check duplicate active/connecting endpoint (ip, port), and duplicate pubkey for non-pinned peers
    xor ecx, ecx
    lea r13, [rip+pool_slots]
.psd_dup:
    cmp qword ptr [r13+8], ST_FREE
    je .psd_dup_next
    mov eax, [rsp]
    cmp [r13+0x10], eax
    jne .psd_dup_chk_pub
    mov ax, [rsp+4]
    cmp [r13+0x14], ax
    je .psd_bad
.psd_dup_chk_pub:
    cmp dword ptr [rsp+24], 0
    jne .psd_dup_next
    push rcx
    lea rdi, [r13+0x80]
    mov rsi, [rsp+16]
    mov edx, 64
    call bytes_equal
    pop rcx
    test eax, eax
    jnz .psd_bad
.psd_dup_next:
    inc ecx
    add r13, POOL_SLOT_SIZE
    cmp ecx, POOL_MAX_PEERS
    jb .psd_dup

    # Non-blocking TCP socket (SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC = 0x80801)
    mov eax, 41
    mov edi, 2
    mov esi, 0x80801
    xor edx, edx
    syscall
    test rax, rax
    js .psd_bad
    mov r14, rax

    # sockaddr_in
    mov word ptr [rsp+28], 2
    movzx eax, word ptr [rsp+4]
    rol ax, 8
    mov [rsp+30], ax
    # Wait: [rsp+32] holds now_ms! Use separate 16B on stack -> expand or reuse pool_tmp_hdr_req!
    lea r15, [rip+pool_tmp_hdr_req]
    mov word ptr [r15], 2
    mov [r15+2], ax
    mov eax, [rsp]
    mov [r15+4], eax
    mov qword ptr [r15+8], 0

    mov eax, 42
    mov rdi, r14
    mov rsi, r15
    mov edx, 16
    syscall
    test rax, rax
    jz .psd_init_slot
    cmp rax, -115
    je .psd_init_slot
    mov eax, 3
    mov rdi, r14
    syscall
    jmp .psd_bad

.psd_init_slot:
    mov rdi, r12
    xor eax, eax
    mov ecx, 230
    rep stosq
    mov [r12], r14
    mov qword ptr [r12+8], ST_CONNECTING
    mov eax, [rsp]
    mov [r12+0x10], eax
    mov ax, [rsp+4]
    mov [r12+0x14], ax
    mov al, [rsp+24]
    mov [r12+0x16], al
    mov rax, [rsp+16]
    mov [r12+0x38], rax
    mov rax, [rsp+32]
    mov [r12+0x48], rax
    mov [r12+0x50], rax
    add rax, 1800
    mov [r12+0x40], rax
    lea rdi, [r12+0x80]
    mov rsi, [rsp+8]
    mov ecx, 8
    rep movsq
    xor eax, eax
    jmp .psd_ret

.psd_bad:
    mov eax, -1
.psd_ret:
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# .slot_begin_ecies_auth(rdi=slot_ptr) -> 0/-1
.slot_begin_ecies_auth:
    push r12
    push r13
    sub rsp, 8
    mov r12, rdi
    call peer_identity_init
    test eax, eax
    js .sbea_bad

    # Fresh per-slot ephemeral(32), local_nonce(32), sig_nonce(32) at slot+0x100
    lea rdi, [r12+0x100]
    mov esi, 96
    call random_bytes
    test eax, eax
    js .sbea_bad

    lea rdi, [rip+local_static]
    lea rsi, [r12+0x80]
    lea rdx, [rip+pool_tmp_shared]
    call secp_multiply
    test eax, eax
    js .sbea_bad

    lea rsi, [rip+pool_tmp_shared]
    lea rdi, [rip+pool_tmp_sign_in]
    xor ecx, ecx
.sbea_xor:
    mov rax, [rsi+rcx*8]
    xor rax, [r12+0x120+rcx*8]
    mov [rdi+rcx*8], rax
    inc ecx
    cmp ecx, 4
    jb .sbea_xor

    lea rdi, [rip+pool_tmp_sign_in]
    lea rsi, [r12+0x100]
    lea rdx, [r12+0x140]
    lea rcx, [rip+pool_tmp_auth_plain+4]
    call secp_sign
    test eax, eax
    js .sbea_bad

    lea rax, [rip+pool_tmp_auth_plain]
    mov dword ptr [rax], 0x41b8a7f8
    mov word ptr [rax+69], 0x40b8
    lea rdi, [rax+71]
    lea rsi, [rip+local_public]
    mov ecx, 8
    rep movsq
    mov byte ptr [rax+135], 0xa0
    lea rdi, [rax+136]
    lea rsi, [r12+0x120]
    mov ecx, 4
    rep movsq
    mov byte ptr [rax+168], 4
    lea rdi, [rax+169]
    mov esi, 100
    call random_bytes
    test eax, eax
    js .sbea_bad

    mov word ptr [r12+0x160], 0x7e01
    lea rdi, [r12+0x80]
    lea rsi, [rip+pool_tmp_auth_plain]
    mov edx, 269
    lea rcx, [r12+0x162]
    lea r8, [r12+0x160]
    call ecies_encrypt
    cmp eax, 382
    jne .sbea_bad

    mov qword ptr [r12+8], ST_SEND_AUTH
    mov qword ptr [r12+0x680], 0
    mov qword ptr [r12+0x688], 384
    xor eax, eax
    jmp .sbea_ret
.sbea_bad:
    mov eax, -1
.sbea_ret:
    add rsp, 8
    pop r13
    pop r12
    ret

# .slot_finish_ack_and_send_hello(rdi=slot_ptr, rsi=ack_body_len) -> 0/-1
.slot_finish_ack_and_send_hello:
    push rbp
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov rbp, rsi

    lea rdi, [rip+local_static]
    lea rsi, [r12+POOL_IOBUF_OFF+2]
    mov rdx, rbp
    lea rcx, [r12+POOL_IOBUF_OFF]
    lea r8, [rip+pool_tmp_ack_plain]
    call ecies_decrypt
    test rax, rax
    js .sfah_bad

    mov rsi, rax
    lea rdi, [rip+pool_tmp_ack_plain]
    call rlp_view
    test rax, rax
    jz .sfah_bad
    cmp r8d, 1
    jne .sfah_bad
    mov r14, rax
    mov r15, rdx
    lea rdi, [rip+pool_tmp_ack_plain]
    mov rsi, rcx
    call rlp_validate
    test eax, eax
    js .sfah_bad

    mov rdi, r14
    mov rsi, r15
    xor edx, edx
    call rlp_nth
    test rax, rax
    jz .sfah_bad
    test r8d, r8d
    jnz .sfah_bad
    cmp rdx, 64
    jne .sfah_bad
    mov rsi, rax
    lea rdi, [rip+pool_tmp_rem_eph]
    mov ecx, 8
    rep movsq

    mov rdi, r14
    mov rsi, r15
    mov edx, 1
    call rlp_nth
    test rax, rax
    jz .sfah_bad
    test r8d, r8d
    jnz .sfah_bad
    cmp rdx, 32
    jne .sfah_bad
    mov rsi, rax
    lea rdi, [rip+pool_tmp_rem_nonce]
    mov ecx, 4
    rep movsq

    # Derive RLPx secrets into slot+0x2e0..0x67f
    lea rdi, [r12+0x100]
    lea rsi, [rip+pool_tmp_rem_eph]
    lea rdx, [rip+pool_tmp_shared]
    call secp_multiply
    test eax, eax
    js .sfah_bad

    lea rdi, [rip+pool_tmp_hash_mat]
    lea rsi, [rip+pool_tmp_rem_nonce]
    mov ecx, 4
    rep movsq
    lea rsi, [r12+0x120]
    mov ecx, 4
    rep movsq
    lea rdi, [rip+pool_tmp_hash_mat]
    mov esi, 64
    lea rdx, [rip+pool_tmp_hash_mat+32]
    call keccak256
    lea rsi, [rip+pool_tmp_shared]
    lea rdi, [rip+pool_tmp_hash_mat]
    mov ecx, 4
    rep movsq
    lea rdi, [rip+pool_tmp_hash_mat]
    mov esi, 64
    lea rdx, [rip+pool_tmp_hash_mat+32]
    call keccak256
    lea rdi, [rip+pool_tmp_hash_mat]
    mov esi, 64
    lea rdx, [rip+pool_tmp_aes_sec]
    call keccak256
    lea rsi, [rip+pool_tmp_aes_sec]
    lea rdi, [rip+pool_tmp_hash_mat+32]
    mov ecx, 4
    rep movsq
    lea rdi, [rip+pool_tmp_hash_mat]
    mov esi, 64
    lea rdx, [rip+pool_tmp_mac_sec]
    call keccak256

    lea rdi, [rip+pool_tmp_aes_sec]
    lea rsi, [r12+0x2e0]
    call aes256_expand
    lea rdi, [rip+pool_tmp_mac_sec]
    lea rsi, [r12+0x3d0]
    call aes256_expand

    lea rdi, [r12+0x4c0]
    xor eax, eax
    mov ecx, 4
    rep stosq
    lea rdi, [r12+0x4e0]
    call keccak_init
    lea rdi, [r12+0x5b0]
    call keccak_init

    # Egress MAC seed: (mac_secret ^ remote_nonce) || auth_packet(384)
    lea rsi, [rip+pool_tmp_rem_nonce]
    lea rdx, [rip+pool_tmp_mac_sec]
    lea rdi, [rip+pool_tmp_hash_mat]
    xor ecx, ecx
.sfah_eg_xor:
    mov rax, [rsi+rcx*8]
    xor rax, [rdx+rcx*8]
    mov [rdi+rcx*8], rax
    inc ecx
    cmp ecx, 4
    jb .sfah_eg_xor
    lea rdi, [r12+0x4e0]
    lea rsi, [rip+pool_tmp_hash_mat]
    mov edx, 32
    call keccak_update
    lea rdi, [r12+0x4e0]
    lea rsi, [r12+0x160]
    mov edx, 384
    call keccak_update

    # Ingress MAC seed: (mac_secret ^ local_nonce) || ack_packet(rbp+2)
    lea rdx, [rip+pool_tmp_mac_sec]
    lea rdi, [rip+pool_tmp_hash_mat]
    xor ecx, ecx
.sfah_in_xor:
    mov rax, [r12+0x120+rcx*8]
    xor rax, [rdx+rcx*8]
    mov [rdi+rcx*8], rax
    inc ecx
    cmp ecx, 4
    jb .sfah_in_xor
    lea rdi, [r12+0x5b0]
    lea rsi, [rip+pool_tmp_hash_mat]
    mov edx, 32
    call keccak_update
    lea rdi, [r12+0x5b0]
    lea rsi, [r12+POOL_IOBUF_OFF]
    lea rdx, [rbp+2]
    call keccak_update

    # Reset rx state and send encrypted Hello frame
    mov qword ptr [r12+0x690], 0
    mov qword ptr [r12+0x698], 0
    mov qword ptr [r12+0x6a0], 0

    lea rdi, [rip+pool_tmp_hello]
    lea rsi, [rip+pool_hello_prefix]
    mov ecx, OFFSET FLAT:pool_hello_prefix_len
    rep movsb
    lea rsi, [rip+local_public]
    mov ecx, 8
    rep movsq

    mov rdi, r12
    lea rsi, [rip+pool_tmp_hello]
    mov edx, OFFSET FLAT:pool_hello_prefix_len + 64
    lea rcx, [rip+pool_tmp_frame_wire]
    call .slot_encrypt_frame
    test rax, rax
    js .sfah_bad

    mov rdi, r12
    lea rsi, [rip+pool_tmp_frame_wire]
    mov rdx, rax
    call .slot_queue_wire
    test eax, eax
    js .sfah_bad

    cmp qword ptr [r12+0x688], 0
    jne .sfah_sending
    mov qword ptr [r12+8], ST_WAIT_HELLO
    jmp .sfah_ok
.sfah_sending:
    mov qword ptr [r12+8], ST_SEND_HELLO
.sfah_ok:
    xor eax, eax
    jmp .sfah_ret
.sfah_bad:
    mov eax, -1
.sfah_ret:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    ret

# .slot_try_read_frame(rdi=slot_ptr) -> rax = plain_len (>0), 0 incomplete/EAGAIN, -1 err
# On rax > 0, [r12+0x6b8] points to decrypted frame bytes; caller MUST call .slot_release_rx_frame(r12) after processing!
.slot_try_read_frame:
    push rbp
    push r12
    push r13
    push r14
    sub rsp, 8
    mov r12, rdi

    cmp qword ptr [r12+0x6a0], 2
    je .strf_read_body
    cmp qword ptr [r12+0x6a0], 1
    je .strf_read_hdr

    # State 0: at exact frame boundary. Read up to 32-byte header into io_buf[0..32].
    mov qword ptr [r12+0x690], 0
    mov qword ptr [r12+0x698], 32
.strf_read_hdr:
    mov rdx, 32
    sub rdx, [r12+0x690]
    lea rsi, [r12+POOL_IOBUF_OFF]
    add rsi, [r12+0x690]
    mov eax, 45
    mov rdi, [r12]
    mov r10d, 0x40
    xor r8d, r8d
    xor r9d, r9d
    syscall
    cmp rax, -11
    je .strf_hdr_wait
    cmp rax, -4
    je .strf_hdr_wait
    test rax, rax
    jle .strf_bad
    add [r12+0x690], rax
    cmp qword ptr [r12+0x690], 32
    jb .strf_hdr_partial

    # Verify 32-byte header MAC
    lea rdi, [r12+0x5b0]
    lea rsi, [r12+0x3d0]
    lea rdx, [r12+POOL_IOBUF_OFF]
    lea rcx, [rip+pool_tmp_mac_tag]
    call .slot_mac_header
    mov rax, [rip+pool_tmp_mac_tag]
    xor rax, [r12+POOL_IOBUF_OFF+16]
    mov rdx, [rip+pool_tmp_mac_tag+8]
    xor rdx, [r12+POOL_IOBUF_OFF+24]
    or rax, rdx
    jnz .strf_bad

    # Decrypt 16-byte header
    lea rdi, [r12+POOL_IOBUF_OFF]
    mov esi, 16
    mov rdx, rdi
    lea rcx, [r12+0x2e0]
    mov r8d, 14
    lea r9, [r12+0x4c0]
    call aes_ctr

    movzx ebp, byte ptr [r12+POOL_IOBUF_OFF]
    shl ebp, 8
    movzx eax, byte ptr [r12+POOL_IOBUF_OFF+1]
    or ebp, eax
    shl ebp, 8
    movzx eax, byte ptr [r12+POOL_IOBUF_OFF+2]
    or ebp, eax
    test ebp, ebp
    jz .strf_bad
    cmp ebp, 10485760
    ja .strf_bad

    lea r13, [rbp+15]
    and r13, -16
    lea r14, [r13+16]
    mov [r12+0x6a8], rbp
    mov [r12+0x6b0], r13
    mov qword ptr [r12+0x690], 0
    mov [r12+0x698], r14

    cmp r14, POOL_IOBUF_CAP
    ja .strf_alloc_body
    lea rax, [r12+POOL_IOBUF_OFF]
    mov [r12+0x6b8], rax
    mov qword ptr [r12+0x6c0], 0
    mov qword ptr [r12+0x6a0], 2
    jmp .strf_read_body

.strf_alloc_body:
    lea rsi, [r14+4095]
    and rsi, -4096
    push rsi
    mov eax, 9
    xor edi, edi
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    syscall
    pop rdx
    cmp rax, -4095
    jae .strf_bad
    mov [r12+0x6b8], rax
    mov [r12+0x6c0], rdx
    mov qword ptr [r12+0x6a0], 2

.strf_read_body:
    mov rdx, [r12+0x698]
    sub rdx, [r12+0x690]
    mov rsi, [r12+0x6b8]
    add rsi, [r12+0x690]
    mov eax, 45
    mov rdi, [r12]
    mov r10d, 0x40
    xor r8d, r8d
    xor r9d, r9d
    syscall
    cmp rax, -11
    je .strf_wait
    cmp rax, -4
    je .strf_wait
    test rax, rax
    jle .strf_bad
    add [r12+0x690], rax
    mov rax, [r12+0x690]
    cmp rax, [r12+0x698]
    jb .strf_wait

    # Verify body MAC
    mov r13, [r12+0x6b0]
    mov r14, [r12+0x6b8]
    lea rdi, [r12+0x5b0]
    lea rsi, [r12+0x3d0]
    mov rdx, r14
    mov rcx, r13
    lea r8, [rip+pool_tmp_mac_tag]
    call .slot_mac_body
    mov rax, [rip+pool_tmp_mac_tag]
    xor rax, [r14+r13]
    mov rdx, [rip+pool_tmp_mac_tag+8]
    xor rdx, [r14+r13+8]
    or rax, rdx
    jnz .strf_bad

    # Decrypt body in-place
    mov rdi, r14
    mov rsi, r13
    mov rdx, r14
    lea rcx, [r12+0x2e0]
    mov r8d, 14
    lea r9, [r12+0x4c0]
    call aes_ctr

    mov qword ptr [r12+0x6a0], 0
    mov qword ptr [r12+0x690], 0
    mov qword ptr [r12+0x698], 0
    mov rax, [r12+0x6a8]
    jmp .strf_ret

.strf_hdr_partial:
    mov qword ptr [r12+0x6a0], 1
    jmp .strf_wait
.strf_hdr_wait:
    cmp qword ptr [r12+0x690], 0
    je .strf_wait
    mov qword ptr [r12+0x6a0], 1
.strf_wait:
    xor eax, eax
    jmp .strf_ret
.strf_bad:
    mov rax, -1
.strf_ret:
    add rsp, 8
    pop r14
    pop r13
    pop r12
    pop rbp
    ret

.slot_release_rx_frame:
    cmp qword ptr [rdi+0x6c0], 0
    je .srrf_done
    push rdi
    mov rsi, [rdi+0x6c0]
    mov rdi, [rdi+0x6b8]
    mov eax, 11
    syscall
    pop rdi
    mov qword ptr [rdi+0x6b8], 0
    mov qword ptr [rdi+0x6c0], 0
.srrf_done:
    ret

# .slot_handle_hello(rdi=slot_ptr, rsi=msg_ptr, rdx=msg_len) -> 0/-1
.slot_handle_hello:
    push rbp
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    cmp rdx, 2
    jl .shh_bad
    cmp byte ptr [rsi], 0x80
    jne .shh_bad
    lea r13, [rsi+1]
    lea rbp, [rdx-1]
    mov rdi, r13
    mov rsi, rbp
    call rlp_validate
    test eax, eax
    js .shh_bad
    mov rdi, r13
    mov rsi, rbp
    call rlp_view
    test rax, rax
    jz .shh_bad
    cmp r8d, 1
    jne .shh_bad
    mov r14, rax
    mov r15, rdx

    # Verify remote node ID matches expected pubkey
    mov rdi, r14
    mov rsi, r15
    mov edx, 4
    call rlp_nth
    test rax, rax
    jz .shh_bad
    test r8d, r8d
    jnz .shh_bad
    cmp rdx, 64
    jne .shh_bad
    mov rdi, rax
    lea rsi, [r12+0x80]
    mov edx, 64
    call bytes_equal
    test eax, eax
    jz .shh_bad

    # Negotiate capabilities (eth 68/69 + snap 1)
    mov rdi, r14
    mov rsi, r15
    mov edx, 2
    call rlp_nth
    test rax, rax
    jz .shh_bad
    cmp r8d, 1
    jne .shh_bad
    mov r14, rax
    mov r15, rdx
    mov qword ptr [r12+0x18], 0
    mov byte ptr [r12+0x17], 0
    xor ebp, ebp
.shh_cap:
    cmp ebp, 32
    jae .shh_bad
    mov rdi, r14
    mov rsi, r15
    mov edx, ebp
    call rlp_nth
    test rax, rax
    jz .shh_caps_done
    cmp r8d, 1
    jne .shh_bad
    cmp rdx, 5
    jne .shh_chk_snap
    cmp dword ptr [rax], 0x68746583
    jne .shh_cap_next
    movzx ecx, byte ptr [rax+4]
    cmp ecx, 68
    jb .shh_cap_next
    cmp ecx, 69
    ja .shh_cap_next
    cmp rcx, [r12+0x18]
    jbe .shh_cap_next
    mov [r12+0x18], rcx
    jmp .shh_cap_next
.shh_chk_snap:
    cmp rdx, 6
    jne .shh_cap_next
    cmp dword ptr [rax], 0x616e7384
    jne .shh_cap_next
    cmp word ptr [rax+4], 0x0170
    jne .shh_cap_next
    mov byte ptr [r12+0x17], 1
    mov qword ptr [r12+0x68], 100
.shh_cap_next:
    inc ebp
    jmp .shh_cap

.shh_caps_done:
    mov rax, [r12+0x18]
    test rax, rax
    jz .shh_bad
    sub rax, 35
    mov [r12+0x20], rax

    # Send ETH Status (0x10)
    lea rdx, [rip+pool_status68]
    mov ecx, OFFSET FLAT:pool_status68_len
    cmp qword ptr [r12+0x18], 69
    jne .shh_send_st
    lea rdx, [rip+pool_status69]
    mov ecx, OFFSET FLAT:pool_status69_len
.shh_send_st:
    mov rdi, r12
    mov esi, 0x10
    call .slot_send_eth
    test eax, eax
    js .shh_bad
    cmp qword ptr [r12+0x688], 0
    jne .shh_st_sending
    mov qword ptr [r12+8], ST_WAIT_STATUS
    jmp .shh_ok
.shh_st_sending:
    mov qword ptr [r12+8], ST_SEND_STATUS
.shh_ok:
    xor eax, eax
    jmp .shh_ret
.shh_bad:
    mov eax, -1
.shh_ret:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    ret

# .slot_handle_wait_status(rdi=slot_ptr, rsi=msg_ptr, rdx=msg_len) -> 0/-1
.slot_handle_wait_status:
    push rbp
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    cmp rdx, 2
    jl .shws_bad
    movzx eax, byte ptr [rsi]
    cmp eax, 1
    je .shws_bad
    mov r13d, eax
    lea rdi, [rsi+1]
    lea rsi, [rdx-1]
    lea rdx, [rip+eth_payload]
    mov ecx, 10485760
    call snappy_decode
    test rax, rax
    js .shws_bad
    mov rbp, rax

    cmp r13d, 2
    jne .shws_chk_status
    # Answer P2P Ping (0x02) with Pong (0x03)
    mov rdi, r12
    mov esi, 3
    lea rdx, [rip+pool_empty_list]
    mov ecx, 1
    call .slot_send_eth
    jmp .shws_ret

.shws_chk_status:
    cmp r13d, 0x10
    jne .shws_ok

    lea rdi, [rip+eth_payload]
    mov rsi, rbp
    call rlp_validate
    test eax, eax
    js .shws_bad
    lea rdi, [rip+eth_payload]
    mov rsi, rbp
    call rlp_view
    cmp r8d, 1
    jne .shws_bad
    mov r14, rax
    mov r15, rdx

    # Field 0: ETH version
    mov rdi, r14
    mov rsi, r15
    xor edx, edx
    call rlp_nth
    test rax, rax
    jz .shws_bad
    test r8d, r8d
    jnz .shws_bad
    cmp rdx, 1
    jne .shws_bad
    mov rcx, [r12+0x18]
    cmp byte ptr [rax], cl
    jne .shws_bad

    # Field 1: networkId == 137 (Polygon mainnet)
    mov rdi, r14
    mov rsi, r15
    mov edx, 1
    call rlp_nth
    test rax, rax
    jz .shws_bad
    test r8d, r8d
    jnz .shws_bad
    cmp rdx, 1
    jne .shws_bad
    cmp byte ptr [rax], 137
    jne .shws_bad

    # Genesis hash (field 4 on ETH68, field 3 on ETH69)
    mov edx, 4
    cmp qword ptr [r12+0x18], 69
    jne .shws_gen
    mov edx, 3
.shws_gen:
    mov rdi, r14
    mov rsi, r15
    call rlp_nth
    test rax, rax
    jz .shws_bad
    test r8d, r8d
    jnz .shws_bad
    cmp rdx, 32
    jne .shws_bad
    mov rdi, rax
    lea rsi, [rip+pool_polygon_genesis]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jz .shws_bad

    # Head hash (field 3 on ETH68, field 7 on ETH69)
    mov edx, 3
    cmp qword ptr [r12+0x18], 69
    jne .shws_head
    mov edx, 7
.shws_head:
    mov rdi, r14
    mov rsi, r15
    call rlp_nth
    test rax, rax
    jz .shws_bad
    test r8d, r8d
    jnz .shws_bad
    cmp rdx, 32
    jne .shws_bad
    mov rsi, rax
    lea rdi, [r12+0xc0]
    mov ecx, 4
    rep movsq

    cmp qword ptr [r12+0x18], 69
    jne .shws_send_hdr_req

    # ETH69 range: field 5 = earliest, field 6 = latest
    mov rdi, r14
    mov rsi, r15
    mov edx, 5
    call rlp_nth
    test rax, rax
    jz .shws_bad
    test r8d, r8d
    jnz .shws_bad
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .shws_bad
    mov [r12+0x28], rax

    mov rdi, r14
    mov rsi, r15
    mov edx, 6
    call rlp_nth
    test rax, rax
    jz .shws_bad
    test r8d, r8d
    jnz .shws_bad
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .shws_bad
    cmp rax, [r12+0x28]
    jb .shws_bad
    mov [r12+0x30], rax

.shws_send_hdr_req:
    lea rdi, [rip+pool_tmp_hdr_req]
    mov dword ptr [rdi], 0xa0e401e6
    add rdi, 4
    lea rsi, [r12+0xc0]
    mov ecx, 4
    rep movsq
    mov byte ptr [rdi], 1
    mov word ptr [rdi+1], 0x8080

    mov rdi, r12
    mov esi, 0x13
    lea rdx, [rip+pool_tmp_hdr_req]
    mov ecx, 39
    call .slot_send_eth
    test eax, eax
    js .shws_bad
    cmp qword ptr [r12+0x688], 0
    jne .shws_hdr_sending
    mov qword ptr [r12+8], ST_WAIT_HEAD
    jmp .shws_ok
.shws_hdr_sending:
    mov qword ptr [r12+8], ST_SEND_GETHEAD
.shws_ok:
    xor eax, eax
    jmp .shws_ret
.shws_bad:
    mov eax, -1
.shws_ret:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    ret

# .slot_handle_wait_head(rdi=slot_idx, rsi=slot_ptr, rdx=msg_ptr, rcx=msg_len, r8=now_ms) -> 0/-1
.slot_handle_wait_head:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 24
    mov [rsp], rdi
    mov r12, rsi
    mov [rsp+8], r8
    cmp rcx, 2
    jl .shwh_bad
    movzx eax, byte ptr [rdx]
    cmp eax, 1
    je .shwh_bad
    mov r13d, eax
    lea rdi, [rdx+1]
    lea rsi, [rcx-1]
    lea rdx, [rip+eth_payload]
    mov ecx, 10485760
    call snappy_decode
    test rax, rax
    js .shwh_bad
    mov rbp, rax

    cmp r13d, 2
    jne .shwh_chk_hdr
    mov rdi, r12
    mov esi, 3
    lea rdx, [rip+pool_empty_list]
    mov ecx, 1
    call .slot_send_eth
    jmp .shwh_ret

.shwh_chk_hdr:
    # Answer early historical queries from remote peer with empty [id, []]
    cmp r13d, 0x13
    je .shwh_empty_reply
    cmp r13d, 0x15
    je .shwh_empty_reply
    cmp r13d, 0x19
    je .shwh_empty_reply
    cmp r13d, 0x1f
    je .shwh_empty_reply
    cmp r13d, 0x14
    jne .shwh_ok

    lea rdi, [rip+eth_payload]
    mov rsi, rbp
    call rlp_validate
    test eax, eax
    js .shwh_bad
    lea rdi, [rip+eth_payload]
    mov rsi, rbp
    call rlp_view
    cmp r8d, 1
    jne .shwh_bad
    mov r14, rax
    mov r15, rdx

    # Verify req_id == 1
    mov rdi, r14
    mov rsi, r15
    xor edx, edx
    call rlp_nth
    test rax, rax
    jz .shwh_bad
    test r8d, r8d
    jnz .shwh_bad
    cmp rdx, 1
    jne .shwh_bad
    cmp byte ptr [rax], 1
    jne .shwh_ok

    # Unwrap [header]
    mov rdi, r14
    mov rsi, r15
    mov edx, 1
    call rlp_nth
    test rax, rax
    jz .shwh_bad
    cmp r8d, 1
    jne .shwh_bad
    mov rbx, rdx
    mov rdi, rax
    mov rsi, rdx
    call rlp_view
    test rax, rax
    jz .shwh_bad
    cmp r8d, 1
    jne .shwh_bad
    cmp rcx, rbx
    jne .shwh_bad
    cmp rcx, 131072
    ja .shwh_bad
    mov r14, rax
    mov r15, rdx
    lea rbx, [rax+rdx]
    sub rbx, rcx
    mov rbp, rcx

    # Verify Keccak256(header_raw) == slot.head_hash
    mov rdi, rbx
    mov rsi, rbp
    lea rdx, [rip+pool_tmp_hash32]
    call keccak256
    lea rdi, [rip+pool_tmp_hash32]
    lea rsi, [r12+0xc0]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jz .shwh_bad

    # Extract block number (field 8)
    mov rdi, r14
    mov rsi, r15
    mov edx, 8
    call rlp_nth
    test rax, rax
    jz .shwh_bad
    test r8d, r8d
    jnz .shwh_bad
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .shwh_bad
    cmp qword ptr [r12+0x18], 69
    jne .shwh_set_num
    cmp rax, [r12+0x30]
    jne .shwh_bad
.shwh_set_num:
    mov [r12+0x30], rax

    # Extract stateRoot (field 3)
    mov rdi, r14
    mov rsi, r15
    mov edx, 3
    call rlp_nth
    test rax, rax
    jz .shwh_bad
    test r8d, r8d
    jnz .shwh_bad
    cmp rdx, 32
    jne .shwh_bad
    mov rsi, rax
    lea rdi, [r12+0xe0]
    mov ecx, 4
    rep movsq

    # Extract timestamp (field 11) and reject future/ancient (>120s stale unless pinned test peer)
    mov rdi, r14
    mov rsi, r15
    mov edx, 11
    call rlp_nth
    test rax, rax
    jz .shwh_bad
    test r8d, r8d
    jnz .shwh_bad
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .shwh_bad
    mov [rsp+16], rax

    mov eax, 228
    xor edi, edi
    lea rsi, [rip+pool_tmp_hdr_req]
    syscall
    test eax, eax
    js .shwh_bad
    mov rax, [rip+pool_tmp_hdr_req]
    lea rcx, [rax+60]
    cmp [rsp+16], rcx
    ja .shwh_bad
    cmp byte ptr [r12+0x16], 1
    je .shwh_promote
    sub rax, [rsp+16]
    cmp rax, 120
    jg .shwh_bad

.shwh_promote:
    # Enforce strict fp_cfg_max_peers cap on ST_ACTIVE peers even under parallel discovery dialing!
    call pool_active_count
    cmp rax, [rip+fp_cfg_max_peers]
    jae .shwh_bad

    # Peer is now ACTIVE!
    mov qword ptr [r12+8], ST_ACTIVE
    mov rax, [rsp+8]
    mov [r12+0x50], rax
    mov [r12+0x58], rax

    # Reset static peer backoff on clean handshake
    mov rax, [r12+0x38]
    cmp rax, -2
    jg .shwh_chk_head
    not rax
    dec rax
    imul rax, rax, 96
    lea rdx, [rip+pool_static_peers]
    mov qword ptr [rdx+rax+16], 0

.shwh_chk_head:
    # Publish initial canonical head if chain_active == 0, or queue candidate if higher!
    cmp qword ptr [rip+chain_active], 1
    je .shwh_maybe_cand

    # Validate full header via block_header_decode before publishing canonical tip!
    mov rdi, rbx
    mov rsi, rbp
    call block_header_decode
    cmp rax, 1
    jne .shwh_bad

    mov [rip+eth_header_size], rbp
    lea rdi, [rip+eth_header_raw]
    mov rsi, rbx
    mov rcx, rbp
    rep movsb
    lea rdi, [rip+eth_head_hash]
    lea rsi, [r12+0xc0]
    mov ecx, 4
    rep movsq
    lea rdi, [rip+eth_state_root]
    lea rsi, [r12+0xe0]
    mov ecx, 4
    rep movsq
    mov rax, [r12+0x30]
    mov [rip+eth_head_number], rax
    mov rax, [rsp+16]
    mov [rip+chain_timestamp], rax
    mov qword ptr [rip+chain_active], 1
    inc qword ptr [rip+head_generation]
    call filters_head_observe

    # Send non-blocking receipt probe on this first active peer!
    mov rdi, [rsp]
    mov rsi, r12
    call .slot_send_receipt_probe
    jmp .shwh_ok

.shwh_maybe_cand:
    mov rax, [r12+0x30]
    cmp rax, [rip+eth_head_number]
    jbe .shwh_probe_only
    cmp qword ptr [rip+pool_cand_pending], 1
    jne .shwh_set_cand
    cmp rax, [rip+pool_cand_number]
    jbe .shwh_probe_only
.shwh_set_cand:
    mov [rip+pool_cand_number], rax
    mov rax, [rsp]
    mov [rip+pool_cand_peer], rax
    lea rdi, [rip+pool_cand_hash]
    lea rsi, [r12+0xc0]
    mov ecx, 4
    rep movsq
    mov qword ptr [rip+pool_cand_pending], 1
.shwh_probe_only:
    mov rdi, [rsp]
    mov rsi, r12
    call .slot_send_receipt_probe
    jmp .shwh_ok

.shwh_empty_reply:
    mov rdi, r12
    mov esi, r13d
    lea rdx, [rip+eth_payload]
    mov rcx, rbp
    call .slot_reply_empty
.shwh_ok:
    xor eax, eax
    jmp .shwh_ret
.shwh_bad:
    mov eax, -1
.shwh_ret:
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# .slot_reply_empty(rdi=slot_ptr, esi=req_code, rdx=rlp_ptr, rcx=rlp_len) -> 0/-1
.slot_reply_empty:
    push r12
    push r13
    sub rsp, 24
    mov r12, rdi
    mov r13d, esi
    mov rdi, rdx
    mov rsi, rcx
    call rlp_view
    test rax, rax
    jz .sre_done
    cmp r8d, 1
    jne .sre_done
    mov rdi, rax
    mov rsi, rdx
    xor edx, edx
    call rlp_nth
    test rax, rax
    jz .sre_done
    test r8d, r8d
    jnz .sre_done
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .sre_done
    mov rdi, rax
    lea rsi, [rsp+1]
    call rlp_u64
    mov byte ptr [rsp+rax+1], 0xc0
    inc rax
    lea ecx, [rax+0xc0]
    mov [rsp], cl
    lea rcx, [rax+1]
    mov rdi, r12
    lea esi, [r13+1]
    mov rdx, rsp
    call .slot_send_eth
.sre_done:
    xor eax, eax
    add rsp, 24
    pop r13
    pop r12
    ret

# .slot_send_receipt_probe(rdi=slot_idx, rsi=slot_ptr)
.slot_send_receipt_probe:
    cmp byte ptr [rsi+0x16], 1
    je .ssrp_done
    cmp qword ptr [rip+chain_active], 1
    jne .ssrp_done
    cmp qword ptr [rsi+0x60], 0
    jne .ssrp_done
    cmp qword ptr [rsi+0x70], 0
    jne .ssrp_done
    cmp qword ptr [rsi+0x688], 0
    jne .ssrp_done
    push r12
    sub rsp, 64
    mov r12, rsi
    lea rax, [rdi+0x70000]
    mov [r12+0x70], rax
    mov rdi, rax
    lea rsi, [rsp+1]
    call rlp_u64
    lea rdi, [rsp+rax+1]
    mov word ptr [rdi], 0xa0e1
    add rdi, 2
    lea rsi, [rip+eth_head_hash]
    mov ecx, 4
    rep movsq
    mov rcx, rdi
    sub rcx, rsp
    lea eax, [ecx+0xbf]
    mov [rsp], al
    mov rdi, r12
    mov esi, 0x1f
    mov rdx, rsp
    call .slot_send_eth
    add rsp, 64
    pop r12
.ssrp_done:
    ret

# .slot_handle_active_frame(rdi=slot_idx, rsi=slot_ptr, rdx=msg_ptr, rcx=msg_len, r8=now_ms) -> 0/-1
.slot_handle_active_frame:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40
    mov [rsp], rdi
    mov r12, rsi
    mov [rsp+8], r8

    cmp rcx, 2
    jl .shaf_bad
    movzx eax, byte ptr [rdx]
    cmp eax, 1
    je .shaf_bad
    mov r13d, eax

    lea rdi, [rdx+1]
    lea rsi, [rcx-1]
    lea rdx, [rip+eth_payload]
    mov ecx, 10485760
    call snappy_decode
    test rax, rax
    js .shaf_bad
    mov rbp, rax

    cmp r13d, 2
    je .shaf_ping
    cmp r13d, 3
    je .shaf_ok
    cmp r13d, 0x12
    je .shaf_txs
    cmp r13d, 0x18
    je .shaf_hashes
    cmp r13d, 0x1a
    je .shaf_pooled_txs
    cmp r13d, 0x11
    je .shaf_new_block_hashes
    cmp r13d, 0x17
    je .shaf_new_block
    cmp r13d, 0x21
    je .shaf_range_update
    cmp r13d, 0x20
    je .shaf_receipt_probe_reply
    cmp r13d, 0x13
    je .shaf_empty_reply
    cmp r13d, 0x15
    je .shaf_empty_reply
    cmp r13d, 0x19
    je .shaf_empty_reply
    cmp r13d, 0x1f
    je .shaf_empty_reply
    jmp .shaf_ok

.shaf_ping:
    mov rdi, r12
    mov esi, 3
    lea rdx, [rip+pool_empty_list]
    mov ecx, 1
    call .slot_send_eth
    jmp .shaf_ok

.shaf_empty_reply:
    mov rdi, r12
    mov esi, r13d
    lea rdx, [rip+eth_payload]
    mov rcx, rbp
    call .slot_reply_empty
    jmp .shaf_ok

.shaf_txs:
    cmp qword ptr [rip+fp_cfg_mode], 1
    je .shaf_ok
    lea rdi, [rip+eth_payload]
    mov rsi, rbp
    call rlp_validate
    test eax, eax
    js .shaf_bad
    mov rdi, [rsp]
    lea rsi, [rip+eth_payload]
    mov rdx, rbp
    mov rcx, [rsp+8]
    call mempool_on_peer_txs
    mov rax, [r12+0x18]
    mov [rip+peer_eth_version], rax
    mov edi, 0x12
    lea rsi, [rip+eth_payload]
    mov rdx, rbp
    call pending_observe
    jmp .shaf_ok

.shaf_hashes:
    cmp qword ptr [rip+fp_cfg_mode], 1
    je .shaf_ok
    lea rdi, [rip+eth_payload]
    mov rsi, rbp
    call rlp_validate
    test eax, eax
    js .shaf_bad
    mov rdi, [rsp]
    lea rsi, [rip+eth_payload]
    mov rdx, rbp
    mov rcx, [rsp+8]
    call mempool_on_peer_hashes
    jmp .shaf_ok

.shaf_pooled_txs:
    cmp qword ptr [rip+fp_cfg_mode], 1
    je .shaf_ok
    lea rdi, [rip+eth_payload]
    mov rsi, rbp
    call rlp_validate
    test eax, eax
    js .shaf_bad
    lea rdi, [rip+eth_payload]
    mov rsi, rbp
    call rlp_view
    test rax, rax
    jz .shaf_bad
    cmp r8d, 1
    jne .shaf_bad
    mov rdi, rax
    mov rsi, rdx
    mov edx, 1
    call rlp_nth
    test rax, rax
    jz .shaf_bad
    cmp r8d, 1
    jne .shaf_bad
    lea r14, [rax+rdx]
    sub r14, rcx
    mov r15, rcx
    mov rdi, [rsp]
    mov rsi, r14
    mov rdx, r15
    mov rcx, [rsp+8]
    call mempool_on_peer_txs
    mov rax, [r12+0x18]
    mov [rip+peer_eth_version], rax
    mov edi, 0x12
    mov rsi, r14
    mov rdx, r15
    call pending_observe
    jmp .shaf_ok

.shaf_receipt_probe_reply:
    cmp qword ptr [r12+0x70], 0
    je .shaf_ok
    lea rdi, [rip+eth_payload]
    mov rsi, rbp
    call rlp_validate
    test eax, eax
    js .shaf_bad
    lea rdi, [rip+eth_payload]
    mov rsi, rbp
    call rlp_view
    cmp r8d, 1
    jne .shaf_ok
    mov r14, rax
    mov r15, rdx
    mov rdi, r14
    mov rsi, r15
    xor edx, edx
    call rlp_nth
    test rax, rax
    jz .shaf_ok
    test r8d, r8d
    jnz .shaf_ok
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .shaf_ok
    cmp rax, [r12+0x70]
    jne .shaf_ok
    mov qword ptr [r12+0x70], 0
    mov rdi, r14
    mov rsi, r15
    mov edx, 1
    call rlp_nth
    test rax, rax
    jz .shaf_rcpt_no
    cmp r8d, 1
    jne .shaf_rcpt_no
    test rdx, rdx
    jz .shaf_rcpt_no
    mov qword ptr [r12+0x60], 100
    jmp .shaf_ok
.shaf_rcpt_no:
    mov qword ptr [r12+0x60], -1
    jmp .shaf_ok

.shaf_range_update:
    cmp qword ptr [r12+0x18], 69
    jne .shaf_ok
    lea rdi, [rip+eth_payload]
    mov rsi, rbp
    call rlp_validate
    test eax, eax
    js .shaf_bad
    lea rdi, [rip+eth_payload]
    mov rsi, rbp
    call rlp_view
    cmp r8d, 1
    jne .shaf_bad
    mov r14, rax
    mov r15, rdx
    mov rdi, r14
    mov rsi, r15
    xor edx, edx
    call rlp_nth
    test rax, rax
    jz .shaf_bad
    test r8d, r8d
    jnz .shaf_bad
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .shaf_bad
    mov rbx, rax
    mov rdi, r14
    mov rsi, r15
    mov edx, 1
    call rlp_nth
    test rax, rax
    jz .shaf_bad
    test r8d, r8d
    jnz .shaf_bad
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .shaf_bad
    cmp rax, rbx
    jb .shaf_bad
    mov [rsp+16], rax
    mov rdi, r14
    mov rsi, r15
    mov edx, 2
    call rlp_nth
    test rax, rax
    jz .shaf_bad
    test r8d, r8d
    jnz .shaf_bad
    cmp rdx, 32
    jne .shaf_bad
    mov [r12+0x28], rbx
    mov rcx, [rsp+16]
    mov [r12+0x30], rcx
    mov rdi, rax
    mov rsi, rcx
    mov rdx, [rsp]
    call .pool_note_peer_head
    jmp .shaf_ok

.shaf_new_block_hashes:
    lea rdi, [rip+eth_payload]
    mov rsi, rbp
    call rlp_validate
    test eax, eax
    js .shaf_bad
    lea rdi, [rip+eth_payload]
    mov rsi, rbp
    call rlp_view
    cmp r8d, 1
    jne .shaf_bad
    mov r14, rax
    lea r15, [rax+rdx]
    mov ebx, 64
.shaf_nbh_loop:
    cmp r14, r15
    jae .shaf_ok
    dec ebx
    jz .shaf_ok
    mov rdi, r14
    mov rsi, r15
    sub rsi, r14
    call rlp_view
    test rax, rax
    jz .shaf_bad
    cmp r8d, 1
    jne .shaf_bad
    add r14, rcx
    mov rbp, rax
    mov [rsp+24], rdx
    mov rdi, rbp
    mov rsi, rdx
    xor edx, edx
    call rlp_nth
    test rax, rax
    jz .shaf_bad
    test r8d, r8d
    jnz .shaf_bad
    cmp rdx, 32
    jne .shaf_bad
    mov [rsp+16], rax
    mov rdi, rbp
    mov rsi, [rsp+24]
    mov edx, 1
    call rlp_nth
    test rax, rax
    jz .shaf_bad
    test r8d, r8d
    jnz .shaf_bad
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .shaf_bad
    cmp rax, [r12+0x30]
    jb .shaf_nbh_note
    mov [r12+0x30], rax
.shaf_nbh_note:
    mov rdi, [rsp+16]
    mov rsi, rax
    mov rdx, [rsp]
    call .pool_note_peer_head
    jmp .shaf_nbh_loop

.shaf_new_block:
    lea rdi, [rip+eth_payload]
    mov rsi, rbp
    call rlp_validate
    test eax, eax
    js .shaf_bad
    lea rdi, [rip+eth_payload]
    mov rsi, rbp
    call rlp_view
    cmp r8d, 1
    jne .shaf_bad
    mov rdi, rax
    mov rsi, rdx
    xor edx, edx
    call rlp_nth
    test rax, rax
    jz .shaf_bad
    cmp r8d, 1
    jne .shaf_bad
    mov rdi, rax
    mov rsi, rdx
    xor edx, edx
    call rlp_nth
    test rax, rax
    jz .shaf_bad
    cmp r8d, 1
    jne .shaf_bad
    mov r14, rax
    mov r15, rdx
    lea rdi, [rax+rdx]
    sub rdi, rcx
    mov rsi, rcx
    lea rdx, [rip+pool_tmp_hash32]
    call keccak256
    mov rdi, r14
    mov rsi, r15
    mov edx, 8
    call rlp_nth
    test rax, rax
    jz .shaf_bad
    test r8d, r8d
    jnz .shaf_bad
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .shaf_bad
    cmp rax, [r12+0x30]
    jb .shaf_nb_note
    mov [r12+0x30], rax
.shaf_nb_note:
    lea rdi, [rip+pool_tmp_hash32]
    mov rsi, rax
    mov rdx, [rsp]
    call .pool_note_peer_head

.shaf_ok:
    xor eax, eax
    jmp .shaf_ret
.shaf_bad:
    mov eax, -1
.shaf_ret:
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# .pool_note_peer_head(rdi=hash32_ptr, rsi=number, rdx=peer_idx)
.pool_note_peer_head:
    cmp rsi, [rip+eth_head_number]
    jb .pnph_done
    cmp qword ptr [rip+pool_cand_pending], 1
    jne .pnph_save
    cmp rsi, [rip+pool_cand_number]
    jb .pnph_done
.pnph_save:
    mov [rip+pool_cand_number], rsi
    mov [rip+pool_cand_peer], rdx
    mov rsi, rdi
    lea rdi, [rip+pool_cand_hash]
    mov ecx, 4
    rep movsq
    mov qword ptr [rip+pool_cand_pending], 1
.pnph_done:
    ret

# pool_fill_pollfds(rdi = &pollfds[67])
pool_fill_pollfds:
    xor ecx, ecx
    lea rdx, [rip+pool_slots]
.pfp_loop:
    mov dword ptr [rdi], -1
    mov dword ptr [rdi+4], 0
    mov rax, [rdx+8]
    test rax, rax
    jz .pfp_next
    mov r8d, [rdx]
    mov [rdi], r8d
    mov r9w, 1
    cmp rax, ST_CONNECTING
    je .pfp_out_only
    cmp rax, ST_SEND_AUTH
    je .pfp_out_only
    cmp qword ptr [rdx+0x688], 0
    je .pfp_set_ev
    or r9w, 4
    jmp .pfp_set_ev
.pfp_out_only:
    mov r9w, 4
.pfp_set_ev:
    mov [rdi+4], r9w
.pfp_next:
    add rdi, 8
    add rdx, POOL_SLOT_SIZE
    inc ecx
    cmp ecx, POOL_MAX_PEERS
    jb .pfp_loop
    ret

# pool_on_poll(rdi = &pollfds[67], rsi = now_ms)
pool_on_poll:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 24
    mov r14, rdi
    mov r15, rsi
    mov dword ptr [rsp+8], 4
    xor ebx, ebx

.pop_slot_loop:
    movzx eax, word ptr [r14+rbx*8+6]
    test eax, eax
    jz .pop_next_slot
    mov ebp, eax

    mov rdi, rbx
    call .slot_ptr
    mov r12, rax
    mov r13, [r12+8]
    test r13, r13
    jz .pop_next_slot

    # Any POLLERR | POLLHUP | POLLNVAL (0x38) -> check SO_ERROR or close
    test ebp, 0x28
    jnz .pop_drop_penalize

    cmp r13, ST_CONNECTING
    je .pop_connecting
    cmp r13, ST_SEND_AUTH
    je .pop_send_auth
    cmp r13, ST_READ_ACK_HDR
    je .pop_read_ack_hdr
    cmp r13, ST_READ_ACK_BODY
    je .pop_read_ack_body

    # States >= ST_SEND_HELLO: flush any pending tx bytes first
    cmp qword ptr [r12+0x688], 0
    je .pop_check_rx
    test ebp, 4
    jz .pop_check_rx
    mov rdi, r12
    call .slot_flush_tx
    test eax, eax
    js .pop_drop_penalize
    jz .pop_check_rx
    # Transition SEND_* -> WAIT_*
    cmp qword ptr [r12+8], ST_SEND_HELLO
    jne .pop_chk_st_sent
    mov qword ptr [r12+8], ST_WAIT_HELLO
    jmp .pop_check_rx
.pop_chk_st_sent:
    cmp qword ptr [r12+8], ST_SEND_STATUS
    jne .pop_chk_gh_sent
    mov qword ptr [r12+8], ST_WAIT_STATUS
    jmp .pop_check_rx
.pop_chk_gh_sent:
    cmp qword ptr [r12+8], ST_SEND_GETHEAD
    jne .pop_check_rx
    mov qword ptr [r12+8], ST_WAIT_HEAD

.pop_check_rx:
    test ebp, 0x11
    jz .pop_next_slot
    mov dword ptr [rsp], 16
.pop_rx_drain:
    cmp qword ptr [r12+8], ST_WAIT_HELLO
    jb .pop_next_slot
    mov rdi, r12
    call .slot_try_read_frame
    test rax, rax
    js .pop_drop_penalize
    jz .pop_chk_hup
    mov [r12+0x50], r15
    mov rdx, rax
    mov rsi, [r12+0x6b8]

    mov rcx, [r12+8]
    cmp rcx, ST_ACTIVE
    je .pop_disp_active
    cmp rcx, ST_WAIT_HELLO
    je .pop_disp_hello
    cmp rcx, ST_WAIT_STATUS
    je .pop_disp_status
    cmp rcx, ST_WAIT_HEAD
    je .pop_disp_head
    mov rdi, r12
    call .slot_release_rx_frame
    jmp .pop_next_slot

.pop_disp_hello:
    mov rdi, r12
    call .slot_handle_hello
    push rax
    mov rdi, r12
    call .slot_release_rx_frame
    pop rax
    test eax, eax
    js .pop_drop_penalize
    jmp .pop_rx_next

.pop_disp_status:
    mov rdi, r12
    call .slot_handle_wait_status
    push rax
    mov rdi, r12
    call .slot_release_rx_frame
    pop rax
    test eax, eax
    js .pop_drop_penalize
    jmp .pop_rx_next

.pop_disp_head:
    mov rcx, rdx
    mov rdx, rsi
    mov rdi, rbx
    mov rsi, r12
    mov r8, r15
    call .slot_handle_wait_head
    push rax
    mov rdi, r12
    call .slot_release_rx_frame
    pop rax
    test eax, eax
    js .pop_drop_penalize
    jmp .pop_rx_next

.pop_disp_active:
    mov rcx, rdx
    mov rdx, rsi
    mov rdi, rbx
    mov rsi, r12
    mov r8, r15
    call .slot_handle_active_frame
    push rax
    mov rdi, r12
    call .slot_release_rx_frame
    pop rax
    test eax, eax
    js .pop_drop_penalize

.pop_rx_next:
    dec dword ptr [rsp]
    jnz .pop_rx_drain
    jmp .pop_next_slot

.pop_chk_hup:
    test ebp, 0x10
    jnz .pop_drop_penalize
    jmp .pop_next_slot

.pop_connecting:
    test ebp, 0x14
    jz .pop_next_slot
    mov dword ptr [rsp], 0
    mov dword ptr [rsp+4], 4
    mov eax, 55
    mov rdi, [r12]
    mov esi, 1
    mov edx, 4
    mov r10, rsp
    lea r8, [rsp+4]
    syscall
    test eax, eax
    js .pop_drop_penalize
    cmp dword ptr [rsp], 0
    jne .pop_drop_penalize
    cmp dword ptr [rsp+8], 0
    je .pop_next_slot
    dec dword ptr [rsp+8]
    call io_now
    mov r15, rax
    lea rax, [r15+5000]
    mov [r12+0x40], rax
    mov rdi, r12
    call .slot_begin_ecies_auth
    test eax, eax
    js .pop_drop_penalize
    # Try immediate write of auth_packet
.pop_send_auth:
    mov rdx, 384
    sub rdx, [r12+0x680]
    lea rsi, [r12+0x160]
    add rsi, [r12+0x680]
    mov eax, 44
    mov rdi, [r12]
    mov r10d, 0x4040
    xor r8d, r8d
    xor r9d, r9d
    syscall
    cmp rax, -11
    je .pop_next_slot
    cmp rax, -4
    je .pop_next_slot
    test rax, rax
    jle .pop_drop_penalize
    add [r12+0x680], rax
    cmp qword ptr [r12+0x680], 384
    jb .pop_next_slot
    mov qword ptr [r12+0x680], 0
    mov qword ptr [r12+0x688], 0
    mov qword ptr [r12+0x690], 0
    mov qword ptr [r12+0x698], 2
    mov qword ptr [r12+8], ST_READ_ACK_HDR
    jmp .pop_next_slot

.pop_read_ack_hdr:
    mov rdx, 2
    sub rdx, [r12+0x690]
    lea rsi, [r12+POOL_IOBUF_OFF]
    add rsi, [r12+0x690]
    mov eax, 45
    mov rdi, [r12]
    mov r10d, 0x40
    xor r8d, r8d
    xor r9d, r9d
    syscall
    cmp rax, -11
    je .pop_chk_hup
    cmp rax, -4
    je .pop_chk_hup
    test rax, rax
    jle .pop_drop_penalize
    add [r12+0x690], rax
    cmp qword ptr [r12+0x690], 2
    jb .pop_next_slot
    movzx eax, word ptr [r12+POOL_IOBUF_OFF]
    rol ax, 8
    cmp eax, 113
    jb .pop_drop_penalize
    cmp eax, 1119
    ja .pop_drop_penalize
    add eax, 2
    mov [r12+0x698], rax
    mov qword ptr [r12+8], ST_READ_ACK_BODY
    # Fall right into reading ack body if already in kernel socket buffer!
.pop_read_ack_body:
    mov rdx, [r12+0x698]
    sub rdx, [r12+0x690]
    lea rsi, [r12+POOL_IOBUF_OFF]
    add rsi, [r12+0x690]
    mov eax, 45
    mov rdi, [r12]
    mov r10d, 0x40
    xor r8d, r8d
    xor r9d, r9d
    syscall
    cmp rax, -11
    je .pop_chk_hup
    cmp rax, -4
    je .pop_chk_hup
    test rax, rax
    jle .pop_drop_penalize
    add [r12+0x690], rax
    mov rax, [r12+0x690]
    cmp rax, [r12+0x698]
    jb .pop_next_slot
    lea rsi, [rax-2]
    mov rdi, r12
    call .slot_finish_ack_and_send_hello
    test eax, eax
    js .pop_drop_penalize
    jmp .pop_next_slot

.pop_drop_penalize:
    mov rdi, rbx
    mov esi, 1
    mov rdx, r15
    call .pool_close_slot

.pop_next_slot:
    inc ebx
    cmp ebx, POOL_MAX_PEERS
    jb .pop_slot_loop

    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# Borrow / Release slot crypto <-> frames.s globals for synchronous RPC / block verification
# .pool_borrow_peer(rdi=slot_idx) -> 0 ok / -1 cannot borrow
.pool_borrow_peer:
    push r12
    push r13
    sub rsp, 8
    mov r13, rdi
    call .slot_ptr
    mov r12, rax
    cmp qword ptr [r12+8], ST_ACTIVE
    jne .pbp_bad

    # Flush any pending outbound bytes first
    cmp qword ptr [r12+0x688], 0
    je .pbp_chk_rx
    mov rdi, r12
    call .slot_flush_tx
    cmp eax, 1
    jne .pbp_bad

.pbp_chk_rx:
    # Ensure socket is at an exact RLPx frame boundary
    cmp qword ptr [r12+0x6a0], 0
    jne .pbp_bad

    # Copy slot crypto -> frames.s globals
    lea rsi, [r12+0x2e0]
    lea rdi, [rip+frame_aes_keys]
    mov ecx, 30
    rep movsq
    lea rsi, [r12+0x3d0]
    lea rdi, [rip+frame_mac_keys]
    mov ecx, 30
    rep movsq
    lea rsi, [r12+0x4c0]
    lea rdi, [rip+frame_in_counter]
    mov ecx, 2
    rep movsq
    lea rsi, [r12+0x4d0]
    lea rdi, [rip+frame_out_counter]
    mov ecx, 2
    rep movsq
    lea rsi, [r12+0x4e0]
    lea rdi, [rip+frame_egress_mac]
    mov ecx, 26
    rep movsq
    lea rsi, [r12+0x5b0]
    lea rdi, [rip+frame_ingress_mac]
    mov ecx, 26
    rep movsq

    mov rax, [r12]
    mov [rip+peer_fd], rax
    mov rax, [r12+0x18]
    mov [rip+peer_eth_version], rax
    mov rax, [r12+0x20]
    mov [rip+peer_snap_base], rax
    movzx eax, byte ptr [r12+0x17]
    mov [rip+peer_snap], rax
    mov rax, [r12+0x28]
    mov [rip+peer_earliest], rax
    mov rax, [r12+0x30]
    mov [rip+peer_latest], rax
    mov qword ptr [rip+eth_failed], 0
    mov qword ptr [rip+chain_active], 1
    xor eax, eax
    jmp .pbp_ret
.pbp_bad:
    mov eax, -1
.pbp_ret:
    add rsp, 8
    pop r13
    pop r12
    ret

# .pool_release_peer(rdi=slot_idx, rsi=now_ms)
.pool_release_peer:
    push r12
    push r13
    push r14
    mov r13, rdi
    mov r14, rsi
    call .slot_ptr
    mov r12, rax
    cmp qword ptr [r12+8], ST_ACTIVE
    jne .prp_done
    cmp qword ptr [rip+eth_failed], 0
    jne .prp_failed

.prp_save_alive:
    # Save updated RLPx counters & MACs back into slot!
    lea rsi, [rip+frame_in_counter]
    lea rdi, [r12+0x4c0]
    mov ecx, 2
    rep movsq
    lea rsi, [rip+frame_out_counter]
    lea rdi, [r12+0x4d0]
    mov ecx, 2
    rep movsq
    lea rsi, [rip+frame_egress_mac]
    lea rdi, [r12+0x4e0]
    mov ecx, 26
    rep movsq
    lea rsi, [rip+frame_ingress_mac]
    lea rdi, [r12+0x5b0]
    mov ecx, 26
    rep movsq
    mov rax, [rip+peer_earliest]
    mov [r12+0x28], rax
    mov rax, [rip+peer_latest]
    cmp rax, [r12+0x30]
    jb .prp_ts
    mov [r12+0x30], rax
.prp_ts:
    mov [r12+0x50], r14
    mov qword ptr [rip+peer_fd], -1
    jmp .prp_done

.prp_failed:
    # If eth_receive stopped ONLY because single-peer head_observe/pending_observe rejected an
    # unsolicited multi-peer PooledTransactions (0x1a) or >128-tx Transactions (0x12) gossip packet
    # (eth_receive_reason == 2), the RLPx AES-CTR / Keccak-MAC frame stream is 100% intact!
    # Keep the peer alive with a 1.2s borrow cooldown so pool_on_poll drains any in-flight reply.
    cmp qword ptr [rip+eth_receive_reason], 2
    jne .prp_close_dead
    mov qword ptr [rip+eth_failed], 0
    mov qword ptr [rip+eth_receive_reason], 0
    lea rax, [r14+1200]
    mov [r12+0x78], rax
    jmp .prp_save_alive

.prp_close_dead:
    mov qword ptr [rip+eth_failed], 0
    mov qword ptr [rip+peer_fd], -1
    mov rdi, r13
    mov esi, 1
    mov rdx, r14
    call .pool_close_slot
.prp_done:
    pop r14
    pop r13
    pop r12
    ret

# .pool_verify_head_candidate(rdi=now_ms)
.pool_verify_head_candidate:
    cmp qword ptr [rip+pool_cand_pending], 1
    jne .pvhc_ret
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 24
    mov r15, rdi
    mov qword ptr [rip+pool_cand_pending], 0

    lea rdi, [rip+pool_cand_hash]
    lea rsi, [rip+eth_head_hash]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jnz .pvhc_out

    lea rdi, [rip+pool_work_hash]
    lea rsi, [rip+pool_cand_hash]
    mov ecx, 4
    rep movsq
    mov rax, [rip+pool_cand_number]
    mov [rip+pool_work_number], rax
    mov r12, [rip+pool_cand_peer]
    mov [rip+pool_work_peer], r12

    mov rdi, r12
    call .pool_borrow_peer
    test eax, eax
    js .pvhc_pick_any
    jmp .pvhc_have_peer

.pvhc_pick_any:
    xor edi, edi
    xor esi, esi
    xor edx, edx
    xor ecx, ecx
    call .pool_pick_peer
    test rax, rax
    js .pvhc_out
    mov r12, rax
    mov rdi, r12
    call .pool_borrow_peer
    test eax, eax
    js .pvhc_out

.pvhc_have_peer:
    mov edi, 3000
    call io_begin

    lea rdi, [rip+pool_work_hash]
    call block_by_hash
    cmp rax, 1
    jne .pvhc_done_io
    mov rax, [rip+block_number]
    cmp rax, [rip+pool_work_number]
    jne .pvhc_done_io

    # Timestamp sanity (<= wall_now + 30)
    mov rdi, [rip+block_fields+11*16]
    mov rsi, [rip+block_fields+11*16+8]
    call be_u64
    test edx, edx
    js .pvhc_done_io
    mov r14, rax
    mov eax, 228
    xor edi, edi
    lea rsi, [rip+pool_tmp_hdr_req]
    syscall
    test eax, eax
    js .pvhc_done_io
    mov rax, [rip+pool_tmp_hdr_req]
    add rax, 30
    cmp r14, rax
    ja .pvhc_done_io

    # Save candidate raw header
    mov rax, [rip+block_header_size]
    mov [rip+pool_saved_hdr_size], rax
    mov rcx, rax
    lea rdi, [rip+pool_saved_hdr]
    lea rsi, [rip+block_header]
    rep movsb

    # Fast path: direct child of current eth_head_hash!
    cmp qword ptr [rip+chain_active], 1
    jne .pvhc_publish
    mov rax, [rip+eth_head_number]
    mov [rip+pool_anc_old_num], rax
    inc rax
    cmp rax, [rip+pool_work_number]
    jne .pvhc_walk_ancestors
    mov rdi, [rip+block_fields]
    lea rsi, [rip+eth_head_hash]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jnz .pvhc_publish

.pvhc_walk_ancestors:
    # Bounded 32-step common-ancestor check
    lea rdi, [rip+pool_anc_new_hash]
    lea rsi, [rip+pool_work_hash]
    mov ecx, 4
    rep movsq
    lea rdi, [rip+pool_anc_old_hash]
    lea rsi, [rip+eth_head_hash]
    mov ecx, 4
    rep movsq
    mov rax, [rip+pool_work_number]
    mov [rip+pool_anc_new_num], rax
    mov rax, [rip+eth_head_number]
    mov [rip+pool_anc_old_num], rax
    mov ebp, 32
.pvhc_anc_loop:
    mov rax, [rip+pool_anc_new_num]
    cmp rax, [rip+pool_anc_old_num]
    jne .pvhc_anc_step
    lea rdi, [rip+pool_anc_new_hash]
    lea rsi, [rip+pool_anc_old_hash]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jnz .pvhc_restore_hdr
.pvhc_anc_step:
    dec ebp
    js .pvhc_done_io
    lea rbx, [rip+pool_anc_new_hash]
    lea r13, [rip+pool_anc_new_num]
    mov rax, [r13]
    cmp rax, [rip+pool_anc_old_num]
    jae .pvhc_fetch_parent
    lea rbx, [rip+pool_anc_old_hash]
    lea r13, [rip+pool_anc_old_num]
.pvhc_fetch_parent:
    cmp qword ptr [r13], 0
    je .pvhc_done_io
    mov rdi, rbx
    call block_by_hash
    cmp rax, 1
    jne .pvhc_done_io
    mov rax, [rip+block_number]
    cmp rax, [r13]
    jne .pvhc_done_io
    mov rdi, rbx
    mov rsi, [rip+block_fields]
    mov ecx, 4
    rep movsq
    dec qword ptr [r13]
    jmp .pvhc_anc_loop

.pvhc_restore_hdr:
    lea rdi, [rip+pool_saved_hdr]
    mov rsi, [rip+pool_saved_hdr_size]
    call block_header_decode
    cmp rax, 1
    jne .pvhc_done_io

.pvhc_publish:
    mov rax, [rip+pool_anc_old_num]
    mov [rip+head_reorg_number], rax
    mov rcx, [rip+pool_saved_hdr_size]
    mov [rip+eth_header_size], rcx
    lea rdi, [rip+eth_header_raw]
    lea rsi, [rip+pool_saved_hdr]
    rep movsb
    lea rdi, [rip+eth_head_hash]
    lea rsi, [rip+pool_work_hash]
    mov ecx, 4
    rep movsq
    lea rdi, [rip+eth_state_root]
    mov rsi, [rip+block_fields+3*16]
    mov ecx, 4
    rep movsq
    mov rax, [rip+pool_work_number]
    mov [rip+eth_head_number], rax
    mov [rip+chain_timestamp], r14
    mov qword ptr [rip+chain_active], 1
    inc qword ptr [rip+head_generation]

    # Notify eth_subscribe(newHeads / logs) & HTTP filters
    call filters_head_observe

    # Fetch verified block body (and receipts when in mempool/all mode) for confirmed-block hooks!
    call block_body
    test eax, eax
    js .pvhc_done_io

    xor r8d, r8d
    cmp qword ptr [rip+fp_cfg_mode], 1
    je .pvhc_prune_legacy
    cmp qword ptr [rip+block_tx_count], 0
    je .pvhc_call_mempool_confirm
    call receipt_fetch
    test eax, eax
    jns .pvhc_rcpt_ok
    cmp qword ptr [rip+eth_receive_reason], 1
    jne .pvhc_call_mempool_confirm
    cmp qword ptr [rip+io_budget_exhausted], 0
    jne .pvhc_call_mempool_confirm
    mov qword ptr [rip+eth_failed], 0
    jmp .pvhc_call_mempool_confirm
.pvhc_rcpt_ok:
    mov rdi, r12
    call .slot_ptr
    mov qword ptr [rax+0x60], 100
    mov r8d, 1
.pvhc_call_mempool_confirm:
    mov rdi, [rip+block_number]
    lea rsi, [rip+block_hash]
    lea rdx, [rip+block_tx_hashes]
    mov rcx, [rip+block_tx_count]
    mov r9, r15
    call mempool_on_block_confirmed

.pvhc_prune_legacy:
    lea rdi, [rip+block_tx_hashes]
    mov rsi, [rip+block_tx_count]
    call pending_mined
    call receipt_release

.pvhc_txindex_hook:
    mov rdi, [rip+block_number]
    lea rsi, [rip+block_hash]
    lea rdx, [rip+block_tx_hashes]
    mov rcx, [rip+block_tx_count]
    call txindex_on_confirmed_block

.pvhc_done_io:
    call io_end
    mov rdi, r12
    mov rsi, r15
    call .pool_release_peer

.pvhc_out:
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
.pvhc_ret:
    ret

# .pool_poll_next_blocks(rdi=now_ms, esi=max_blocks) -> rax = blocks_advanced
# Proactively polls & walks contiguous canonical blocks (H_cur + 1 .. H_cur + K) across active peers
# so live Bor ETH/69 peers that omit 0x11/0x17 pushes never stall head_block or miss confirmations.
.pool_poll_next_blocks:
    cmp qword ptr [rip+chain_active], 1
    jne .ppnb_zero
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40
    mov [rsp], rdi
    mov [rsp+8], rsi
    mov qword ptr [rsp+16], 0
    mov qword ptr [rsp+24], 0
    mov qword ptr [rsp+32], 2

.ppnb_peer_loop:
    mov rax, [rip+pool_tip_poll_cursor]
    mov [rip+pool_rr_cursor], rax
    xor edi, edi
    mov esi, 1
    xor edx, edx
    mov rcx, [rsp+24]
    call .pool_pick_peer
    test rax, rax
    js .ppnb_done
    mov r12, rax
    lea rcx, [rax+1]
    and ecx, POOL_MAX_PEERS - 1
    mov [rip+pool_tip_poll_cursor], rcx
    bts qword ptr [rsp+24], r12

    mov rdi, r12
    call .pool_borrow_peer
    test eax, eax
    js .ppnb_next_peer

.ppnb_blk_loop:
    mov rax, [rsp+16]
    cmp rax, [rsp+8]
    jae .ppnb_release

    mov edi, 800
    call io_begin
    mov r13, [rip+eth_head_number]
    inc r13
    mov rdi, r13
    call block_by_number_remote
    test rax, rax
    jle .ppnb_release
    cmp [rip+block_number], r13
    jne .ppnb_release

    # Timestamp sanity (<= wall_now + 30)
    mov rdi, [rip+block_fields+11*16]
    mov rsi, [rip+block_fields+11*16+8]
    call be_u64
    test edx, edx
    js .ppnb_release
    mov r14, rax
    mov eax, 228
    xor edi, edi
    lea rsi, [rip+pool_tmp_hdr_req]
    syscall
    test eax, eax
    js .ppnb_release
    mov rax, [rip+pool_tmp_hdr_req]
    add rax, 30
    cmp r14, rax
    ja .ppnb_release

    # Check parentHash == eth_head_hash (contiguous child vs shallow reorg)
    mov rdi, [rip+block_fields]
    lea rsi, [rip+eth_head_hash]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jz .ppnb_reorg_detected

    # Publish verified contiguous block H + 1
    mov rax, [rip+eth_head_number]
    mov [rip+head_reorg_number], rax
    mov rcx, [rip+block_header_size]
    mov [rip+eth_header_size], rcx
    lea rdi, [rip+eth_header_raw]
    lea rsi, [rip+block_header]
    rep movsb
    lea rdi, [rip+eth_head_hash]
    lea rsi, [rip+block_hash]
    mov ecx, 4
    rep movsq
    lea rdi, [rip+eth_state_root]
    mov rsi, [rip+block_fields+3*16]
    mov ecx, 4
    rep movsq
    mov [rip+eth_head_number], r13
    mov [rip+chain_timestamp], r14
    cmp r13, [rip+peer_latest]
    jbe .ppnb_bump_gen
    mov [rip+peer_latest], r13
.ppnb_bump_gen:
    inc qword ptr [rip+head_generation]
    inc qword ptr [rsp+16]

    call filters_head_observe

    mov edi, 2500
    call io_begin
    call block_body
    test eax, eax
    js .ppnb_release

    xor r8d, r8d
    cmp qword ptr [rip+fp_cfg_mode], 1
    je .ppnb_prune
    cmp qword ptr [rip+block_tx_count], 0
    je .ppnb_confirm
    call receipt_fetch
    test eax, eax
    jns .ppnb_rcpt_ok
    cmp qword ptr [rip+eth_receive_reason], 1
    jne .ppnb_confirm
    cmp qword ptr [rip+io_budget_exhausted], 0
    jne .ppnb_confirm
    mov qword ptr [rip+eth_failed], 0
    mov rdi, r12
    call .slot_ptr
    mov qword ptr [rax+0x60], -1
    xor r8d, r8d
    jmp .ppnb_confirm
.ppnb_rcpt_ok:
    mov rdi, r12
    call .slot_ptr
    mov qword ptr [rax+0x60], 100
    mov r8d, 1
.ppnb_confirm:
    mov rdi, [rip+block_number]
    lea rsi, [rip+block_hash]
    lea rdx, [rip+block_tx_hashes]
    mov rcx, [rip+block_tx_count]
    mov r9, [rsp]
    call mempool_on_block_confirmed

.ppnb_prune:
    lea rdi, [rip+block_tx_hashes]
    mov rsi, [rip+block_tx_count]
    call pending_mined
    call receipt_release

    mov rdi, [rip+block_number]
    lea rsi, [rip+block_hash]
    lea rdx, [rip+block_tx_hashes]
    mov rcx, [rip+block_tx_count]
    call txindex_on_confirmed_block

    cmp qword ptr [rip+eth_failed], 0
    jne .ppnb_release
    jmp .ppnb_blk_loop

.ppnb_reorg_detected:
    lea rdi, [rip+pool_cand_hash]
    lea rsi, [rip+block_hash]
    mov ecx, 4
    rep movsq
    mov [rip+pool_cand_number], r13
    mov [rip+pool_cand_peer], r12
    mov qword ptr [rip+pool_cand_pending], 1
    call io_end
    mov rdi, r12
    mov rsi, [rsp]
    call .pool_release_peer
    mov rdi, [rsp]
    call .pool_verify_head_candidate
    jmp .ppnb_done

.ppnb_release:
    call io_end
    mov rdi, r12
    mov rsi, [rsp]
    call .pool_release_peer
    cmp qword ptr [rsp+16], 0
    jne .ppnb_done

.ppnb_next_peer:
    dec qword ptr [rsp+32]
    jnz .ppnb_peer_loop

.ppnb_done:
    mov rax, [rsp+16]
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.ppnb_zero:
    xor eax, eax
    ret

# pool_init() -> 0/-1
pool_init:
    push rbx
    mov qword ptr [rip+peer_fd], -1
    xor ebx, ebx
    lea rdi, [rip+pool_slots]
.pi_slots:
    mov qword ptr [rdi], -1
    mov qword ptr [rdi+8], ST_FREE
    add rdi, POOL_SLOT_SIZE
    inc ebx
    cmp ebx, POOL_MAX_PEERS
    jb .pi_slots

    cmp qword ptr [rip+pool_enabled], 1
    jne .pi_ok
    call peer_identity_init
    test eax, eax
    js .pi_bad
    call discv4_init
    test eax, eax
    js .pi_bad
    call io_now
    mov rdi, rax
    call pool_tick
.pi_ok:
    xor eax, eax
    pop rbx
    ret
.pi_bad:
    mov eax, -1
    pop rbx
    ret

pool_shutdown:
    push rbx
    push r12
    sub rsp, 8
    call io_now
    mov r12, rax
    xor ebx, ebx
.psd_close_loop:
    mov rdi, rbx
    xor esi, esi
    mov rdx, r12
    call .pool_close_slot
    inc ebx
    cmp ebx, POOL_MAX_PEERS
    jb .psd_close_loop
    call discv4_close
    add rsp, 8
    pop r12
    pop rbx
    ret

# pool_tick(rdi=now_ms)
pool_tick:
    cmp qword ptr [rip+pool_enabled], 1
    jne .ptk_ret
    push rbp
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 16
    mov r12, rdi

    call pending_tick
    call filters_tick
    call filters_head_observe

    # 1. Advance canonical head contiguously (both push announcements & 1.2s proactive tip poll!)
    cmp qword ptr [rip+pool_cand_pending], 1
    jne .ptk_proactive_poll
    cmp qword ptr [rip+chain_active], 1
    jne .ptk_verify_cand_direct
    mov rax, [rip+pool_cand_number]
    mov rdx, [rip+eth_head_number]
    inc rdx
    cmp rax, rdx
    jbe .ptk_verify_cand_direct
    sub rax, [rip+eth_head_number]
    cmp rax, 64
    ja .ptk_verify_cand_direct
    # Walk intermediate blocks H+1 .. pool_cand_number sequentially so ZERO confirmations are skipped!
    mov rdi, r12
    mov esi, 6
    call .pool_poll_next_blocks
    mov [rip+pool_last_tip_poll_ms], r12
    mov rcx, [rip+eth_head_number]
    cmp rcx, [rip+pool_cand_number]
    jb .ptk_chk_walk_progress
    mov qword ptr [rip+pool_cand_pending], 0
    jmp .ptk_after_tip
.ptk_chk_walk_progress:
    test rax, rax
    jnz .ptk_after_tip
.ptk_verify_cand_direct:
    mov rdi, r12
    call .pool_verify_head_candidate
    mov [rip+pool_last_tip_poll_ms], r12
    jmp .ptk_after_tip

.ptk_proactive_poll:
    cmp qword ptr [rip+chain_active], 1
    jne .ptk_after_tip
    mov rax, r12
    sub rax, [rip+pool_last_tip_poll_ms]
    cmp rax, 1200
    jb .ptk_after_tip
    mov [rip+pool_last_tip_poll_ms], r12
    mov rdi, r12
    mov esi, 4
    call .pool_poll_next_blocks

.ptk_after_tip:
    # 2. Handshake deadline sweep
    xor ebx, ebx
.ptk_hs_loop:
    mov rdi, rbx
    call .slot_ptr
    mov r8, [rax+8]
    test r8, r8
    jz .ptk_hs_next
    cmp r8, ST_ACTIVE
    jae .ptk_hs_next
    cmp r12, [rax+0x40]
    jb .ptk_hs_next
    mov rdi, rbx
    mov esi, 1
    mov rdx, r12
    call .pool_close_slot
.ptk_hs_next:
    inc ebx
    cmp ebx, POOL_MAX_PEERS
    jb .ptk_hs_loop

    # 3. Every 15s peer health maintenance: keepalive Ping, silent/stale eviction, receipt probe
    mov rax, r12
    sub rax, [rip+pool_last_maint_ms]
    cmp rax, 15000
    jb .ptk_dial
    mov [rip+pool_last_maint_ms], r12
    xor ebx, ebx
.ptk_maint_loop:
    mov rdi, rbx
    call .slot_ptr
    mov r13, rax
    cmp qword ptr [r13+8], ST_ACTIVE
    jne .ptk_maint_next

    # Evict peers silent for > 45s
    mov rax, r12
    sub rax, [r13+0x50]
    cmp rax, 45000
    ja .ptk_maint_evict

    # Evict non-pinned ETH/69 peers whose advertised range fell > 256 blocks behind verified canonical tip
    cmp byte ptr [r13+0x16], 1
    je .ptk_maint_ping
    cmp qword ptr [r13+0x18], 69
    jne .ptk_maint_ping
    cmp qword ptr [rip+chain_active], 1
    jne .ptk_maint_ping
    mov rax, [r13+0x30]
    add rax, 256
    cmp rax, [rip+eth_head_number]
    jb .ptk_maint_evict

.ptk_maint_ping:
    mov rax, r12
    sub rax, [r13+0x58]
    cmp rax, 15000
    jb .ptk_maint_probe
    mov [r13+0x58], r12
    mov rdi, r13
    mov esi, 2
    lea rdx, [rip+pool_empty_list]
    mov ecx, 1
    call .slot_send_eth

.ptk_maint_probe:
    mov rdi, rbx
    mov rsi, r13
    call .slot_send_receipt_probe
    jmp .ptk_maint_next

.ptk_maint_evict:
    mov rdi, rbx
    mov esi, 1
    mov rdx, r12
    call .pool_close_slot
.ptk_maint_next:
    inc ebx
    cmp ebx, POOL_MAX_PEERS
    jb .ptk_maint_loop

    # If pool is full (active == max_peers) in rpc/all mode with 0 SNAP peers, rotate 1 non-pinned non-SNAP peer
    cmp qword ptr [rip+fp_cfg_mode], 2
    je .ptk_dial
    call pool_active_count
    cmp rax, [rip+fp_cfg_max_peers]
    jb .ptk_dial
    call pool_snap_count
    test rax, rax
    jnz .ptk_dial
    xor ebx, ebx
.ptk_find_nosnap:
    mov rdi, rbx
    call .slot_ptr
    cmp qword ptr [rax+8], ST_ACTIVE
    jne .ptk_fn_next
    cmp byte ptr [rax+0x16], 1
    je .ptk_fn_next
    cmp byte ptr [rax+0x17], 0
    jne .ptk_fn_next
    mov rdi, rbx
    mov esi, 1
    mov rdx, r12
    call .pool_close_slot
    jmp .ptk_dial
.ptk_fn_next:
    inc ebx
    cmp ebx, POOL_MAX_PEERS
    jb .ptk_find_nosnap

.ptk_dial:
    mov rdi, r12
    call discv4_tick

    mov rax, r12
    sub rax, [rip+pool_last_dial_ms]
    cmp rax, 120
    jb .ptk_out
    mov [rip+pool_last_dial_ms], r12

    # Pace new dials at up to 4 per 120ms tick with <= 28 concurrent handshakes in flight
    # so firewalled IPs rotate rapidly (~16+ dials/s) while <= 4 ECIES/tick keeps HTTP/WS <30ms!
    mov r14d, 4
.ptk_refill_loop:
    test r14d, r14d
    jz .ptk_out
    call pool_active_count
    cmp rax, [rip+fp_cfg_max_peers]
    jae .ptk_out
    call pool_connecting_count
    cmp rax, 28
    jae .ptk_out
    call .pool_total_in_use
    cmp qword ptr [rip+fp_cfg_no_discovery], 1
    jne .ptk_cap_64
    cmp rax, [rip+fp_cfg_max_peers]
    jae .ptk_out
    jmp .ptk_try_static
.ptk_cap_64:
    cmp rax, POOL_MAX_PEERS
    jae .ptk_out

.ptk_try_static:
    # Priority 1: Static --peer entries
    mov rcx, [rip+pool_static_count]
    test rcx, rcx
    jz .ptk_try_discv4
    mov rbp, rcx
.ptk_static_scan:
    mov rax, [rip+pool_static_cursor]
    inc rax
    xor edx, edx
    div qword ptr [rip+pool_static_count]
    mov [rip+pool_static_cursor], rdx
    mov rbx, rdx
    imul rax, rbx, 96
    lea r13, [rip+pool_static_peers]
    add r13, rax
    cmp word ptr [r13+6], 0
    jne .ptk_static_next
    cmp r12, [r13+8]
    jb .ptk_static_next
    mov edi, [r13]
    mov esi, 1
    call pool_ip_can_dial
    test eax, eax
    jz .ptk_static_next

    mov word ptr [r13+6], 1
    mov rcx, rbx
    not rcx
    dec rcx
    mov edi, [r13]
    movzx esi, word ptr [r13+4]
    lea rdx, [r13+32]
    mov r8d, 1
    mov r9, r12
    call .pool_start_dial
    test eax, eax
    jz .ptk_dialed_one
    mov word ptr [r13+6], 0
.ptk_static_next:
    dec rbp
    jnz .ptk_static_scan

.ptk_try_discv4:
    cmp qword ptr [rip+fp_cfg_no_discovery], 1
    je .ptk_out
    mov rdi, r12
    lea rsi, [rip+pool_tmp_cand]
    call discv4_next_candidate
    test rax, rax
    js .ptk_out
    mov rbx, rax
    mov rdi, rbx
    mov esi, 1
    call discv4_mark_connected
    mov edi, [rip+pool_tmp_cand]
    movzx esi, word ptr [rip+pool_tmp_cand+6]
    lea rdx, [rip+pool_tmp_cand+8]
    mov rcx, rbx
    xor r8d, r8d
    mov r9, r12
    call .pool_start_dial
    test eax, eax
    jz .ptk_dialed_one
    mov rdi, rbx
    xor esi, esi
    call discv4_mark_connected
    jmp .ptk_out

.ptk_dialed_one:
    dec r14d
    jmp .ptk_refill_loop

.ptk_out:
    add rsp, 16
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
.ptk_ret:
    ret

# .pool_pick_peer(edi=need_snap, esi=prefer_receipt, rdx=target_block_or_0, rcx=exclude_mask64) -> rax=slot_idx or -1
.pool_pick_peer:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov r12d, edi
    mov r13d, esi
    mov r14, rdx
    mov r15, rcx
    call io_now
    mov [rsp], rax

    mov rbp, -1
    mov r10, -1000
    xor ebx, ebx
.ppp_loop:
    mov rax, [rip+pool_rr_cursor]
    add rax, rbx
    and eax, POOL_MAX_PEERS - 1
    bt r15, rax
    jc .ppp_next

    mov r8, rax
    shl rax, POOL_SLOT_SHIFT
    lea r9, [rip+pool_slots]
    add r9, rax

    cmp qword ptr [r9+8], ST_ACTIVE
    jne .ppp_next
    cmp qword ptr [r9+0x6a0], 0
    jne .ppp_next
    cmp qword ptr [r9+0x688], 0
    jne .ppp_next

    test r12d, r12d
    jz .ppp_score_start
    cmp byte ptr [r9+0x17], 1
    jne .ppp_next

.ppp_score_start:
    mov rcx, 10
    mov rax, [rsp]
    cmp rax, [r9+0x78]
    jae .ppp_no_cd
    sub rcx, 400
.ppp_no_cd:
    cmp byte ptr [r9+0x17], 1
    jne .ppp_chk_rcpt
    add rcx, [r9+0x68]
.ppp_chk_rcpt:
    test r13d, r13d
    jz .ppp_chk_range
    cmp qword ptr [r9+0x60], 0
    jg .ppp_rcpt_good
    jl .ppp_rcpt_bad
    jmp .ppp_chk_range
.ppp_rcpt_good:
    add rcx, 200
    jmp .ppp_chk_range
.ppp_rcpt_bad:
    sub rcx, 150

.ppp_chk_range:
    test r14, r14
    jz .ppp_chk_tip
    cmp qword ptr [r9+0x18], 69
    jne .ppp_chk_tip
    cmp r14, [r9+0x28]
    jb .ppp_out_of_range
    mov rax, [r9+0x30]
    add rax, 64
    cmp r14, rax
    ja .ppp_out_of_range
    add rcx, 150
    jmp .ppp_compare
.ppp_out_of_range:
    sub rcx, 500
    jmp .ppp_compare

.ppp_chk_tip:
    mov rax, [r9+0x30]
    cmp rax, [rip+eth_head_number]
    jb .ppp_compare
    add rcx, 50

.ppp_compare:
    cmp rcx, r10
    jle .ppp_next
    mov r10, rcx
    mov rbp, r8
.ppp_next:
    inc ebx
    cmp ebx, POOL_MAX_PEERS
    jb .ppp_loop

    cmp rbp, -1
    je .ppp_ret
    lea rax, [rbp+1]
    and eax, POOL_MAX_PEERS - 1
    mov [rip+pool_rr_cursor], rax
.ppp_ret:
    mov rax, rbp
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

pool_batch_begin:
    mov qword ptr [rip+pool_batch_peer], -1
    ret
pool_batch_end:
    mov qword ptr [rip+pool_batch_peer], -1
    ret

# pool_chain_rpc(rdi=method_cstr, rsi=params_tok, rdx=out_buf, rcx=cap) -> rax (json_len or -err)
pool_chain_rpc:
    cmp qword ptr [rip+pool_enabled], 1
    je .pcr_pool
    jmp chain_rpc

.pcr_pool:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 56
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx

    # 1. net_peerCount -> return actual active peer count across multi-peer pool!
    mov rdi, r12
    lea rsi, [rip+pcr_m_peercount]
    call c_streq
    test eax, eax
    jz .pcr_chk_send
    test r13, r13
    jz .pcr_peercount_ok
    cmp qword ptr [r13], 91
    jne .pcr_badparams
    lea rax, [r13+32]
    cmp rax, [r13+24]
    jne .pcr_badparams
.pcr_peercount_ok:
    mov rdi, r14
    mov rsi, r15
    call j_init
    call pool_active_count
    mov rdi, rax
    call j_u64
    call j_finish
    jmp .pcr_ret

.pcr_chk_send:
    # 2. eth_sendRawTransaction -> validate once, fan out to up to 8 active peers, NEVER auto-replay!
    mov rdi, r12
    lea rsi, [rip+pcr_m_sendraw]
    call c_streq
    test eax, eax
    jz .pcr_classify
    mov rdi, r13
    mov rsi, r14
    mov rdx, r15
    call .pool_rpc_send_raw
    jmp .pcr_ret

.pcr_classify:
    # Classify method for smart peer selection:
    # [rsp+0]  = need_snap (0/1)
    # [rsp+8]  = prefer_receipt (0/1)
    # [rsp+16] = target_block (u64, 0 if unknown/latest)
    # [rsp+24] = max_attempts (1..4)
    # [rsp+32] = exclude_mask (u64)
    mov qword ptr [rsp], 0
    mov qword ptr [rsp+8], 0
    mov qword ptr [rsp+16], 0
    mov qword ptr [rsp+24], 3
    mov qword ptr [rsp+32], 0

    mov rdi, r12
    call .classify_rpc_method
    mov [rsp], eax
    mov [rsp+8], edx
    test eax, eax
    jz .pcr_hint
    mov qword ptr [rsp+24], 4

.pcr_hint:
    # Extract block number hint if param 0 (or param 1/2 for state methods) is a hex quantity
    mov rdi, r13
    xor esi, esi
    cmp dword ptr [rsp], 1
    jne .pcr_try_param_num
    mov esi, 1
.pcr_try_param_num:
    call json_param
    test rax, rax
    jz .pcr_check_active
    mov rdi, rax
    call json_u64
    test edx, edx
    js .pcr_check_active
    mov [rsp+16], rax

.pcr_check_active:
    call pool_active_count
    test rax, rax
    jnz .pcr_retry_loop
    mov ebx, 16
.pcr_wait_connecting:
    call pool_connecting_count
    test rax, rax
    jz .pcr_no_active
    lea rdi, [rip+pool_wait_pfds]
    call pool_fill_pollfds
    xor esi, esi
    xor ecx, ecx
    lea r8, [rip+pool_wait_pfds]
    lea r9, [rip+pool_wait_compact]
    lea r10, [rip+pool_wait_idx]
.pcr_wc_pack:
    mov eax, [r8+rcx*8]
    test eax, eax
    js .pcr_wc_skip
    mov rdx, [r8+rcx*8]
    mov [r9+rsi*8], rdx
    mov [r10+rsi*4], ecx
    inc esi
.pcr_wc_skip:
    inc ecx
    cmp ecx, 64
    jb .pcr_wc_pack
    test esi, esi
    jz .pcr_no_active
    mov ebp, esi
    mov eax, 7
    lea rdi, [rip+pool_wait_compact]
    mov edx, 25
    syscall
    xor ecx, ecx
    lea r8, [rip+pool_wait_pfds]
    lea r9, [rip+pool_wait_compact]
    lea r10, [rip+pool_wait_idx]
.pcr_wc_unpack:
    cmp ecx, ebp
    jae .pcr_wc_pumped
    mov edx, [r10+rcx*4]
    movzx eax, word ptr [r9+rcx*8+6]
    mov [r8+rdx*8+6], ax
    inc ecx
    jmp .pcr_wc_unpack
.pcr_wc_pumped:
    call io_now
    mov rsi, rax
    lea rdi, [rip+pool_wait_pfds]
    call pool_on_poll
    call pool_active_count
    test rax, rax
    jnz .pcr_retry_loop
    dec ebx
    jnz .pcr_wait_connecting
.pcr_no_active:
    # No active peers: delegate once with chain_active=0 so local methods (net_listening, experiment_capabilities)
    # and param-validation checks behave identically!
    mov qword ptr [rip+chain_active], 0
    mov rdi, r12
    mov rsi, r13
    mov rdx, r14
    mov rcx, r15
    call chain_rpc
    jmp .pcr_ret

.pcr_retry_loop:
    # Inside a batch, check if a batch peer is already pinned for SNAP state consistency
    cmp qword ptr [rip+rpc_in_batch], 1
    jne .pcr_pick
    cmp dword ptr [rsp], 1
    jne .pcr_pick
    mov rax, [rip+pool_batch_peer]
    cmp rax, -1
    je .pcr_pick
    mov qword ptr [rsp+24], 1
    mov rbx, rax
    jmp .pcr_borrow

.pcr_pick:
    mov edi, [rsp]
    mov esi, [rsp+8]
    mov rdx, [rsp+16]
    mov rcx, [rsp+32]
    call .pool_pick_peer
    test rax, rax
    js .pcr_fallback_any
    mov rbx, rax
    jmp .pcr_pin_batch

.pcr_fallback_any:
    cmp dword ptr [rsp], 1
    jne .pcr_unavail
    # No SNAP peer matched; try once so chain_rpc validates params before returning -32000
    xor edi, edi
    xor esi, esi
    xor edx, edx
    mov rcx, [rsp+32]
    call .pool_pick_peer
    test rax, rax
    js .pcr_unavail
    mov rbx, rax
    mov qword ptr [rsp+24], 1

.pcr_pin_batch:
    cmp qword ptr [rip+rpc_in_batch], 1
    jne .pcr_borrow
    cmp dword ptr [rsp], 1
    jne .pcr_borrow
    mov [rip+pool_batch_peer], rbx
    mov qword ptr [rsp+24], 1

.pcr_borrow:
    bts qword ptr [rsp+32], rbx
    mov rdi, rbx
    call .pool_borrow_peer
    test eax, eax
    js .pcr_next_attempt

    call io_remaining
    mov [rsp+40], rax
    cmp qword ptr [rsp+24], 1
    jbe .pcr_call_chain
    mov edi, 2500
    call io_shorten

.pcr_call_chain:
    mov rdi, r12
    mov rsi, r13
    mov rdx, r14
    mov rcx, r15
    call chain_rpc
    mov rbp, rax

    # Restore remaining outer request I/O deadline
    mov rdi, [rsp+40]
    mov rax, 0x3fffffffffffffff
    cmp rdi, rax
    jae .pcr_release
    call io_begin

.pcr_release:
    call io_now
    mov rsi, rax
    mov rdi, rbx
    call .pool_release_peer

    # Success or definitive error (bad params, revert, halt, output limit) -> return immediately!
    test rbp, rbp
    jns .pcr_ok_score
    cmp rbp, -32602
    je .pcr_done_rbp
    cmp rbp, -32003
    je .pcr_done_rbp
    cmp rbp, -32004
    je .pcr_done_rbp
    cmp rbp, -32005
    je .pcr_done_rbp

    # -32000 unavailable on this peer: lower peer's receipt/snap score if applicable and fail over!
    mov rdi, rbx
    call .slot_ptr
    cmp dword ptr [rsp+8], 1
    jne .pcr_pen_snap
    mov qword ptr [rax+0x60], -1
.pcr_pen_snap:
    cmp dword ptr [rsp], 1
    jne .pcr_next_attempt
    cmp qword ptr [rax+0x68], 10
    jle .pcr_next_attempt
    sub qword ptr [rax+0x68], 30

.pcr_next_attempt:
    mov qword ptr [rip+io_budget_exhausted], 0
    call io_remaining
    cmp rax, 150
    jb .pcr_unavail
    dec qword ptr [rsp+24]
    jnz .pcr_retry_loop
    jmp .pcr_unavail

.pcr_ok_score:
    cmp dword ptr [rsp+8], 1
    jne .pcr_done_rbp
    mov rdi, rbx
    call .slot_ptr
    cmp qword ptr [rax+8], ST_ACTIVE
    jne .pcr_done_rbp
    mov qword ptr [rax+0x60], 100
.pcr_done_rbp:
    mov rax, rbp
    jmp .pcr_ret

.pcr_badparams:
    mov rax, -32602
    jmp .pcr_ret
.pcr_unavail:
    mov rax, -32000
.pcr_ret:
    add rsp, 56
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# .classify_rpc_method(rdi=method_cstr) -> eax=need_snap(0/1), edx=prefer_receipt(0/1)
.classify_rpc_method:
    push rbx
    push r12
    sub rsp, 8
    mov r12, rdi
    lea rbx, [rip+pcr_snap_methods]
.crm_snap:
    mov rsi, [rbx]
    test rsi, rsi
    jz .crm_rcpt_start
    mov rdi, r12
    call c_streq
    test eax, eax
    jnz .crm_is_snap
    add rbx, 8
    jmp .crm_snap
.crm_is_snap:
    mov eax, 1
    xor edx, edx
    add rsp, 8
    pop r12
    pop rbx
    ret
.crm_rcpt_start:
    lea rbx, [rip+pcr_rcpt_methods]
.crm_rcpt:
    mov rsi, [rbx]
    test rsi, rsi
    jz .crm_neither
    mov rdi, r12
    call c_streq
    test eax, eax
    jnz .crm_is_rcpt
    add rbx, 8
    jmp .crm_rcpt
.crm_is_rcpt:
    xor eax, eax
    mov edx, 1
    add rsp, 8
    pop r12
    pop rbx
    ret
.crm_neither:
    xor eax, eax
    xor edx, edx
    add rsp, 8
    pop r12
    pop rbx
    ret

# .pool_rpc_send_raw(rdi=params_tok, rsi=out_buf, rdx=cap) -> rax (json_len or -err)
.pool_rpc_send_raw:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    mov r12, rdi
    mov rdi, rsi
    mov rsi, rdx
    call j_init

    mov rdi, r12
    mov esi, 1
    call json_param
    test rax, rax
    jnz .prsr_params
    mov rdi, r12
    xor esi, esi
    call json_param
    test rax, rax
    jz .prsr_params
    cmp qword ptr [rax], 34
    jne .prsr_params
    cmp qword ptr [rax+16], 120004
    ja .prsr_limit
    mov rdi, rax
    lea rsi, [rip+pool_tmp_tx_wire]
    mov edx, 60000
    call json_hex
    test rax, rax
    jle .prsr_params
    mov r13, rax

    lea rdi, [rip+pool_tmp_tx_wire]
    mov rsi, r13
    lea rdx, [rip+pending_decode]
    call pending_validate
    test eax, eax
    js .prsr_unavail

    lea rdi, [rip+pending_decode+0x60]
    mov esi, 32
    call j_data
    call j_finish
    test rax, rax
    js .prsr_limit
    mov r14, rax

    lea rdi, [rip+pool_tmp_tx_wire]
    mov rsi, r13
    call pool_broadcast_tx
    test rax, rax
    jz .prsr_unavail

    lea rdi, [rip+pool_tmp_tx_wire]
    mov rsi, r13
    call pending_ingest
    mov rax, r14
    jmp .prsr_ret

.prsr_params:
    mov rax, -32602
    jmp .prsr_ret
.prsr_limit:
    mov rax, -32005
    jmp .prsr_ret
.prsr_unavail:
    mov rax, -32000
.prsr_ret:
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# ==============================================================================
# Strong INTERNAL_ABI.md Callbacks (called by Carbon 2 & Carbon 3)
# ==============================================================================

# pool_request_pooled_txs(rdi=peer_idx, rsi=hashes32_ptr, rdx=count) -> rax (0 sent, -1 busy/err)
pool_request_pooled_txs:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 16
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx

    test r14, r14
    jz .prpt_bad
    cmp r14, 256
    jbe .prpt_cnt_ok
    mov r14d, 256
.prpt_cnt_ok:
    # Build [req_id, [0xa0||h0, 0xa0||h1, ...]] into pool_tmp_pooled_rlp
    inc qword ptr [rip+pool_pooled_req_id]
    mov rdi, [rip+pool_pooled_req_id]
    lea rsi, [rip+pool_tmp_pooled_rlp+18]
    call rlp_u64
    mov rbx, rax

    imul rbp, r14, 33
    mov rdi, rbp
    mov esi, 1
    lea rdx, [rip+pool_tmp_pooled_rlp+18]
    add rdx, rbx
    call rlp_prefix
    lea rdi, [rip+pool_tmp_pooled_rlp+18]
    add rdi, rbx
    add rdi, rax
    add rbx, rax
    add rbx, rbp

    mov rcx, r14
    mov rsi, r13
.prpt_hash_loop:
    mov byte ptr [rdi], 0xa0
    inc rdi
    mov rax, [rsi]
    mov [rdi], rax
    mov rax, [rsi+8]
    mov [rdi+8], rax
    mov rax, [rsi+16]
    mov [rdi+16], rax
    mov rax, [rsi+24]
    mov [rdi+24], rax
    add rsi, 32
    add rdi, 32
    dec rcx
    jnz .prpt_hash_loop

    mov rdi, rbx
    mov esi, 1
    mov rdx, rsp
    call rlp_prefix
    lea r8, [rip+pool_tmp_pooled_rlp+18]
    sub r8, rax
    mov rdi, r8
    mov rsi, rsp
    mov rcx, rax
    rep movsb
    lea rcx, [rbx+rax]

    cmp qword ptr [rip+pool_enabled], 1
    jne .prpt_legacy
    cmp r12, POOL_MAX_PEERS
    jae .prpt_bad
    push r8
    push rcx
    mov rdi, r12
    call .slot_ptr
    pop rcx
    pop rdx
    cmp qword ptr [rax+8], ST_ACTIVE
    jne .prpt_bad
    mov rbx, rax
    mov rdi, rax
    mov esi, 0x19
    call .slot_send_eth
    test eax, eax
    js .prpt_bad
    call io_now
    add rax, 300
    mov [rbx+0x78], rax
    xor eax, eax
    jmp .prpt_ret

.prpt_legacy:
    cmp qword ptr [rip+chain_active], 1
    jne .prpt_bad
    mov rdi, [rip+peer_fd]
    test rdi, rdi
    js .prpt_bad
    mov esi, 0x19
    mov rdx, r8
    call eth_send
    movsx rax, eax
    jmp .prpt_ret

.prpt_bad:
    mov rax, -1
.prpt_ret:
    add rsp, 16
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# pool_broadcast_tx(rdi=raw_tx_ptr, rsi=raw_tx_len) -> rax (peers_sent)
pool_broadcast_tx:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 16
    test rsi, rsi
    jz .pbtx_zero
    cmp rsi, 60000
    ja .pbtx_zero

    lea rdx, [rip+pool_tmp_tx_wire+9]
    call pending_tx_wire
    mov r12, rax
    mov rdi, rax
    mov esi, 1
    mov rdx, rsp
    call rlp_prefix
    lea r13, [rip+pool_tmp_tx_wire+9]
    sub r13, rax
    mov rdi, r13
    mov rsi, rsp
    mov rcx, rax
    rep movsb
    add r12, rax

    cmp qword ptr [rip+pool_enabled], 1
    jne .pbtx_legacy

    xor r14d, r14d
    xor ebx, ebx
.pbtx_loop:
    cmp r14d, 8
    jae .pbtx_done
    mov rdi, rbx
    call .slot_ptr
    cmp qword ptr [rax+8], ST_ACTIVE
    jne .pbtx_next
    cmp qword ptr [rax+0x688], 0
    jne .pbtx_next
    mov rdi, rax
    mov esi, 0x12
    mov rdx, r13
    mov rcx, r12
    call .slot_send_eth
    test eax, eax
    js .pbtx_next
    inc r14d
.pbtx_next:
    inc ebx
    cmp ebx, POOL_MAX_PEERS
    jb .pbtx_loop
.pbtx_done:
    mov rax, r14
    jmp .pbtx_ret

.pbtx_legacy:
    cmp qword ptr [rip+chain_active], 1
    jne .pbtx_zero
    mov rdi, [rip+peer_fd]
    test rdi, rdi
    js .pbtx_zero
    mov esi, 0x12
    mov rdx, r13
    mov rcx, r12
    call eth_send
    test eax, eax
    js .pbtx_zero
    mov eax, 1
    jmp .pbtx_ret

.pbtx_zero:
    xor eax, eax
.pbtx_ret:
    add rsp, 16
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# pool_fetch_block_by_number(rdi=block_num) -> rax (1 found, 0 missing, -1 err)
pool_fetch_block_by_number:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov r12, rdi
    mov r15, [rip+chain_active]

    cmp qword ptr [rip+pool_enabled], 1
    je .pfbn_pool

    call block_by_number_remote
    cmp rax, 1
    jne .pfbn_ret_no_restore
    call block_body
    test eax, eax
    js .pfbn_err_no_restore
    mov eax, 1
    jmp .pfbn_ret_no_restore

.pfbn_pool:
    # Non-blocking 0ms drain of pool sockets so standalone `index` mode keeps peers fresh
    lea rdi, [rip+pool_wait_pfds]
    call pool_fill_pollfds
    xor esi, esi
    xor ecx, ecx
    lea r8, [rip+pool_wait_pfds]
    lea r9, [rip+pool_wait_compact]
    lea r10, [rip+pool_wait_idx]
.pfbn_pack0:
    mov eax, [r8+rcx*8]
    test eax, eax
    js .pfbn_skip0
    mov rdx, [r8+rcx*8]
    mov [r9+rsi*8], rdx
    mov [r10+rsi*4], ecx
    inc esi
.pfbn_skip0:
    inc ecx
    cmp ecx, 64
    jb .pfbn_pack0
    test esi, esi
    jz .pfbn_start_attempts
    mov ebp, esi
    mov eax, 7
    lea rdi, [rip+pool_wait_compact]
    xor edx, edx
    syscall
    xor ecx, ecx
    lea r8, [rip+pool_wait_pfds]
    lea r9, [rip+pool_wait_compact]
    lea r10, [rip+pool_wait_idx]
.pfbn_unpack0:
    cmp ecx, ebp
    jae .pfbn_pumped0
    mov edx, [r10+rcx*4]
    movzx eax, word ptr [r9+rcx*8+6]
    mov [r8+rdx*8+6], ax
    inc ecx
    jmp .pfbn_unpack0
.pfbn_pumped0:
    call io_now
    mov rsi, rax
    lea rdi, [rip+pool_wait_pfds]
    call pool_on_poll

.pfbn_start_attempts:
    xor r13d, r13d
    mov r14d, 5
    xor ebp, ebp
.pfbn_loop:
    xor edi, edi
    xor esi, esi
    mov rdx, r12
    mov rcx, r13
    call .pool_pick_peer
    test rax, rax
    js .pfbn_exhausted
    mov rbx, rax
    bts r13, rbx
    mov rdi, rbx
    call .pool_borrow_peer
    test eax, eax
    js .pfbn_next

    call io_remaining
    push rax
    mov edi, 2500
    call io_shorten

    mov rdi, r12
    call block_by_number_remote
    cmp rax, 1
    je .pfbn_get_body
    test rax, rax
    jnz .pfbn_restore_deadline
    mov ebp, 1
    jmp .pfbn_restore_deadline

.pfbn_get_body:
    call block_body
    test eax, eax
    js .pfbn_restore_deadline
    pop rdi
    mov rax, 0x3fffffffffffffff
    cmp rdi, rax
    jae .pfbn_ok_rel
    call io_begin
.pfbn_ok_rel:
    call io_now
    mov rsi, rax
    mov rdi, rbx
    call .pool_release_peer
    mov eax, 1
    jmp .pfbn_ret

.pfbn_restore_deadline:
    pop rdi
    mov rax, 0x3fffffffffffffff
    cmp rdi, rax
    jae .pfbn_fail_rel
    call io_begin
.pfbn_fail_rel:
    call io_now
    mov rsi, rax
    mov rdi, rbx
    call .pool_release_peer
    mov qword ptr [rip+io_budget_exhausted], 0

.pfbn_next:
    dec r14d
    jnz .pfbn_loop

.pfbn_exhausted:
    test ebp, ebp
    jz .pfbn_err
    xor eax, eax
    jmp .pfbn_ret
.pfbn_err:
    mov rax, -1
.pfbn_ret:
    push rax
    call pool_active_count
    test rax, rax
    jnz .pfbn_restore_ca
    xor r15d, r15d
.pfbn_restore_ca:
    mov [rip+chain_active], r15
    pop rax
    jmp .pfbn_pop

.pfbn_err_no_restore:
    mov rax, -1
.pfbn_ret_no_restore:
.pfbn_pop:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

.section .rodata
pool_hello_prefix:
    .byte 0x80,0xf8,0x69,5,0x90
    .ascii "free-polygon/1.0"
    .byte 0xd3,0xc5,0x83,0x65,0x74,0x68,68
    .byte 0xc5,0x83,0x65,0x74,0x68,69
    .byte 0xc6,0x84,0x73,0x6e,0x61,0x70,1,0x80,0xb8,0x40
.set pool_hello_prefix_len, . - pool_hello_prefix

pool_polygon_genesis:
    .byte 0xa9,0xc2,0x8c,0xe2,0x14,0x1b,0x56,0xc4,0x74,0xf1,0xdc,0x50,0x4b,0xee,0x9b,0x01
    .byte 0xeb,0x1b,0xd7,0xd1,0xa5,0x07,0x58,0x0d,0x55,0x19,0xd4,0x43,0x7a,0x97,0xde,0x1b

pool_status68:
    .byte 0xf8,0x50,68,0x81,137,0x80,0xa0
    .byte 0xa9,0xc2,0x8c,0xe2,0x14,0x1b,0x56,0xc4,0x74,0xf1,0xdc,0x50,0x4b,0xee,0x9b,0x01
    .byte 0xeb,0x1b,0xd7,0xd1,0xa5,0x07,0x58,0x0d,0x55,0x19,0xd4,0x43,0x7a,0x97,0xde,0x1b,0xa0
    .byte 0xa9,0xc2,0x8c,0xe2,0x14,0x1b,0x56,0xc4,0x74,0xf1,0xdc,0x50,0x4b,0xee,0x9b,0x01
    .byte 0xeb,0x1b,0xd7,0xd1,0xa5,0x07,0x58,0x0d,0x55,0x19,0xd4,0x43,0x7a,0x97,0xde,0x1b
    .byte 0xc9,0x84,0x0e,0x07,0xe7,0x22,0x83,0x33,0xcd,0xb8
.set pool_status68_len, . - pool_status68

pool_status69:
    .byte 0xf8,0x52,69,0x81,137,0x80,0xa0
    .byte 0xa9,0xc2,0x8c,0xe2,0x14,0x1b,0x56,0xc4,0x74,0xf1,0xdc,0x50,0x4b,0xee,0x9b,0x01
    .byte 0xeb,0x1b,0xd7,0xd1,0xa5,0x07,0x58,0x0d,0x55,0x19,0xd4,0x43,0x7a,0x97,0xde,0x1b
    .byte 0xc9,0x84,0x0e,0x07,0xe7,0x22,0x83,0x33,0xcd,0xb8,0x80,0x80,0xa0
    .byte 0xa9,0xc2,0x8c,0xe2,0x14,0x1b,0x56,0xc4,0x74,0xf1,0xdc,0x50,0x4b,0xee,0x9b,0x01
    .byte 0xeb,0x1b,0xd7,0xd1,0xa5,0x07,0x58,0x0d,0x55,0x19,0xd4,0x43,0x7a,0x97,0xde,0x1b
.set pool_status69_len, . - pool_status69

pool_empty_list: .byte 0xc0

pcr_m_peercount: .asciz "net_peerCount"
pcr_m_sendraw:   .asciz "eth_sendRawTransaction"

s_m_bal:    .asciz "eth_getBalance"
s_m_nonce:  .asciz "eth_getTransactionCount"
s_m_stor:   .asciz "eth_getStorageAt"
s_m_code:   .asciz "eth_getCode"
s_m_proof:  .asciz "eth_getProof"
s_m_call:   .asciz "eth_call"
s_m_est:    .asciz "eth_estimateGas"
s_m_acc:    .asciz "eth_createAccessList"
s_m_trc:    .asciz "debug_traceCall"
s_m_trp:    .asciz "debug_traceTransaction"

r_m_rcpt:   .asciz "eth_getTransactionReceipt"
r_m_brcpt:  .asciz "eth_getBlockReceipts"
r_m_logs:   .asciz "eth_getLogs"
r_m_flogs:  .asciz "eth_getFilterLogs"
r_m_fchg:   .asciz "eth_getFilterChanges"

.balign 8
pcr_snap_methods:
    .quad s_m_bal, s_m_nonce, s_m_stor, s_m_code, s_m_proof
    .quad s_m_call, s_m_est, s_m_acc, s_m_trc, s_m_trp, 0

pcr_rcpt_methods:
    .quad r_m_rcpt, r_m_brcpt, r_m_logs, r_m_flogs, r_m_fchg, 0

.section .note.GNU-stack,"",@progbits
