.intel_syntax noprefix
# Pure x86-64 assembly Ethereum/Polygon Discovery v4 (discv4) UDP engine.
# Packet layout:
#   [0..31]   mac  = Keccak256(sig || ptype || rlp_payload)
#   [32..96]  sig  = secp256k1 recoverable signature (r32 || s32 || v1) over Keccak256(ptype || rlp_payload)
#   [97]      type = 1 Ping | 2 Pong | 3 FindNode | 4 Neighbors
#   [98..N-1] RLP payload
#
# Bounded 512-slot discovered candidate table (112 bytes/entry = 57,344 bytes):
#   +0   ip_nbo       (u32)
#   +4   udp_port     (u16 HBO)
#   +6   tcp_port     (u16 HBO)
#   +8   flags        (u64: 1=USED, 2=CONNECTED, 4=WALKED, 8=BONDED, 16=CURVE_OK)
#   +16  eligible_ms  (u64)
#   +24  backoff_ms   (u64)
#   +32  last_seen_ms (u64)
#   +40  last_ping_ms (u64)
#   +48  pubkey       (64 bytes)

.equ DISCV4_MAX_BOOTNODES, 32
.equ DISCV4_TABLE_CAP,     512
.equ DISCV4_ENTRY_SIZE,    112

.section .data
.balign 8
.global discv4_fd, discv4_allow_loopback
discv4_fd:             .quad -1
discv4_allow_loopback: .quad 0

.section .bss
.balign 16
.global discv4_table, discv4_table_used
discv4_custom_count: .quad 0
discv4_custom_boots: .skip DISCV4_MAX_BOOTNODES * 72
discv4_active_count: .quad 0
discv4_active_boots: .skip DISCV4_MAX_BOOTNODES * 80
discv4_table_used:   .quad 0
discv4_scan_cursor:  .quad 0
discv4_walk_cursor:  .quad 0
discv4_last_tick_ms: .quad 0
discv4_table:        .skip DISCV4_TABLE_CAP * DISCV4_ENTRY_SIZE
discv4_rx_buf:       .skip 2048
discv4_tx_buf:       .skip 2048
discv4_rlp_tmp:      .skip 512
discv4_hash_tmp:     .skip 32
discv4_z_tmp:        .skip 32
discv4_nonce_tmp:    .skip 32
discv4_target_tmp:   .skip 64
discv4_pub_tmp:      .skip 64
discv4_pub_chk:      .skip 64
discv4_sockaddr:     .skip 16

.section .text
.global discv4_add_bootnode, discv4_init, discv4_close
.global discv4_on_readable, discv4_tick
.global discv4_is_public_ipv4, discv4_candidate_count
.global discv4_next_candidate, discv4_mark_connected, discv4_mark_failed
.global discv4_encode_ping, discv4_encode_pong, discv4_encode_findnode
.global discv4_handle_packet

# discv4_is_public_ipv4(edi = ip_nbo) -> eax (1 routable, 0 bogon/private)
# Allows 127.0.0.0/8 ONLY when discv4_allow_loopback == 1 (explicit loopback --bootnode).
discv4_is_public_ipv4:
    mov eax, edi
    movzx ecx, al
    mov edx, eax
    shr edx, 8
    movzx edx, dl

    # 0.0.0.0/8
    test ecx, ecx
    jz .dip_bogon
    # 10.0.0.0/8
    cmp ecx, 10
    je .dip_bogon
    # 100.64.0.0/10 (CGNAT)
    cmp ecx, 100
    jne .dip_chk_127
    mov r8d, edx
    and r8d, 0xc0
    cmp r8d, 64
    je .dip_bogon
.dip_chk_127:
    cmp ecx, 127
    jne .dip_chk_169
    cmp qword ptr [rip+discv4_allow_loopback], 1
    je .dip_public
    jmp .dip_bogon
.dip_chk_169:
    # 169.254.0.0/16
    cmp ecx, 169
    jne .dip_chk_172
    cmp edx, 254
    je .dip_bogon
.dip_chk_172:
    # 172.16.0.0/12
    cmp ecx, 172
    jne .dip_chk_192
    cmp edx, 16
    jb .dip_chk_192
    cmp edx, 31
    jbe .dip_bogon
.dip_chk_192:
    # 192.168.0.0/16
    cmp ecx, 192
    jne .dip_chk_mcast
    cmp edx, 168
    je .dip_bogon
.dip_chk_mcast:
    # 224.0.0.0/4 + 240.0.0.0/4 (multicast, reserved, 255.255.255.255)
    cmp ecx, 224
    jae .dip_bogon
.dip_public:
    mov eax, 1
    ret
.dip_bogon:
    xor eax, eax
    ret

# discv4_add_bootnode(edi=ip_nbo, esi=port_hbo, rdx=pub64_ptr) -> 0/-1
discv4_add_bootnode:
    mov rax, [rip+discv4_custom_count]
    cmp rax, DISCV4_MAX_BOOTNODES
    jae .dab_bad
    mov ecx, edi
    and ecx, 0xff
    cmp ecx, 127
    jne .dab_store
    mov qword ptr [rip+discv4_allow_loopback], 1
.dab_store:
    imul rax, rax, 72
    lea r8, [rip+discv4_custom_boots]
    add r8, rax
    mov [r8], edi
    mov [r8+4], si
    mov [r8+6], si
    lea rdi, [r8+8]
    mov rsi, rdx
    mov ecx, 8
    rep movsq
    inc qword ptr [rip+discv4_custom_count]
    xor eax, eax
    ret
.dab_bad:
    mov eax, -1
    ret

# .dv4_unix_now() -> rax = current wall-clock unix timestamp (seconds)
.dv4_unix_now:
    sub rsp, 24
    mov eax, 228
    xor edi, edi
    mov rsi, rsp
    syscall
    mov rax, [rsp]
    add rsp, 24
    ret

# .dv4_encode_endpoint(edi=ip_nbo, esi=udp_hbo, edx=tcp_hbo, rcx=out_buf) -> rax=encoded_len
.dv4_encode_endpoint:
    push r12
    push r13
    push r14
    sub rsp, 32
    mov r12, rcx
    mov r13d, esi
    mov r14d, edx
    mov byte ptr [rsp+1], 0x84
    mov [rsp+2], edi
    movzx edi, r13w
    lea rsi, [rsp+6]
    call rlp_u64
    lea r13, [rax+5]
    movzx edi, r14w
    lea rsi, [rsp+1+r13]
    call rlp_u64
    add r13, rax
    lea eax, [r13+0xc0]
    mov [r12], al
    lea rdi, [r12+1]
    lea rsi, [rsp+1]
    mov rcx, r13
    rep movsb
    lea rax, [r13+1]
    add rsp, 32
    pop r14
    pop r13
    pop r12
    ret

# .dv4_sign_packet(rdi=pkt_buf, rsi=body_len_from_97) -> rax=total_len (97+rsi) or -1
# Signs pkt_buf[97..97+rsi] using local_static, writes sig at [32..96] and mac at [0..31].
.dv4_sign_packet:
    push r12
    push r13
    sub rsp, 8
    mov r12, rdi
    mov r13, rsi
    call peer_identity_init
    test eax, eax
    js .dsp_bad
    lea rdi, [r12+97]
    mov rsi, r13
    lea rdx, [rip+discv4_z_tmp]
    call keccak256
.dsp_retry_nonce:
    lea rdi, [rip+discv4_nonce_tmp]
    mov esi, 32
    call random_bytes
    test eax, eax
    js .dsp_bad
    lea rdi, [rip+discv4_z_tmp]
    lea rsi, [rip+local_static]
    lea rdx, [rip+discv4_nonce_tmp]
    lea rcx, [r12+32]
    call secp_sign
    test eax, eax
    js .dsp_bad
    cmp byte ptr [r12+96], 1
    ja .dsp_retry_nonce
    lea rdi, [r12+32]
    lea rsi, [r13+65]
    mov rdx, r12
    call keccak256
    lea rax, [r13+97]
    jmp .dsp_ret
.dsp_bad:
    mov rax, -1
.dsp_ret:
    add rsp, 8
    pop r13
    pop r12
    ret

# discv4_encode_ping(edi=to_ip_nbo, esi=to_udp_hbo, edx=to_tcp_hbo, rcx=exp_unix, r8=out_buf) -> rax=pkt_len
discv4_encode_ping:
    push r12
    push r13
    sub rsp, 8
    mov r12, r8
    mov r13, rcx
    lea rcx, [rip+discv4_rlp_tmp+9]
    # version = 4, from = [0.0.0.0, 0, 0]
    mov byte ptr [rcx], 4
    mov dword ptr [rcx+1], 0x000084c7
    mov dword ptr [rcx+5], 0x80800000
    add rcx, 9
    call .dv4_encode_endpoint
    lea rdi, [rip+discv4_rlp_tmp+18]
    add rdi, rax
    mov rsi, rdi
    mov rdi, r13
    call rlp_u64
    lea rdx, [rip+discv4_rlp_tmp+9]
    sub rsi, rdx
    add rsi, rax
    mov r13, rsi
    mov rdi, rsi
    mov esi, 1
    lea rdx, [rip+discv4_rlp_tmp]
    call rlp_prefix
    mov byte ptr [r12+97], 1
    lea rdi, [r12+98]
    lea rsi, [rip+discv4_rlp_tmp]
    mov rcx, rax
    rep movsb
    lea rsi, [rip+discv4_rlp_tmp+9]
    mov rcx, r13
    rep movsb
    sub rdi, r12
    sub rdi, 97
    mov rsi, rdi
    mov rdi, r12
    call .dv4_sign_packet
    add rsp, 8
    pop r13
    pop r12
    ret

# discv4_encode_pong(edi=to_ip_nbo, esi=to_udp_hbo, rdx=reply_tok32, rcx=exp_unix, r8=out_buf) -> rax=pkt_len
discv4_encode_pong:
    push r12
    push r13
    push r14
    mov r12, r8
    mov r13, rdx
    mov r14, rcx
    mov edx, esi
    lea rcx, [rip+discv4_rlp_tmp+9]
    call .dv4_encode_endpoint
    lea rdi, [rip+discv4_rlp_tmp+9]
    add rdi, rax
    mov byte ptr [rdi], 0xa0
    inc rdi
    mov rsi, r13
    mov ecx, 4
    rep movsq
    mov rsi, rdi
    mov rdi, r14
    call rlp_u64
    lea rdx, [rip+discv4_rlp_tmp+9]
    sub rsi, rdx
    add rsi, rax
    mov r13, rsi
    mov rdi, rsi
    mov esi, 1
    lea rdx, [rip+discv4_rlp_tmp]
    call rlp_prefix
    mov byte ptr [r12+97], 2
    lea rdi, [r12+98]
    lea rsi, [rip+discv4_rlp_tmp]
    mov rcx, rax
    rep movsb
    lea rsi, [rip+discv4_rlp_tmp+9]
    mov rcx, r13
    rep movsb
    sub rdi, r12
    sub rdi, 97
    mov rsi, rdi
    mov rdi, r12
    call .dv4_sign_packet
    pop r14
    pop r13
    pop r12
    ret

# discv4_encode_findnode(rdi=target64, rsi=exp_unix, rdx=out_buf) -> rax=pkt_len
discv4_encode_findnode:
    push r12
    push r13
    sub rsp, 8
    mov r12, rdx
    mov r13, rsi
    lea rdx, [rip+discv4_rlp_tmp+9]
    mov word ptr [rdx], 0x40b8
    push rdi
    lea rdi, [rdx+2]
    pop rsi
    mov ecx, 8
    rep movsq
    mov rsi, rdi
    mov rdi, r13
    call rlp_u64
    lea r13, [rax+66]
    mov rdi, r13
    mov esi, 1
    lea rdx, [rip+discv4_rlp_tmp]
    call rlp_prefix
    mov byte ptr [r12+97], 3
    lea rdi, [r12+98]
    lea rsi, [rip+discv4_rlp_tmp]
    mov rcx, rax
    rep movsb
    lea rsi, [rip+discv4_rlp_tmp+9]
    mov rcx, r13
    rep movsb
    sub rdi, r12
    sub rdi, 97
    mov rsi, rdi
    mov rdi, r12
    call .dv4_sign_packet
    add rsp, 8
    pop r13
    pop r12
    ret

# .dv4_udp_send(edi=ip_nbo, esi=udp_port_hbo, rdx=buf, rcx=len)
.dv4_udp_send:
    cmp qword ptr [rip+discv4_fd], 0
    jl .dus_done
    sub rsp, 24
    mov word ptr [rsp], 2
    rol si, 8
    mov [rsp+2], si
    mov [rsp+4], edi
    mov qword ptr [rsp+8], 0
    mov eax, 44
    mov rdi, [rip+discv4_fd]
    mov rsi, rdx
    mov rdx, rcx
    mov r10d, 0x4040
    mov r8, rsp
    mov r9d, 16
    syscall
    add rsp, 24
.dus_done:
    ret

# .dv4_send_ping_to(edi=ip_nbo, esi=udp_port_hbo, edx=tcp_port_hbo)
.dv4_send_ping_to:
    push r12
    push r13
    push r14
    mov r12d, edi
    mov r13d, esi
    mov r14d, edx
    call .dv4_unix_now
    lea rcx, [rax+60]
    mov edi, r12d
    mov esi, r13d
    mov edx, r14d
    lea r8, [rip+discv4_tx_buf]
    call discv4_encode_ping
    test rax, rax
    js .dspt_done
    mov edi, r12d
    mov esi, r13d
    lea rdx, [rip+discv4_tx_buf]
    mov rcx, rax
    call .dv4_udp_send
.dspt_done:
    pop r14
    pop r13
    pop r12
    ret

# .dv4_send_findnode_to(edi=ip_nbo, esi=udp_port_hbo)
.dv4_send_findnode_to:
    push r12
    push r13
    sub rsp, 8
    mov r12d, edi
    mov r13d, esi
    lea rdi, [rip+discv4_target_tmp]
    mov esi, 64
    call random_bytes
    test eax, eax
    js .dsft_done
    call .dv4_unix_now
    lea rsi, [rax+60]
    lea rdi, [rip+discv4_target_tmp]
    lea rdx, [rip+discv4_tx_buf]
    call discv4_encode_findnode
    test rax, rax
    js .dsft_done
    mov edi, r12d
    mov esi, r13d
    lea rdx, [rip+discv4_tx_buf]
    mov rcx, rax
    call .dv4_udp_send
.dsft_done:
    add rsp, 8
    pop r13
    pop r12
    ret

# .dv4_upsert_candidate(edi=ip_nbo, esi=udp_hbo, edx=tcp_hbo, rcx=pub64_ptr, r8=now_ms)
.dv4_upsert_candidate:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov r12d, edi
    mov r13d, esi
    mov r14d, edx
    mov r15, rcx
    mov rbp, r8

    test r14d, r14d
    jz .duc_done
    mov edi, r12d
    call discv4_is_public_ipv4
    test eax, eax
    jz .duc_done

    # Reject local_public
    mov rdi, r15
    lea rsi, [rip+local_public]
    mov edx, 64
    call bytes_equal
    test eax, eax
    jnz .duc_done

    # Scan table for existing pubkey or (ip, tcp_port), and track best eviction slot
    mov r8, [r15]
    xor ebx, ebx
    mov r9, -1
    mov r10, -1
    lea r11, [rip+discv4_table]
.duc_scan:
    test qword ptr [r11+8], 1
    jz .duc_free_slot
    cmp [r11+48], r8
    jne .duc_chk_ep
    push r8
    push r9
    push r10
    push r11
    lea rdi, [r11+48]
    mov rsi, r15
    mov edx, 64
    call bytes_equal
    pop r11
    pop r10
    pop r9
    pop r8
    test eax, eax
    jnz .duc_update_existing
.duc_chk_ep:
    cmp [r11], r12d
    jne .duc_evict_cand
    cmp [r11+6], r14w
    je .duc_update_existing
.duc_evict_cand:
    test qword ptr [r11+8], 2
    jnz .duc_next
    cmp r10, -1
    je .duc_take_evict
    mov rax, [r11+32]
    cmp rax, r9
    jae .duc_next
.duc_take_evict:
    mov r10, rbx
    mov r9, [r11+32]
    jmp .duc_next
.duc_free_slot:
    cmp r10, -1
    jne .duc_chk_empty_prio
    mov r10, rbx
    mov r9, 0
    jmp .duc_next
.duc_chk_empty_prio:
    test r9, r9
    jz .duc_next
    mov r10, rbx
    xor r9d, r9d
.duc_next:
    inc ebx
    add r11, DISCV4_ENTRY_SIZE
    cmp ebx, DISCV4_TABLE_CAP
    jb .duc_scan

    cmp r10, -1
    je .duc_done
    imul rax, r10, DISCV4_ENTRY_SIZE
    lea r11, [rip+discv4_table]
    add r11, rax
    test qword ptr [r11+8], 1
    jnz .duc_overwrite
    inc qword ptr [rip+discv4_table_used]
.duc_overwrite:
    mov [r11], r12d
    mov [r11+4], r13w
    mov [r11+6], r14w
    mov qword ptr [r11+8], 1
    mov qword ptr [r11+16], 0
    mov qword ptr [r11+24], 0
    mov [r11+32], rbp
    mov qword ptr [r11+40], 0
    lea rdi, [r11+48]
    mov rsi, r15
    mov ecx, 8
    rep movsq
    jmp .duc_done

.duc_update_existing:
    mov [r11+32], rbp
    test qword ptr [r11+8], 2
    jnz .duc_done
    mov [r11], r12d
    test r13w, r13w
    jz .duc_upd_tcp
    mov [r11+4], r13w
.duc_upd_tcp:
    mov [r11+6], r14w

.duc_done:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# discv4_handle_packet(rdi=pkt_ptr, rsi=pkt_len, edx=src_ip_nbo, ecx=src_udp_hbo, r8=now_ms) -> eax (0 ok, -1 invalid)
discv4_handle_packet:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40
    mov r12, rdi
    mov r13, rsi
    mov [rsp], edx
    mov [rsp+4], ecx
    mov [rsp+8], r8

    cmp r13, 99
    jb .dhp_bad
    cmp r13, 1500
    ja .dhp_bad

    # 1. Verify outer MAC == Keccak256(pkt[32..len])
    lea rdi, [r12+32]
    lea rsi, [r13-32]
    lea rdx, [rip+discv4_hash_tmp]
    call keccak256
    lea rdi, [rip+discv4_hash_tmp]
    mov rsi, r12
    mov edx, 32
    call bytes_equal
    test eax, eax
    jz .dhp_bad

    # 2. Recover sender 64-byte pubkey from signature
    movzx ecx, byte ptr [r12+96]
    cmp ecx, 1
    ja .dhp_bad
    mov [rsp+16], rcx
    lea rdi, [r12+97]
    lea rsi, [r13-97]
    lea rdx, [rip+discv4_z_tmp]
    call keccak256
    lea rdi, [rip+discv4_z_tmp]
    lea rsi, [r12+32]
    lea rdx, [r12+64]
    mov rcx, [rsp+16]
    lea r8, [rip+discv4_pub_tmp]
    call secp_recover
    test eax, eax
    js .dhp_bad

    # 3. Validate canonical RLP list at pkt[98..] (allowing trailing forward-compat bytes)
    lea rdi, [r12+98]
    lea rsi, [r13-98]
    call rlp_view
    test rax, rax
    jz .dhp_bad
    cmp r8d, 1
    jne .dhp_bad
    mov r14, rax
    mov r15, rdx
    mov rbp, rcx
    lea rdi, [r12+98]
    mov rsi, rbp
    call rlp_validate
    test eax, eax
    js .dhp_bad

    call .dv4_unix_now
    mov [rsp+24], rax

    movzx eax, byte ptr [r12+97]
    cmp eax, 1
    je .dhp_ping
    cmp eax, 2
    je .dhp_pong
    cmp eax, 3
    je .dhp_findnode
    cmp eax, 4
    je .dhp_neighbors
    xor eax, eax
    jmp .dhp_ret

.dhp_ping:
    # Ping: [Version, From, To, Expiration, ...]
    mov rdi, r14
    mov rsi, r15
    mov edx, 3
    call rlp_nth
    test rax, rax
    jz .dhp_bad
    test r8d, r8d
    jnz .dhp_bad
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .dhp_bad
    cmp rax, [rsp+24]
    jb .dhp_bad

    # Extract optional From TCP port (field 1 -> field 2)
    mov rdi, r14
    mov rsi, r15
    mov edx, 1
    call rlp_nth
    test rax, rax
    jz .dhp_ping_reply
    cmp r8d, 1
    jne .dhp_ping_reply
    mov rdi, rax
    mov rsi, rdx
    mov edx, 2
    call rlp_nth
    test rax, rax
    jz .dhp_ping_reply
    test r8d, r8d
    jnz .dhp_ping_reply
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .dhp_ping_reply
    cmp rax, 65535
    ja .dhp_ping_reply
    test eax, eax
    jz .dhp_ping_reply
    mov edi, [rsp]
    mov esi, [rsp+4]
    mov edx, eax
    lea rcx, [rip+discv4_pub_tmp]
    mov r8, [rsp+8]
    call .dv4_upsert_candidate

.dhp_ping_reply:
    # Reply with Pong echoing pkt[0..31]
    mov rax, [rsp+24]
    lea rcx, [rax+60]
    mov edi, [rsp]
    mov esi, [rsp+4]
    mov rdx, r12
    lea r8, [rip+discv4_tx_buf]
    call discv4_encode_pong
    test rax, rax
    js .dhp_ok
    mov edi, [rsp]
    mov esi, [rsp+4]
    lea rdx, [rip+discv4_tx_buf]
    mov rcx, rax
    call .dv4_udp_send

    # If this sender is one of our active bootnodes and hasn't had a recent post-bond FindNode, send FindNode
    mov edi, [rsp]
    mov esi, [rsp+4]
    mov rdx, [rsp+8]
    call .dv4_maybe_bootnode_findnode
    jmp .dhp_ok

.dhp_pong:
    # Pong: [To, ReplyTok, Expiration, ...]
    mov rdi, r14
    mov rsi, r15
    mov edx, 1
    call rlp_nth
    test rax, rax
    jz .dhp_bad
    test r8d, r8d
    jnz .dhp_bad
    cmp rdx, 32
    jne .dhp_bad

    mov rdi, r14
    mov rsi, r15
    mov edx, 2
    call rlp_nth
    test rax, rax
    jz .dhp_bad
    test r8d, r8d
    jnz .dhp_bad
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .dhp_bad
    cmp rax, [rsp+24]
    jb .dhp_bad

    # Upsert responder (using UDP port as default TCP port if not already known) and send FindNode!
    mov edi, [rsp]
    mov esi, [rsp+4]
    mov edx, esi
    lea rcx, [rip+discv4_pub_tmp]
    mov r8, [rsp+8]
    call .dv4_upsert_candidate

    mov edi, [rsp]
    mov esi, [rsp+4]
    call .dv4_send_findnode_to
    jmp .dhp_ok

.dhp_findnode:
    mov rdi, r14
    mov rsi, r15
    mov edx, 1
    call rlp_nth
    test rax, rax
    jz .dhp_bad
    test r8d, r8d
    jnz .dhp_bad
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .dhp_bad
    cmp rax, [rsp+24]
    jb .dhp_bad
    jmp .dhp_ok

.dhp_neighbors:
    # Neighbors: [Nodes, Expiration, ...]
    mov rdi, r14
    mov rsi, r15
    mov edx, 1
    call rlp_nth
    test rax, rax
    jz .dhp_bad
    test r8d, r8d
    jnz .dhp_bad
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .dhp_bad
    cmp rax, [rsp+24]
    jb .dhp_bad

    mov rdi, r14
    mov rsi, r15
    xor edx, edx
    call rlp_nth
    test rax, rax
    jz .dhp_bad
    cmp r8d, 1
    jne .dhp_bad

    mov r14, rax
    lea r15, [rax+rdx]
    mov ebx, 24
.dhp_nb_loop:
    cmp r14, r15
    jae .dhp_ok
    dec ebx
    jz .dhp_ok
    mov rdi, r14
    mov rsi, r15
    sub rsi, r14
    call rlp_view
    test rax, rax
    jz .dhp_bad
    cmp r8d, 1
    jne .dhp_bad
    add r14, rcx
    mov rbp, rax
    mov [rsp+32], rdx

    # Field 0: IP (4 bytes for IPv4; skip IPv6 16 bytes)
    mov rdi, rbp
    mov rsi, [rsp+32]
    xor edx, edx
    call rlp_nth
    test rax, rax
    jz .dhp_nb_loop
    test r8d, r8d
    jnz .dhp_nb_loop
    cmp rdx, 4
    jne .dhp_nb_loop
    mov eax, [rax]
    mov [rsp+16], eax

    # Field 1: UDP port
    mov rdi, rbp
    mov rsi, [rsp+32]
    mov edx, 1
    call rlp_nth
    test rax, rax
    jz .dhp_nb_loop
    test r8d, r8d
    jnz .dhp_nb_loop
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .dhp_nb_loop
    cmp rax, 65535
    ja .dhp_nb_loop
    mov [rsp+20], ax

    # Field 2: TCP port
    mov rdi, rbp
    mov rsi, [rsp+32]
    mov edx, 2
    call rlp_nth
    test rax, rax
    jz .dhp_nb_loop
    test r8d, r8d
    jnz .dhp_nb_loop
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .dhp_nb_loop
    test rax, rax
    jz .dhp_nb_loop
    cmp rax, 65535
    ja .dhp_nb_loop
    mov [rsp+22], ax

    # Field 3: 64-byte Pubkey
    mov rdi, rbp
    mov rsi, [rsp+32]
    mov edx, 3
    call rlp_nth
    test rax, rax
    jz .dhp_nb_loop
    test r8d, r8d
    jnz .dhp_nb_loop
    cmp rdx, 64
    jne .dhp_nb_loop

    mov edi, [rsp+16]
    movzx esi, word ptr [rsp+20]
    movzx edx, word ptr [rsp+22]
    mov rcx, rax
    mov r8, [rsp+8]
    call .dv4_upsert_candidate
    jmp .dhp_nb_loop

.dhp_ok:
    xor eax, eax
    jmp .dhp_ret
.dhp_bad:
    mov eax, -1
.dhp_ret:
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# .dv4_maybe_bootnode_findnode(edi=ip_nbo, esi=udp_hbo, rdx=now_ms)
.dv4_maybe_bootnode_findnode:
    mov rcx, [rip+discv4_active_count]
    test rcx, rcx
    jz .dmbf_done
    lea r8, [rip+discv4_active_boots]
.dmbf_loop:
    cmp [r8], edi
    jne .dmbf_next
    cmp [r8+4], si
    jne .dmbf_next
    mov rax, rdx
    sub rax, [r8+72]
    cmp rax, 10000
    jb .dmbf_done
    mov [r8+72], rdx
    jmp .dv4_send_findnode_to
.dmbf_next:
    add r8, 80
    dec rcx
    jnz .dmbf_loop
.dmbf_done:
    ret

# discv4_init() -> 0/-1
discv4_init:
    push rbx
    push r12
    push r13
    sub rsp, 16
    cmp qword ptr [rip+fp_cfg_no_discovery], 1
    je .di_disabled
    call peer_identity_init
    test eax, eax
    js .di_bad

    # Open non-blocking UDP socket (AF_INET=2, SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC = 0x80802)
    mov eax, 41
    mov edi, 2
    mov esi, 0x80802
    xor edx, edx
    syscall
    test rax, rax
    js .di_bad
    mov [rip+discv4_fd], rax

    # Bind 0.0.0.0:0
    mov word ptr [rsp], 2
    mov word ptr [rsp+2], 0
    mov dword ptr [rsp+4], 0
    mov qword ptr [rsp+8], 0
    mov eax, 49
    mov rdi, [rip+discv4_fd]
    mov rsi, rsp
    mov edx, 16
    syscall
    test eax, eax
    js .di_close_bad

    # Populate active bootnodes (custom --bootnode if any, else official Bor mainnet bootnodes)
    call io_now
    mov r13, rax
    mov rcx, [rip+discv4_custom_count]
    lea rsi, [rip+discv4_custom_boots]
    test rcx, rcx
    jnz .di_copy_boots
    # Randomize scan cursor across built-in mainnet seeds so back-to-back processes spread load
    lea rdi, [rip+discv4_nonce_tmp]
    mov esi, 8
    call random_bytes
    mov rax, [rip+discv4_nonce_tmp]
    xor edx, edx
    div qword ptr [rip+fp_mainnet_bootnode_count]
    mov [rip+discv4_scan_cursor], rdx
    mov rcx, [rip+fp_mainnet_bootnode_count]
    lea rsi, [rip+fp_mainnet_bootnodes]
.di_copy_boots:
    mov [rip+discv4_active_count], rcx
    mov r12, rcx
    lea rdi, [rip+discv4_active_boots]
    xor ebx, ebx
.di_boot_loop:
    cmp rbx, r12
    jae .di_ping_all
    push rdi
    push rsi
    mov ecx, 9
    rep movsq
    mov qword ptr [rdi], 0
    pop rsi
    pop rdi
    # Also seed bootnodes as dialable TCP fallback candidates in discv4_table!
    push rdi
    push rsi
    mov edi, [rsi]
    movzx esi, word ptr [rsi+4]
    mov r8, [rsp]
    movzx edx, word ptr [r8+6]
    lea rcx, [r8+8]
    mov r8, r13
    call .dv4_upsert_candidate
    pop rsi
    pop rdi
    add rsi, 72
    add rdi, 80
    inc rbx
    jmp .di_boot_loop

.di_ping_all:
    mov [rip+discv4_last_tick_ms], r13
    xor ebx, ebx
.di_ping_loop:
    cmp rbx, r12
    jae .di_disabled
    imul rax, rbx, 80
    lea r8, [rip+discv4_active_boots]
    add r8, rax
    mov edi, [r8]
    movzx esi, word ptr [r8+4]
    movzx edx, word ptr [r8+6]
    call .dv4_send_ping_to
    inc rbx
    jmp .di_ping_loop

.di_disabled:
    xor eax, eax
    jmp .di_ret
.di_close_bad:
    call discv4_close
.di_bad:
    mov eax, -1
.di_ret:
    add rsp, 16
    pop r13
    pop r12
    pop rbx
    ret

discv4_close:
    mov rdi, [rip+discv4_fd]
    test rdi, rdi
    js .dc_done
    mov eax, 3
    syscall
    mov qword ptr [rip+discv4_fd], -1
.dc_done:
    ret

# discv4_on_readable(rdi=now_ms)
discv4_on_readable:
    cmp qword ptr [rip+discv4_fd], 0
    jl .dor_done
    push rbx
    push r12
    sub rsp, 8
    mov r12, rdi
    mov ebx, 4
.dor_loop:
    mov dword ptr [rsp], 16
    mov eax, 45
    mov rdi, [rip+discv4_fd]
    lea rsi, [rip+discv4_rx_buf]
    mov edx, 1536
    mov r10d, 0x40
    lea r8, [rip+discv4_sockaddr]
    mov r9, rsp
    syscall
    cmp rax, -11
    je .dor_out
    cmp rax, -4
    je .dor_loop
    test rax, rax
    jle .dor_out
    cmp word ptr [rip+discv4_sockaddr], 2
    jne .dor_next
    mov rdi, rsi
    mov rsi, rax
    mov edx, [rip+discv4_sockaddr+4]
    movzx ecx, word ptr [rip+discv4_sockaddr+2]
    rol cx, 8
    mov r8, r12
    call discv4_handle_packet
.dor_next:
    dec ebx
    jnz .dor_loop
.dor_out:
    add rsp, 8
    pop r12
    pop rbx
.dor_done:
    ret

# discv4_tick(rdi=now_ms)
# Periodically walks unqueried discovered peers & refreshes bootnodes when needed.
discv4_tick:
    cmp qword ptr [rip+discv4_fd], 0
    jl .dt_done
    push rbx
    push r12
    push r13
    mov r12, rdi
    call pool_active_count
    mov r13, rax
    mov edx, 1500
    cmp r13, 4
    jae .dt_chk_cadence
    mov edx, 400
.dt_chk_cadence:
    mov rax, r12
    sub rax, [rip+discv4_last_tick_ms]
    cmp rax, rdx
    jb .dt_out
    mov [rip+discv4_last_tick_ms], r12

    # If active ETH peers >= max_peers and candidate table >= 64, slow down discovery
    cmp r13, [rip+fp_cfg_max_peers]
    jb .dt_walk
    cmp qword ptr [rip+discv4_table_used], 64
    jae .dt_out

.dt_walk:
    # Walk up to 8 unwalked discovered peers during bootstrap (3 once >= 4 active peers)
    mov eax, 3
    cmp r13, 4
    jae .dt_set_walk_n
    mov eax, 8
.dt_set_walk_n:
    mov r13d, eax
    mov ebx, DISCV4_TABLE_CAP
.dt_walk_loop:
    mov rax, [rip+discv4_walk_cursor]
    inc qword ptr [rip+discv4_walk_cursor]
    and eax, DISCV4_TABLE_CAP - 1
    imul rax, rax, DISCV4_ENTRY_SIZE
    lea r8, [rip+discv4_table]
    add r8, rax
    test qword ptr [r8+8], 1
    jz .dt_walk_next
    test qword ptr [r8+8], 4
    jnz .dt_walk_next
    cmp word ptr [r8+4], 0
    je .dt_walk_next
    or qword ptr [r8+8], 4
    mov [r8+40], r12
    mov edi, [r8]
    movzx esi, word ptr [r8+4]
    movzx edx, word ptr [r8+6]
    call .dv4_send_ping_to
    dec r13d
    jz .dt_out
.dt_walk_next:
    dec ebx
    jnz .dt_walk_loop

    # If we found 0 unwalked peers, re-ping bootnodes to discover fresh neighbors
    xor ebx, ebx
.dt_reping:
    cmp rbx, [rip+discv4_active_count]
    jae .dt_out
    imul rax, rbx, 80
    lea r8, [rip+discv4_active_boots]
    add r8, rax
    mov edi, [r8]
    movzx esi, word ptr [r8+4]
    movzx edx, word ptr [r8+6]
    call .dv4_send_ping_to
    inc rbx
    jmp .dt_reping

.dt_out:
    pop r13
    pop r12
    pop rbx
.dt_done:
    ret

discv4_candidate_count:
    mov rax, [rip+discv4_table_used]
    ret

# discv4_next_candidate(rdi=now_ms, rsi=out_72byte_ptr) -> rax = cand_idx or -1
# Writes [ip_nbo(4), udp_port(2), tcp_port(2), pubkey(64)] to rsi for an unconnected
# eligible candidate whose pubkey is on the secp256k1 curve.
discv4_next_candidate:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rsi
    mov ebx, DISCV4_TABLE_CAP
.dnc_loop:
    mov r14, [rip+discv4_scan_cursor]
    inc qword ptr [rip+discv4_scan_cursor]
    and r14d, DISCV4_TABLE_CAP - 1
    imul rax, r14, DISCV4_ENTRY_SIZE
    lea rbp, [rip+discv4_table]
    add rbp, rax
    mov rax, [rbp+8]
    test eax, 1
    jz .dnc_next
    test eax, 2
    jnz .dnc_next
    cmp r12, [rbp+16]
    jb .dnc_next

    # Check per-IP limit via pool_ip_can_dial(edi=ip_nbo, esi=0)
    mov edi, [rbp]
    xor esi, esi
    call pool_ip_can_dial
    test eax, eax
    jz .dnc_next

    # Lazily verify secp256k1 curve membership once per candidate
    test qword ptr [rbp+8], 16
    jnz .dnc_curve_ok
    lea rdi, [rip+dv4_scalar_one]
    lea rsi, [rbp+48]
    lea rdx, [rip+discv4_pub_chk]
    call secp_multiply
    test eax, eax
    js .dnc_drop_bad
    or qword ptr [rbp+8], 16
.dnc_curve_ok:
    mov eax, [rbp]
    mov [r13], eax
    mov ax, [rbp+4]
    mov [r13+4], ax
    mov ax, [rbp+6]
    mov [r13+6], ax
    lea rdi, [r13+8]
    lea rsi, [rbp+48]
    mov ecx, 8
    rep movsq
    mov rax, r14
    jmp .dnc_ret

.dnc_drop_bad:
    mov qword ptr [rbp+8], 0
    dec qword ptr [rip+discv4_table_used]
.dnc_next:
    dec ebx
    jnz .dnc_loop
    mov rax, -1
.dnc_ret:
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# discv4_mark_connected(rdi=cand_idx, rsi=is_connected 0/1)
discv4_mark_connected:
    cmp rdi, DISCV4_TABLE_CAP
    jae .dmc_done
    imul rax, rdi, DISCV4_ENTRY_SIZE
    lea rdx, [rip+discv4_table]
    add rdx, rax
    test qword ptr [rdx+8], 1
    jz .dmc_done
    test rsi, rsi
    jz .dmc_clr
    or qword ptr [rdx+8], 2
    ret
.dmc_clr:
    and qword ptr [rdx+8], -3
.dmc_done:
    ret

# discv4_mark_failed(rdi=cand_idx, rsi=now_ms)
discv4_mark_failed:
    cmp rdi, DISCV4_TABLE_CAP
    jae .dmf_done
    imul rax, rdi, DISCV4_ENTRY_SIZE
    lea rdx, [rip+discv4_table]
    add rdx, rax
    test qword ptr [rdx+8], 1
    jz .dmf_done
    and qword ptr [rdx+8], -3
    mov rcx, [rdx+24]
    test rcx, rcx
    jnz .dmf_double
    mov ecx, 15000
    jmp .dmf_set
.dmf_double:
    shl rcx, 1
    mov eax, 1800000
    cmp rcx, rax
    cmova rcx, rax
.dmf_set:
    mov [rdx+24], rcx
    add rsi, rcx
    mov [rdx+16], rsi
.dmf_done:
    ret

.section .rodata
dv4_scalar_one: .zero 31
    .byte 1

.section .note.GNU-stack,"",@progbits
