.intel_syntax noprefix
.section .text
.global pending_observe, pending_peer_reset, pending_request_tick
.global pending_request_id, pending_request_count
.global pending_encode_get_pooled

# Multi-peer RLP encoder for ETH/68-69 GetPooledTransactions (0x19):
# pending_encode_get_pooled(rdi=req_id, rsi=hashes32_ptr, rdx=count, rcx=out_buf, r8=out_cap)
# -> rax (encoded_bytes or -1)
pending_encode_get_pooled:
    test rdx, rdx
    jz .pegp_bad
    cmp rdx, 256
    ja .pegp_bad
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 32
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
    imul rax, rdx, 33
    add rax, 32
    cmp rax, r8
    ja .pegp_fail

    lea rbx, [r15+16]
    mov rdi, r12
    mov rsi, rbx
    call rlp_u64
    add rbx, rax
    imul rdi, r14, 33
    mov esi, 1
    mov rdx, rbx
    call rlp_prefix
    add rbx, rax
    mov r12, r14
.pegp_hash:
    mov byte ptr [rbx], 0xa0
    lea rdi, [rbx+1]
    mov rsi, r13
    mov ecx, 4
    rep movsq
    mov rbx, rdi
    add r13, 32
    dec r12
    jnz .pegp_hash

    lea r12, [r15+16]
    mov r13, rbx
    sub r13, r12
    mov rdi, r13
    mov esi, 1
    mov rdx, rsp
    call rlp_prefix
    mov r14, rax
    mov rdi, r15
    mov rsi, rsp
    mov rcx, rax
    rep movsb
    mov rsi, r12
    mov rcx, r13
    rep movsb
    lea rax, [r13+r14]
    jmp .pegp_ret
.pegp_fail:
    mov rax, -1
.pegp_ret:
    add rsp, 32
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
.pegp_bad:
    mov rax, -1
    ret

pending_peer_reset:
    mov qword ptr [rip+pending_request_id], 0
    mov qword ptr [rip+pending_request_count], 0
    mov qword ptr [rip+pending_request_deadline], 0
    ret
pending_request_tick:
    cmp qword ptr [rip+pending_request_id], 0
    je .prt_done
    sub rsp, 8
    call io_now
    add rsp, 8
    cmp rax, [rip+pending_request_deadline]
    jae pending_peer_reset
.prt_done:
    ret

# Absolute message code, one canonical RLP item, length ->0/-1. Both ETH68 and
# ETH69 use the same transaction and pooled-hash envelope formats here.
pending_observe:
    cmp edi, 0x12
    jne .po_check_range
    cmp qword ptr [rip+mempool_initialized], 1
    jne .po_start
    cmp [rip+mempool_last_wire_ptr], rsi
    jne .po_start
    cmp [rip+mempool_last_wire_len], rdx
    jne .po_start
    mov qword ptr [rip+mempool_last_wire_ptr], 0
    xor eax, eax
    ret
.po_check_range:
    cmp edi, 0x18
    jb .po_ignore
    cmp edi, 0x1a
    ja .po_ignore
.po_start:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 152
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    cmp r14, 4194304
    ja .po_bad
    mov rax, [rip+peer_eth_version]
    sub eax, 68
    cmp eax, 1
    ja .po_bad
    call pending_tick
    mov rdi, r13
    mov rsi, r14
    call rlp_validate
    test eax, eax
    js .po_bad
    mov rdi, r13
    mov rsi, r14
    call rlp_view
    test rax, rax
    jz .po_bad
    cmp r8d, 1
    jne .po_bad
    cmp rcx, r14
    jne .po_bad
    mov r13, rax
    mov r14, rdx
    # Gossip can arrive between Status and the first verified header. Fork
    # rules cannot be selected from an unknown height: defer optional gossip
    # until startup completes, while still serving correlated pool requests.
    cmp qword ptr [rip+chain_active], 1
    je .po_ready
    cmp r12d, 0x19
    jne .po_good
.po_ready:
    cmp r12d, 0x12
    je .po_transactions
    cmp r12d, 0x18
    je .po_announce
    # Both pooled request/response envelopes have exactly [id,list].
    mov edx, 2
    call .po_field
    test rax, rax
    jnz .po_bad
    xor edx, edx
    call .po_field
    test rax, rax
    jz .po_bad
    test r8d, r8d
    jnz .po_bad
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .po_bad
    mov [rsp], rax
    mov edx, 1
    call .po_field
    test rax, rax
    jz .po_bad
    cmp r8d, 1
    jne .po_bad
    mov r13, rax
    mov r14, rdx
    cmp r12d, 0x19
    je .po_serve
    mov rax, [rsp]
    test rax, rax
    jz .po_bad
    cmp rax, [rip+pending_request_id]
    jne .po_bad
.po_transactions:
    xor ebp, ebp
.pot_parse:
    test r14, r14
    jz .pot_validated
    cmp ebp, 128
    jae .po_bad
    mov rdi, r13
    mov rsi, r14
    call rlp_view
    test rax, rax
    jz .po_bad
    mov [rsp+8], rcx
    test r8d, r8d
    jz .pot_typed
    mov rax, r13
    mov rdx, rcx
    jmp .pot_raw
.pot_typed:
    test rdx, rdx
    jz .po_bad
    cmp byte ptr [rax], 0x80
    jae .po_bad
.pot_raw:
    lea rbx, [rip+pending_batch]
    mov rdi, rbp
    shl rdi, 6
    add rbx, rdi
    mov [rbx], rax
    mov [rbx+8], rdx
    mov rdi, rax
    mov rsi, rdx
    lea rdx, [rip+pending_decode]
    call pending_validate
    test eax, eax
    js .po_bad
    lea rdi, [rbx+16]
    lea rsi, [rip+pending_decode+0x60]
    mov ecx, 4
    rep movsq
    mov rax, [rip+pending_decode+0x10]
    mov [rbx+48], rax
    # Reject packet duplicates before publishing any of its transactions.
    lea r15, [rip+pending_batch]
.pot_duplicate:
    cmp r15, rbx
    jae .pot_match_request
    lea rdi, [rbx+16]
    lea rsi, [r15+16]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jnz .po_bad
    add r15, 64
    jmp .pot_duplicate
.pot_match_request:
    cmp r12d, 0x1a
    jne .pot_next
    lea r15, [rip+pending_requested]
    mov rax, [rip+pending_request_count]
    imul rax, rax, 48
    add rax, r15
    mov [rsp+16], rax
.pot_expected:
    cmp r15, [rsp+16]
    jae .po_bad
    lea rdi, [rbx+16]
    mov rsi, r15
    mov edx, 32
    call bytes_equal
    test eax, eax
    jnz .pot_metadata
    add r15, 48
    jmp .pot_expected
.pot_metadata:
    mov rax, [rbx+8]
    cmp rax, [r15+32]
    jne .po_bad
    mov rax, [rbx+48]
    cmp rax, [r15+40]
    jne .po_bad
.pot_next:
    add r13, [rsp+8]
    sub r14, [rsp+8]
    inc ebp
    jmp .pot_parse
.pot_validated:
    cmp r12d, 0x1a
    jne .pot_commit
    call pending_peer_reset
.pot_commit:
    lea rbx, [rip+pending_batch]
.pot_commit_next:
    test rbp, rbp
    jz .po_good
    mov rdi, [rbx]
    mov rsi, [rbx+8]
    lea rdx, [rbx+16]
    mov rcx, [rbx+48]
    xor r8d, r8d
    call pending_cache_add
    test eax, eax
    js .po_bad
    add rbx, 64
    dec rbp
    jmp .pot_commit_next

# [types byte-string, sizes uint32 list, hashes32 list]. Validate all metadata;
# one bounded fetch may be active, and at most64 new bodies are requested.
.po_announce:
    mov edx, 3
    call .po_field
    test rax, rax
    jnz .po_bad
    xor edx, edx
    call .po_field
    test rax, rax
    jz .po_bad
    test r8d, r8d
    jnz .po_bad
    # Real peers advertise16K pooled hashes at startup. Walk bounded metadata
    # without storing it; at most64 bodies are requested from any one packet.
    cmp rdx, 65536
    ja .po_bad
    mov [rsp+24], rax
    mov [rsp+32], rdx
    mov edx, 1
    call .po_field
    test rax, rax
    jz .po_bad
    cmp r8d, 1
    jne .po_bad
    mov [rsp+40], rax
    mov [rsp+48], rdx
    mov edx, 2
    call .po_field
    test rax, rax
    jz .po_bad
    cmp r8d, 1
    jne .po_bad
    mov [rsp+56], rax
    mov [rsp+64], rdx
    mov rax, [rip+pending_request_id]
    mov [rsp+72], rax
    mov qword ptr [rsp+80], 0
    xor ebp, ebp
.pa_next:
    cmp rbp, [rsp+32]
    jae .pa_complete
    mov rax, [rsp+24]
    movzx ebx, byte ptr [rax+rbp]
    cmp ebx, 0
    je .pa_type
    cmp ebx, 1
    je .pa_type
    cmp ebx, 2
    je .pa_type
    cmp ebx, 4
    jne .po_bad
.pa_type:
    mov rdi, [rsp+40]
    mov rsi, [rsp+48]
    call rlp_view
    test rax, rax
    jz .po_bad
    test r8d, r8d
    jnz .po_bad
    add [rsp+40], rcx
    sub [rsp+48], rcx
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .po_bad
    test rax, rax
    jz .po_bad
    mov edx, -1
    cmp rax, rdx
    ja .po_bad
    mov r15, rax
    mov rdi, [rsp+56]
    mov rsi, [rsp+64]
    call rlp_view
    test rax, rax
    jz .po_bad
    test r8d, r8d
    jnz .po_bad
    cmp rdx, 32
    jne .po_bad
    add [rsp+56], rcx
    sub [rsp+64], rcx
    mov [rsp+88], rax
    cmp qword ptr [rsp+72], 0
    jne .pa_skip
    cmp qword ptr [rsp+80], 64
    jae .pa_skip
    cmp r15, 60000
    ja .pa_skip
    mov rdi, rax
    call pending_find
    test rax, rax
    jnz .pa_skip
    lea r13, [rip+pending_requested]
    mov rax, [rsp+80]
    imul rax, rax, 48
    lea r14, [r13+rax]
.pa_dedup:
    cmp r13, r14
    jae .pa_add
    mov rdi, [rsp+88]
    mov rsi, r13
    mov edx, 32
    call bytes_equal
    test eax, eax
    jnz .pa_duplicate
    add r13, 48
    jmp .pa_dedup
.pa_duplicate:
    cmp r15, [r13+32]
    jne .po_bad
    cmp rbx, [r13+40]
    jne .po_bad
    jmp .pa_skip
.pa_add:
    mov rdi, r14
    mov rsi, [rsp+88]
    mov ecx, 4
    rep movsq
    mov [r14+32], r15
    mov [r14+40], rbx
    inc qword ptr [rsp+80]
.pa_skip:
    inc rbp
    jmp .pa_next
.pa_complete:
    cmp qword ptr [rsp+48], 0
    jne .po_bad
    cmp qword ptr [rsp+64], 0
    jne .po_bad
    mov rbp, [rsp+80]
    test rbp, rbp
    jz .po_good
    # An advertisement is optional work. Expensive signature verification of
    # an earlier packet may have consumed this maintenance/request budget;
    # do not tear down a healthy peer by attempting a new fetch after expiry.
    call io_remaining
    cmp rax, 100
    jb .po_good
    inc qword ptr [rip+pending_request_counter]
    mov rax, [rip+pending_request_counter]
    bts rax, 62
    mov [rsp+96], rax
    mov rdi, rax
    lea rsi, [rip+pending_wire_buffer+9]
    call rlp_u64
    lea r15, [rip+pending_wire_buffer+9]
    add r15, rax
    imul rdi, rbp, 33
    mov esi, 1
    mov rdx, r15
    call rlp_prefix
    add r15, rax
    lea r13, [rip+pending_requested]
    mov r14, rbp
.pa_encode_hash:
    mov byte ptr [r15], 0xa0
    lea rdi, [r15+1]
    mov rsi, r13
    mov ecx, 4
    rep movsq
    mov r15, rdi
    add r13, 48
    dec r14
    jnz .pa_encode_hash
    lea r13, [rip+pending_wire_buffer+9]
    mov r14, r15
    sub r14, r13
    mov esi, 0x19
    call .po_send_list
    test eax, eax
    js .po_bad
    mov rax, [rsp+96]
    mov [rip+pending_request_id], rax
    mov [rip+pending_request_count], rbp
    call io_now
    add rax, 10000
    mov [rip+pending_request_deadline], rax
    jmp .po_good

# Serve known cache entries in a correlated response. A frame bound may omit
# requested entries; ETH allows partial/empty responses for unavailable data.
.po_serve:
    lea r15, [rip+pending_wire_buffer+32]
    xor ebp, ebp
    mov qword ptr [rsp+80], 0
.ps_query:
    test r14, r14
    jz .ps_finish
    cmp ebp, 256
    jae .po_bad
    mov rdi, r13
    mov rsi, r14
    call rlp_view
    test rax, rax
    jz .po_bad
    test r8d, r8d
    jnz .po_bad
    cmp rdx, 32
    jne .po_bad
    add r13, rcx
    sub r14, rcx
    mov [rsp+88], rax
    lea rbx, [rip+pending_reply_seen]
    mov rdx, [rsp+80]
    shl rdx, 5
    lea rdx, [rbx+rdx]
    mov [rsp+16], rdx
.ps_dedup:
    cmp rbx, [rsp+16]
    jae .ps_find
    mov rdi, [rsp+88]
    mov rsi, rbx
    mov edx, 32
    call bytes_equal
    test eax, eax
    jnz .ps_next
    add rbx, 32
    jmp .ps_dedup
.ps_find:
    mov rdi, [rsp+88]
    call pending_find
    test rax, rax
    jz .ps_next
    mov rbx, rax
    mov rdx, r15
    lea rcx, [rip+pending_wire_buffer+32]
    sub rdx, rcx
    add rdx, [rbx+40]
    add rdx, 9
    cmp rdx, 65000
    ja .ps_next
    mov rdi, [rbx+32]
    mov rsi, [rbx+40]
    mov rdx, r15
    call pending_tx_wire
    add r15, rax
    mov rdi, [rsp+16]
    mov rsi, rbx
    mov ecx, 4
    rep movsq
    inc qword ptr [rsp+80]
.ps_next:
    inc rbp
    jmp .ps_query
.ps_finish:
    lea r13, [rip+pending_wire_buffer+32]
    mov r14, r15
    sub r14, r13
    mov rdi, r14
    mov esi, 1
    lea rdx, [rsp+104]
    call rlp_prefix
    sub r13, rax
    add r14, rax
    mov rdi, r13
    lea rsi, [rsp+104]
    mov rcx, rax
    rep movsb
    mov rdi, [rsp]
    lea rsi, [rsp+104]
    call rlp_u64
    sub r13, rax
    add r14, rax
    mov rdi, r13
    lea rsi, [rsp+104]
    mov rcx, rax
    rep movsb
    mov esi, 0x1a
    call .po_send_list
    test eax, eax
    js .po_bad
.po_good:
    xor eax, eax
    jmp .po_return
.po_bad:
    mov eax, -1
.po_return:
    add rsp, 152
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.po_field:
    mov rdi, r13
    mov rsi, r14
    jmp rlp_nth
# r13 payload with >=9 writable bytes before it, r14 length, esi code.
.po_send_list:
    push rbx
    sub rsp, 16
    mov ebx, esi
    mov rdi, r14
    mov esi, 1
    mov rdx, rsp
    call rlp_prefix
    sub r13, rax
    add r14, rax
    mov rdi, r13
    mov rsi, rsp
    mov rcx, rax
    rep movsb
    mov rdi, [rip+peer_fd]
    mov esi, ebx
    mov rdx, r13
    mov rcx, r14
    call eth_send
    add rsp, 16
    pop rbx
    ret
.po_ignore:
    xor eax, eax
    ret
.section .bss
.align 16
pending_request_id: .quad 0
pending_request_count: .quad 0
pending_request_deadline: .quad 0
pending_request_counter: .quad 0
pending_requested: .skip 64*48
pending_batch: .skip 128*64
pending_reply_seen: .skip 256*32
pending_wire_buffer: .skip 65536
.weak mempool_initialized, mempool_last_wire_ptr, mempool_last_wire_len
mempool_initialized: .quad 0
mempool_last_wire_ptr: .quad 0
mempool_last_wire_len: .quad 0
.section .note.GNU-stack,"",@progbits
