.intel_syntax noprefix
.section .text
.global head_configure, head_retry_later, head_observe, chain_tick
.global head_generation, head_reorg_number

# Remember argv storage (valid for the process lifetime), never private keys.
head_configure:
    mov [rip+head_ip], rdi
    mov [rip+head_port], rsi
    mov [rip+head_identity], rdx
    mov qword ptr [rip+eth_failed], 0
    mov qword ptr [rip+head_pending], 0
    mov qword ptr [rip+chain_active], 0
    push rdi
    push rsi
    push rdx
    call pending_peer_reset
    mov edi, 10000
    call io_begin
    pop rdx
    pop rsi
    pop rdi
    ret

head_retry_later:
    cmp qword ptr [rip+peers_count], 0
    jne peers_failed
    sub rsp, 8
    call io_now
    add rsp, 8
    mov rcx, [rip+head_backoff]
    test rcx, rcx
    jnz .hr_delay
    mov ecx, 1000
.hr_delay:
    add rax, rcx
    mov [rip+head_retry_at], rax
    add rcx, rcx
    cmp rcx, 30000
    mov eax, 30000
    cmova rcx, rax
    mov [rip+head_backoff], rcx
    ret

# Observe unsolicited ETH/68 messages without changing any selected block or
# pinned EVM root. Only the request-boundary tick may apply an announcement.
# (absolute message code, canonical RLP bytes, length) -> 0/-1.
head_observe:
    cmp rdi, 0x12
    je pending_observe
    cmp rdi, 0x18
    je pending_observe
    cmp rdi, 0x19
    je pending_observe
    cmp rdi, 0x1a
    je pending_observe
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    cmp r12, 0x21
    jne .ho_eth68_kind
    cmp qword ptr [rip+peer_eth_version], 69
    je .ho_parse
    jmp .ho_ok
.ho_eth68_kind:
    cmp r12, 0x11
    je .ho_parse
    cmp r12, 0x17
    je .ho_parse
    cmp r12, 0x13
    je .ho_parse
    cmp r12, 0x15
    je .ho_parse
    cmp r12, 0x19
    je .ho_parse
    cmp r12, 0x1f
    jne .ho_ok
.ho_parse:
    mov rdi, r13
    mov rsi, r14
    call rlp_validate
    test eax, eax
    js .ho_bad
    mov rdi, r13
    mov rsi, r14
    call rlp_view
    cmp r8d, 1
    jne .ho_bad
    mov r13, rax
    mov r14, rdx
    cmp r12, 0x21
    je .ho_range
    cmp r12, 0x11
    je .ho_hashes
    cmp r12, 0x17
    je .ho_block
    # This disk-free client cannot serve the peer's historical requests. ETH
    # permits an empty correlated response when requested objects are absent.
    mov rdi, r13
    mov rsi, r14
    xor edx, edx
    call rlp_nth
    test rax, rax
    jz .ho_bad
    test r8d, r8d
    jnz .ho_bad
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .ho_bad
    mov rdi, rax
    lea rsi, [rsp+1]
    call rlp_u64
    mov byte ptr [rsp+rax+1], 0xc0
    inc rax
    lea ecx, [rax+0xc0]
    mov [rsp], cl
    lea rcx, [rax+1]
    mov rdi, [rip+peer_fd]
    lea rsi, [r12+1]
    mov rdx, rsp
    call eth_send
    test eax, eax
    js .ho_bad
    jmp .ho_ok
.ho_range:
    mov rdi, r13
    mov rsi, r14
    mov edx, 3
    call rlp_nth
    test rax, rax
    jnz .ho_bad
    mov rdi, r13
    mov rsi, r14
    xor edx, edx
    call rlp_nth
    test rax, rax
    jz .ho_bad
    test r8d, r8d
    jnz .ho_bad
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .ho_bad
    mov rbp, rax
    mov rdi, r13
    mov rsi, r14
    mov edx, 1
    call rlp_nth
    test rax, rax
    jz .ho_bad
    test r8d, r8d
    jnz .ho_bad
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .ho_bad
    cmp rax, rbp
    jb .ho_bad
    mov [rsp+32], rax
    mov rdi, r13
    mov rsi, r14
    mov edx, 2
    call rlp_nth
    test rax, rax
    jz .ho_bad
    test r8d, r8d
    jnz .ho_bad
    cmp rdx, 32
    jne .ho_bad
    mov [rip+peer_earliest], rbp
    mov rsi, [rsp+32]
    mov [rip+peer_latest], rsi
    mov rdi, rax
    call .head_queue
    jmp .ho_ok
.ho_hashes:
    lea r15, [r13+r14]
    xor ebp, ebp
.ho_hash_loop:
    cmp r13, r15
    jae .ho_ok
    inc ebp
    cmp ebp, 256
    ja .ho_bad
    mov rdi, r13
    mov rsi, r15
    sub rsi, r13
    call rlp_view
    cmp r8d, 1
    jne .ho_bad
    test rax, rax
    jz .ho_bad
    add r13, rcx
    mov r14, rax
    mov rbx, rdx
    mov rdi, r14
    mov rsi, rbx
    xor edx, edx
    call rlp_nth
    test r8d, r8d
    jnz .ho_bad
    cmp rdx, 32
    jne .ho_bad
    mov [rsp+32], rax
    mov rdi, r14
    mov rsi, rbx
    mov edx, 2
    call rlp_nth
    test rax, rax
    jnz .ho_bad
    mov rdi, r14
    mov rsi, rbx
    mov edx, 1
    call rlp_nth
    test rax, rax
    jz .ho_bad
    test r8d, r8d
    jnz .ho_bad
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .ho_bad
    mov rsi, rax
    mov rdi, [rsp+32]
    call .head_queue
    jmp .ho_hash_loop
.ho_block:
    mov rdi, r13
    mov rsi, r14
    mov edx, 2
    call rlp_nth
    test rax, rax
    jnz .ho_bad
    mov rdi, r13
    mov rsi, r14
    mov edx, 1
    call rlp_nth
    test rax, rax
    jz .ho_bad
    test r8d, r8d
    jnz .ho_bad
    cmp rdx, 32
    ja .ho_bad
    test rdx, rdx
    jz .ho_td_done
    cmp byte ptr [rax], 0
    je .ho_bad
.ho_td_done:
    mov rdi, r13
    mov rsi, r14
    xor edx, edx
    call rlp_nth
    cmp r8d, 1
    jne .ho_bad
    mov rdi, rax
    mov rsi, rdx
    xor edx, edx
    call rlp_nth
    cmp r8d, 1
    jne .ho_bad
    test rax, rax
    jz .ho_bad
    mov r13, rax
    mov r14, rdx
    lea rdi, [rax+rdx]
    sub rdi, rcx
    mov rsi, rcx
    mov rdx, rsp
    call keccak256
    mov rdi, r13
    mov rsi, r14
    mov edx, 8
    call rlp_nth
    test rax, rax
    jz .ho_bad
    test r8d, r8d
    jnz .ho_bad
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .ho_bad
    mov rsi, rax
    mov rdi, rsp
    call .head_queue
.ho_ok:
    xor eax, eax
    jmp .ho_return
.ho_bad:
    mov eax, -1
.ho_return:
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

.head_queue:
    cmp rsi, [rip+eth_head_number]
    jb .hq_return
    cmp qword ptr [rip+head_pending], 0
    je .hq_save
    cmp rsi, [rip+head_candidate_number]
    jb .hq_return
.hq_save:
    mov [rip+head_candidate_number], rsi
    mov rsi, rdi
    lea rdi, [rip+head_candidate_hash]
    mov ecx, 4
    rep movsq
    mov qword ptr [rip+head_pending], 1
.hq_return:
    ret

# Called between HTTP requests, never inside a chain query/EVM callback.
chain_tick:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    call pending_tick
    call filters_tick
    call filters_head_observe
    cmp qword ptr [rip+head_ip], 0
    je .ht_done
    cmp qword ptr [rip+chain_active], 1
    jne .ht_retry
    cmp qword ptr [rip+eth_failed], 0
    jne .ht_disconnect
    mov edi, 3000
    call io_begin
    mov ebp, 16
.ht_poll:
    call io_remaining
    cmp rax, 100
    jb .ht_end_io
    mov rax, [rip+peer_fd]
    mov [rsp], eax
    mov dword ptr [rsp+4], 1
    mov eax, 7
    mov rdi, rsp
    mov esi, 1
    xor edx, edx
    syscall
    test rax, rax
    js .ht_disconnect
    jz .ht_candidate
    test word ptr [rsp+6], 1
    jz .ht_disconnect
    mov rdi, [rip+peer_fd]
    call eth_poll_message
    test eax, eax
    js .ht_disconnect
    dec ebp
    jnz .ht_poll
.ht_candidate:
    call io_remaining
    cmp rax, 100
    jb .ht_end_io
    cmp qword ptr [rip+head_pending], 1
    jne .ht_end_io
    mov qword ptr [rip+head_pending], 0
    lea rdi, [rip+head_candidate_hash]
    lea rsi, [rip+eth_head_hash]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jnz .ht_end_io
    # Snapshot the candidate: messages encountered during fetch may enqueue a
    # newer candidate, but they must not alter this verification's identity.
    lea rdi, [rip+head_work_hash]
    lea rsi, [rip+head_candidate_hash]
    mov ecx, 4
    rep movsq
    mov rax, [rip+head_candidate_number]
    mov [rip+head_work_number], rax
    lea rdi, [rip+head_work_hash]
    call block_by_hash
    cmp rax, 1
    jne .ht_end_io
    mov rax, [rip+block_number]
    cmp rax, [rip+head_work_number]
    jne .ht_disconnect
    # Peer canonical-number agreement is useful evidence, never consensus.
    mov rdi, rax
    call block_by_number_remote
    cmp rax, 1
    jne .ht_end_io
    lea rdi, [rip+block_hash]
    lea rsi, [rip+head_work_hash]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jz .ht_end_io
    mov rdi, [rip+block_fields+11*16]
    mov rsi, [rip+block_fields+11*16+8]
    call be_u64
    test edx, edx
    js .ht_disconnect
    mov r14, rax
    mov eax, 228
    xor edi, edi
    lea rsi, [rip+head_wall]
    syscall
    test eax, eax
    js .ht_end_io
    mov rax, [rip+head_wall]
    add rax, 30
    cmp r14, rax
    ja .ht_end_io
    mov rax, [rip+block_header_size]
    mov [rip+head_saved_size], rax
    mov rcx, rax
    lea rdi, [rip+head_saved_header]
    lea rsi, [rip+block_header]
    rep movsb
    lea rdi, [rip+head_new_hash]
    lea rsi, [rip+head_work_hash]
    mov ecx, 4
    rep movsq
    lea rdi, [rip+head_old_hash]
    lea rsi, [rip+eth_head_hash]
    mov ecx, 4
    rep movsq
    mov rax, [rip+head_work_number]
    mov [rip+head_new_number], rax
    mov rax, [rip+eth_head_number]
    mov [rip+head_old_number], rax
    mov ebp, 64
.ht_ancestors:
    mov rax, [rip+head_new_number]
    cmp rax, [rip+head_old_number]
    jne .ht_choose_parent
    lea rdi, [rip+head_new_hash]
    lea rsi, [rip+head_old_hash]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jnz .ht_apply
.ht_choose_parent:
    dec ebp
    js .ht_end_io
    lea r12, [rip+head_new_hash]
    lea r13, [rip+head_new_number]
    mov rax, [r13]
    cmp rax, [rip+head_old_number]
    jae .ht_parent
    lea r12, [rip+head_old_hash]
    lea r13, [rip+head_old_number]
.ht_parent:
    cmp qword ptr [r13], 0
    je .ht_end_io
    mov rdi, r12
    call block_by_hash
    cmp rax, 1
    jne .ht_end_io
    mov rax, [rip+block_number]
    cmp rax, [r13]
    jne .ht_disconnect
    mov rdi, r12
    mov rsi, [rip+block_fields]
    mov ecx, 4
    rep movsq
    dec qword ptr [r13]
    jmp .ht_ancestors
.ht_apply:
    # The common parent's claimed height is checked even when both paths meet
    # before it would otherwise be fetched on the next traversal iteration.
    lea rdi, [rip+head_old_hash]
    call block_by_hash
    cmp rax, 1
    jne .ht_end_io
    mov rax, [rip+block_number]
    cmp rax, [rip+head_old_number]
    jne .ht_disconnect
    # Restore the candidate header, then publish all head fields together.
    lea rdi, [rip+head_saved_header]
    mov rsi, [rip+head_saved_size]
    call block_header_decode
    cmp rax, 1
    jne .ht_disconnect
    mov rax, [rip+head_old_number]
    mov [rip+head_reorg_number], rax
    mov rcx, [rip+head_saved_size]
    mov [rip+eth_header_size], rcx
    lea rdi, [rip+eth_header_raw]
    lea rsi, [rip+head_saved_header]
    rep movsb
    lea rdi, [rip+eth_head_hash]
    lea rsi, [rip+head_work_hash]
    mov ecx, 4
    rep movsq
    lea rdi, [rip+eth_state_root]
    mov rsi, [rip+block_fields+3*16]
    mov ecx, 4
    rep movsq
    mov rax, [rip+head_work_number]
    mov [rip+eth_head_number], rax
    inc qword ptr [rip+head_generation]
    call chain_header_time
    test eax, eax
    js .ht_disconnect
    mov qword ptr [rip+head_backoff], 0
    call filters_head_observe
    call .head_prune_pending
.ht_end_io:
    call io_end
    call peers_fresh
    jmp .ht_done
.ht_disconnect:
    call pending_peer_reset
    mov rdi, [rip+peer_fd]
    test rdi, rdi
    js .ht_closed
    mov eax, 3
    syscall
.ht_closed:
    mov qword ptr [rip+peer_fd], -1
    mov qword ptr [rip+chain_active], 0
    mov qword ptr [rip+head_pending], 0
    call head_retry_later
    jmp .ht_end_io
.ht_retry:
    cmp qword ptr [rip+peers_count], 0
    je .ht_fixed_retry
    call peers_start
    jmp .ht_retry_result
.ht_fixed_retry:
    call io_now
    cmp rax, [rip+head_retry_at]
    jb .ht_done
    mov rdi, [rip+head_ip]
    mov rsi, [rip+head_port]
    mov rdx, [rip+head_identity]
    call chain_start
.ht_retry_result:
    test eax, eax
    js .ht_done
    inc qword ptr [rip+head_generation]
    mov qword ptr [rip+head_backoff], 0
    call filters_head_observe
    mov edi, 3000
    call io_begin
    call .head_prune_pending
    call io_end
.ht_done:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# Only the just-accepted canonical tip may prune observed pending entries.
# Historical body queries never call this. Failure leaves the cache untouched.
.head_prune_pending:
    cmp qword ptr [rip+pending_count], 0
    je .hpp_done
    sub rsp, 8
    call block_body
    test eax, eax
    js .hpp_return
    lea rdi, [rip+block_tx_hashes]
    mov rsi, [rip+block_tx_count]
    call pending_mined
.hpp_return:
    add rsp, 8
.hpp_done:
    ret

.section .bss
head_ip: .quad 0
head_port: .quad 0
head_identity: .quad 0
head_retry_at: .quad 0
head_backoff: .quad 0
head_pending: .quad 0
head_candidate_number: .quad 0
head_candidate_hash: .skip 32
head_work_number: .quad 0
head_work_hash: .skip 32
head_saved_size: .quad 0
head_saved_header: .skip 131072
head_old_number: .quad 0
head_new_number: .quad 0
head_old_hash: .skip 32
head_new_hash: .skip 32
head_generation: .quad 0
head_reorg_number: .quad 0
head_wall: .skip 16
.section .note.GNU-stack,"",@progbits
