.intel_syntax noprefix
.section .text
.global pending_validate, pending_ingest, pending_rpc, pending_tx_wire

# Structural/signature validation plus this client's chain/fork relay policy.
# 0 good,-1 malformed/signature,-2 unsupported/inactive,-3 replay chain,-4 bound.
pending_validate:
    test rsi, rsi
    jz .pv_invalid
    cmp rsi, 60000
    ja .pv_limit
    push r12
    mov r12, rdx
    call tx_decode
    test eax, eax
    js .pv_done
    cmp qword ptr [r12+0x10], 0x7f
    je .pv_unsupported
    test qword ptr [r12+0x18], 1
    jz .pv_chain
    mov rax, [r12+0xc0]
    or rax, [r12+0xc8]
    or rax, [r12+0xd0]
    jnz .pv_chain
    mov rax, [r12+0xd8]
    bswap rax
    cmp rax, 137
    jne .pv_chain
    mov rax, [r12+0x10]
    test eax, eax
    jz .pv_good
    cmp eax, 1
    je .pv_berlin
    cmp eax, 2
    je .pv_london
    cmp qword ptr [rip+eth_head_number], 73440256
    jb .pv_unsupported
    jmp .pv_good
.pv_berlin:
    cmp qword ptr [rip+eth_head_number], 14750000
    jb .pv_unsupported
    jmp .pv_good
.pv_london:
    cmp qword ptr [rip+eth_head_number], 23850000
    jb .pv_unsupported
.pv_good:
    xor eax, eax
    jmp .pv_done
.pv_chain:
    mov eax, -3
    jmp .pv_done
.pv_unsupported:
    mov eax, -2
.pv_done:
    pop r12
    ret
.pv_invalid:
    mov eax, -1
    ret
.pv_limit:
    mov eax, -4
    ret

# Safe insertion/reinsertion API for already available raw envelopes. Unlike
# sending, this does not claim network relay or any state-level pool acceptance.
pending_ingest:
    push r12
    push r13
    sub rsp, 8
    mov r12, rdi
    mov r13, rsi
    lea rdx, [rip+pending_decode]
    call pending_validate
    test eax, eax
    js .pi_done
    mov rdi, r12
    mov rsi, r13
    lea rdx, [rip+pending_decode+0x60]
    mov rcx, [rip+pending_decode+0x10]
    xor r8d, r8d
    call pending_cache_add
    test eax, eax
    jns .pi_done
    mov eax, -4
.pi_done:
    add rsp, 8
    pop r13
    pop r12
    ret

# Raw canonical transaction -> its devp2p list item. Legacy is already a list;
# EIP-2718 envelopes need an RLP byte-string wrapper. Caller reserves len+9.
pending_tx_wire:
    cmp byte ptr [rdi], 0xc0
    jb rlp_bytes
    mov rax, rsi
    mov rcx, rsi
    mov rsi, rdi
    mov rdi, rdx
    rep movsb
    ret

# kind70 eth_sendRawTransaction, exactly one DATA parameter. A returned hash
# proves only local validation plus a successful connected-peer socket write.
pending_rpc:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 24
    xor r14d, r14d
    cmp edi, 70
    jne .pq_params
    mov r12, rsi
    mov rdi, r12
    mov esi, 1
    call json_param
    test rax, rax
    jnz .pq_params
    mov rdi, r12
    xor esi, esi
    call json_param
    test rax, rax
    jz .pq_params
    cmp qword ptr [rax], 34
    jne .pq_params
    cmp qword ptr [rax+16], 120004
    ja .pq_limit
    mov rdi, rax
    lea rsi, [rip+pending_rpc_raw]
    mov edx, 60000
    call json_hex
    test rax, rax
    jle .pq_params
    mov r13, rax
    lea rdi, [rip+pending_rpc_raw]
    mov rsi, rax
    lea rdx, [rip+pending_decode]
    call pending_validate
    test eax, eax
    js .pq_invalid
    cmp qword ptr [rip+chain_active], 1
    jne .pq_unavailable
    cmp qword ptr [rip+peer_fd], 0
    jl .pq_unavailable
    cmp qword ptr [rip+eth_failed], 0
    jne .pq_unavailable
    # Reserve the complete result before causing any network side effect.
    lea rdi, [rip+pending_decode+0x60]
    mov esi, 32
    call j_data
    call j_finish
    test rax, rax
    js .pq_limit
    lea rbp, [r13+4095]
    and rbp, -4096
    xor edi, edi
    mov rsi, rbp
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
    cmp rax, -4095
    jae .pq_limit
    mov r14, rax
    mov rdi, rax
    lea rsi, [rip+pending_rpc_raw]
    mov rcx, r13
    rep movsb
    mov rdi, r14
    mov rsi, r13
    lea rdx, [rip+pending_rpc_wire+9]
    call pending_tx_wire
    mov r15, rax
    mov rdi, rax
    mov esi, 1
    mov rdx, rsp
    call rlp_prefix
    lea rbx, [rip+pending_rpc_wire+9]
    sub rbx, rax
    mov rdi, rbx
    mov rsi, rsp
    mov rcx, rax
    rep movsb
    add r15, rax
    mov rdi, [rip+peer_fd]
    mov esi, 0x12
    mov rdx, rbx
    mov rcx, r15
    call eth_send
    test eax, eax
    js .pq_send_failed
    mov rdi, r14
    mov rsi, r13
    lea rdx, [rip+pending_decode+0x60]
    mov rcx, [rip+pending_decode+0x10]
    mov r8, r14
    call pending_cache_add
    xor r14d, r14d
    test eax, eax
    js .pq_unavailable
    xor eax, eax
    jmp .pq_return
.pq_send_failed:
    mov qword ptr [rip+eth_failed], 1
.pq_unavailable:
    mov rax, -32000
    jmp .pq_return
.pq_invalid:
    mov rax, -32000
    jmp .pq_return
.pq_limit:
    mov rax, -32005
    jmp .pq_return
.pq_params:
    mov rax, -32602
.pq_return:
    mov r12, rax
    test r14, r14
    jz .pq_done
    mov rdi, r14
    mov rsi, rbp
    mov eax, 11
    syscall
.pq_done:
    mov rax, r12
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.section .bss
.align 16
pending_rpc_raw: .skip 60000
pending_rpc_wire: .skip 60032
.section .note.GNU-stack,"",@progbits
