.intel_syntax noprefix
.section .text
.global eth_probe_header, eth_send, eth_receive, eth_silent, eth_initialized
.global eth_payload, eth_head_hash, eth_state_root, eth_head_number, eth_header_raw, eth_header_size
.global eth_poll_message, eth_failed
.global eth_receive_reason, eth_receive_count

# One-shot ETH/68 header retrieval. The hash is checked against the peer's
# advertised head, NOT consensus or a trusted checkpoint. No state execution.
eth_probe_header:
    push rbp
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    cmp qword ptr [rip+eth_initialized], 1
    je .ep_status_done
    mov qword ptr [rip+peer_stage], 10
    mov esi, 0x10
    lea rdx, [rip+local_status]
    mov ecx, OFFSET FLAT:local_status_len
    cmp qword ptr [rip+peer_eth_version], 69
    jne .ep_send_status
    lea rdx, [rip+local_status69]
    mov ecx, OFFSET FLAT:local_status69_len
.ep_send_status:
    call .eth_send
    test eax, eax
    js .ep_bad
    mov qword ptr [rip+peer_stage], 11
    mov rdi, r12
    mov esi, 0x10
    call .eth_receive
    test rax, rax
    js .ep_bad
    mov qword ptr [rip+peer_stage], 12
    lea rdi, [rip+eth_payload]
    mov rsi, rax
    call rlp_view
    cmp r8d, 1
    jne .ep_bad
    mov r14, rax
    mov r15, rdx
    xor edx, edx
    call .ep_field
    test rax, rax
    jz .ep_bad
    test r8d, r8d
    jnz .ep_bad
    cmp rdx, 1
    jne .ep_bad
    mov rcx, [rip+peer_eth_version]
    cmp byte ptr [rax], cl
    jne .ep_bad
    mov edx, 1
    call .ep_field
    test rax, rax
    jz .ep_bad
    test r8d, r8d
    jnz .ep_bad
    cmp rdx, 1
    jne .ep_bad
    cmp byte ptr [rax], 137
    jne .ep_bad
    mov edx, 2
    call .ep_field
    test rax, rax
    jz .ep_bad
    test r8d, r8d
    jnz .ep_bad
    cmp rdx, 32
    ja .ep_bad
    test rdx, rdx
    jz .ep_td_ok
    cmp byte ptr [rax], 0
    je .ep_bad
.ep_td_ok:
    mov edx, 3
    cmp qword ptr [rip+peer_eth_version], 69
    jne .ep_head_field
    mov edx, 7
.ep_head_field:
    call .ep_field
    test rax, rax
    jz .ep_bad
    test r8d, r8d
    jnz .ep_bad
    cmp rdx, 32
    jne .ep_bad
    mov rsi, rax
    lea rdi, [rip+eth_head_hash]
    mov ecx, 4
    rep movsq
    mov edx, 4
    cmp qword ptr [rip+peer_eth_version], 69
    jne .ep_genesis_field
    mov edx, 3
.ep_genesis_field:
    call .ep_field
    test rax, rax
    jz .ep_bad
    test r8d, r8d
    jnz .ep_bad
    cmp rdx, 32
    jne .ep_bad
    mov rdi, rax
    lea rsi, [rip+polygon_genesis]
    call bytes_equal
    test eax, eax
    jz .ep_bad
    mov edx, 5
    cmp qword ptr [rip+peer_eth_version], 69
    jne .ep_fork_field
    mov edx, 4
.ep_fork_field:
    call .ep_field
    test rax, rax
    jz .ep_bad
    cmp r8d, 1
    jne .ep_bad
    mov rbp, rax
    mov r13, rdx
    # ForkID is structurally checked only; no chain compatibility claim.
    mov rdi, rbp
    mov rsi, r13
    xor edx, edx
    call rlp_nth
    test rax, rax
    jz .ep_bad
    test r8d, r8d
    jnz .ep_bad
    cmp rdx, 4
    jne .ep_bad
    mov rdi, rbp
    mov rsi, r13
    mov edx, 1
    call rlp_nth
    test rax, rax
    jz .ep_bad
    test r8d, r8d
    jnz .ep_bad
    mov rdi, rax
    mov rsi, rdx
    call .eth_uint
    test edx, edx
    js .ep_bad
    mov rdi, rbp
    mov rsi, r13
    mov edx, 2
    call rlp_nth
    test rax, rax
    jnz .ep_bad
    cmp qword ptr [rip+peer_eth_version], 69
    je .ep_range_fields
    mov edx, 6
    call .ep_field
    test rax, rax
    jnz .ep_bad
    jmp .ep_status_valid
.ep_range_fields:
    mov edx, 8
    call .ep_field
    test rax, rax
    jnz .ep_bad
    mov edx, 5
    call .ep_field
    test rax, rax
    jz .ep_bad
    test r8d, r8d
    jnz .ep_bad
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .ep_bad
    mov [rip+peer_earliest], rax
    mov edx, 6
    call .ep_field
    test rax, rax
    jz .ep_bad
    test r8d, r8d
    jnz .ep_bad
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .ep_bad
    cmp rax, [rip+peer_earliest]
    jb .ep_bad
    mov [rip+peer_latest], rax
.ep_status_valid:
    mov qword ptr [rip+eth_initialized], 1
.ep_status_done:
    # [request ID 1, [head hash, amount 1, skip 0, reverse 0]].
    lea rdi, [rip+header_request+4]
    lea rsi, [rip+eth_head_hash]
    mov ecx, 4
    rep movsq
    mov qword ptr [rip+peer_stage], 13
    mov rdi, r12
    mov esi, 0x13
    lea rdx, [rip+header_request]
    mov ecx, 39
    call .eth_send
    test eax, eax
    js .ep_bad
    mov qword ptr [rip+peer_stage], 14
    mov rdi, r12
    mov esi, 0x14
    call .eth_receive
    test rax, rax
    js .ep_bad
    mov qword ptr [rip+peer_stage], 15
    lea rdi, [rip+eth_payload]
    mov rsi, rax
    call rlp_view
    cmp r8d, 1
    jne .ep_bad
    mov r14, rax
    mov r15, rdx
    xor edx, edx
    call .ep_field
    test rax, rax
    jz .ep_bad
    test r8d, r8d
    jnz .ep_bad
    cmp rdx, 1
    jne .ep_bad
    cmp byte ptr [rax], 1
    jne .ep_bad
    mov edx, 2
    call .ep_field
    test rax, rax
    jnz .ep_bad
    mov edx, 1
    call .ep_field
    test rax, rax
    jz .ep_bad
    cmp r8d, 1
    jne .ep_bad
    mov rdi, rax
    mov rsi, rdx
    mov rbp, rdx
    call rlp_view
    test rax, rax
    jz .ep_bad
    cmp r8d, 1
    jne .ep_bad
    cmp rcx, rbp
    jne .ep_bad
    cmp rcx, 131072
    ja .ep_bad
    mov r14, rax
    mov r15, rdx
    mov [rip+eth_header_size], rcx
    lea rsi, [rax+rdx]
    sub rsi, rcx
    lea rdi, [rip+eth_header_raw]
    rep movsb
    lea rdi, [rip+eth_header_raw]
    mov rsi, [rip+eth_header_size]
    lea rdx, [rip+eth_computed_hash]
    call keccak256
    lea rdi, [rip+eth_computed_hash]
    lea rsi, [rip+eth_head_hash]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jz .ep_bad
    mov edx, 8
    call .ep_field
    test rax, rax
    jz .ep_bad
    test r8d, r8d
    jnz .ep_bad
    mov rdi, rax
    mov rsi, rdx
    call .eth_uint
    test edx, edx
    js .ep_bad
    mov [rip+eth_head_number], rax
    cmp qword ptr [rip+peer_eth_version], 69
    jne .ep_number_valid
    cmp rax, [rip+peer_latest]
    jne .ep_bad
.ep_number_valid:
    mov edx, 3
    call .ep_field
    test rax, rax
    jz .ep_bad
    test r8d, r8d
    jnz .ep_bad
    cmp rdx, 32
    jne .ep_bad
    mov rsi, rax
    lea rdi, [rip+eth_state_root]
    mov ecx, 4
    rep movsq
    cmp qword ptr [rip+eth_silent], 1
    je .ep_silent_success
    mov rax, [rip+peer_eth_version]
    sub eax, 60
    add eax, 48
    mov [rip+head_prefix_eth+1], al
    lea rdi, [rip+eth_output]
    lea rsi, [rip+head_prefix]
    mov ecx, OFFSET FLAT:head_prefix_len
    rep movsb
    mov rsi, rdi
    mov rdi, [rip+eth_head_number]
    call u64_decimal
    lea rbp, [rip+eth_output+head_prefix_len]
    add rbp, rax
    mov rdi, rbp
    lea rsi, [rip+head_hash_prefix]
    mov ecx, OFFSET FLAT:head_hash_prefix_len
    rep movsb
    mov rdx, rdi
    lea rdi, [rip+eth_head_hash]
    mov esi, 32
    call hex_encode
    lea rdi, [rdx+64]
    lea rsi, [rip+head_state_prefix]
    mov ecx, OFFSET FLAT:head_state_prefix_len
    rep movsb
    mov rdx, rdi
    lea rdi, [rip+eth_state_root]
    mov esi, 32
    call hex_encode
    mov dword ptr [rdx+64], 0x000a7d22
    lea rdx, [rdx+67]
    lea rsi, [rip+eth_output]
    sub rdx, rsi
    mov edi, 1
    call write_exact_stdout
.ep_silent_success:
    xor eax, eax
    jmp .ep_return
.ep_bad:
    mov eax, -1
.ep_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    ret
.ep_field:
    mov rdi, r14
    mov rsi, r15
    jmp rlp_nth

# Canonical nonnegative integer <=64 bits. Returns rax, edx=0/-1.
.eth_uint:
    xor eax, eax
    cmp rsi, 8
    ja .eu_bad
    test rsi, rsi
    jz .eu_done
    cmp byte ptr [rdi], 0
    je .eu_bad
.eu_loop:
    shl rax, 8
    mov al, [rdi]
    inc rdi
    dec rsi
    jnz .eu_loop
.eu_done:
    xor edx, edx
    ret
.eu_bad:
    mov edx, -1
    ret

# Send a <=65520-byte message as a valid raw Snappy literal. fd,code,data,len.
# The uncompressed body plus code/varint/literal prefix fits one 65536B frame.
.eth_send:
eth_send:
    push rbp
    push r12
    push r13
    push r14
    sub rsp, 8
    mov r12, rdi
    mov r13, rdx
    mov r14, rcx
    test rcx, rcx
    jz .es_bad
    cmp rcx, 65520
    ja .es_bad
    cmp esi, 127
    ja .es_bad
    lea rdi, [rip+eth_outgoing]
    mov [rdi], sil
    inc rdi
    mov rax, rcx
.es_varint:
    mov edx, eax
    and edx, 127
    shr eax, 7
    jz .es_last_varint
    or edx, 128
    mov [rdi], dl
    inc rdi
    jmp .es_varint
.es_last_varint:
    mov [rdi], dl
    inc rdi
    lea eax, [r14-1]
    cmp r14, 60
    ja .es_long_literal
    shl eax, 2
    mov [rdi], al
    inc rdi
    jmp .es_copy
.es_long_literal:
    cmp r14, 256
    ja .es_literal16
    mov byte ptr [rdi], 0xf0
    mov [rdi+1], al
    add rdi, 2
    jmp .es_copy
.es_literal16:
    mov byte ptr [rdi], 0xf4
    mov [rdi+1], ax
    add rdi, 3
.es_copy:
    mov rsi, r13
    mov rcx, r14
    rep movsb
    mov rdx, rdi
    lea rsi, [rip+eth_outgoing]
    sub rdx, rsi
    mov rdi, r12
    call rlpx_write_frame
    jmp .es_return
.es_bad:
    mov eax, -1
.es_return:
    add rsp, 8
    pop r14
    pop r13
    pop r12
    pop rbp
    ret

# Receive expected message; answer pings and skip bounded initial gossip.
# Returns canonical RLP length in eth_payload or -1. Peer sessions are bounded
# by socket timeouts and the experiment runner's absolute wall-clock timeout.
.eth_receive:
eth_receive:
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 16
    mov qword ptr [rsp], 67108864
    mov r12, rdi
    mov r13, rsi
    mov qword ptr [rip+eth_receive_count], 0
    mov qword ptr [rip+eth_receive_reason], 1
    mov ebp, 4096
    mov r15d, 33554432
.er_loop:
    call io_remaining
    test rax, rax
    jz .er_time_limit
    inc qword ptr [rip+eth_receive_count]
    mov rdi, r12
    lea rsi, [rip+peer_message]
    mov edx, 10485760
    call rlpx_read_frame
    cmp rax, 2
    jl .er_frame_bad
    sub r15, rax
    js .er_wire_limit
    movzx r14d, byte ptr [rip+peer_message]
    lea rdx, [r14+100]
    mov [rip+peer_detail], rdx
    cmp r14d, 1
    je .er_disconnect
    lea rdi, [rip+peer_message+1]
    lea rsi, [rax-1]
    lea rdx, [rip+eth_payload]
    mov ecx, 10485760
    call snappy_decode
    test rax, rax
    js .er_snappy_bad
    sub [rsp], rax
    js .er_decoded_limit
    cmp r14, r13
    je .er_match
    cmp r14d, 2
    jne .er_observe
    cmp rax, 1
    jne .er_bad
    cmp byte ptr [rip+eth_payload], 0xc0
    jne .er_bad
    mov rdi, r12
    mov esi, 3
    lea rdx, [rip+empty_list]
    mov ecx, 1
    call .eth_send
    test eax, eax
    js .er_bad
    jmp .er_next
.er_observe:
    mov rdi, r14
    lea rsi, [rip+eth_payload]
    mov rdx, rax
    call head_observe
    mov qword ptr [rip+eth_receive_reason], 2
    test eax, eax
    js .er_bad
.er_next:
    cmp r13, -1
    je .er_polled
    dec ebp
    jnz .er_loop
    mov qword ptr [rip+eth_receive_reason], 3
    jmp .er_limit
.er_wire_limit:
    mov qword ptr [rip+eth_receive_reason], 4
    jmp .er_limit
.er_decoded_limit:
    mov qword ptr [rip+eth_receive_reason], 5
    jmp .er_limit
.er_time_limit:
    mov qword ptr [rip+eth_receive_reason], 6
.er_limit:
    mov qword ptr [rip+io_budget_exhausted], 1
    jmp .er_bad
.er_match:
    mov rbp, rax
    lea rdi, [rip+eth_payload]
    mov rsi, rax
    call rlp_validate
    test eax, eax
    js .er_bad
    mov rax, rbp
    mov qword ptr [rip+peer_detail], 0
    jmp .er_return
.er_frame_bad:
    mov rax, [rip+frame_last_error]
    add rax, 1000
    mov [rip+peer_detail], rax
    jmp .er_bad
.er_snappy_bad:
    lea rax, [r14+2000]
    mov [rip+peer_detail], rax
    jmp .er_bad
.er_disconnect:
    lea rdi, [rip+peer_message+1]
    lea rsi, [rax-1]
    lea rdx, [rip+eth_payload]
    mov ecx, 10485760
    call snappy_decode
    cmp rax, 2
    jne .er_bad
    cmp byte ptr [rip+eth_payload], 0xc1
    jne .er_bad
    movzx eax, byte ptr [rip+eth_payload+1]
    add eax, 3000
    mov [rip+peer_detail], rax
.er_bad:
    mov qword ptr [rip+eth_failed], 1
    mov rax, -1
    jmp .er_return
.er_polled:
    xor eax, eax
.er_return:
    add rsp, 16
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    ret
eth_poll_message:
    mov rsi, -1
    jmp eth_receive

write_exact_stdout:
    mov eax, 1
    syscall
    ret

.section .rodata
# Polygon PoS mainnet genesis (public Bor config), not a trusted live head.
polygon_genesis:
    .byte 0xa9,0xc2,0x8c,0xe2,0x14,0x1b,0x56,0xc4,0x74,0xf1,0xdc,0x50,0x4b,0xee,0x9b,0x01
    .byte 0xeb,0x1b,0xd7,0xd1,0xa5,0x07,0x58,0x0d,0x55,0x19,0xd4,0x43,0x7a,0x97,0xde,0x1b
# Unsynced status: TD=0, head=genesis; EIP-2124 CRC32(genesis), first fork
# Istanbul at 3,395,000. No copying of the remote peer's advertised fork ID.
local_status:
    .byte 0xf8,0x50,68,0x81,137,0x80,0xa0
    .byte 0xa9,0xc2,0x8c,0xe2,0x14,0x1b,0x56,0xc4,0x74,0xf1,0xdc,0x50,0x4b,0xee,0x9b,0x01
    .byte 0xeb,0x1b,0xd7,0xd1,0xa5,0x07,0x58,0x0d,0x55,0x19,0xd4,0x43,0x7a,0x97,0xde,0x1b,0xa0
    .byte 0xa9,0xc2,0x8c,0xe2,0x14,0x1b,0x56,0xc4,0x74,0xf1,0xdc,0x50,0x4b,0xee,0x9b,0x01
    .byte 0xeb,0x1b,0xd7,0xd1,0xa5,0x07,0x58,0x0d,0x55,0x19,0xd4,0x43,0x7a,0x97,0xde,0x1b
    .byte 0xc9,0x84,0x0e,0x07,0xe7,0x22,0x83,0x33,0xcd,0xb8
.set local_status_len, .-local_status
# Bor ETH69 retains TD and changes Status to genesis,forkID,range,headHash.
local_status69:
    .byte 0xf8,0x52,69,0x81,137,0x80,0xa0
    .byte 0xa9,0xc2,0x8c,0xe2,0x14,0x1b,0x56,0xc4,0x74,0xf1,0xdc,0x50,0x4b,0xee,0x9b,0x01
    .byte 0xeb,0x1b,0xd7,0xd1,0xa5,0x07,0x58,0x0d,0x55,0x19,0xd4,0x43,0x7a,0x97,0xde,0x1b
    .byte 0xc9,0x84,0x0e,0x07,0xe7,0x22,0x83,0x33,0xcd,0xb8,0x80,0x80,0xa0
    .byte 0xa9,0xc2,0x8c,0xe2,0x14,0x1b,0x56,0xc4,0x74,0xf1,0xdc,0x50,0x4b,0xee,0x9b,0x01
    .byte 0xeb,0x1b,0xd7,0xd1,0xa5,0x07,0x58,0x0d,0x55,0x19,0xd4,0x43,0x7a,0x97,0xde,0x1b
.set local_status69_len, .-local_status69
empty_list: .byte 0xc0
.section .data
head_prefix: .ascii "{\"rlpx\":true,\"hello\":true,\"eth\":"
head_prefix_eth: .ascii "68,\"network\":137,\"headerHashMatches\":true,\"canonicalityVerified\":false,\"number\":"
.set head_prefix_len, .-head_prefix
.section .rodata
head_hash_prefix: .ascii ",\"hash\":\"0x"
.set head_hash_prefix_len, .-head_hash_prefix
head_state_prefix: .ascii "\",\"stateRoot\":\"0x"
.set head_state_prefix_len, .-head_state_prefix
.section .data
header_request: .byte 0xe6,1,0xe4,0xa0
    .skip 32
    .byte 1,0x80,0x80
.section .bss
eth_receive_reason: .quad 0
eth_receive_count: .quad 0
eth_head_hash: .skip 32
eth_computed_hash: .skip 32
eth_state_root: .skip 32
eth_head_number: .quad 0
eth_initialized: .quad 0
eth_silent: .quad 0
eth_header_size: .quad 0
eth_header_raw: .skip 131072
eth_payload: .skip 10485760
eth_outgoing: .skip 65536
eth_output: .skip 512
eth_failed: .quad 0
.section .note.GNU-stack,"",@progbits
