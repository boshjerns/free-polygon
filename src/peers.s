.intel_syntax noprefix
# Explicit, process-local ETH peer pool. No discovery, disk key or DNS helper.
# Record64: argv IP/port/public ID 0/8/16, eligible monotonic ms24,
# next delay32, connected monotonic ms40, connected flag48, reserved56.
.equ PEERS_MAX, 16
.section .text
.global peers_configure, peers_select, peers_start, peers_failed, peers_fresh
.global peers_count, peers_current, peers_cursor, peers_records

# peers_configure(count, argv_triples) -> 0/-1. Validate the whole list before
# publishing it. This startup-only entry does not open any socket.
peers_configure:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    cmp rdi, 1
    jb .pc_bad
    cmp rdi, PEERS_MAX
    ja .pc_bad
    mov r12, rdi
    mov r13, rsi
    xor ebx, ebx
    lea rdi, [rip+peers_staging]
    xor eax, eax
    mov ecx, PEERS_MAX*8
    rep stosq
.pc_next:
    mov rsi, [r13]
    mov ebp, 4
.pc_octet:
    xor eax, eax
    xor ecx, ecx
.pc_digit:
    movzx edx, byte ptr [rsi]
    sub edx, 48
    cmp edx, 9
    ja .pc_octet_end
    imul eax, eax, 10
    add eax, edx
    cmp eax, 255
    ja .pc_bad
    inc ecx
    cmp ecx, 3
    ja .pc_bad
    inc rsi
    jmp .pc_digit
.pc_octet_end:
    test ecx, ecx
    jz .pc_bad
    dec ebp
    jz .pc_ip_end
    cmp byte ptr [rsi], 46
    jne .pc_bad
    inc rsi
    jmp .pc_octet
.pc_ip_end:
    cmp byte ptr [rsi], 0
    jne .pc_bad
    mov rsi, [r13+8]
    xor eax, eax
    xor ecx, ecx
.pc_port:
    movzx edx, byte ptr [rsi]
    test edx, edx
    jz .pc_port_end
    sub edx, 48
    cmp edx, 9
    ja .pc_bad
    inc ecx
    cmp ecx, 5
    ja .pc_bad
    imul eax, eax, 10
    add eax, edx
    cmp eax, 65535
    ja .pc_bad
    inc rsi
    jmp .pc_port
.pc_port_end:
    test eax, eax
    jz .pc_bad
    mov rdi, [r13+16]
    xor ecx, ecx
.pc_key_len:
    cmp byte ptr [rdi+rcx], 0
    je .pc_key_end
    inc ecx
    cmp ecx, 128
    jbe .pc_key_len
    jmp .pc_bad
.pc_key_end:
    cmp ecx, 128
    jne .pc_bad
    mov esi, 128
    lea rdx, [rip+peers_public]
    call hex_decode
    cmp rax, 64
    jne .pc_bad
    # Scalar one performs the existing canonical-coordinate/curve check.
    # The point and this public scalar contain no private key material.
    lea rdi, [rip+peers_one]
    lea rsi, [rip+peers_public]
    lea rdx, [rip+peers_checked]
    call secp_multiply
    test eax, eax
    js .pc_bad
    mov rax, rbx
    shl rax, 6
    lea rdi, [rip+peers_staging]
    add rdi, rax
    mov rsi, r13
    mov ecx, 3
    rep movsq
    add r13, 24
    inc rbx
    cmp rbx, r12
    jb .pc_next
    lea rdi, [rip+peers_records]
    lea rsi, [rip+peers_staging]
    mov ecx, PEERS_MAX*8
    rep movsq
    mov [rip+peers_count], r12
    mov qword ptr [rip+peers_cursor], 0
    mov qword ptr [rip+peers_current], -1
    xor eax, eax
    jmp .pc_return
.pc_bad:
    mov eax, -1
.pc_return:
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# peers_select() -> record pointer or 0; also returns its argv in rdi/rsi/rdx.
# Refuses to select while any connection is active. One round-robin pass, no
# waiting and no spin when every peer is cooling down or the clock fails.
peers_select:
    cmp qword ptr [rip+peers_count], 0
    je .ps_none
    cmp qword ptr [rip+chain_active], 0
    jne .ps_none
    cmp qword ptr [rip+peer_fd], 0
    jge .ps_none
    sub rsp, 8
    call io_now
    add rsp, 8
    test rax, rax
    js .ps_none
    mov r8, rax
    mov r9, [rip+peers_count]
    mov r10, [rip+peers_cursor]
    mov rcx, r9
.ps_loop:
    mov rax, r10
    shl rax, 6
    lea r11, [rip+peers_records]
    add r11, rax
    cmp r8, [r11+24]
    jae .ps_found
    inc r10
    cmp r10, r9
    jb .ps_next
    xor r10d, r10d
.ps_next:
    dec rcx
    jnz .ps_loop
.ps_none:
    xor eax, eax
    ret
.ps_found:
    mov [rip+peers_current], r10
    inc r10
    cmp r10, r9
    jb .ps_cursor
    xor r10d, r10d
.ps_cursor:
    mov [rip+peers_cursor], r10
    mov qword ptr [r11+48], 0
    mov rdi, [r11]
    mov rsi, [r11+8]
    mov rdx, [r11+16]
    mov rax, r11
    ret

# peers_start() -> 0 connected and fresh; -1 failed or no eligible peer.
# Called only at startup or an RPC maintenance boundary. chain_start already
# records a transport/protocol failure via head_retry_later -> peers_failed.
peers_start:
    sub rsp, 8
    call peers_select
    test rax, rax
    jz .pst_bad
    call chain_start
    test eax, eax
    js .pst_bad
    call chain_fresh
    test eax, eax
    js .pst_stale
    call io_now
    test rax, rax
    js .pst_stale
    mov rcx, [rip+peers_current]
    shl rcx, 6
    lea rdx, [rip+peers_records]
    mov [rdx+rcx+40], rax
    mov qword ptr [rdx+rcx+48], 1
    xor eax, eax
    jmp .pst_return
.pst_stale:
    call pending_peer_reset
    mov rdi, [rip+peer_fd]
    test rdi, rdi
    js .pst_closed
    mov eax, 3
    syscall
.pst_closed:
    mov qword ptr [rip+peer_fd], -1
    mov qword ptr [rip+chain_active], 0
    mov qword ptr [rip+eth_failed], 1
    call peers_failed
.pst_bad:
    mov eax, -1
.pst_return:
    add rsp, 8
    ret

# peers_failed(): one failure per selected attempt. Retry delay is independently
# 1,2,4,8,16,30 seconds per peer. A >=30s healthy connection resets its penalty;
# repeated immediately closing/stale peers therefore cannot reset the backoff.
peers_failed:
    push rbx
    mov rbx, [rip+peers_current]
    cmp rbx, [rip+peers_count]
    jae .pf_done
    mov qword ptr [rip+peers_current], -1
    shl rbx, 6
    lea rax, [rip+peers_records]
    add rbx, rax
    call io_now
    test rax, rax
    js .pf_clock_bad
    mov rcx, [rbx+32]
    test rcx, rcx
    jz .pf_first
    cmp qword ptr [rbx+48], 0
    je .pf_delay
    mov rdx, rax
    sub rdx, [rbx+40]
    cmp rdx, 30000
    jb .pf_delay
.pf_first:
    mov ecx, 1000
.pf_delay:
    add rax, rcx
    mov [rbx+24], rax
    add rcx, rcx
    cmp rcx, 30000
    mov eax, 30000
    cmova rcx, rax
    mov [rbx+32], rcx
    mov qword ptr [rbx+48], 0
    jmp .pf_done
.pf_clock_bad:
    # No trustworthy time means no safe immediate retry for this peer.
    mov qword ptr [rbx+24], -1
    mov qword ptr [rbx+48], 0
.pf_done:
    pop rbx
    ret

# Called after maintenance has finished applying any verified announcement.
# Only flag here: the existing head disconnect path runs next safe boundary.
peers_fresh:
    cmp qword ptr [rip+peers_count], 0
    je .pfr_done
    cmp qword ptr [rip+chain_active], 1
    jne .pfr_done
    sub rsp, 8
    call chain_fresh
    add rsp, 8
    test eax, eax
    jns .pfr_done
    mov qword ptr [rip+eth_failed], 1
.pfr_done:
    ret

.section .rodata
peers_one: .zero 31
    .byte 1
.section .data
peers_current: .quad -1
.section .bss
.align 16
peers_count: .quad 0
peers_cursor: .quad 0
peers_records: .skip PEERS_MAX*64
peers_staging: .skip PEERS_MAX*64
peers_public: .skip 64
peers_checked: .skip 64
.section .note.GNU-stack,"",@progbits
