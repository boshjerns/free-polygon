.intel_syntax noprefix
# Operational /healthz and /status JSON formatters in pure x86-64 assembly.
# Zero secrets, zero client IPs, real kernel-measured RSS via /proc/self/statm.

.section .bss
.balign 8
.global status_start_sec, status_http_requests, status_rpc_requests, status_ws_active
status_start_sec:     .quad 0
status_http_requests: .quad 0
status_rpc_requests:  .quad 0
status_ws_active:     .quad 0
statm_buf:            .skip 128

.section .text
.global status_init, status_write_healthz, status_write_json

# status_init() -> records wall-clock startup timestamp.
status_init:
    sub rsp, 24
    mov eax, 228
    xor edi, edi
    mov rsi, rsp
    syscall
    test eax, eax
    js .si_done
    mov rax, [rsp]
    mov [rip+status_start_sec], rax
.si_done:
    add rsp, 24
    ret

# .read_rss_bytes() -> rax = current physical RSS bytes from /proc/self/statm.
.read_rss_bytes:
    push rbx
    mov eax, 257
    mov edi, -100
    lea rsi, [rip+proc_statm_path]
    xor edx, edx
    xor r10d, r10d
    syscall
    test rax, rax
    js .rss_zero
    mov ebx, eax
    xor eax, eax
    mov edi, ebx
    lea rsi, [rip+statm_buf]
    mov edx, 120
    syscall
    push rax
    mov eax, 3
    mov edi, ebx
    syscall
    pop rcx
    cmp rcx, 3
    jl .rss_zero
    lea rsi, [rip+statm_buf]
    lea rdx, [rsi+rcx]
.rss_skip_first:
    cmp rsi, rdx
    jae .rss_zero
    movzx eax, byte ptr [rsi]
    inc rsi
    cmp al, 32
    jne .rss_skip_first
    xor eax, eax
.rss_parse_res:
    cmp rsi, rdx
    jae .rss_scale
    movzx ecx, byte ptr [rsi]
    sub ecx, 48
    cmp ecx, 9
    ja .rss_scale
    imul rax, rax, 10
    add rax, rcx
    inc rsi
    jmp .rss_parse_res
.rss_scale:
    shl rax, 12
    pop rbx
    ret
.rss_zero:
    xor eax, eax
    pop rbx
    ret

# .mode_str() -> rsi = ptr, ecx = len
.mode_str:
    mov rax, [rip+fp_cfg_mode]
    cmp rax, 1
    je .ms_rpc
    cmp rax, 2
    je .ms_mempool
    lea rsi, [rip+str_mode_all]
    mov ecx, 3
    ret
.ms_rpc:
    lea rsi, [rip+str_mode_rpc]
    mov ecx, 3
    ret
.ms_mempool:
    lea rsi, [rip+str_mode_mempool]
    mov ecx, 7
    ret

# Helper: append rsi[0..rcx] to r12 (bounded by r13). Clobbers rax, rcx, rsi, rdi.
.st_append:
    lea rax, [r12+rcx]
    cmp rax, r13
    ja .st_ovf
    mov rdi, r12
    rep movsb
    mov r12, rdi
    ret
.st_ovf:
    mov r12, r13
    ret

# Helper: append NUL-terminated ASCII at rsi to r12.
.st_cstr:
    xor ecx, ecx
.st_cstr_len:
    cmp byte ptr [rsi+rcx], 0
    je .st_append
    inc ecx
    jmp .st_cstr_len

# Helper: append decimal u64 in rdi to r12.
.st_u64:
    lea rax, [r12+24]
    cmp rax, r13
    ja .st_ovf
    mov rsi, r12
    call u64_decimal
    add r12, rax
    ret

# Helper: append JSON boolean (edi != 0 ? "true" : "false")
.st_bool:
    test edi, edi
    jz .st_false
    lea rsi, [rip+str_true]
    mov ecx, 4
    jmp .st_append
.st_false:
    lea rsi, [rip+str_false]
    mov ecx, 5
    jmp .st_append

# status_write_healthz(rdi=buf, rsi=cap) -> rax=bytes_written (or -1)
status_write_healthz:
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r14, rdi
    lea r13, [rdi+rsi]

    lea rsi, [rip+hz_p1]
    call .st_cstr
    call .mode_str
    call .st_append
    lea rsi, [rip+hz_p2]
    call .st_cstr
    call pool_active_count
    mov rdi, rax
    call .st_u64
    lea rsi, [rip+hz_p3]
    call .st_cstr
    call pool_snap_count
    mov rdi, rax
    call .st_u64
    lea rsi, [rip+hz_p4]
    call .st_cstr
    xor edi, edi
    cmp qword ptr [rip+chain_active], 1
    jne .hz_head
    mov rdi, [rip+eth_head_number]
.hz_head:
    call .st_u64
    lea rsi, [rip+hz_p5]
    call .st_cstr
    call txindex_is_open
    mov edi, eax
    call .st_bool
    lea rsi, [rip+str_close_brace]
    mov ecx, 1
    call .st_append

    cmp r12, r13
    jae .hz_fail
    mov rax, r12
    sub rax, r14
    jmp .hz_ret
.hz_fail:
    mov rax, -1
.hz_ret:
    pop r14
    pop r13
    pop r12
    ret

# status_write_json(rdi=buf, rsi=cap) -> rax=bytes_written (or -1)
status_write_json:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 24
    mov r12, rdi
    mov r14, rdi
    lea r13, [rdi+rsi]

    # Current wall clock seconds in r15
    xor r15d, r15d
    mov eax, 228
    xor edi, edi
    mov rsi, rsp
    syscall
    test eax, eax
    js .st_wall_done
    mov r15, [rsp]
.st_wall_done:

    lea rsi, [rip+st_p1]
    call .st_cstr
    call .mode_str
    call .st_append

    lea rsi, [rip+st_p2]
    call .st_cstr
    xor edi, edi
    mov rax, [rip+status_start_sec]
    test rax, rax
    jz .st_up
    cmp r15, rax
    jb .st_up
    mov rdi, r15
    sub rdi, rax
.st_up:
    call .st_u64

    # Peers object
    lea rsi, [rip+st_peers_active]
    call .st_cstr
    call pool_active_count
    mov rdi, rax
    call .st_u64

    lea rsi, [rip+st_peers_max]
    call .st_cstr
    mov rdi, [rip+fp_cfg_max_peers]
    call .st_u64

    lea rsi, [rip+st_peers_eth68]
    call .st_cstr
    call pool_eth68_count
    mov rdi, rax
    call .st_u64

    lea rsi, [rip+st_peers_eth69]
    call .st_cstr
    call pool_eth69_count
    mov rdi, rax
    call .st_u64

    lea rsi, [rip+st_peers_snap]
    call .st_cstr
    call pool_snap_count
    mov rdi, rax
    call .st_u64

    lea rsi, [rip+st_peers_receipt]
    call .st_cstr
    call pool_receipt_count
    mov rdi, rax
    call .st_u64

    lea rsi, [rip+st_peers_connecting]
    call .st_cstr
    call pool_connecting_count
    mov rdi, rax
    call .st_u64

    lea rsi, [rip+st_peers_discovered]
    call .st_cstr
    call discv4_candidate_count
    mov rdi, rax
    call .st_u64

    # Chain object
    lea rsi, [rip+st_chain_synced]
    call .st_cstr
    xor edi, edi
    cmp qword ptr [rip+chain_active], 1
    sete dil
    call .st_bool

    lea rsi, [rip+st_chain_head]
    call .st_cstr
    xor edi, edi
    cmp qword ptr [rip+chain_active], 1
    jne .st_ch_num
    mov rdi, [rip+eth_head_number]
.st_ch_num:
    call .st_u64

    lea rsi, [rip+st_chain_hash]
    call .st_cstr
    cmp qword ptr [rip+chain_active], 1
    jne .st_ch_no_hash
    lea rax, [r12+68]
    cmp rax, r13
    ja .st_fail
    mov byte ptr [r12], 34
    mov word ptr [r12+1], 0x7830
    lea rdx, [r12+3]
    lea rdi, [rip+eth_head_hash]
    mov esi, 32
    call hex_encode
    mov byte ptr [r12+67], 34
    add r12, 68
    jmp .st_ch_ts
.st_ch_no_hash:
    lea rsi, [rip+str_null]
    mov ecx, 4
    call .st_append

.st_ch_ts:
    lea rsi, [rip+st_chain_ts]
    call .st_cstr
    xor edi, edi
    cmp qword ptr [rip+chain_active], 1
    jne .st_ch_ts_emit
    mov rdi, [rip+chain_timestamp]
.st_ch_ts_emit:
    call .st_u64

    lea rsi, [rip+st_chain_age]
    call .st_cstr
    xor edi, edi
    cmp qword ptr [rip+chain_active], 1
    jne .st_ch_age_emit
    mov rax, [rip+chain_timestamp]
    test rax, rax
    jz .st_ch_age_emit
    cmp r15, rax
    jb .st_ch_age_emit
    mov rdi, r15
    sub rdi, rax
.st_ch_age_emit:
    call .st_u64

    # Requests & memory
    lea rsi, [rip+st_req_http]
    call .st_cstr
    mov rdi, [rip+status_http_requests]
    call .st_u64

    lea rsi, [rip+st_req_rpc]
    call .st_cstr
    mov rdi, [rip+status_rpc_requests]
    call .st_u64

    lea rsi, [rip+st_req_ws]
    call .st_cstr
    mov rdi, [rip+status_ws_active]
    call .st_u64

    lea rsi, [rip+st_mem_rss]
    call .st_cstr
    call .read_rss_bytes
    mov rdi, rax
    call .st_u64

    lea rsi, [rip+st_mem_out]
    call .st_cstr
    mov rdi, [rip+output_bytes]
    call .st_u64

    # Sub-module fragments: mempool_status_json & txindex_status_json
    lea rsi, [rip+st_mempool_key]
    call .st_cstr
    mov rsi, r13
    sub rsi, r12
    cmp rsi, 64
    jb .st_fail
    sub rsi, 32
    mov rdi, r12
    call mempool_status_json
    test rax, rax
    jle .st_mp_fallback
    add r12, rax
    jmp .st_txidx
.st_mp_fallback:
    lea rsi, [rip+str_mp_disabled]
    call .st_cstr

.st_txidx:
    lea rsi, [rip+st_txindex_key]
    call .st_cstr
    mov rsi, r13
    sub rsi, r12
    cmp rsi, 32
    jb .st_fail
    sub rsi, 8
    mov rdi, r12
    call txindex_status_json
    test rax, rax
    jle .st_tx_fallback
    add r12, rax
    jmp .st_close
.st_tx_fallback:
    lea rsi, [rip+str_tx_unloaded]
    call .st_cstr

.st_close:
    lea rsi, [rip+str_close_brace]
    mov ecx, 1
    call .st_append

    cmp r12, r13
    jae .st_fail
    mov rax, r12
    sub rax, r14
    jmp .st_ret
.st_fail:
    mov rax, -1
.st_ret:
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

.section .rodata
proc_statm_path:    .asciz "/proc/self/statm"
str_mode_all:       .ascii "all"
str_mode_rpc:       .ascii "rpc"
str_mode_mempool:   .ascii "mempool"
str_true:           .ascii "true"
str_false:          .ascii "false"
str_null:           .ascii "null"
str_close_brace:    .ascii "}"
str_mp_disabled:    .asciz "{\"enabled\":false}"
str_tx_unloaded:    .asciz "{\"loaded\":false}"

hz_p1: .asciz "{\"ok\":true,\"mode\":\""
hz_p2: .asciz "\",\"chain_id\":\"0x89\",\"peers\":"
hz_p3: .asciz ",\"snap_peers\":"
hz_p4: .asciz ",\"head_block\":"
hz_p5: .asciz ",\"tx_index_loaded\":"

st_p1:               .asciz "{\"ok\":true,\"version\":\"1.0.0\",\"mode\":\""
st_p2:               .asciz "\",\"chain_id\":\"0x89\",\"network_id\":137,\"uptime_sec\":"
st_peers_active:     .asciz ",\"peers\":{\"active\":"
st_peers_max:        .asciz ",\"max\":"
st_peers_eth68:      .asciz ",\"eth68\":"
st_peers_eth69:      .asciz ",\"eth69\":"
st_peers_snap:       .asciz ",\"snap\":"
st_peers_receipt:    .asciz ",\"receipt\":"
st_peers_connecting: .asciz ",\"connecting\":"
st_peers_discovered: .asciz ",\"discovered\":"
st_chain_synced:     .asciz "},\"chain\":{\"synced\":"
st_chain_head:       .asciz ",\"head_block\":"
st_chain_hash:       .asciz ",\"head_hash\":"
st_chain_ts:         .asciz ",\"head_timestamp\":"
st_chain_age:        .asciz ",\"head_age_sec\":"
st_req_http:         .asciz "},\"requests\":{\"http_total\":"
st_req_rpc:          .asciz ",\"rpc_total\":"
st_req_ws:           .asciz ",\"ws_active\":"
st_mem_rss:          .asciz "},\"memory\":{\"rss_bytes\":"
st_mem_out:          .asciz ",\"output_mapped_bytes\":"
st_mempool_key:      .asciz "},\"mempool\":"
st_txindex_key:      .asciz ",\"tx_index\":"

.section .note.GNU-stack,"",@progbits
