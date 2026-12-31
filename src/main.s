.intel_syntax noprefix
# Free Polygon main entrypoint, signal management, dual HTTP/WS listeners,
# HTTP/1.1 persistent keep-alive & pipelining, and unified non-blocking event loop.

.equ CLIENTS,       128
.equ LEGACY_CLIENTS, 64
.equ PEER_FDS,      64
.equ MP_POLL_IDX,   129
.equ DV4_POLL_IDX,  130
.equ POOL_POLL_IDX, 131
.equ TOTAL_POLLFDS, 195
# pollfds layout:
#   [0]         listen_fd
#   [1..128]    client HTTP/WS slots 0..127 (legacy positional mode caps at 64)
#   [129]       mempool_listen_fd (-1 if disabled)
#   [130]       discv4_fd         (-1 if disabled)
#   [131..194]  peer_pool slots 0..63

.equ INPUT_SIZE,    139264
.equ OUTPUT_SIZE,   16777216
.equ OUTPUT_BUDGET, 67108864

.section .bss
.align 16
pollfds:         .skip TOTAL_POLLFDS * 8
compact_pollfds: .skip TOTAL_POLLFDS * 8
compact_map:     .skip TOTAL_POLLFDS * 4
.global slots
slots:       .skip CLIENTS * 64
# slot_flags[i] bitmask:
#   bit 0 (1): keepalive response (do NOT close after write completes)
#   bit 1 (2): idle keepalive connection (post-response, 2s idle timeout)
#   bit 2 (4): accepted on dedicated --mempool-listen port
slot_flags:  .skip CLIENTS * 8
inputs:      .skip CLIENTS * INPUT_SIZE
outputs:     .skip CLIENTS * 512
output_maps: .skip CLIENTS * 16
.global output_bytes
output_bytes: .quad 0
now:          .quad 0
line:         .skip 128
sigact_buf:   .skip 32
.global fp_shutdown_requested
fp_shutdown_requested: .quad 0

.section .data
.balign 8
listen_fd:         .quad -1
mempool_listen_fd: .quad -1
address:
    .word 2, 0
    .long 0x0100007f
    .quad 0
mp_address:
    .word 2, 0
    .long 0x0100007f
    .quad 0
address_len: .long 16
one:         .long 1

.section .text
.global _start

.sig_restorer:
    mov eax, 15
    syscall

.sig_handler:
    mov qword ptr [rip+fp_shutdown_requested], 1
    ret

.install_signals:
    # Install SIGINT (2) and SIGTERM (15) handlers with SA_RESTORER (0x04000000)
    lea rdx, [rip+sigact_buf]
    lea rax, [rip+.sig_handler]
    mov [rdx], rax
    mov qword ptr [rdx+8], 0x04000000
    lea rax, [rip+.sig_restorer]
    mov [rdx+16], rax
    mov qword ptr [rdx+24], 0

    mov eax, 13
    mov edi, 2
    mov rsi, rdx
    xor edx, edx
    mov r10d, 8
    syscall

    mov eax, 13
    mov edi, 15
    lea rsi, [rip+sigact_buf]
    xor edx, edx
    mov r10d, 8
    syscall

    # Ignore SIGPIPE (13) -> SIG_IGN = 1
    mov qword ptr [rip+sigact_buf], 1
    mov eax, 13
    mov edi, 13
    lea rsi, [rip+sigact_buf]
    xor edx, edx
    mov r10d, 8
    syscall
    ret

# .bind_tcp_listener(edi=ip_nbo, esi=port_hbo, rdx=sockaddr_out) -> rax=fd or -1
.bind_tcp_listener:
    push r12
    push r13
    sub rsp, 8
    mov r12, rdx
    mov word ptr [r12], 2
    rol si, 8
    mov [r12+2], si
    mov [r12+4], edi
    mov qword ptr [r12+8], 0

    mov eax, 41
    mov edi, 2
    mov esi, 0x80801
    xor edx, edx
    syscall
    test rax, rax
    js .btl_bad
    mov r13, rax

    mov eax, 54
    mov rdi, r13
    mov esi, 1
    mov edx, 2
    lea r10, [rip+one]
    mov r8d, 4
    syscall

    mov eax, 49
    mov rdi, r13
    mov rsi, r12
    mov edx, 16
    syscall
    test rax, rax
    js .btl_close

    mov eax, 50
    mov rdi, r13
    mov esi, CLIENTS
    syscall
    test rax, rax
    js .btl_close

    mov dword ptr [rip+address_len], 16
    mov eax, 51
    mov rdi, r13
    mov rsi, r12
    lea rdx, [rip+address_len]
    syscall
    test rax, rax
    js .btl_close

    mov rax, r13
    jmp .btl_ret
.btl_close:
    mov eax, 3
    mov rdi, r13
    syscall
.btl_bad:
    mov rax, -1
.btl_ret:
    add rsp, 8
    pop r13
    pop r12
    ret

# .format_listen_line(rdi=prefix_ptr, rsi=prefix_len, rdx=sockaddr_ptr, ecx=out_fd)
.format_listen_line:
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 8
    mov r12, rdx
    mov r14d, ecx
    lea r13, [rip+line]
    mov rcx, rsi
    mov rsi, rdi
    mov rdi, r13
    rep movsb
    mov r13, rdi

    # Format IPv4 octets from [r12+4..7]
    xor ebx, ebx
.fll_oct:
    movzx edi, byte ptr [r12+4+rbx]
    mov rsi, r13
    call u64_decimal
    add r13, rax
    inc ebx
    cmp ebx, 4
    jae .fll_colon
    mov byte ptr [r13], 46
    inc r13
    jmp .fll_oct
.fll_colon:
    mov byte ptr [r13], 58
    inc r13
    movzx edi, word ptr [r12+2]
    rol di, 8
    mov rsi, r13
    call u64_decimal
    add r13, rax
    mov byte ptr [r13], 10
    inc r13

    lea rsi, [rip+line]
    mov rdx, r13
    sub rdx, rsi
    mov eax, 1
    mov edi, r14d
    syscall
    add rsp, 8
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

_start:
    cld
    mov rdi, rsp
    call cli_dispatch

    # Validate AES-NI when peer networking is configured/enabled
    cmp qword ptr [rip+fp_cfg_legacy], 1
    jne .chk_aesni
    cmp qword ptr [rip+peers_count], 0
    je .after_aesni
.chk_aesni:
    cmp qword ptr [rip+fp_cfg_no_discovery], 1
    jne .do_cpuid_aes
    cmp qword ptr [rip+peers_count], 0
    jne .do_cpuid_aes
    # Even with --no-discovery, static --peer entries may be present; check AES-NI safely
.do_cpuid_aes:
    mov eax, 1
    cpuid
    test ecx, 0x02000000
    jz .aesni_error
.after_aesni:

    call .install_signals
    call status_init

    # Initialize Carbon 2 mempool engine & Carbon 3 tx-index reader if configured
    call mempool_init
    test rax, rax
    js .init_hook_error

    mov rdi, [rip+fp_cfg_tx_index_dir]
    test rdi, rdi
    jz .bind_listeners
    call txindex_open
    test rax, rax
    js .init_hook_error

.bind_listeners:
    mov edi, [rip+fp_cfg_listen_ip]
    movzx esi, word ptr [rip+fp_cfg_listen_port]
    lea rdx, [rip+address]
    call .bind_tcp_listener
    test rax, rax
    js .socket_error
    mov [rip+listen_fd], rax

    cmp qword ptr [rip+fp_cfg_mempool_listen_enabled], 1
    jne .init_peers
    mov edi, [rip+fp_cfg_mempool_ip]
    movzx esi, word ptr [rip+fp_cfg_mempool_port]
    lea rdx, [rip+mp_address]
    call .bind_tcp_listener
    test rax, rax
    js .socket_error
    mov [rip+mempool_listen_fd], rax

.init_peers:
    cmp qword ptr [rip+fp_cfg_legacy], 1
    jne .init_modern_pool
    cmp qword ptr [rip+peers_count], 0
    je .print_ready
    mov qword ptr [rip+peer_fd], -1
    call peers_start
    jmp .print_ready

.init_modern_pool:
    call pool_init
    test eax, eax
    js .socket_error

.print_ready:
    lea rdi, [rip+ready_prefix]
    mov esi, OFFSET FLAT:ready_prefix_len
    lea rdx, [rip+address]
    mov ecx, 1
    call .format_listen_line

    cmp qword ptr [rip+mempool_listen_fd], 0
    jl .setup_pollfds
    sub rsp, 16
    mov qword ptr [rsp], 0
    mov qword ptr [rsp+8], 25000000
    mov eax, 35
    mov rdi, rsp
    xor esi, esi
    syscall
    add rsp, 16
    lea rdi, [rip+mp_ready_prefix]
    mov esi, OFFSET FLAT:mp_ready_prefix_len
    lea rdx, [rip+mp_address]
    mov ecx, 1
    call .format_listen_line

.setup_pollfds:
    lea rdi, [rip+pollfds]
    mov rax, 0x00000000ffffffff
    mov ecx, TOTAL_POLLFDS
    rep stosq
    mov rax, [rip+listen_fd]
    mov [rip+pollfds], eax
    mov word ptr [rip+pollfds+4], 1
    mov rax, [rip+mempool_listen_fd]
    cmp rax, 0
    jl .event_loop
    mov [rip+pollfds+MP_POLL_IDX*8], eax
    mov word ptr [rip+pollfds+MP_POLL_IDX*8+4], 1

.event_loop:
    cmp qword ptr [rip+fp_shutdown_requested], 0
    jne .graceful_shutdown

    call transport_pause
    cmp qword ptr [rip+pool_enabled], 1
    je .tick_modern
    call chain_tick
    jmp .tick_ws
.tick_modern:
    call io_now
    mov r12, rax
    mov rdi, r12
    call pool_tick
    mov rdi, r12
    call mempool_tick
.tick_ws:
    call ws_on_tick
    call transport_resume

    cmp qword ptr [rip+fp_shutdown_requested], 0
    jne .graceful_shutdown

    mov r8d, LEGACY_CLIENTS + 1
    mov edx, 250
    cmp qword ptr [rip+pool_enabled], 1
    jne .do_poll
    mov rax, [rip+discv4_fd]
    mov [rip+pollfds+DV4_POLL_IDX*8], eax
    mov word ptr [rip+pollfds+DV4_POLL_IDX*8+4], 0
    test rax, rax
    js .fill_pool_fds
    mov word ptr [rip+pollfds+DV4_POLL_IDX*8+4], 1
.fill_pool_fds:
    lea rdi, [rip+pollfds+POOL_POLL_IDX*8]
    call pool_fill_pollfds
    mov r8d, TOTAL_POLLFDS
    mov edx, 50

.do_poll:
    # Compact open fds (fd >= 0) into compact_pollfds so nfds <= open_fds <= RLIMIT_NOFILE!
    lea r9, [rip+pollfds]
    lea r10, [rip+compact_pollfds]
    lea r11, [rip+compact_map]
    xor ecx, ecx
    xor esi, esi
.pack_pollfds:
    mov word ptr [r9+rcx*8+6], 0
    cmp dword ptr [r9+rcx*8], 0
    jl .pack_next
    mov rax, [r9+rcx*8]
    mov [r10+rsi*8], rax
    mov [r11+rsi*4], ecx
    inc esi
.pack_next:
    inc ecx
    cmp ecx, r8d
    jb .pack_pollfds

    mov r12d, esi
    mov eax, 7
    lea rdi, [rip+compact_pollfds]
    syscall
    cmp rax, -4
    je .event_loop
    test rax, rax
    js .socket_error

    # Scatter revents back to canonical pollfds slots
    lea r9, [rip+pollfds]
    lea r10, [rip+compact_pollfds]
    lea r11, [rip+compact_map]
    xor ecx, ecx
.unpack_pollfds:
    cmp ecx, r12d
    jae .unpack_done
    mov edx, [r11+rcx*4]
    movzx eax, word ptr [r10+rcx*8+6]
    mov [r9+rdx*8+6], ax
    inc ecx
    jmp .unpack_pollfds
.unpack_done:

    cmp qword ptr [rip+fp_shutdown_requested], 0
    jne .graceful_shutdown

    # Service non-blocking discv4 UDP & concurrent RLPx peer sockets immediately!
    cmp qword ptr [rip+pool_enabled], 1
    jne .check_accept
    call transport_pause
    call io_now
    mov r12, rax
    test word ptr [rip+pollfds+DV4_POLL_IDX*8+6], 1
    jz .service_pool_fds
    mov rdi, r12
    call discv4_on_readable
.service_pool_fds:
    lea rdi, [rip+pollfds+POOL_POLL_IDX*8]
    mov rsi, r12
    call pool_on_poll
    call ws_on_tick
    call transport_resume

.check_accept:
    call transport_now
    mov [rip+now], rax

    test word ptr [rip+pollfds+6], 1
    jz .check_mp_accept
    mov rdi, [rip+listen_fd]
    xor esi, esi
    call .accept_clients

.check_mp_accept:
    cmp qword ptr [rip+mempool_listen_fd], 0
    jl .scan_clients
    test word ptr [rip+pollfds+MP_POLL_IDX*8+6], 1
    jz .scan_clients
    mov rdi, [rip+mempool_listen_fd]
    mov esi, 4
    call .accept_clients

.scan_clients:
    xor eax, eax
    mov [rip+status_ws_active], rax
    xor ebx, ebx
.client_loop:
    lea r15, [rip+pollfds+8]
    lea r15, [r15+rbx*8]
    cmp dword ptr [r15], -1
    je .client_next
    lea r12, [rip+slots]
    mov eax, ebx
    shl eax, 6
    add r12, rax
    lea r13, [rip+inputs]
    mov eax, ebx
    imul eax, eax, INPUT_SIZE
    add r13, rax
    lea r14, [rip+outputs]
    mov eax, ebx
    shl eax, 9
    add r14, rax
    lea rax, [rip+output_maps]
    mov edx, ebx
    shl edx, 4
    cmp qword ptr [rax+rdx], 0
    je .client_output_selected
    mov r14, [rax+rdx]
.client_output_selected:
    call transport_now
    mov [rip+now], rax
    cmp qword ptr [r12+56], 2
    je .client_ws

    # Idle / slowloris deadline: 2s for post-response idle keep-alive (no buffered bytes), 3s otherwise
    mov ecx, 3
    lea rdx, [rip+slot_flags]
    test qword ptr [rdx+rbx*8], 2
    jz .client_chk_deadline
    cmp qword ptr [r12+8], 0
    jne .client_chk_deadline
    cmp qword ptr [r12+56], 0
    jne .client_chk_deadline
    mov ecx, 2
.client_chk_deadline:
    mov rax, [rip+now]
    sub rax, [r12+48]
    cmp rax, rcx
    jae .client_close

    test word ptr [r15+6], 0x28
    jnz .client_close
    cmp qword ptr [r12+56], 0
    jne .client_send

    # If pipelined bytes are already in r13 without waiting for new socket recv, parse them!
    test word ptr [r15+6], 1
    jnz .client_recv
    cmp qword ptr [r12+8], 0
    je .client_hup
    cmp qword ptr [r12+16], 0
    je .client_parse_http
    jmp .client_hup

.client_recv:
    mov eax, 45
    mov rdi, [r12]
    mov rdx, INPUT_SIZE
    sub rdx, [r12+8]
    jz .client_bad
    mov rsi, r13
    add rsi, [r12+8]
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d
    syscall
    cmp rax, -11
    je .client_next
    cmp rax, -4
    je .client_next
    test rax, rax
    jle .client_close
    add [r12+8], rax

.client_check_pipelined:
    cmp qword ptr [r12+16], 0
    jne .client_body

.client_parse_http:
    mov rdi, r13
    mov rsi, [r12+8]
    call http_parse
    test rax, rax
    js .client_bad
    jz .client_next
    cmp qword ptr [rip+http_req_kind], 5
    je .client_upgrade
    mov [r12+16], rax
    mov [r12+24], rdx
    lea rcx, [rip+slot_flags]
    and qword ptr [rcx+rbx*8], -4
    cmp qword ptr [rip+http_req_keepalive], 1
    jne .client_body
    or qword ptr [rcx+rbx*8], 1

.client_body:
    mov rax, [r12+8]
    cmp rax, [r12+16]
    jb .client_next

    inc qword ptr [rip+status_http_requests]

    # Dispatch by http_req_kind (1=POST, 2=GET /healthz, 3=GET /status, 4=OPTIONS)
    mov rax, [rip+http_req_kind]
    cmp rax, 4
    je .client_options
    cmp rax, 2
    je .client_healthz
    cmp rax, 3
    je .client_status

    # POST JSON-RPC: allocate bounded 16 MiB response arena (trimmed before send)
    cmp qword ptr [rip+output_bytes], OUTPUT_BUDGET - OUTPUT_SIZE
    ja .client_overloaded
    mov eax, 9
    xor edi, edi
    mov esi, OUTPUT_SIZE
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    syscall
    cmp rax, -4095
    jae .client_overloaded
    mov r14, rax
    lea rdx, [rip+output_maps]
    mov ecx, ebx
    shl ecx, 4
    mov [rdx+rcx], rax
    mov qword ptr [rdx+rcx+8], OUTPUT_SIZE
    add qword ptr [rip+output_bytes], OUTPUT_SIZE

    lea rcx, [rip+slot_flags]
    xor eax, eax
    test qword ptr [rcx+rbx*8], 4
    setnz al
    mov [rip+rpc_mempool_port_only], rax

    call transport_pause
    mov edi, 10000
    call io_begin
    mov rdi, r13
    add rdi, [r12+24]
    mov rsi, [r12+16]
    sub rsi, [r12+24]
    lea rdx, [r14+512]
    mov ecx, OUTPUT_SIZE - 512
    mov qword ptr [rip+ws_current_token], 0
    call rpc_process
    mov rbp, rax
    mov qword ptr [rip+rpc_mempool_port_only], 0
    call io_end
    call transport_resume
    test rbp, rbp
    js .client_overloaded
    jmp .client_wrap_json

.client_healthz:
    cmp qword ptr [rip+output_bytes], OUTPUT_BUDGET - 4096
    ja .client_overloaded
    mov eax, 9
    xor edi, edi
    mov esi, 4096
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    syscall
    cmp rax, -4095
    jae .client_overloaded
    mov r14, rax
    lea rdx, [rip+output_maps]
    mov ecx, ebx
    shl ecx, 4
    mov [rdx+rcx], rax
    mov qword ptr [rdx+rcx+8], 4096
    add qword ptr [rip+output_bytes], 4096
    lea rdi, [r14+512]
    mov esi, 4096 - 512
    call status_write_healthz
    mov rbp, rax
    test rbp, rbp
    js .client_overloaded
    jmp .client_wrap_json

.client_status:
    cmp qword ptr [rip+output_bytes], OUTPUT_BUDGET - 16384
    ja .client_overloaded
    mov eax, 9
    xor edi, edi
    mov esi, 16384
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    syscall
    cmp rax, -4095
    jae .client_overloaded
    mov r14, rax
    lea rdx, [rip+output_maps]
    mov ecx, ebx
    shl ecx, 4
    mov [rdx+rcx], rax
    mov qword ptr [rdx+rcx+8], 16384
    add qword ptr [rip+output_bytes], 16384
    lea rdi, [r14+512]
    mov esi, 16384 - 512
    call status_write_json
    mov rbp, rax
    test rbp, rbp
    js .client_overloaded
    jmp .client_wrap_json

.client_options:
    mov rdi, r14
    lea rsi, [rip+http_opt_head]
    mov ecx, OFFSET FLAT:http_opt_head_len
    rep movsb
    cmp qword ptr [rip+fp_cfg_cors], 1
    jne .client_opt_conn
    lea rsi, [rip+http_cors_preflight]
    mov ecx, OFFSET FLAT:http_cors_preflight_len
    rep movsb
.client_opt_conn:
    lea rdx, [rip+slot_flags]
    test qword ptr [rdx+rbx*8], 1
    jz .client_opt_close
    lea rsi, [rip+http_conn_ka]
    mov ecx, OFFSET FLAT:http_conn_ka_len
    jmp .client_opt_finish
.client_opt_close:
    lea rsi, [rip+http_conn_close]
    mov ecx, OFFSET FLAT:http_conn_close_len
.client_opt_finish:
    rep movsb
    sub rdi, r14
    mov [r12+32], rdi
    jmp .client_ready

.client_wrap_json:
    lea rsi, [rip+http_ok]
    mov ecx, OFFSET FLAT:http_ok_len
    test rbp, rbp
    jnz .client_header
    lea rsi, [rip+http_empty]
    mov ecx, OFFSET FLAT:http_empty_len
.client_header:
    mov rdi, r14
    rep movsb
    mov [r12+32], rdi
    mov rsi, rdi
    mov rdi, rbp
    call u64_decimal
    mov rdi, [r12+32]
    add rdi, rax
    lea rsi, [rip+http_ctype_json]
    mov ecx, OFFSET FLAT:http_ctype_json_len
    rep movsb
    cmp qword ptr [rip+fp_cfg_cors], 1
    jne .client_hdr_conn
    lea rsi, [rip+http_cors_allow]
    mov ecx, OFFSET FLAT:http_cors_allow_len
    rep movsb
.client_hdr_conn:
    lea rdx, [rip+slot_flags]
    test qword ptr [rdx+rbx*8], 1
    jz .client_hdr_close
    lea rsi, [rip+http_conn_ka]
    mov ecx, OFFSET FLAT:http_conn_ka_len
    jmp .client_hdr_body
.client_hdr_close:
    lea rsi, [rip+http_conn_close]
    mov ecx, OFFSET FLAT:http_conn_close_len
.client_hdr_body:
    rep movsb
    lea rsi, [r14+512]
    mov rcx, rbp
    rep movsb
    sub rdi, r14
    mov [r12+32], rdi
    jmp .client_ready

.client_upgrade:
    mov rdi, rbx
    call ws_upgrade
    test rax, rax
    js .client_upgrade_err
    jz .client_next
    inc qword ptr [rip+status_ws_active]
    jmp .client_next
.client_upgrade_err:
    cmp rax, -2
    je .client_version
    cmp rax, -3
    je .client_overloaded
    jmp .client_bad

.client_version:
    lea rdx, [rip+slot_flags]
    and qword ptr [rdx+rbx*8], -2
    mov rdi, r14
    lea rsi, [rip+http_version]
    mov ecx, OFFSET FLAT:http_version_len
    rep movsb
    mov qword ptr [r12+32], OFFSET FLAT:http_version_len
    jmp .client_ready

.client_ws:
    inc qword ptr [rip+status_ws_active]
    lea rcx, [rip+slot_flags]
    xor eax, eax
    test qword ptr [rcx+rbx*8], 4
    setnz al
    mov [rip+rpc_mempool_port_only], rax
    mov rdi, rbx
    mov rsi, [rip+now]
    call ws_service
    mov qword ptr [rip+rpc_mempool_port_only], 0
    test rax, rax
    js .client_close
    jmp .client_next

.client_bad:
    lea rdx, [rip+slot_flags]
    and qword ptr [rdx+rbx*8], -2
    mov rdi, r14
    lea rsi, [rip+http_bad]
    mov ecx, OFFSET FLAT:http_bad_len
    rep movsb
    mov qword ptr [r12+32], OFFSET FLAT:http_bad_len
    jmp .client_ready

.client_overloaded:
    lea rdx, [rip+slot_flags]
    and qword ptr [rdx+rbx*8], -2
    mov rdi, r14
    lea rsi, [rip+http_overloaded]
    mov ecx, OFFSET FLAT:http_overloaded_len
    rep movsb
    mov qword ptr [r12+32], OFFSET FLAT:http_overloaded_len

.client_ready:
    # Release untouched excess pages before retaining a slow client's reply.
    lea rbp, [rip+output_maps]
    mov eax, ebx
    shl eax, 4
    add rbp, rax
    cmp qword ptr [rbp], 0
    je .client_mark_ready
    mov rsi, [r12+32]
    add rsi, 4095
    and rsi, -4096
    mov rdi, [rbp]
    add rdi, rsi
    mov rax, [rbp+8]
    sub rax, rsi
    jz .client_mark_ready
    mov [rbp+8], rsi
    mov rsi, rax
    sub [rip+output_bytes], rsi
    mov eax, 11
    syscall

.client_mark_ready:
    call transport_now
    mov [rip+now], rax
    mov [r12+48], rax
    mov qword ptr [r12+56], 1
    mov word ptr [r15+4], 4
    jmp .client_write

.client_send:
    test word ptr [r15+6], 4
    jz .client_hup
.client_write:
    mov eax, 44
    mov rdi, [r12]
    mov rsi, r14
    add rsi, [r12+40]
    mov rdx, [r12+32]
    sub rdx, [r12+40]
    mov r10d, 0x4000
    xor r8d, r8d
    xor r9d, r9d
    syscall
    cmp rax, -11
    je .client_next
    cmp rax, -4
    je .client_next
    test rax, rax
    jle .client_close
    add [r12+40], rax
    mov rax, [r12+40]
    cmp rax, [r12+32]
    jb .client_next

    # Complete HTTP response written! Check if Connection: keep-alive is active.
    lea rdx, [rip+slot_flags]
    test qword ptr [rdx+rbx*8], 1
    jz .client_close

    # Release response output_map for this completed request
    lea rbp, [rip+output_maps]
    mov eax, ebx
    shl eax, 4
    add rbp, rax
    mov rdi, [rbp]
    test rdi, rdi
    jz .client_ka_shift
    mov rsi, [rbp+8]
    sub [rip+output_bytes], rsi
    mov qword ptr [rbp], 0
    mov qword ptr [rbp+8], 0
    mov eax, 11
    syscall

.client_ka_shift:
    # Shift any pipelined next-request bytes down to r13[0..rem]
    lea r14, [rip+outputs]
    mov eax, ebx
    shl eax, 9
    add r14, rax

    mov rcx, [r12+8]
    mov rsi, [r12+16]
    sub rcx, rsi
    jbe .client_ka_empty
    mov [r12+8], rcx
    add rsi, r13
    mov rdi, r13
    rep movsb
    jmp .client_ka_reset
.client_ka_empty:
    mov qword ptr [r12+8], 0

.client_ka_reset:
    mov qword ptr [r12+16], 0
    mov qword ptr [r12+24], 0
    mov qword ptr [r12+32], 0
    mov qword ptr [r12+40], 0
    call transport_now
    mov [rip+now], rax
    mov [r12+48], rax
    mov qword ptr [r12+56], 0
    mov word ptr [r15+4], 1
    mov word ptr [r15+6], 0
    lea rdx, [rip+slot_flags]
    and qword ptr [rdx+rbx*8], 4
    or qword ptr [rdx+rbx*8], 2
    cmp qword ptr [r12+8], 0
    jne .client_parse_http
    jmp .client_next

.client_hup:
    test word ptr [r15+6], 16
    jz .client_next
.client_close:
    mov rdi, rbx
    call ws_drop
    mov eax, 3
    mov edi, [r15]
    syscall
    mov dword ptr [r15], -1
    mov dword ptr [r15+4], 0
    lea rdx, [rip+slot_flags]
    mov qword ptr [rdx+rbx*8], 0
    lea rbp, [rip+output_maps]
    mov eax, ebx
    shl eax, 4
    add rbp, rax
    mov rdi, [rbp]
    test rdi, rdi
    jz .client_next
    mov rsi, [rbp+8]
    sub [rip+output_bytes], rsi
    mov qword ptr [rbp], 0
    mov qword ptr [rbp+8], 0
    mov eax, 11
    syscall
.client_next:
    inc ebx
    cmp ebx, CLIENTS
    jb .client_loop
    jmp .event_loop

# .accept_clients(rdi=listener_fd, rsi=initial_slot_flags)
.accept_clients:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov r13, rdi
    mov r14, rsi
    mov ebp, CLIENTS
.acc_loop:
    mov eax, 288
    mov rdi, r13
    xor esi, esi
    xor edx, edx
    mov r10d, 0x80800
    syscall
    test rax, rax
    js .acc_done
    mov r10, rax
    mov ecx, CLIENTS
    cmp qword ptr [rip+fp_cfg_legacy], 1
    jne .acc_start_find
    mov ecx, LEGACY_CLIENTS
.acc_start_find:
    xor ebx, ebx
    lea r15, [rip+pollfds+8]
.acc_find:
    cmp dword ptr [r15], -1
    je .acc_slot
    inc ebx
    add r15, 8
    cmp ebx, ecx
    jb .acc_find
    mov eax, 3
    mov rdi, r10
    syscall
    jmp .acc_next
.acc_slot:
    mov [r15], r10d
    mov word ptr [r15+4], 1
    mov word ptr [r15+6], 0
    lea rdx, [rip+slot_flags]
    mov [rdx+rbx*8], r14
    lea r12, [rip+slots]
    mov eax, ebx
    shl eax, 6
    add r12, rax
    mov rdi, r12
    xor eax, eax
    mov ecx, 8
    rep stosq
    mov [r12], r10
    mov rax, [rip+now]
    mov [r12+48], rax
    mov rdi, rbx
    mov rsi, r12
    mov rdx, r15
    lea rcx, [rip+inputs]
    imul rax, rbx, INPUT_SIZE
    add rcx, rax
    call ws_slot_init
.acc_next:
    dec ebp
    jnz .acc_loop
.acc_done:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

.graceful_shutdown:
    mov rdi, [rip+listen_fd]
    test rdi, rdi
    js .gs_mp_fd
    mov eax, 3
    syscall
    mov qword ptr [rip+listen_fd], -1
.gs_mp_fd:
    mov rdi, [rip+mempool_listen_fd]
    test rdi, rdi
    js .gs_clients
    mov eax, 3
    syscall
    mov qword ptr [rip+mempool_listen_fd], -1
.gs_clients:
    xor ebx, ebx
.gs_client_loop:
    lea r15, [rip+pollfds+8]
    lea r15, [r15+rbx*8]
    cmp dword ptr [r15], -1
    je .gs_client_next
    mov rdi, rbx
    call ws_drop
    mov eax, 3
    mov edi, [r15]
    syscall
    mov dword ptr [r15], -1
    lea rbp, [rip+output_maps]
    mov eax, ebx
    shl eax, 4
    add rbp, rax
    mov rdi, [rbp]
    test rdi, rdi
    jz .gs_client_next
    mov rsi, [rbp+8]
    mov qword ptr [rbp], 0
    mov qword ptr [rbp+8], 0
    mov eax, 11
    syscall
.gs_client_next:
    inc ebx
    cmp ebx, CLIENTS
    jb .gs_client_loop

    cmp qword ptr [rip+pool_enabled], 1
    je .gs_pool
    mov rdi, [rip+peer_fd]
    test rdi, rdi
    js .gs_hooks
    mov eax, 3
    syscall
    mov qword ptr [rip+peer_fd], -1
    jmp .gs_hooks
.gs_pool:
    call pool_shutdown
.gs_hooks:
    call mempool_shutdown
    call txindex_close
    xor edi, edi
    jmp .exit

.aesni_error:
    mov eax, 1
    mov edi, 2
    lea rsi, [rip+err_aesni]
    mov edx, OFFSET FLAT:err_aesni_len
    syscall
    mov edi, 2
    jmp .exit

.init_hook_error:
    mov eax, 1
    mov edi, 2
    lea rsi, [rip+err_init]
    mov edx, OFFSET FLAT:err_init_len
    syscall
    mov edi, 1
    jmp .exit

.socket_error:
    mov eax, 1
    mov edi, 2
    lea rsi, [rip+socket_error]
    mov edx, OFFSET FLAT:socket_error_len
    syscall
    mov edi, 1
.exit:
    mov eax, 60
    syscall

.section .rodata
ready_prefix:    .ascii "LISTEN "
.set ready_prefix_len, . - ready_prefix
mp_ready_prefix: .ascii "MEMPOOL_LISTEN "
.set mp_ready_prefix_len, . - mp_ready_prefix

err_aesni: .ascii "AES-NI CPU instruction support is required for RLPx peer encryption.\n"
.set err_aesni_len, . - err_aesni
err_init:  .ascii "Failed to initialize mempool rules or tx-index directory.\n"
.set err_init_len, . - err_init
socket_error: .ascii "Socket setup or poll failed; no service was replaced.\n"
.set socket_error_len, . - socket_error

http_ok: .ascii "HTTP/1.1 200 OK\r\nContent-Length: "
.set http_ok_len, . - http_ok
http_empty: .ascii "HTTP/1.1 204 No Content\r\nContent-Length: "
.set http_empty_len, . - http_empty
http_ctype_json: .ascii "\r\nContent-Type: application/json\r\n"
.set http_ctype_json_len, . - http_ctype_json
http_cors_allow: .ascii "Access-Control-Allow-Origin: *\r\n"
.set http_cors_allow_len, . - http_cors_allow
http_opt_head: .ascii "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n"
.set http_opt_head_len, . - http_opt_head
http_cors_preflight:
    .ascii "Access-Control-Allow-Origin: *\r\n"
    .ascii "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
    .ascii "Access-Control-Allow-Headers: Content-Type, Authorization\r\n"
    .ascii "Access-Control-Max-Age: 86400\r\n"
.set http_cors_preflight_len, . - http_cors_preflight
http_conn_ka:    .ascii "Connection: keep-alive\r\n\r\n"
.set http_conn_ka_len, . - http_conn_ka
http_conn_close: .ascii "Connection: close\r\n\r\n"
.set http_conn_close_len, . - http_conn_close

http_bad: .ascii "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
.set http_bad_len, . - http_bad
http_overloaded: .ascii "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
.set http_overloaded_len, . - http_overloaded
http_version: .ascii "HTTP/1.1 426 Upgrade Required\r\nSec-WebSocket-Version: 13\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
.set http_version_len, . - http_version

.section .note.GNU-stack,"",@progbits
