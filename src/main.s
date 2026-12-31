.intel_syntax noprefix
.equ CLIENTS, 64
.equ INPUT_SIZE, 139264
.equ OUTPUT_SIZE, 16777216
.equ OUTPUT_BUDGET, 67108864
.section .bss
.align 16
pollfds: .skip (CLIENTS+1)*8
slots: .skip CLIENTS*64
inputs: .skip CLIENTS*INPUT_SIZE
# Only a short HTTP error buffer is permanently reserved per client. Completed
# requests own a bounded mapping, trimmed to the actual response before send.
outputs: .skip CLIENTS*256
output_maps: .skip CLIENTS*16
.global output_bytes
output_bytes: .quad 0
now: .skip 16
listen_fd: .quad 0
line: .skip 80
cli_input: .skip 8192
cli_digest: .skip 32
cli_hex: .skip 65
.section .data
address:
    .word 2, 0
    .long 0x0100007f
    .quad 0
address_len: .long 16
one: .long 1
.section .text
.global _start
_start:
    cld
    cmp qword ptr [rsp], 5
    jne .main_cli
    mov rdi, rsp
    jmp peer_main
.main_cli:
    cmp qword ptr [rsp], 3
    je .main_cli_three
    mov rax, [rsp]
    sub rax, 3
    jbe .usage
    xor edx, edx
    mov ecx, 3
    div rcx
    test rdx, rdx
    jnz .usage
    cmp rax, 16
    ja .usage
    mov rsi, [rsp+16]
    jmp .main_serve
.main_cli_three:
    mov rsi, [rsp+16]
    cmp dword ptr [rsi], 0x68736168
    jne .main_serve
    cmp byte ptr [rsi+4], 0
    jne .usage
    mov rdi, [rsp+24]
    xor esi, esi
.cli_len:
    cmp byte ptr [rdi+rsi], 0
    je .cli_hash
    inc esi
    cmp esi, 16384
    jbe .cli_len
    jmp .usage
.cli_hash:
    lea rdx, [rip+cli_input]
    call hex_decode
    test rax, rax
    js .usage
    mov rsi, rax
    lea rdi, [rip+cli_input]
    lea rdx, [rip+cli_digest]
    call keccak256
    lea rdi, [rip+cli_digest]
    mov esi, 32
    lea rdx, [rip+cli_hex]
    call hex_encode
    mov byte ptr [rip+cli_hex+64], 10
    mov eax, 1
    mov edi, 1
    lea rsi, [rip+cli_hex]
    mov edx, 65
    syscall
    xor edi, edi
    jmp .exit
.main_serve:
    cmp dword ptr [rsi], 0x76726573
    jne .usage
    cmp word ptr [rsi+4], 101
    jne .usage
.main_serve_port:
    mov rsi, [rsp+24]
    xor eax, eax
    xor ecx, ecx
    cmp byte ptr [rsi], 0
    je .usage
.port:
    movzx edx, byte ptr [rsi]
    test dl, dl
    jz .port_done
    sub edx, 48
    cmp edx, 9
    ja .usage
    inc ecx
    cmp ecx, 5
    ja .usage
    imul eax, eax, 10
    add eax, edx
    cmp eax, 65535
    ja .usage
    inc rsi
    jmp .port
.port_done:
    rol ax, 8
    mov [rip+address+2], ax
    cmp qword ptr [rsp], 3
    je .main_listen
    mov rax, [rsp]
    sub rax, 3
    xor edx, edx
    mov ecx, 3
    div rcx
    mov rdi, rax
    lea rsi, [rsp+32]
    call peers_configure
    test eax, eax
    js .usage
    # peer_fd was historically zero-initialized until peer_connect. The pool
    # checks that no descriptor is owned before selecting its first attempt.
    mov qword ptr [rip+peer_fd], -1
    call peers_start
    # All supplied arguments were validated before networking. An unavailable
    # pool leaves local RPC methods usable; maintenance rotates eligible peers.
.main_listen:
    mov eax, 41
    mov edi, 2
    mov esi, 0x80801
    xor edx, edx
    syscall
    test rax, rax
    js .socket_error
    mov [rip+listen_fd], rax
    mov rdi, rax
    mov eax, 54
    mov esi, 1
    mov edx, 2
    lea r10, [rip+one]
    mov r8d, 4
    syscall
    mov eax, 49
    mov rdi, [rip+listen_fd]
    lea rsi, [rip+address]
    mov edx, 16
    syscall
    test rax, rax
    js .socket_error
    mov eax, 50
    mov rdi, [rip+listen_fd]
    mov esi, CLIENTS
    syscall
    test rax, rax
    js .socket_error
    mov eax, 51
    mov rdi, [rip+listen_fd]
    lea rsi, [rip+address]
    lea rdx, [rip+address_len]
    syscall
    test rax, rax
    js .socket_error
    lea rdi, [rip+line]
    lea rsi, [rip+ready_text]
    mov ecx, OFFSET FLAT:ready_len
    rep movsb
    lea rsi, [rip+line+ready_len]
    movzx edi, word ptr [rip+address+2]
    rol di, 8
    call u64_decimal
    lea rdx, [rax+ready_len]
    lea rsi, [rip+line]
    mov byte ptr [rsi+rdx], 10
    inc rdx
    mov eax, 1
    mov edi, 1
    syscall
    lea rdi, [rip+pollfds]
    mov rax, 0x00000000ffffffff
    mov ecx, CLIENTS+1
    rep stosq
    mov rax, [rip+listen_fd]
    mov [rip+pollfds], eax
    mov word ptr [rip+pollfds+4], 1
.event_loop:
    call transport_pause
    call chain_tick
    call ws_on_tick
    call transport_resume
    mov eax, 7
    lea rdi, [rip+pollfds]
    mov esi, CLIENTS+1
    mov edx, 250
    syscall
    cmp rax, -4
    je .event_loop
    test rax, rax
    js .socket_error
    call transport_now
    mov [rip+now], rax
    test word ptr [rip+pollfds+6], 1
    jz .scan_clients
    mov ebp, CLIENTS
.accept_loop:
    mov eax, 288
    mov rdi, [rip+listen_fd]
    xor esi, esi
    xor edx, edx
    mov r10d, 0x80800
    syscall
    test rax, rax
    js .scan_clients
    mov r10, rax
    xor ebx, ebx
    lea r15, [rip+pollfds+8]
.find_slot:
    cmp dword ptr [r15], -1
    je .accept_slot
    inc ebx
    add r15, 8
    cmp ebx, CLIENTS
    jb .find_slot
    mov eax, 3
    mov rdi, r10
    syscall
    jmp .accept_next
.accept_slot:
    mov [r15], r10d
    mov word ptr [r15+4], 1
    mov word ptr [r15+6], 0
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
.accept_next:
    dec ebp
    jnz .accept_loop
.scan_clients:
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
    shl eax, 8
    add r14, rax
    lea rax, [rip+output_maps]
    mov edx, ebx
    shl edx, 4
    cmp qword ptr [rax+rdx], 0
    je .client_output_selected
    mov r14, [rax+rdx]
.client_output_selected:
    # A previous client may have run synchronous RPC work or queued a WS
    # event. Sample the service clock for this client, not an old poll time.
    call transport_now
    mov [rip+now], rax
    cmp qword ptr [r12+56], 2
    je .client_ws
    mov rax, [rip+now]
    sub rax, [r12+48]
    cmp rax, 3
    jae .client_close
    test word ptr [r15+6], 0x28
    jnz .client_close
    cmp qword ptr [r12+56], 0
    jne .client_send
    test word ptr [r15+6], 1
    jz .client_hup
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
    cmp qword ptr [r12+16], 0
    jne .client_body
    cmp qword ptr [r12+8], 4
    jb .client_parse_http
    cmp dword ptr [r13], 0x20544547
    je .client_upgrade
.client_parse_http:
    mov rdi, r13
    mov rsi, [r12+8]
    call http_parse
    test rax, rax
    js .client_bad
    jz .client_next
    mov [r12+16], rax
    mov [r12+24], rdx
.client_body:
    mov rax, [r12+8]
    cmp rax, [r12+16]
    jb .client_next
    ja .client_bad
    # Reserve capacity before executing JSON-RPC. Never replay a request in
    # order to grow a buffer: notifications and future writes have effects.
    cmp qword ptr [rip+output_bytes], OUTPUT_BUDGET-OUTPUT_SIZE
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
    call transport_pause
    mov edi, 10000
    call io_begin
    mov rdi, r13
    add rdi, [r12+24]
    mov rsi, [r12+8]
    sub rsi, [r12+24]
    lea rdx, [r14+256]
    mov ecx, OUTPUT_SIZE-256
    mov qword ptr [rip+ws_current_token], 0
    call rpc_process
    mov rbp, rax
    call io_end
    call transport_resume
    test rbp, rbp
    js .client_overloaded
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
    lea rsi, [rip+http_tail]
    mov ecx, OFFSET FLAT:http_tail_len
    rep movsb
    lea rsi, [r14+256]
    mov rcx, rbp
    rep movsb
    sub rdi, r14
    mov [r12+32], rdi
    jmp .client_ready
.client_upgrade:
    mov rdi, rbx
    call ws_upgrade
    test rax, rax
    jns .client_next
    cmp rax, -2
    je .client_version
    cmp rax, -3
    je .client_overloaded
    jmp .client_bad
.client_version:
    mov rdi, r14
    lea rsi, [rip+http_version]
    mov ecx, OFFSET FLAT:http_version_len
    rep movsb
    mov qword ptr [r12+32], OFFSET FLAT:http_version_len
    jmp .client_ready
.client_ws:
    mov rdi, rbx
    mov rsi, [rip+now]
    call ws_service
    test rax, rax
    js .client_close
    jmp .client_next
.client_bad:
    mov rdi, r14
    lea rsi, [rip+http_bad]
    mov ecx, OFFSET FLAT:http_bad_len
    rep movsb
    mov qword ptr [r12+32], OFFSET FLAT:http_bad_len
    jmp .client_ready
.client_overloaded:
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
    # Reading and writing each have their own bounded idle interval.
    call transport_now
    mov [rip+now], rax
    mov [r12+48], rax
    mov qword ptr [r12+56], 1
    mov word ptr [r15+4], 4
    # Try immediately; the socket may already be writable.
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
    je .client_close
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
.usage:
    mov eax, 1
    mov edi, 2
    lea rsi, [rip+usage]
    mov edx, OFFSET FLAT:usage_len
    syscall
    mov edi, 2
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
ready_text: .ascii "LISTEN 127.0.0.1:"
.set ready_len, .-ready_text
usage: .ascii "Usage: polygon-asm serve PORT [PEER_IPV4 PEER_PORT PUBLIC_NODE_ID ... (max 16)] | hash HEX | probe|head PEER_IPV4 PEER_PORT PUBLIC_NODE_ID\n"
.set usage_len, .-usage
socket_error: .ascii "Socket setup or poll failed; no service was replaced.\n"
.set socket_error_len, .-socket_error
http_ok: .ascii "HTTP/1.1 200 OK\r\nContent-Length: "
.set http_ok_len, .-http_ok
http_empty: .ascii "HTTP/1.1 204 No Content\r\nContent-Length: "
.set http_empty_len, .-http_empty
http_tail: .ascii "\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n"
.set http_tail_len, .-http_tail
http_bad: .ascii "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
.set http_bad_len, .-http_bad
http_overloaded: .ascii "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
.set http_overloaded_len, .-http_overloaded
http_version: .ascii "HTTP/1.1 426 Upgrade Required\r\nSec-WebSocket-Version: 13\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
.set http_version_len, .-http_version
.section .note.GNU-stack,"",@progbits
