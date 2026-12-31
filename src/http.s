.intel_syntax noprefix
.section .bss
.balign 8
.global http_req_kind, http_req_keepalive
# http_req_kind:
#   1 = POST JSON-RPC
#   2 = GET /healthz
#   3 = GET /status
#   4 = OPTIONS (CORS preflight)
#   5 = GET WebSocket upgrade candidate (or unsupported GET path -> ws_upgrade)
http_req_kind:      .quad 0
http_req_keepalive: .quad 0

.section .text
.global http_parse
# Bounded HTTP/1.0 & HTTP/1.1 parser supporting persistent keep-alive,
# pipelined requests, GET /healthz, GET /status, OPTIONS preflight, POST JSON-RPC,
# and WebSocket GET upgrade delegation.
#
# rdi=buffer, rsi=bytes ->
#   rax = total required bytes for this request (headers + body), rdx = body offset;
#   rax = 0 if incomplete headers;
#   rax = -1 if malformed / smuggling / unsupported framing.
http_parse:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40
    # [rsp+0]  = method (1=POST, 2=GET, 4=OPTIONS)
    # [rsp+8]  = get_route (2=/healthz, 3=/status, 5=ws/other)
    # [rsp+16] = http_minor (0 or 1)
    # [rsp+24] = flags (bit0=seen_close, bit1=seen_keepalive, bit2=seen_ws_upgrade)
    mov qword ptr [rip+http_req_kind], 0
    mov qword ptr [rip+http_req_keepalive], 0
    mov qword ptr [rsp+24], 0
    mov r12, rdi
    cmp rsi, 4
    jb .http_incomplete
    mov r8, rsi
    cmp r8, 8192
    jbe .http_scan_bound
    mov r8d, 8192
.http_scan_bound:
    lea r8, [rdi+r8-3]
    mov r9, rdi
.http_scan:
    cmp r9, r8
    jae .http_incomplete
    cmp dword ptr [r9], 0x0a0d0a0d
    je .http_header
    inc r9
    jmp .http_scan

.http_header:
    lea r13, [r9+4]
    mov rax, r13
    sub rax, r12
    cmp rax, 8192
    ja .http_bad
    cmp rax, 16
    jb .http_bad

    # Check method: "POST ", "GET ", or "OPTIONS "
    cmp dword ptr [r12], 0x54534f50
    je .http_m_post
    cmp dword ptr [r12], 0x20544547
    je .http_m_get
    lea rax, [r12+10]
    cmp rax, r13
    ja .http_bad
    mov rax, 0x20534e4f4954504f
    cmp [r12], rax
    jne .http_bad
    mov qword ptr [rsp], 4
    mov qword ptr [rsp+8], 4
    lea r14, [r12+8]
    cmp byte ptr [r14], 42
    jne .http_check_slash
    cmp byte ptr [r14+1], 32
    jne .http_bad
    inc r14
    jmp .http_version

.http_m_post:
    cmp byte ptr [r12+4], 32
    jne .http_bad
    mov qword ptr [rsp], 1
    mov qword ptr [rsp+8], 1
    lea r14, [r12+5]
    jmp .http_check_slash

.http_m_get:
    mov qword ptr [rsp], 2
    mov qword ptr [rsp+8], 5
    lea r14, [r12+4]

.http_check_slash:
    cmp r14, r13
    jae .http_bad
    cmp byte ptr [r14], 47
    jne .http_bad
    mov rbp, r14
    xor ecx, ecx
.http_target:
    cmp r14, r13
    jae .http_bad
    mov al, [r14]
    cmp al, 32
    je .http_target_done
    cmp al, 33
    jb .http_bad
    cmp al, 126
    ja .http_bad
    cmp al, 63
    jne .http_target_next
    test rcx, rcx
    jnz .http_target_next
    mov rcx, r14
.http_target_next:
    inc r14
    jmp .http_target

.http_target_done:
    test rcx, rcx
    jnz .http_path_len
    mov rcx, r14
.http_path_len:
    cmp qword ptr [rsp], 2
    jne .http_version
    sub rcx, rbp
    cmp rcx, 8
    je .http_check_healthz
    cmp rcx, 7
    je .http_check_status
    jmp .http_version
.http_check_healthz:
    mov rax, 0x7a68746c6165682f
    cmp [rbp], rax
    jne .http_version
    mov qword ptr [rsp+8], 2
    jmp .http_version
.http_check_status:
    cmp dword ptr [rbp], 0x6174732f
    jne .http_version
    cmp word ptr [rbp+4], 0x7574
    jne .http_version
    cmp byte ptr [rbp+6], 0x73
    jne .http_version
    mov qword ptr [rsp+8], 3

.http_version:
    lea rax, [r14+11]
    cmp rax, r13
    ja .http_bad
    mov rax, 0x2e312f5054544820
    cmp [r14], rax
    jne .http_bad
    movzx eax, byte ptr [r14+8]
    cmp al, 48
    je .http_v0
    cmp al, 49
    jne .http_bad
    mov qword ptr [rsp+16], 1
    jmp .http_version_ok
.http_v0:
    mov qword ptr [rsp+16], 0
.http_version_ok:
    cmp word ptr [r14+9], 0x0a0d
    jne .http_bad
    add r14, 11
    mov rbx, -1

.http_line:
    lea rax, [r14+2]
    cmp rax, r13
    ja .http_bad
    cmp word ptr [r14], 0x0a0d
    je .http_done
    mov r15, r14
.http_name:
    cmp r14, r13
    jae .http_bad
    movzx eax, byte ptr [r14]
    cmp al, 58
    je .http_colon
    cmp al, 45
    je .http_name_next
    cmp al, 95
    je .http_name_next
    cmp al, 46
    je .http_name_next
    cmp al, 48
    jb .http_name_tchar
    cmp al, 57
    jbe .http_name_next
    mov edx, eax
    or dl, 32
    cmp dl, 97
    jb .http_name_tchar
    cmp dl, 122
    jbe .http_name_next
.http_name_tchar:
    # Allow standard RFC 9110 tchars !#$%&'*+^`|~ (never whitespace or CTLs)
    cmp al, 33
    je .http_name_next
    cmp al, 35
    jb .http_bad
    cmp al, 39
    jbe .http_name_next
    cmp al, 42
    je .http_name_next
    cmp al, 43
    je .http_name_next
    cmp al, 94
    je .http_name_next
    cmp al, 96
    je .http_name_next
    cmp al, 124
    je .http_name_next
    cmp al, 126
    jne .http_bad
.http_name_next:
    inc r14
    jmp .http_name

.http_colon:
    cmp r15, r14
    je .http_bad
    mov rbp, r14
    sub rbp, r15
    inc r14

    # Always reject Transfer-Encoding to prevent request smuggling.
    mov rdi, r15
    mov rsi, rbp
    lea rdx, [rip+name_transfer]
    call .http_ci
    test eax, eax
    jnz .http_bad

    # Check Content-Length
    mov rdi, r15
    mov rsi, rbp
    lea rdx, [rip+name_length]
    call .http_ci
    test eax, eax
    jnz .http_parse_length

    # Scan header value bytes to \r\n (validating VCHAR / SP / HTAB)
    mov r8, r14
.http_val_scan:
    cmp r14, r13
    jae .http_bad
    mov al, [r14]
    cmp al, 13
    je .http_val_end
    cmp al, 9
    je .http_val_next
    cmp al, 32
    jb .http_bad
    cmp al, 127
    je .http_bad
.http_val_next:
    inc r14
    jmp .http_val_scan

.http_val_end:
    mov r9, r14
    # Trim OWS on [r8..r9]
.http_trim_l:
    cmp r8, r9
    jae .http_trimmed
    cmp byte ptr [r8], 32
    je .http_trim_l_inc
    cmp byte ptr [r8], 9
    jne .http_trim_r
.http_trim_l_inc:
    inc r8
    jmp .http_trim_l
.http_trim_r:
    cmp r9, r8
    jbe .http_trimmed
    cmp byte ptr [r9-1], 32
    je .http_trim_r_dec
    cmp byte ptr [r9-1], 9
    jne .http_trimmed
.http_trim_r_dec:
    dec r9
    jmp .http_trim_r

.http_trimmed:
    sub r9, r8
    push r8
    push r9

    # Check Connection header
    mov rdi, r15
    mov rsi, rbp
    lea rdx, [rip+name_connection]
    call .http_ci
    test eax, eax
    jnz .http_got_connection

    # Check Upgrade header
    mov rdi, r15
    mov rsi, rbp
    lea rdx, [rip+name_upgrade]
    call .http_ci
    test eax, eax
    jnz .http_got_upgrade

    add rsp, 16
    jmp .http_crlf

.http_got_connection:
    mov rdi, [rsp+8]
    mov rsi, [rsp]
    lea rdx, [rip+tok_close]
    call ws_token_has
    cmp eax, 1
    jne .http_conn_ka
    or qword ptr [rsp+40], 1
.http_conn_ka:
    mov rdi, [rsp+8]
    mov rsi, [rsp]
    lea rdx, [rip+tok_keepalive]
    call ws_token_has
    cmp eax, 1
    jne .http_conn_done
    or qword ptr [rsp+40], 2
.http_conn_done:
    add rsp, 16
    jmp .http_crlf

.http_got_upgrade:
    mov rdi, [rsp+8]
    mov rsi, [rsp]
    lea rdx, [rip+tok_websocket]
    call ws_token_has
    cmp eax, 1
    jne .http_upg_done
    or qword ptr [rsp+40], 4
.http_upg_done:
    add rsp, 16
    jmp .http_crlf

.http_parse_length:
    cmp rbx, -1
    jne .http_bad
.http_length_ws:
    cmp r14, r13
    jae .http_bad
    cmp byte ptr [r14], 32
    je .http_length_ws_next
    cmp byte ptr [r14], 9
    jne .http_length_first
.http_length_ws_next:
    inc r14
    jmp .http_length_ws
.http_length_first:
    xor ebx, ebx
    movzx eax, byte ptr [r14]
    sub eax, 48
    cmp eax, 9
    ja .http_bad
.http_length_digits:
    imul rbx, rbx, 10
    add rbx, rax
    cmp rbx, 131072
    ja .http_bad
    inc r14
    cmp r14, r13
    jae .http_bad
    movzx eax, byte ptr [r14]
    sub eax, 48
    cmp eax, 9
    jbe .http_length_digits
.http_length_tail:
    cmp byte ptr [r14], 32
    je .http_length_tail_next
    cmp byte ptr [r14], 9
    jne .http_crlf
.http_length_tail_next:
    inc r14
    cmp r14, r13
    jae .http_bad
    jmp .http_length_tail

.http_crlf:
    lea rax, [r14+2]
    cmp rax, r13
    ja .http_bad
    cmp word ptr [r14], 0x0a0d
    jne .http_bad
    add r14, 2
    jmp .http_line

.http_done:
    add r14, 2
    cmp r14, r13
    jne .http_bad

    # Determine keep-alive flag
    xor ecx, ecx
    mov rax, [rsp+24]
    test eax, 1
    jnz .http_ka_set
    cmp qword ptr [rsp+16], 1
    je .http_ka_yes
    test eax, 2
    jz .http_ka_set
.http_ka_yes:
    mov ecx, 1
.http_ka_set:
    mov [rip+http_req_keepalive], rcx

    mov rax, [rsp]
    cmp rax, 1
    je .http_finish_post
    cmp rax, 4
    je .http_finish_nobod

    # GET: if Upgrade: websocket or route == 5, delegate to ws_upgrade
    test qword ptr [rsp+24], 4
    jnz .http_finish_ws
    cmp qword ptr [rsp+8], 5
    je .http_finish_ws

.http_finish_nobod:
    # GET /healthz, GET /status, or OPTIONS: allow omitted Content-Length or 0
    cmp rbx, -1
    je .http_nobod_ok
    test rbx, rbx
    jnz .http_bad
.http_nobod_ok:
    mov rax, [rsp+8]
    mov [rip+http_req_kind], rax
    mov rdx, r13
    sub rdx, r12
    mov rax, rdx
    jmp .http_return

.http_finish_ws:
    mov qword ptr [rip+http_req_kind], 5
    mov qword ptr [rip+http_req_keepalive], 0
    mov rdx, r13
    sub rdx, r12
    mov rax, rdx
    jmp .http_return

.http_finish_post:
    cmp rbx, -1
    je .http_bad
    mov qword ptr [rip+http_req_kind], 1
    mov rdx, r13
    sub rdx, r12
    lea rax, [rdx+rbx]
    cmp rax, 139264
    ja .http_bad
    jmp .http_return

.http_incomplete:
    xor eax, eax
    cmp rsi, 8192
    jb .http_return
.http_bad:
    mov rax, -1
.http_return:
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

.http_ci:
    xor ecx, ecx
.http_ci_loop:
    cmp rcx, rsi
    jae .http_ci_end
    mov al, [rdi+rcx]
    or al, 32
    cmp al, [rdx+rcx]
    jne .http_ci_no
    cmp byte ptr [rdx+rcx], 0
    je .http_ci_no
    inc rcx
    jmp .http_ci_loop
.http_ci_end:
    cmp byte ptr [rdx+rcx], 0
    sete al
    movzx eax, al
    ret
.http_ci_no:
    xor eax, eax
    ret

.section .rodata
name_transfer:   .asciz "transfer-encoding"
name_length:     .asciz "content-length"
name_connection: .asciz "connection"
name_upgrade:    .asciz "upgrade"
tok_close:       .asciz "close"
tok_keepalive:   .asciz "keep-alive"
tok_websocket:   .asciz "websocket"
.section .note.GNU-stack,"",@progbits
