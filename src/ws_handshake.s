.intel_syntax noprefix
.section .text
.global ws_handshake,ws_ci_equal,ws_token_has
# RFC6455 server handshake. (bytes,len,out256) ->response length in rax,
# consumed header bytes in rdx;0 incomplete,-1 malformed,-2 unsupported version.
ws_handshake:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,200
    mov r12,rdi
    mov r15,rdx
    cmp rsi,4
    jb .wh_incomplete
    mov r8,rsi
    cmp r8,8192
    jbe .wh_scan_limit
    mov r8d,8192
.wh_scan_limit:
    lea r8,[r12+r8-3]
    mov r9,r12
.wh_scan:
    cmp r9,r8
    jae .wh_incomplete
    cmp dword ptr [r9],0x0a0d0a0d
    je .wh_header
    inc r9
    jmp .wh_scan
.wh_incomplete:
    xor eax,eax
    cmp rsi,8192
    jae .wh_bad
    jmp .wh_done
.wh_header:
    lea r13,[r9+4]
    mov rax,r13
    sub rax,r12
    cmp rax,18
    jb .wh_bad
    cmp dword ptr [r12],0x20544547
    jne .wh_bad
    cmp byte ptr [r12+4],47
    jne .wh_bad
    lea r14,[r12+4]
.wh_target:
    cmp r14,r13
    jae .wh_bad
    mov al,[r14]
    cmp al,32
    je .wh_http_version
    cmp al,33
    jb .wh_bad
    cmp al,126
    ja .wh_bad
    inc r14
    jmp .wh_target
.wh_http_version:
    lea rax,[r14+11]
    cmp rax,r13
    ja .wh_bad
    mov rax,0x2e312f5054544820
    cmp [r14],rax
    jne .wh_bad
    cmp byte ptr [r14+8],49
    jne .wh_bad
    cmp word ptr [r14+9],0x0a0d
    jne .wh_bad
    add r14,11
    xor ebx,ebx
.wh_line:
    lea rax,[r14+2]
    cmp rax,r13
    ja .wh_bad
    cmp word ptr [r14],0x0a0d
    je .wh_finish
    mov [rsp+8],r14
.wh_name:
    cmp r14,r13
    jae .wh_bad
    mov al,[r14]
    cmp al,58
    je .wh_colon
    call .wh_tchar
    test eax,eax
    jz .wh_bad
    inc r14
    jmp .wh_name
.wh_colon:
    mov rax,r14
    sub rax,[rsp+8]
    jz .wh_bad
    mov [rsp+16],rax
    inc r14
    mov rbp,r14
.wh_value:
    lea rax,[r14+2]
    cmp rax,r13
    ja .wh_bad
    mov al,[r14]
    cmp al,13
    je .wh_value_end
    cmp al,9
    je .wh_value_byte
    cmp al,32
    jb .wh_bad
    cmp al,127
    je .wh_bad
.wh_value_byte:
    inc r14
    jmp .wh_value
.wh_value_end:
    cmp byte ptr [r14+1],10
    jne .wh_bad
    mov r8,r14
    add r14,2
.wh_trim_left:
    cmp rbp,r8
    jae .wh_trimmed
    cmp byte ptr [rbp],32
    je .wh_trim_next
    cmp byte ptr [rbp],9
    jne .wh_trim_right
.wh_trim_next:
    inc rbp
    jmp .wh_trim_left
.wh_trim_right:
    cmp r8,rbp
    jbe .wh_trimmed
    cmp byte ptr [r8-1],32
    je .wh_trim_back
    cmp byte ptr [r8-1],9
    jne .wh_trimmed
.wh_trim_back:
    dec r8
    jmp .wh_trim_right
.wh_trimmed:
    sub r8,rbp
    mov [rsp+24],r8
    mov rdi,[rsp+8]
    mov rsi,[rsp+16]
    lea rdx,[rip+.wh_host]
    call ws_ci_equal
    test eax,eax
    jnz .wh_got_host
    mov rdi,[rsp+8]
    mov rsi,[rsp+16]
    lea rdx,[rip+.wh_upgrade]
    call ws_ci_equal
    test eax,eax
    jnz .wh_got_upgrade
    mov rdi,[rsp+8]
    mov rsi,[rsp+16]
    lea rdx,[rip+.wh_connection]
    call ws_ci_equal
    test eax,eax
    jnz .wh_got_connection
    mov rdi,[rsp+8]
    mov rsi,[rsp+16]
    lea rdx,[rip+.wh_key]
    call ws_ci_equal
    test eax,eax
    jnz .wh_got_key
    mov rdi,[rsp+8]
    mov rsi,[rsp+16]
    lea rdx,[rip+.wh_version]
    call ws_ci_equal
    test eax,eax
    jnz .wh_got_version
    mov rdi,[rsp+8]
    mov rsi,[rsp+16]
    lea rdx,[rip+.wh_transfer]
    call ws_ci_equal
    test eax,eax
    jnz .wh_bad
    mov rdi,[rsp+8]
    mov rsi,[rsp+16]
    lea rdx,[rip+.wh_length]
    call ws_ci_equal
    test eax,eax
    jz .wh_line
    test ebx,32
    jnz .wh_bad
    or ebx,32
    mov rcx,[rsp+24]
    test rcx,rcx
    jz .wh_bad
.wh_zero_length:
    cmp byte ptr [rbp],48
    jne .wh_bad
    inc rbp
    dec rcx
    jnz .wh_zero_length
    jmp .wh_line
.wh_got_host:
    test ebx,1
    jnz .wh_bad
    cmp qword ptr [rsp+24],0
    je .wh_bad
    mov rcx,[rsp+24]
    xor edx,edx
.wh_host_byte:
    mov al,[rbp+rdx]
    cmp al,33
    jb .wh_bad
    cmp al,126
    ja .wh_bad
    cmp al,44
    je .wh_bad
    cmp al,47
    je .wh_bad
    inc rdx
    cmp rdx,rcx
    jb .wh_host_byte
    or ebx,1
    jmp .wh_line
.wh_got_upgrade:
    mov rdi,rbp
    mov rsi,[rsp+24]
    lea rdx,[rip+.wh_websocket]
    call ws_token_has
    test eax,eax
    js .wh_bad
    jz .wh_line
    or ebx,2
    jmp .wh_line
.wh_got_connection:
    mov rdi,rbp
    mov rsi,[rsp+24]
    lea rdx,[rip+.wh_upgrade]
    call ws_token_has
    test eax,eax
    js .wh_bad
    jz .wh_line
    or ebx,4
    jmp .wh_line
.wh_got_key:
    test ebx,8
    jnz .wh_bad
    mov rdi,rbp
    mov rsi,[rsp+24]
    call ws_key_valid
    test eax,eax
    jz .wh_bad
    mov [rsp+32],rbp
    or ebx,8
    jmp .wh_line
.wh_got_version:
    test ebx,16
    jnz .wh_bad
    or ebx,16
    mov rcx,[rsp+24]
    test rcx,rcx
    jz .wh_bad
    cmp rcx,3
    ja .wh_bad
    cmp rcx,1
    je .wh_version_digits
    cmp byte ptr [rbp],48
    je .wh_bad
.wh_version_digits:
    xor eax,eax
    xor edx,edx
.wh_version_digit:
    movzx r8d,byte ptr [rbp+rdx]
    sub r8d,48
    cmp r8d,9
    ja .wh_bad
    imul eax,eax,10
    add eax,r8d
    inc rdx
    cmp rdx,rcx
    jb .wh_version_digit
    cmp eax,255
    ja .wh_bad
    cmp qword ptr [rsp+24],2
    jne .wh_other_version
    cmp word ptr [rbp],0x3331
    je .wh_line
.wh_other_version:
    or ebx,128
    jmp .wh_line
.wh_finish:
    add r14,2
    cmp r14,r13
    jne .wh_bad
    mov eax,ebx
    and eax,31
    cmp eax,31
    jne .wh_bad
    test ebx,128
    jnz .wh_version_bad
    lea rdi,[rsp+48]
    mov rsi,[rsp+32]
    mov ecx,24
    rep movsb
    lea rsi,[rip+.wh_guid]
    mov ecx,36
    rep movsb
    lea rdi,[rsp+48]
    mov esi,60
    lea rdx,[rsp+112]
    call ws_sha1
    lea rdi,[rsp+112]
    mov esi,20
    lea rdx,[rsp+144]
    call ws_base64
    mov rdi,r15
    lea rsi,[rip+.wh_reply]
    mov ecx,OFFSET FLAT:.wh_reply_len
    rep movsb
    lea rsi,[rsp+144]
    mov ecx,28
    rep movsb
    mov dword ptr [rdi],0x0a0d0a0d
    lea rax,[rdi+4]
    sub rax,r15
    mov rdx,r13
    sub rdx,r12
    jmp .wh_done
.wh_version_bad:
    mov rax,-2
    jmp .wh_done
.wh_bad:
    mov rax,-1
.wh_done:
    add rsp,200
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# Compare bytes case-insensitively to a lower-case ASCII zero-terminated name.
ws_ci_equal:
    xor ecx,ecx
.wce_loop:
    cmp rcx,rsi
    jae .wce_end
    mov al,[rdi+rcx]
    or al,32
    cmp al,[rdx+rcx]
    jne .wce_no
    cmp byte ptr [rdx+rcx],0
    je .wce_no
    inc rcx
    jmp .wce_loop
.wce_end:
    cmp byte ptr [rdx+rcx],0
    sete al
    movzx eax,al
    ret
.wce_no:
    xor eax,eax
    ret

# Strict comma-separated HTTP token list, OWS allowed. ->hasTarget0/1,-1bad.
ws_token_has:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12,rdi
    lea r13,[rdi+rsi]
    mov r14,rdx
    xor r15d,r15d
.wth_skip:
    cmp r12,r13
    jae .wth_done
    mov al,[r12]
    cmp al,32
    je .wth_skip_byte
    cmp al,9
    je .wth_skip_byte
    cmp al,44
    jne .wth_token_start
.wth_skip_byte:
    inc r12
    jmp .wth_skip
.wth_token_start:
    mov rbx,r12
.wth_token:
    cmp r12,r13
    jae .wth_match
    mov al,[r12]
    call .wh_tchar
    test eax,eax
    jz .wth_match
    inc r12
    jmp .wth_token
.wth_match:
    cmp r12,rbx
    je .wth_bad
    mov rdi,rbx
    mov rsi,r12
    sub rsi,rbx
    mov rdx,r14
    call ws_ci_equal
    or r15d,eax
.wth_tail:
    cmp r12,r13
    jae .wth_done
    mov al,[r12]
    cmp al,44
    je .wth_skip_byte
    cmp al,32
    je .wth_tail_byte
    cmp al,9
    jne .wth_bad
.wth_tail_byte:
    inc r12
    jmp .wth_tail
.wth_bad:
    mov r15,-1
.wth_done:
    mov rax,r15
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# AL is an HTTP tchar; returns bool, preserves all registers except eax/ecx/rdx.
.wh_tchar:
    movzx edx,al
    sub al,48
    cmp al,9
    jbe .wht_yes
    mov eax,edx
    or al,32
    sub al,97
    cmp al,25
    jbe .wht_yes
    lea rcx,[rip+.wh_tchars]
.wht_scan:
    mov al,[rcx]
    test al,al
    jz .wht_no
    cmp al,dl
    je .wht_yes
    inc rcx
    jmp .wht_scan
.wht_yes:
    mov eax,1
    ret
.wht_no:
    xor eax,eax
    ret
.section .rodata
.wh_host:.asciz "host"
.wh_upgrade:.asciz "upgrade"
.wh_connection:.asciz "connection"
.wh_key:.asciz "sec-websocket-key"
.wh_version:.asciz "sec-websocket-version"
.wh_transfer:.asciz "transfer-encoding"
.wh_length:.asciz "content-length"
.wh_websocket:.asciz "websocket"
.wh_tchars:.asciz "!#$%&'*+-.^_`|~"
.wh_guid:.ascii "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
.wh_reply:.ascii "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "
.set .wh_reply_len,.-.wh_reply
.section .note.GNU-stack,"",@progbits
