.intel_syntax noprefix
.section .text
.global http_parse
# Bounded HTTP/1.0 or 1.1 POST, Content-Length only, one request/connection.
# rdi=buffer,rsi=bytes -> rax=total required, rdx=body offset;
# rax=0 incomplete headers, -1 malformed/unsupported framing.
http_parse:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    cmp rsi, 4
    jb .http_incomplete
    lea r8, [rdi+rsi-3]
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
    cmp rax, 18
    jb .http_bad
    cmp dword ptr [r12], 0x54534f50
    jne .http_bad
    cmp byte ptr [r12+4], 32
    jne .http_bad
    cmp byte ptr [r12+5], 47
    jne .http_bad
    lea r14, [r12+5]
.http_target:
    cmp r14, r13
    jae .http_bad
    mov al, [r14]
    cmp al, 32
    je .http_version
    cmp al, 33
    jb .http_bad
    cmp al, 126
    ja .http_bad
    inc r14
    jmp .http_target
.http_version:
    lea rax, [r14+11]
    cmp rax, r13
    ja .http_bad
    mov rax, 0x2e312f5054544820
    cmp [r14], rax
    jne .http_bad
    mov al, [r14+8]
    cmp al, 48
    je .http_version_ok
    cmp al, 49
    jne .http_bad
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
    cmp al, 48
    jb .http_bad
    cmp al, 57
    jbe .http_name_next
    or al, 32
    cmp al, 97
    jb .http_bad
    cmp al, 122
    ja .http_bad
.http_name_next:
    inc r14
    jmp .http_name
.http_colon:
    cmp r15, r14
    je .http_bad
    mov rdi, r15
    mov rsi, r14
    sub rsi, r15
    lea rdx, [rip+name_transfer]
    call .http_ci
    test eax, eax
    jnz .http_bad
    mov rdi, r15
    mov rsi, r14
    sub rsi, r15
    lea rdx, [rip+name_length]
    call .http_ci
    inc r14
    test eax, eax
    jz .http_ignore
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
.http_ignore:
    cmp r14, r13
    jae .http_bad
    mov al, [r14]
    cmp al, 13
    je .http_crlf
    cmp al, 9
    je .http_ignore_next
    cmp al, 32
    jb .http_bad
    cmp al, 127
    je .http_bad
.http_ignore_next:
    inc r14
    jmp .http_ignore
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
    cmp rbx, -1
    je .http_bad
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
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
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
name_transfer: .asciz "transfer-encoding"
name_length: .asciz "content-length"
.section .note.GNU-stack,"",@progbits
