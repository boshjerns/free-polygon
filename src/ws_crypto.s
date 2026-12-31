.intel_syntax noprefix
.section .text
.global ws_sha1,ws_base64,ws_key_valid
# RFC6455 handshake SHA-1. Generic byte input,20-byte output, no external code.
ws_sha1:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,416
    mov r12,rdi
    mov r13,rsi
    mov r15,rdx
    shl rsi,3
    mov [rsp+408],rsi
    lea rsi,[rip+.ws_sha_iv]
    lea rdi,[rsp+384]
    mov ecx,5
    rep movsd
.wsh_blocks:
    cmp r13,64
    jb .wsh_final
    mov rdi,r12
    lea rsi,[rsp+384]
    mov rdx,rsp
    call .wsh_compress
    add r12,64
    sub r13,64
    jmp .wsh_blocks
.wsh_final:
    lea rdi,[rsp+320]
    xor eax,eax
    mov ecx,8
    rep stosq
    lea rdi,[rsp+320]
    mov rsi,r12
    mov rcx,r13
    rep movsb
    mov byte ptr [rdi],128
    cmp r13,56
    jb .wsh_length
    lea rdi,[rsp+320]
    lea rsi,[rsp+384]
    mov rdx,rsp
    call .wsh_compress
    lea rdi,[rsp+320]
    xor eax,eax
    mov ecx,8
    rep stosq
.wsh_length:
    mov rax,[rsp+408]
    bswap rax
    mov [rsp+376],rax
    lea rdi,[rsp+320]
    lea rsi,[rsp+384]
    mov rdx,rsp
    call .wsh_compress
    xor ecx,ecx
.wsh_output:
    mov eax,[rsp+384+rcx*4]
    bswap eax
    mov [r15+rcx*4],eax
    inc ecx
    cmp ecx,5
    jb .wsh_output
    add rsp,416
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
.wsh_compress:
    push rbx
    push r12
    push r13
    mov rbx,rsi
    mov r12,rdx
    xor ecx,ecx
.wsh_words:
    mov eax,[rdi+rcx*4]
    bswap eax
    mov [r12+rcx*4],eax
    inc ecx
    cmp ecx,16
    jb .wsh_words
.wsh_expand:
    mov eax,[r12+rcx*4-12]
    xor eax,[r12+rcx*4-32]
    xor eax,[r12+rcx*4-56]
    xor eax,[r12+rcx*4-64]
    rol eax,1
    mov [r12+rcx*4],eax
    inc ecx
    cmp ecx,80
    jb .wsh_expand
    mov r8d,[rbx]
    mov r9d,[rbx+4]
    mov r10d,[rbx+8]
    mov r11d,[rbx+12]
    mov r13d,[rbx+16]
    xor ecx,ecx
.wsh_round:
    cmp ecx,20
    jb .wsh_choose
    cmp ecx,40
    jb .wsh_xor1
    cmp ecx,60
    jb .wsh_majority
    mov edi,0xca62c1d6
    jmp .wsh_xor
.wsh_xor1:
    mov edi,0x6ed9eba1
.wsh_xor:
    mov eax,r9d
    xor eax,r10d
    xor eax,r11d
    jmp .wsh_step
.wsh_choose:
    mov eax,r10d
    xor eax,r11d
    and eax,r9d
    xor eax,r11d
    mov edi,0x5a827999
    jmp .wsh_step
.wsh_majority:
    mov eax,r9d
    or eax,r10d
    and eax,r11d
    mov edx,r9d
    and edx,r10d
    or eax,edx
    mov edi,0x8f1bbcdc
.wsh_step:
    add eax,edi
    add eax,r13d
    add eax,[r12+rcx*4]
    mov edx,r8d
    rol edx,5
    add eax,edx
    mov r13d,r11d
    mov r11d,r10d
    mov r10d,r9d
    rol r10d,30
    mov r9d,r8d
    mov r8d,eax
    inc ecx
    cmp ecx,80
    jb .wsh_round
    add [rbx],r8d
    add [rbx+4],r9d
    add [rbx+8],r10d
    add [rbx+12],r11d
    add [rbx+16],r13d
    pop r13
    pop r12
    pop rbx
    ret

# (input,len,out) -> encoded length. Caller supplies4*ceil(len/3) bytes.
ws_base64:
    mov r8,rdi
    mov r9,rsi
    mov r10,rdx
    mov r11,rdx
    lea rsi,[rip+.ws_b64_alphabet]
.wb_loop:
    test r9,r9
    jz .wb_done
    movzx eax,byte ptr [r8]
    shl eax,16
    mov edx,1
    cmp r9,1
    je .wb_encode
    movzx ecx,byte ptr [r8+1]
    shl ecx,8
    or eax,ecx
    inc edx
    cmp r9,2
    je .wb_encode
    movzx ecx,byte ptr [r8+2]
    or eax,ecx
    inc edx
.wb_encode:
    mov ecx,eax
    shr ecx,18
    mov dil,[rsi+rcx]
    mov [r10],dil
    mov ecx,eax
    shr ecx,12
    and ecx,63
    mov dil,[rsi+rcx]
    mov [r10+1],dil
    mov word ptr [r10+2],0x3d3d
    cmp edx,1
    je .wb_advance
    mov ecx,eax
    shr ecx,6
    and ecx,63
    mov dil,[rsi+rcx]
    mov [r10+2],dil
    cmp edx,2
    je .wb_advance
    and eax,63
    mov dil,[rsi+rax]
    mov [r10+3],dil
.wb_advance:
    add r10,4
    add r8,rdx
    sub r9,rdx
    jmp .wb_loop
.wb_done:
    mov rax,r10
    sub rax,r11
    ret

# Canonical base64 of exactly16 bytes, including zero final pad bits.
ws_key_valid:
    cmp rsi,24
    jne .wk_bad
    cmp word ptr [rdi+22],0x3d3d
    jne .wk_bad
    xor ecx,ecx
.wk_byte:
    movzx eax,byte ptr [rdi+rcx]
    sub eax,65
    cmp eax,25
    jbe .wk_valid
    sub eax,32
    cmp eax,25
    jbe .wk_lower
    add eax,49
    cmp eax,9
    jbe .wk_digit
    mov al,[rdi+rcx]
    cmp al,43
    je .wk_plus
    cmp al,47
    jne .wk_bad
    mov eax,63
    jmp .wk_valid
.wk_plus:
    mov eax,62
    jmp .wk_valid
.wk_digit:
    add eax,52
    jmp .wk_valid
.wk_lower:
    add eax,26
.wk_valid:
    inc ecx
    cmp ecx,22
    jb .wk_byte
    test eax,15
    jnz .wk_bad
    mov eax,1
    ret
.wk_bad:
    xor eax,eax
    ret
.section .rodata
.ws_sha_iv:.long 0x67452301,0xefcdab89,0x98badcfe,0x10325476,0xc3d2e1f0
.ws_b64_alphabet:.ascii "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
.section .note.GNU-stack,"",@progbits
