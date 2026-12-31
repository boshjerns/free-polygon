.intel_syntax noprefix
.section .text
.global sha256, hmac_sha256

# sha256(rdi=bytes,rsi=length,rdx=32-byte output).
sha256:
    push r12
    push r13
    push r14
    push r15
    sub rsp, 160
    mov r12, rdi
    mov r13, rsi
    mov r14, rsi
    shl r14, 3
    mov r15, rdx
    mov rdi, rsp
    lea rsi, [rip+sha_iv]
    mov ecx, 4
    rep movsq
.sha_blocks:
    cmp r13, 64
    jb .sha_tail
    mov rdi, rsp
    mov rsi, r12
    call .sha_compress
    add r12, 64
    sub r13, 64
    jmp .sha_blocks
.sha_tail:
    lea rdi, [rsp+32]
    xor eax, eax
    mov ecx, 16
    rep stosq
    lea rdi, [rsp+32]
    mov rsi, r12
    mov rcx, r13
    rep movsb
    mov byte ptr [rdi], 0x80
    bswap r14
    cmp r13, 56
    jb .sha_one_tail
    mov [rsp+152], r14
    mov rdi, rsp
    lea rsi, [rsp+32]
    call .sha_compress
    mov rdi, rsp
    lea rsi, [rsp+96]
    call .sha_compress
    jmp .sha_output
.sha_one_tail:
    mov [rsp+88], r14
    mov rdi, rsp
    lea rsi, [rsp+32]
    call .sha_compress
.sha_output:
    xor ecx, ecx
.sha_out_loop:
    mov eax, [rsp+rcx*4]
    bswap eax
    mov [r15+rcx*4], eax
    inc ecx
    cmp ecx, 8
    jb .sha_out_loop
    add rsp, 160
    pop r15
    pop r14
    pop r13
    pop r12
    ret

.sha_compress:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 272
    mov r15, rdi
    xor ecx, ecx
.sc_load:
    mov eax, [rsi+rcx*4]
    bswap eax
    mov [rsp+rcx*4], eax
    inc ecx
    cmp ecx, 16
    jb .sc_load
.sc_schedule:
    mov eax, [rsp+rcx*4-60]
    mov edx, eax
    mov r8d, eax
    ror eax, 7
    ror edx, 18
    shr r8d, 3
    xor eax, edx
    xor eax, r8d
    mov edx, [rsp+rcx*4-8]
    mov r8d, edx
    mov r9d, edx
    ror edx, 17
    ror r8d, 19
    shr r9d, 10
    xor edx, r8d
    xor edx, r9d
    add eax, edx
    add eax, [rsp+rcx*4-28]
    add eax, [rsp+rcx*4-64]
    mov [rsp+rcx*4], eax
    inc ecx
    cmp ecx, 64
    jb .sc_schedule
    mov eax, [r15]
    mov ebx, [r15+4]
    mov ecx, [r15+8]
    mov edx, [r15+12]
    mov r8d, [r15+16]
    mov r9d, [r15+20]
    mov r10d, [r15+24]
    mov r11d, [r15+28]
    mov r12, rsp
    lea r13, [rip+sha_k]
    mov r14d, 64
.sc_round:
    mov edi, r8d
    mov esi, r8d
    mov ebp, r8d
    ror edi, 6
    ror esi, 11
    ror ebp, 25
    xor edi, esi
    xor edi, ebp
    add edi, r11d
    mov esi, r8d
    and esi, r9d
    mov ebp, r8d
    not ebp
    and ebp, r10d
    xor esi, ebp
    add edi, esi
    add edi, [r12]
    add edi, [r13]
    mov [rsp+256], edi
    mov esi, eax
    mov ebp, eax
    mov edi, eax
    ror esi, 2
    ror ebp, 13
    ror edi, 22
    xor esi, ebp
    xor esi, edi
    mov ebp, eax
    and ebp, ebx
    mov edi, eax
    and edi, ecx
    xor ebp, edi
    mov edi, ebx
    and edi, ecx
    xor ebp, edi
    add esi, ebp
    mov edi, [rsp+256]
    mov r11d, r10d
    mov r10d, r9d
    mov r9d, r8d
    lea r8d, [rdx+rdi]
    mov edx, ecx
    mov ecx, ebx
    mov ebx, eax
    lea eax, [rdi+rsi]
    add r12, 4
    add r13, 4
    dec r14d
    jnz .sc_round
    add [r15], eax
    add [r15+4], ebx
    add [r15+8], ecx
    add [r15+12], edx
    add [r15+16], r8d
    add [r15+20], r9d
    add [r15+24], r10d
    add [r15+28], r11d
    add rsp, 272
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# HMAC-SHA256 with a 32-byte key, bounded message <=1024 bytes.
# rdi=key,rsi=message,rdx=length,rcx=output -> 0/-1.
hmac_sha256:
    cmp rdx, 1024
    ja .hmac_bad
    push r12
    push r13
    push r14
    push r15
    sub rsp, 1120
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
    mov rdi, rsp
    mov rax, 0x3636363636363636
    mov ecx, 8
    rep stosq
    xor ecx, ecx
.hmac_ipad:
    mov rax, [r12+rcx*8]
    xor [rsp+rcx*8], rax
    inc ecx
    cmp ecx, 4
    jb .hmac_ipad
    lea rdi, [rsp+64]
    mov rsi, r13
    mov rcx, r14
    rep movsb
    mov rdi, rsp
    lea rsi, [r14+64]
    lea rdx, [rsp+1088]
    call sha256
    mov rdi, rsp
    mov rax, 0x5c5c5c5c5c5c5c5c
    mov ecx, 8
    rep stosq
    xor ecx, ecx
.hmac_opad:
    mov rax, [r12+rcx*8]
    xor [rsp+rcx*8], rax
    inc ecx
    cmp ecx, 4
    jb .hmac_opad
    lea rsi, [rsp+1088]
    lea rdi, [rsp+64]
    mov ecx, 4
    rep movsq
    mov rdi, rsp
    mov esi, 96
    mov rdx, r15
    call sha256
    add rsp, 1120
    pop r15
    pop r14
    pop r13
    pop r12
    xor eax, eax
    ret
.hmac_bad:
    mov eax, -1
    ret
.section .rodata
.align 4
sha_iv: .long 0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
sha_k:
    .long 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5
    .long 0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174
    .long 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da
    .long 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967
    .long 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85
    .long 0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070
    .long 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3
    .long 0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
.section .note.GNU-stack,"",@progbits
