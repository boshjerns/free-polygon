.intel_syntax noprefix
.section .text
.global aes128_expand, aes256_expand, aes_encrypt, aes_ctr
# AES-NI required; RLPx uses AES-128 (ECIES) and AES-256 (frames).
# Expansion: rdi points to AES input bytes; rsi to the 176/240-byte output.
.macro AES128_STEP imm, off
    aeskeygenassist xmm2, xmm1, \imm
    pshufd xmm2, xmm2, 0xff
    movdqa xmm3, xmm1
    pslldq xmm3, 4
    pxor xmm1, xmm3
    pslldq xmm3, 4
    pxor xmm1, xmm3
    pslldq xmm3, 4
    pxor xmm1, xmm3
    pxor xmm1, xmm2
    movdqu [rsi+\off], xmm1
.endm
aes128_expand:
    movdqu xmm1, [rdi]
    movdqu [rsi], xmm1
    AES128_STEP 1,16
    AES128_STEP 2,32
    AES128_STEP 4,48
    AES128_STEP 8,64
    AES128_STEP 16,80
    AES128_STEP 32,96
    AES128_STEP 64,112
    AES128_STEP 128,128
    AES128_STEP 27,144
    AES128_STEP 54,160
    ret
.macro AES256_FIRST imm, off
    aeskeygenassist xmm2, xmm3, \imm
    pshufd xmm2, xmm2, 0xff
    movdqa xmm4, xmm1
    pslldq xmm4, 4
    pxor xmm1, xmm4
    pslldq xmm4, 4
    pxor xmm1, xmm4
    pslldq xmm4, 4
    pxor xmm1, xmm4
    pxor xmm1, xmm2
    movdqu [rsi+\off], xmm1
.endm
.macro AES256_SECOND off
    aeskeygenassist xmm2, xmm1, 0
    pshufd xmm2, xmm2, 0xaa
    movdqa xmm4, xmm3
    pslldq xmm4, 4
    pxor xmm3, xmm4
    pslldq xmm4, 4
    pxor xmm3, xmm4
    pslldq xmm4, 4
    pxor xmm3, xmm4
    pxor xmm3, xmm2
    movdqu [rsi+\off], xmm3
.endm
aes256_expand:
    movdqu xmm1, [rdi]
    movdqu xmm3, [rdi+16]
    movdqu [rsi], xmm1
    movdqu [rsi+16], xmm3
    AES256_FIRST 1,32
    AES256_SECOND 48
    AES256_FIRST 2,64
    AES256_SECOND 80
    AES256_FIRST 4,96
    AES256_SECOND 112
    AES256_FIRST 8,128
    AES256_SECOND 144
    AES256_FIRST 16,160
    AES256_SECOND 176
    AES256_FIRST 32,192
    AES256_SECOND 208
    AES256_FIRST 64,224
    ret

# aes_encrypt(input16,roundkeys,output16,round_count=10|14).
aes_encrypt:
    movdqu xmm0, [rdi]
    movdqu xmm1, [rsi]
    pxor xmm0, xmm1
    add rsi, 16
    dec ecx
.aes_round:
    movdqu xmm1, [rsi]
    aesenc xmm0, xmm1
    add rsi, 16
    dec ecx
    jnz .aes_round
    movdqu xmm1, [rsi]
    aesenclast xmm0, xmm1
    movdqu [rdx], xmm0
    ret

# aes_ctr(input,len,output,roundkeys,round_count,counter16BE).
# In-place allowed. Advances the counter; callers using multiple calls must
# provide block-aligned chunks except at the final call.
aes_ctr:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 32
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
    mov ebp, r8d
    mov rbx, r9
.ctr_loop:
    test r13, r13
    jz .ctr_done
    mov rdi, rbx
    mov rsi, r15
    mov rdx, rsp
    mov ecx, ebp
    call aes_encrypt
    mov ecx, 15
.ctr_increment:
    add byte ptr [rbx+rcx], 1
    jnc .ctr_xor_start
    dec ecx
    jns .ctr_increment
.ctr_xor_start:
    mov ecx, 16
    cmp r13, rcx
    cmovb rcx, r13
    xor edx, edx
.ctr_xor:
    mov al, [r12+rdx]
    xor al, [rsp+rdx]
    mov [r14+rdx], al
    inc edx
    cmp rdx, rcx
    jb .ctr_xor
    add r12, rcx
    add r14, rcx
    sub r13, rcx
    jmp .ctr_loop
.ctr_done:
    add rsp, 32
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.section .note.GNU-stack,"",@progbits
