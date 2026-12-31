.intel_syntax noprefix
.section .text
.global keccak256, keccak_f1600

# Ethereum Keccak-256 (legacy 0x01 padding, NOT FIPS SHA3-256).
# keccak256(rdi=input, rsi=bytes, rdx=32-byte destination).
# All state is on the stack. Scalar baseline, x86-64 without optional ISA.
keccak256:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 208
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov rdi, rsp
    xor eax, eax
    mov ecx, 25
    rep stosq
.k_absorb:
    cmp r13, 136
    jb .k_tail
    xor ecx, ecx
.k_full_loop:
    mov rax, [r12+rcx]
    xor [rsp+rcx], rax
    add ecx, 8
    cmp ecx, 136
    jb .k_full_loop
    mov rdi, rsp
    call keccak_f1600
    add r12, 136
    sub r13, 136
    jmp .k_absorb
.k_tail:
    xor ecx, ecx
.k_tail_loop:
    cmp rcx, r13
    jae .k_pad
    mov al, [r12+rcx]
    xor [rsp+rcx], al
    inc rcx
    jmp .k_tail_loop
.k_pad:
    xor byte ptr [rsp+r13], 1
    xor byte ptr [rsp+135], 0x80
    mov rdi, rsp
    call keccak_f1600
    mov rsi, rsp
    mov rdi, r14
    mov ecx, 4
    rep movsq
    add rsp, 208
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# Keccak-f[1600], 24 rounds; state is 25 little-endian 64-bit lanes.
keccak_f1600:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 288
    mov r12, rdi
    xor r13d, r13d
.kf_round:
    # C[x] = xor of each column (stack 0..39).
    xor ebx, ebx
.kf_c:
    mov rax, [r12+rbx*8]
    xor rax, [r12+rbx*8+40]
    xor rax, [r12+rbx*8+80]
    xor rax, [r12+rbx*8+120]
    xor rax, [r12+rbx*8+160]
    mov [rsp+rbx*8], rax
    inc ebx
    cmp ebx, 5
    jb .kf_c
    xor ebx, ebx
.kf_d:
    lea eax, [rbx+4]
    cmp eax, 5
    jb .kf_d_prev
    sub eax, 5
.kf_d_prev:
    mov r8, [rsp+rax*8]
    lea eax, [rbx+1]
    cmp eax, 5
    jb .kf_d_next
    xor eax, eax
.kf_d_next:
    mov rax, [rsp+rax*8]
    rol rax, 1
    xor rax, r8
    xor [r12+rbx*8], rax
    xor [r12+rbx*8+40], rax
    xor [r12+rbx*8+80], rax
    xor [r12+rbx*8+120], rax
    xor [r12+rbx*8+160], rax
    inc ebx
    cmp ebx, 5
    jb .kf_d
    # rho + pi into B[25] at stack+48.
    lea r14, [rip+rho_offsets]
    lea r15, [rip+pi_indices]
    xor ebx, ebx
.kf_rp:
    mov rax, [r12+rbx*8]
    movzx ecx, byte ptr [r14+rbx]
    rol rax, cl
    movzx edx, byte ptr [r15+rbx]
    mov [rsp+rdx*8+48], rax
    inc ebx
    cmp ebx, 25
    jb .kf_rp
    # chi, one row at a time.
    xor ebx, ebx
.kf_row:
    lea rbp, [rsp+rbx*8+48]
    xor r8d, r8d
.kf_chi:
    lea eax, [r8+1]
    cmp eax, 5
    jb .kf_chi1
    sub eax, 5
.kf_chi1:
    mov r9, [rbp+rax*8]
    not r9
    lea eax, [r8+2]
    cmp eax, 5
    jb .kf_chi2
    sub eax, 5
.kf_chi2:
    and r9, [rbp+rax*8]
    xor r9, [rbp+r8*8]
    lea eax, [rbx+r8]
    mov [r12+rax*8], r9
    inc r8d
    cmp r8d, 5
    jb .kf_chi
    add ebx, 5
    cmp ebx, 25
    jb .kf_row
    lea rax, [rip+round_constants]
    mov rax, [rax+r13*8]
    xor [r12], rax
    inc r13d
    cmp r13d, 24
    jb .kf_round
    add rsp, 288
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret


# Incremental context = 200-byte state + 8-byte absorb position.
.global keccak_init, keccak_update, keccak_digest
keccak_init:
    xor eax, eax
    mov ecx, 26
    rep stosq
    ret
keccak_update:
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, [r12+200]
.ku_loop:
    test r14, r14
    jz .ku_done
    mov al, [r13]
    xor [r12+r15], al
    inc r13
    inc r15
    dec r14
    cmp r15, 136
    jb .ku_loop
    mov rdi, r12
    call keccak_f1600
    xor r15d, r15d
    jmp .ku_loop
.ku_done:
    mov [r12+200], r15
    pop r15
    pop r14
    pop r13
    pop r12
    ret
keccak_digest:
    push r12
    sub rsp, 208
    mov r12, rsi
    mov rsi, rdi
    mov rdi, rsp
    mov ecx, 26
    rep movsq
    mov rax, [rsp+200]
    xor byte ptr [rsp+rax], 1
    xor byte ptr [rsp+135], 0x80
    mov rdi, rsp
    call keccak_f1600
    mov rdi, r12
    mov rsi, rsp
    mov ecx, 4
    rep movsq
    add rsp, 208
    pop r12
    ret

.section .rodata
.align 8
rho_offsets:
    .byte 0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14
pi_indices:
    .byte 0,10,20,5,15,16,1,11,21,6,7,17,2,12,22,23,8,18,3,13,14,24,9,19,4
round_constants:
    .quad 0x0000000000000001,0x0000000000008082,0x800000000000808a,0x8000000080008000
    .quad 0x000000000000808b,0x0000000080000001,0x8000000080008081,0x8000000000008009
    .quad 0x000000000000008a,0x0000000000000088,0x0000000080008009,0x000000008000000a
    .quad 0x000000008000808b,0x800000000000008b,0x8000000000008089,0x8000000000008003
    .quad 0x8000000000008002,0x8000000000000080,0x000000000000800a,0x800000008000000a
    .quad 0x8000000080008081,0x8000000000008080,0x0000000080000001,0x8000000080008008
.section .note.GNU-stack,"",@progbits
