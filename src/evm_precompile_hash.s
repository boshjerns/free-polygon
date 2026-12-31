.intel_syntax noprefix
.section .text
.global evm_ripemd160, evm_blake2f
# RIPEMD-160, authors' published 80-round algorithm. Scalar little endian.
# evm_ripemd160(input,len,out20), arbitrary-length input, constant stack space.
evm_ripemd160:
    push r12
    push r13
    push r14
    push r15
    sub rsp, 152
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rsi
    shl r15, 3
    mov dword ptr [rsp], 0x67452301
    mov dword ptr [rsp+4], 0xefcdab89
    mov dword ptr [rsp+8], 0x98badcfe
    mov dword ptr [rsp+12], 0x10325476
    mov dword ptr [rsp+16], 0xc3d2e1f0
.er_blocks:
    cmp r13, 64
    jb .er_tail
    mov rdi, rsp
    mov rsi, r12
    call .er_compress
    add r12, 64
    sub r13, 64
    jmp .er_blocks
.er_tail:
    lea rdi, [rsp+24]
    xor eax, eax
    mov ecx, 16
    rep stosq
    lea rdi, [rsp+24]
    mov rsi, r12
    mov rcx, r13
    rep movsb
    mov byte ptr [rdi], 0x80
    cmp r13, 56
    jb .er_single
    mov [rsp+144], r15
    mov rdi, rsp
    lea rsi, [rsp+24]
    call .er_compress
    mov rdi, rsp
    lea rsi, [rsp+88]
    call .er_compress
    jmp .er_output
.er_single:
    mov [rsp+80], r15
    mov rdi, rsp
    lea rsi, [rsp+24]
    call .er_compress
.er_output:
    mov rdi, r14
    mov rsi, rsp
    mov ecx, 20
    rep movsb
    add rsp, 152
    pop r15
    pop r14
    pop r13
    pop r12
    ret

.er_compress:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 48
    mov r12, rdi
    mov r13, rsi
    xor r15d, r15d
.er_lane:
    mov ebx, [r12]
    mov ebp, [r12+4]
    mov r8d, [r12+8]
    mov r9d, [r12+12]
    mov r10d, [r12+16]
    xor r14d, r14d
.er_round:
    mov eax, r14d
    shr eax, 4
    test r15d, r15d
    jz .er_function
    mov edx, 4
    sub edx, eax
    mov eax, edx
.er_function:
    mov r11d, ebp
    test eax, eax
    jz .er_f0
    cmp eax, 1
    je .er_f1
    cmp eax, 2
    je .er_f2
    cmp eax, 3
    je .er_f3
    mov r11d, r9d
    not r11d
    or r11d, r8d
    xor r11d, ebp
    jmp .er_mix
.er_f0:
    xor r11d, r8d
    xor r11d, r9d
    jmp .er_mix
.er_f1:
    mov edx, ebp
    not edx
    and edx, r9d
    and r11d, r8d
    or r11d, edx
    jmp .er_mix
.er_f2:
    mov edx, r8d
    not edx
    or r11d, edx
    xor r11d, r9d
    jmp .er_mix
.er_f3:
    and r11d, r9d
    mov edx, r9d
    not edx
    and edx, r8d
    or r11d, edx
.er_mix:
    mov eax, r14d
    mov edx, r15d
    imul edx, 80
    add eax, edx
    lea rdi, [rip+.er_indices]
    movzx edx, byte ptr [rdi+rax]
    add r11d, [r13+rdx*4]
    add r11d, ebx
    mov edx, r14d
    shr edx, 4
    test r15d, r15d
    jz .er_constant
    add edx, 5
.er_constant:
    lea rdi, [rip+.er_constants]
    add r11d, [rdi+rdx*4]
    lea rdi, [rip+.er_rotations]
    movzx ecx, byte ptr [rdi+rax]
    rol r11d, cl
    add r11d, r10d
    mov ebx, r10d
    mov r10d, r9d
    mov r9d, r8d
    rol r9d, 10
    mov r8d, ebp
    mov ebp, r11d
    inc r14d
    cmp r14d, 80
    jb .er_round
    imul eax, r15d, 20
    mov [rsp+rax], ebx
    mov [rsp+rax+4], ebp
    mov [rsp+rax+8], r8d
    mov [rsp+rax+12], r9d
    mov [rsp+rax+16], r10d
    inc r15d
    cmp r15d, 2
    jb .er_lane
    mov eax, [r12+4]
    add eax, [rsp+8]
    add eax, [rsp+32]
    mov edx, [r12+8]
    add edx, [rsp+12]
    add edx, [rsp+36]
    mov [r12+4], edx
    mov edx, [r12+12]
    add edx, [rsp+16]
    add edx, [rsp+20]
    mov [r12+8], edx
    mov edx, [r12+16]
    add edx, [rsp]
    add edx, [rsp+24]
    mov [r12+12], edx
    mov edx, [r12]
    add edx, [rsp+4]
    add edx, [rsp+28]
    mov [r12+16], edx
    mov [r12], eax
    add rsp, 48
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# EIP-152 BLAKE2b compression only: input validated by dispatch, out64.
evm_blake2f:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 136
    mov r12, rdi
    mov r13, rsi
    mov r15d, [r12]
    bswap r15d
    mov rdi, rsp
    lea rsi, [r12+4]
    mov ecx, 8
    rep movsq
    lea rsi, [rip+.eb_iv]
    mov ecx, 8
    rep movsq
    mov rax, [r12+196]
    xor [rsp+96], rax
    mov rax, [r12+204]
    xor [rsp+104], rax
    cmp byte ptr [r12+212], 0
    je .eb_start
    not qword ptr [rsp+112]
.eb_start:
    xor r14d, r14d
.eb_round:
    cmp r14d, r15d
    jae .eb_out
    mov eax, r14d
    xor edx, edx
    mov ecx, 10
    div ecx
    shl edx, 4
    lea rbp, [rip+.eb_sigma]
    add rbp, rdx
    xor ebx, ebx
.eb_mix:
    lea rdi, [rip+.eb_permutation]
    lea eax, [rbx*4]
    movzx r8d, byte ptr [rdi+rax]
    movzx r9d, byte ptr [rdi+rax+1]
    movzx r10d, byte ptr [rdi+rax+2]
    movzx r11d, byte ptr [rdi+rax+3]
    mov rax, [rsp+r8*8]
    mov rcx, [rsp+r9*8]
    mov rdx, [rsp+r10*8]
    mov rsi, [rsp+r11*8]
    add rax, rcx
    movzx edi, byte ptr [rbp+rbx*2]
    add rax, [r12+rdi*8+68]
    xor rsi, rax
    ror rsi, 32
    add rdx, rsi
    xor rcx, rdx
    ror rcx, 24
    add rax, rcx
    movzx edi, byte ptr [rbp+rbx*2+1]
    add rax, [r12+rdi*8+68]
    xor rsi, rax
    ror rsi, 16
    add rdx, rsi
    xor rcx, rdx
    ror rcx, 63
    mov [rsp+r8*8], rax
    mov [rsp+r9*8], rcx
    mov [rsp+r10*8], rdx
    mov [rsp+r11*8], rsi
    inc ebx
    cmp ebx, 8
    jb .eb_mix
    inc r14d
    jmp .eb_round
.eb_out:
    xor ecx, ecx
.eb_out_loop:
    mov rax, [r12+rcx*8+4]
    xor rax, [rsp+rcx*8]
    xor rax, [rsp+rcx*8+64]
    mov [r13+rcx*8], rax
    inc ecx
    cmp ecx, 8
    jb .eb_out_loop
    add rsp, 136
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

.section .rodata
.er_constants:
    .long 0,0x5a827999,0x6ed9eba1,0x8f1bbcdc,0xa953fd4e
    .long 0x50a28be6,0x5c4dd124,0x6d703ef3,0x7a6d76e9,0
.er_indices:
    .byte 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    .byte 7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8
    .byte 3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12
    .byte 1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2
    .byte 4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13
    .byte 5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12
    .byte 6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2
    .byte 15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13
    .byte 8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14
    .byte 12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11
.er_rotations:
    .byte 11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8
    .byte 7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12
    .byte 11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5
    .byte 11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12
    .byte 9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6
    .byte 8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6
    .byte 9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11
    .byte 9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5
    .byte 15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8
    .byte 8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11
.balign 8
.eb_iv:
    .quad 0x6a09e667f3bcc908,0xbb67ae8584caa73b,0x3c6ef372fe94f82b,0xa54ff53a5f1d36f1
    .quad 0x510e527fade682d1,0x9b05688c2b3e6c1f,0x1f83d9abfb41bd6b,0x5be0cd19137e2179
.eb_permutation:
    .byte 0,4,8,12,1,5,9,13,2,6,10,14,3,7,11,15
    .byte 0,5,10,15,1,6,11,12,2,7,8,13,3,4,9,14
.eb_sigma:
    .byte 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    .byte 14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3
    .byte 11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4
    .byte 7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8
    .byte 9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13
    .byte 2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9
    .byte 12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11
    .byte 13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10
    .byte 6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5
    .byte 10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0
.section .note.GNU-stack,"",@progbits
