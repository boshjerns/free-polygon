.intel_syntax noprefix
.section .text
.global random_bytes, ecies_encrypt, ecies_decrypt
# random_bytes(destination,length) -> 0/-1. No persistent private keys.
random_bytes:
    push r12
    push r13
    mov r12, rdi
    mov r13, rsi
.rb_loop:
    mov eax, 318
    mov rdi, r12
    mov rsi, r13
    xor edx, edx
    syscall
    cmp rax, -4
    je .rb_loop
    test rax, rax
    jle .rb_bad
    add r12, rax
    sub r13, rax
    jnz .rb_loop
    xor eax, eax
    jmp .rb_return
.rb_bad:
    mov eax, -1
.rb_return:
    pop r13
    pop r12
    ret

# EIP-8 ECIES, secp256k1 / SHA256 concat-KDF / AES128-CTR / HMAC-SHA256.
# ecies_encrypt(recipient64BE,plaintext,len,out,shared_mac_data_2bytes)
# -> body length or -1. Max plaintext 1006 bytes, out capacity len+113.
ecies_encrypt:
    push rbp
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
    mov rbp, r8
    cmp r14, 1006
    ja .ec_enc_bad
    lea rdi, [rip+ec_ephemeral]
    mov esi, 32
    call random_bytes
    test eax, eax
    js .ec_enc_bad
    mov byte ptr [r15], 4
    lea rdi, [rip+ec_ephemeral]
    lea rsi, [r15+1]
    call secp_pubkey
    test eax, eax
    js .ec_enc_bad
    lea rdi, [rip+ec_ephemeral]
    mov rsi, r12
    lea rdx, [rip+ec_shared]
    call secp_multiply
    test eax, eax
    js .ec_enc_bad
    call .ec_kdf
    lea rdi, [r15+65]
    mov esi, 16
    call random_bytes
    test eax, eax
    js .ec_enc_bad
    lea rsi, [r15+65]
    lea rdi, [rip+ec_counter]
    mov ecx, 2
    rep movsq
    mov rdi, r13
    mov rsi, r14
    lea rdx, [r15+81]
    lea rcx, [rip+ec_keys]
    mov r8d, 10
    lea r9, [rip+ec_counter]
    call aes_ctr
    mov ax, [rbp]
    mov [r15+r14+81], ax
    lea rdi, [rip+ec_mackey]
    lea rsi, [r15+65]
    lea rdx, [r14+18]
    lea rcx, [rip+ec_tag]
    call hmac_sha256
    test eax, eax
    js .ec_enc_bad
    lea rsi, [rip+ec_tag]
    lea rdi, [r15+r14+81]
    mov ecx, 4
    rep movsq
    lea rax, [r14+113]
    jmp .ec_enc_return
.ec_enc_bad:
    mov rax, -1
.ec_enc_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    ret

# ecies_decrypt(private32BE,body,len,shared_mac_data_2bytes,plaintext_out)
# -> plaintext size or -1. Authentication precedes decryption.
ecies_decrypt:
    push rbp
    push r12
    push r13
    push r14
    push r15
    mov r12, rsi
    mov r13, rdx
    mov r14, rcx
    mov r15, r8
    cmp r13, 113
    jb .ec_dec_bad
    cmp r13, 1119
    ja .ec_dec_bad
    cmp byte ptr [r12], 4
    jne .ec_dec_bad
    lea rsi, [r12+1]
    lea rdx, [rip+ec_shared]
    call secp_multiply
    test eax, eax
    js .ec_dec_bad
    call .ec_kdf
    lea rsi, [r12+65]
    lea rdi, [rip+ec_hmacbuf]
    mov rcx, r13
    sub rcx, 97
    rep movsb
    mov ax, [r14]
    mov [rdi], ax
    lea rdi, [rip+ec_mackey]
    lea rsi, [rip+ec_hmacbuf]
    mov rdx, r13
    sub rdx, 95
    lea rcx, [rip+ec_tag]
    call hmac_sha256
    test eax, eax
    js .ec_dec_bad
    lea rdi, [rip+ec_tag]
    lea rsi, [r12+r13-32]
    xor edx, edx
    xor ecx, ecx
.ec_tag_check:
    mov al, [rdi+rcx]
    xor al, [rsi+rcx]
    or dl, al
    inc ecx
    cmp ecx, 32
    jb .ec_tag_check
    test dl, dl
    jnz .ec_dec_bad
    lea rsi, [r12+65]
    lea rdi, [rip+ec_counter]
    mov ecx, 2
    rep movsq
    lea rdi, [r12+81]
    mov rsi, r13
    sub rsi, 113
    mov rdx, r15
    lea rcx, [rip+ec_keys]
    mov r8d, 10
    lea r9, [rip+ec_counter]
    call aes_ctr
    lea rax, [r13-113]
    jmp .ec_dec_return
.ec_dec_bad:
    mov rax, -1
.ec_dec_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    ret
.ec_kdf:
    lea rsi, [rip+ec_shared]
    lea rdi, [rip+ec_kdf_input+4]
    mov ecx, 4
    rep movsq
    lea rdi, [rip+ec_kdf_input]
    mov esi, 36
    lea rdx, [rip+ec_material]
    call sha256
    lea rdi, [rip+ec_material]
    lea rsi, [rip+ec_keys]
    call aes128_expand
    lea rdi, [rip+ec_material+16]
    mov esi, 16
    lea rdx, [rip+ec_mackey]
    call sha256
    ret

.section .data
ec_kdf_input: .byte 0,0,0,1
    .skip 32
.section .bss
.align 16
ec_ephemeral: .skip 32
ec_shared: .skip 64
ec_material: .skip 32
ec_mackey: .skip 32
ec_keys: .skip 176
ec_counter: .skip 16
ec_tag: .skip 32
ec_hmacbuf: .skip 1024
.section .note.GNU-stack,"",@progbits
