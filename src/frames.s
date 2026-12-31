.intel_syntax noprefix
.section .text
.global read_exact, write_exact, rlpx_write_frame, rlpx_read_frame
.global io_begin, io_end, io_now, io_remaining, io_shorten
.global io_budget_exhausted
# One absolute network budget spans all frames and partial reads in a request.
# poll + MSG_DONTWAIT also bounds a peer that trickles one byte at a time.
io_now:
    sub rsp, 24
    mov eax, 228
    mov edi, 1
    mov rsi, rsp
    syscall
    test eax, eax
    js .ion_bad
    mov rax, [rsp+8]
    xor edx, edx
    mov ecx, 1000000
    div rcx
    imul rcx, [rsp], 1000
    add rax, rcx
    add rsp, 24
    ret
.ion_bad:
    mov rax, -1
    add rsp, 24
    ret
io_begin:
    mov qword ptr [rip+io_budget_exhausted], 0
    push rdi
    call io_now
    pop rdi
    test rax, rax
    js .iob_return
    add rax, rdi
    mov [rip+io_deadline], rax
.iob_return:
    ret
io_end:
    mov qword ptr [rip+io_deadline], 0
    ret
# io_shorten(milliseconds): narrow an active budget without extending it.
# Saturate an oversized duration; an inactive budget remains inactive.
io_shorten:
    cmp qword ptr [rip+io_deadline], 0
    je .ios_ok
    push rdi
    call io_now
    pop rdi
    test rax, rax
    js .ios_bad
    add rax, rdi
    jc .ios_ok
    cmp rax, [rip+io_deadline]
    jae .ios_ok
    mov [rip+io_deadline], rax
.ios_ok:
    xor eax, eax
    ret
.ios_bad:
    mov eax, -1
    ret
# Remaining absolute budget; no active budget returns a positive sentinel.
# Maintenance uses this between complete frames, so yielding cannot damage
# the authenticated stream by abandoning a partially consumed frame.
io_remaining:
    sub rsp, 8
    call io_now
    add rsp, 8
    test rax, rax
    js .ior_expired
    mov rcx, [rip+io_deadline]
    test rcx, rcx
    jz .ior_unlimited
    sub rcx, rax
    jle .ior_expired
    mov rax, rcx
    ret
.ior_expired:
    xor eax, eax
    ret
.ior_unlimited:
    mov rax, 0x7fffffffffffffff
    ret
.io_wait:
    sub rsp, 24
    mov [rsp], edi
    mov [rsp+4], si
.iow_again:
    mov word ptr [rsp+6], 0
    call io_now
    test rax, rax
    js .iow_bad
    mov edx, 3000
    mov rcx, [rip+io_deadline]
    test rcx, rcx
    jz .iow_poll
    sub rcx, rax
    jle .iow_bad
    cmp rcx, rdx
    cmovb rdx, rcx
.iow_poll:
    mov eax, 7
    mov rdi, rsp
    mov esi, 1
    syscall
    cmp rax, -4
    je .iow_again
    cmp rax, 1
    jne .iow_bad
    movzx eax, word ptr [rsp+6]
    and ax, [rsp+4]
    jz .iow_bad
    xor eax, eax
    add rsp, 24
    ret
.iow_bad:
    call io_now
    mov rcx, [rip+io_deadline]
    test rcx, rcx
    jz .iow_bad_return
    cmp rax, rcx
    jb .iow_bad_return
    mov qword ptr [rip+io_budget_exhausted], 1
.iow_bad_return:
    mov eax, -1
    add rsp, 24
    ret
read_exact:
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
.read_loop:
    test r14, r14
    jz .io_good
    mov rdi, r12
    mov esi, 1
    call .io_wait
    test eax, eax
    js .io_bad
    mov eax, 45
    mov rdi, r12
    mov rsi, r13
    mov rdx, r14
    mov r10d, 0x40
    xor r8d, r8d
    xor r9d, r9d
    syscall
    cmp rax, -4
    je .read_loop
    cmp rax, -11
    je .read_loop
    test rax, rax
    jle .io_bad
    add r13, rax
    sub r14, rax
    jmp .read_loop
write_exact:
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
.write_loop:
    test r14, r14
    jz .io_good
    mov rdi, r12
    mov esi, 4
    call .io_wait
    test eax, eax
    js .io_bad
    mov eax, 44
    mov rdi, r12
    mov rsi, r13
    mov rdx, r14
    mov r10d, 0x4040
    xor r8d, r8d
    xor r9d, r9d
    syscall
    cmp rax, -4
    je .write_loop
    cmp rax, -11
    je .write_loop
    test rax, rax
    jle .io_bad
    add r13, rax
    sub r14, rax
    jmp .write_loop
.io_good:
    xor eax, eax
    jmp .io_return
.io_bad:
    mov eax, -1
.io_return:
    pop r14
    pop r13
    pop r12
    ret

# mac_header(context,header_ciphertext16,tag16_out)
.mac_header:
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    lea rsi, [rip+mac_digest]
    call keccak_digest
    lea rdi, [rip+mac_digest]
    lea rsi, [rip+frame_mac_keys]
    lea rdx, [rip+mac_seed]
    mov ecx, 14
    call aes_encrypt
    mov rax, [r13]
    mov rdx, [r13+8]
    xor [rip+mac_seed], rax
    xor [rip+mac_seed+8], rdx
    mov rdi, r12
    lea rsi, [rip+mac_seed]
    mov edx, 16
    call keccak_update
    mov rdi, r12
    lea rsi, [rip+mac_digest]
    call keccak_digest
    mov rax, [rip+mac_digest]
    mov rdx, [rip+mac_digest+8]
    mov [r14], rax
    mov [r14+8], rdx
    pop r14
    pop r13
    pop r12
    ret
# mac_body(context,ciphertext,padded_len,tag16_out)
.mac_body:
    push r12
    push r13
    mov r12, rdi
    mov r13, rcx
    call keccak_update
    mov rdi, r12
    lea rsi, [rip+mac_digest]
    call keccak_digest
    lea rdi, [rip+mac_digest]
    lea rsi, [rip+frame_mac_keys]
    lea rdx, [rip+mac_seed]
    mov ecx, 14
    call aes_encrypt
    mov rax, [rip+mac_digest]
    mov rdx, [rip+mac_digest+8]
    xor [rip+mac_seed], rax
    xor [rip+mac_seed+8], rdx
    mov rdi, r12
    lea rsi, [rip+mac_seed]
    mov edx, 16
    call keccak_update
    mov rdi, r12
    lea rsi, [rip+mac_digest]
    call keccak_digest
    mov rax, [rip+mac_digest]
    mov rdx, [rip+mac_digest+8]
    mov [r13], rax
    mov [r13+8], rdx
    pop r13
    pop r12
    ret

# rlpx_write_frame(fd, raw_message, length <=65536) -> 0/-1.
rlpx_write_frame:
    push rbp
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    cmp r14, 65536
    ja .fw_bad
    lea r15, [rip+frame_out]
    mov rdi, r15
    xor eax, eax
    mov ecx, 4
    rep stosq
    mov rax, r14
    mov [r15+2], al
    shr rax, 8
    mov [r15+1], al
    shr rax, 8
    mov [r15], al
    mov byte ptr [r15+3], 0xc2
    mov word ptr [r15+4], 0x8080
    mov rdi, r15
    mov esi, 16
    mov rdx, r15
    lea rcx, [rip+frame_aes_keys]
    mov r8d, 14
    lea r9, [rip+frame_out_counter]
    call aes_ctr
    lea rdi, [rip+frame_egress_mac]
    mov rsi, r15
    lea rdx, [r15+16]
    call .mac_header
    lea rbp, [r14+15]
    and rbp, -16
    lea rdi, [r15+32]
    mov rsi, r13
    mov rcx, r14
    rep movsb
    mov rcx, rbp
    sub rcx, r14
    xor eax, eax
    rep stosb
    lea rdi, [r15+32]
    mov rsi, rbp
    mov rdx, rdi
    lea rcx, [rip+frame_aes_keys]
    mov r8d, 14
    lea r9, [rip+frame_out_counter]
    call aes_ctr
    lea rdi, [rip+frame_egress_mac]
    lea rsi, [r15+32]
    mov rdx, rbp
    lea rcx, [r15+rbp+32]
    call .mac_body
    mov rdi, r12
    mov rsi, r15
    lea rdx, [rbp+48]
    call write_exact
    jmp .fw_return
.fw_bad:
    mov eax, -1
.fw_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    ret

# rlpx_read_frame(fd,output,capacity) -> raw message bytes or -1.
# Any failure invalidates this peer session; caller must close it.
rlpx_read_frame:
    push rbp
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov qword ptr [rip+frame_last_error], 1
    lea r15, [rip+frame_in]
    mov rsi, r15
    mov edx, 32
    call read_exact
    test eax, eax
    js .fr_bad
    mov qword ptr [rip+frame_last_error], 2
    lea rdi, [rip+frame_ingress_mac]
    mov rsi, r15
    lea rdx, [rip+check_tag]
    call .mac_header
    mov rax, [rip+check_tag]
    xor rax, [r15+16]
    mov rdx, [rip+check_tag+8]
    xor rdx, [r15+24]
    or rax, rdx
    jnz .fr_bad
    mov qword ptr [rip+frame_last_error], 3
    mov rdi, r15
    mov esi, 16
    mov rdx, r15
    lea rcx, [rip+frame_aes_keys]
    mov r8d, 14
    lea r9, [rip+frame_in_counter]
    call aes_ctr
    movzx ebp, byte ptr [r15]
    shl ebp, 8
    movzx eax, byte ptr [r15+1]
    or ebp, eax
    shl ebp, 8
    movzx eax, byte ptr [r15+2]
    or ebp, eax
    test ebp, ebp
    jz .fr_bad
    cmp rbp, r14
    ja .fr_bad
    # Bor's ETH message cap is 10 MiB. Real initial transaction announcements
    # routinely exceed the prototype's original 64 KiB receive ceiling.
    cmp rbp, 10485760
    ja .fr_bad
    lea r14, [rbp+15]
    and r14, -16
    mov qword ptr [rip+frame_last_error], 4
    mov rdi, r12
    lea rsi, [r15+32]
    lea rdx, [r14+16]
    call read_exact
    test eax, eax
    js .fr_bad
    mov qword ptr [rip+frame_last_error], 5
    lea rdi, [rip+frame_ingress_mac]
    lea rsi, [r15+32]
    mov rdx, r14
    lea rcx, [rip+check_tag]
    call .mac_body
    mov rax, [rip+check_tag]
    xor rax, [r15+r14+32]
    mov rdx, [rip+check_tag+8]
    xor rdx, [r15+r14+40]
    or rax, rdx
    jnz .fr_bad
    lea rdi, [r15+32]
    mov rsi, r14
    mov rdx, rdi
    lea rcx, [rip+frame_aes_keys]
    mov r8d, 14
    lea r9, [rip+frame_in_counter]
    call aes_ctr
    lea rsi, [r15+32]
    mov rdi, r13
    mov rcx, rbp
    rep movsb
    mov rax, rbp
    mov qword ptr [rip+frame_last_error], 0
    jmp .fr_return
.fr_bad:
    mov rax, -1
.fr_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    ret

.section .bss
.align 16
.global frame_aes_keys, frame_mac_keys, frame_in_counter, frame_out_counter
.global frame_egress_mac, frame_ingress_mac
frame_aes_keys: .skip 240
frame_mac_keys: .skip 240
frame_in_counter: .skip 16
frame_out_counter: .skip 16
frame_egress_mac: .skip 208
frame_ingress_mac: .skip 208
mac_digest: .skip 32
mac_seed: .skip 16
check_tag: .skip 16
frame_in: .skip 10485808
frame_out: .skip 65584
.global frame_last_error
frame_last_error: .quad 0
io_deadline: .quad 0
io_budget_exhausted: .quad 0
.section .note.GNU-stack,"",@progbits
