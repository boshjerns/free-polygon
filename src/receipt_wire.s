.intel_syntax noprefix
.section .text
.global receipt_wire_verify

# (one encoded receipt-list, length, negotiated ETH version) -> 0/-1.
# ETH69 omits blooms and places type inside every list. Normalize into owned,
# bounded temporary storage, then invoke the ordinary commitment verifier.
receipt_wire_verify:
    cmp edx, 68
    je receipt_verify
    cmp edx, 69
    jne .rw_unsupported
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 392
    mov r14, rdi
    mov r15, rsi
    xor r12d, r12d
    call receipt_release
    cmp r15, 10485760
    ja .rw_bad
    mov rdi, r14
    mov rsi, r15
    call rlp_validate
    test eax, eax
    js .rw_bad
    mov rdi, r14
    mov rsi, r15
    call rlp_view
    test rax, rax
    jz .rw_bad
    cmp r8d, 1
    jne .rw_bad
    cmp rcx, r15
    jne .rw_bad
    mov r14, rax
    mov r15, rdx
    lea rsi, [rcx+8193*300+16]
    mov [rsp+304], rsi
    xor edi, edi
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
    cmp rax, -4095
    jae .rw_bad
    mov r12, rax
    lea r13, [rax+9]
    xor ebp, ebp
.rw_receipt:
    test r15, r15
    jz .rw_finish
    cmp ebp, 8193
    jae .rw_bad
    mov rdi, r14
    mov rsi, r15
    call rlp_view
    test rax, rax
    jz .rw_bad
    cmp r8d, 1
    jne .rw_bad
    add r14, rcx
    sub r15, rcx
    mov [rsp+312], rax
    mov [rsp+320], rdx
    xor edx, edx
    call .rw_field
    test rax, rax
    jz .rw_bad
    test r8d, r8d
    jnz .rw_bad
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .rw_bad
    cmp rax, 0x7f
    ja .rw_bad
    mov [rsp+328], rax
    mov edx, 1
    call .rw_field
    test rax, rax
    jz .rw_bad
    test r8d, r8d
    jnz .rw_bad
    mov byte ptr [rsp+336], 0x80
    test rdx, rdx
    jz .rw_status
    cmp rdx, 1
    jne .rw_bad
    cmp byte ptr [rax], 1
    jne .rw_bad
    mov byte ptr [rsp+336], 1
.rw_status:
    mov edx, 2
    call .rw_field
    test rax, rax
    jz .rw_bad
    test r8d, r8d
    jnz .rw_bad
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .rw_bad
    mov rdi, rax
    lea rsi, [rsp+264]
    call rlp_u64
    mov [rsp+344], rax
    mov edx, 3
    call .rw_field
    test rax, rax
    jz .rw_bad
    cmp r8d, 1
    jne .rw_bad
    mov [rsp+352], rcx
    lea rsi, [rax+rdx]
    sub rsi, rcx
    mov [rsp+360], rsi
    mov rdi, rax
    mov rsi, rdx
    mov rdx, rsp
    call .rw_bloom
    test eax, eax
    js .rw_bad
    mov edx, 4
    call .rw_field
    test rax, rax
    jnz .rw_bad
    mov rdi, [rsp+344]
    add rdi, [rsp+352]
    add rdi, 260
    mov [rsp+368], rdi
    mov esi, 1
    lea rdx, [rsp+280]
    call rlp_prefix
    mov [rsp+376], rax
    add rax, [rsp+368]
    mov rdx, r13
    add rdx, rax
    add rdx, 10
    sub rdx, r12
    cmp rdx, [rsp+304]
    ja .rw_bad
    cmp qword ptr [rsp+328], 0
    je .rw_inner
    lea rdi, [rax+1]
    xor esi, esi
    mov rdx, r13
    call rlp_prefix
    add r13, rax
    mov rax, [rsp+328]
    mov [r13], al
    inc r13
.rw_inner:
    mov rdi, r13
    lea rsi, [rsp+280]
    mov rcx, [rsp+376]
    rep movsb
    mov al, [rsp+336]
    stosb
    lea rsi, [rsp+264]
    mov rcx, [rsp+344]
    rep movsb
    mov word ptr [rdi], 0x01b9
    mov byte ptr [rdi+2], 0
    add rdi, 3
    mov rsi, rsp
    mov ecx, 32
    rep movsq
    mov rsi, [rsp+360]
    mov rcx, [rsp+352]
    rep movsb
    mov r13, rdi
    inc ebp
    jmp .rw_receipt
.rw_finish:
    mov rdi, r13
    sub rdi, r12
    sub rdi, 9
    mov [rsp+368], rdi
    mov esi, 1
    lea rdx, [rsp+280]
    call rlp_prefix
    lea rdi, [r12+9]
    sub rdi, rax
    mov rbx, rdi
    lea rsi, [rsp+280]
    mov rcx, rax
    rep movsb
    mov rdi, rbx
    mov rsi, [rsp+368]
    add rsi, rax
    mov edx, 1
    call receipt_verify_extended
    test eax, eax
    js .rw_bad
    mov qword ptr [rip+receipt_source_version], 69
    xor ebx, ebx
    jmp .rw_cleanup
.rw_bad:
    call receipt_release
    mov ebx, -1
.rw_cleanup:
    test r12, r12
    jz .rw_return
    mov rdi, r12
    mov rsi, [rsp+304]
    mov eax, 11
    syscall
.rw_return:
    mov eax, ebx
    add rsp, 392
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.rw_field:
    mov rdi, [rsp+312+8]
    mov rsi, [rsp+320+8]
    jmp rlp_nth
.rw_unsupported:
    sub rsp, 8
    call receipt_release
    add rsp, 8
    mov eax, -1
    ret

# Validated logs list payload,len -> fresh bloom256; malformed log => -1.
# The shared iterator enforces address20, topics<=4 each32 and byte data.
.rw_bloom:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 200
    mov r12, rdx
    mov [rsp+40], rdi
    mov [rsp+48], rsi
    mov qword ptr [rsp+64], 0
    mov rdi, r12
    xor eax, eax
    mov ecx, 32
    rep stosq
    mov rdi, rsp
    lea rsi, [rsp+96]
    call receipt_log_iter_init
.rwb_log:
    lea rdi, [rsp+96]
    lea rsi, [rsp+128]
    call receipt_log_next
    test eax, eax
    js .rwb_bad
    jz .rwb_done
    mov rdi, [rsp+128]
    mov esi, 20
    mov rdx, r12
    call receipt_bloom_add
    mov r14, [rsp+136]
    mov r15, [rsp+144]
.rwb_topic:
    test r15, r15
    jz .rwb_log
    mov rdi, r14
    mov rsi, r15
    call rlp_view
    add r14, rcx
    sub r15, rcx
    mov rdi, rax
    mov esi, 32
    mov rdx, r12
    call receipt_bloom_add
    jmp .rwb_topic
.rwb_bad:
    mov eax, -1
.rwb_done:
    add rsp, 200
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.section .note.GNU-stack,"",@progbits
