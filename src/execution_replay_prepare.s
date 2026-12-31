.intel_syntax noprefix
.section .text
.global execution_replay_prepare, execution_replay_environment

# fields,count,number,env192 -> revision0..8 / -1. Parent root and execution
# header are deliberately independent: this environment is the selected block.
execution_replay_environment:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
    mov rdi, rcx
    xor eax, eax
    mov ecx, 24
    rep stosq
    cmp r13, 15
    jb .ere_bad
    mov [r15+144], r14
    mov qword ptr [r15+168], 137
    xor ebx, ebx
    lea rax, [rip+erp_forks]
.ere_revision:
    cmp ebx, 8
    jae .ere_fields
    cmp r14, [rax+rbx*8]
    jb .ere_fields
    inc ebx
    jmp .ere_revision
.ere_fields:
    mov rdi, [r12+9*16]
    mov rsi, [r12+9*16+8]
    call be_u64
    test edx, edx
    jnz .ere_bad
    mov [r15+160], rax
    mov rdi, [r12+11*16]
    mov rsi, [r12+11*16+8]
    call be_u64
    test edx, edx
    jnz .ere_bad
    mov [r15+152], rax
    mov rsi, [r12+7*16]
    mov rcx, [r12+7*16+8]
    cmp rcx, 32
    ja .ere_bad
    lea rdi, [r15+112]
    sub rdi, rcx
    rep movsb
    cmp ebx, 3
    jb .ere_coinbase
    cmp r13, 16
    jb .ere_bad
    mov rsi, [r12+15*16]
    mov rcx, [r12+15*16+8]
    cmp rcx, 32
    ja .ere_bad
    lea rdi, [r15+144]
    sub rdi, rcx
    rep movsb
.ere_coinbase:
    mov rdi, r12
    mov rsi, r13
    mov rdx, r14
    lea rcx, [r15+24]
    call execution_coinbase
    test eax, eax
    jnz .ere_bad
    mov eax, ebx
    jmp .ere_return
.ere_bad:
    mov rax, -1
.ere_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# tx_decode ctx1280,execution ctx1024,environment192,revision -> 0/errorRPC.
# Signature and canonical RLP already verified by tx_decode. All wire integers
# retain their true width; chain/fork/gas checks cannot silently truncate them.
execution_replay_prepare:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
    mov rdi, rsi
    xor eax, eax
    mov ecx, 128
    rep stosq
    mov qword ptr [rip+execution_auth_count], 0
    mov qword ptr [r13], 44
    mov [r13+248], r15
    lea rdi, [r13+256]
    mov rsi, r14
    mov ecx, 24
    rep movsq
    mov rax, [r12+16]
    cmp eax, 0x7f
    je .erp_bad
    test eax, eax
    jz .erp_chain
    cmp eax, 1
    jne .erp_type2
    cmp r15, 2
    jb .erp_bad
    jmp .erp_chain
.erp_type2:
    cmp eax, 2
    jne .erp_type4
    cmp r15, 3
    jb .erp_bad
    jmp .erp_chain
.erp_type4:
    cmp eax, 4
    jne .erp_bad
    cmp r15, 6
    jb .erp_bad
.erp_chain:
    test qword ptr [r12+24], 1
    jz .erp_nonce
    mov rax, [r12+192]
    or rax, [r12+200]
    or rax, [r12+208]
    jnz .erp_bad
    mov rax, [r12+216]
    bswap rax
    cmp rax, 137
    jne .erp_bad
.erp_nonce:
    mov rax, [r12+32]
    cmp rax, -1
    je .erp_bad
    mov [r13+24], rax
    mov rax, [r12+40]
    cmp rax, 50000000
    ja .erp_limit
    cmp qword ptr [r14+144], 80084800
    jb .erp_gas
    cmp rax, 33554432
    ja .erp_bad
.erp_gas:
    mov [r13+16], rax
    lea rsi, [r12+160]
    lea rdi, [r13+32]
    mov ecx, 20
    rep movsb
    lea rsi, [r12+160]
    lea rdi, [r13+256]
    mov ecx, 20
    rep movsb
    lea rsi, [r12+72]
    lea rdi, [r13+56]
    mov ecx, 20
    rep movsb
    mov rax, [r12+24]
    shr rax, 1
    and eax, 1
    mov [r13+840], rax
    lea rsi, [r12+224]
    lea rdi, [r13+80]
    mov ecx, 4
    rep movsq
    lea rsi, [r12+256]
    lea rdi, [r13+112]
    mov ecx, 4
    rep movsq
    lea rsi, [r12+256]
    mov ecx, 4
    rep movsq
    lea rsi, [r12+288]
    mov ecx, 4
    rep movsq
    mov rax, [r12+56]
    mov [r13+208], rax
    mov rax, [r12+64]
    mov [r13+216], rax
    cmp r15, 3
    jb .erp_lists
    lea rsi, [r13+144]
    lea rdi, [r13+368]
    mov ecx, 32
    repe cmpsb
    jb .erp_bad
    cmp qword ptr [r12+16], 2
    jb .erp_lists
    mov qword ptr [r13+848], 1
    lea rdi, [r13+368]
    lea rsi, [r13+176]
    lea rdx, [r13+112]
    call execution_u256_add
    test eax, eax
    jnz .erp_cap
    lea rsi, [r13+112]
    lea rdi, [r13+144]
    mov ecx, 32
    repe cmpsb
    jbe .erp_lists
.erp_cap:
    lea rsi, [r13+144]
    lea rdi, [r13+112]
    mov ecx, 4
    rep movsq
.erp_lists:
    lea rsi, [r13+112]
    lea rdi, [r13+304]
    mov ecx, 4
    rep movsq
    mov rdi, [r12+416]
    test rdi, rdi
    jz .erp_auth
    mov rsi, [r12+424]
    call rlp_view
    mov r14, rax
    lea r15, [rax+rdx]
    lea rbp, [rip+execution_access_entries]
    lea rbx, [rip+execution_access_keys]
.erp_access:
    cmp r14, r15
    jae .erp_auth
    cmp qword ptr [r13+224], 128
    jae .erp_limit
    mov rdi, r14
    mov rsi, r15
    sub rsi, r14
    call rlp_view
    add r14, rcx
    mov rdi, rax
    mov rsi, rdx
    call rlp_view
    mov rsi, rax
    lea rdi, [rbp]
    mov ecx, 20
    rep movsb
    lea rdi, [rax+20]
    mov rsi, r14
    sub rsi, rdi
    call rlp_view
    mov [rsp], rax
    lea rax, [rax+rdx]
    mov [rsp+8], rax
    mov [rbp+24], rbx
    mov qword ptr [rbp+32], 0
.erp_key:
    mov rdi, [rsp]
    cmp rdi, [rsp+8]
    jae .erp_access_next
    cmp qword ptr [r13+832], 512
    jae .erp_limit
    mov rsi, [rsp+8]
    sub rsi, rdi
    call rlp_view
    add [rsp], rcx
    mov rsi, rax
    mov rdi, rbx
    mov ecx, 4
    rep movsq
    add rbx, 32
    inc qword ptr [rbp+32]
    inc qword ptr [r13+832]
    jmp .erp_key
.erp_access_next:
    inc qword ptr [r13+224]
    add rbp, 48
    jmp .erp_access
.erp_auth:
    mov rdi, [r12+432]
    test rdi, rdi
    jz .erp_intrinsic
    mov rsi, [r12+440]
    call rlp_view
    mov r14, rax
    lea r15, [rax+rdx]
    lea rbp, [rip+execution_auth_records]
.erp_auth_record:
    cmp r14, r15
    jae .erp_intrinsic
    cmp qword ptr [rip+execution_auth_count], 64
    jae .erp_limit
    mov rdi, rbp
    xor eax, eax
    mov ecx, 20
    rep stosq
    mov rdi, r14
    mov rsi, r15
    sub rsi, r14
    call rlp_view
    add r14, rcx
    mov [rsp], rax
    mov [rsp+8], rdx
    xor ebx, ebx
.erp_auth_field:
    mov rdi, [rsp]
    mov rsi, [rsp+8]
    mov rdx, rbx
    call rlp_nth
    cmp ebx, 1
    je .erp_auth_address
    cmp ebx, 2
    je .erp_auth_int
    cmp ebx, 3
    je .erp_auth_int
    mov ecx, 32
    cmp ebx, 0
    je .erp_auth_word
    mov ecx, 104
    cmp ebx, 4
    je .erp_auth_word
    mov ecx, 136
.erp_auth_word:
    lea rdi, [rbp+rcx]
    sub rdi, rdx
    mov rsi, rax
    mov rcx, rdx
    rep movsb
    jmp .erp_auth_next
.erp_auth_address:
    lea rdi, [rbp+32]
    mov rsi, rax
    mov ecx, 20
    rep movsb
    jmp .erp_auth_next
.erp_auth_int:
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    mov [rbp+rbx*8+40], rax
.erp_auth_next:
    inc ebx
    cmp ebx, 6
    jb .erp_auth_field
    mov rdi, rbp
    call execution_auth_recover
    inc qword ptr [rip+execution_auth_count]
    add rbp, 160
    jmp .erp_auth_record
.erp_intrinsic:
    mov rdi, r13
    call execution_intrinsic
    test eax, eax
    jnz .erp_bad
    mov rax, [r13+16]
    cmp rax, [r13+232]
    jb .erp_bad
    cmp rax, [r13+240]
    jb .erp_bad
    xor eax, eax
    jmp .erp_return
.erp_bad:
    mov rax, -32000
    jmp .erp_return
.erp_limit:
    mov rax, -32005
.erp_return:
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.section .rodata
erp_forks: .quad 3395000,14750000,23850000,50523000,54876000,73440256,83756500,87218600
.section .note.GNU-stack,"",@progbits
