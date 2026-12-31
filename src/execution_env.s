.intel_syntax noprefix
.section .text
.global execution_environment, execution_coinbase
.global execution_author
.global execution_u256_add, execution_u256_mul64, execution_u256_sub

# aBE32 + bBE32 -> outBE32; returns carry (0/1). Exact aliasing permitted.
execution_u256_add:
    add rdi, 31
    add rsi, 31
    add rdx, 31
    mov ecx, 32
    clc
.xe_add:
    mov al, [rdi]
    adc al, [rsi]
    mov [rdx], al
    dec rdi
    dec rsi
    dec rdx
    loop .xe_add
    setc al
    movzx eax, al
    ret
# aBE32 - bBE32 -> outBE32; returns borrow (0/1).
execution_u256_sub:
    add rdi, 31
    add rsi, 31
    add rdx, 31
    mov ecx, 32
    clc
.xe_sub:
    mov al, [rdi]
    sbb al, [rsi]
    mov [rdx], al
    dec rdi
    dec rsi
    dec rdx
    loop .xe_sub
    setc al
    movzx eax, al
    ret
# BE32 * u64 -> BE32, returns nonzero on overflow. Exact aliasing permitted.
execution_u256_mul64:
    mov r8, rdx
    xor r9d, r9d
    mov ecx, 24
.xe_mul:
    mov rax, [rdi+rcx]
    bswap rax
    mul rsi
    add rax, r9
    adc rdx, 0
    mov r9, rdx
    bswap rax
    mov [r8+rcx], rax
    sub ecx, 8
    jns .xe_mul
    xor eax, eax
    test r9, r9
    setnz al
    ret

# ctx -> environment built only from root's independently pinned header.
execution_environment:
    push rbx
    push r12
    push r13
    mov r12, rdi
    lea r13, [rip+chain_state_fields]
    mov rbx, [rip+chain_state_number]
    xor eax, eax
    lea rdx, [rip+xe_forks]
.xe_revision:
    cmp rax, 8
    jae .xe_revision_done
    cmp rbx, [rdx+rax*8]
    jb .xe_revision_done
    inc rax
    jmp .xe_revision
.xe_revision_done:
    mov [r12+248], rax
    mov [r12+256+144], rbx
    lea rsi, [r12+32]
    lea rdi, [r12+256]
    mov ecx, 20
    rep movsb
    mov qword ptr [r12+256+168], 137
    mov rdi, [r13+11*16]
    mov rsi, [r13+11*16+8]
    call be_u64
    test edx, edx
    jnz .xe_bad
    mov [r12+256+152], rax
    mov rdi, [r13+9*16]
    mov rsi, [r13+9*16+8]
    call be_u64
    test edx, edx
    jnz .xe_bad
    mov [r12+256+160], rax
    mov rcx, [r13+7*16+8]
    cmp rcx, 32
    ja .xe_bad
    mov rsi, [r13+7*16]
    lea rdi, [r12+256+80+32]
    sub rdi, rcx
    rep movsb
    mov rdi, r13
    mov rsi, [rip+chain_state_field_count]
    mov rdx, rbx
    lea rcx, [r12+256+24]
    call execution_coinbase
    test eax, eax
    jnz .xe_bad
    cmp qword ptr [r12+248], 3
    jb .xe_pre_london
    cmp qword ptr [rip+chain_state_field_count], 16
    jb .xe_bad
    mov rcx, [r13+15*16+8]
    cmp rcx, 32
    ja .xe_bad
    mov rsi, [r13+15*16]
    lea rdi, [r12+256+112+32]
    sub rdi, rcx
    rep movsb
    jmp .xe_fees
.xe_pre_london:
.xe_fees:
    mov rdi, r12
    call execution_block_apply
    mov rbx, [r12+400]
    xor eax, eax
    lea rdx, [rip+xe_forks]
.xe_override_revision:
    cmp rax, 8
    jae .xe_override_revision_done
    cmp rbx, [rdx+rax*8]
    jb .xe_override_revision_done
    inc rax
    jmp .xe_override_revision
.xe_override_revision_done:
    mov [r12+248], rax
    cmp eax, 3
    jae .xe_override_london
    cmp qword ptr [r12+848], 0
    jne .xe_invalid
    jmp .xe_override_ready
.xe_override_london:
    cmp qword ptr [rip+chain_state_field_count], 16
    jae .xe_override_ready
    test qword ptr [rip+execution_block_flags], 32
    jz .xe_invalid
.xe_override_ready:
    cmp qword ptr [r12], 42
    jne .xe_check_price
    # Bor access-list simulations explicitly force all fee fields to zero.
    lea rdi, [r12+112]
    xor eax, eax
    mov ecx, 12
    rep stosq
.xe_check_price:
    mov rax, [r12+144]
    or rax, [r12+152]
    or rax, [r12+160]
    or rax, [r12+168]
    jnz .xe_fee_nonzero
    # Bor NoBaseFee: zero-price simulations also execute BASEFEE as zero.
    lea rdi, [r12+256+112]
    xor eax, eax
    mov ecx, 4
    rep stosq
    jmp .xe_copy_price
.xe_fee_nonzero:
    cmp qword ptr [r12+248], 3
    jb .xe_copy_price
    lea rsi, [r12+144]
    lea rdi, [r12+256+112]
    mov ecx, 32
    repe cmpsb
    jb .xe_invalid
    cmp qword ptr [r12+848], 0
    je .xe_copy_price
    lea rdi, [r12+256+112]
    lea rsi, [r12+176]
    lea rdx, [r12+112]
    call execution_u256_add
    test eax, eax
    jnz .xe_use_cap
    lea rsi, [r12+112]
    lea rdi, [r12+144]
    mov ecx, 32
    repe cmpsb
    jbe .xe_copy_price
.xe_use_cap:
    lea rsi, [r12+144]
    lea rdi, [r12+112]
    mov ecx, 4
    rep movsq
.xe_copy_price:
    lea rsi, [r12+112]
    lea rdi, [r12+256+48]
    mov ecx, 4
    rep movsq
    mov rdi, r12
    call execution_intrinsic
    jmp .xe_return
.xe_bad:
    mov eax, -32000
    jmp .xe_return
.xe_invalid:
    mov eax, -32602
.xe_return:
    pop r13
    pop r12
    pop rbx
    ret

# Bor author(fields16B[],count,number,out20) -> 0/-1. Rio fixed coinbase;
# earlier blocks recover the seal signer, never trust the header miner field.
# SealHash covers fields0..14, extraData without65-byte signature, and baseFee
# after Jaipur. Later optional consensus header fields are deliberately absent.
execution_coinbase:
    cmp rdx, 77414656
    jb .xb_recover
    mov rdi, rcx
    lea rsi, [rip+xe_rio_coinbase]
    mov ecx, 20
    rep movsb
    xor eax, eax
    ret
.xb_recover:
execution_author:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 360
    mov r12, rdi
    mov r13, rcx
    mov r14d, 15
    cmp rdx, 23850000
    jb .xb_count
    mov r14d, 16
.xb_count:
    cmp rsi, r14
    jb .xb_bad
    cmp qword ptr [r12+12*16+8], 65
    jb .xb_bad
    mov rax, [r12+12*16]
    add rax, [r12+12*16+8]
    sub rax, 65
    mov [rsp+344], rax
    xor ebx, ebx
    xor ebp, ebp
.xb_size:
    mov rax, rbx
    shl rax, 4
    mov r15, [r12+rax+8]
    mov rsi, [r12+rax]
    cmp ebx, 12
    jne .xb_size_value
    sub r15, 65
.xb_size_value:
    cmp r15, 1
    jne .xb_size_prefix
    cmp byte ptr [rsi], 128
    jb .xb_size_single
.xb_size_prefix:
    mov rdi, r15
    xor esi, esi
    lea rdx, [rsp+208]
    call rlp_prefix
    add rbp, rax
.xb_size_single:
    add rbp, r15
    inc ebx
    cmp rbx, r14
    jb .xb_size
    mov rdi, rsp
    call keccak_init
    mov rdi, rbp
    mov esi, 1
    lea rdx, [rsp+208]
    call rlp_prefix
    mov rdi, rsp
    lea rsi, [rsp+208]
    mov rdx, rax
    call keccak_update
    xor ebx, ebx
.xb_field:
    mov rax, rbx
    shl rax, 4
    mov r15, [r12+rax+8]
    mov rbp, [r12+rax]
    cmp ebx, 12
    jne .xb_field_value
    sub r15, 65
.xb_field_value:
    cmp r15, 1
    jne .xb_field_prefix
    cmp byte ptr [rbp], 128
    jb .xb_field_raw
.xb_field_prefix:
    mov rdi, r15
    xor esi, esi
    lea rdx, [rsp+208]
    call rlp_prefix
    mov rdi, rsp
    lea rsi, [rsp+208]
    mov rdx, rax
    call keccak_update
.xb_field_raw:
    mov rdi, rsp
    mov rsi, rbp
    mov rdx, r15
    call keccak_update
    inc ebx
    cmp rbx, r14
    jb .xb_field
    mov rdi, rsp
    lea rsi, [rsp+224]
    call keccak_digest
    lea rdi, [rsp+224]
    mov rsi, [rsp+344]
    lea rdx, [rsi+32]
    movzx ecx, byte ptr [rsi+64]
    lea r8, [rsp+256]
    call secp_recover
    test eax, eax
    jnz .xb_bad
    lea rdi, [rsp+256]
    mov esi, 64
    lea rdx, [rsp+224]
    call keccak256
    lea rsi, [rsp+236]
    mov rdi, r13
    mov ecx, 20
    rep movsb
    xor eax, eax
    jmp .xb_return
.xb_bad:
    mov eax, -1
.xb_return:
    add rsp, 360
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

.section .rodata
xe_forks: .quad 3395000,14750000,23850000,50523000,54876000,73440256,83756500,87218600
xe_rio_coinbase:
    .byte 0x7e,0xe4,0x1d,0x8a,0x25,0x64,0x10,0x00,0x66,0x1b,0x1e,0xf5,0xe6,0xae,0x8a,0x00,0x40,0x04,0x66,0xb0
.section .note.GNU-stack,"",@progbits
