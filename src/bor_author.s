.intel_syntax noprefix
.section .text
.global bor_author_rpc

# Recover the actual Bor seal signer. This is not validator-set membership or
# consensus verification; post-Rio EVM coinbase is deliberately a separate API.
bor_author_rpc:
    push r12
    sub rsp, 32
    mov r12, rdi
    mov esi, 1
    call json_param
    test rax, rax
    jnz .ba_params
    mov rdi, r12
    xor esi, esi
    call json_param
    test rax, rax
    jz .ba_latest
    mov rdi, rax
    xor esi, esi
    cmp qword ptr [rax], 34
    jne .ba_params
    cmp qword ptr [rax+16], 68
    sete sil
    call block_select
    jmp .ba_selected
.ba_latest:
    call chain_fresh
    test eax, eax
    js .ba_unavailable
    mov rdi, [rip+eth_head_number]
    call block_by_number
.ba_selected:
    cmp rax, -32602
    je .ba_return
    cmp rax, 1
    jne .ba_unavailable
    lea rdi, [rip+block_fields]
    mov rsi, [rip+block_field_count]
    mov rdx, [rip+block_number]
    mov rcx, rsp
    call execution_author
    test eax, eax
    jnz .ba_unavailable
    mov rdi, rsp
    mov esi, 20
    call j_data
    xor eax, eax
    jmp .ba_return
.ba_params:
    mov rax, -32602
    jmp .ba_return
.ba_unavailable:
    mov rax, -32000
.ba_return:
    add rsp, 32
    pop r12
    ret
.section .note.GNU-stack,"",@progbits
