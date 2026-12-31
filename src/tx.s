.intel_syntax noprefix
.section .text
.global tx_decode, tx_json

# Caller-owned 0x500-byte context; offsets documented in private/tx-status.md.
# No allocation. Input must remain alive through JSON/EVM consumption.
# tx_decode(raw,len,ctx) -> 0, -1 malformed/signature, -2 unsupported type.
.macro TX_UINT column, offset, width=32
    movzx eax, byte ptr [r15+\column]
    shl eax, 5
    lea rdi, [r12+rax+0x1c0]
    lea rsi, [r12+\offset]
    mov edx, \width
    call .tx_uint
    test eax, eax
    js .td_bad
.endm
.macro TX_U64 column, offset
    movzx eax, byte ptr [r15+\column]
    shl eax, 5
    lea rdi, [r12+rax+0x1c0]
    call .tx_u64
    test edx, edx
    js .td_bad
    mov [r12+\offset], rax
.endm
tx_decode:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 520
    mov r12, rdx
    mov r13, rdi
    mov r14, rsi
    mov rdi, r12
    xor eax, eax
    mov ecx, 0x500/8
    rep stosq
    test r14, r14
    jz .td_bad
    cmp r14, 10485760
    ja .td_bad
    mov [r12], r13
    mov [r12+8], r14
    movzx eax, byte ptr [r13]
    lea r15, [rip+tx_legacy_map]
    cmp eax, 0xc0
    jae .td_rlp
    cmp eax, 0x80
    jae .td_bad
    lea r15, [rip+tx_access_map]
    cmp eax, 1
    je .td_typed
    lea r15, [rip+tx_dynamic_map]
    cmp eax, 2
    je .td_typed
    lea r15, [rip+tx_setcode_map]
    cmp eax, 4
    je .td_typed
    cmp eax, 0x7f
    jne .td_unsupported
.td_typed:
    mov [r12+0x10], rax
    mov qword ptr [r12+0x18], 1
    inc r13
    dec r14
.td_rlp:
    mov rdi, r13
    mov rsi, r14
    call rlp_validate
    test eax, eax
    js .td_bad
    mov rdi, r13
    mov rsi, r14
    call rlp_view
    test rax, rax
    jz .td_bad
    cmp r8d, 1
    jne .td_bad
    cmp qword ptr [r12+0x10], 0x7f
    je .td_statesync
    mov r13, rax
    mov r14, rdx
    xor ebp, ebp
.td_fields:
    test r14, r14
    jz .td_fields_done
    cmp ebp, 13
    jae .td_bad
    mov rdi, r13
    mov rsi, r14
    call rlp_view
    test rax, rax
    jz .td_bad
    mov ebx, ebp
    shl ebx, 5
    mov [r12+rbx+0x1c0], rax
    mov [r12+rbx+0x1c8], rdx
    mov [r12+rbx+0x1d0], r13
    mov [r12+rbx+0x1d8], rcx
    add r13, rcx
    sub r14, rcx
    inc ebp
    jmp .td_fields
.td_fields_done:
    movzx eax, byte ptr [r15+13]
    add eax, 3
    cmp eax, ebp
    jne .td_bad
    TX_U64 1, 0x20
    TX_U64 4, 0x28
    TX_UINT 2, 0x100
    TX_UINT 6, 0xe0
    TX_UINT 10, 0x140
    TX_UINT 11, 0x160
    TX_UINT 12, 0x180

    # Destination is either 20 bytes or empty (creation except type4).
    movzx eax, byte ptr [r15+5]
    shl eax, 5
    lea rbx, [r12+rax+0x1c0]
    mov rax, [rbx+16]
    cmp byte ptr [rax], 0xc0
    jae .td_bad
    mov rcx, [rbx+8]
    test rcx, rcx
    jnz .td_destination
    cmp qword ptr [r12+0x10], 4
    je .td_bad
    or qword ptr [r12+0x18], 2
    jmp .td_data
.td_destination:
    cmp rcx, 20
    jne .td_bad
    mov rsi, [rbx]
    lea rdi, [r12+0x48]
    rep movsb
.td_data:
    movzx eax, byte ptr [r15+7]
    shl eax, 5
    lea rbx, [r12+rax+0x1c0]
    mov rax, [rbx+16]
    cmp byte ptr [rax], 0xc0
    jae .td_bad
    mov rax, [rbx]
    mov [r12+0x38], rax
    mov rax, [rbx+8]
    mov [r12+0x40], rax
    cmp qword ptr [r12+0x10], 0
    je .td_legacy_v
    TX_UINT 0, 0xc0
    TX_U64 10, 0x30
    cmp qword ptr [r12+0x30], 1
    ja .td_bad
    movzx eax, byte ptr [r15+8]
    shl eax, 5
    lea rbx, [r12+rax+0x1c0]
    mov rdi, [rbx+16]
    mov rsi, [rbx+24]
    mov [r12+0x1a0], rdi
    mov [r12+0x1a8], rsi
    call .tx_access_validate
    test eax, eax
    js .td_bad
    cmp qword ptr [r12+0x10], 1
    je .td_signature
    TX_UINT 3, 0x120
    lea rdi, [r12+0x120]
    lea rsi, [r12+0x100]
    call .tx_be_cmp
    test eax, eax
    jg .td_bad
    cmp qword ptr [r12+0x10], 4
    jne .td_signature
    movzx eax, byte ptr [r15+9]
    shl eax, 5
    lea rbx, [r12+rax+0x1c0]
    mov rdi, [rbx+16]
    mov rsi, [rbx+24]
    mov [r12+0x1b0], rdi
    mov [r12+0x1b8], rsi
    call .tx_auth_validate
    test eax, eax
    js .td_bad
    jmp .td_signature
.td_legacy_v:
    lea rdi, [r12+0x140]
    lea rsi, [rsp+256]
    call be256_to_le
    mov rax, [rsp+264]
    or rax, [rsp+272]
    or rax, [rsp+280]
    jnz .td_protected
    mov rax, [rsp+256]
    cmp rax, 27
    je .td_unprotected
    cmp rax, 28
    je .td_unprotected
    cmp rax, 35
    jb .td_bad
.td_protected:
    or qword ptr [r12+0x18], 1
    sub qword ptr [rsp+256], 35
    sbb qword ptr [rsp+264], 0
    sbb qword ptr [rsp+272], 0
    sbb qword ptr [rsp+280], 0
    mov rax, [rsp+256]
    and eax, 1
    mov [r12+0x30], rax
    shr qword ptr [rsp+280], 1
    rcr qword ptr [rsp+272], 1
    rcr qword ptr [rsp+264], 1
    rcr qword ptr [rsp+256], 1
    lea rdi, [rsp+256]
    lea rsi, [r12+0xc0]
    call le256_to_be
    jmp .td_signature
.td_unprotected:
    sub rax, 27
    mov [r12+0x30], rax
.td_signature:
    lea rdi, [r12+0x180]
    lea rsi, [rip+tx_half_n_be]
    call .tx_be_cmp
    test eax, eax
    jg .td_bad
    # Reconstruct only the outer signing envelope; inner fields stay byte-exact.
    mov rax, [r12+0x1d0]
    mov [r12+0x370], rax
    movzx edx, byte ptr [r15+10]
    shl edx, 5
    mov rdx, [r12+rdx+0x1d0]
    sub rdx, rax
    mov [r12+0x378], rdx
    xor r14d, r14d
    cmp qword ptr [r12+0x10], 0
    jne .td_hash_start
    test byte ptr [r12+0x18], 1
    jz .td_hash_start
    lea rdi, [r12+0xc0]
    mov esi, 32
.td_chain_trim:
    test rsi, rsi
    jz .td_chain_encode
    cmp byte ptr [rdi], 0
    jne .td_chain_encode
    inc rdi
    dec rsi
    jmp .td_chain_trim
.td_chain_encode:
    lea rdx, [rsp+256]
    call rlp_bytes
    mov word ptr [rsp+rax+256], 0x8080
    lea r14, [rax+2]
.td_hash_start:
    mov rdi, rsp
    call keccak_init
    cmp qword ptr [r12+0x10], 0
    je .td_hash_prefix
    mov rdi, rsp
    lea rsi, [r12+0x10]
    mov edx, 1
    call keccak_update
.td_hash_prefix:
    mov rdi, [r12+0x378]
    add rdi, r14
    mov esi, 1
    lea rdx, [rsp+208]
    call rlp_prefix
    mov rdi, rsp
    lea rsi, [rsp+208]
    mov rdx, rax
    call keccak_update
    mov rdi, rsp
    mov rsi, [r12+0x370]
    mov rdx, [r12+0x378]
    call keccak_update
    test r14, r14
    jz .td_hash_done
    mov rdi, rsp
    lea rsi, [rsp+256]
    mov rdx, r14
    call keccak_update
.td_hash_done:
    mov rdi, rsp
    lea rsi, [r12+0x80]
    call keccak_digest
    mov rdi, [r12]
    mov rsi, [r12+8]
    lea rdx, [r12+0x60]
    call keccak256
    lea rdi, [r12+0x60]
    lea rsi, [r12+0xa0]
    call tx_sender_get
    test eax, eax
    jnz .td_decoded
    lea rdi, [r12+0x80]
    lea rsi, [r12+0x160]
    lea rdx, [r12+0x180]
    mov rcx, [r12+0x30]
    lea r8, [rsp+320]
    call secp_recover
    test eax, eax
    js .td_bad
    lea rdi, [rsp+320]
    mov esi, 64
    lea rdx, [rsp+384]
    call keccak256
    lea rsi, [rsp+396]
    lea rdi, [r12+0xa0]
    mov ecx, 20
    rep movsb
    lea rdi, [r12+0x60]
    lea rsi, [r12+0xa0]
    call tx_sender_put
    jmp .td_decoded
.td_raw_hash:
    mov rdi, [r12]
    mov rsi, [r12+8]
    lea rdx, [r12+0x60]
    call keccak256
.td_decoded:
    xor eax, eax
    jmp .td_return
.td_statesync:
    mov rdi, rax
    mov rsi, rdx
    call .tx_state_validate
    test eax, eax
    js .td_bad
    mov qword ptr [r12+0x18], 4
    mov rax, [r12]
    mov [r12+0x38], rax
    jmp .td_raw_hash
.td_unsupported:
    mov eax, -2
    jmp .td_return
.td_bad:
    mov eax, -1
.td_return:
    add rsp, 520
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# Field record -> canonical integer BE32; width <=32.
.tx_uint:
    mov r8, [rdi]
    mov r9, [rdi+8]
    mov rax, [rdi+16]
    cmp byte ptr [rax], 0xc0
    jae .tu_bad
    cmp r9, rdx
    ja .tu_bad
    test r9, r9
    jz .tu_copy
    cmp byte ptr [r8], 0
    je .tu_bad
.tu_copy:
    mov rdi, rsi
    xor eax, eax
    mov ecx, 4
    rep stosq
    sub rdi, r9
    mov rsi, r8
    mov rcx, r9
    rep movsb
    xor eax, eax
    ret
.tu_bad:
    mov eax, -1
    ret
.tx_u64:
    mov rax, [rdi+16]
    cmp byte ptr [rax], 0xc0
    jae .t64_bad
    mov rsi, [rdi+8]
    mov rdi, [rdi]
    jmp be_u64
.t64_bad:
    mov edx, -1
    ret
.tx_be_cmp:
    xor ecx, ecx
.tbc_loop:
    mov rax, [rdi+rcx]
    mov rdx, [rsi+rcx]
    bswap rax
    bswap rdx
    cmp rax, rdx
    jb .tbc_less
    ja .tbc_greater
    add ecx, 8
    cmp ecx, 32
    jb .tbc_loop
    xor eax, eax
    ret
.tbc_less:
    mov eax, -1
    ret
.tbc_greater:
    mov eax, 1
    ret

# Access list: [[address20,[key32...]], ...]. Preserve exact order/duplicates.
.tx_access_validate:
    push rbx
    push r12
    push r13
    push r14
    push r15
    call rlp_view
    test rax, rax
    jz .tav_bad
    cmp r8d, 1
    jne .tav_bad
    mov r12, rax
    mov r13, rdx
.tav_tuple:
    test r13, r13
    jz .tav_ok
    mov rdi, r12
    mov rsi, r13
    call rlp_view
    cmp r8d, 1
    jne .tav_bad
    add r12, rcx
    sub r13, rcx
    mov r14, rax
    mov r15, rdx
    mov rdi, r14
    mov rsi, r15
    call rlp_view
    test r8d, r8d
    jnz .tav_bad
    cmp rdx, 20
    jne .tav_bad
    add r14, rcx
    sub r15, rcx
    mov rdi, r14
    mov rsi, r15
    call rlp_view
    test rax, rax
    jz .tav_bad
    cmp r8d, 1
    jne .tav_bad
    cmp rcx, r15
    jne .tav_bad
    mov r14, rax
    mov r15, rdx
.tav_key:
    test r15, r15
    jz .tav_tuple
    mov rdi, r14
    mov rsi, r15
    call rlp_view
    test r8d, r8d
    jnz .tav_bad
    cmp rdx, 32
    jne .tav_bad
    add r14, rcx
    sub r15, rcx
    jmp .tav_key
.tav_ok:
    xor eax, eax
    jmp .tav_return
.tav_bad:
    mov eax, -1
.tav_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# Authorization fields are width-checked, not signature-validated: invalid
# authorizations are skipped during EIP-7702 execution, not invalid envelopes.
.tx_auth_validate:
    push rbx
    push r12
    push r13
    push r14
    push r15
    call rlp_view
    test rax, rax
    jz .tau_bad
    cmp r8d, 1
    jne .tau_bad
    test rdx, rdx
    jz .tau_bad
    mov r12, rax
    mov r13, rdx
.tau_tuple:
    test r13, r13
    jz .tau_ok
    mov rdi, r12
    mov rsi, r13
    call rlp_view
    cmp r8d, 1
    jne .tau_bad
    add r12, rcx
    sub r13, rcx
    mov r14, rax
    mov r15, rdx
    xor ebx, ebx
.tau_field:
    cmp ebx, 6
    je .tau_end_tuple
    mov rdi, r14
    mov rsi, r15
    call rlp_view
    test rax, rax
    jz .tau_bad
    test r8d, r8d
    jnz .tau_bad
    add r14, rcx
    sub r15, rcx
    cmp ebx, 1
    je .tau_address
    mov ecx, 32
    cmp ebx, 2
    jne .tau_parity
    mov ecx, 8
.tau_parity:
    cmp ebx, 3
    jne .tau_integer
    mov ecx, 1
.tau_integer:
    cmp rdx, rcx
    ja .tau_bad
    test rdx, rdx
    jz .tau_next
    cmp byte ptr [rax], 0
    je .tau_bad
    jmp .tau_next
.tau_address:
    cmp rdx, 20
    jne .tau_bad
.tau_next:
    inc ebx
    jmp .tau_field
.tau_end_tuple:
    test r15, r15
    jnz .tau_bad
    jmp .tau_tuple
.tau_ok:
    xor eax, eax
    jmp .tau_return
.tau_bad:
    mov eax, -1
.tau_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# Post-Madhugiri genuine typed state-sync body entries: [[id,contract,data,l1hash]].
# Pre-Madhugiri virtual RPC transactions are not part of the body and are not
# manufactured by this decoder. Public RPC zero fields are protocol semantics.
.tx_state_validate:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13, rsi
.tsv_tuple:
    test r13, r13
    jz .tsv_ok
    mov rdi, r12
    mov rsi, r13
    call rlp_view
    cmp r8d, 1
    jne .tsv_bad
    add r12, rcx
    sub r13, rcx
    mov r14, rax
    mov r15, rdx
    xor ebx, ebx
.tsv_field:
    cmp ebx, 4
    je .tsv_end_tuple
    mov rdi, r14
    mov rsi, r15
    call rlp_view
    test rax, rax
    jz .tsv_bad
    test r8d, r8d
    jnz .tsv_bad
    add r14, rcx
    sub r15, rcx
    test ebx, ebx
    jnz .tsv_other
    cmp rdx, 8
    ja .tsv_bad
    test rdx, rdx
    jz .tsv_next
    cmp byte ptr [rax], 0
    je .tsv_bad
    jmp .tsv_next
.tsv_other:
    cmp ebx, 1
    jne .tsv_hash
    cmp rdx, 20
    jne .tsv_bad
.tsv_hash:
    cmp ebx, 3
    jne .tsv_next
    cmp rdx, 32
    jne .tsv_bad
.tsv_next:
    inc ebx
    jmp .tsv_field
.tsv_end_tuple:
    test r15, r15
    jnz .tsv_bad
    jmp .tsv_tuple
.tsv_ok:
    xor eax, eax
    jmp .tsv_return
.tsv_bad:
    mov eax, -1
.tsv_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.macro TJ_TEXT name
    lea rdi, [rip+\name]
    call j_text
.endm
.macro TJ_DATA name, offset, count
    TJ_TEXT \name
    lea rdi, [r12+\offset]
    mov esi, \count
    call j_data
.endm
.macro TJ_WORD name, offset
    TJ_TEXT \name
    lea rdi, [r12+\offset]
    mov esi, 32
    call j_quantity
.endm
.macro TJ_U64 name, offset
    TJ_TEXT \name
    mov rdi, [r12+\offset]
    call j_u64
.endm

# tx_json(ctx, block_context_or_NULL) -> 0/-1; bounded writer already initialized.
# block_context: hash32, numberu64, indexu64, optional baseFeeBE32 pointer.
tx_json:
    push rbx
    push r12
    push r13
    sub rsp, 32
    mov r12, rdi
    mov r13, rsi
    TJ_TEXT tj_blockhash
    test r13, r13
    jz .tj_pending
    mov rdi, r13
    mov esi, 32
    call j_data
    TJ_TEXT tj_blocknumber
    mov rdi, [r13+32]
    call j_u64
    TJ_TEXT tj_index
    mov rdi, [r13+40]
    call j_u64
    jmp .tj_common
.tj_pending:
    TJ_TEXT tj_null
    TJ_TEXT tj_blocknumber
    TJ_TEXT tj_null
    TJ_TEXT tj_index
    TJ_TEXT tj_null
.tj_common:
    TJ_DATA tj_hash, 0x60, 32
    TJ_DATA tj_from, 0xa0, 20
    TJ_U64 tj_nonce, 0x20
    TJ_U64 tj_gas, 0x28
    TJ_TEXT tj_to
    test byte ptr [r12+0x18], 2
    jnz .tj_creation
    lea rdi, [r12+0x48]
    mov esi, 20
    call j_data
    jmp .tj_value
.tj_creation:
    TJ_TEXT tj_null
.tj_value:
    TJ_WORD tj_value, 0xe0
    TJ_TEXT tj_input
    mov rdi, [r12+0x38]
    mov rsi, [r12+0x40]
    call j_data
    TJ_U64 tj_type, 0x10
    TJ_WORD tj_v, 0x140
    TJ_WORD tj_r, 0x160
    TJ_WORD tj_s, 0x180
    TJ_TEXT tj_gasprice
    cmp qword ptr [r12+0x10], 2
    je .tj_effective_fee
    cmp qword ptr [r12+0x10], 4
    jne .tj_fee_cap
.tj_effective_fee:
    test r13, r13
    jz .tj_fee_cap
    mov r8, [r13+48]
    test r8, r8
    jz .tj_fee_cap
    mov ebx, 31
    clc
.tj_fee_add:
    mov al, [r12+rbx+0x120]
    adc al, [r8+rbx]
    mov [rsp+rbx], al
    dec ebx
    jns .tj_fee_add
    jc .tj_fee_cap
    mov rdi, rsp
    lea rsi, [r12+0x100]
    call .tx_be_cmp
    test eax, eax
    jg .tj_fee_cap
    mov rdi, rsp
    jmp .tj_fee_write
.tj_fee_cap:
    lea rdi, [r12+0x100]
.tj_fee_write:
    mov esi, 32
    call j_quantity
    cmp qword ptr [r12+0x10], 0x7f
    je .tj_system
    cmp qword ptr [r12+0x10], 0
    jne .tj_typed
    mov rax, [r12+0xc0]
    or rax, [r12+0xc8]
    or rax, [r12+0xd0]
    or rax, [r12+0xd8]
    jz .tj_close
    TJ_WORD tj_chainid, 0xc0
    jmp .tj_close
.tj_typed:
    TJ_WORD tj_chainid, 0xc0
    TJ_U64 tj_parity, 0x30
    TJ_TEXT tj_access
    mov rdi, [r12+0x1a0]
    mov rsi, [r12+0x1a8]
    call .tx_access_json
    cmp qword ptr [r12+0x10], 1
    je .tj_close
    TJ_WORD tj_feecap, 0x100
    TJ_WORD tj_tipcap, 0x120
    cmp qword ptr [r12+0x10], 4
    jne .tj_close
    TJ_TEXT tj_auth
    mov rdi, [r12+0x1b0]
    mov rsi, [r12+0x1b8]
    call .tx_auth_json
    jmp .tj_close
.tj_system:
    TJ_U64 tj_parity, 0x30
    TJ_WORD tj_feecap, 0x100
    TJ_WORD tj_tipcap, 0x120
.tj_close:
    mov edi, 125
    call j_char
    call j_finish
    test rax, rax
    mov eax, 0
    jns .tj_return
    mov eax, -1
.tj_return:
    add rsp, 32
    pop r13
    pop r12
    pop rbx
    ret

.tx_access_json:
    push rbx
    push r12
    push r13
    push r14
    push r15
    call rlp_view
    mov r12, rax
    mov r13, rdx
    mov edi, 91
    call j_char
    xor ebx, ebx
.taj_tuple:
    test r13, r13
    jz .taj_end
    test ebx, ebx
    jz .taj_first
    mov edi, 44
    call j_char
.taj_first:
    mov ebx, 1
    mov rdi, r12
    mov rsi, r13
    call rlp_view
    add r12, rcx
    sub r13, rcx
    mov r14, rax
    mov r15, rdx
    TJ_TEXT tj_address_open
    mov rdi, r14
    mov rsi, r15
    call rlp_view
    add r14, rcx
    sub r15, rcx
    mov rdi, rax
    mov rsi, rdx
    call j_data
    TJ_TEXT tj_keys_open
    mov rdi, r14
    mov rsi, r15
    call rlp_view
    mov r14, rax
    mov r15, rdx
.taj_key:
    test r15, r15
    jz .taj_tuple_end
    mov rdi, r14
    mov rsi, r15
    call rlp_view
    add r14, rcx
    sub r15, rcx
    mov rdi, rax
    mov rsi, rdx
    call j_data
    test r15, r15
    jz .taj_tuple_end
    mov edi, 44
    call j_char
    jmp .taj_key
.taj_tuple_end:
    TJ_TEXT tj_keys_close
    jmp .taj_tuple
.taj_end:
    mov edi, 93
    call j_char
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.tx_auth_json:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    call rlp_view
    mov r12, rax
    mov r13, rdx
    mov edi, 91
    call j_char
    xor ebx, ebx
.tuj_tuple:
    test r13, r13
    jz .tuj_end
    test ebx, ebx
    jz .tuj_first
    mov edi, 44
    call j_char
.tuj_first:
    mov ebx, 1
    mov rdi, r12
    mov rsi, r13
    call rlp_view
    add r12, rcx
    sub r13, rcx
    mov r14, rax
    mov r15, rdx
    xor ebp, ebp
.tuj_field:
    lea rax, [rip+tj_auth_names]
    movsxd rdi, dword ptr [rax+rbp*4]
    add rdi, rax
    call j_text
    mov rdi, r14
    mov rsi, r15
    call rlp_view
    add r14, rcx
    sub r15, rcx
    mov rdi, rax
    mov rsi, rdx
    cmp ebp, 1
    je .tuj_address
    call j_quantity
    jmp .tuj_next
.tuj_address:
    call j_data
.tuj_next:
    inc ebp
    cmp ebp, 6
    jb .tuj_field
    mov edi, 125
    call j_char
    jmp .tuj_tuple
.tuj_end:
    mov edi, 93
    call j_char
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

.section .rodata
# chain,nonce,fee,tip,gas,to,value,input,access,auth,v,r,s,unsigned_count
tx_legacy_map:  .byte 255,0,1,255,2,3,4,5,255,255,6,7,8,6
tx_access_map:  .byte 0,1,2,255,3,4,5,6,7,255,8,9,10,8
tx_dynamic_map: .byte 0,1,3,2,4,5,6,7,8,255,9,10,11,9
tx_setcode_map: .byte 0,1,3,2,4,5,6,7,8,9,10,11,12,10
tx_half_n_be:
    .byte 0x7f,0xff,0xff,0xff,0xff,0xff,0xff,0xff
    .byte 0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff
    .byte 0x5d,0x57,0x6e,0x73,0x57,0xa4,0x50,0x1d
    .byte 0xdf,0xe9,0x2f,0x46,0x68,0x1b,0x20,0xa0
tj_blockhash: .asciz "{\"blockHash\":"
tj_blocknumber: .asciz ",\"blockNumber\":"
tj_index: .asciz ",\"transactionIndex\":"
tj_hash: .asciz ",\"hash\":"
tj_from: .asciz ",\"from\":"
tj_nonce: .asciz ",\"nonce\":"
tj_gas: .asciz ",\"gas\":"
tj_to: .asciz ",\"to\":"
tj_value: .asciz ",\"value\":"
tj_input: .asciz ",\"input\":"
tj_type: .asciz ",\"type\":"
tj_v: .asciz ",\"v\":"
tj_r: .asciz ",\"r\":"
tj_s: .asciz ",\"s\":"
tj_chainid: .asciz ",\"chainId\":"
tj_parity: .asciz ",\"yParity\":"
tj_gasprice: .asciz ",\"gasPrice\":"
tj_feecap: .asciz ",\"maxFeePerGas\":"
tj_tipcap: .asciz ",\"maxPriorityFeePerGas\":"
tj_access: .asciz ",\"accessList\":"
tj_auth: .asciz ",\"authorizationList\":"
tj_null: .asciz "null"
tj_address_open: .asciz "{\"address\":"
tj_keys_open: .asciz ",\"storageKeys\":["
tj_keys_close: .asciz "]}"
tj_auth_chain: .asciz "{\"chainId\":"
tj_auth_address: .asciz ",\"address\":"
tj_auth_names:
    .long tj_auth_chain-tj_auth_names,tj_auth_address-tj_auth_names
    .long tj_nonce-tj_auth_names,tj_parity-tj_auth_names
    .long tj_r-tj_auth_names,tj_s-tj_auth_names
.section .note.GNU-stack,"",@progbits
