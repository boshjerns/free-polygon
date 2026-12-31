.intel_syntax noprefix
.section .text
.global chain_proof_keys, chain_proof_json

# Parse all requested keys before touching peer state. Maximum 32 keys.
chain_proof_keys:
    push r12
    push r13
    push r14
    push r15
    mov qword ptr [rip+proof_key_count], 0
    test rdi, rdi
    jz .pk_bad
    cmp qword ptr [rdi], '['
    jne .pk_bad
    mov r13, [rdi+24]
    lea r12, [rdi+32]
    lea r14, [rip+proof_keys]
    xor r15d, r15d
.pk_next:
    cmp r12, r13
    jae .pk_done
    cmp r15, 32
    jae .pk_bad
    mov rdi, r12
    mov rsi, r14
    call json_word
    test eax, eax
    js .pk_bad
    lea rax, [rip+proof_key_data]
    cmp qword ptr [r12+16], 67
    setae byte ptr [rax+r15]
    inc r15
    add r14, 32
    mov r12, [r12+24]
    jmp .pk_next
.pk_done:
    mov [rip+proof_key_count], r15
    xor eax, eax
    jmp .pk_return
.pk_bad:
    mov eax, -1
.pk_return:
    pop r15
    pop r14
    pop r13
    pop r12
    ret

# Account was just proven. Emit only hash-linked path nodes, in root-to-leaf
# order, rather than forwarding untrusted extra/range-boundary proof entries.
chain_proof_json:
    push r12
    push r13
    push r14
    lea rdi, [rip+pj_start]
    call j_text
    lea rdi, [rip+chain_address]
    mov esi, 20
    call j_data
    lea rdi, [rip+pj_account]
    call j_text
    call .pj_path
    lea rdi, [rip+pj_balance]
    call j_text
    lea rdi, [rip+chain_balance]
    mov esi, 32
    call j_quantity
    lea rdi, [rip+pj_nonce]
    call j_text
    mov rdi, [rip+chain_nonce]
    call j_u64
    lea rdi, [rip+pj_code]
    call j_text
    lea rdi, [rip+chain_code_hash]
    cmp qword ptr [rip+chain_account_exists], 0
    jne .pj_code_value
    lea rdi, [rip+pj_zero]
.pj_code_value:
    mov esi, 32
    call j_data
    lea rdi, [rip+pj_storage]
    call j_text
    lea rdi, [rip+chain_storage_root]
    cmp qword ptr [rip+chain_account_exists], 0
    jne .pj_storage_value
    lea rdi, [rip+pj_zero]
.pj_storage_value:
    mov esi, 32
    call j_data
    lea rdi, [rip+pj_proofs]
    call j_text
    xor r12d, r12d
    lea r13, [rip+proof_keys]
.pj_key:
    cmp r12, [rip+proof_key_count]
    jae .pj_end
    test r12, r12
    jz .pj_key_copy
    mov edi, ','
    call j_char
.pj_key_copy:
    mov rsi, r13
    lea rdi, [rip+chain_slot]
    mov ecx, 4
    rep movsq
    mov qword ptr [rip+mpt_path_count], 0
    call chain_storage
    test eax, eax
    js .pj_bad
    lea rdi, [rip+pj_key_start]
    call j_text
    mov rdi, r13
    mov esi, 32
    lea rax, [rip+proof_key_data]
    cmp byte ptr [rax+r12], 0
    jne .pj_key_data
    call j_quantity
    jmp .pj_key_value
.pj_key_data:
    call j_data
.pj_key_value:
    lea rdi, [rip+pj_value]
    call j_text
    lea rdi, [rip+chain_storage_value]
    mov esi, 32
    call j_quantity
    lea rdi, [rip+pj_proof]
    call j_text
    call .pj_path
    mov edi, '}'
    call j_char
    add r13, 32
    inc r12
    jmp .pj_key
.pj_end:
    lea rdi, [rip+pj_end_text]
    call j_text
    xor eax, eax
    jmp .pj_return
.pj_bad:
    mov eax, -1
.pj_return:
    pop r14
    pop r13
    pop r12
    ret
.pj_path:
    push r12
    push r13
    push r14
    lea r12, [rip+mpt_path]
    mov r13, [rip+mpt_path_count]
    xor r14d, r14d
    mov edi, '['
    call j_char
.pj_node:
    cmp r14, r13
    jae .pj_path_end
    test r14, r14
    jz .pj_node_value
    mov edi, ','
    call j_char
.pj_node_value:
    mov rdi, [r12]
    mov rsi, [r12+8]
    call j_data
    add r12, 16
    inc r14
    jmp .pj_node
.pj_path_end:
    mov edi, ']'
    call j_char
    pop r14
    pop r13
    pop r12
    ret

.section .rodata
pj_start: .asciz "{\"address\":"
pj_account: .asciz ",\"accountProof\":"
pj_balance: .asciz ",\"balance\":"
pj_nonce: .asciz ",\"nonce\":"
pj_code: .asciz ",\"codeHash\":"
pj_storage: .asciz ",\"storageHash\":"
pj_proofs: .asciz ",\"storageProof\":["
pj_key_start: .asciz "{\"key\":"
pj_value: .asciz ",\"value\":"
pj_proof: .asciz ",\"proof\":"
pj_end_text: .asciz "]}"
pj_zero: .zero 32
.section .bss
proof_key_count: .quad 0
proof_keys: .skip 32*32
proof_key_data: .skip 32
.section .note.GNU-stack,"",@progbits
