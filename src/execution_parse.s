.intel_syntax noprefix
.section .text
.global execution_parse, execution_intrinsic, execution_quantity
.global execution_access_entries, execution_access_keys

# Serialized request parser. ctx is caller-owned 1024 bytes; data/access arrays
# live until the next parse. No state or network reads are performed here.
# Offsets: gas16,nonce24,from32,to56,value80,price112,cap144,tip176,
# input208/216,access count224,intrinsic232,floor240,revision248,env256,
# key count832,creation840,fee style848,known field tokens896..1023.
execution_parse:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov r12, rsi
    mov r13, rdi
    mov rdi, rsi
    xor eax, eax
    mov ecx, 128
    rep stosq
    mov qword ptr [r12+16], 50000000
    mov qword ptr [r12+840], 1
    mov qword ptr [rip+execution_auth_count], 0
    lea rax, [rip+execution_input]
    mov [r12+208], rax
    test r13, r13
    jz .xp_invalid
    cmp qword ptr [r13], 123
    jne .xp_invalid
    mov r14, [r13+24]
    add r13, 32
.xp_field:
    cmp r13, r14
    jae .xp_values
    mov r15, [r13+24]
    xor ebx, ebx
    lea rbp, [rip+xp_names]
.xp_find:
    mov rdi, r13
    movsxd rsi, dword ptr [rbp+rbx*4]
    add rsi, rbp
    call json_streq
    test eax, eax
    jnz .xp_found
    inc ebx
    cmp ebx, 16
    jb .xp_find
    jmp .xp_next
.xp_found:
    bt [r12+8], rbx
    jc .xp_invalid
    bts [r12+8], rbx
    cmp qword ptr [r15], 110
    je .xp_next
    mov [r12+896+rbx*8], r15
.xp_next:
    mov r13, [r15+24]
    jmp .xp_field
.xp_values:
    mov rdi, [r12+896]
    test rdi, rdi
    jz .xp_to
    lea rsi, [r12+32]
    mov edx, 20
    call json_hex
    cmp rax, 20
    jne .xp_invalid
.xp_to:
    mov rdi, [r12+904]
    test rdi, rdi
    jz .xp_gas
    lea rsi, [r12+56]
    mov edx, 20
    call json_hex
    cmp rax, 20
    jne .xp_invalid
    mov qword ptr [r12+840], 0
.xp_gas:
    mov rdi, [r12+912]
    test rdi, rdi
    jz .xp_fee
    call json_u64
    test edx, edx
    jnz .xp_invalid
    cmp rax, 50000000
    ja .xp_limit
    mov [r12+16], rax
.xp_fee:
    mov rdi, [r12+920]
    test rdi, rdi
    jz .xp_dynamic
    cmp qword ptr [r12+928], 0
    jne .xp_invalid
    cmp qword ptr [r12+936], 0
    jne .xp_invalid
    lea rsi, [r12+112]
    call execution_quantity
    test eax, eax
    jnz .xp_invalid
    lea rsi, [r12+112]
    lea rdi, [r12+144]
    mov ecx, 4
    rep movsq
    lea rsi, [r12+112]
    lea rdi, [r12+176]
    mov ecx, 4
    rep movsq
    jmp .xp_value
.xp_dynamic:
    mov rdi, [r12+928]
    mov rax, [r12+936]
    or rax, rdi
    jz .xp_value
    mov qword ptr [r12+848], 1
    test rdi, rdi
    jz .xp_tip
    lea rsi, [r12+144]
    call execution_quantity
    test eax, eax
    jnz .xp_invalid
.xp_tip:
    mov rdi, [r12+936]
    test rdi, rdi
    jz .xp_check_tip
    lea rsi, [r12+176]
    call execution_quantity
    test eax, eax
    jnz .xp_invalid
.xp_check_tip:
    lea rsi, [r12+144]
    lea rdi, [r12+176]
    mov ecx, 32
    repe cmpsb
    jb .xp_invalid
.xp_value:
    mov rdi, [r12+944]
    test rdi, rdi
    jz .xp_data
    lea rsi, [r12+80]
    call execution_quantity
    test eax, eax
    jnz .xp_invalid
.xp_data:
    mov rdi, [r12+952]
    test rdi, rdi
    jz .xp_input
    lea rsi, [rip+execution_input]
    mov edx, 131072
    call json_hex
    test rax, rax
    js .xp_invalid
    mov [r12+216], rax
.xp_input:
    mov rdi, [r12+960]
    test rdi, rdi
    jz .xp_nonce
    lea rsi, [rip+execution_input]
    cmp qword ptr [r12+952], 0
    je .xp_decode_input
    lea rsi, [rip+execution_input_second]
.xp_decode_input:
    mov edx, 131072
    call json_hex
    test rax, rax
    js .xp_invalid
    cmp qword ptr [r12+952], 0
    je .xp_store_input
    cmp rax, [r12+216]
    jne .xp_invalid
    test rax, rax
    jz .xp_nonce
    lea rdi, [rip+execution_input]
    lea rsi, [rip+execution_input_second]
    mov rdx, rax
    call bytes_equal
    test eax, eax
    jz .xp_invalid
    jmp .xp_nonce
.xp_store_input:
    mov [r12+216], rax
.xp_nonce:
    mov rdi, [r12+968]
    test rdi, rdi
    jz .xp_chain
    call json_u64
    test edx, edx
    jnz .xp_invalid
    mov [r12+24], rax
.xp_chain:
    mov rdi, [r12+976]
    test rdi, rdi
    jz .xp_type
    call json_u64
    test edx, edx
    jnz .xp_invalid
    cmp rax, 137
    jne .xp_invalid
.xp_type:
    mov rdi, [r12+992]
    test rdi, rdi
    jz .xp_unsupported
    call json_u64
    test edx, edx
    jnz .xp_invalid
    cmp rax, 4
    ja .xp_unsupported_error
    cmp rax, 3
    je .xp_unsupported_error
.xp_unsupported:
    mov rax, [r12+1008]
    or rax, [r12+1016]
    jnz .xp_unsupported_error
    mov rdi, [r12+1000]
    call execution_auth_parse
    test eax, eax
    jnz .xp_return
    cmp qword ptr [rip+execution_auth_count], 0
    je .xp_access
    cmp qword ptr [r12+840], 0
    jne .xp_invalid
.xp_access:
    mov rdi, [r12+984]
    test rdi, rdi
    jz .xp_ok
    mov rsi, r12
    call execution_access_parse
    jmp .xp_return
.xp_ok:
    xor eax, eax
    jmp .xp_return
.xp_invalid:
    mov eax, -32602
    jmp .xp_return
.xp_unsupported_error:
    mov eax, -32000
    jmp .xp_return
.xp_limit:
    mov eax, -32005
.xp_return:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# Unlike json_word this only accepts a canonical Ethereum QUANTITY.
execution_quantity:
    test rdi, rdi
    jz .xq_bad
    cmp qword ptr [rdi], 34
    jne .xq_bad
    cmp qword ptr [rdi+16], 5
    jbe json_word
    mov rax, [rdi+8]
    cmp byte ptr [rax+3], 48
    je .xq_bad
    jmp json_word
.xq_bad:
    mov eax, -1
    ret

# Parsed access entries are address20,padding4,key pointer8,count8,padding8.
# Duplicates are retained for intrinsic charging; host warmth is a set.
execution_access_parse:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40
    mov r12, rsi
    cmp qword ptr [rdi], 91
    jne .xa_bad
    mov r14, [rdi+24]
    lea r13, [rdi+32]
    lea r15, [rip+execution_access_entries]
.xa_entry:
    cmp r13, r14
    jae .xa_ok
    cmp qword ptr [r12+224], 128
    jae .xa_limit
    cmp qword ptr [r13], 123
    jne .xa_bad
    mov rax, [r13+24]
    mov [rsp], rax
    mov qword ptr [rsp+8], 0
    mov qword ptr [rsp+16], 0
    mov qword ptr [rsp+24], 0
    lea rbp, [r13+32]
.xa_fields:
    cmp rbp, [rsp]
    jae .xa_decode
    mov rbx, [rbp+24]
    mov rdi, rbp
    lea rsi, [rip+xa_address]
    call json_streq
    test eax, eax
    jz .xa_find_keys
    bts qword ptr [rsp+24], 0
    jc .xa_bad
    mov [rsp+8], rbx
    jmp .xa_next_field
.xa_find_keys:
    mov rdi, rbp
    lea rsi, [rip+xa_keys]
    call json_streq
    test eax, eax
    jz .xa_next_field
    bts qword ptr [rsp+24], 1
    jc .xa_bad
    cmp qword ptr [rbx], 110
    je .xa_next_field
    mov [rsp+16], rbx
.xa_next_field:
    mov rbp, [rbx+24]
    jmp .xa_fields
.xa_decode:
    mov rdi, [rsp+8]
    mov rsi, r15
    mov edx, 20
    call json_hex
    cmp rax, 20
    jne .xa_bad
    mov rax, [r12+832]
    shl rax, 5
    lea rbx, [rip+execution_access_keys]
    add rbx, rax
    mov [r15+24], rbx
    mov qword ptr [r15+32], 0
    mov rbp, [rsp+16]
    test rbp, rbp
    jz .xa_next_entry
    cmp qword ptr [rbp], 91
    jne .xa_bad
    mov rax, [rbp+24]
    mov [rsp+32], rax
    add rbp, 32
.xa_key:
    cmp rbp, [rsp+32]
    jae .xa_next_entry
    cmp qword ptr [r12+832], 512
    jae .xa_limit
    mov rdi, rbp
    mov rsi, rbx
    mov edx, 32
    call json_hex
    cmp rax, 32
    jne .xa_bad
    inc qword ptr [r12+832]
    inc qword ptr [r15+32]
    add rbx, 32
    mov rbp, [rbp+24]
    jmp .xa_key
.xa_next_entry:
    inc qword ptr [r12+224]
    add r15, 48
    mov r13, [rsp]
    jmp .xa_entry
.xa_ok:
    xor eax, eax
    jmp .xa_return
.xa_bad:
    mov eax, -32602
    jmp .xa_return
.xa_limit:
    mov eax, -32005
.xa_return:
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# Revision must already be selected. Intrinsic and EIP-7623 floor in ctx.
execution_intrinsic:
    mov eax, 21000
    cmp qword ptr [rdi+840], 0
    je .xi_data
    mov eax, 53000
    cmp qword ptr [rdi+248], 4
    jb .xi_data
    cmp qword ptr [rdi+216], 49152
    ja .xi_invalid
    mov rcx, [rdi+216]
    add rcx, 31
    shr rcx, 5
    lea rax, [rax+rcx*2]
.xi_data:
    mov rsi, [rdi+208]
    mov rcx, [rdi+216]
    xor r8d, r8d
    mov edx, 16
    cmp qword ptr [rdi+248], 0
    jne .xi_byte
    mov edx, 68
.xi_byte:
    test rcx, rcx
    jz .xi_access
    cmp byte ptr [rsi], 0
    je .xi_zero
    add rax, rdx
    add r8, 4
    jmp .xi_next
.xi_zero:
    add rax, 4
    inc r8
.xi_next:
    inc rsi
    dec rcx
    jmp .xi_byte
.xi_access:
    mov rcx, [rdi+224]
    test rcx, rcx
    jz .xi_floor
    cmp qword ptr [rdi+248], 2
    jb .xi_invalid
    imul rcx, rcx, 2400
    add rax, rcx
    imul rcx, [rdi+832], 1900
    add rax, rcx
.xi_floor:
    mov rcx, [rip+execution_auth_count]
    test rcx, rcx
    jz .xi_auth_done
    cmp qword ptr [rdi+248], 6
    jb .xi_invalid
    imul rcx, rcx, 25000
    add rax, rcx
.xi_auth_done:
    mov [rdi+232], rax
    mov qword ptr [rdi+240], 0
    cmp qword ptr [rdi+248], 6
    jb .xi_ok
    imul r8, r8, 10
    add r8, 21000
    mov [rdi+240], r8
.xi_ok:
    xor eax, eax
    ret
.xi_invalid:
    mov eax, -32602
    ret

.section .rodata
xp_names:
    .long xp_from-xp_names,xp_to-xp_names,xp_gas-xp_names,xp_price-xp_names
    .long xp_cap-xp_names,xp_tip-xp_names,xp_value-xp_names,xp_data-xp_names
    .long xp_input-xp_names,xp_nonce-xp_names,xp_chain-xp_names,xp_access-xp_names
    .long xp_type-xp_names,xp_auth-xp_names,xp_blobs-xp_names,xp_blobfee-xp_names
xp_from: .asciz "from"
xp_to: .asciz "to"
xp_gas: .asciz "gas"
xp_price: .asciz "gasPrice"
xp_cap: .asciz "maxFeePerGas"
xp_tip: .asciz "maxPriorityFeePerGas"
xp_value: .asciz "value"
xp_data: .asciz "data"
xp_input: .asciz "input"
xp_nonce: .asciz "nonce"
xp_chain: .asciz "chainId"
xp_access: .asciz "accessList"
xp_type: .asciz "type"
xp_auth: .asciz "authorizationList"
xp_blobs: .asciz "blobVersionedHashes"
xp_blobfee: .asciz "maxFeePerBlobGas"
xa_address: .asciz "address"
xa_keys: .asciz "storageKeys"
.section .bss
.balign 16
execution_access_entries: .skip 128*48
execution_access_keys: .skip 512*32
execution_input: .skip 131072
execution_input_second: .skip 131072
.section .note.GNU-stack,"",@progbits
