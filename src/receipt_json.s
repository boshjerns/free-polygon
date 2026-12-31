.intel_syntax noprefix
.section .text
.global receipt_json, receipt_log_json, receipt_log_removed

.macro RJ_TEXT label
    lea rdi, [rip+\label]
    call j_text
.endm
.macro RJ_GLOBAL label, source, length
    RJ_TEXT \label
    lea rdi, [rip+\source]
    mov esi, \length
    call j_data
.endm
.macro RJ_META label, offset
    RJ_TEXT \label
    mov rdi, [r12+\offset]
    call j_u64
.endm

# receipt_json(metadata96, transaction_index) ->0/-1 invalid/-2 output limit.
receipt_json:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 168
    mov r12, rdi
    mov r13, rsi
    test qword ptr [r12+88], 1
    jz .rj_normal_tx
    lea rdi, [rip+receipt_json_tx]
    xor eax, eax
    mov ecx, 0x500/8
    rep stosq
    jmp .rj_begin
.rj_normal_tx:
    mov rax, rsi
    shl rax, 4
    lea rdx, [rip+block_tx_entries]
    mov rdi, [rdx+rax]
    mov rsi, [rdx+rax+8]
    lea rdx, [rip+receipt_json_tx]
    call tx_decode
    test eax, eax
    js .rj_bad
.rj_begin:
    RJ_GLOBAL rj_blockhash, block_hash, 32
    RJ_TEXT rj_blocknumber
    mov rdi, [rip+block_number]
    call j_u64
    RJ_TEXT rj_txhash
    lea rdi, [rip+block_tx_hashes]
    mov rax, r13
    shl rax, 5
    add rdi, rax
    test qword ptr [r12+88], 1
    jz .rj_hash_selected
    lea rdi, [rip+receipt_virtual_hash]
.rj_hash_selected:
    mov esi, 32
    call j_data
    RJ_TEXT rj_txindex
    mov rdi, r13
    call j_u64
    RJ_GLOBAL rj_from, receipt_json_tx+0xa0, 20
    RJ_TEXT rj_to
    test byte ptr [rip+receipt_json_tx+0x18], 2
    jnz .rj_creation
    lea rdi, [rip+receipt_json_tx+0x48]
    mov esi, 20
    call j_data
    RJ_TEXT rj_contract
    RJ_TEXT rj_null
    jmp .rj_gas
.rj_creation:
    RJ_TEXT rj_null
    RJ_TEXT rj_contract
    mov byte ptr [rsp+1], 0x94
    lea rdi, [rsp+2]
    lea rsi, [rip+receipt_json_tx+0xa0]
    mov ecx, 20
    rep movsb
    mov rdi, [rip+receipt_json_tx+0x20]
    lea rsi, [rsp+22]
    call rlp_u64
    lea ecx, [eax+21+0xc0]
    mov [rsp], cl
    lea rsi, [rax+22]
    mov rdi, rsp
    lea rdx, [rsp+40]
    call keccak256
    lea rdi, [rsp+52]
    mov esi, 20
    call j_data
.rj_gas:
    RJ_META rj_gasused, 24
    RJ_META rj_cumulative, 16
    RJ_META rj_status, 8
    RJ_META rj_type, 0
    RJ_TEXT rj_effective
    lea rbx, [rip+receipt_json_tx]
    cmp qword ptr [rbx+0x10], 2
    je .rj_dynamic
    cmp qword ptr [rbx+0x10], 4
    jne .rj_cap
.rj_dynamic:
    cmp qword ptr [rip+block_field_count], 16
    jb .rj_cap
    mov rdi, rsp
    xor eax, eax
    mov ecx, 4
    rep stosq
    mov rdx, [rip+block_fields+15*16+8]
    sub rdi, rdx
    mov rsi, [rip+block_fields+15*16]
    mov rcx, rdx
    rep movsb
    mov ecx, 31
    clc
.rj_fee_add:
    mov al, [rsp+rcx]
    adc al, [rbx+rcx+0x120]
    mov [rsp+rcx], al
    dec ecx
    jns .rj_fee_add
    jc .rj_cap
    xor ecx, ecx
.rj_fee_cmp:
    mov rax, [rsp+rcx]
    mov rdx, [rbx+rcx+0x100]
    bswap rax
    bswap rdx
    cmp rax, rdx
    ja .rj_cap
    jb .rj_sum
    add ecx, 8
    cmp ecx, 32
    jb .rj_fee_cmp
.rj_sum:
    mov rdi, rsp
    jmp .rj_price
.rj_cap:
    lea rdi, [rbx+0x100]
.rj_price:
    mov esi, 32
    call j_quantity
    RJ_TEXT rj_bloom
    mov rdi, [r12+32]
    mov esi, 256
    call j_data
    RJ_TEXT rj_logs
    mov rdi, r12
    lea rsi, [rsp+72]
    call receipt_log_iter_init
    xor ebp, ebp
.rj_log:
    lea rdi, [rsp+72]
    lea rsi, [rsp+104]
    call receipt_log_next
    test eax, eax
    js .rj_bad
    jz .rj_end_logs
    test ebp, ebp
    jz .rj_first_log
    mov edi, 44
    call j_char
.rj_first_log:
    mov ebp, 1
    lea rdi, [rsp+104]
    mov rsi, r13
    call receipt_log_json
    test eax, eax
    js .rj_limit
    jmp .rj_log
.rj_end_logs:
    RJ_TEXT rj_logs_close
    call j_finish
    test rax, rax
    js .rj_limit
    xor eax, eax
    jmp .rj_return
.rj_bad:
    mov eax, -1
    jmp .rj_return
.rj_limit:
    mov eax, -2
.rj_return:
    add rsp, 168
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# receipt_log_json(log64,transaction_index) ->0/-1. Canonical data is root-
# verified; the optional legacy row is marked separately in receipt metadata.
receipt_log_json:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13, rsi
    RJ_TEXT rj_address
    mov rdi, [r12]
    mov esi, 20
    call j_data
    RJ_TEXT rj_topics
    mov r14, [r12+8]
    mov r15, [r12+16]
.rlj_topic:
    test r15, r15
    jz .rlj_data
    mov rdi, r14
    mov rsi, r15
    call rlp_view
    add r14, rcx
    sub r15, rcx
    mov rdi, rax
    mov esi, 32
    call j_data
    test r15, r15
    jz .rlj_data
    mov edi, 44
    call j_char
    jmp .rlj_topic
.rlj_data:
    RJ_TEXT rj_data
    mov rdi, [r12+32]
    mov rsi, [r12+40]
    call j_data
    RJ_TEXT rj_blockhash_comma
    lea rdi, [rip+block_hash]
    mov esi, 32
    call j_data
    RJ_TEXT rj_blocknumber
    mov rdi, [rip+block_number]
    call j_u64
    RJ_TEXT rj_timestamp
    mov rdi, [rip+block_fields+11*16]
    mov rsi, [rip+block_fields+11*16+8]
    call j_quantity
    RJ_TEXT rj_txhash
    lea rdi, [rip+block_tx_hashes]
    mov rax, r13
    shl rax, 5
    add rdi, rax
    cmp qword ptr [rip+receipt_virtual_present], 1
    jne .rlj_hash_selected
    cmp r13, [rip+receipt_committed_count]
    jne .rlj_hash_selected
    lea rdi, [rip+receipt_virtual_hash]
.rlj_hash_selected:
    mov esi, 32
    call j_data
    RJ_TEXT rj_txindex
    mov rdi, r13
    call j_u64
    RJ_META rj_logindex, 48
    cmp qword ptr [rip+receipt_log_removed], 0
    jne .rlj_removed
    RJ_TEXT rj_removed
    jmp .rlj_complete
.rlj_removed:
    RJ_TEXT rj_removed_true
.rlj_complete:
    call j_finish
    test rax, rax
    js .rlj_bad
    xor eax, eax
    jmp .rlj_return
.rlj_bad:
    mov eax, -1
.rlj_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.section .rodata
rj_blockhash: .asciz "{\"blockHash\":"
rj_blockhash_comma: .asciz ",\"blockHash\":"
rj_blocknumber: .asciz ",\"blockNumber\":"
rj_txhash: .asciz ",\"transactionHash\":"
rj_txindex: .asciz ",\"transactionIndex\":"
rj_from: .asciz ",\"from\":"
rj_to: .asciz ",\"to\":"
rj_contract: .asciz ",\"contractAddress\":"
rj_gasused: .asciz ",\"gasUsed\":"
rj_cumulative: .asciz ",\"cumulativeGasUsed\":"
rj_status: .asciz ",\"status\":"
rj_type: .asciz ",\"type\":"
rj_effective: .asciz ",\"effectiveGasPrice\":"
rj_bloom: .asciz ",\"logsBloom\":"
rj_logs: .asciz ",\"logs\":["
rj_logs_close: .asciz "]}"
rj_address: .asciz "{\"address\":"
rj_topics: .asciz ",\"topics\":["
rj_data: .asciz "],\"data\":"
rj_timestamp: .asciz ",\"blockTimestamp\":"
rj_logindex: .asciz ",\"logIndex\":"
rj_removed: .asciz ",\"removed\":false}"
rj_removed_true: .asciz ",\"removed\":true}"
rj_null: .asciz "null"
.section .bss
.align 16
receipt_json_tx: .skip 0x500
receipt_log_removed: .quad 0
.section .note.GNU-stack,"",@progbits
