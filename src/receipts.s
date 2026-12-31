.intel_syntax noprefix
.section .text
.global receipt_rpc, receipt_filter_parse, receipt_filter_match, receipt_filter_bloom

# receipt_rpc(kind30=block receipts,31=logs,params) uses initialized j_* writer.
# A failed range always returns an error; accumulated output is never success.
receipt_rpc:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 104
    mov r12, rdi
    mov r13, rsi
    mov rdi, rsi
    mov esi, 1
    call json_param
    test rax, rax
    jnz .rq_params
    mov rdi, r13
    xor esi, esi
    call json_param
    test rax, rax
    jz .rq_params
    mov r13, rax
    cmp r12d, 31
    je .rq_logs
    cmp r12d, 30
    jne .rq_params
    mov rdi, r13
    call .receipt_select
    test rax, rax
    js .rq_return
    jz .rq_null
    # ETH68 lacks separate legacy Bor records; ETH69 supplies peer-provenance
    # records, explicitly distinct from the header-committed normal receipts.
    cmp qword ptr [rip+block_number], 80084800
    jae .rq_fetch
    cmp qword ptr [rip+peer_eth_version], 69
    jne .rq_unavailable
.rq_fetch:
    call receipt_fetch
    test eax, eax
    js .rq_unavailable
    mov edi, 91
    call j_char
    xor ebp, ebp
.rq_receipt:
    cmp rbp, [rip+receipt_count]
    jae .rq_close
    test rbp, rbp
    jz .rq_first_receipt
    mov edi, 44
    call j_char
.rq_first_receipt:
    mov rdi, rbp
    call receipt_at
    mov rdi, rax
    mov rsi, rbp
    call receipt_json
    cmp eax, -2
    je .rq_limit
    test eax, eax
    js .rq_unavailable
    inc rbp
    jmp .rq_receipt
.rq_logs:
    mov rdi, r13
    call receipt_filter_parse
    test rax, rax
    js .rq_return
    mov qword ptr [rip+filter_emitted], 0
    mov qword ptr [rip+filter_prev_valid], 0
    mov rdi, [rip+filter_hash_token]
    test rdi, rdi
    jz .rq_range
    mov esi, 1
    call block_select
    cmp rax, 1
    jne .rq_unavailable
    mov r14, [rip+block_number]
    mov r15, r14
    jmp .rq_open_logs
.rq_range:
    mov rdi, [rip+filter_from_token]
    call .filter_number
    test edx, edx
    jnz .rq_number_error
    mov r14, rax
    mov rdi, [rip+filter_to_token]
    call .filter_number
    test edx, edx
    jnz .rq_number_error
    mov r15, rax
    cmp r14, r15
    ja .rq_params
    mov rax, r15
    sub rax, r14
    cmp rax, 99999
    ja .rq_limit
.rq_open_logs:
    cmp r14, 80084800
    jae .rq_logs_supported
    cmp qword ptr [rip+peer_eth_version], 69
    jne .rq_unavailable
.rq_logs_supported:
    mov edi, 91
    call j_char
.rq_block:
    cmp qword ptr [rip+filter_hash_token], 0
    jne .rq_selected
    mov rdi, r14
    call block_range_select
    test rax, rax
    js .rq_unavailable
    jnz .rq_range_selected
    mov rsi, r15
    sub rsi, r14
    inc rsi
    cmp rsi, 128
    mov eax, 128
    cmova rsi, rax
    mov rdi, r14
    call block_range_begin
    test eax, eax
    js .rq_unavailable
    mov rdi, r14
    call block_range_select
.rq_range_selected:
    cmp rax, 1
    jne .rq_unavailable
.rq_selected:
    cmp qword ptr [rip+filter_prev_valid], 0
    je .rq_linked
    lea rdi, [rip+filter_prev_hash]
    mov rsi, [rip+block_fields]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jz .rq_unavailable
.rq_linked:
    lea rsi, [rip+block_hash]
    lea rdi, [rip+filter_prev_hash]
    mov ecx, 4
    rep movsq
    mov qword ptr [rip+filter_prev_valid], 1
    # Legacy virtual logs are not committed in the header bloom. Only modern
    # canonical receipts may be rejected cheaply by that header commitment.
    cmp qword ptr [rip+block_number], 80084800
    jb .rq_candidate
    mov rdi, [rip+block_fields+6*16]
    call receipt_filter_bloom
    test eax, eax
    jz .rq_next_block
.rq_candidate:
    call receipt_fetch
    test eax, eax
    js .rq_unavailable
    xor ebp, ebp
.rq_tx:
    cmp rbp, [rip+receipt_count]
    jae .rq_next_block
    mov rdi, rbp
    call receipt_at
    mov rdi, rax
    mov rsi, rsp
    call receipt_log_iter_init
.rq_log:
    mov rdi, rsp
    lea rsi, [rsp+32]
    call receipt_log_next
    test eax, eax
    js .rq_unavailable
    jz .rq_next_tx
    lea rdi, [rsp+32]
    call receipt_filter_match
    test eax, eax
    jz .rq_log
    cmp qword ptr [rip+filter_emitted], 0
    je .rq_first_log
    mov edi, 44
    call j_char
.rq_first_log:
    inc qword ptr [rip+filter_emitted]
    lea rdi, [rsp+32]
    mov rsi, rbp
    call receipt_log_json
    test eax, eax
    js .rq_limit
    jmp .rq_log
.rq_next_tx:
    inc rbp
    jmp .rq_tx
.rq_next_block:
    cmp r14, r15
    jae .rq_close
    inc r14
    jmp .rq_block
.rq_close:
    mov edi, 93
    call j_char
    call j_finish
    test rax, rax
    js .rq_limit
    xor eax, eax
    jmp .rq_return
.rq_null:
    lea rdi, [rip+rq_null]
    call j_text
    xor eax, eax
    jmp .rq_return
.rq_number_error:
    movsxd rax, edx
    jmp .rq_return
.rq_params:
    mov rax, -32602
    jmp .rq_return
.rq_limit:
    mov rax, -32005
    jmp .rq_return
.rq_unavailable:
    mov rax, -32000
.rq_return:
    mov [rsp+96], rax
    call block_range_release
    call receipt_release
    mov rax, [rsp+96]
    add rsp, 104
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# String number/tag/hash or EIP1898-style block object. requireCanonical=true
# cannot be established from one peer and errors explicitly.
.receipt_select:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    cmp qword ptr [r12], 123
    je .rs_object
    cmp qword ptr [r12], 34
    jne .rs_bad
    xor esi, esi
    cmp qword ptr [r12+16], 68
    sete sil
    call block_select
    jmp .rs_return
.rs_object:
    mov r13, [r12+24]
    add r12, 32
    xor r14d, r14d
    xor r15d, r15d
    xor ebx, ebx
.rs_field:
    cmp r12, r13
    jae .rs_end
    mov rdi, r12
    lea rsi, [rip+fq_hash]
    call json_streq
    test eax, eax
    jnz .rs_hash
    mov rdi, r12
    lea rsi, [rip+rq_number]
    call json_streq
    test eax, eax
    jnz .rs_number
    mov rdi, r12
    lea rsi, [rip+rq_canonical]
    call json_streq
    test eax, eax
    jz .rs_bad
    test ebx, ebx
    jnz .rs_bad
    inc ebx
    mov rax, [r12+24]
    cmp qword ptr [rax], 116
    je .rs_unavailable
    cmp qword ptr [rax], 102
    jne .rs_bad
    jmp .rs_next
.rs_hash:
    mov r15d, 1
.rs_number:
    test r14, r14
    jnz .rs_bad
    mov r14, [r12+24]
.rs_next:
    mov rax, [r12+24]
    mov r12, [rax+24]
    jmp .rs_field
.rs_end:
    test r14, r14
    jz .rs_bad
    mov rdi, r14
    mov rsi, r15
    call block_select
    jmp .rs_return
.rs_bad:
    mov rax, -32602
    jmp .rs_return
.rs_unavailable:
    mov rax, -32000
.rs_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# token orNULL -> rax pinned number, edx0 or JSON-RPC error.
.filter_number:
    push r12
    mov r12, rdi
    test rdi, rdi
    jz .fn_latest
    cmp qword ptr [rdi], 110
    je .fn_latest
    lea rsi, [rip+fq_latest]
    call json_streq
    test eax, eax
    jnz .fn_latest
    mov rdi, r12
    lea rsi, [rip+fq_earliest]
    call json_streq
    test eax, eax
    jnz .fn_zero
    mov rdi, r12
    lea rsi, [rip+fq_pending]
    call json_streq
    test eax, eax
    jnz .fn_latest
    mov rdi, r12
    lea rsi, [rip+fq_safe]
    call json_streq
    test eax, eax
    jnz .fn_unavailable
    mov rdi, r12
    lea rsi, [rip+fq_finalized]
    call json_streq
    test eax, eax
    jnz .fn_unavailable
    mov rdi, r12
    call json_u64
    test edx, edx
    js .fn_bad
    xor edx, edx
    pop r12
    ret
.fn_latest:
    cmp qword ptr [rip+filter_pin_valid], 0
    jne .fn_pinned
    call chain_fresh
    test eax, eax
    js .fn_unavailable
    mov rax, [rip+eth_head_number]
    mov [rip+filter_pinned_head], rax
    mov qword ptr [rip+filter_pin_valid], 1
.fn_pinned:
    mov rax, [rip+filter_pinned_head]
    xor edx, edx
    pop r12
    ret
.fn_zero:
    xor eax, eax
    xor edx, edx
    pop r12
    ret
.fn_bad:
    mov edx, -32602
    pop r12
    ret
.fn_unavailable:
    mov edx, -32000
    pop r12
    ret

# Filter parser stores exact byte addresses/topics; bounds before peer activity.
receipt_filter_parse:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov r12, rdi
    test rdi, rdi
    jz .fp_bad
    cmp qword ptr [rdi], 123
    jne .fp_bad
    lea rdi, [rip+filter_reset_begin]
    xor eax, eax
    mov ecx, (filter_reset_end-filter_reset_begin)/8
    rep stosq
    mov r13, [r12+24]
    add r12, 32
    xor ebp, ebp
.fp_field:
    cmp r12, r13
    jae .fp_fields_done
    xor ebx, ebx
.fp_name:
    lea rax, [rip+fq_names]
    movsxd rsi, dword ptr [rax+rbx*4]
    add rsi, rax
    mov rdi, r12
    call json_streq
    test eax, eax
    jnz .fp_known
    inc ebx
    cmp ebx, 5
    jb .fp_name
    jmp .fp_next
.fp_known:
    bt rbp, rbx
    jc .fp_bad
    bts rbp, rbx
    mov rax, [r12+24]
    cmp qword ptr [rax], 110
    je .fp_next
    lea rdx, [rip+filter_reset_begin]
    mov [rdx+rbx*8], rax
.fp_next:
    mov rax, [r12+24]
    mov r12, [rax+24]
    jmp .fp_field
.fp_fields_done:
    cmp qword ptr [rip+filter_hash_token], 0
    je .fp_lists
    mov rax, [rip+filter_from_token]
    or rax, [rip+filter_to_token]
    jnz .fp_bad
    mov rdi, [rip+filter_hash_token]
    lea rsi, [rip+filter_hash_bytes]
    mov edx, 32
    call json_hex
    cmp eax, 32
    jne .fp_bad
.fp_lists:
    mov rdi, [rip+filter_address_token]
    call .filter_addresses
    test eax, eax
    js .fp_bad
    mov rdi, [rip+filter_topics_token]
    call .filter_topics
    test eax, eax
    js .fp_bad
    call .filter_bloom_prepare
    xor eax, eax
    jmp .fp_return
.fp_bad:
    mov rax, -32602
    jmp .fp_return
.fp_return:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

.filter_addresses:
    push r12
    push r13
    push r14
    test rdi, rdi
    jz .fa_ok
    mov r12, rdi
    cmp qword ptr [rdi], 34
    je .fa_single
    cmp qword ptr [rdi], 91
    jne .fa_bad
    mov r13, [rdi+24]
    add r12, 32
.fa_each:
    cmp r12, r13
    jae .fa_ok
    mov rdi, r12
    call .fa_add
    test eax, eax
    js .fa_bad
    mov r12, [r12+24]
    jmp .fa_each
.fa_single:
    call .fa_add
    jmp .fa_return
.fa_add:
    mov rax, [rip+filter_address_count]
    cmp rax, 128
    jae .fa_add_bad
    imul rax, rax, 20
    lea rsi, [rip+filter_addresses_bytes]
    add rsi, rax
    mov edx, 20
    call json_hex
    cmp eax, 20
    jne .fa_add_bad
    inc qword ptr [rip+filter_address_count]
    xor eax, eax
    ret
.fa_add_bad:
    mov eax, -1
    ret
.fa_ok:
    xor eax, eax
    jmp .fa_return
.fa_bad:
    mov eax, -1
.fa_return:
    pop r14
    pop r13
    pop r12
    ret

.filter_topics:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    test rdi, rdi
    jz .ft_ok
    cmp qword ptr [rdi], 91
    jne .ft_bad
    mov r12, rdi
    mov r13, [rdi+24]
    add r12, 32
    xor ebp, ebp
.ft_position:
    cmp r12, r13
    jae .ft_done
    cmp ebp, 4
    jae .ft_bad
    lea r14, [rip+filter_topic_counts]
    lea r14, [r14+rbp*8]
    lea r15, [rip+filter_topics_bytes]
    mov rax, rbp
    shl rax, 12
    add r15, rax
    cmp qword ptr [r12], 110
    je .ft_next
    cmp qword ptr [r12], 34
    je .ft_single
    cmp qword ptr [r12], 91
    jne .ft_bad
    lea rbx, [r12+32]
.ft_alternative:
    cmp rbx, [r12+24]
    jae .ft_next
    cmp qword ptr [rbx], 110
    je .ft_wildcard
    mov rdi, rbx
    call .ft_add
    test eax, eax
    js .ft_bad
    mov rbx, [rbx+24]
    jmp .ft_alternative
.ft_wildcard:
    mov qword ptr [r14], 0
    jmp .ft_next
.ft_single:
    mov rdi, r12
    call .ft_add
    test eax, eax
    js .ft_bad
.ft_next:
    mov r12, [r12+24]
    inc ebp
    jmp .ft_position
.ft_add:
    mov rax, [r14]
    cmp rax, 128
    jae .ft_add_bad
    shl rax, 5
    lea rsi, [r15+rax]
    mov edx, 32
    call json_hex
    cmp eax, 32
    jne .ft_add_bad
    inc qword ptr [r14]
    xor eax, eax
    ret
.ft_add_bad:
    mov eax, -1
    ret
.ft_done:
    mov [rip+filter_topic_positions], rbp
.ft_ok:
    xor eax, eax
    jmp .ft_return
.ft_bad:
    mov eax, -1
.ft_return:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# Match an already validated log64. OR within alternatives, AND by position.
receipt_filter_match:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov r12, rdi
    mov r13, [rip+filter_address_count]
    test r13, r13
    jz .fm_topics
    lea r14, [rip+filter_addresses_bytes]
.fm_address:
    mov rdi, [r12]
    mov rsi, r14
    mov edx, 20
    call bytes_equal
    test eax, eax
    jnz .fm_topics
    add r14, 20
    dec r13
    jnz .fm_address
    jmp .fm_no
.fm_topics:
    mov rax, [rip+filter_topic_positions]
    cmp rax, [r12+24]
    ja .fm_no
    xor ebp, ebp
.fm_position:
    cmp rbp, [rip+filter_topic_positions]
    jae .fm_yes
    lea rax, [rip+filter_topic_counts]
    mov r13, [rax+rbp*8]
    test r13, r13
    jz .fm_next
    mov r14, rbp
    shl r14, 12
    lea rax, [rip+filter_topics_bytes]
    add r14, rax
    imul r15, rbp, 33
    add r15, [r12+8]
    inc r15
.fm_alternative:
    mov rdi, r15
    mov rsi, r14
    mov edx, 32
    call bytes_equal
    test eax, eax
    jnz .fm_next
    add r14, 32
    dec r13
    jnz .fm_alternative
    jmp .fm_no
.fm_next:
    inc rbp
    jmp .fm_position
.fm_yes:
    mov eax, 1
    jmp .fm_return
.fm_no:
    xor eax, eax
.fm_return:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# Compute the three 11-bit positions once per filter value, not per block.
.filter_bloom_prepare:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    lea r12, [rip+filter_addresses_bytes]
    lea r13, [rip+filter_bloom_bits]
    mov r14, [rip+filter_address_count]
.fbp_address:
    test r14, r14
    jz .fbp_topics
    mov rdi, r12
    mov esi, 20
    mov rdx, r13
    call .filter_bloom_make
    add r12, 20
    add r13, 8
    dec r14
    jmp .fbp_address
.fbp_topics:
    xor ebp, ebp
.fbp_position:
    cmp rbp, [rip+filter_topic_positions]
    jae .fbp_done
    lea rax, [rip+filter_topic_counts]
    mov r14, [rax+rbp*8]
    mov rax, rbp
    shl rax, 12
    lea r12, [rip+filter_topics_bytes]
    add r12, rax
    mov rax, rbp
    inc rax
    shl rax, 10
    lea r13, [rip+filter_bloom_bits]
    add r13, rax
.fbp_alternative:
    test r14, r14
    jz .fbp_next
    mov rdi, r12
    mov esi, 32
    mov rdx, r13
    call .filter_bloom_make
    add r12, 32
    add r13, 8
    dec r14
    jmp .fbp_alternative
.fbp_next:
    inc rbp
    jmp .fbp_position
.fbp_done:
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.filter_bloom_make:
    push r12
    sub rsp, 32
    mov r12, rdx
    mov rdx, rsp
    call keccak256
    xor ecx, ecx
.fbm_word:
    movzx eax, word ptr [rsp+rcx]
    xchg al, ah
    and eax, 2047
    mov [r12+rcx], ax
    add ecx, 2
    cmp ecx, 6
    jb .fbm_word
    add rsp, 32
    pop r12
    ret

# bloom256 -> 0 definitely no committed match, 1 candidate requiring receipts.
# OR among alternatives, AND among topic positions/address clauses.
receipt_filter_bloom:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    mov r12, rdi
    xor eax, eax
    xor ecx, ecx
.fb_nonempty:
    or rax, [r12+rcx*8]
    inc ecx
    cmp ecx, 32
    jb .fb_nonempty
    test rax, rax
    jz .fb_no
    mov r14, [rip+filter_address_count]
    test r14, r14
    jz .fb_topics
    lea r13, [rip+filter_bloom_bits]
.fb_address:
    call .filter_bloom_has
    test eax, eax
    jnz .fb_topics
    add r13, 8
    dec r14
    jnz .fb_address
    jmp .fb_no
.fb_topics:
    xor ebp, ebp
.fb_position:
    cmp rbp, [rip+filter_topic_positions]
    jae .fb_yes
    lea rax, [rip+filter_topic_counts]
    mov r14, [rax+rbp*8]
    test r14, r14
    jz .fb_next
    mov rax, rbp
    inc rax
    shl rax, 10
    lea r13, [rip+filter_bloom_bits]
    add r13, rax
.fb_alternative:
    call .filter_bloom_has
    test eax, eax
    jnz .fb_next
    add r13, 8
    dec r14
    jnz .fb_alternative
    jmp .fb_no
.fb_next:
    inc rbp
    jmp .fb_position
.fb_yes:
    mov eax, 1
    jmp .fb_return
.fb_no:
    xor eax, eax
.fb_return:
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
# Private leaf: r12=bloom, r13=three u16 bit positions; preserves both.
.filter_bloom_has:
    xor r8d, r8d
.fbh_bit:
    movzx ecx, word ptr [r13+r8]
    mov edx, ecx
    shr edx, 3
    xor edx, 255
    and ecx, 7
    movzx eax, byte ptr [r12+rdx]
    bt eax, ecx
    jnc .fbh_no
    add r8d, 2
    cmp r8d, 6
    jb .fbh_bit
    mov eax, 1
    ret
.fbh_no:
    xor eax, eax
    ret

.section .rodata
rq_null: .asciz "null"
rq_number: .asciz "blockNumber"
rq_canonical: .asciz "requireCanonical"
fq_from: .asciz "fromBlock"
fq_to: .asciz "toBlock"
fq_hash: .asciz "blockHash"
fq_address: .asciz "address"
fq_topics: .asciz "topics"
fq_latest: .asciz "latest"
fq_earliest: .asciz "earliest"
fq_pending: .asciz "pending"
fq_safe: .asciz "safe"
fq_finalized: .asciz "finalized"
fq_names:
    .long fq_from-fq_names,fq_to-fq_names,fq_hash-fq_names
    .long fq_address-fq_names,fq_topics-fq_names
.section .bss
.align 16
filter_reset_begin:
filter_from_token: .quad 0
filter_to_token: .quad 0
filter_hash_token: .quad 0
filter_address_token: .quad 0
filter_topics_token: .quad 0
filter_address_count: .quad 0
filter_topic_positions: .quad 0
filter_topic_counts: .skip 4*8
filter_pin_valid: .quad 0
filter_reset_end:
filter_pinned_head: .quad 0
filter_emitted: .quad 0
filter_prev_valid: .quad 0
filter_prev_hash: .skip 32
filter_hash_bytes: .skip 32
filter_addresses_bytes: .skip 128*20
filter_topics_bytes: .skip 4*128*32
filter_bloom_bits: .skip 5*128*8
.section .note.GNU-stack,"",@progbits
