.intel_syntax noprefix
.section .text
.global fees_rpc,fees_parse_count
.equ F_ARENA,3145728
.equ F_HEADERS,1536
.equ F_REWARDS,51200
.equ F_ROWS,524288
# Per-request arena: metadata0..511, percentiles512..1311, header rows1536,
# rewards51200, transaction tip/gas rows524288. No disk or retained cache.
# (kind60 gasPrice,61 maxPriority,62 feeHistory, params token) ->0/RPC error.
fees_rpc:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12,rdi
    mov r13,rsi
    xor r15d,r15d
    cmp r12,60
    jb .f_params
    cmp r12,62
    ja .f_params
    test r13,r13
    jz .f_param_array
    cmp qword ptr [r13],91
    jne .f_params
.f_param_array:
    mov rdi,r13
    xor esi,esi
    cmp r12,62
    jne .f_param_count
    mov esi,3
.f_param_count:
    call json_param
    test rax,rax
    jnz .f_params
    xor edi,edi
    mov esi,F_ARENA
    mov edx,3
    mov r10d,0x22
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .f_limit
    mov r15,rax
    mov [r15],r12
    mov [r15+8],r13
    cmp r12,62
    jne .f_suggest_params
    mov rdi,r13
    xor esi,esi
    call json_param
    mov rdi,rax
    call fees_parse_count
    test edx,edx
    js .f_params
    mov [r15+24],rax
    mov rdi,r13
    mov esi,1
    call json_param
    test rax,rax
    jz .f_params
    mov [r15+328],rax
    mov rdi,rax
    call .fees_selector
    test edx,edx
    js .f_params
    mov [r15+16],rax
    mov [r15+56],rcx
    mov rdi,r13
    mov esi,2
    call json_param
    test rax,rax
    jz .f_percentiles_done
    cmp qword ptr [rax],110
    je .f_percentiles_done
    cmp qword ptr [rax],91
    jne .f_params
    mov r14,[rax+24]
    lea r13,[rax+32]
    xor ebx,ebx
.f_percentile:
    cmp r13,r14
    jae .f_percentile_end
    cmp rbx,100
    jae .f_params
    mov rdi,r13
    call fees_percentile
    test edx,edx
    js .f_params
    test rbx,rbx
    jz .f_percentile_first
    ucomisd xmm0,qword ptr [r15+512+rbx*8-8]
    jbe .f_params
.f_percentile_first:
    movsd [r15+512+rbx*8],xmm0
    inc rbx
    mov r13,[r13+24]
    jmp .f_percentile
.f_percentile_end:
    mov [r15+40],rbx
.f_percentiles_done:
    mov eax,1024
    cmp qword ptr [r15+40],0
    je .f_clamp
    mov eax,128
.f_clamp:
    cmp [r15+24],rax
    jbe .f_count_ready
    mov [r15+24],rax
.f_count_ready:
    cmp qword ptr [r15+24],0
    je .f_empty
    # This peer-only provider resolves pending to its observed mined latest,
    # matching its block/state selector policy; no speculative block is added.
    jmp .f_fresh
.f_suggest_params:
    mov qword ptr [r15+24],5
    mov qword ptr [r15+56],1
.f_fresh:
    cmp qword ptr [rip+chain_active],1
    jne .f_unavailable
    call chain_fresh
    test eax,eax
    js .f_unavailable
    mov rax,[rip+eth_head_number]
    test rax,rax
    js .f_unavailable
    mov [r15+64],rax
    cmp qword ptr [r15+56],3
    jae .f_unavailable
    cmp qword ptr [r15+56],0
    je .f_last_ready
    mov [r15+16],rax
.f_last_ready:
    mov rdi,[r15+16]
    cmp rdi,[r15+64]
    ja .f_unavailable
    lea rax,[rdi+1]
    cmp [r15+24],rax
    jbe .f_range_ready
    mov [r15+24],rax
.f_range_ready:
    sub rax,[r15+24]
    mov [r15+32],rax
    mov rax,[r15+24]
    dec rax
    mov [r15+72],rax
    cmp qword ptr [r15],62
    jne .f_fetch_newest
    mov rdi,[r15+16]
    cmp rdi,[r15+64]
    je .f_fetch_newest
    # A historical final fee is already recorded in the successor header.
    # Keep its fee and parent hash independently of subsequent header fetches.
    # Unavailable/unlinked successor data must not become a silent prediction.
    inc rdi
    call block_by_number
    cmp rax,1
    jne .f_unavailable
    cmp qword ptr [rip+block_field_count],18
    jae .f_unavailable
    mov rsi,[rip+block_fields]
    lea rdi,[r15+336]
    mov ecx,4
    rep movsq
    cmp qword ptr [rip+block_field_count],16
    jb .f_successor_no_base
    mov rcx,[rip+block_fields+15*16+8]
    cmp rcx,32
    ja .f_unavailable
    lea rdi,[r15+280]
    sub rdi,rcx
    mov rsi,[rip+block_fields+15*16]
    rep movsb
    jmp .f_successor_ready
.f_successor_no_base:
    cmp qword ptr [rip+block_number],23850000
    jae .f_unavailable
.f_successor_ready:
    mov qword ptr [r15+368],1
.f_fetch_newest:
    mov rdi,[r15+16]
    call block_by_number
    cmp rax,1
    jne .f_unavailable
    cmp qword ptr [r15+368],0
    je .f_block
    lea rdi,[rip+block_hash]
    lea rsi,[r15+336]
    mov edx,32
    call bytes_equal
    test eax,eax
    jz .f_unavailable
.f_block:
    # Bor's miner explicitly leaves blob header fields nil and has no blob
    # schedule. Fail on foreign blob-bearing headers, never fabricate fees.
    cmp qword ptr [rip+block_field_count],18
    jae .f_unavailable
    mov rax,[r15+32]
    add rax,[r15+72]
    cmp rax,[rip+block_number]
    jne .f_unavailable
    lea rbx,[rip+block_fields]
    mov rsi,[rbx]
    lea rdi,[r15+152]
    mov ecx,4
    rep movsq
    lea rdi,[r15+184]
    xor eax,eax
    mov ecx,4
    rep stosq
    cmp qword ptr [rip+block_field_count],16
    jb .f_no_base
    mov rcx,[rbx+15*16+8]
    cmp rcx,32
    ja .f_unavailable
    lea rdi,[r15+216]
    sub rdi,rcx
    mov rsi,[rbx+15*16]
    rep movsb
    jmp .f_base_ready
.f_no_base:
    cmp qword ptr [rip+block_number],23850000
    jae .f_unavailable
.f_base_ready:
    mov rdi,[rbx+9*16]
    mov rsi,[rbx+9*16+8]
    call be_u64
    test edx,edx
    js .f_unavailable
    cmp rax,2
    jb .f_unavailable
    test rax,rax
    js .f_unavailable
    mov [r15+112],rax
    mov rdi,[rbx+10*16]
    mov rsi,[rbx+10*16+8]
    call be_u64
    test edx,edx
    js .f_unavailable
    cmp rax,[r15+112]
    ja .f_unavailable
    mov [r15+104],rax
    mov rax,[r15+24]
    dec rax
    cmp rax,[r15+72]
    jne .f_not_newest
    lea rdi,[r15+120]
    lea rsi,[r15+184]
    mov ecx,4
    rep movsq
    cmp qword ptr [r15+368],0
    jne .f_not_newest
    mov rdi,[rip+block_number]
    mov rsi,[r15+112]
    mov rdx,[r15+104]
    lea rcx,[r15+184]
    lea r8,[r15+248]
    call fees_next_base
    test eax,eax
    js .f_unavailable
.f_not_newest:
    cmp qword ptr [r15],62
    jne .f_suggest_collect
    imul rax,[r15+72],48
    lea rdi,[r15+F_HEADERS+rax]
    mov rax,[r15+104]
    mov [rdi+32],rax
    mov rax,[r15+112]
    mov [rdi+40],rax
    lea rsi,[r15+184]
    mov ecx,4
    rep movsq
    cmp qword ptr [r15+40],0
    je .f_next
    mov qword ptr [r15+80],0
    mov qword ptr [r15+96],0
.f_suggest_collect:
    mov rdi,r15
    call .fees_collect_rows
    test rax,rax
    js .f_return
    cmp qword ptr [r15],62
    jne .f_next
    lea rdi,[r15+F_ROWS]
    mov rsi,[r15+80]
    call fees_rows_sort
    mov rax,[r15+72]
    imul rax,[r15+40]
    shl rax,5
    lea r14,[r15+F_REWARDS+rax]
    xor r13d,r13d
.f_reward:
    cmp r13,[r15+40]
    jae .f_next
    lea rdi,[r15+F_ROWS]
    mov rsi,[r15+80]
    mov rdx,[r15+104]
    movsd xmm0,[r15+512+r13*8]
    call fees_weighted_tip
    test rax,rax
    jz .f_reward_zero
    mov rdi,r14
    mov rsi,rax
    mov ecx,4
    rep movsq
.f_reward_zero:
    add r14,32
    inc r13
    jmp .f_reward
.f_next:
    cmp qword ptr [r15+72],0
    je .f_output
    dec qword ptr [r15+72]
    call receipt_release
    lea rdi,[r15+152]
    call block_by_hash
    cmp rax,1
    jne .f_unavailable
    jmp .f_block
.f_output:
    cmp qword ptr [r15],62
    je .f_history_output
    lea rdi,[r15+F_ROWS]
    mov rsi,[r15+80]
    call fees_rows_sort
    lea rdi,[r15+F_ROWS]
    mov rsi,[r15+80]
    mov rdx,[r15+96]
    movsd xmm0,[rip+.f_sixty]
    call fees_weighted_tip
    test rax,rax
    jz .f_suggestion_ready
    lea rdi,[r15+280]
    mov rsi,rax
    mov ecx,4
    rep movsq
.f_suggestion_ready:
    cmp qword ptr [r15],60
    jne .f_suggestion_encode
    # Add current base fee, preserving the full256-bit result and carry.
    mov ecx,31
    xor edx,edx
.f_gasprice_add:
    movzx eax,byte ptr [r15+280+rcx]
    movzx esi,byte ptr [r15+120+rcx]
    add eax,esi
    add eax,edx
    mov [r15+280+rcx],al
    mov edx,eax
    shr edx,8
    dec ecx
    jns .f_gasprice_add
    test edx,edx
    jnz .f_unavailable
.f_suggestion_encode:
    lea rdi,[r15+280]
    mov esi,32
    call j_quantity
    jmp .f_success
.f_history_output:
    lea rdi,[rip+.f_oldest]
    call j_text
    mov rdi,[r15+32]
    call j_u64
    lea rdi,[rip+.f_base_array]
    call j_text
    xor r12d,r12d
.f_base_json:
    cmp r12,[r15+24]
    jae .f_base_final
    test r12,r12
    jz .f_base_first
    mov edi,44
    call j_char
.f_base_first:
    imul rax,r12,48
    lea rdi,[r15+F_HEADERS+rax]
    mov esi,32
    call j_quantity
    inc r12
    jmp .f_base_json
.f_base_final:
    mov edi,44
    call j_char
    lea rdi,[r15+248]
    mov esi,32
    call j_quantity
    lea rdi,[rip+.f_ratio_array]
    call j_text
    xor r12d,r12d
.f_ratio_json:
    cmp r12,[r15+24]
    jae .f_ratio_end
    test r12,r12
    jz .f_ratio_first
    mov edi,44
    call j_char
.f_ratio_first:
    imul rax,r12,48
    lea rdx,[r15+F_HEADERS+rax]
    mov rdi,[rdx+32]
    mov rsi,[rdx+40]
    call fees_j_ratio
    test eax,eax
    js .f_unavailable
    inc r12
    jmp .f_ratio_json
.f_ratio_end:
    mov edi,93
    call j_char
    lea rdi,[rip+.f_blob_base_array]
    call j_text
    xor r12d,r12d
.f_blob_base_json:
    test r12,r12
    jz .f_blob_base_first
    mov edi,44
    call j_char
.f_blob_base_first:
    xor edi,edi
    call j_u64
    inc r12
    cmp r12,[r15+24]
    jbe .f_blob_base_json
    lea rdi,[rip+.f_blob_ratio_array]
    call j_text
    xor r12d,r12d
.f_blob_ratio_json:
    test r12,r12
    jz .f_blob_ratio_first
    mov edi,44
    call j_char
.f_blob_ratio_first:
    mov edi,48
    call j_char
    inc r12
    cmp r12,[r15+24]
    jb .f_blob_ratio_json
    mov edi,93
    call j_char
    cmp qword ptr [r15+40],0
    je .f_history_end
    lea rdi,[rip+.f_reward_array]
    call j_text
    xor r12d,r12d
    lea r14,[r15+F_REWARDS]
.f_reward_block_json:
    cmp r12,[r15+24]
    jae .f_reward_end
    test r12,r12
    jz .f_reward_block_first
    mov edi,44
    call j_char
.f_reward_block_first:
    mov edi,91
    call j_char
    xor r13d,r13d
.f_reward_json:
    cmp r13,[r15+40]
    jae .f_reward_block_end
    test r13,r13
    jz .f_reward_first
    mov edi,44
    call j_char
.f_reward_first:
    mov rdi,r14
    mov esi,32
    call j_quantity
    add r14,32
    inc r13
    jmp .f_reward_json
.f_reward_block_end:
    mov edi,93
    call j_char
    inc r12
    jmp .f_reward_block_json
.f_reward_end:
    mov edi,93
    call j_char
.f_history_end:
    mov edi,125
    call j_char
    jmp .f_success
.f_empty:
    lea rdi,[rip+.f_empty_result]
    call j_text
.f_success:
    xor eax,eax
    jmp .f_return
.f_params:
    mov rax,-32602
    jmp .f_return
.f_unavailable:
    mov rax,-32000
    jmp .f_return
.f_limit:
    mov rax,-32005
.f_return:
    mov rbx,rax
    test r15,r15
    jz .f_done
    call receipt_release
    call block_body_release
    mov rdi,r15
    mov esi,F_ARENA
    mov eax,11
    syscall
.f_done:
    mov rax,rbx
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# ctx ->0/RPC error; append only the proven canonical receipt prefix.
.fees_collect_rows:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12,rdi
    call receipt_fetch
    test eax,eax
    js .fc_bad
    mov r13,[rip+receipt_committed_count]
    cmp r13,[rip+block_tx_count]
    jne .fc_bad
    mov rax,[r12+80]
    add rax,r13
    cmp rax,65536
    ja .fc_limit
    imul rax,[r12+80],40
    lea rbx,[r12+F_ROWS+rax]
    xor r14d,r14d
.fc_loop:
    cmp r14,r13
    jae .fc_good
    mov rdi,r14
    call receipt_at
    test rax,rax
    jz .fc_bad
    test qword ptr [rax+88],1
    jnz .fc_bad
    mov rax,[rax+24]
    mov [rbx+32],rax
    add [r12+96],rax
    jc .fc_limit
    js .fc_limit
    mov rax,r14
    shl rax,4
    lea rdx,[rip+block_tx_entries]
    mov rdi,[rdx+rax]
    mov rsi,[rdx+rax+8]
    lea rdx,[r12+184]
    mov rcx,rbx
    call fees_tx_tip
    test eax,eax
    js .fc_bad
    add rbx,40
    inc r14
    jmp .fc_loop
.fc_good:
    add [r12+80],r13
    xor eax,eax
    jmp .fc_done
.fc_bad:
    mov rax,-32000
    jmp .fc_done
.fc_limit:
    mov rax,-32005
.fc_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# Selector ->rax number,rcx mode0 explicit/1 latest/2 pending/3 safe/4 finalized.
.fees_selector:
    push r12
    mov r12,rdi
    lea rsi,[rip+.f_latest]
    call json_streq
    test eax,eax
    jnz .fs_latest
    mov rdi,r12
    lea rsi,[rip+.f_pending]
    call json_streq
    test eax,eax
    jnz .fs_pending
    mov rdi,r12
    lea rsi,[rip+.f_safe]
    call json_streq
    test eax,eax
    jnz .fs_safe
    mov rdi,r12
    lea rsi,[rip+.f_finalized]
    call json_streq
    test eax,eax
    jnz .fs_finalized
    mov rdi,r12
    lea rsi,[rip+.f_earliest]
    call json_streq
    test eax,eax
    jnz .fs_earliest
    mov rdi,r12
    cmp qword ptr [rdi],35
    je .fs_decimal
    call json_u64
    jmp .fs_number
.fs_decimal:
    call fees_parse_count
.fs_number:
    xor ecx,ecx
    test rax,rax
    jns .fs_selector_done
    mov edx,-1
    jmp .fs_selector_done
.fs_earliest:
    xor ecx,ecx
    jmp .fs_selector_good
.fs_latest:
    mov ecx,1
    jmp .fs_selector_good
.fs_pending:
    mov ecx,2
    jmp .fs_selector_good
.fs_safe:
    mov ecx,3
    jmp .fs_selector_good
.fs_finalized:
    mov ecx,4
.fs_selector_good:
    xor eax,eax
    xor edx,edx
.fs_selector_done:
    pop r12
    ret

# HexOrDecimal64 count parser, raw decimal JSON or a quoted decimal/hex string.
# (token) ->rax unsigned count,edx0/-1, with full overflow checks.
fees_parse_count:
    test rdi,rdi
    jz .fpc_bad
    mov rcx,[rdi+16]
    mov rsi,[rdi+8]
    cmp qword ptr [rdi],35
    je .fpc_decimal
    cmp qword ptr [rdi],34
    jne .fpc_bad
    add rsi,1
    sub rcx,2
.fpc_decimal:
    test rcx,rcx
    jz .fpc_bad
    mov r8d,10
    cmp rcx,2
    jbe .fpc_begin
    cmp byte ptr [rsi],48
    jne .fpc_begin
    mov al,[rsi+1]
    or al,32
    cmp al,120
    jne .fpc_begin
    mov r8d,16
    add rsi,2
    sub rcx,2
.fpc_begin:
    xor eax,eax
.fpc_digit:
    movzx r9d,byte ptr [rsi]
    sub r9d,48
    cmp r9d,9
    jbe .fpc_valid_digit
    cmp r8d,16
    jne .fpc_bad
    or r9d,32
    sub r9d,49
    cmp r9d,5
    ja .fpc_bad
    add r9d,10
.fpc_valid_digit:
    mul r8
    test rdx,rdx
    jnz .fpc_bad
    add rax,r9
    jc .fpc_bad
    inc rsi
    dec rcx
    jnz .fpc_digit
    xor edx,edx
    ret
.fpc_bad:
    mov edx,-1
    ret

.section .rodata
.f_latest:.asciz "latest"
.f_pending:.asciz "pending"
.f_earliest:.asciz "earliest"
.f_safe:.asciz "safe"
.f_finalized:.asciz "finalized"
.f_oldest:.asciz "{\"oldestBlock\":"
.f_base_array:.asciz ",\"baseFeePerGas\":["
.f_ratio_array:.asciz "],\"gasUsedRatio\":["
.f_reward_array:.asciz ",\"reward\":["
.f_blob_base_array:.asciz ",\"baseFeePerBlobGas\":["
.f_blob_ratio_array:.asciz "],\"blobGasUsedRatio\":["
.f_empty_result:.asciz "{\"oldestBlock\":\"0x0\",\"gasUsedRatio\":null}"
.balign 8
.f_sixty:.double 60.0
.section .note.GNU-stack,"",@progbits
