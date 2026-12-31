.intel_syntax noprefix
.section .bss
.align 16
out_begin: .quad 0
out_cursor: .quad 0
out_limit: .quad 0
out_failed: .quad 0
rpc_id: .quad 0
rpc_method: .quad 0
rpc_params: .quad 0
rpc_version: .quad 0
rpc_invalid: .quad 0
rpc_error: .quad 0
rpc_result: .quad 0
rpc_result_len: .quad 0
hash_input: .skip 8192
hash_output: .skip 32
hash_json: .skip 16400
chain_result: .quad 0
chain_result_capacity: .quad 0
.global rpc_in_batch, rpc_mempool_port_only
rpc_in_batch: .quad 0
rpc_mempool_port_only: .quad 0

.section .text
.global rpc_process
# rpc_process(rdi=JSON,rsi=len,rdx=output,rcx=capacity) -> response length.
# Zero means notification-only (HTTP 204); -1 is output capacity exceeded.
rpc_process:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov [rip+out_begin], rdx
    mov [rip+out_cursor], rdx
    add rcx, rdx
    mov [rip+out_limit], rcx
    mov qword ptr [rip+out_failed], 0
    mov qword ptr [rip+rpc_in_batch], 0
    call json_parse
    test eax, eax
    js .rp_parse_error
    lea r12, [rip+json_tokens]
    cmp qword ptr [r12], 123
    je .rp_single
    cmp qword ptr [r12], 91
    jne .rp_invalid
    mov r13, [r12+24]
    add r12, 32
    cmp r12, r13
    je .rp_invalid
    mov rax, r12
    xor ecx, ecx
    mov edx, 100
    cmp qword ptr [rip+fp_cfg_legacy], 1
    jne .rp_count
    mov edx, 32
.rp_count:
    inc ecx
    cmp ecx, edx
    ja .rp_invalid
    mov rax, [rax+24]
    cmp rax, r13
    jb .rp_count
    mov qword ptr [rip+rpc_in_batch], 1
    call pool_batch_begin
    lea rdi, [rip+open_array]
    mov esi, 1
    call .out
    xor r14d, r14d
.rp_batch:
    mov r15, [rip+out_cursor]
    test r14, r14
    jz .rp_batch_call
    lea rdi, [rip+comma]
    mov esi, 1
    call .out
.rp_batch_call:
    mov rdi, r12
    call .rpc_one
    test eax, eax
    jnz .rp_batch_emitted
    mov [rip+out_cursor], r15
    jmp .rp_batch_next
.rp_batch_emitted:
    inc r14
.rp_batch_next:
    mov r12, [r12+24]
    cmp r12, r13
    jb .rp_batch
    call pool_batch_end
    mov qword ptr [rip+rpc_in_batch], 0
    test r14, r14
    jnz .rp_batch_close
    mov rax, [rip+out_begin]
    mov [rip+out_cursor], rax
    jmp .rp_done
.rp_batch_close:
    lea rdi, [rip+close_array]
    mov esi, 1
    call .out
    jmp .rp_done
.rp_single:
    mov rdi, r12
    call .rpc_one
    jmp .rp_done
.rp_parse_error:
    lea rax, [rip+err_parse]
    jmp .rp_force
.rp_invalid:
    lea rax, [rip+err_invalid]
.rp_force:
    mov qword ptr [rip+rpc_id], 0
    mov [rip+rpc_result], rax
    mov rdi, rax
    call .strlen
    mov [rip+rpc_result_len], rax
    mov qword ptr [rip+rpc_error], 1
    call .rpc_emit
.rp_done:
    mov rax, [rip+out_cursor]
    sub rax, [rip+out_begin]
    cmp qword ptr [rip+out_failed], 0
    je .rp_return
    mov rax, -1
.rp_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.rpc_one:
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 8
    inc qword ptr [rip+status_rpc_requests]
    mov qword ptr [rip+rpc_id], 0
    mov qword ptr [rip+rpc_method], 0
    mov qword ptr [rip+rpc_params], 0
    mov qword ptr [rip+rpc_version], 0
    mov qword ptr [rip+rpc_invalid], 0
    mov qword ptr [rip+rpc_error], 0
    mov qword ptr [rip+chain_result], 0
    cmp qword ptr [rdi], 123
    jne .one_invalid
    mov r13, [rdi+24]
    lea r12, [rdi+32]
.one_fields:
    cmp r12, r13
    jae .one_validate
    mov r14, [r12+24]
    mov rdi, r12
    lea rsi, [rip+key_id]
    call json_streq
    test eax, eax
    jz .one_method
    lea rbx, [rip+rpc_id]
    jmp .one_set
.one_method:
    mov rdi, r12
    lea rsi, [rip+key_method]
    call json_streq
    test eax, eax
    jz .one_params
    lea rbx, [rip+rpc_method]
    jmp .one_set
.one_params:
    mov rdi, r12
    lea rsi, [rip+key_params]
    call json_streq
    test eax, eax
    jz .one_version
    lea rbx, [rip+rpc_params]
    jmp .one_set
.one_version:
    mov rdi, r12
    lea rsi, [rip+key_version]
    call json_streq
    test eax, eax
    jz .one_next
    lea rbx, [rip+rpc_version]
.one_set:
    cmp qword ptr [rbx], 0
    jne .one_duplicate
    mov [rbx], r14
    jmp .one_next
.one_duplicate:
    mov qword ptr [rip+rpc_invalid], 1
.one_next:
    mov r12, [r14+24]
    jmp .one_fields
.one_validate:
    cmp qword ptr [rip+rpc_invalid], 0
    jne .one_invalid
    mov rdi, [rip+rpc_id]
    test rdi, rdi
    jz .one_check_version
    mov rax, [rdi]
    cmp eax, 34
    je .one_check_version
    cmp eax, 35
    je .one_check_version
    cmp eax, 110
    jne .one_invalid
.one_check_version:
    mov rdi, [rip+rpc_version]
    test rdi, rdi
    jz .one_invalid
    lea rsi, [rip+version_value]
    call json_streq
    test eax, eax
    jz .one_invalid
    mov rdi, [rip+rpc_method]
    test rdi, rdi
    jz .one_invalid
    cmp qword ptr [rdi], 34
    jne .one_invalid
    mov rdi, [rip+rpc_params]
    test rdi, rdi
    jz .one_dispatch
    cmp qword ptr [rdi], 91
    je .one_dispatch
    cmp qword ptr [rdi], 123
    jne .one_invalid
.one_dispatch:
    # Notifications execute normally; only their response is suppressed.
    lea r12, [rip+method_table]
.one_find:
    mov rsi, [r12]
    test rsi, rsi
    jz .one_unknown
    mov rdi, [rip+rpc_method]
    call json_streq
    test eax, eax
    jnz .one_found
    add r12, 24
    jmp .one_find
.one_found:
    # Mode gating: in --mode mempool (2) or on dedicated --mempool-listen port,
    # only identity/metadata methods (flag bit 8 = 0x100) and WS subscriptions
    # remain active; static chain/EVM RPC endpoints return clean -32601.
    mov edx, [r12+16]
    mov eax, edx
    and eax, 0xff
    cmp qword ptr [rip+fp_cfg_mode], 2
    je .one_check_mempool_gate
    cmp qword ptr [rip+rpc_mempool_port_only], 1
    jne .one_mode_ok
.one_check_mempool_gate:
    test edx, 0x100
    jz .one_mode_disabled
.one_mode_ok:
    cmp eax, 1
    je .one_hash
    cmp eax, 2
    je .one_chain
    cmp eax, 3
    je .one_rlp
    cmp eax, 4
    je .one_snappy
    cmp eax, 5
    je .one_chain
    # Local zero-argument methods allow omitted or empty positional params.
    mov rdi, [rip+rpc_params]
    test rdi, rdi
    jz .one_static
    cmp qword ptr [rdi], 91
    jne .one_badparams
    lea rax, [rdi+32]
    cmp rax, [rdi+24]
    jne .one_badparams
.one_static:
    mov rax, [r12+8]
    jmp .one_result_string
.one_chain:
    # The temporary JSON value is released even for errors and notifications.
    # Reserve room for every ID/error envelope in the bounded 16KiB request.
    mov rsi, [rip+out_limit]
    sub rsi, [rip+out_cursor]
    sub rsi, 32768
    jbe .one_limit
    mov [rip+chain_result_capacity], rsi
    mov eax, 9
    xor edi, edi
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    syscall
    cmp rax, -4095
    jae .one_limit
    mov [rip+chain_result], rax
    mov rdi, [r12]
    mov rsi, [rip+rpc_params]
    mov rdx, rax
    mov rcx, [rip+chain_result_capacity]
    call pool_chain_rpc
    cmp rax, -32602
    je .one_badparams
    cmp rax, -32005
    je .one_limit
    cmp rax, -32003
    je .one_revert
    cmp rax, -32004
    je .one_halt
    test rax, rax
    js .one_unavailable
    mov [rip+rpc_result_len], rax
    mov rax, [rip+chain_result]
    mov [rip+rpc_result], rax
    jmp .one_emit
.one_revert:
    mov rdi, [rip+chain_result]
    mov rsi, [rip+chain_result_capacity]
    call j_init
    lea rdi, [rip+err_revert_prefix]
    call j_text
    mov rdi, [rip+execution_error_data_ptr]
    mov rsi, [rip+execution_error_data_len]
    call j_data
    mov edi, 125
    call j_char
    jmp .one_dynamic_error
.one_halt:
    mov rdi, [rip+chain_result]
    mov rsi, [rip+chain_result_capacity]
    call j_init
    lea rdi, [rip+err_halt_prefix]
    call j_text
    mov rdi, [rip+execution_error_status]
    call execution_status_text
    mov rdi, rax
    call j_text
    lea rdi, [rip+err_halt_suffix]
    call j_text
.one_dynamic_error:
    call j_finish
    test rax, rax
    js .one_limit
    mov [rip+rpc_result_len], rax
    mov rax, [rip+chain_result]
    mov [rip+rpc_result], rax
    mov qword ptr [rip+rpc_error], 1
    jmp .one_emit
.one_hash:
    call .one_hexparam
    test rax, rax
    js .one_badparams
    mov rsi, rax
    lea rdi, [rip+hash_input]
    lea rdx, [rip+hash_output]
    call keccak256
    lea rdi, [rip+hash_output]
    mov esi, 32
    jmp .one_hexresult
.one_rlp:
    call .one_hexparam
    test rax, rax
    js .one_badparams
    mov rsi, rax
    lea rdi, [rip+hash_input]
    call rlp_validate
    test eax, eax
    js .one_badparams
    lea rax, [rip+val_true]
    jmp .one_result_string
.one_snappy:
    call .one_hexparam
    test rax, rax
    js .one_badparams
    mov rsi, rax
    lea rdi, [rip+hash_input]
    lea rdx, [rip+snappy_output]
    mov ecx, 8192
    call snappy_decode
    test rax, rax
    js .one_badparams
    mov rsi, rax
    lea rdi, [rip+snappy_output]
.one_hexresult:
    lea rdx, [rip+hash_json]
    mov byte ptr [rdx], 34
    mov word ptr [rdx+1], 0x7830
    add rdx, 3
    call hex_encode
    lea rdx, [rip+hash_json]
    mov byte ptr [rdx+rax+3], 34
    add rax, 4
    mov [rip+rpc_result_len], rax
    mov [rip+rpc_result], rdx
    jmp .one_emit
.one_invalid:
    mov qword ptr [rip+rpc_invalid], 1
    mov qword ptr [rip+rpc_id], 0
    lea rax, [rip+err_invalid]
    jmp .one_error_string
.one_mode_disabled:
    lea rax, [rip+err_mode_disabled]
    jmp .one_error_string
.one_unknown:
    lea rax, [rip+err_method]
    jmp .one_error_string
.one_badparams:
    lea rax, [rip+err_params]
    jmp .one_error_string
.one_unavailable:
    cmp qword ptr [rip+io_budget_exhausted], 1
    je .one_limit
    lea rax, [rip+err_unavailable]
    jmp .one_error_string
.one_limit:
    lea rax, [rip+err_limit]
.one_error_string:
    mov qword ptr [rip+rpc_error], 1
.one_result_string:
    mov [rip+rpc_result], rax
    mov rdi, rax
    call .strlen
    mov [rip+rpc_result_len], rax
.one_emit:
    cmp qword ptr [rip+rpc_id], 0
    jne .one_emit_response
    cmp qword ptr [rip+rpc_invalid], 0
    je .one_silent
.one_emit_response:
    call .rpc_emit
    mov eax, 1
    jmp .one_return
.one_silent:
    xor eax, eax
.one_return:
    push rax
    call execution_release_error
    pop rax
    cmp qword ptr [rip+chain_result], 0
    je .one_unmapped
    push rax
    mov rdi, [rip+chain_result]
    mov rsi, [rip+chain_result_capacity]
    mov qword ptr [rip+chain_result], 0
    mov eax, 11
    syscall
    pop rax
.one_unmapped:
    add rsp, 8
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.one_hexparam:
    mov rdi, [rip+rpc_params]
    test rdi, rdi
    jz .hp_bad
    cmp qword ptr [rdi], 91
    jne .hp_bad
    lea rax, [rdi+64]
    cmp rax, [rdi+24]
    jne .hp_bad
    add rdi, 32
    cmp qword ptr [rdi], 34
    jne .hp_bad
    mov rsi, [rdi+16]
    cmp rsi, 4
    jb .hp_bad
    sub rsi, 4
    cmp rsi, 16384
    ja .hp_bad
    mov rdi, [rdi+8]
    cmp word ptr [rdi+1], 0x7830
    jne .hp_bad
    add rdi, 3
    lea rdx, [rip+hash_input]
    jmp hex_decode
.hp_bad:
    mov rax, -1
    ret

.rpc_emit:
    lea rdi, [rip+response_prefix]
    mov esi, OFFSET FLAT:response_prefix_len
    call .out
    mov rax, [rip+rpc_id]
    test rax, rax
    jz .emit_null
    mov rdi, [rax+8]
    mov rsi, [rax+16]
    call .out
    jmp .emit_result
.emit_null:
    lea rdi, [rip+val_null]
    mov esi, 4
    call .out
.emit_result:
    cmp qword ptr [rip+rpc_error], 0
    jne .emit_error_key
    lea rdi, [rip+result_key]
    mov esi, OFFSET FLAT:result_key_len
    jmp .emit_payload
.emit_error_key:
    lea rdi, [rip+error_key]
    mov esi, OFFSET FLAT:error_key_len
.emit_payload:
    call .out
    mov rdi, [rip+rpc_result]
    mov rsi, [rip+rpc_result_len]
    call .out
    lea rdi, [rip+close_object]
    mov esi, 1
    jmp .out
.out:
    mov rax, [rip+out_cursor]
    lea rdx, [rax+rsi]
    cmp rdx, [rip+out_limit]
    ja .out_full
    mov [rip+out_cursor], rdx
    mov rcx, rsi
    mov rsi, rdi
    mov rdi, rax
    rep movsb
    ret
.out_full:
    mov qword ptr [rip+out_failed], 1
    ret
.strlen:
    xor eax, eax
.strlen_loop:
    cmp byte ptr [rdi+rax], 0
    je .strlen_done
    inc rax
    jmp .strlen_loop
.strlen_done:
    ret

.section .rodata
key_id: .asciz "id"
key_method: .asciz "method"
key_params: .asciz "params"
key_version: .asciz "jsonrpc"
version_value: .asciz "2.0"
response_prefix: .ascii "{\"jsonrpc\":\"2.0\",\"id\":"
.set response_prefix_len, .-response_prefix
result_key: .ascii ",\"result\":"
.set result_key_len, .-result_key
error_key: .ascii ",\"error\":"
.set error_key_len, .-error_key
close_object: .ascii "}"
open_array: .ascii "["
close_array: .ascii "]"
comma: .ascii ","
val_null: .asciz "null"
val_true: .asciz "true"
val_false: .asciz "false"
val_zero: .asciz "\"0x0\""
val_chain: .asciz "\"0x89\""
val_network: .asciz "\"137\""
val_accounts: .asciz "[]"
val_client: .asciz "\"free-polygon/1.0.0/x86_64-linux-asm\""
val_capabilities: .asciz "{\"experiment\":true,\"runtime\":\"handwritten-x86_64-assembly\",\"liveChain\":false,\"peerTransport\":false,\"evm\":false}"
err_parse: .asciz "{\"code\":-32700,\"message\":\"Parse error\"}"
err_invalid: .asciz "{\"code\":-32600,\"message\":\"Invalid Request\"}"
err_method: .asciz "{\"code\":-32601,\"message\":\"Method not found\"}"
err_mode_disabled: .asciz "{\"code\":-32601,\"message\":\"Method disabled in mempool-only mode\"}"
err_params: .asciz "{\"code\":-32602,\"message\":\"Invalid params\"}"
err_unavailable: .asciz "{\"code\":-32000,\"message\":\"Chain data unavailable or operation unsupported\"}"
err_limit: .asciz "{\"code\":-32005,\"message\":\"Request exceeds the configured resource limit\"}"
err_revert_prefix: .asciz "{\"code\":3,\"message\":\"execution reverted\",\"data\":"
err_halt_prefix: .asciz "{\"code\":-32000,\"message\":\""
err_halt_suffix: .asciz "\"}"

.macro METHOD label, name, value, kind=0
\label: .asciz "\name"
.endm
METHOD m_chain, eth_chainId, val_chain
METHOD m_net, net_version, val_network
METHOD m_client, web3_clientVersion, val_client
METHOD m_peers, net_peerCount, val_zero
METHOD m_listening, net_listening, val_false
METHOD m_accounts, eth_accounts, val_accounts
METHOD m_mining, eth_mining, val_false
METHOD m_hashrate, eth_hashrate, val_zero
METHOD m_hash, web3_sha3, 0
METHOD m_rlp, experiment_rlpValidate, 0
METHOD m_snappy, experiment_snappyDecompress, 0
METHOD m_caps, experiment_capabilities, val_capabilities
METHOD m_head, eth_blockNumber, 0
METHOD m_sync, eth_syncing, 0
METHOD m_block, eth_getBlockByNumber, 0
METHOD m_blockhash, eth_getBlockByHash, 0
METHOD m_blocktxcount, eth_getBlockTransactionCountByNumber, 0
METHOD m_blocktxcounthash, eth_getBlockTransactionCountByHash, 0
METHOD m_unclecount, eth_getUncleCountByBlockNumber, 0
METHOD m_unclecounthash, eth_getUncleCountByBlockHash, 0
METHOD m_blocktx, eth_getTransactionByBlockNumberAndIndex, 0
METHOD m_blocktxhash, eth_getTransactionByBlockHashAndIndex, 0
METHOD m_tx, eth_getTransactionByHash, 0
METHOD m_receipt, eth_getTransactionReceipt, 0
METHOD m_receipts, eth_getBlockReceipts, 0
METHOD m_logs, eth_getLogs, 0
METHOD m_balance, eth_getBalance, 0
METHOD m_nonce, eth_getTransactionCount, 0
METHOD m_code, eth_getCode, 0
METHOD m_storage, eth_getStorageAt, 0
METHOD m_proof, eth_getProof, 0
METHOD m_call, eth_call, 0
METHOD m_estimate, eth_estimateGas, 0
METHOD m_access, eth_createAccessList, 0
METHOD m_trace, debug_traceCall, 0
METHOD m_replay, debug_traceTransaction, 0
METHOD m_rawtx, eth_getRawTransactionByHash, 0
METHOD m_rawblocktx, eth_getRawTransactionByBlockNumberAndIndex, 0
METHOD m_rawblocktxhash, eth_getRawTransactionByBlockHashAndIndex, 0
METHOD m_send, eth_sendRawTransaction, 0
METHOD m_gas, eth_gasPrice, 0
METHOD m_fee, eth_feeHistory, 0
METHOD m_author, bor_getAuthor, 0
METHOD m_priority, eth_maxPriorityFeePerGas, 0
METHOD m_filter_new, eth_newFilter, 0
METHOD m_filter_block, eth_newBlockFilter, 0
METHOD m_filter_pending, eth_newPendingTransactionFilter, 0
METHOD m_filter_changes, eth_getFilterChanges, 0
METHOD m_filter_logs, eth_getFilterLogs, 0
METHOD m_filter_delete, eth_uninstallFilter, 0
METHOD m_subscribe, eth_subscribe, 0
METHOD m_unsubscribe, eth_unsubscribe, 0
.align 8
# Flag 0x100 marks methods permitted in --mode mempool / --mempool-listen:
# eth_chainId, net_version, web3_clientVersion, net_peerCount, net_listening,
# eth_subscribe, eth_unsubscribe.
method_table:
    .quad m_chain,val_chain,0x100, m_net,val_network,0x100, m_client,val_client,0x100
    .quad m_peers,val_zero,0x105, m_listening,val_false,0x105, m_accounts,val_accounts,0
    .quad m_mining,val_false,0, m_hashrate,val_zero,0, m_caps,val_capabilities,5
    .quad m_hash,0,1, m_rlp,0,3, m_snappy,0,4
    .quad m_head,0,2, m_sync,0,2, m_block,0,2, m_blockhash,0,2
    .quad m_blocktxcount,0,2,m_blocktxcounthash,0,2,m_unclecount,0,2,m_unclecounthash,0,2
    .quad m_blocktx,0,2,m_blocktxhash,0,2
    .quad m_tx,0,2, m_receipt,0,2, m_receipts,0,2, m_logs,0,2
    .quad m_balance,0,2, m_nonce,0,2, m_code,0,2, m_storage,0,2
    .quad m_proof,0,2, m_call,0,2, m_estimate,0,2, m_send,0,2
    .quad m_access,0,2,m_trace,0,2
    .quad m_replay,0,2
    .quad m_rawtx,0,2,m_rawblocktx,0,2,m_rawblocktxhash,0,2
    .quad m_gas,0,2, m_fee,0,2
    .quad m_author,0,2
    .quad m_priority,0,2
    .quad m_filter_new,0,2,m_filter_block,0,2,m_filter_pending,0,2
    .quad m_filter_changes,0,2,m_filter_logs,0,2,m_filter_delete,0,2
    .quad m_subscribe,0,0x102,m_unsubscribe,0,0x102
    .quad 0,0,0
.section .bss
snappy_output: .skip 8192
.section .note.GNU-stack,"",@progbits
