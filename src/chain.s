.intel_syntax noprefix
.section .text
.global chain_start, chain_rpc, chain_active, chain_account, chain_fresh
.global chain_storage, chain_code, chain_address, chain_slot, chain_account_exists
.global chain_nonce, chain_balance, chain_storage_root, chain_code_hash
.global chain_storage_value, chain_code_bytes, chain_code_length
.global chain_header_time, chain_timestamp
.global chain_account_proof, chain_account_proof_size, chain_storage_proof, chain_storage_proof_size

# Connect a real ETH/SNAP peer; all request handling remains in this process.
chain_start:
    push r12
    call head_configure
    call peer_connect
    test rax, rax
    js .ch_start_bad
    mov r12, rax
    mov qword ptr [rip+eth_silent], 1
    mov qword ptr [rip+eth_initialized], 0
    mov rdi, r12
    call eth_probe_header
    test eax, eax
    js .ch_start_peer_bad
    mov qword ptr [rip+chain_active], 1
    call .ch_header_time
    test eax, eax
    js .ch_start_peer_bad
    lea rdi, [rip+eth_header_raw]
    mov rsi, [rip+eth_header_size]
    call block_header_decode
    cmp rax, 1
    jne .ch_start_peer_bad
    xor eax, eax
    call io_end
    pop r12
    ret
.ch_start_peer_bad:
    call peer_report_error
    mov eax, 3
    mov rdi, [rip+peer_fd]
    syscall
    mov qword ptr [rip+peer_fd], -1
.ch_start_bad:
    mov qword ptr [rip+chain_active], 0
    call head_retry_later
    call io_end
    mov eax, -1
    pop r12
    ret

# Header timestamp is freshness evidence, never a consensus proof.
.ch_header_time:
chain_header_time:
    lea rdi, [rip+eth_header_raw]
    mov rsi, [rip+eth_header_size]
    call rlp_view
    test rax, rax
    jz .ch_time_bad
    mov rdi, rax
    mov rsi, rdx
    mov edx, 11
    call rlp_nth
    test rax, rax
    jz .ch_time_bad
    test r8d, r8d
    jnz .ch_time_bad
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .ch_time_bad
    mov [rip+chain_timestamp], rax
    xor eax, eax
    ret
.ch_time_bad:
    mov eax, -1
    ret
.ch_fresh:
chain_fresh:
    cmp qword ptr [rip+chain_active], 1
    jne .ch_time_bad
    mov eax, 228
    xor edi, edi
    lea rsi, [rip+chain_now]
    syscall
    test eax, eax
    js .ch_time_bad
    mov rax, [rip+chain_now]
    mov rdx, [rip+chain_timestamp]
    lea rcx, [rax+30]
    cmp rdx, rcx
    ja .ch_time_bad
    sub rax, rdx
    cmp rax, 30
    jg .ch_time_bad
    xor eax, eax
    ret

# chain_rpc(method C string,params token,out,capacity)->JSON value length or
# a negative JSON-RPC error code. No peer data is accepted without its proof.
chain_rpc:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13, rsi
    mov rdi, rdx
    mov rsi, rcx
    call j_init
    lea r14, [rip+chain_methods]
.ch_find:
    mov rsi, [r14]
    test rsi, rsi
    jz .ch_unavailable
    mov rdi, r12
    call c_streq
    test eax, eax
    jnz .ch_found
    add r14, 16
    jmp .ch_find
.ch_found:
    mov rbp, [r14+8]
    cmp ebp, 90
    jae .ch_subscriptions
    cmp ebp, 80
    jae .ch_filters
    cmp ebp, 70
    jae .ch_pending
    cmp ebp, 60
    jae .ch_fees
    cmp ebp, 53
    je .ch_author
    cmp ebp, 50
    jae .ch_lookup
    cmp ebp, 40
    jae .ch_execution
    cmp ebp, 30
    jae .ch_receipts
    cmp ebp, 20
    jae .ch_block
    cmp ebp, 10
    jae .ch_status
    cmp ebp, 2
    jbe .ch_fresh_zero
    cmp qword ptr [rip+chain_active], 1
    jne .ch_unavailable
    cmp ebp, 8
    je .ch_zero_params
    # Address and explicit block parameter for state methods.
    mov rdi, r13
    xor esi, esi
    call json_param
    mov rdi, rax
    lea rsi, [rip+chain_address]
    mov edx, 20
    call json_hex
    cmp eax, 20
    jne .ch_params
    mov ebx, 1
    cmp ebp, 7
    je .ch_proof_params
    cmp ebp, 5
    jne .ch_tag
    mov rdi, r13
    mov esi, 1
    call json_param
    mov rdi, rax
    lea rsi, [rip+chain_slot]
    call json_word
    test eax, eax
    js .ch_params
    mov ebx, 2
    jmp .ch_tag
.ch_proof_params:
    mov rdi, r13
    mov esi, 1
    call json_param
    mov rdi, rax
    call chain_proof_keys
    test eax, eax
    js .ch_params
    mov ebx, 2
.ch_tag:
    mov rdi, r13
    mov esi, ebx
    call json_param
    test rax, rax
    jz .ch_params
    mov r15, rax
.ch_tag_ok:
    mov rdi, r13
    lea esi, [ebx+1]
    call json_param
    test rax, rax
    jnz .ch_params
    mov rdi, r15
    call chain_select_state
    test rax, rax
    js .ch_return
    call chain_account
    test eax, eax
    js .ch_unavailable
    cmp ebp, 3
    je .ch_balance
    cmp ebp, 4
    je .ch_nonce
    cmp ebp, 5
    je .ch_storage
    cmp ebp, 6
    je .ch_code
    cmp ebp, 7
    je .ch_proof
    jmp .ch_unavailable
.ch_fresh_zero:
    call .ch_fresh
    test eax, eax
    js .ch_unavailable
.ch_zero_params:
    call .ch_empty_params
    test eax, eax
    jz .ch_params
    cmp ebp, 1
    je .ch_head
    cmp ebp, 2
    je .ch_not_syncing
    jmp .ch_unavailable
.ch_head:
    mov rdi, [rip+eth_head_number]
    call j_u64
    jmp .ch_done
.ch_not_syncing:
    lea rdi, [rip+ch_false]
    call j_text
    jmp .ch_done
.ch_balance:
    lea rdi, [rip+chain_balance]
    mov esi, 32
    call j_quantity
    jmp .ch_done
.ch_nonce:
    mov rdi, [rip+chain_nonce]
    call j_u64
    jmp .ch_done
.ch_storage:
    call chain_storage
    test eax, eax
    js .ch_unavailable
    lea rdi, [rip+chain_storage_value]
    mov esi, 32
    call j_data
    jmp .ch_done
.ch_code:
    call chain_code
    test eax, eax
    js .ch_unavailable
    lea rdi, [rip+chain_code_bytes]
    mov rsi, [rip+chain_code_length]
    call j_data
    jmp .ch_done
.ch_proof:
    call chain_proof_json
    test eax, eax
    js .ch_unavailable
    jmp .ch_done
.ch_status:
    call .ch_empty_params
    test eax, eax
    jz .ch_params
    cmp ebp, 10
    je .ch_peers
    cmp ebp, 11
    je .ch_listening
    cmp qword ptr [rip+chain_active], 1
    jne .ch_caps_off
    lea rdi, [rip+ch_caps_on]
    jmp .ch_status_text
.ch_caps_off:
    lea rdi, [rip+ch_caps_off_text]
    jmp .ch_status_text
.ch_peers:
    mov rdi, [rip+chain_active]
    call j_u64
    jmp .ch_done
.ch_listening:
    # No inbound P2P listener is opened by this outbound client.
    lea rdi, [rip+ch_false]
.ch_status_text:
    call j_text
    jmp .ch_done
.ch_block:
    mov rdi, rbp
    mov rsi, r13
    call block_rpc
    test rax, rax
    js .ch_return
    jmp .ch_done
.ch_receipts:
    mov rdi, rbp
    mov rsi, r13
    call receipt_rpc
    test rax, rax
    js .ch_return
    jmp .ch_done
.ch_execution:
    mov rdi, rbp
    mov rsi, r13
    cmp ebp, 44
    je .ch_replay
    call execution_rpc
    test rax, rax
    js .ch_return
    jmp .ch_done
.ch_replay:
    call execution_replay_rpc
    test rax, rax
    js .ch_return
    jmp .ch_done
.ch_lookup:
    mov rdi, rbp
    mov rsi, r13
    call lookup_rpc
    test rax, rax
    js .ch_return
    jmp .ch_done
.ch_author:
    mov rdi, r13
    call bor_author_rpc
    test rax, rax
    js .ch_return
    jmp .ch_done
.ch_pending:
    mov rdi, rbp
    mov rsi, r13
    call pending_rpc
    test rax, rax
    js .ch_return
    jmp .ch_done
.ch_fees:
    mov rdi, rbp
    mov rsi, r13
    call fees_rpc
    test rax, rax
    js .ch_return
    jmp .ch_done
.ch_filters:
    mov rdi, rbp
    mov rsi, r13
    call filters_rpc
    test rax, rax
    js .ch_return
    jmp .ch_done
.ch_subscriptions:
    mov rdi, rbp
    mov rsi, r13
    call subscriptions_rpc
    test rax, rax
    js .ch_return
.ch_done:
    call j_finish
    test rax, rax
    js .ch_limit
    jmp .ch_return
.ch_params:
    mov rax, -32602
    jmp .ch_return
.ch_unavailable:
    mov rax, -32000
    jmp .ch_return
.ch_limit:
    mov rax, -32005
.ch_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.ch_empty_params:
    mov eax, 1
    test r13, r13
    jz .ch_empty_done
    cmp qword ptr [r13], 91
    jne .ch_empty_bad
    lea rdx, [r13+32]
    cmp rdx, [r13+24]
    jne .ch_empty_bad
.ch_empty_done:
    ret
.ch_empty_bad:
    xor eax, eax
    ret

# Authenticated account lookup. Account-list advertisements are not trusted:
# derive the actual account exclusively from the root-bound Patricia proof.
chain_account:
    push rbp
    push r12
    push r13
    push r14
    push r15
    cmp qword ptr [rip+peer_snap], 1
    jne .ca_bad
    lea rdi, [rip+chain_address]
    mov esi, 20
    lea rdx, [rip+chain_account_hash]
    call keccak256
    lea rdi, [rip+account_request+4]
    lea rsi, [rip+chain_state_root]
    mov ecx, 4
    rep movsq
    lea rdi, [rip+account_request+37]
    lea rsi, [rip+chain_account_hash]
    mov ecx, 4
    rep movsq
    lea rdi, [rip+account_request+70]
    lea rsi, [rip+chain_account_hash]
    mov ecx, 4
    rep movsq
    mov rdi, [rip+peer_fd]
    mov rsi, [rip+peer_snap_base]
    lea rdx, [rip+account_request]
    mov ecx, 105
    call eth_send
    test eax, eax
    js .ca_bad
    mov rdi, [rip+peer_fd]
    mov rsi, [rip+peer_snap_base]
    inc rsi
    call eth_receive
    test rax, rax
    js .ca_bad
    mov rsi, rax
    mov edi, 2
    lea rdx, [rip+chain_account_proof]
    call .ch_extract_proof
    test rax, rax
    js .ca_bad
    mov [rip+chain_account_proof_size], rax
    mov rcx, rax
    lea rdi, [rip+chain_state_root]
    lea rsi, [rip+chain_account_hash]
    lea rdx, [rip+chain_account_proof]
    call mpt_verify
    test eax, eax
    js .ca_bad
    mov [rip+chain_account_exists], rax
    test eax, eax
    jz .ca_absent
    mov rsi, [rip+mpt_value_len]
    cmp rsi, 256
    ja .ca_bad
    mov rdi, [rip+mpt_value_ptr]
    call rlp_validate
    test eax, eax
    js .ca_bad
    mov rdi, [rip+mpt_value_ptr]
    mov rsi, [rip+mpt_value_len]
    call rlp_view
    cmp r8d, 1
    jne .ca_bad
    mov r14, rax
    mov r15, rdx
    mov edx, 4
    call .ca_field
    test rax, rax
    jnz .ca_bad
    xor edx, edx
    call .ca_field
    test rax, rax
    jz .ca_bad
    test r8d, r8d
    jnz .ca_bad
    mov rdi, rax
    mov rsi, rdx
    call be_u64
    test edx, edx
    js .ca_bad
    mov [rip+chain_nonce], rax
    mov edx, 1
    call .ca_field
    test rax, rax
    jz .ca_bad
    test r8d, r8d
    jnz .ca_bad
    mov rsi, rax
    lea rdi, [rip+chain_balance]
    call .ch_word
    test eax, eax
    js .ca_bad
    mov edx, 2
    call .ca_field
    test rax, rax
    jz .ca_bad
    test r8d, r8d
    jnz .ca_bad
    cmp rdx, 32
    jne .ca_bad
    mov rsi, rax
    lea rdi, [rip+chain_storage_root]
    mov ecx, 4
    rep movsq
    mov edx, 3
    call .ca_field
    test rax, rax
    jz .ca_bad
    test r8d, r8d
    jnz .ca_bad
    cmp rdx, 32
    jne .ca_bad
    mov rsi, rax
    lea rdi, [rip+chain_code_hash]
    mov ecx, 4
    rep movsq
    mov eax, 1
    jmp .ca_return
.ca_absent:
    lea rdi, [rip+chain_balance]
    xor eax, eax
    mov ecx, 4
    rep stosq
    mov qword ptr [rip+chain_nonce], 0
    lea rdi, [rip+chain_storage_root]
    lea rsi, [rip+ch_empty_root]
    mov ecx, 4
    rep movsq
    lea rdi, [rip+chain_code_hash]
    lea rsi, [rip+ch_empty_code]
    mov ecx, 4
    rep movsq
    xor eax, eax
    jmp .ca_return
.ca_bad:
    call .ch_state_unavailable
.ca_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    ret
.ca_field:
    mov rdi, r14
    mov rsi, r15
    jmp rlp_nth

# Extract the proof list from a canonical SNAP range response.
# edi=request id, rsi=response length, rdx=64KiB proof destination.
.ch_extract_proof:
    push rbp
    push r12
    push r13
    push r14
    mov rbp, rdi
    mov r12, rdx
    lea rdi, [rip+eth_payload]
    call rlp_view
    test rax, rax
    jz .cep_bad
    cmp r8d, 1
    jne .cep_bad
    mov r13, rax
    mov r14, rdx
    mov rdi, r13
    mov rsi, r14
    xor edx, edx
    call rlp_nth
    test rax, rax
    jz .cep_bad
    test r8d, r8d
    jnz .cep_bad
    cmp rdx, 1
    jne .cep_bad
    cmp [rax], bpl
    jne .cep_bad
    mov rdi, r13
    mov rsi, r14
    mov edx, 3
    call rlp_nth
    test rax, rax
    jnz .cep_bad
    mov rdi, r13
    mov rsi, r14
    mov edx, 2
    call rlp_nth
    test rax, rax
    jz .cep_bad
    cmp r8d, 1
    jne .cep_bad
    cmp rcx, 65536
    ja .cep_bad
    lea rsi, [rax+rdx]
    sub rsi, rcx
    mov rax, rcx
    mov rdi, r12
    rep movsb
    jmp .cep_return
.cep_bad:
    mov rax, -1
.cep_return:
    pop r14
    pop r13
    pop r12
    pop rbp
    ret

# Right-align canonical BE integer payload into a 32-byte output.
.ch_word:
    cmp rdx, 32
    ja .cw_bad
    test rdx, rdx
    jz .cw_zero
    cmp byte ptr [rsi], 0
    je .cw_bad
.cw_zero:
    mov r8, rsi
    mov r9, rdx
    xor eax, eax
    mov ecx, 32
    rep stosb
    sub rdi, r9
    mov rsi, r8
    mov rcx, r9
    rep movsb
    xor eax, eax
    ret
.cw_bad:
    mov eax, -1
    ret

chain_storage:
    push r12
    mov qword ptr [rip+chain_storage_proof_size], 1
    mov byte ptr [rip+chain_storage_proof], 0xc0
    lea rdi, [rip+chain_storage_value]
    xor eax, eax
    mov ecx, 4
    rep stosq
    lea rdi, [rip+chain_storage_root]
    lea rsi, [rip+ch_empty_root]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jnz .cs_good
    lea rdi, [rip+chain_slot]
    mov esi, 32
    lea rdx, [rip+chain_slot_hash]
    call keccak256
    lea rdi, [rip+storage_request+4]
    lea rsi, [rip+chain_state_root]
    mov ecx, 4
    rep movsq
    lea rdi, [rip+storage_request+38]
    lea rsi, [rip+chain_account_hash]
    mov ecx, 4
    rep movsq
    lea rdi, [rip+storage_request+71]
    lea rsi, [rip+chain_slot_hash]
    mov ecx, 4
    rep movsq
    lea rdi, [rip+storage_request+104]
    lea rsi, [rip+chain_slot_hash]
    mov ecx, 4
    rep movsq
    mov rdi, [rip+peer_fd]
    mov rsi, [rip+peer_snap_base]
    add rsi, 2
    lea rdx, [rip+storage_request]
    mov ecx, 139
    call eth_send
    test eax, eax
    js .cs_bad
    mov rdi, [rip+peer_fd]
    mov rsi, [rip+peer_snap_base]
    add rsi, 3
    call eth_receive
    test rax, rax
    js .cs_bad
    mov rsi, rax
    mov edi, 3
    lea rdx, [rip+chain_storage_proof]
    call .ch_extract_proof
    test rax, rax
    js .cs_bad
    mov [rip+chain_storage_proof_size], rax
    mov rcx, rax
    lea rdi, [rip+chain_storage_root]
    lea rsi, [rip+chain_slot_hash]
    lea rdx, [rip+chain_storage_proof]
    call mpt_verify
    test eax, eax
    js .cs_bad
    jz .cs_good
    mov rdi, [rip+mpt_value_ptr]
    mov rsi, [rip+mpt_value_len]
    mov r12, rsi
    call rlp_view
    test rax, rax
    jz .cs_bad
    test r8d, r8d
    jnz .cs_bad
    cmp rcx, r12
    jne .cs_bad
    mov rsi, rax
    lea rdi, [rip+chain_storage_value]
    call .ch_word
    test eax, eax
    js .cs_bad
.cs_good:
    xor eax, eax
    pop r12
    ret
.cs_bad:
    call .ch_state_unavailable
    pop r12
    ret

chain_code:
    push r12
    push r13
    mov qword ptr [rip+chain_code_length], 0
    lea rdi, [rip+chain_code_hash]
    lea rsi, [rip+ch_empty_code]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jnz .cc_good
    lea rdi, [rip+code_request+4]
    lea rsi, [rip+chain_code_hash]
    mov ecx, 4
    rep movsq
    mov rdi, [rip+peer_fd]
    mov rsi, [rip+peer_snap_base]
    add rsi, 4
    lea rdx, [rip+code_request]
    mov ecx, 40
    call eth_send
    test eax, eax
    js .cc_bad
    mov rdi, [rip+peer_fd]
    mov rsi, [rip+peer_snap_base]
    add rsi, 5
    call eth_receive
    test rax, rax
    js .cc_bad
    lea rdi, [rip+eth_payload]
    mov rsi, rax
    call rlp_view
    cmp r8d, 1
    jne .cc_bad
    mov r12, rax
    mov r13, rdx
    mov rdi, r12
    mov rsi, r13
    xor edx, edx
    call rlp_nth
    test rax, rax
    jz .cc_bad
    test r8d, r8d
    jnz .cc_bad
    cmp rdx, 1
    jne .cc_bad
    cmp byte ptr [rax], 4
    jne .cc_bad
    mov rdi, r12
    mov rsi, r13
    mov edx, 2
    call rlp_nth
    test rax, rax
    jnz .cc_bad
    mov rdi, r12
    mov rsi, r13
    mov edx, 1
    call rlp_nth
    test rax, rax
    jz .cc_bad
    cmp r8d, 1
    jne .cc_bad
    mov rdi, rax
    mov rsi, rdx
    mov r12, rdx
    call rlp_view
    test rax, rax
    jz .cc_bad
    test r8d, r8d
    jnz .cc_bad
    cmp rcx, r12
    jne .cc_bad
    cmp rdx, 32768
    ja .cc_bad
    mov [rip+chain_code_length], rdx
    mov rsi, rax
    lea rdi, [rip+chain_code_bytes]
    mov rcx, rdx
    rep movsb
    lea rdi, [rip+chain_code_bytes]
    mov rsi, [rip+chain_code_length]
    lea rdx, [rip+chain_code_digest]
    call keccak256
    lea rdi, [rip+chain_code_digest]
    lea rsi, [rip+chain_code_hash]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jz .cc_bad
.cc_good:
    xor eax, eax
    jmp .cc_return
.cc_bad:
    call .ch_state_unavailable
.cc_return:
    pop r13
    pop r12
    ret

# A connected ETH peer may lack SNAP, the selected historical trie, or valid
# root-bound proof/code data. With alternatives, schedule ordinary pool failure
# handling at the next main-loop boundary. Never close, select, change a root,
# or retry an RPC here: every remaining member of this batch stays on this peer.
# Proven account/storage absence returns success above and never penalizes it.
# A single configured peer retains the original request-level error behavior.
.ch_state_unavailable:
    cmp qword ptr [rip+peers_count], 2
    jb .ch_state_unavailable_return
    mov qword ptr [rip+eth_failed], 1
.ch_state_unavailable_return:
    mov eax, -1
    ret

.section .rodata
ch_head_name: .asciz "eth_blockNumber"
ch_sync_name: .asciz "eth_syncing"
ch_balance_name: .asciz "eth_getBalance"
ch_nonce_name: .asciz "eth_getTransactionCount"
ch_storage_name: .asciz "eth_getStorageAt"
ch_code_name: .asciz "eth_getCode"
ch_proof_name: .asciz "eth_getProof"
ch_peers_name: .asciz "net_peerCount"
ch_listening_name: .asciz "net_listening"
ch_caps_name: .asciz "experiment_capabilities"
ch_block_name: .asciz "eth_getBlockByNumber"
ch_blockhash_name: .asciz "eth_getBlockByHash"
ch_txcount_name: .asciz "eth_getBlockTransactionCountByNumber"
ch_txcount_hash_name: .asciz "eth_getBlockTransactionCountByHash"
ch_unclecount_name: .asciz "eth_getUncleCountByBlockNumber"
ch_unclecount_hash_name: .asciz "eth_getUncleCountByBlockHash"
ch_blocktx_name: .asciz "eth_getTransactionByBlockNumberAndIndex"
ch_blocktx_hash_name: .asciz "eth_getTransactionByBlockHashAndIndex"
ch_receipts_name: .asciz "eth_getBlockReceipts"
ch_logs_name: .asciz "eth_getLogs"
ch_call_name: .asciz "eth_call"
ch_estimate_name: .asciz "eth_estimateGas"
ch_access_name: .asciz "eth_createAccessList"
ch_trace_name: .asciz "debug_traceCall"
ch_replay_name: .asciz "debug_traceTransaction"
ch_lookup_tx_name: .asciz "eth_getTransactionByHash"
ch_lookup_receipt_name: .asciz "eth_getTransactionReceipt"
ch_lookup_raw_name: .asciz "eth_getRawTransactionByHash"
ch_raw_blocktx_name: .asciz "eth_getRawTransactionByBlockNumberAndIndex"
ch_raw_blocktx_hash_name: .asciz "eth_getRawTransactionByBlockHashAndIndex"
ch_author_name: .asciz "bor_getAuthor"
ch_send_name: .asciz "eth_sendRawTransaction"
ch_gas_name: .asciz "eth_gasPrice"
ch_priority_name: .asciz "eth_maxPriorityFeePerGas"
ch_feehistory_name: .asciz "eth_feeHistory"
ch_filter_new: .asciz "eth_newFilter"
ch_filter_block: .asciz "eth_newBlockFilter"
ch_filter_pending: .asciz "eth_newPendingTransactionFilter"
ch_filter_changes: .asciz "eth_getFilterChanges"
ch_filter_logs: .asciz "eth_getFilterLogs"
ch_filter_delete: .asciz "eth_uninstallFilter"
ch_subscribe: .asciz "eth_subscribe"
ch_unsubscribe: .asciz "eth_unsubscribe"
.align 8
chain_methods:
    .quad ch_head_name,1,ch_sync_name,2,ch_balance_name,3,ch_nonce_name,4
    .quad ch_storage_name,5,ch_code_name,6,ch_proof_name,7,ch_peers_name,10,ch_listening_name,11,ch_caps_name,12
    .quad ch_block_name,20,ch_blockhash_name,21,ch_txcount_name,22,ch_txcount_hash_name,23
    .quad ch_unclecount_name,24,ch_unclecount_hash_name,25,ch_blocktx_name,26,ch_blocktx_hash_name,27
    .quad ch_raw_blocktx_name,28,ch_raw_blocktx_hash_name,29
    .quad ch_receipts_name,30,ch_logs_name,31
    .quad ch_call_name,40,ch_estimate_name,41,ch_access_name,42,ch_trace_name,43
    .quad ch_replay_name,44
    .quad ch_lookup_tx_name,50,ch_lookup_receipt_name,51,ch_lookup_raw_name,52,ch_author_name,53
    .quad ch_gas_name,60,ch_priority_name,61,ch_feehistory_name,62
    .quad ch_send_name,70
    .quad ch_filter_new,80,ch_filter_block,81,ch_filter_pending,82
    .quad ch_filter_changes,83,ch_filter_logs,84,ch_filter_delete,85
    .quad ch_subscribe,90,ch_unsubscribe,91,0,0
tag_latest: .asciz "latest"
ch_false: .asciz "false"
ch_caps_on: .asciz "{\"experiment\":true,\"runtime\":\"handwritten-x86_64-assembly\",\"liveChain\":true,\"peerTransport\":true,\"evm\":true,\"canonicalityVerified\":false,\"committedReceiptsVerified\":true,\"legacyBorReceiptsVerified\":false,\"diskTransactionIndex\":false}"
ch_caps_off_text: .asciz "{\"experiment\":true,\"runtime\":\"handwritten-x86_64-assembly\",\"liveChain\":false,\"peerTransport\":false,\"evm\":true,\"canonicalityVerified\":false,\"legacyBorReceiptsVerified\":false,\"diskTransactionIndex\":false}"
ch_empty_root:
    .byte 0x56,0xe8,0x1f,0x17,0x1b,0xcc,0x55,0xa6,0xff,0x83,0x45,0xe6,0x92,0xc0,0xf8,0x6e
    .byte 0x5b,0x48,0xe0,0x1b,0x99,0x6c,0xad,0xc0,0x01,0x62,0x2f,0xb5,0xe3,0x63,0xb4,0x21
ch_empty_code:
    .byte 0xc5,0xd2,0x46,0x01,0x86,0xf7,0x23,0x3c,0x92,0x7e,0x7d,0xb2,0xdc,0xc7,0x03,0xc0
    .byte 0xe5,0x00,0xb6,0x53,0xca,0x82,0x27,0x3b,0x7b,0xfa,0xd8,0x04,0x5d,0x85,0xa4,0x70
.section .data
account_request: .byte 0xf8,0x67,2,0xa0
    .skip 32
    .byte 0xa0
    .skip 32
    .byte 0xa0
    .skip 32
    .byte 0x82,0x40,0
storage_request: .byte 0xf8,0x89,3,0xa0
    .skip 32
    .byte 0xe1,0xa0
    .skip 32
    .byte 0xa0
    .skip 32
    .byte 0xa0
    .skip 32
    .byte 0x82,0x40,0
code_request: .byte 0xe7,4,0xe1,0xa0
    .skip 32
    .byte 0x83,1,0,0
.section .bss
chain_active: .quad 0
chain_timestamp: .quad 0
chain_now: .skip 16
chain_address: .skip 20
chain_account_hash: .skip 32
chain_account_exists: .quad 0
chain_nonce: .quad 0
chain_balance: .skip 32
chain_storage_root: .skip 32
chain_code_hash: .skip 32
chain_account_proof_size: .quad 0
chain_account_proof: .skip 65536
chain_slot: .skip 32
chain_slot_hash: .skip 32
chain_storage_value: .skip 32
chain_storage_proof_size: .quad 0
chain_storage_proof: .skip 65536
chain_code_length: .quad 0
chain_code_bytes: .skip 32768
chain_code_digest: .skip 32
.section .note.GNU-stack,"",@progbits
