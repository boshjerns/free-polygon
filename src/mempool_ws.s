.intel_syntax noprefix

# Dual-Protocol Low-Latency Streaming Mempool WebSocket API & Single-Serialization Broadcaster
#
# Supported actions on `/ws` (alongside standard JSON-RPC `eth_subscribe`):
#   {"action":"subscribe","channel":"pending_txs","filters":{...}}
#   {"action":"subscribe","channel":"status_updates","filters":{...}}
#   {"action":"subscribe","channel":"blocks"}
#   {"action":"subscribe","channel":"logs","filters":{...}}
#   {"action":"subscribe","channel":"mempool","filters":{...}}
#   {"action":"unsubscribe","subscription_id":"mp_..."}  (omit ID -> remove all on conn)
#   {"action":"ping"} -> {"type":"pong","ts_ms":...}

.equ MAX_MEMPOOL_SUBS, 256
.equ SUB_STRIDE,       0x1200
.equ SCRATCH_STRIDE,   0x40000
.equ REPLAY_MAX_SCAN,  512

.section .data
.balign 8
.global mempool_ws_queue_cap
mempool_ws_queue_cap: .quad 2097152

.section .text
.global mempool_ws_handle_msg, mempool_ws_on_close
.global mempool_ws_fanout_pending, mempool_ws_fanout_confirmed
.global mempool_ws_fanout_reorged, mempool_ws_fanout_reconfirmed
.global mempool_ws_fanout_block, mempool_ws_fanout_logs
.global mempool_ws_subs_count

# Write unquoted decimal u64 to active j_* writer.
.mws_j_dec:
    sub rsp, 40
    mov rsi, rsp
    call u64_decimal
    mov byte ptr [rsp + rax], 0
    mov rdi, rsp
    call j_text
    add rsp, 40
    ret

# Write JSON string `"<escaped/plain ascii>"` from NUL-terminated cstr in rdi.
.mws_j_cstr_quoted:
    push r12
    mov r12, rdi
    mov edi, 34
    call j_char
    mov rdi, r12
    call j_text
    mov edi, 34
    call j_char
    pop r12
    ret

# Send frame to ws_token enforcing strict per-connection queue cap (default 2 MiB).
# On backpressure (-2), automatically closes slow consumer with RFC6455 code 1013!
# .mws_send_or_drop1013(rdi=ws_token, rsi=buf, rdx=len) -> rax (0 ok, -1/-2 dropped)
.mws_send_or_drop1013:
    push r12
    mov r12, rdi
    mov rcx, [rip+mempool_ws_queue_cap]
    call ws_send_bounded
    test rax, rax
    jz .msod_ok
    cmp rax, -2
    je .msod_slow_1013
    mov rdi, r12
    call mempool_ws_on_close
    mov rax, -1
    pop r12
    ret
.msod_slow_1013:
    mov rdi, r12
    call mempool_ws_on_close
    mov rdi, r12
    call ws_on_close
    mov rdi, r12
    mov esi, 1013
    call ws_close
    mov rdi, r12
    call ws_try_flush_token
    mov rax, -2
    pop r12
    ret
.msod_ok:
    mov rdi, r12
    call ws_try_flush_token
    xor eax, eax
    pop r12
    ret

# mempool_ws_on_close(rdi=ws_token) -> void
# Idempotent: removes all mempool subscriptions owned by ws_token.
mempool_ws_on_close:
    test rdi, rdi
    jz .mwoc_ret
    cmp qword ptr [rip+mempool_subs_ptr], 0
    je .mwoc_ret
    cmp qword ptr [rip+mempool_ws_subs_count], 0
    je .mwoc_ret

    mov r8, [rip+mempool_subs_ptr]
    mov ecx, MAX_MEMPOOL_SUBS
.mwoc_loop:
    cmp [r8], rdi
    jne .mwoc_next
    mov qword ptr [r8], 0
    dec qword ptr [rip+mempool_ws_subs_count]
.mwoc_next:
    add r8, SUB_STRIDE
    dec ecx
    jnz .mwoc_loop
.mwoc_ret:
    ret

# Serialize pending_txs event JSON for entry256 into out_buf (capacity SCRATCH_STRIDE).
# .mws_serialize_pending(rdi=entry256_ptr, esi=variant_bits, rdx=out_buf) -> rax (len or -1)
# variant_bits: bit 0 = include_input, bit 1 = include_raw
.mws_serialize_pending:
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 40
    mov r12, rdi
    mov r13d, esi
    mov r14, rdx

    mov rdi, rsp
    call j_state_save

    mov rdi, r14
    mov esi, SCRATCH_STRIDE
    call j_init

    lea rdi, [rip+mws_ev_pending_open]
    call j_text
    mov rdi, r12
    mov esi, 32
    call j_data

    lea rdi, [rip+mws_f_type]
    call j_text
    mov edi, [r12+0x48]
    call j_u64

    lea rdi, [rip+mws_f_from]
    call j_text
    cmp byte ptr [r12+0x7d], 1
    jne .msp_from_null
    lea rdi, [r12+0x80]
    mov esi, 20
    call j_data
    jmp .msp_to
.msp_from_null:
    lea rdi, [rip+mws_null]
    call j_text

.msp_to:
    lea rdi, [rip+mws_f_to]
    call j_text
    cmp byte ptr [r12+0x7c], 1
    jne .msp_to_null
    lea rdi, [r12+0x68]
    mov esi, 20
    call j_data
    jmp .msp_val
.msp_to_null:
    lea rdi, [rip+mws_null]
    call j_text

.msp_val:
    lea rdi, [rip+mws_f_value]
    call j_text
    lea rdi, [r12+0xa0]
    mov esi, 32
    call j_quantity

    lea rdi, [rip+mws_f_nonce]
    call j_text
    mov rdi, [r12+0x58]
    call j_u64

    lea rdi, [rip+mws_f_gas]
    call j_text
    mov rdi, [r12+0x60]
    call j_u64

    lea rdi, [rip+mws_f_max_fee]
    call j_text
    lea rdi, [r12+0xc0]
    mov esi, 32
    call j_quantity

    lea rdi, [rip+mws_f_prio_fee]
    call j_text
    lea rdi, [r12+0xe0]
    mov esi, 32
    call j_quantity

    lea rdi, [rip+mws_f_selector]
    call j_text
    cmp byte ptr [r12+0x7e], 1
    jne .msp_sel_null
    lea rdi, [r12+0x94]
    mov esi, 4
    call j_data
    jmp .msp_opt_rule
.msp_sel_null:
    lea rdi, [rip+mws_null]
    call j_text

.msp_opt_rule:
    movsx rdi, word ptr [r12+0x4c]
    test rdi, rdi
    js .msp_opt_input
    mov rbx, rdi
    call mempool_rules_get_name
    test rax, rax
    jz .msp_opt_input
    mov [rsp+32], rax
    lea rdi, [rip+mws_f_rule]
    call j_text
    mov rdi, [rsp+32]
    call .mws_j_cstr_quoted

    movsx rsi, word ptr [r12+0x4e]
    test rsi, rsi
    js .msp_opt_input
    mov rdi, rbx
    call mempool_rules_get_method_label
    test rax, rax
    jz .msp_opt_input
    mov [rsp+32], rax
    lea rdi, [rip+mws_f_method_label]
    call j_text
    mov rdi, [rsp+32]
    call .mws_j_cstr_quoted

.msp_opt_input:
    test r13d, 1
    jz .msp_opt_raw
    lea rdi, [rip+mws_f_input]
    call j_text
    movzx eax, word ptr [r12+0x98]
    movzx esi, word ptr [r12+0x9a]
    mov rdi, [r12+0x20]
    add rdi, rax
    call j_data

.msp_opt_raw:
    test r13d, 2
    jz .msp_timestamps
    lea rdi, [rip+mws_f_raw]
    call j_text
    mov rdi, [r12+0x20]
    mov rsi, [r12+0x28]
    call j_data

.msp_timestamps:
    lea rdi, [rip+mws_f_detected]
    call j_text
    mov rdi, [r12+0x50]
    call .mws_j_dec

    lea rdi, [rip+mws_f_det_head]
    call j_text
    mov rdi, [r12+0x40]
    call .mws_j_dec

    lea rdi, [rip+mws_f_seq]
    call j_text
    mov rdi, [r12+0x38]
    call .mws_j_dec

    lea rdi, [rip+mws_close_two]
    call j_text
    call j_finish
    mov rbx, rax

    mov rdi, rsp
    call j_state_restore
    mov rax, rbx
    add rsp, 40
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# Hot-path single-serialization fanout for a new pending transaction!
# mempool_ws_fanout_pending(rdi=entry256_ptr) -> rax (subscribers_matched)
mempool_ws_fanout_pending:
    cmp qword ptr [rip+mempool_ws_subs_count], 0
    je .mwfp_zero
    cmp qword ptr [rip+mempool_subs_ptr], 0
    je .mwfp_zero

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40

    mov r12, rdi
    mov qword ptr [rsp], -1
    mov qword ptr [rsp+8], -1
    mov qword ptr [rsp+16], -1
    mov qword ptr [rsp+24], -1

    mov r13, [rip+mempool_subs_ptr]
    mov ebx, MAX_MEMPOOL_SUBS
    xor r15d, r15d

.mwfp_loop:
    cmp qword ptr [r13], 0
    je .mwfp_next
    mov eax, [r13+0x30]
    cmp eax, 1
    je .mwfp_match
    cmp eax, 5
    jne .mwfp_next

.mwfp_match:
    mov rdi, r13
    mov rsi, r12
    xor edx, edx
    call mempool_filter_match_tx
    test rax, rax
    js .mwfp_done
    jz .mwfp_next

    inc r15
    inc qword ptr [rip+mempool_stat_matched_total]

    # Variant index v = (include_raw << 1) | include_input in 0..3
    movzx eax, byte ptr [r13+0x39]
    shl eax, 1
    movzx edx, byte ptr [r13+0x38]
    or eax, edx
    and eax, 3
    mov ebp, eax

    imul r14, rbp, SCRATCH_STRIDE
    add r14, [rip+mempool_scratch_ptr]

    mov rdx, [rsp + rbp*8]
    test rdx, rdx
    jns .mwfp_have_json

    mov rdi, r12
    mov esi, ebp
    mov rdx, r14
    call .mws_serialize_pending
    test rax, rax
    js .mwfp_next
    mov [rsp + rbp*8], rax
    mov rdx, rax

.mwfp_have_json:
    mov rdi, [r13]
    mov rsi, r14
    call .mws_send_or_drop1013

.mwfp_next:
    add r13, SUB_STRIDE
    dec ebx
    jnz .mwfp_loop

.mwfp_done:
    mov rax, r15
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.mwfp_zero:
    xor eax, eax
    ret

# Fanout confirmed pending->confirmed status_update event (serialized ONCE!).
# mempool_ws_fanout_confirmed(rdi=entry256_ptr, rsi=conf_ctx_ptr) -> rax (matched)
mempool_ws_fanout_confirmed:
    cmp qword ptr [rip+mempool_ws_subs_count], 0
    je .mwfc_zero
    cmp qword ptr [rip+mempool_subs_ptr], 0
    je .mwfc_zero

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40

    mov r12, rdi
    mov r13, rsi
    mov r14, -1
    xor r15d, r15d

    mov rbp, [rip+mempool_subs_ptr]
    mov ebx, MAX_MEMPOOL_SUBS

.mwfc_loop:
    cmp qword ptr [rbp], 0
    je .mwfc_next
    mov eax, [rbp+0x30]
    cmp eax, 2
    je .mwfc_check
    cmp eax, 5
    jne .mwfc_next

.mwfc_check:
    mov rdi, rbp
    mov rsi, r12
    mov edx, 1
    call mempool_filter_match_tx
    cmp rax, 1
    jne .mwfc_next

    inc r15
    test r14, r14
    jns .mwfc_send

    # Serialize status_update JSON ONCE into scratch buffer 0
    mov rdi, rsp
    call j_state_save
    mov rdi, [rip+mempool_scratch_ptr]
    mov esi, SCRATCH_STRIDE
    call j_init

    lea rdi, [rip+mws_ev_status_open]
    call j_text
    mov rdi, r12
    mov esi, 32
    call j_data

    lea rdi, [rip+mws_f_status_conf]
    call j_text
    mov rdi, [r13]
    call .mws_j_dec

    lea rdi, [rip+mws_f_bhash]
    call j_text
    mov rdi, [r13+8]
    mov esi, 32
    call j_data

    lea rdi, [rip+mws_f_txidx]
    call j_text
    mov rdi, [r13+16]
    call .mws_j_dec

    cmp qword ptr [r13+32], 1
    jne .mwfc_rcpt_null
    lea rdi, [rip+mws_f_rstatus]
    call j_text
    mov rdi, [r13+40]
    call j_u64
    lea rdi, [rip+mws_f_gasused]
    call j_text
    mov rdi, [r13+48]
    call .mws_j_dec
    lea rdi, [rip+mws_f_logcnt]
    call j_text
    mov rdi, [r13+56]
    call .mws_j_dec
    jmp .mwfc_lat

.mwfc_rcpt_null:
    lea rdi, [rip+mws_f_rcpt_nulls]
    call j_text

.mwfc_lat:
    lea rdi, [rip+mws_f_det_head]
    call j_text
    mov rdi, [r12+0x40]
    call .mws_j_dec

    lea rdi, [rip+mws_f_detected]
    call j_text
    mov rdi, [r12+0x50]
    call .mws_j_dec

    lea rdi, [rip+mws_f_conf_at]
    call j_text
    mov rdi, [r13+24]
    call .mws_j_dec

    lea rdi, [rip+mws_f_conf_lat]
    call j_text
    mov rdi, [r13+24]
    sub rdi, [r12+0x50]
    jae .mwfc_lat_nonneg
    xor edi, edi
.mwfc_lat_nonneg:
    call .mws_j_dec

    movsx rdi, word ptr [r12+0x4c]
    test rdi, rdi
    js .mwfc_close
    call mempool_rules_get_name
    test rax, rax
    jz .mwfc_close
    mov [rsp+32], rax
    lea rdi, [rip+mws_f_rule]
    call j_text
    mov rdi, [rsp+32]
    call .mws_j_cstr_quoted

.mwfc_close:
    lea rdi, [rip+mws_close_two]
    call j_text
    call j_finish
    mov r14, rax
    mov rdi, rsp
    call j_state_restore
    test r14, r14
    js .mwfc_done

.mwfc_send:
    mov rdi, [rbp]
    mov rsi, [rip+mempool_scratch_ptr]
    mov rdx, r14
    call .mws_send_or_drop1013

.mwfc_next:
    add rbp, SUB_STRIDE
    dec ebx
    jnz .mwfc_loop

.mwfc_done:
    mov rax, r15
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.mwfc_zero:
    xor eax, eax
    ret

# Shallow-reorg status_update fanout ("status":"reorged")
mempool_ws_fanout_reorged:
    cmp qword ptr [rip+mempool_ws_subs_count], 0
    je .mwfr_ret
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 40
    mov r12, rdi

    mov rdi, rsp
    call j_state_save
    mov rdi, [rip+mempool_scratch_ptr]
    mov esi, SCRATCH_STRIDE
    call j_init

    lea rdi, [rip+mws_ev_status_open]
    call j_text
    mov rdi, r12
    mov esi, 32
    call j_data
    lea rdi, [rip+mws_f_status_reorg]
    call j_text
    mov rdi, [r12+0x40]
    call .mws_j_dec
    lea rdi, [rip+mws_f_bhash]
    call j_text
    lea rdi, [r12+0x20]
    mov esi, 32
    call j_data
    lea rdi, [rip+mws_f_detected]
    call j_text
    mov rdi, [r12+0x48]
    call .mws_j_dec
    lea rdi, [rip+mws_close_two]
    call j_text
    call j_finish
    mov r14, rax
    mov rdi, rsp
    call j_state_restore
    test r14, r14
    js .mwfr_done

    mov r13, [rip+mempool_subs_ptr]
    mov ebx, MAX_MEMPOOL_SUBS
.mwfr_loop:
    cmp qword ptr [r13], 0
    je .mwfr_next
    mov eax, [r13+0x30]
    cmp eax, 2
    je .mwfr_send
    cmp eax, 5
    jne .mwfr_next
.mwfr_send:
    mov rdi, [r13]
    mov rsi, [rip+mempool_scratch_ptr]
    mov rdx, r14
    call .mws_send_or_drop1013
.mwfr_next:
    add r13, SUB_STRIDE
    dec ebx
    jnz .mwfr_loop

.mwfr_done:
    add rsp, 40
    pop r14
    pop r13
    pop r12
    pop rbx
.mwfr_ret:
    ret

# Shallow-reorg re-inclusion status_update fanout
mempool_ws_fanout_reconfirmed:
    cmp qword ptr [rip+mempool_ws_subs_count], 0
    je .mwfrc_ret
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 32
    mov r12, rdi
    mov r15, rsi

    mov rdi, rsp
    call j_state_save
    mov rdi, [rip+mempool_scratch_ptr]
    mov esi, SCRATCH_STRIDE
    call j_init

    lea rdi, [rip+mws_ev_status_open]
    call j_text
    mov rdi, r12
    mov esi, 32
    call j_data
    lea rdi, [rip+mws_f_status_conf]
    call j_text
    mov rdi, [r12+0x40]
    call .mws_j_dec
    lea rdi, [rip+mws_f_bhash]
    call j_text
    lea rdi, [r12+0x20]
    mov esi, 32
    call j_data
    lea rdi, [rip+mws_f_txidx]
    call j_text
    mov rdi, [r12+0x50]
    call .mws_j_dec
    lea rdi, [rip+mws_f_rcpt_nulls]
    call j_text
    lea rdi, [rip+mws_f_det_head]
    call j_text
    mov rdi, [r12+0x60]
    call .mws_j_dec
    lea rdi, [rip+mws_f_detected]
    call j_text
    mov rdi, [r12+0x48]
    call .mws_j_dec
    lea rdi, [rip+mws_f_conf_at]
    call j_text
    mov rdi, r15
    call .mws_j_dec
    lea rdi, [rip+mws_f_conf_lat]
    call j_text
    mov rdi, r15
    sub rdi, [r12+0x48]
    jae .mwfrc_lat_ok
    xor edi, edi
.mwfrc_lat_ok:
    call .mws_j_dec
    lea rdi, [rip+mws_close_two]
    call j_text
    call j_finish
    mov r14, rax
    mov rdi, rsp
    call j_state_restore
    test r14, r14
    js .mwfrc_done

    mov r13, [rip+mempool_subs_ptr]
    mov ebx, MAX_MEMPOOL_SUBS
.mwfrc_loop:
    cmp qword ptr [r13], 0
    je .mwfrc_next
    mov eax, [r13+0x30]
    cmp eax, 2
    je .mwfrc_send
    cmp eax, 5
    jne .mwfrc_next
.mwfrc_send:
    mov rdi, [r13]
    mov rsi, [rip+mempool_scratch_ptr]
    mov rdx, r14
    call .mws_send_or_drop1013
.mwfrc_next:
    add r13, SUB_STRIDE
    dec ebx
    jnz .mwfrc_loop

.mwfrc_done:
    add rsp, 32
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
.mwfrc_ret:
    ret

# Fanout "blocks" channel event on confirmed block
# mempool_ws_fanout_block(rdi=block_num, rsi=block_hash32, rdx=tx_count, rcx=now_ms)
mempool_ws_fanout_block:
    cmp qword ptr [rip+mempool_ws_subs_count], 0
    je .mwfb_ret
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40

    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
    mov rbp, -1

    mov r8, [rip+mempool_subs_ptr]
    mov ebx, MAX_MEMPOOL_SUBS
.mwfb_scan:
    cmp qword ptr [r8], 0
    je .mwfb_next
    cmp dword ptr [r8+0x30], 3
    jne .mwfb_next

    mov [rsp+32], r8
    test rbp, rbp
    jns .mwfb_send

    mov rdi, rsp
    call j_state_save
    mov rdi, [rip+mempool_scratch_ptr]
    mov esi, SCRATCH_STRIDE
    call j_init

    lea rdi, [rip+mws_ev_blocks_open]
    call j_text
    mov rdi, r12
    call .mws_j_dec
    lea rdi, [rip+mws_f_bhash]
    call j_text
    mov rdi, r13
    mov esi, 32
    call j_data
    lea rdi, [rip+mws_f_txcnt]
    call j_text
    mov rdi, r14
    call .mws_j_dec
    lea rdi, [rip+mws_f_conf_at]
    call j_text
    mov rdi, r15
    call .mws_j_dec
    lea rdi, [rip+mws_close_two]
    call j_text
    call j_finish
    mov rbp, rax
    mov rdi, rsp
    call j_state_restore
    mov r8, [rsp+32]
    test rbp, rbp
    js .mwfb_done

.mwfb_send:
    mov rdi, [r8]
    mov rsi, [rip+mempool_scratch_ptr]
    mov rdx, rbp
    call .mws_send_or_drop1013
    mov r8, [rsp+32]

.mwfb_next:
    add r8, SUB_STRIDE
    dec ebx
    jnz .mwfb_scan

.mwfb_done:
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
.mwfb_ret:
    ret

# Fanout "logs" channel events from verified receipts
mempool_ws_fanout_logs:
    cmp qword ptr [rip+mempool_ws_subs_count], 0
    je .mwfl_ret
    cmp qword ptr [rip+receipt_valid], 1
    jne .mwfl_ret

    # Check if at least one "logs" subscriber (kind == 4) exists before walking receipts
    mov r8, [rip+mempool_subs_ptr]
    mov ecx, MAX_MEMPOOL_SUBS
.mwfl_any:
    cmp qword ptr [r8], 0
    je .mwfl_any_next
    cmp dword ptr [r8+0x30], 4
    je .mwfl_have_sub
.mwfl_any_next:
    add r8, SUB_STRIDE
    dec ecx
    jnz .mwfl_any
    ret

.mwfl_have_sub:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 136

    xor ebp, ebp
.mwfl_tx_loop:
    cmp rbp, [rip+receipt_count]
    jae .mwfl_done
    mov rdi, rbp
    call receipt_at
    test rax, rax
    jz .mwfl_next_tx
    mov rdi, rax
    lea rsi, [rsp+32]
    call receipt_log_iter_init

.mwfl_log_loop:
    lea rdi, [rsp+32]
    lea rsi, [rsp+64]
    call receipt_log_next
    test eax, eax
    jle .mwfl_next_tx

    mov r14, -1
    mov r12, [rip+mempool_subs_ptr]
    mov ebx, MAX_MEMPOOL_SUBS
.mwfl_sub_loop:
    cmp qword ptr [r12], 0
    je .mwfl_sub_next
    cmp dword ptr [r12+0x30], 4
    jne .mwfl_sub_next

    mov rdi, r12
    lea rsi, [rsp+64]
    call mempool_filter_match_log
    test eax, eax
    jz .mwfl_sub_next

    test r14, r14
    jns .mwfl_send_log

    mov rdi, rsp
    call j_state_save
    mov rdi, [rip+mempool_scratch_ptr]
    mov esi, SCRATCH_STRIDE
    call j_init
    lea rdi, [rip+mws_ev_logs_open]
    call j_text
    mov qword ptr [rip+receipt_log_removed], 0
    lea rdi, [rsp+64]
    mov rsi, rbp
    call receipt_log_json
    mov edi, 125
    call j_char
    call j_finish
    mov r14, rax
    mov rdi, rsp
    call j_state_restore
    test r14, r14
    js .mwfl_next_tx

.mwfl_send_log:
    mov rdi, [r12]
    mov rsi, [rip+mempool_scratch_ptr]
    mov rdx, r14
    call .mws_send_or_drop1013

.mwfl_sub_next:
    add r12, SUB_STRIDE
    dec ebx
    jnz .mwfl_sub_loop
    jmp .mwfl_log_loop

.mwfl_next_tx:
    inc rbp
    jmp .mwfl_tx_loop

.mwfl_done:
    add rsp, 136
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
.mwfl_ret:
    ret

# Send short JSON error object on WS token (preserves j_* state).
.mws_send_error:
    push r12
    push r13
    push r14
    sub rsp, 288
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov rdi, rsp
    call j_state_save
    lea rdi, [rsp+32]
    mov esi, 256
    call j_init
    lea rdi, [rip+mws_err_open]
    call j_text
    mov rdi, r13
    call j_text
    lea rdi, [rip+mws_err_mid]
    call j_text
    mov rdi, r14
    call j_text
    lea rdi, [rip+mws_err_close]
    call j_text
    call j_finish
    mov rdx, rax
    mov rdi, rsp
    call j_state_restore
    test rdx, rdx
    js .mwse_bad
    mov rdi, r12
    lea rsi, [rsp+32]
    call .mws_send_or_drop1013
.mwse_bad:
    add rsp, 288
    pop r14
    pop r13
    pop r12
    ret

# Replay matching ring entries for `since` / `snapshot_count` on new subscription!
# .mws_replay_ring(rdi=sub_ptr) -> rax (0 ok, -2 slow_consumer_closed)
.mws_replay_ring:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, (REPLAY_MAX_SCAN * 8) + 8
    mov r12, rdi

    mov r13, [rip+mempool_ring_head_seq]
    mov r14, [rip+mempool_ring_write_seq]
    xor r15d, r15d

.mwrr_scan:
    cmp r13, r14
    jae .mwrr_emit_prep
    mov rax, r13
    and rax, [rip+mempool_ring_mask]
    shl rax, 8
    add rax, [rip+mempool_ring_base]
    mov rbx, rax
    cmp byte ptr [rbx+0x7f], 1
    jne .mwrr_scan_next

    cmp byte ptr [r12+0x11c0], 0
    je .mwrr_check_match
    mov rax, [r12+0x40]
    cmp [rbx+0x50], rax
    jb .mwrr_scan_next

.mwrr_check_match:
    mov rdi, r12
    mov rsi, rbx
    xor edx, edx
    call mempool_filter_match_tx
    cmp rax, 1
    jne .mwrr_scan_next

    cmp r15d, REPLAY_MAX_SCAN
    jb .mwrr_append_ptr
    # Slide window left by 1 so latest REPLAY_MAX_SCAN matching items are retained
    lea rdi, [rsp]
    lea rsi, [rsp+8]
    mov ecx, REPLAY_MAX_SCAN - 1
    rep movsq
    mov [rsp + (REPLAY_MAX_SCAN - 1)*8], rbx
    jmp .mwrr_scan_next

.mwrr_append_ptr:
    mov [rsp + r15*8], rbx
    inc r15d

.mwrr_scan_next:
    inc r13
    jmp .mwrr_scan

.mwrr_emit_prep:
    test r15, r15
    jz .mwrr_ok

    xor ebx, ebx
    mov rax, [r12+0x48]
    test rax, rax
    jz .mwrr_emit_loop
    cmp r15, rax
    jbe .mwrr_emit_loop
    mov rbx, r15
    sub rbx, rax

.mwrr_emit_loop:
    cmp rbx, r15
    jae .mwrr_ok
    cmp qword ptr [r12], 0
    je .mwrr_ok
    mov rdi, [rsp + rbx*8]
    cmp byte ptr [rdi+0x7f], 1
    jne .mwrr_emit_next

    movzx esi, byte ptr [r12+0x39]
    shl esi, 1
    movzx eax, byte ptr [r12+0x38]
    or esi, eax
    mov rdx, [rip+mempool_scratch_ptr]
    call .mws_serialize_pending
    test rax, rax
    js .mwrr_emit_next

    mov rdi, [r12]
    mov rsi, [rip+mempool_scratch_ptr]
    mov rdx, rax
    call .mws_send_or_drop1013
    cmp rax, -2
    je .mwrr_dropped

.mwrr_emit_next:
    inc rbx
    jmp .mwrr_emit_loop

.mwrr_ok:
    xor eax, eax
    jmp .mwrr_ret
.mwrr_dropped:
    mov rax, -2
.mwrr_ret:
    add rsp, (REPLAY_MAX_SCAN * 8) + 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# mempool_ws_handle_msg(rdi=ws_token, rsi=msg_ptr, rdx=msg_len)
# -> rax (1 handled, 0 not-mempool/pass-to-jsonrpc, -2 slow-consumer)
mempool_ws_handle_msg:
    test rdi, rdi
    jz .mwhm_pass
    test rdx, rdx
    jz .mwhm_pass

    # Fast pre-filter: skip whitespace, check for '{' (123)
    mov r8, rsi
    lea r9, [rsi + rdx]
.mwhm_ws:
    cmp r8, r9
    jae .mwhm_pass
    mov al, [r8]
    cmp al, 32
    je .mwhm_ws_adv
    cmp al, 9
    je .mwhm_ws_adv
    cmp al, 10
    je .mwhm_ws_adv
    cmp al, 13
    jne .mwhm_check_brace
.mwhm_ws_adv:
    inc r8
    jmp .mwhm_ws
.mwhm_check_brace:
    cmp al, 123
    jne .mwhm_pass

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 312
    mov r12, rdi
    mov [rsp], rsi
    mov [rsp+8], rdx

    mov rdi, rsi
    mov rsi, rdx
    call json_parse
    test eax, eax
    js .mwhm_pass_pop

    lea r13, [rip+json_tokens]
    cmp qword ptr [r13], 123
    jne .mwhm_pass_pop

    # Scan top-level object keys for "action", "channel", "filters", "subscription_id", "since", "snapshot_count"
    mov qword ptr [rsp+16], 0
    mov qword ptr [rsp+24], 0
    mov qword ptr [rsp+32], 0
    mov qword ptr [rsp+40], 0
    mov qword ptr [rsp+48], 0
    mov qword ptr [rsp+56], 0

    mov rbx, [r13+24]
    add r13, 32
.mwhm_top_loop:
    cmp r13, rbx
    jae .mwhm_top_done
    mov r14, [r13+24]

    mov rdi, r13
    lea rsi, [rip+mk_action]
    call json_streq
    test eax, eax
    jz .mwhm_k_chan
    mov [rsp+16], r14
    jmp .mwhm_top_next

.mwhm_k_chan:
    mov rdi, r13
    lea rsi, [rip+mk_channel]
    call json_streq
    test eax, eax
    jz .mwhm_k_filt
    mov [rsp+24], r14
    jmp .mwhm_top_next

.mwhm_k_filt:
    mov rdi, r13
    lea rsi, [rip+mk_filters]
    call json_streq
    test eax, eax
    jz .mwhm_k_subid
    mov [rsp+32], r14
    jmp .mwhm_top_next

.mwhm_k_subid:
    mov rdi, r13
    lea rsi, [rip+mk_sub_id]
    call json_streq
    test eax, eax
    jz .mwhm_k_since
    mov [rsp+40], r14
    jmp .mwhm_top_next

.mwhm_k_since:
    mov rdi, r13
    lea rsi, [rip+mk_since]
    call json_streq
    test eax, eax
    jz .mwhm_k_snap
    mov [rsp+48], r14
    jmp .mwhm_top_next

.mwhm_k_snap:
    mov rdi, r13
    lea rsi, [rip+mk_snapshot]
    call json_streq
    test eax, eax
    jz .mwhm_top_next
    mov [rsp+56], r14

.mwhm_top_next:
    mov r13, [r14+24]
    jmp .mwhm_top_loop

.mwhm_top_done:
    mov r14, [rsp+16]
    test r14, r14
    jz .mwhm_pass_pop

    # Has "action" -> owned by Free Polygon mempool WS protocol!
    # 1. Check "ping" (allowed in all modes)
    mov rdi, r14
    lea rsi, [rip+mv_ping]
    call json_streq
    test eax, eax
    jnz .mwhm_do_ping

    # Mode guard: if fp_cfg_mode == 1 (rpc-only), return clean disabled error
    cmp qword ptr [rip+fp_cfg_mode], 1
    jne .mwhm_init
    mov rdi, r12
    lea rsi, [rip+me_code_method]
    lea rdx, [rip+me_msg_disabled]
    call .mws_send_error
    jmp .mwhm_handled

.mwhm_init:
    # Note: mempool_ensure_init may call mempool_rules_load which uses json_parse!
    # If not yet initialized, initialize FIRST, then re-parse client message!
    cmp qword ptr [rip+mempool_initialized], 1
    je .mwhm_dispatch_action
    call mempool_ensure_init
    test rax, rax
    js .mwhm_err_init
    mov rdi, [rsp]
    mov rsi, [rsp+8]
    call json_parse
    test eax, eax
    js .mwhm_err_params
    jmp .mwhm_re_scan_after_init

.mwhm_re_scan_after_init:
    lea r13, [rip+json_tokens]
    mov rbx, [r13+24]
    add r13, 32
.mwhm_re_loop:
    cmp r13, rbx
    jae .mwhm_re_done
    mov r15, [r13+24]
    mov rdi, r13
    lea rsi, [rip+mk_action]
    call json_streq
    test eax, eax
    jz .mwhm_re_c
    mov [rsp+16], r15
.mwhm_re_c:
    mov rdi, r13
    lea rsi, [rip+mk_channel]
    call json_streq
    test eax, eax
    jz .mwhm_re_f
    mov [rsp+24], r15
.mwhm_re_f:
    mov rdi, r13
    lea rsi, [rip+mk_filters]
    call json_streq
    test eax, eax
    jz .mwhm_re_s
    mov [rsp+32], r15
.mwhm_re_s:
    mov rdi, r13
    lea rsi, [rip+mk_sub_id]
    call json_streq
    test eax, eax
    jz .mwhm_re_si
    mov [rsp+40], r15
.mwhm_re_si:
    mov rdi, r13
    lea rsi, [rip+mk_since]
    call json_streq
    test eax, eax
    jz .mwhm_re_sn
    mov [rsp+48], r15
.mwhm_re_sn:
    mov rdi, r13
    lea rsi, [rip+mk_snapshot]
    call json_streq
    test eax, eax
    jz .mwhm_re_nxt
    mov [rsp+56], r15
.mwhm_re_nxt:
    mov r13, [r15+24]
    jmp .mwhm_re_loop
.mwhm_re_done:
    mov r14, [rsp+16]

.mwhm_dispatch_action:
    mov rdi, r14
    lea rsi, [rip+mv_subscribe]
    call json_streq
    test eax, eax
    jnz .mwhm_do_subscribe

    mov rdi, r14
    lea rsi, [rip+mv_unsubscribe]
    call json_streq
    test eax, eax
    jnz .mwhm_do_unsubscribe

    mov rdi, r12
    lea rsi, [rip+me_code_method]
    lea rdx, [rip+me_msg_action]
    call .mws_send_error
    jmp .mwhm_handled

.mwhm_do_ping:
    lea rdi, [rsp+64]
    call j_state_save
    lea rdi, [rsp+96]
    mov esi, 192
    call j_init
    lea rdi, [rip+mws_pong_open]
    call j_text
    call mempool_now_ms
    mov rdi, rax
    call .mws_j_dec
    mov edi, 125
    call j_char
    call j_finish
    mov r15, rax
    lea rdi, [rsp+64]
    call j_state_restore
    mov rdi, r12
    lea rsi, [rsp+96]
    mov rdx, r15
    call .mws_send_or_drop1013
    jmp .mwhm_handled

.mwhm_do_subscribe:
    # Validate channel
    mov r15, [rsp+24]
    test r15, r15
    jz .mwhm_err_channel

    mov rdi, r15
    lea rsi, [rip+mc_pending]
    call json_streq
    test eax, eax
    jz .mwhm_ch_status
    mov ebp, 1
    lea rbx, [rip+mc_pending]
    jmp .mwhm_find_slot
.mwhm_ch_status:
    mov rdi, r15
    lea rsi, [rip+mc_status]
    call json_streq
    test eax, eax
    jz .mwhm_ch_blocks
    mov ebp, 2
    lea rbx, [rip+mc_status]
    jmp .mwhm_find_slot
.mwhm_ch_blocks:
    mov rdi, r15
    lea rsi, [rip+mc_blocks]
    call json_streq
    test eax, eax
    jz .mwhm_ch_logs
    mov ebp, 3
    lea rbx, [rip+mc_blocks]
    jmp .mwhm_find_slot
.mwhm_ch_logs:
    mov rdi, r15
    lea rsi, [rip+mc_logs]
    call json_streq
    test eax, eax
    jz .mwhm_ch_mempool
    mov ebp, 4
    lea rbx, [rip+mc_logs]
    jmp .mwhm_find_slot
.mwhm_ch_mempool:
    mov rdi, r15
    lea rsi, [rip+mc_mempool]
    call json_streq
    test eax, eax
    jz .mwhm_err_channel
    mov ebp, 5
    lea rbx, [rip+mc_mempool]

.mwhm_find_slot:
    mov [rsp+24], rbx
    cmp qword ptr [rip+mempool_ws_subs_count], MAX_MEMPOOL_SUBS
    jae .mwhm_err_limit
    mov r13, [rip+mempool_subs_ptr]
    mov ecx, MAX_MEMPOOL_SUBS
.mwhm_slot_scan:
    cmp qword ptr [r13], 0
    je .mwhm_have_slot
    add r13, SUB_STRIDE
    dec ecx
    jnz .mwhm_slot_scan
    jmp .mwhm_err_limit

.mwhm_have_slot:
    # Zero slot and set defaults
    mov rdi, r13
    xor eax, eax
    mov ecx, SUB_STRIDE / 8
    rep stosq
    mov rdi, r13
    call mempool_filter_init_defaults
    mov [r13+0x30], ebp

    # Parse "filters" object if present
    mov rdi, [rsp+32]
    mov rsi, r13
    call mempool_filter_parse
    test rax, rax
    js .mwhm_err_filters

    # Also honor optional top-level "since" and "snapshot_count"
    mov rdi, [rsp+48]
    test rdi, rdi
    jz .mwhm_top_snap
    cmp qword ptr [rdi], 110
    je .mwhm_top_snap
    call mempool_parse_u64_any
    test edx, edx
    js .mwhm_err_filters
    mov [r13+0x40], rax
    mov byte ptr [r13+0x11c0], 1
.mwhm_top_snap:
    mov rdi, [rsp+56]
    test rdi, rdi
    jz .mwhm_activate_sub
    cmp qword ptr [rdi], 110
    je .mwhm_activate_sub
    call mempool_parse_u64_any
    test edx, edx
    js .mwhm_err_filters
    cmp rax, 200
    jbe .mwhm_store_tsnap
    mov eax, 200
.mwhm_store_tsnap:
    mov [r13+0x48], rax

.mwhm_activate_sub:
    inc qword ptr [rip+mempool_sub_next_seq]
    mov rax, [rip+mempool_sub_next_seq]
    mov [r13+0x08], rax
    mov byte ptr [r13+0x10], 109
    mov byte ptr [r13+0x11], 112
    mov byte ptr [r13+0x12], 95
    mov rdi, rax
    lea rsi, [r13+0x13]
    call u64_decimal
    mov byte ptr [r13 + rax + 0x13], 0
    mov [r13], r12
    inc qword ptr [rip+mempool_ws_subs_count]

    # Format {"type":"subscribed","subscription_id":"mp_...","channel":"..."}
    lea rdi, [rsp+64]
    call j_state_save
    lea rdi, [rsp+96]
    mov esi, 192
    call j_init
    lea rdi, [rip+mws_sub_open]
    call j_text
    lea rdi, [r13+0x10]
    call .mws_j_cstr_quoted
    lea rdi, [rip+mws_sub_chan]
    call j_text
    mov rdi, [rsp+24]
    call .mws_j_cstr_quoted
    mov edi, 125
    call j_char
    call j_finish
    mov r15, rax
    lea rdi, [rsp+64]
    call j_state_restore

    mov rdi, r12
    lea rsi, [rsp+96]
    mov rdx, r15
    call .mws_send_or_drop1013
    cmp rax, -2
    je .mwhm_handled

    # Replay from ring if `since` or `snapshot_count` was requested on pending_txs/mempool
    cmp ebp, 1
    je .mwhm_check_replay
    cmp ebp, 5
    jne .mwhm_handled
.mwhm_check_replay:
    cmp byte ptr [r13+0x11c0], 1
    je .mwhm_do_replay
    cmp qword ptr [r13+0x48], 0
    je .mwhm_handled
.mwhm_do_replay:
    mov rdi, r13
    call .mws_replay_ring
    jmp .mwhm_handled

.mwhm_do_unsubscribe:
    mov r15, [rsp+40]
    test r15, r15
    jz .mwhm_unsub_all
    cmp qword ptr [r15], 110
    je .mwhm_unsub_all
    cmp qword ptr [r15], 34
    jne .mwhm_err_params

    # Unsubscribe single subscription_id owned by ws_token
    mov r13, [rip+mempool_subs_ptr]
    mov ebx, MAX_MEMPOOL_SUBS
    xor ebp, ebp
.mwhm_unsub_scan:
    cmp [r13], r12
    jne .mwhm_unsub_next
    mov rdi, r15
    lea rsi, [r13+0x10]
    call json_streq
    test eax, eax
    jz .mwhm_unsub_next
    mov qword ptr [r13], 0
    dec qword ptr [rip+mempool_ws_subs_count]
    mov ebp, 1
    jmp .mwhm_unsub_reply_one
.mwhm_unsub_next:
    add r13, SUB_STRIDE
    dec ebx
    jnz .mwhm_unsub_scan

.mwhm_unsub_reply_one:
    lea rdi, [rsp+64]
    call j_state_save
    lea rdi, [rsp+96]
    mov esi, 192
    call j_init
    lea rdi, [rip+mws_unsub_open]
    call j_text
    test ebp, ebp
    jz .mwhm_unsub_false
    lea rdi, [rip+mws_true]
    call j_text
    jmp .mwhm_unsub_send
.mwhm_unsub_false:
    lea rdi, [rip+mws_false]
    call j_text
    jmp .mwhm_unsub_send

.mwhm_unsub_all:
    mov r13, [rip+mempool_subs_ptr]
    mov ebx, MAX_MEMPOOL_SUBS
    xor ebp, ebp
.mwhm_ua_loop:
    cmp [r13], r12
    jne .mwhm_ua_next
    mov qword ptr [r13], 0
    dec qword ptr [rip+mempool_ws_subs_count]
    inc ebp
.mwhm_ua_next:
    add r13, SUB_STRIDE
    dec ebx
    jnz .mwhm_ua_loop

    lea rdi, [rsp+64]
    call j_state_save
    lea rdi, [rsp+96]
    mov esi, 192
    call j_init
    lea rdi, [rip+mws_unsub_cnt]
    call j_text
    mov edi, ebp
    call .mws_j_dec
    mov edi, 125
    call j_char
    jmp .mwhm_unsub_finish

.mwhm_unsub_send:
    mov edi, 125
    call j_char
.mwhm_unsub_finish:
    call j_finish
    mov r15, rax
    lea rdi, [rsp+64]
    call j_state_restore
    mov rdi, r12
    lea rsi, [rsp+96]
    mov rdx, r15
    call .mws_send_or_drop1013
    jmp .mwhm_handled

.mwhm_err_init:
    mov rdi, r12
    lea rsi, [rip+me_code_server]
    lea rdx, [rip+me_msg_init]
    call .mws_send_error
    jmp .mwhm_handled
.mwhm_err_channel:
    mov rdi, r12
    lea rsi, [rip+me_code_params]
    lea rdx, [rip+me_msg_channel]
    call .mws_send_error
    jmp .mwhm_handled
.mwhm_err_filters:
    mov rdi, r12
    lea rsi, [rip+me_code_params]
    lea rdx, [rip+me_msg_filters]
    call .mws_send_error
    jmp .mwhm_handled
.mwhm_err_limit:
    mov rdi, r12
    lea rsi, [rip+me_code_limit]
    lea rdx, [rip+me_msg_limit]
    call .mws_send_error
    jmp .mwhm_handled
.mwhm_err_params:
    mov rdi, r12
    lea rsi, [rip+me_code_params]
    lea rdx, [rip+me_msg_params]
    call .mws_send_error

.mwhm_handled:
    mov eax, 1
    jmp .mwhm_ret
.mwhm_pass_pop:
    xor eax, eax
.mwhm_ret:
    add rsp, 312
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.mwhm_pass:
    xor eax, eax
    ret

.section .rodata
mk_action:         .asciz "action"
mk_channel:        .asciz "channel"
mk_filters:        .asciz "filters"
mk_sub_id:         .asciz "subscription_id"
mk_since:          .asciz "since"
mk_snapshot:       .asciz "snapshot_count"

mv_ping:           .asciz "ping"
mv_subscribe:      .asciz "subscribe"
mv_unsubscribe:    .asciz "unsubscribe"

mc_pending:        .asciz "pending_txs"
mc_status:         .asciz "status_updates"
mc_blocks:         .asciz "blocks"
mc_logs:           .asciz "logs"
mc_mempool:        .asciz "mempool"

mws_pong_open:     .asciz "{\"type\":\"pong\",\"ts_ms\":"
mws_sub_open:      .asciz "{\"type\":\"subscribed\",\"subscription_id\":"
mws_sub_chan:      .asciz ",\"channel\":"
mws_unsub_open:    .asciz "{\"type\":\"unsubscribed\",\"removed\":"
mws_unsub_cnt:     .asciz "{\"type\":\"unsubscribed\",\"removed_count\":"
mws_true:          .asciz "true"
mws_false:         .asciz "false"
mws_null:          .asciz "null"

mws_ev_pending_open: .asciz "{\"type\":\"event\",\"channel\":\"pending_txs\",\"data\":{\"tx_hash\":"
mws_ev_status_open:  .asciz "{\"type\":\"event\",\"channel\":\"status_updates\",\"data\":{\"tx_hash\":"
mws_ev_blocks_open:  .asciz "{\"type\":\"event\",\"channel\":\"blocks\",\"data\":{\"block_number\":"
mws_ev_logs_open:    .asciz "{\"type\":\"event\",\"channel\":\"logs\",\"data\":"

mws_f_type:          .asciz ",\"type\":"
mws_f_from:          .asciz ",\"from\":"
mws_f_to:            .asciz ",\"to\":"
mws_f_value:         .asciz ",\"value\":"
mws_f_nonce:         .asciz ",\"nonce\":"
mws_f_gas:           .asciz ",\"gas\":"
mws_f_max_fee:       .asciz ",\"max_fee_per_gas\":"
mws_f_prio_fee:      .asciz ",\"max_priority_fee_per_gas\":"
mws_f_selector:      .asciz ",\"selector\":"
mws_f_rule:          .asciz ",\"rule\":"
mws_f_method_label:  .asciz ",\"method_label\":"
mws_f_input:         .asciz ",\"input\":"
mws_f_raw:           .asciz ",\"raw\":"
mws_f_detected:      .asciz ",\"detected_at_ms\":"
mws_f_det_head:      .asciz ",\"detected_head_block\":"
mws_f_seq:           .asciz ",\"seq\":"
mws_close_two:       .asciz "}}"

mws_f_status_conf:   .asciz ",\"status\":\"confirmed\",\"block_number\":"
mws_f_status_reorg:  .asciz ",\"status\":\"reorged\",\"block_number\":"
mws_f_bhash:         .asciz ",\"block_hash\":"
mws_f_txidx:         .asciz ",\"tx_index\":"
mws_f_txcnt:         .asciz ",\"tx_count\":"
mws_f_rstatus:       .asciz ",\"receipt_status\":"
mws_f_gasused:       .asciz ",\"gas_used\":"
mws_f_logcnt:        .asciz ",\"log_count\":"
mws_f_rcpt_nulls:    .asciz ",\"receipt_status\":null,\"gas_used\":null,\"log_count\":null"
mws_f_conf_at:       .asciz ",\"confirmed_at_ms\":"
mws_f_conf_lat:      .asciz ",\"confirmation_latency_ms\":"

mws_err_open:        .asciz "{\"type\":\"error\",\"code\":"
mws_err_mid:         .asciz ",\"message\":\""
mws_err_close:       .asciz "\"}"

me_code_method:      .asciz "-32601"
me_code_params:      .asciz "-32602"
me_code_server:      .asciz "-32000"
me_code_limit:       .asciz "-32005"

me_msg_disabled:     .asciz "mempool streaming disabled in rpc mode"
me_msg_action:       .asciz "unknown mempool action"
me_msg_init:         .asciz "mempool initialization failed"
me_msg_channel:      .asciz "invalid or missing channel"
me_msg_filters:      .asciz "invalid subscription filters"
me_msg_limit:        .asciz "subscription limit reached"
me_msg_params:       .asciz "invalid parameters"

.section .bss
.balign 8
mempool_ws_subs_count: .quad 0
mempool_sub_next_seq:  .quad 0

.section .note.GNU-stack,"",@progbits
