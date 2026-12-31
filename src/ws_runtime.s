.intel_syntax noprefix
.equ WS_SLOTS,128
.equ WS_SLOT_MASK,127
.equ WS_SLOT_SHIFT,7
.equ WS_INPUT,139264
.equ WS_MESSAGE,131072
.equ WS_OUTPUT,16777216
.equ WS_BUDGET,67108864
.section .text
.global ws_slot_init,ws_upgrade,ws_service,ws_drop
.global ws_send,ws_send_bounded,ws_try_flush_token,ws_close,ws_current_token
.weak ws_on_close,ws_on_tick,mempool_ws_handle_msg,mempool_ws_on_close
# Strong subscription and mempool implementations replace these safe-boundary hooks.
mempool_ws_handle_msg:
    xor eax,eax
    ret
ws_on_close:
ws_on_tick:
mempool_ws_on_close:
    ret

# Context256: token0,slot8,poll16,input24,head32,tail40,queuedBytes48,
# fragmentMap56,len64,opcode72,lastRx80,lastTx88,closeFlags96,closeSince104,
# pingSince112,pingPayload120. Flags:1 close sent,2 close received,4 force drop.
# Queue node:next0,mapSize8,wirePtr16,wireLen24,sent32,payload starts80.
ws_slot_init:
    cmp rdi,WS_SLOTS
    jae .wsi_oob
    push r12
    mov r12,rdi
    shl r12,8
    lea rax,[rip+ws_contexts]
    add r12,rax
    mov r8,rsi
    mov r9,rdx
    mov r10,rcx
    mov rdi,r12
    xor eax,eax
    mov ecx,32
    rep stosq
    mov [r12+8],r8
    mov [r12+16],r9
    mov [r12+24],r10
    pop r12
.wsi_oob:
    ret

# Called after GET bytes arrive. ->1 upgraded,0 incomplete,-1bad,-2version.
ws_upgrade:
    cmp rdi,WS_SLOTS
    jae .wup_oob
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,256
    mov rbx,rdi
    mov r12,rdi
    shl r12,8
    lea rax,[rip+ws_contexts]
    add r12,rax
    mov r14,[r12+8]
    mov rdi,[r12+24]
    mov rsi,[r14+8]
    mov rdx,rsp
    call ws_handshake
    test rax,rax
    jle .wup_done
    mov r13,rdx
    mov r15,rax
    mov rdi,r12
    lea rsi,[rax+80]
    call .ws_node_new
    test rax,rax
    js .wup_bad
    mov r14,rax
    lea rdi,[rax+80]
    mov [rax+16],rdi
    mov [rax+24],r15
    mov rsi,rsp
    mov rcx,r15
    rep movsb
    inc qword ptr [rip+ws_generation]
    mov rax,[rip+ws_generation]
    shl rax,WS_SLOT_SHIFT
    or rax,rbx
    mov [r12],rax
    mov rdi,[r12+8]
    mov qword ptr [rdi+56],2
    call .ws_clock
    mov [r12+80],rax
    mov rdi,r12
    mov rsi,r14
    call .ws_append
    mov rdi,r12
    mov rsi,r13
    call .ws_consume
    mov eax,1
    jmp .wup_done
.wup_bad:
    mov rax,-3
.wup_done:
    add rsp,256
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
.wup_oob:
    mov rax,-3
    ret

# Exact token lookup; rejects stale generations and closing connections.
.ws_lookup:
    mov rax,rdi
    and eax,WS_SLOT_MASK
    shl rax,8
    lea r8,[rip+ws_contexts]
    add rax,r8
    test rdi,rdi
    jz .wl_none
    cmp [rax],rdi
    jne .wl_none
    cmp qword ptr [rax+96],0
    jne .wl_none
    ret
.wl_none:
    xor eax,eax
    ret

# Public asynchronous send. Copies caller's JSON; never borrows its memory.
# ->0 enqueued,-1 stale/closed,-2 capacity/allocation. No silent event loss.
ws_send:
    sub rsp,8
    call .ws_lookup
    test rax,rax
    jz .ws_send_closed
    mov rdi,rax
    mov ecx,1
    call .ws_enqueue
    add rsp,8
    ret
.ws_send_closed:
    mov rax,-1
    add rsp,8
    ret

# Bounded send enforcing caller-supplied per-connection queued-byte ceiling (e.g. 2 MiB).
# (rdi=ws_token, rsi=payload, rdx=len, rcx=max_queued_bytes) -> 0 ok, -1 closed, -2 slow_consumer
ws_send_bounded:
    push r12
    mov r12,rcx
    call .ws_lookup
    test rax,rax
    jz .wsb_closed
    lea rcx,[rdx+80+4095]
    and rcx,-4096
    cmp rcx,r12
    ja .wsb_full
    mov r8,r12
    sub r8,rcx
    cmp [rax+48],r8
    ja .wsb_full
    mov rdi,rax
    mov ecx,1
    call .ws_enqueue
    pop r12
    ret
.wsb_full:
    mov rax,-2
    pop r12
    ret
.wsb_closed:
    mov rax,-1
    pop r12
    ret

# Non-blocking immediate opportunistic flush by token (also flushes enqueued 1013 close frame).
# Never closes fd directly so main/epoll remains sole fd owner.
ws_try_flush_token:
    test rdi,rdi
    jz .wtft_ret
    mov rax,rdi
    and eax,WS_SLOT_MASK
    shl rax,8
    lea r8,[rip+ws_contexts]
    add rax,r8
    cmp [rax],rdi
    jne .wtft_ret
    test qword ptr [rax+96],4
    jnz .wtft_ret
    push r12
    mov r12,rax
    mov rdi,rax
    call .ws_flush
    test rax,rax
    jns .wtft_ok
    or qword ptr [r12+96],4
.wtft_ok:
    pop r12
.wtft_ret:
    ret

# Public asynchronous closing handshake. If no room remains even for close,
# mark forced drop; main invokes on_close exactly once on actual socket removal.
ws_close:
    push r12
    sub rsp,16
    mov eax,esi
    rol ax,8
    mov [rsp],ax
    call .ws_lookup
    test rax,rax
    jz .wcl_closed
    mov r12,rax
    mov rdi,r12
    mov rsi,rsp
    mov edx,2
    mov ecx,8
    call .ws_enqueue
    test rax,rax
    js .wcl_forced
    mov qword ptr [r12+96],1
    call .ws_clock
    mov [r12+104],rax
    xor eax,eax
    jmp .wcl_done
.wcl_forced:
    mov qword ptr [r12+96],4
    mov rax,-2
    jmp .wcl_done
.wcl_closed:
    mov rax,-1
.wcl_done:
    add rsp,16
    pop r12
    ret

# (ctx,payload,len,opcode), internal control/data enqueue.
.ws_enqueue:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    cmp r14,WS_OUTPUT-80
    ja .we_full
    lea rsi,[r14+80]
    call .ws_node_new
    test rax,rax
    js .we_done
    mov rbx,rax
    lea rdi,[rax+80]
    mov rsi,r13
    mov rcx,r14
    rep movsb
    lea rdi,[rbx+80]
    mov rsi,r14
    mov rdx,r15
    call ws_frame_header
    mov [rbx+16],rax
    mov [rbx+24],rdx
    mov rdi,r12
    mov rsi,rbx
    call .ws_append
    xor eax,eax
    jmp .we_done
.we_full:
    mov rax,-2
.we_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# Allocate and account before any request executes. Also counts active RPC
# reservation even before that node is linked, so callbacks cannot overcommit.
.ws_node_new:
    push r12
    push r13
    mov r12,rdi
    lea r13,[rsi+4095]
    and r13,-4096
    cmp r13,WS_OUTPUT
    ja .wn_full
    mov rax,WS_OUTPUT
    sub rax,r13
    cmp [r12+48],rax
    ja .wn_full
    mov rax,WS_BUDGET
    sub rax,r13
    cmp [rip+output_bytes],rax
    ja .wn_full
    xor edi,edi
    mov rsi,r13
    mov edx,3
    mov r10d,0x22
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .wn_full
    mov [rax+8],r13
    add [r12+48],r13
    add [rip+output_bytes],r13
    jmp .wn_done
.wn_full:
    mov rax,-2
.wn_done:
    pop r13
    pop r12
    ret
.ws_node_free:
    mov rdx,[rsi+8]
    sub [rdi+48],rdx
    sub [rip+output_bytes],rdx
    mov rdi,rsi
    mov rsi,rdx
    mov eax,11
    syscall
    ret
.ws_trim:
    add rdx,4095
    and rdx,-4096
    mov rcx,[rsi+8]
    sub rcx,rdx
    jz .wt_done
    mov [rsi+8],rdx
    sub [rdi+48],rcx
    sub [rip+output_bytes],rcx
    lea rdi,[rsi+rdx]
    mov rsi,rcx
    mov eax,11
    syscall
.wt_done:
    ret
.ws_append:
    push r12
    mov r12,rdi
    mov rax,[r12+40]
    test rax,rax
    jz .wa_first
    mov [rax],rsi
    jmp .wa_tail
.wa_first:
    mov [r12+32],rsi
.wa_tail:
    mov [r12+40],rsi
    mov rdx,[r12+16]
    or word ptr [rdx+4],4
    test rax,rax
    jnz .wa_done
    call .ws_clock
    mov [r12+88],rax
.wa_done:
    pop r12
    ret
.ws_consume:
    mov rax,[rdi+8]
    mov rcx,[rax+8]
    sub rcx,rsi
    mov [rax+8],rcx
    mov rdi,[rdi+24]
    add rsi,rdi
    rep movsb
    ret
.ws_clock:
    jmp transport_now

# Drain up to4 queue nodes nonblocking. ->0 normal,-1 socket failure.
.ws_flush:
    push r12
    push r13
    push r14
    mov r12,rdi
    mov r14d,4
.wf_next:
    mov r13,[r12+32]
    test r13,r13
    jz .wf_empty
    mov rax,[r12+8]
    mov rdi,[rax]
    mov rsi,[r13+16]
    add rsi,[r13+32]
    mov rdx,[r13+24]
    sub rdx,[r13+32]
    mov r10d,0x4000
    xor r8d,r8d
    xor r9d,r9d
    mov eax,44
    syscall
    cmp rax,-11
    je .wf_good
    cmp rax,-4
    je .wf_good
    test rax,rax
    jle .wf_bad
    add [r13+32],rax
    call .ws_clock
    mov [r12+88],rax
    mov rax,[r13+32]
    cmp rax,[r13+24]
    jne .wf_good
    mov rax,[r13]
    mov [r12+32],rax
    test rax,rax
    jnz .wf_free
    mov qword ptr [r12+40],0
.wf_free:
    mov rdi,r12
    mov rsi,r13
    call .ws_node_free
    dec r14
    jnz .wf_next
    jmp .wf_good
.wf_empty:
    mov rax,[r12+16]
    and word ptr [rax+4],-5
.wf_good:
    xor eax,eax
    jmp .wf_done
.wf_bad:
    mov rax,-1
.wf_done:
    pop r14
    pop r13
    pop r12
    ret

# (slot index,monotonic seconds) ->0 keep,-1 drop. Main remains sole fd owner.
ws_service:
    cmp rdi,WS_SLOTS
    jae .ws_oob_die
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,96
    mov qword ptr [rsp+80],0
    mov r12,rdi
    shl r12,8
    lea rax,[rip+ws_contexts]
    add r12,rax
    mov r15,rsi
    mov r13,[r12+8]
    mov r14,[r12+24]
    test qword ptr [r12+96],4
    jnz .ws_die
    mov rax,[r12+16]
    test word ptr [rax+6],0x28
    jnz .ws_die
    cmp qword ptr [r12+32],0
    je .ws_close_clock
    mov rax,r15
    sub rax,[r12+88]
    cmp rax,15
    jae .ws_die
.ws_close_clock:
    cmp qword ptr [r12+96],0
    je .ws_heartbeat
    mov rax,r15
    sub rax,[r12+104]
    cmp rax,3
    jae .ws_die
    jmp .ws_drain
.ws_heartbeat:
    cmp qword ptr [r12+112],0
    je .ws_ping_idle
    mov rax,r15
    sub rax,[r12+112]
    cmp rax,15
    jb .ws_drain
    mov rax,-1001
    jmp .ws_fail
.ws_ping_idle:
    mov rax,r15
    sub rax,[r12+80]
    cmp rax,30
    jb .ws_drain
    mov [r12+120],r15
    mov rdi,r12
    lea rsi,[r12+120]
    mov edx,8
    mov ecx,9
    call .ws_enqueue
    test rax,rax
    js .ws_die
    mov [r12+112],r15
.ws_drain:
    mov rdi,r12
    call .ws_flush
    test rax,rax
    js .ws_die
    test qword ptr [r12+96],2
    jz .ws_read
    cmp qword ptr [r12+32],0
    je .ws_die
.ws_read:
    mov rax,[r12+16]
    test word ptr [rax+6],1
    jz .ws_parse_start
    mov edx,WS_INPUT
    sub rdx,[r13+8]
    jz .ws_parse_start
    mov rdi,[r13]
    mov rsi,r14
    add rsi,[r13+8]
    xor r10d,r10d
    xor r8d,r8d
    xor r9d,r9d
    mov eax,45
    syscall
    cmp rax,-11
    je .ws_parse_start
    cmp rax,-4
    je .ws_parse_start
    test rax,rax
    jle .ws_die
    add [r13+8],rax
.ws_parse_start:
    mov ebx,32
.ws_parse:
    mov rdi,r14
    mov rsi,[r13+8]
    mov rdx,rsp
    call ws_frame_parse
    test rax,rax
    js .ws_fail
    jz .ws_end
    cmp qword ptr [rsp],8
    jae .ws_control
    cmp qword ptr [r12+96],0
    jne .ws_consume_frame
    # Apply transport backpressure before decoding or executing more data.
    cmp qword ptr [r12+32],0
    jne .ws_end
    cmp qword ptr [rsp],0
    je .ws_continuation
    cmp qword ptr [r12+72],0
    jne .ws_protocol
    jmp .ws_data_length
.ws_continuation:
    cmp qword ptr [r12+72],0
    je .ws_protocol
.ws_data_length:
    mov rax,[r12+64]
    add rax,[rsp+16]
    cmp rax,WS_MESSAGE
    ja .ws_too_large
    cmp qword ptr [rsp+8],0
    jne .ws_unmask_data
.ws_fragment_capacity:
    cmp qword ptr [r12+56],0
    jne .ws_unmask_data
    xor edi,edi
    mov esi,WS_MESSAGE
    mov edx,3
    mov r10d,0x22
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .ws_busy
    mov [r12+56],rax
.ws_unmask_data:
    mov rdi,[rsp+32]
    mov rsi,[rsp+16]
    lea rdx,[rdi-4]
    call ws_unmask
    cmp qword ptr [r12+56],0
    je .ws_direct
    mov rdi,[r12+56]
    add rdi,[r12+64]
    mov rsi,[rsp+32]
    mov rcx,[rsp+16]
    add [r12+64],rcx
    rep movsb
    cmp qword ptr [r12+72],0
    jne .ws_fragment_type
    mov rax,[rsp]
    mov [r12+72],rax
.ws_fragment_type:
    cmp qword ptr [rsp+8],0
    je .ws_data_accepted
    mov rax,[r12+56]
    mov [rsp+56],rax
    mov rax,[r12+64]
    mov [rsp+64],rax
    mov rax,[r12+72]
    jmp .ws_body_type
.ws_direct:
    mov rax,[rsp+32]
    mov [rsp+56],rax
    mov rax,[rsp+16]
    mov [rsp+64],rax
    mov rax,[rsp]
.ws_body_type:
    mov [rsp+72],rax
    cmp eax,1
    jne .ws_alloc_rpc
    mov rdi,[rsp+56]
    mov rsi,[rsp+64]
    call ws_utf8
    test eax,eax
    jnz .ws_invalid_utf8

    # Hook Free Polygon streaming mempool WS handler before JSON-RPC reservation
    call transport_pause
    mov edi,10000
    call io_begin
    mov rax,[r12]
    mov [rip+ws_current_token],rax
    mov rdi,rax
    mov rsi,[rsp+56]
    mov rdx,[rsp+64]
    call mempool_ws_handle_msg
    mov qword ptr [rip+ws_current_token],0
    mov [rsp+88],rax
    call io_end
    call transport_resume
    mov rax,[rsp+88]
    cmp rax,1
    je .ws_message_done
    cmp rax,-2
    je .ws_busy
    test rax,rax
    js .ws_rpc_error

.ws_alloc_rpc:
    mov rdi,r12
    mov esi,WS_OUTPUT
    call .ws_node_new
    test rax,rax
    js .ws_busy
    mov [rsp+80],rax
.ws_rpc:
    call transport_pause
    mov edi,10000
    call io_begin
    mov rax,[r12]
    mov [rip+ws_current_token],rax
    mov rdi,[rsp+56]
    mov rsi,[rsp+64]
    mov rdx,[rsp+80]
    add rdx,80
    mov ecx,WS_OUTPUT-80
    call rpc_process
    mov qword ptr [rip+ws_current_token],0
    mov [rsp+88],rax
    call io_end
    call transport_resume
    mov rax,[rsp+88]
    test rax,rax
    js .ws_rpc_error
    jz .ws_no_response
    cmp qword ptr [r12+96],0
    jne .ws_no_response
    mov rdi,[rsp+80]
    add rdi,80
    mov rsi,rax
    mov edx,1
    call ws_frame_header
    mov rcx,[rsp+80]
    mov [rcx+16],rax
    mov [rcx+24],rdx
    mov rdi,r12
    mov rsi,rcx
    mov rdx,[rsp+88]
    add rdx,80
    call .ws_trim
    mov rdi,r12
    mov rsi,[rsp+80]
    call .ws_append
    mov qword ptr [rsp+80],0
    jmp .ws_message_done
.ws_no_response:
    mov rdi,r12
    mov rsi,[rsp+80]
    call .ws_node_free
    mov qword ptr [rsp+80],0
.ws_message_done:
    mov rdi,[r12+56]
    test rdi,rdi
    jz .ws_data_accepted
    mov esi,WS_MESSAGE
    mov eax,11
    syscall
    mov qword ptr [r12+56],0
    mov qword ptr [r12+64],0
    mov qword ptr [r12+72],0
.ws_data_accepted:
    mov [r12+80],r15
    jmp .ws_consume_frame
.ws_control:
    mov rdi,[rsp+32]
    mov rsi,[rsp+16]
    lea rdx,[rdi-4]
    call ws_unmask
    cmp qword ptr [rsp],8
    je .ws_close_received
    cmp qword ptr [r12+96],0
    jne .ws_consume_frame
    mov [r12+80],r15
    cmp qword ptr [rsp],10
    je .ws_pong
    mov rdi,r12
    mov rsi,[rsp+32]
    mov rdx,[rsp+16]
    mov ecx,10
    call .ws_enqueue
    test rax,rax
    js .ws_busy
    jmp .ws_consume_frame
.ws_pong:
    cmp qword ptr [rsp+16],8
    jne .ws_consume_frame
    mov rax,[rsp+32]
    mov rax,[rax]
    cmp rax,[r12+120]
    jne .ws_consume_frame
    mov qword ptr [r12+112],0
    jmp .ws_consume_frame
.ws_close_received:
    mov rdi,[rsp+32]
    mov rsi,[rsp+16]
    call ws_close_valid
    test rax,rax
    js .ws_fail
    cmp qword ptr [r12+96],0
    jne .ws_close_ack
    mov rdi,r12
    mov rsi,[rsp+32]
    mov rdx,[rsp+16]
    mov ecx,8
    call .ws_enqueue
    test rax,rax
    js .ws_die
    mov [r12+104],r15
.ws_close_ack:
    mov qword ptr [r12+96],3
.ws_consume_frame:
    mov rdi,r12
    mov rsi,[rsp+40]
    call .ws_consume
    mov rdi,r12
    call .ws_flush
    test rax,rax
    js .ws_die
    test qword ptr [r12+96],2
    jz .ws_frame_next
    cmp qword ptr [r12+32],0
    je .ws_die
.ws_frame_next:
    dec ebx
    jnz .ws_parse
    # More buffered frames get another fair32-frame turn without waiting for
    # a new byte or the250ms maintenance timeout. Empty drain clears this bit.
    cmp qword ptr [r13+8],0
    je .ws_end
    mov rax,[r12+16]
    or word ptr [rax+4],4
.ws_end:
    mov rax,[r12+16]
    test word ptr [rax+6],16
    jnz .ws_die
    xor eax,eax
    jmp .ws_return
.ws_protocol:
    mov rax,-1002
    jmp .ws_fail
.ws_too_large:
    mov rax,-1009
    jmp .ws_fail
.ws_invalid_utf8:
    mov rax,-1007
    jmp .ws_fail
.ws_busy:
    mov rax,-1013
    jmp .ws_fail
.ws_rpc_error:
    mov rax,-1011
.ws_fail:
    mov r14,rax
    cmp qword ptr [rsp+80],0
    je .ws_fail_close
    mov rdi,r12
    mov rsi,[rsp+80]
    call .ws_node_free
    mov qword ptr [rsp+80],0
.ws_fail_close:
    mov rdi,[r12]
    mov rsi,r14
    neg rsi
    call ws_close
    test rax,rax
    js .ws_die
    or qword ptr [r12+96],2
    mov rdi,r12
    call .ws_flush
    test rax,rax
    js .ws_die
    cmp qword ptr [r12+32],0
    je .ws_die
    xor eax,eax
    jmp .ws_return
.ws_die:
    mov rax,-1
.ws_return:
    add rsp,96
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
.ws_oob_die:
    mov rax,-1
    ret

# Release exact owned maps and notify after invalidating the generation token.
ws_drop:
    cmp rdi,WS_SLOTS
    jae .wd_oob
    push r12
    push r13
    push r14
    mov r12,rdi
    shl r12,8
    lea rax,[rip+ws_contexts]
    add r12,rax
    mov r13,[r12]
    mov qword ptr [r12],0
.wd_node:
    mov rsi,[r12+32]
    test rsi,rsi
    jz .wd_fragment
    mov rax,[rsi]
    mov [r12+32],rax
    mov rdi,r12
    call .ws_node_free
    jmp .wd_node
.wd_fragment:
    mov rdi,[r12+56]
    test rdi,rdi
    jz .wd_clear
    mov esi,WS_MESSAGE
    mov eax,11
    syscall
.wd_clear:
    mov rdi,r12
    xor eax,eax
    mov ecx,32
    rep stosq
    test r13,r13
    jz .wd_done
    mov rdi,r13
    call mempool_ws_on_close
    mov rdi,r13
    call ws_on_close
.wd_done:
    pop r14
    pop r13
    pop r12
.wd_oob:
    ret
.section .bss
.balign 16
ws_contexts:.skip WS_SLOTS*256
ws_generation:.quad 0
ws_current_token:.quad 0
.section .note.GNU-stack,"",@progbits
