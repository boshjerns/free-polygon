.intel_syntax noprefix

# Pure-Assembly P2P Historical Tx-Hash Indexer, Compactor & Deep CRC32 Auditor
# Implements strong definition of:
#   txindex_cli_main(rdi=argc, rsi=argv) -> rax (exit_code)
#
# Supported CLI flags (`./free-polygon index ...`):
#   --data-dir DIR         Target index directory (required; alias --tx-index)
#   --start-block N        Start block number (default: resume or 0)
#   --end-block M          Exclusive end block number
#   --follow               Continuous confirmed-tail follow mode
#   --confirmations N      Confirmation depth for --follow (default: 128)
#   --bucket-bits B        Global bucket bits 8..22 on init (default: 16)
#   --peer IP:PORT:NODEID  Explicit ETH/68-69 peer (repeatable up to 16)
#   --compact              Atomically compact tail.log into 256 sorted shard_XX.idx files
#   --audit                Read-only deep CRC32 + sort + continuity verification
#   --help / -h            Print CLI usage

.weak fp_mainnet_bootnode_count, fp_mainnet_bootnodes
.weak pool_enabled, discv4_fd
.weak pool_init, pool_shutdown
.weak pool_fill_pollfds, pool_on_poll, pool_tick, discv4_on_readable

.section .text
.global txindex_cli_main

# Weak no-op fallbacks when linked standalone without peer_pool.o / discv4.o
pool_init:
    mov rax, -1
    ret
pool_shutdown:
pool_fill_pollfds:
pool_on_poll:
pool_tick:
discv4_on_readable:
    ret

# Signal handler + restorer for graceful SIGINT / SIGTERM stop during --follow
txb_sig_handler:
    mov qword ptr [rip+txb_stop_flag], 1
    ret

txb_sig_restorer:
    mov eax, 15
    syscall

txb_install_signals:
    sub rsp, 40
    lea rax, [rip+txb_sig_handler]
    mov [rsp+0], rax
    mov qword ptr [rsp+8], 0x04000000
    lea rax, [rip+txb_sig_restorer]
    mov [rsp+16], rax
    mov qword ptr [rsp+24], 0
    mov eax, 13
    mov edi, 2
    mov rsi, rsp
    xor edx, edx
    mov r10d, 8
    syscall
    mov eax, 13
    mov edi, 15
    mov rsi, rsp
    xor edx, edx
    mov r10d, 8
    syscall
    add rsp, 40
    ret

# txb_write_fd(edi=fd, rsi=cstr) -> void
txb_write_cstr:
    push r12
    push r13
    mov r12d, edi
    mov r13, rsi
    mov rdi, rsi
    call txfmt_c_strlen
    mov rdx, rax
    mov edi, r12d
    mov rsi, r13
    call txfmt_write_all
    pop r13
    pop r12
    ret

# txb_stderr_cstr(rdi=cstr) -> void
txb_stderr_cstr:
    mov rsi, rdi
    mov edi, 2
    jmp txb_write_cstr

# txb_stderr_u64(rdi=val) -> void
txb_stderr_u64:
    sub rsp, 40
    mov rsi, rsp
    call u64_decimal
    mov rdx, rax
    mov edi, 2
    mov rsi, rsp
    call txfmt_write_all
    add rsp, 40
    ret

# txb_str_prefix(rdi=cstr, rsi=prefix_cstr) -> rax (ptr after prefix, or 0)
txb_str_prefix:
.tsp_loop:
    mov al, [rsi]
    test al, al
    jz .tsp_match
    cmp al, [rdi]
    jne .tsp_no
    inc rdi
    inc rsi
    jmp .tsp_loop
.tsp_match:
    mov rax, rdi
    ret
.tsp_no:
    xor eax, eax
    ret

# txb_parse_u64(rdi=cstr, rsi=out_ptr) -> rax (0 ok, -1 err)
txb_parse_u64:
    test rdi, rdi
    jz .tpu_bad
    cmp byte ptr [rdi], 0
    je .tpu_bad
    cmp byte ptr [rdi], 48
    jne .tpu_dec
    mov al, [rdi+1]
    or al, 32
    cmp al, 120
    jne .tpu_dec
    add rdi, 2
    cmp byte ptr [rdi], 0
    je .tpu_bad
    xor eax, eax
    xor ecx, ecx
.tpu_hex_loop:
    movzx edx, byte ptr [rdi]
    test dl, dl
    jz .tpu_store
    inc ecx
    cmp ecx, 16
    ja .tpu_bad
    sub edx, 48
    cmp edx, 9
    jbe .tpu_hex_dig
    or edx, 32
    sub edx, 49
    cmp edx, 5
    ja .tpu_bad
    add edx, 10
.tpu_hex_dig:
    shl rax, 4
    or rax, rdx
    inc rdi
    jmp .tpu_hex_loop

.tpu_dec:
    xor eax, eax
    mov r8d, 10
.tpu_dec_loop:
    movzx ecx, byte ptr [rdi]
    test cl, cl
    jz .tpu_store
    sub ecx, 48
    cmp ecx, 9
    ja .tpu_bad
    mul r8
    jc .tpu_bad
    add rax, rcx
    jc .tpu_bad
    inc rdi
    jmp .tpu_dec_loop

.tpu_store:
    mov [rsi], rax
    xor eax, eax
    ret
.tpu_bad:
    mov rax, -1
    ret

# txb_parse_peer_colon(rdi=cstr "IP:PORT:NODEID") -> rax (0 ok, -1 err)
txb_parse_peer_colon:
    push rbx
    push r12
    push r13
    mov r12, rdi
    mov rbx, [rip+txb_peer_count]
    cmp rbx, 16
    jae .tppc_bad
    mov rdi, r12
    call txfmt_c_strlen
    cmp rax, 240
    jae .tppc_bad
    mov rax, rbx
    shl rax, 8
    lea r13, [rip+txb_peer_bufs]
    add r13, rax
    # Copy string into owned slot and split on ':'
    mov rdi, r13
    mov rsi, r12
.tppc_cpy:
    mov al, [rsi]
    mov [rdi], al
    inc rsi
    inc rdi
    test al, al
    jnz .tppc_cpy
    # Find first ':'
    mov r8, r13
    mov rdi, r13
.tppc_c1:
    mov al, [rdi]
    test al, al
    jz .tppc_bad
    cmp al, 58
    je .tppc_found_c1
    inc rdi
    jmp .tppc_c1
.tppc_found_c1:
    cmp rdi, r8
    je .tppc_bad
    mov byte ptr [rdi], 0
    lea r9, [rdi+1]
    mov rdi, r9
.tppc_c2:
    mov al, [rdi]
    test al, al
    jz .tppc_bad
    cmp al, 58
    je .tppc_found_c2
    inc rdi
    jmp .tppc_c2
.tppc_found_c2:
    cmp rdi, r9
    je .tppc_bad
    mov byte ptr [rdi], 0
    lea r10, [rdi+1]
    # Strip optional 0x prefix on node ID
    cmp byte ptr [r10], 48
    jne .tppc_store
    mov al, [r10+1]
    or al, 32
    cmp al, 120
    jne .tppc_store
    add r10, 2
.tppc_store:
    cmp byte ptr [r10], 0
    je .tppc_bad
    imul rax, rbx, 24
    lea rdx, [rip+txb_peer_triples]
    mov [rdx+rax], r8
    mov [rdx+rax+8], r9
    mov [rdx+rax+16], r10
    inc qword ptr [rip+txb_peer_count]
    xor eax, eax
    jmp .tppc_ret
.tppc_bad:
    mov rax, -1
.tppc_ret:
    pop r13
    pop r12
    pop rbx
    ret

# txindex_cli_main(rdi=argc, rsi=argv) -> rax (exit_code)
txindex_cli_main:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40
    mov r12, rdi
    mov r13, rsi

    # Reset CLI state cleanly
    mov qword ptr [rip+txb_cfg_dir], 0
    mov qword ptr [rip+txb_cfg_has_start], 0
    mov qword ptr [rip+txb_cfg_start_block], 0
    mov qword ptr [rip+txb_cfg_has_end], 0
    mov qword ptr [rip+txb_cfg_end_block], 0
    mov qword ptr [rip+txb_cfg_follow], 0
    mov qword ptr [rip+txb_cfg_has_conf], 0
    mov qword ptr [rip+txb_cfg_confirmations], 128
    mov qword ptr [rip+txb_cfg_bucket_bits], 16
    mov qword ptr [rip+txb_cfg_compact], 0
    mov qword ptr [rip+txb_cfg_audit], 0
    mov qword ptr [rip+txb_peer_count], 0
    mov qword ptr [rip+txb_peers_configured], 0
    mov qword ptr [rip+txb_stop_flag], 0
    mov qword ptr [rip+txb_owns_peer], 0
    mov qword ptr [rip+txb_owns_pool], 0
    mov qword ptr [rip+txb_cur_retries], 0
    mov qword ptr [rip+txb_run_first_block], 0
    mov qword ptr [rip+txb_blocks_indexed_run], 0
    mov qword ptr [rip+txb_txs_indexed_run], 0

    # Normalize argv whether caller passed (argc, argv), (argc-1, argv+1), or flags directly
    test r12, r12
    jle .tcm_usage_err
    mov rdi, [r13]
    test rdi, rdi
    jz .tcm_usage_err
    cmp byte ptr [rdi], 45
    je .tcm_arg_loop
    lea rsi, [rip+txb_word_index]
    call c_streq
    test eax, eax
    jnz .tcm_skip_one
    dec r12
    add r13, 8
    test r12, r12
    jle .tcm_usage_err
    mov rdi, [r13]
    lea rsi, [rip+txb_word_index]
    call c_streq
    test eax, eax
    jz .tcm_arg_loop
.tcm_skip_one:
    dec r12
    add r13, 8

.tcm_arg_loop:
    test r12, r12
    jle .tcm_args_done
    mov r14, [r13]
    test r14, r14
    jz .tcm_args_done

    # --help / -h
    mov rdi, r14
    lea rsi, [rip+txb_opt_help]
    call c_streq
    test eax, eax
    jnz .tcm_print_help
    mov rdi, r14
    lea rsi, [rip+txb_opt_h]
    call c_streq
    test eax, eax
    jnz .tcm_print_help

    # --follow
    mov rdi, r14
    lea rsi, [rip+txb_opt_follow]
    call c_streq
    test eax, eax
    jz .tcm_chk_compact
    mov qword ptr [rip+txb_cfg_follow], 1
    dec r12
    add r13, 8
    jmp .tcm_arg_loop

.tcm_chk_compact:
    mov rdi, r14
    lea rsi, [rip+txb_opt_compact]
    call c_streq
    test eax, eax
    jz .tcm_chk_audit
    mov qword ptr [rip+txb_cfg_compact], 1
    dec r12
    add r13, 8
    jmp .tcm_arg_loop

.tcm_chk_audit:
    mov rdi, r14
    lea rsi, [rip+txb_opt_audit]
    call c_streq
    test eax, eax
    jz .tcm_chk_datadir
    mov qword ptr [rip+txb_cfg_audit], 1
    dec r12
    add r13, 8
    jmp .tcm_arg_loop

.tcm_chk_datadir:
    mov rdi, r14
    lea rsi, [rip+txb_opt_datadir]
    call c_streq
    test eax, eax
    jnz .tcm_datadir_next
    mov rdi, r14
    lea rsi, [rip+txb_opt_txindex]
    call c_streq
    test eax, eax
    jnz .tcm_datadir_next
    mov rdi, r14
    lea rsi, [rip+txb_opt_datadir_eq]
    call txb_str_prefix
    test rax, rax
    jz .tcm_chk_start
    mov [rip+txb_cfg_dir], rax
    dec r12
    add r13, 8
    jmp .tcm_arg_loop
.tcm_datadir_next:
    cmp r12, 2
    jl .tcm_usage_err
    mov rax, [r13+8]
    mov [rip+txb_cfg_dir], rax
    sub r12, 2
    add r13, 16
    jmp .tcm_arg_loop

.tcm_chk_start:
    mov rdi, r14
    lea rsi, [rip+txb_opt_start]
    call c_streq
    test eax, eax
    jnz .tcm_start_next
    mov rdi, r14
    lea rsi, [rip+txb_opt_start_eq]
    call txb_str_prefix
    test rax, rax
    jz .tcm_chk_end
    mov rdi, rax
    lea rsi, [rip+txb_cfg_start_block]
    call txb_parse_u64
    test rax, rax
    js .tcm_usage_err
    mov qword ptr [rip+txb_cfg_has_start], 1
    dec r12
    add r13, 8
    jmp .tcm_arg_loop
.tcm_start_next:
    cmp r12, 2
    jl .tcm_usage_err
    mov rdi, [r13+8]
    lea rsi, [rip+txb_cfg_start_block]
    call txb_parse_u64
    test rax, rax
    js .tcm_usage_err
    mov qword ptr [rip+txb_cfg_has_start], 1
    sub r12, 2
    add r13, 16
    jmp .tcm_arg_loop

.tcm_chk_end:
    mov rdi, r14
    lea rsi, [rip+txb_opt_end]
    call c_streq
    test eax, eax
    jnz .tcm_end_next
    mov rdi, r14
    lea rsi, [rip+txb_opt_end_eq]
    call txb_str_prefix
    test rax, rax
    jz .tcm_chk_conf
    mov rdi, rax
    lea rsi, [rip+txb_cfg_end_block]
    call txb_parse_u64
    test rax, rax
    js .tcm_usage_err
    mov qword ptr [rip+txb_cfg_has_end], 1
    dec r12
    add r13, 8
    jmp .tcm_arg_loop
.tcm_end_next:
    cmp r12, 2
    jl .tcm_usage_err
    mov rdi, [r13+8]
    lea rsi, [rip+txb_cfg_end_block]
    call txb_parse_u64
    test rax, rax
    js .tcm_usage_err
    mov qword ptr [rip+txb_cfg_has_end], 1
    sub r12, 2
    add r13, 16
    jmp .tcm_arg_loop

.tcm_chk_conf:
    mov rdi, r14
    lea rsi, [rip+txb_opt_conf]
    call c_streq
    test eax, eax
    jnz .tcm_conf_next
    mov rdi, r14
    lea rsi, [rip+txb_opt_conf_eq]
    call txb_str_prefix
    test rax, rax
    jz .tcm_chk_bbits
    mov rdi, rax
    lea rsi, [rip+txb_cfg_confirmations]
    call txb_parse_u64
    test rax, rax
    js .tcm_usage_err
    mov qword ptr [rip+txb_cfg_has_conf], 1
    dec r12
    add r13, 8
    jmp .tcm_arg_loop
.tcm_conf_next:
    cmp r12, 2
    jl .tcm_usage_err
    mov rdi, [r13+8]
    lea rsi, [rip+txb_cfg_confirmations]
    call txb_parse_u64
    test rax, rax
    js .tcm_usage_err
    mov qword ptr [rip+txb_cfg_has_conf], 1
    sub r12, 2
    add r13, 16
    jmp .tcm_arg_loop

.tcm_chk_bbits:
    mov rdi, r14
    lea rsi, [rip+txb_opt_bbits]
    call c_streq
    test eax, eax
    jnz .tcm_bbits_next
    mov rdi, r14
    lea rsi, [rip+txb_opt_bbits_eq]
    call txb_str_prefix
    test rax, rax
    jz .tcm_chk_peer
    mov rdi, rax
    lea rsi, [rip+txb_cfg_bucket_bits]
    call txb_parse_u64
    test rax, rax
    js .tcm_usage_err
    dec r12
    add r13, 8
    jmp .tcm_chk_bbits_range
.tcm_bbits_next:
    cmp r12, 2
    jl .tcm_usage_err
    mov rdi, [r13+8]
    lea rsi, [rip+txb_cfg_bucket_bits]
    call txb_parse_u64
    test rax, rax
    js .tcm_usage_err
    sub r12, 2
    add r13, 16
.tcm_chk_bbits_range:
    mov rax, [rip+txb_cfg_bucket_bits]
    cmp rax, 8
    jb .tcm_usage_err
    cmp rax, 22
    ja .tcm_usage_err
    jmp .tcm_arg_loop

.tcm_chk_peer:
    mov rdi, r14
    lea rsi, [rip+txb_opt_peer]
    call c_streq
    test eax, eax
    jnz .tcm_peer_next
    mov rdi, r14
    lea rsi, [rip+txb_opt_peers]
    call c_streq
    test eax, eax
    jnz .tcm_peer_next
    mov rdi, r14
    lea rsi, [rip+txb_opt_peer_eq]
    call txb_str_prefix
    test rax, rax
    jz .tcm_usage_err
    mov rdi, rax
    call txb_parse_peer_colon
    test rax, rax
    js .tcm_usage_err
    dec r12
    add r13, 8
    jmp .tcm_arg_loop
.tcm_peer_next:
    cmp r12, 2
    jl .tcm_usage_err
    mov rdi, [r13+8]
    # Check if single IP:PORT:NODEID argument or 3-argument IP PORT NODEID
    xor ecx, ecx
.tcm_find_colon:
    mov al, [rdi+rcx]
    test al, al
    jz .tcm_peer_three
    cmp al, 58
    je .tcm_peer_single
    inc ecx
    jmp .tcm_find_colon
.tcm_peer_single:
    call txb_parse_peer_colon
    test rax, rax
    js .tcm_usage_err
    sub r12, 2
    add r13, 16
    jmp .tcm_arg_loop
.tcm_peer_three:
    cmp r12, 4
    jl .tcm_usage_err
    mov rbx, [rip+txb_peer_count]
    cmp rbx, 16
    jae .tcm_usage_err
    imul rax, rbx, 24
    lea rdx, [rip+txb_peer_triples]
    mov rcx, [r13+8]
    mov [rdx+rax], rcx
    mov rcx, [r13+16]
    mov [rdx+rax+8], rcx
    mov rcx, [r13+24]
    mov [rdx+rax+16], rcx
    inc qword ptr [rip+txb_peer_count]
    sub r12, 4
    add r13, 32
    jmp .tcm_arg_loop

.tcm_args_done:
    mov rdi, [rip+txb_cfg_dir]
    test rdi, rdi
    jz .tcm_usage_err
    cmp byte ptr [rdi], 0
    je .tcm_usage_err

    cmp qword ptr [rip+txb_cfg_audit], 1
    jne .tcm_not_audit
    cmp qword ptr [rip+txb_cfg_compact], 0
    jne .tcm_usage_err
    cmp qword ptr [rip+txb_cfg_follow], 0
    jne .tcm_usage_err
    call txb_run_audit
    jmp .tcm_ret

.tcm_not_audit:
    cmp qword ptr [rip+txb_cfg_has_start], 1
    jne .tcm_bounds_ok
    cmp qword ptr [rip+txb_cfg_has_end], 1
    jne .tcm_bounds_ok
    mov rax, [rip+txb_cfg_start_block]
    cmp [rip+txb_cfg_end_block], rax
    jb .tcm_usage_err
.tcm_bounds_ok:
    call txb_install_signals
    call txb_ensure_dir
    test rax, rax
    js .tcm_dir_err

    # Check if standalone offline --compact (no --peer, no --start-block, no --end-block, no --follow)
    cmp qword ptr [rip+txb_cfg_compact], 1
    jne .tcm_do_index
    cmp qword ptr [rip+txb_peer_count], 0
    jne .tcm_do_index
    cmp qword ptr [rip+txb_cfg_has_start], 0
    jne .tcm_do_index
    cmp qword ptr [rip+txb_cfg_has_end], 0
    jne .tcm_do_index
    cmp qword ptr [rip+txb_cfg_follow], 0
    jne .tcm_do_index
    mov rdi, [rip+txb_cfg_dir]
    mov esi, 1
    call txtail_open
    test rax, rax
    js .tcm_dir_err
    call txb_run_compact
    mov r12, rax
    call txtail_close
    test r12, r12
    js .tcm_compact_err
    xor eax, eax
    jmp .tcm_ret

.tcm_do_index:
    call txb_run_indexer
    test rax, rax
    js .tcm_runtime_err
    xor eax, eax
    jmp .tcm_ret

.tcm_print_help:
    mov edi, 1
    lea rsi, [rip+txb_help_text]
    call txb_write_cstr
    xor eax, eax
    jmp .tcm_ret

.tcm_usage_err:
    lea rdi, [rip+msg_err_args]
    call txb_stderr_cstr
    mov edi, 2
    lea rsi, [rip+txb_help_text]
    call txb_write_cstr
    mov eax, 2
    jmp .tcm_ret

.tcm_dir_err:
    lea rdi, [rip+msg_err_dir]
    call txb_stderr_cstr
    mov eax, 1
    jmp .tcm_ret

.tcm_compact_err:
    lea rdi, [rip+msg_err_compact]
    call txb_stderr_cstr
    mov eax, 1
    jmp .tcm_ret

.tcm_runtime_err:
    mov eax, 1
.tcm_ret:
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# ============================================================================
# Directory Initialization
# ============================================================================
txb_ensure_dir:
    push rbx
    push r12
    sub rsp, 72
    mov r12, [rip+txb_cfg_dir]
    mov eax, 83
    mov rdi, r12
    mov esi, 0755
    syscall
    test rax, rax
    jz .ted_shards
    cmp rax, -17
    jne .ted_bad
.ted_shards:
    mov rdi, r12
    lea rsi, [rip+txb_rel_shards]
    lea rdx, [rip+txb_path_a]
    mov ecx, 4096
    call txfmt_join_path
    test rax, rax
    js .ted_bad
    mov eax, 83
    lea rdi, [rip+txb_path_a]
    mov esi, 0755
    syscall
    test rax, rax
    jz .ted_manifest
    cmp rax, -17
    jne .ted_bad
.ted_manifest:
    mov rdi, r12
    lea rsi, [rip+txb_rel_manifest]
    lea rdx, [rip+txb_path_a]
    mov ecx, 4096
    call txfmt_join_path
    test rax, rax
    js .ted_bad
    lea rdi, [rip+txb_path_a]
    call txfmt_open_ro
    cmp rax, -2
    je .ted_create_manifest
    test rax, rax
    js .ted_bad
    mov ebx, eax
    mov edi, ebx
    call txfmt_file_size
    cmp rax, 64
    jne .ted_close_bad
    mov edi, ebx
    lea rsi, [rip+txb_manifest_buf]
    mov edx, 64
    xor ecx, ecx
    call txfmt_pread_exact
    push rax
    mov edi, ebx
    call txfmt_close_fd
    pop rax
    test rax, rax
    js .ted_bad
    lea rdi, [rip+txb_manifest_buf]
    call txfmt_manifest_validate
    test rax, rax
    js .ted_bad
    xor eax, eax
    jmp .ted_ret

.ted_create_manifest:
    lea rdi, [rip+txb_manifest_buf]
    mov rsi, [rip+txb_cfg_bucket_bits]
    xor edx, edx
    xor ecx, ecx
    xor r8d, r8d
    xor r9d, r9d
    call txfmt_manifest_encode
    mov rdi, r12
    lea rsi, [rip+txb_rel_manifest_tmp]
    lea rdx, [rip+txb_path_b]
    mov ecx, 4096
    call txfmt_join_path
    test rax, rax
    js .ted_bad
    lea rdi, [rip+txb_path_b]
    lea rsi, [rip+txb_path_a]
    lea rdx, [rip+txb_manifest_buf]
    mov ecx, 64
    call txfmt_atomic_write
    test rax, rax
    js .ted_bad
    mov rdi, r12
    call txfmt_fsync_dir
    xor eax, eax
    jmp .ted_ret

.ted_close_bad:
    mov edi, ebx
    call txfmt_close_fd
.ted_bad:
    mov rax, -1
.ted_ret:
    add rsp, 72
    pop r12
    pop rbx
    ret

# ============================================================================
# P2P Historical Scanner & Confirmed Live Tail (`txb_run_indexer`)
# ============================================================================

# txb_pump_pool(edi=total_ms, esi=target_peers) -> pumps discv4 + non-blocking peer_pool
txb_pump_pool:
    cmp qword ptr [rip+pool_enabled], 1
    jne .tpp_ret
    push rbp
    push rbx
    push r12
    push r13
    sub rsp, 8
    mov ebx, edi
    mov r13, rsi
    test ebx, ebx
    jnz .tpp_multi
    # Single 0ms non-blocking pump
    xor ebp, ebp
    mov edx, 0
    jmp .tpp_once
.tpp_multi:
    lea ebp, [rbx+49]
    mov eax, ebp
    xor edx, edx
    mov ecx, 50
    div ecx
    mov ebp, eax
.tpp_loop:
    cmp qword ptr [rip+txb_stop_flag], 0
    jne .tpp_done
    test r13, r13
    jz .tpp_step
    call pool_active_count
    cmp rax, r13
    jae .tpp_done
.tpp_step:
    test ebp, ebp
    jz .tpp_done
    dec ebp
    mov edx, 50
.tpp_once:
    push rdx
    lea rdi, [rip+txb_pollfds+8]
    call pool_fill_pollfds
    pop rdx
    mov rax, [rip+discv4_fd]
    mov dword ptr [rip+txb_pollfds], eax
    mov word ptr [rip+txb_pollfds+4], 1
    mov word ptr [rip+txb_pollfds+6], 0
    mov eax, 7
    lea rdi, [rip+txb_pollfds]
    mov esi, 65
    syscall
    call io_now
    mov r12, rax
    test word ptr [rip+txb_pollfds+6], 1
    jz .tpp_pool
    mov rdi, r12
    call discv4_on_readable
.tpp_pool:
    lea rdi, [rip+txb_pollfds+8]
    mov rsi, r12
    call pool_on_poll
    mov rdi, r12
    call pool_tick
    test ebx, ebx
    jnz .tpp_loop
.tpp_done:
    add rsp, 8
    pop r13
    pop r12
    pop rbx
    pop rbp
.tpp_ret:
    ret

txb_connect_peer:
    push rbp
    push rbx
    push r12
    push r13
    sub rsp, 24

    # Mode A: Multi-peer discv4 pool (`pool_enabled == 1`), or bootstrap it if no explicit --peer was given!
    cmp qword ptr [rip+pool_enabled], 1
    je .tcp_pool_mode
    cmp qword ptr [rip+txb_peer_count], 0
    jne .tcp_direct_mode
    cmp qword ptr [rip+peers_count], 0
    jne .tcp_direct_mode
    cmp qword ptr [rip+fp_cfg_no_discovery], 0
    jne .tcp_direct_mode
    # Bootstrap discv4 multi-peer pool (e.g. when --compact was combined with --start-block/--end-block)
    mov eax, 1
    cpuid
    test ecx, 0x02000000
    jz .tcp_direct_mode
    mov qword ptr [rip+pool_enabled], 1
    call pool_init
    test eax, eax
    js .tcp_pool_init_failed
    mov qword ptr [rip+txb_owns_pool], 1
    mov qword ptr [rip+chain_active], 0
    jmp .tcp_pool_mode
.tcp_pool_init_failed:
    mov qword ptr [rip+pool_enabled], 0
    jmp .tcp_direct_mode

.tcp_pool_mode:
    call pool_active_count
    cmp rax, 4
    jae .tcp_ok
    test rax, rax
    jz .tcp_pool_wait_zero
    # Have 1..3 peers: briefly pump up to 1s so in-flight handshakes join the pool
    mov edi, 1000
    mov esi, 5
    call txb_pump_pool
    call pool_active_count
    test rax, rax
    jnz .tcp_ok
.tcp_pool_wait_zero:
    lea rdi, [rip+msg_wait_peers]
    call txb_stderr_cstr
    mov edi, 5000
    mov esi, 3
    call txb_pump_pool
    call pool_active_count
    cmp rax, 2
    jae .tcp_ok
    mov edi, 10000
    mov esi, 1
    call txb_pump_pool
    call pool_active_count
    test rax, rax
    jnz .tcp_ok
    jmp .tcp_bad

.tcp_direct_mode:
    # Mode B: Explicit `--peer` list or built-in bootnode fallback
    cmp qword ptr [rip+chain_active], 1
    jne .tcp_check_cfg_once
    cmp qword ptr [rip+peer_fd], 0
    jge .tcp_ok
.tcp_check_cfg_once:
    cmp qword ptr [rip+txb_peers_configured], 1
    je .tcp_try_connect
    cmp qword ptr [rip+txb_peer_count], 0
    je .tcp_check_existing_peers
    mov rdi, [rip+txb_peer_count]
    lea rsi, [rip+txb_peer_triples]
    call peers_configure
    test eax, eax
    js .tcp_bad
    mov qword ptr [rip+txb_peers_configured], 1
    jmp .tcp_try_connect

.tcp_check_existing_peers:
    cmp qword ptr [rip+peers_count], 0
    jne .tcp_mark_configured
    # Format built-in Polygon mainnet bootnodes if available
    mov r12, [rip+fp_mainnet_bootnode_count]
    test r12, r12
    jz .tcp_bad
    cmp r12, 16
    jbe .tcp_bn_cap
    mov r12d, 16
.tcp_bn_cap:
    lea r13, [rip+fp_mainnet_bootnodes]
    xor ebx, ebx
.tcp_bn_loop:
    cmp rbx, r12
    jae .tcp_bn_cfg
    lea rdi, [rip+txb_path_a]
    movzx eax, byte ptr [r13]
    push rdi
    mov rsi, rdi
    mov edi, eax
    call u64_decimal
    pop rdi
    add rdi, rax
    mov byte ptr [rdi], 46
    inc rdi
    movzx eax, byte ptr [r13+1]
    push rdi
    mov rsi, rdi
    mov edi, eax
    call u64_decimal
    pop rdi
    add rdi, rax
    mov byte ptr [rdi], 46
    inc rdi
    movzx eax, byte ptr [r13+2]
    push rdi
    mov rsi, rdi
    mov edi, eax
    call u64_decimal
    pop rdi
    add rdi, rax
    mov byte ptr [rdi], 46
    inc rdi
    movzx eax, byte ptr [r13+3]
    push rdi
    mov rsi, rdi
    mov edi, eax
    call u64_decimal
    pop rdi
    add rdi, rax
    mov byte ptr [rdi], 58
    inc rdi
    movzx eax, word ptr [r13+6]
    push rdi
    mov rsi, rdi
    mov edi, eax
    call u64_decimal
    pop rdi
    add rdi, rax
    mov byte ptr [rdi], 58
    inc rdi
    mov rdx, rdi
    lea rdi, [r13+8]
    mov esi, 64
    push rdx
    call hex_encode
    pop rdx
    mov byte ptr [rdx+128], 0
    lea rdi, [rip+txb_path_a]
    call txb_parse_peer_colon
    add r13, 72
    inc rbx
    jmp .tcp_bn_loop
.tcp_bn_cfg:
    mov rdi, [rip+txb_peer_count]
    lea rsi, [rip+txb_peer_triples]
    call peers_configure
    test eax, eax
    js .tcp_bad
.tcp_mark_configured:
    mov qword ptr [rip+txb_peers_configured], 1

.tcp_try_connect:
    cmp qword ptr [rip+peers_count], 0
    je .tcp_bad
    mov ebp, 3
.tcp_round:
    cmp qword ptr [rip+txb_stop_flag], 0
    jne .tcp_bad
    mov r12, [rip+peers_count]
.tcp_attempt:
    cmp qword ptr [rip+txb_stop_flag], 0
    jne .tcp_bad
    mov qword ptr [rip+peer_fd], -1
    mov qword ptr [rip+chain_active], 0
    call peers_select
    test rax, rax
    jnz .tcp_dial_selected
    # All configured peers are in brief backoff: sleep 350ms and clear cooldown for retry
    mov qword ptr [rsp+0], 0
    mov qword ptr [rsp+8], 350000000
    mov eax, 35
    lea rdi, [rsp+0]
    xor esi, esi
    syscall
    xor ecx, ecx
    lea rdx, [rip+peers_records]
.tcp_clear_cd:
    cmp rcx, [rip+peers_count]
    jae .tcp_reselect
    mov rax, rcx
    shl rax, 6
    mov qword ptr [rdx+rax+24], 0
    inc rcx
    jmp .tcp_clear_cd
.tcp_reselect:
    call peers_select
    test rax, rax
    jz .tcp_bad
.tcp_dial_selected:
    call head_configure
    call peer_connect
    test rax, rax
    js .tcp_attempt_fail
    mov rbx, rax
    mov qword ptr [rip+eth_silent], 1
    mov qword ptr [rip+eth_initialized], 0
    mov rdi, rbx
    call eth_probe_header
    test eax, eax
    js .tcp_close_fail
    lea rdi, [rip+eth_header_raw]
    mov rsi, [rip+eth_header_size]
    call block_header_decode
    cmp rax, 1
    jne .tcp_close_fail
    mov qword ptr [rip+chain_active], 1
    mov qword ptr [rip+txb_owns_peer], 1
    call io_end
    jmp .tcp_ok
.tcp_close_fail:
    mov rdi, [rip+peer_fd]
    call txfmt_close_fd
    mov qword ptr [rip+peer_fd], -1
.tcp_attempt_fail:
    call io_end
    call peers_failed
    dec r12
    jnz .tcp_attempt
    dec ebp
    jnz .tcp_round
    jmp .tcp_bad

.tcp_ok:
    xor eax, eax
    jmp .tcp_ret
.tcp_bad:
    mov rax, -1
.tcp_ret:
    add rsp, 24
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# txb_rotate_peer_at_block(rdi=block_num, rsi=attempt_num)
# Logs rotation diagnostic to stderr and switches to a fresh peer / replenishes pool.
txb_rotate_peer_at_block:
    push r12
    push r13
    sub rsp, 8
    mov r12, rdi
    mov r13, rsi
    lea rdi, [rip+msg_rot_p1]
    call txb_stderr_cstr
    mov rdi, r12
    call txb_stderr_u64
    lea rdi, [rip+msg_rot_p2]
    call txb_stderr_cstr
    mov rdi, r13
    call txb_stderr_u64
    lea rdi, [rip+msg_rot_p3]
    call txb_stderr_cstr

    cmp qword ptr [rip+pool_enabled], 1
    jne .trpb_direct
    mov edi, 1500
    xor esi, esi
    call txb_pump_pool
    call txb_connect_peer
    jmp .trpb_done

.trpb_direct:
    mov rdi, [rip+peer_fd]
    call txfmt_close_fd
    mov qword ptr [rip+peer_fd], -1
    mov qword ptr [rip+chain_active], 0
    mov qword ptr [rip+txb_owns_peer], 0
    call peers_failed
    call txb_connect_peer
.trpb_done:
    add rsp, 8
    pop r13
    pop r12
    ret

# txb_refresh_head() -> polls unsolicited announcements & probes forward for new canonical blocks
txb_refresh_head:
    push rbx
    push r12
    sub rsp, 24
    cmp qword ptr [rip+pool_enabled], 1
    jne .trh_direct
    mov edi, 50
    xor esi, esi
    call txb_pump_pool
    jmp .trh_done
.trh_direct:
    cmp qword ptr [rip+chain_active], 1
    jne .trh_done
    mov edi, 5000
    call io_begin
    mov ebx, 8
.trh_poll_msg:
    mov rax, [rip+peer_fd]
    test rax, rax
    js .trh_end_io
    mov [rsp], eax
    mov dword ptr [rsp+4], 1
    mov eax, 7
    mov rdi, rsp
    mov esi, 1
    xor edx, edx
    syscall
    cmp rax, 1
    jne .trh_probe_fwd
    test word ptr [rsp+6], 1
    jz .trh_probe_fwd
    mov rdi, [rip+peer_fd]
    call eth_poll_message
    test eax, eax
    js .trh_peer_lost
    dec ebx
    jnz .trh_poll_msg

.trh_probe_fwd:
    # Probe forward from eth_head_number + 1 up to 16 steps
    mov ebx, 16
.trh_fwd_step:
    mov r12, [rip+eth_head_number]
    inc r12
    mov rdi, r12
    call block_by_number_remote
    test rax, rax
    js .trh_peer_lost
    jz .trh_check_cur
    mov [rip+eth_head_number], r12
    lea rdi, [rip+eth_head_hash]
    lea rsi, [rip+block_hash]
    mov ecx, 4
    rep movsq
    dec ebx
    jnz .trh_fwd_step
    jmp .trh_end_io

.trh_check_cur:
    # Verify current eth_head_number still exists (handles shortened reorg chain)
    mov r12, [rip+eth_head_number]
    test r12, r12
    jz .trh_end_io
    mov rdi, r12
    call block_by_number_remote
    test rax, rax
    js .trh_peer_lost
    jnz .trh_end_io
    dec qword ptr [rip+eth_head_number]
    jmp .trh_check_cur

.trh_peer_lost:
    mov rdi, [rip+peer_fd]
    call txfmt_close_fd
    mov qword ptr [rip+peer_fd], -1
    mov qword ptr [rip+chain_active], 0
.trh_end_io:
    call io_end
.trh_done:
    add rsp, 24
    pop r12
    pop rbx
    ret

txb_run_indexer:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 56
    mov qword ptr [rip+txb_blocks_indexed_run], 0
    mov qword ptr [rip+txb_txs_indexed_run], 0
    mov qword ptr [rip+txb_cur_retries], 0
    mov rdi, [rip+txb_cfg_dir]
    mov esi, 1
    call txtail_open
    test rax, rax
    js .tri_err_dir
    call txb_connect_peer
    test rax, rax
    js .tri_err_connect

    # Startup revalidation of existing tail blocks against canonical peer chain (with peer retry)
    cmp qword ptr [rip+txtail_block_count], 0
    je .tri_pick_start
    mov ebp, 1
.tri_reval_retry:
    mov edi, 15000
    call io_begin
    mov rdi, [rip+txtail_last_block]
    call txtail_sync_peer_ancestors
    mov r12, rax
    call io_end
    test r12, r12
    jns .tri_pick_start
    cmp qword ptr [rip+txb_stop_flag], 0
    jne .tri_finish_ok
    cmp ebp, 6
    ja .tri_err_reval
    mov rdi, [rip+txtail_last_block]
    mov rsi, rbp
    call txb_rotate_peer_at_block
    inc ebp
    jmp .tri_reval_retry

.tri_pick_start:
    cmp qword ptr [rip+txtail_block_count], 0
    je .tri_start_from_base
    mov r12, [rip+txtail_last_block]
    inc r12
    jmp .tri_follow_outer
.tri_start_from_base:
    mov rax, [rip+txb_manifest_buf+32]
    cmp rax, [rip+txb_manifest_buf+24]
    ja .tri_use_base_end
    cmp qword ptr [rip+txb_manifest_buf+40], 0
    jne .tri_use_base_end
    mov r12, [rip+txb_cfg_start_block]
    jmp .tri_follow_outer
.tri_use_base_end:
    mov r12, rax

.tri_follow_outer:
    cmp qword ptr [rip+txb_stop_flag], 0
    jne .tri_finish_ok
    call txb_connect_peer
    test rax, rax
    js .tri_outer_conn_fail
    call txb_refresh_head

    # Check if confirmed tail tip reorganized at same height while following
    cmp qword ptr [rip+txtail_block_count], 0
    je .tri_calc_target
    cmp qword ptr [rip+txb_cfg_follow], 1
    jne .tri_calc_target
    mov edi, 10000
    call io_begin
    mov rdi, [rip+txtail_last_block]
    call txtail_sync_peer_ancestors
    mov rbx, rax
    call io_end
    test rbx, rbx
    js .tri_check_follow_retry
    cmp qword ptr [rip+txtail_block_count], 0
    jne .tri_update_cur_after_sync
    mov r12, [rip+txb_manifest_buf+32]
    cmp r12, [rip+txb_manifest_buf+24]
    ja .tri_calc_target
    mov r12, [rip+txb_cfg_start_block]
    jmp .tri_calc_target
.tri_update_cur_after_sync:
    mov r12, [rip+txtail_last_block]
    inc r12

.tri_calc_target:
    # Compute exclusive target block for this pass
    mov rax, [rip+eth_head_number]
    cmp qword ptr [rip+txb_cfg_follow], 1
    je .tri_apply_conf
    cmp qword ptr [rip+txb_cfg_has_end], 0
    je .tri_apply_conf
    cmp qword ptr [rip+txb_cfg_has_conf], 1
    je .tri_apply_conf
    # Explicit historical range [--start-block, --end-block) without --follow
    mov r13, [rip+txb_cfg_end_block]
    jmp .tri_scan_loop

.tri_apply_conf:
    mov rcx, [rip+txb_cfg_confirmations]
    cmp rax, rcx
    jb .tri_target_zero
    sub rax, rcx
    inc rax
    mov r13, rax
    cmp qword ptr [rip+txb_cfg_has_end], 1
    jne .tri_scan_loop
    cmp [rip+txb_cfg_end_block], r13
    cmovb r13, [rip+txb_cfg_end_block]
    jmp .tri_scan_loop
.tri_target_zero:
    xor r13d, r13d

.tri_scan_loop:
    cmp qword ptr [rip+txb_stop_flag], 0
    jne .tri_after_scan
    cmp r12, r13
    jae .tri_after_scan

    cmp qword ptr [rip+pool_enabled], 1
    jne .tri_fetch_direct_mode

    # Pool mode (`pool_enabled == 1`): pump non-blocking pool sockets & fetch across active peer pool!
    xor edi, edi
    xor esi, esi
    call txb_pump_pool
    mov edi, 15000
    call io_begin
    mov rdi, r12
    call pool_fetch_block_by_number
    cmp rax, 1
    jne .tri_fetch_fail
    jmp .tri_got_header

.tri_fetch_direct_mode:
    mov edi, 15000
    call io_begin
    cmp qword ptr [rip+chain_active], 1
    jne .tri_fetch_fail
    cmp qword ptr [rip+peer_fd], 0
    jl .tri_fetch_fail
    mov rdi, r12
    call block_range_select
    cmp rax, 1
    je .tri_got_header
    mov rsi, r13
    sub rsi, r12
    cmp rsi, 64
    jbe .tri_batch_sz
    mov esi, 64
.tri_batch_sz:
    cmp rsi, 1
    jbe .tri_single_hdr
    mov rdi, r12
    call block_range_begin
    test eax, eax
    js .tri_single_hdr
    mov rdi, r12
    call block_range_select
    cmp rax, 1
    je .tri_got_header
.tri_single_hdr:
    mov rdi, r12
    call block_by_number_remote
    cmp rax, 1
    jne .tri_fetch_fail

.tri_got_header:
    # Verify parentHash matches txtail_last_hash when tail is non-empty
    cmp qword ptr [rip+txtail_block_count], 0
    je .tri_fetch_body
    mov rdi, [rip+block_fields]
    lea rsi, [rip+txtail_last_hash]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jnz .tri_fetch_body
    # Parent hash mismatch mid-scan -> rewind to common ancestor!
    call block_range_release
    lea rdi, [r12-1]
    call txtail_sync_peer_ancestors
    mov rbx, rax
    call io_end
    test rbx, rbx
    js .tri_fetch_fail
    cmp qword ptr [rip+txtail_block_count], 0
    je .tri_reset_start_reorg
    mov r12, [rip+txtail_last_block]
    inc r12
    jmp .tri_scan_loop
.tri_reset_start_reorg:
    mov r12, [rip+txb_cfg_start_block]
    jmp .tri_scan_loop

.tri_fetch_body:
    cmp qword ptr [rip+block_body_valid], 1
    je .tri_body_verified
    call block_body
    test eax, eax
    js .tri_fetch_fail
.tri_body_verified:
    call io_end
    mov qword ptr [rip+txb_cur_retries], 0
    cmp qword ptr [rip+txb_blocks_indexed_run], 0
    jne .tri_append_now
    mov [rip+txb_run_first_block], r12
.tri_append_now:
    mov rbx, [rip+block_tx_count]
    mov rdi, r12
    lea rsi, [rip+block_hash]
    lea rdx, [rip+block_tx_hashes]
    mov rcx, rbx
    call txtail_append_block
    test rax, rax
    js .tri_err_disk
    add [rip+txb_txs_indexed_run], rbx
    inc r12
    inc qword ptr [rip+txb_blocks_indexed_run]
    test r12, 63
    jnz .tri_scan_loop
    call txtail_sync
    jmp .tri_scan_loop

.tri_fetch_fail:
    call io_end
    call block_range_release
    cmp qword ptr [rip+txb_stop_flag], 0
    jne .tri_finish_ok
    mov rax, [rip+txb_cur_retries]
    inc rax
    mov [rip+txb_cur_retries], rax
    cmp rax, 8
    ja .tri_retries_exhausted
    mov rdi, r12
    mov rsi, rax
    call txb_rotate_peer_at_block
    cmp qword ptr [rip+txb_stop_flag], 0
    jne .tri_finish_ok
    jmp .tri_scan_loop

.tri_retries_exhausted:
    cmp qword ptr [rip+txb_cfg_follow], 1
    jne .tri_err_block_exhausted
    mov qword ptr [rip+txb_cur_retries], 0
    jmp .tri_sleep_follow

.tri_outer_conn_fail:
    cmp qword ptr [rip+txb_cfg_follow], 1
    je .tri_sleep_follow
    jmp .tri_err_connect

.tri_after_scan:
    call block_range_release
    call txtail_sync
    cmp qword ptr [rip+txb_stop_flag], 0
    jne .tri_finish_ok
    cmp qword ptr [rip+txb_cfg_follow], 1
    jne .tri_finish_ok
    cmp qword ptr [rip+txb_cfg_has_end], 1
    jne .tri_sleep_follow
    cmp r12, [rip+txb_cfg_end_block]
    jae .tri_finish_ok

.tri_check_follow_retry:
    cmp qword ptr [rip+txb_cfg_follow], 1
    jne .tri_err_reval
    cmp qword ptr [rip+txb_stop_flag], 0
    jne .tri_finish_ok
.tri_sleep_follow:
    mov qword ptr [rsp+0], 0
    mov qword ptr [rsp+8], 250000000
    mov eax, 35
    lea rdi, [rsp+0]
    xor esi, esi
    syscall
    jmp .tri_follow_outer

.tri_finish_ok:
    call block_range_release
    call block_body_release
    call txtail_sync
    # Emit concise completion summary to stderr
    cmp qword ptr [rip+txb_blocks_indexed_run], 0
    je .tri_msg_uptodate
    lea rdi, [rip+msg_done_p1]
    call txb_stderr_cstr
    mov rdi, [rip+txb_run_first_block]
    call txb_stderr_u64
    lea rdi, [rip+msg_done_p2]
    call txb_stderr_cstr
    mov rdi, r12
    call txb_stderr_u64
    lea rdi, [rip+msg_done_p3]
    call txb_stderr_cstr
    mov rdi, [rip+txb_blocks_indexed_run]
    call txb_stderr_u64
    lea rdi, [rip+msg_done_p4]
    call txb_stderr_cstr
    mov rdi, [rip+txb_txs_indexed_run]
    call txb_stderr_u64
    lea rdi, [rip+msg_done_p5]
    call txb_stderr_cstr
    jmp .tri_maybe_compact
.tri_msg_uptodate:
    lea rdi, [rip+msg_uptodate_p1]
    call txb_stderr_cstr
    mov rdi, r12
    call txb_stderr_u64
    lea rdi, [rip+msg_uptodate_p2]
    call txb_stderr_cstr

.tri_maybe_compact:
    cmp qword ptr [rip+txb_cfg_compact], 1
    jne .tri_close_ok
    cmp qword ptr [rip+txb_stop_flag], 0
    jne .tri_close_ok
    call txb_run_compact
    test rax, rax
    js .tri_err_compact
.tri_close_ok:
    call txtail_close
    cmp qword ptr [rip+txb_owns_pool], 1
    jne .tri_chk_own_peer_ok
    call pool_shutdown
    mov qword ptr [rip+pool_enabled], 0
    mov qword ptr [rip+txb_owns_pool], 0
.tri_chk_own_peer_ok:
    cmp qword ptr [rip+txb_owns_peer], 1
    jne .tri_ok_ret
    mov rdi, [rip+peer_fd]
    call txfmt_close_fd
    mov qword ptr [rip+peer_fd], -1
    mov qword ptr [rip+chain_active], 0
    mov qword ptr [rip+txb_owns_peer], 0
.tri_ok_ret:
    xor eax, eax
    jmp .tri_ret

.tri_err_dir:
    lea rdi, [rip+msg_err_dir]
    call txb_stderr_cstr
    jmp .tri_close_bad
.tri_err_connect:
    lea rdi, [rip+msg_err_connect]
    call txb_stderr_cstr
    jmp .tri_close_bad
.tri_err_reval:
    lea rdi, [rip+msg_err_reval]
    call txb_stderr_cstr
    jmp .tri_close_bad
.tri_err_disk:
    lea rdi, [rip+msg_err_disk]
    call txb_stderr_cstr
    jmp .tri_close_bad
.tri_err_compact:
    lea rdi, [rip+msg_err_compact]
    call txb_stderr_cstr
    jmp .tri_close_bad
.tri_err_block_exhausted:
    lea rdi, [rip+msg_err_blk_p1]
    call txb_stderr_cstr
    mov rdi, r12
    call txb_stderr_u64
    lea rdi, [rip+msg_err_blk_p2]
    call txb_stderr_cstr

.tri_close_bad:
    call block_range_release
    call block_body_release
    call txtail_sync
    call txtail_close
    cmp qword ptr [rip+txb_owns_pool], 1
    jne .tri_chk_own_peer_bad
    call pool_shutdown
    mov qword ptr [rip+pool_enabled], 0
    mov qword ptr [rip+txb_owns_pool], 0
.tri_chk_own_peer_bad:
    cmp qword ptr [rip+txb_owns_peer], 1
    jne .tri_bad
    mov rdi, [rip+peer_fd]
    call txfmt_close_fd
    mov qword ptr [rip+peer_fd], -1
    mov qword ptr [rip+chain_active], 0
    mov qword ptr [rip+txb_owns_peer], 0
.tri_bad:
    mov rax, -1
.tri_ret:
    add rsp, 56
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# ============================================================================
# Atomic 256-Shard Sorted Compactor (`txb_run_compact`)
# ============================================================================

# txb_shellsort_records(rdi=records_ptr, rsi=count)
# In-place Knuth Shellsort on 12-byte records by (be64(rec[0..8]), le32(rec[8..12])).
txb_shellsort_records:
    cmp rsi, 2
    jb .tsr_done
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13, rsi
    mov r14d, 1
.tsr_gap_up:
    lea rax, [r14+r14*2+1]
    cmp rax, r13
    jae .tsr_gap_loop
    mov r14, rax
    jmp .tsr_gap_up

.tsr_gap_loop:
    test r14, r14
    jz .tsr_pop
    mov r15, r14
.tsr_outer:
    cmp r15, r13
    jae .tsr_next_gap
    imul rax, r15, 12
    mov r8, [r12+rax]
    mov r9d, dword ptr [r12+rax+8]
    mov r10, r8
    bswap r10
    mov rbx, r15
.tsr_inner:
    cmp rbx, r14
    jb .tsr_place
    mov rbp, rbx
    sub rbp, r14
    imul rcx, rbp, 12
    mov rax, [r12+rcx]
    mov edx, dword ptr [r12+rcx+8]
    mov r11, rax
    bswap r11
    cmp r11, r10
    jb .tsr_place
    ja .tsr_shift
    cmp edx, r9d
    jbe .tsr_place
.tsr_shift:
    imul rdi, rbx, 12
    mov [r12+rdi], rax
    mov dword ptr [r12+rdi+8], edx
    mov rbx, rbp
    jmp .tsr_inner
.tsr_place:
    imul rdi, rbx, 12
    mov [r12+rdi], r8
    mov dword ptr [r12+rdi+8], r9d
    inc r15
    jmp .tsr_outer

.tsr_next_gap:
    mov rax, r14
    xor edx, edx
    mov ecx, 3
    div rcx
    mov r14, rax
    jmp .tsr_gap_loop

.tsr_pop:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
.tsr_done:
    ret

txb_run_compact:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 104
    # Reload & validate manifest.bin
    mov rdi, [rip+txb_cfg_dir]
    lea rsi, [rip+txb_rel_manifest]
    lea rdx, [rip+txb_path_a]
    mov ecx, 4096
    call txfmt_join_path
    test rax, rax
    js .trc_bad
    lea rdi, [rip+txb_path_a]
    call txfmt_open_ro
    test rax, rax
    js .trc_bad
    mov ebx, eax
    mov edi, ebx
    lea rsi, [rip+txb_manifest_buf]
    mov edx, 64
    xor ecx, ecx
    call txfmt_pread_exact
    push rax
    mov edi, ebx
    call txfmt_close_fd
    pop rax
    test rax, rax
    js .trc_bad
    lea rdi, [rip+txb_manifest_buf]
    call txfmt_manifest_validate
    test rax, rax
    js .trc_bad

    mov eax, dword ptr [rip+txb_manifest_buf+20]
    mov [rsp+0], rax
    mov ecx, eax
    sub ecx, 8
    mov edx, 1
    shl edx, cl
    mov [rsp+8], rdx

    # Compute updated base_start_block [rsp+16] and base_end_block_excl [rsp+24]
    mov rax, [rip+txb_manifest_buf+24]
    mov rdx, [rip+txb_manifest_buf+32]
    mov rcx, [rip+txb_manifest_buf+40]
    cmp qword ptr [rip+txtail_block_count], 0
    je .trc_range_ready
    cmp rdx, rax
    jne .trc_range_extend
    test rcx, rcx
    jnz .trc_range_extend
    mov rax, [rip+txtail_first_block]
    mov rdx, [rip+txtail_last_block]
    inc rdx
    jmp .trc_range_ready
.trc_range_extend:
    cmp [rip+txtail_first_block], rax
    cmovb rax, [rip+txtail_first_block]
    mov r8, [rip+txtail_last_block]
    inc r8
    cmp r8, rdx
    cmova rdx, r8
.trc_range_ready:
    mov [rsp+16], rax
    mov [rsp+24], rdx
    mov qword ptr [rsp+32], 0
    mov qword ptr [rsp+40], 0
    mov qword ptr [rsp+48], 0

    # Zero tail shard count/offset tables
    lea rdi, [rip+txb_tail_counts]
    xor eax, eax
    mov ecx, 128
    rep stosq
    lea rdi, [rip+txb_tail_offs]
    mov ecx, 128
    rep stosq

    # Partition tail.log into 256 shard slices if txtail_record_count > 0
    mov r12, [rip+txtail_record_count]
    test r12, r12
    jz .trc_shards_begin
    call txtail_sync
    imul r13, r12, 12
    mov [rsp+48], r13
    # mmap tail.log read-only
    mov eax, 9
    xor edi, edi
    mov rsi, r13
    mov edx, 1
    mov r10d, 1
    mov r8, [rip+txtail_recs_fd]
    xor r9d, r9d
    syscall
    cmp rax, -4095
    jae .trc_bad
    mov r14, rax
    # Count records per shard
    xor ecx, ecx
    lea rdx, [rip+txb_tail_counts]
    mov rsi, r14
.trc_cnt_tail:
    cmp rcx, r12
    jae .trc_prefix_tail
    movzx eax, byte ptr [rsi]
    inc dword ptr [rdx+rax*4]
    add rsi, 12
    inc rcx
    jmp .trc_cnt_tail

.trc_prefix_tail:
    xor ecx, ecx
    xor eax, eax
    lea rdx, [rip+txb_tail_counts]
    lea r8, [rip+txb_tail_offs]
    lea r9, [rip+txb_tail_cur]
.trc_pfx_loop:
    cmp ecx, 256
    jae .trc_alloc_part
    mov dword ptr [r8+rcx*4], eax
    mov dword ptr [r9+rcx*4], eax
    add eax, dword ptr [rdx+rcx*4]
    inc ecx
    jmp .trc_pfx_loop

.trc_alloc_part:
    mov eax, 9
    xor edi, edi
    mov rsi, r13
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    syscall
    cmp rax, -4095
    jae .trc_unmap_tail_bad
    mov [rsp+40], rax
    mov r15, rax
    xor ecx, ecx
    mov rsi, r14
    lea r9, [rip+txb_tail_cur]
.trc_scatter_tail:
    cmp rcx, r12
    jae .trc_unmap_raw_tail
    movzx eax, byte ptr [rsi]
    mov edx, dword ptr [r9+rax*4]
    inc dword ptr [r9+rax*4]
    imul rdx, rdx, 12
    mov r8, [rsi]
    mov r10d, dword ptr [rsi+8]
    mov [r15+rdx], r8
    mov dword ptr [r15+rdx+8], r10d
    add rsi, 12
    inc rcx
    jmp .trc_scatter_tail

.trc_unmap_raw_tail:
    mov rdi, r14
    mov rsi, r13
    mov eax, 11
    syscall

.trc_shards_begin:
    xor ebp, ebp
.trc_shard_loop:
    cmp ebp, 256
    jae .trc_shards_done
    # [rsp+56] = old_map, [rsp+64] = old_map_size, [rsp+72] = n_old
    mov qword ptr [rsp+56], 0
    mov qword ptr [rsp+64], 0
    mov qword ptr [rsp+72], 0

    mov rdi, [rip+txb_cfg_dir]
    mov esi, ebp
    xor edx, edx
    lea rcx, [rip+txb_path_a]
    mov r8d, 4096
    call txfmt_shard_path
    test rax, rax
    js .trc_free_part_bad
    lea rdi, [rip+txb_path_a]
    call txfmt_open_ro
    cmp rax, -2
    je .trc_have_old
    test rax, rax
    js .trc_free_part_bad
    mov ebx, eax
    mov edi, ebx
    call txfmt_file_size
    cmp rax, 36
    jb .trc_close_old_bad
    mov [rsp+64], rax
    mov rsi, rax
    mov eax, 9
    xor edi, edi
    mov edx, 1
    mov r10d, 1
    mov r8d, ebx
    xor r9d, r9d
    syscall
    push rax
    mov edi, ebx
    call txfmt_close_fd
    pop r12
    cmp r12, -4095
    jae .trc_free_part_bad
    mov [rsp+56], r12
    mov rdi, r12
    mov rsi, [rsp+64]
    mov edx, ebp
    mov rcx, [rsp+8]
    mov r8d, 1
    call txfmt_shard_validate
    test rax, rax
    js .trc_unmap_old_bad
    mov [rsp+72], rax

.trc_have_old:
    lea rax, [rip+txb_tail_counts]
    mov eax, dword ptr [rax+rbp*4]
    mov [rsp+80], rax
    add rax, [rsp+72]
    mov r13, rax

    # Allocate output shard buffer: 32 + (bucket_count + 1)*4 + r13*12
    mov rax, [rsp+8]
    inc rax
    shl rax, 2
    add rax, 32
    mov [rsp+88], rax
    imul rcx, r13, 12
    add rax, rcx
    mov [rsp+96], rax
    mov rsi, rax
    mov eax, 9
    xor edi, edi
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    syscall
    cmp rax, -4095
    jae .trc_unmap_old_bad
    mov r14, rax

    # Zero header + bucket offsets in out_map
    mov rdi, r14
    mov rcx, [rsp+88]
    xor eax, eax
    rep stosb

    test r13, r13
    jz .trc_finalize_shard

    # Allocate temporary unsorted buffer (r13 * 12 bytes)
    imul rsi, r13, 12
    mov eax, 9
    xor edi, edi
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    syscall
    cmp rax, -4095
    jae .trc_unmap_out_old_bad
    mov r15, rax

    # Copy n_old records from old_map (if > 0) and unmap old_map
    mov rdi, r15
    mov rcx, [rsp+72]
    test rcx, rcx
    jz .trc_unmap_old_now
    imul rcx, rcx, 12
    mov rsi, [rsp+56]
    add rsi, [rsp+88]
    rep movsb
.trc_unmap_old_now:
    cmp qword ptr [rsp+56], 0
    je .trc_copy_tail_slice
    mov rbx, rdi
    mov rdi, [rsp+56]
    mov rsi, [rsp+64]
    mov eax, 11
    syscall
    mov rdi, rbx
    mov qword ptr [rsp+56], 0

.trc_copy_tail_slice:
    mov rcx, [rsp+80]
    test rcx, rcx
    jz .trc_bucket_distribute
    imul rcx, rcx, 12
    lea rax, [rip+txb_tail_offs]
    mov eax, dword ptr [rax+rbp*4]
    imul rax, rax, 12
    mov rsi, [rsp+40]
    add rsi, rax
    rep movsb

.trc_bucket_distribute:
    # 1. Count records per local_bucket into offsets[b + 1] at r14 + 32
    xor ebx, ebx
.trc_b_cnt:
    cmp rbx, r13
    jae .trc_b_pfx
    imul rax, rbx, 12
    mov rdi, [r15+rax]
    bswap rdi
    mov rsi, [rsp+0]
    call txfmt_local_bucket
    inc dword ptr [r14+36+rax*4]
    inc rbx
    jmp .trc_b_cnt

.trc_b_pfx:
    xor ecx, ecx
    mov r8, [rsp+8]
    lea rdx, [rip+txb_bucket_work]
.trc_b_pfx_loop:
    cmp rcx, r8
    jae .trc_b_scatter
    mov eax, dword ptr [r14+32+rcx*4]
    mov dword ptr [rdx+rcx*4], eax
    add dword ptr [r14+36+rcx*4], eax
    inc rcx
    jmp .trc_b_pfx_loop

.trc_b_scatter:
    xor ebx, ebx
    mov r12, r14
    add r12, [rsp+88]
.trc_b_scat_loop:
    cmp rbx, r13
    jae .trc_free_unsorted
    imul rax, rbx, 12
    mov r8, [r15+rax]
    mov r9d, dword ptr [r15+rax+8]
    mov rdi, r8
    bswap rdi
    mov rsi, [rsp+0]
    push r8
    push r9
    call txfmt_local_bucket
    pop r9
    pop r8
    lea rdx, [rip+txb_bucket_work]
    mov ecx, dword ptr [rdx+rax*4]
    inc dword ptr [rdx+rax*4]
    imul rcx, rcx, 12
    mov [r12+rcx], r8
    mov dword ptr [r12+rcx+8], r9d
    inc rbx
    jmp .trc_b_scat_loop

.trc_free_unsorted:
    mov rdi, r15
    imul rsi, r13, 12
    mov eax, 11
    syscall

    # 2. Shellsort each bucket independently
    xor ebx, ebx
.trc_sort_buckets:
    cmp rbx, [rsp+8]
    jae .trc_dedup_buckets
    mov eax, dword ptr [r14+32+rbx*4]
    mov ecx, dword ptr [r14+36+rbx*4]
    sub ecx, eax
    cmp ecx, 2
    jb .trc_sort_next
    imul rax, rax, 12
    lea rdi, [r12+rax]
    mov esi, ecx
    call txb_shellsort_records
.trc_sort_next:
    inc rbx
    jmp .trc_sort_buckets

.trc_dedup_buckets:
    # 3. Collapse identical 12-byte (fp64, block_u32) pairs and update offsets
    xor r15d, r15d
    xor ebx, ebx
.trc_dedup_b_loop:
    cmp rbx, [rsp+8]
    jae .trc_dedup_done
    mov ecx, dword ptr [r14+32+rbx*4]
    mov edx, dword ptr [r14+36+rbx*4]
    mov dword ptr [r14+32+rbx*4], r15d
    xor r8d, r8d
.trc_dedup_r_loop:
    cmp ecx, edx
    jae .trc_dedup_b_next
    imul rax, rcx, 12
    mov r9, [r12+rax]
    mov r10d, dword ptr [r12+rax+8]
    test r8d, r8d
    jz .trc_dedup_keep
    lea r11, [r15-1]
    imul r11, r11, 12
    cmp [r12+r11], r9
    jne .trc_dedup_keep
    cmp dword ptr [r12+r11+8], r10d
    je .trc_dedup_skip
.trc_dedup_keep:
    imul r11, r15, 12
    mov [r12+r11], r9
    mov dword ptr [r12+r11+8], r10d
    inc r15
    mov r8d, 1
.trc_dedup_skip:
    inc ecx
    jmp .trc_dedup_r_loop
.trc_dedup_b_next:
    inc rbx
    jmp .trc_dedup_b_loop

.trc_dedup_done:
    mov rax, [rsp+8]
    mov dword ptr [r14+32+rax*4], r15d
    mov r13, r15

.trc_finalize_shard:
    # Unmap old_map if n_merged was 0 and old_map was still mapped
    cmp qword ptr [rsp+56], 0
    je .trc_pack_hdr
    mov rdi, [rsp+56]
    mov rsi, [rsp+64]
    mov eax, 11
    syscall
    mov qword ptr [rsp+56], 0

.trc_pack_hdr:
    mov rax, [rip+txfmt_shard_magic]
    mov [r14+0], rax
    mov dword ptr [r14+8], ebp
    mov rax, [rsp+8]
    mov dword ptr [r14+12], eax
    mov dword ptr [r14+16], r13d
    mov dword ptr [r14+28], 0
    imul r15, r13, 12
    add r15, [rsp+88]
    lea rdi, [r14+32]
    lea rsi, [r15-32]
    xor edx, edx
    call crc32_ieee
    mov dword ptr [r14+20], eax
    mov rdi, r14
    mov esi, 24
    xor edx, edx
    call crc32_ieee
    mov dword ptr [r14+24], eax

    # Write shard_XX.idx.tmp -> fsync -> rename to shard_XX.idx
    mov rdi, [rip+txb_cfg_dir]
    mov esi, ebp
    xor edx, edx
    lea rcx, [rip+txb_path_a]
    mov r8d, 4096
    call txfmt_shard_path
    test rax, rax
    js .trc_unmap_out_bad
    mov rdi, [rip+txb_cfg_dir]
    mov esi, ebp
    mov edx, 1
    lea rcx, [rip+txb_path_b]
    mov r8d, 4096
    call txfmt_shard_path
    test rax, rax
    js .trc_unmap_out_bad
    lea rdi, [rip+txb_path_b]
    lea rsi, [rip+txb_path_a]
    mov rdx, r14
    mov rcx, r15
    call txfmt_atomic_write
    mov rbx, rax
    mov rdi, r14
    mov rsi, [rsp+96]
    mov eax, 11
    syscall
    test rbx, rbx
    js .trc_free_part_bad

    add [rsp+32], r13
    inc ebp
    jmp .trc_shard_loop

.trc_shards_done:
    cmp qword ptr [rsp+40], 0
    je .trc_sync_shards_dir
    mov rdi, [rsp+40]
    mov rsi, [rsp+48]
    mov eax, 11
    syscall
    mov qword ptr [rsp+40], 0

.trc_sync_shards_dir:
    mov rdi, [rip+txb_cfg_dir]
    lea rsi, [rip+txb_rel_shards]
    lea rdx, [rip+txb_path_a]
    mov ecx, 4096
    call txfmt_join_path
    test rax, rax
    js .trc_bad
    lea rdi, [rip+txb_path_a]
    call txfmt_fsync_dir

    # Atomically update manifest.bin
    lea rdi, [rip+txb_manifest_buf]
    mov rsi, [rsp+0]
    mov rdx, [rsp+16]
    mov rcx, [rsp+24]
    mov r8, [rsp+32]
    mov r9d, dword ptr [rip+txb_manifest_buf+48]
    call txfmt_manifest_encode

    mov rdi, [rip+txb_cfg_dir]
    lea rsi, [rip+txb_rel_manifest]
    lea rdx, [rip+txb_path_a]
    mov ecx, 4096
    call txfmt_join_path
    test rax, rax
    js .trc_bad
    mov rdi, [rip+txb_cfg_dir]
    lea rsi, [rip+txb_rel_manifest_tmp]
    lea rdx, [rip+txb_path_b]
    mov ecx, 4096
    call txfmt_join_path
    test rax, rax
    js .trc_bad
    lea rdi, [rip+txb_path_b]
    lea rsi, [rip+txb_path_a]
    lea rdx, [rip+txb_manifest_buf]
    mov ecx, 64
    call txfmt_atomic_write
    test rax, rax
    js .trc_bad

    # Truncate tail_blocks.log and tail.log now that shards + manifest are durable
    call txtail_reset_empty
    test rax, rax
    js .trc_bad
    mov rdi, [rip+txb_cfg_dir]
    call txfmt_fsync_dir
    lea rdi, [rip+msg_cmp_p1]
    call txb_stderr_cstr
    mov rdi, [rsp+32]
    call txb_stderr_u64
    lea rdi, [rip+msg_cmp_p2]
    call txb_stderr_cstr
    xor eax, eax
    jmp .trc_ret

.trc_unmap_out_old_bad:
    mov rdi, r14
    mov rsi, [rsp+96]
    mov eax, 11
    syscall
    jmp .trc_unmap_old_bad
.trc_unmap_out_bad:
    mov rdi, r14
    mov rsi, [rsp+96]
    mov eax, 11
    syscall
    jmp .trc_free_part_bad
.trc_close_old_bad:
    mov edi, ebx
    call txfmt_close_fd
    jmp .trc_free_part_bad
.trc_unmap_old_bad:
    cmp qword ptr [rsp+56], 0
    je .trc_free_part_bad
    mov rdi, [rsp+56]
    mov rsi, [rsp+64]
    mov eax, 11
    syscall
.trc_free_part_bad:
    cmp qword ptr [rsp+40], 0
    je .trc_bad
    mov rdi, [rsp+40]
    mov rsi, [rsp+48]
    mov eax, 11
    syscall
    jmp .trc_bad
.trc_unmap_tail_bad:
    mov rdi, r14
    mov rsi, r13
    mov eax, 11
    syscall
.trc_bad:
    mov rax, -1
.trc_ret:
    add rsp, 104
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# ============================================================================
# Read-Only Deep CRC32 + Continuity + Sort Auditor (`txb_run_audit`)
# ============================================================================
txb_audit_fail:
    push r12
    mov r12, rdi
    mov edi, 1
    lea rsi, [rip+aud_fail_p1]
    call txb_write_cstr
    mov edi, 1
    mov rsi, r12
    call txb_write_cstr
    mov edi, 1
    lea rsi, [rip+aud_fail_p2]
    call txb_write_cstr
    mov eax, 1
    pop r12
    ret

txb_run_audit:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 120
    # 1. Validate manifest.bin
    mov rdi, [rip+txb_cfg_dir]
    lea rsi, [rip+txb_rel_manifest]
    lea rdx, [rip+txb_path_a]
    mov ecx, 4096
    call txfmt_join_path
    test rax, rax
    js .aud_err_manifest
    lea rdi, [rip+txb_path_a]
    call txfmt_open_ro
    test rax, rax
    js .aud_err_manifest
    mov ebx, eax
    mov edi, ebx
    call txfmt_file_size
    cmp rax, 64
    jne .aud_close_manifest_err
    mov edi, ebx
    lea rsi, [rip+txb_manifest_buf]
    mov edx, 64
    xor ecx, ecx
    call txfmt_pread_exact
    push rax
    mov edi, ebx
    call txfmt_close_fd
    pop rax
    test rax, rax
    js .aud_err_manifest
    lea rdi, [rip+txb_manifest_buf]
    call txfmt_manifest_validate
    test rax, rax
    js .aud_err_manifest

    mov eax, dword ptr [rip+txb_manifest_buf+20]
    mov [rsp+0], rax
    mov ecx, eax
    sub ecx, 8
    mov edx, 1
    shl edx, cl
    mov [rsp+8], rdx
    mov qword ptr [rsp+16], 0
    mov qword ptr [rsp+24], 0

    # 2. Deep-audit every present shard_00.idx .. shard_ff.idx
    xor ebp, ebp
.aud_shard_loop:
    cmp ebp, 256
    jae .aud_shards_done
    mov rdi, [rip+txb_cfg_dir]
    mov esi, ebp
    xor edx, edx
    lea rcx, [rip+txb_path_a]
    mov r8d, 4096
    call txfmt_shard_path
    test rax, rax
    js .aud_err_shard
    lea rdi, [rip+txb_path_a]
    call txfmt_open_ro
    cmp rax, -2
    je .aud_shard_next
    test rax, rax
    js .aud_err_shard
    mov ebx, eax
    mov edi, ebx
    call txfmt_file_size
    cmp rax, 36
    jb .aud_close_shard_err
    mov r13, rax
    mov eax, 9
    xor edi, edi
    mov rsi, r13
    mov edx, 1
    mov r10d, 1
    mov r8d, ebx
    xor r9d, r9d
    syscall
    push rax
    mov edi, ebx
    call txfmt_close_fd
    pop r12
    cmp r12, -4095
    jae .aud_err_shard
    mov rdi, r12
    mov rsi, r13
    mov edx, ebp
    mov rcx, [rsp+8]
    mov r8d, 1
    call txfmt_shard_validate
    test rax, rax
    js .aud_unmap_shard_err
    mov r14, rax
    inc qword ptr [rsp+16]
    add [rsp+24], r14
    test r14, r14
    jz .aud_unmap_shard_ok

    # Verify bucket placement & global non-decreasing (fp64, block_u32) sort order
    mov rax, [rsp+8]
    inc rax
    shl rax, 2
    lea r15, [r12+32+rax]
    mov qword ptr [rsp+32], 0
    mov qword ptr [rsp+40], 0
    mov qword ptr [rsp+48], 0
    xor ebx, ebx
.aud_b_loop:
    cmp rbx, [rsp+8]
    jae .aud_unmap_shard_ok
    mov ecx, dword ptr [r12+32+rbx*4]
    mov edx, dword ptr [r12+36+rbx*4]
.aud_r_loop:
    cmp ecx, edx
    jae .aud_b_next
    imul rax, rcx, 12
    movzx r8d, byte ptr [r15+rax]
    cmp r8d, ebp
    jne .aud_unmap_sort_err
    mov r8, [r15+rax]
    bswap r8
    mov r9d, dword ptr [r15+rax+8]
    push rcx
    push rdx
    push r8
    push r9
    mov rdi, r8
    mov rsi, [rsp+32+0]
    call txfmt_local_bucket
    pop r9
    pop r8
    pop rdx
    pop rcx
    cmp rax, rbx
    jne .aud_unmap_sort_err
    cmp qword ptr [rsp+32], 0
    je .aud_set_prev
    cmp r8, [rsp+40]
    jb .aud_unmap_sort_err
    ja .aud_set_prev
    cmp r9, [rsp+48]
    jb .aud_unmap_sort_err
.aud_set_prev:
    mov qword ptr [rsp+32], 1
    mov [rsp+40], r8
    mov [rsp+48], r9
    inc ecx
    jmp .aud_r_loop
.aud_b_next:
    inc rbx
    jmp .aud_b_loop

.aud_unmap_shard_ok:
    mov rdi, r12
    mov rsi, r13
    mov eax, 11
    syscall
.aud_shard_next:
    inc ebp
    jmp .aud_shard_loop

.aud_shards_done:
    mov rax, [rsp+24]
    cmp rax, [rip+txb_manifest_buf+40]
    jne .aud_err_count

    # 3. Deep-audit tail_blocks.log and tail.log (read-only)
    mov qword ptr [rsp+32], 0
    mov qword ptr [rsp+40], 0
    mov rdi, [rip+txb_cfg_dir]
    lea rsi, [rip+txb_rel_tail_blocks]
    lea rdx, [rip+txb_path_a]
    mov ecx, 4096
    call txfmt_join_path
    test rax, rax
    js .aud_err_tail
    mov rdi, [rip+txb_cfg_dir]
    lea rsi, [rip+txb_rel_tail_recs]
    lea rdx, [rip+txb_path_b]
    mov ecx, 4096
    call txfmt_join_path
    test rax, rax
    js .aud_err_tail

    lea rdi, [rip+txb_path_a]
    call txfmt_open_ro
    cmp rax, -2
    je .aud_check_orphan_recs
    test rax, rax
    js .aud_err_tail
    mov r12d, eax
    mov edi, r12d
    call txfmt_file_size
    test rax, rax
    js .aud_close_b_tail_err
    mov r14, rax
    xor edx, edx
    mov ecx, 48
    div rcx
    test rdx, rdx
    jnz .aud_close_b_torn_err
    mov [rsp+32], rax

    mov r13d, -1
    xor r15d, r15d
    lea rdi, [rip+txb_path_b]
    call txfmt_open_ro
    cmp rax, -2
    je .aud_tail_scan_init
    test rax, rax
    js .aud_close_b_tail_err
    mov r13d, eax
    mov edi, r13d
    call txfmt_file_size
    test rax, rax
    js .aud_close_br_tail_err
    mov r15, rax

.aud_tail_scan_init:
    xor ebx, ebx
    xor ebp, ebp
    mov qword ptr [rsp+48], 0
.aud_tail_loop:
    cmp rbx, [rsp+32]
    jae .aud_tail_done
    imul rcx, rbx, 48
    mov edi, r12d
    lea rsi, [rsp+56]
    mov edx, 48
    call txfmt_pread_exact
    test rax, rax
    js .aud_close_br_tail_err
    mov rax, [rsp+56]
    test rbx, rbx
    jnz .aud_tail_cont
    # First tail block: if base has blocks, verify exact continuity with base_end_block_excl
    mov rcx, [rip+txb_manifest_buf+32]
    cmp rcx, [rip+txb_manifest_buf+24]
    jbe .aud_tail_cont_set
    cmp rax, rcx
    jne .aud_close_br_cont_err
    jmp .aud_tail_cont_set
.aud_tail_cont:
    mov rcx, [rsp+48]
    inc rcx
    cmp rax, rcx
    jne .aud_close_br_cont_err
.aud_tail_cont_set:
    mov [rsp+48], rax
    mov ecx, dword ptr [rsp+96]
    imul rax, rcx, 12
    lea rdx, [rbp+rax]
    cmp rdx, r15
    ja .aud_close_br_torn_err
    push rcx
    lea rdi, [rsp+64]
    mov esi, 44
    xor edx, edx
    call crc32_ieee
    pop rcx
    mov dword ptr [rsp+104], eax
    # Stream tx_count records verifying block_u32 and CRC32
    xor edx, edx
.aud_trec_chunk:
    cmp edx, ecx
    jae .aud_trec_crc_cmp
    mov eax, ecx
    sub eax, edx
    cmp eax, 2048
    jbe .aud_trec_n
    mov eax, 2048
.aud_trec_n:
    push rcx
    push rdx
    push rax
    imul r8, rdx, 12
    lea rcx, [rbp+r8]
    imul edx, eax, 12
    mov edi, r13d
    lea rsi, [rip+txb_audit_rec_buf]
    call txfmt_pread_exact
    mov r10, rax
    pop r8
    pop rdx
    pop rcx
    test r10, r10
    js .aud_close_br_tail_err
    xor r9d, r9d
    lea rsi, [rip+txb_audit_rec_buf]
    mov r10d, dword ptr [rsp+56]
.aud_trec_chk_blk:
    cmp r9d, r8d
    jae .aud_trec_upd_crc
    cmp dword ptr [rsi+8], r10d
    jne .aud_close_br_tail_err
    add rsi, 12
    inc r9d
    jmp .aud_trec_chk_blk
.aud_trec_upd_crc:
    push rcx
    push rdx
    push r8
    lea rdi, [rip+txb_audit_rec_buf]
    imul rsi, r8, 12
    mov edx, dword ptr [rsp+104+24]
    call crc32_ieee
    pop r8
    pop rdx
    pop rcx
    mov dword ptr [rsp+104], eax
    add edx, r8d
    jmp .aud_trec_chunk

.aud_trec_crc_cmp:
    mov eax, dword ptr [rsp+104]
    cmp eax, dword ptr [rsp+100]
    jne .aud_close_br_crc_err
    add [rsp+40], rcx
    imul rax, rcx, 12
    add rbp, rax
    inc rbx
    jmp .aud_tail_loop

.aud_tail_done:
    cmp rbp, r15
    jne .aud_close_br_torn_err
    mov edi, r12d
    call txfmt_close_fd
    mov edi, r13d
    call txfmt_close_fd
    jmp .aud_emit_ok

.aud_check_orphan_recs:
    lea rdi, [rip+txb_path_b]
    call txfmt_open_ro
    cmp rax, -2
    je .aud_emit_ok
    test rax, rax
    js .aud_err_tail
    mov ebx, eax
    mov edi, ebx
    call txfmt_file_size
    push rax
    mov edi, ebx
    call txfmt_close_fd
    pop rax
    test rax, rax
    jnz .aud_err_torn

.aud_emit_ok:
    # Format clean JSON report into txb_path_a and write to stdout
    lea rdi, [rip+txb_path_a]
    lea rsi, [rip+aud_ok_p1]
    mov ecx, OFFSET FLAT:aud_ok_p1_len
    rep movsb
    mov rbx, rdi
    mov rdi, [rsp+0]
    mov rsi, rbx
    call u64_decimal
    lea rdi, [rbx+rax]
    lea rsi, [rip+aud_ok_p2]
    mov ecx, OFFSET FLAT:aud_ok_p2_len
    rep movsb
    mov rbx, rdi
    mov rdi, [rsp+16]
    mov rsi, rbx
    call u64_decimal
    lea rdi, [rbx+rax]
    lea rsi, [rip+aud_ok_p3]
    mov ecx, OFFSET FLAT:aud_ok_p3_len
    rep movsb
    mov rbx, rdi
    mov rdi, [rip+txb_manifest_buf+24]
    mov rsi, rbx
    call u64_decimal
    lea rdi, [rbx+rax]
    lea rsi, [rip+aud_ok_p4]
    mov ecx, OFFSET FLAT:aud_ok_p4_len
    rep movsb
    mov rbx, rdi
    mov rdi, [rip+txb_manifest_buf+32]
    mov rsi, rbx
    call u64_decimal
    lea rdi, [rbx+rax]
    lea rsi, [rip+aud_ok_p5]
    mov ecx, OFFSET FLAT:aud_ok_p5_len
    rep movsb
    mov rbx, rdi
    mov rdi, [rsp+24]
    mov rsi, rbx
    call u64_decimal
    lea rdi, [rbx+rax]
    lea rsi, [rip+aud_ok_p6]
    mov ecx, OFFSET FLAT:aud_ok_p6_len
    rep movsb
    mov rbx, rdi
    mov rdi, [rsp+32]
    mov rsi, rbx
    call u64_decimal
    lea rdi, [rbx+rax]
    lea rsi, [rip+aud_ok_p7]
    mov ecx, OFFSET FLAT:aud_ok_p7_len
    rep movsb
    mov rbx, rdi
    mov rdi, [rsp+40]
    mov rsi, rbx
    call u64_decimal
    lea rdi, [rbx+rax]
    lea rsi, [rip+aud_ok_p8]
    mov ecx, OFFSET FLAT:aud_ok_p8_len
    rep movsb
    mov rbx, rdi
    mov rdi, [rsp+24]
    add rdi, [rsp+40]
    mov rsi, rbx
    call u64_decimal
    lea rdi, [rbx+rax]
    mov word ptr [rdi], 0x0a7d
    mov byte ptr [rdi+2], 0
    mov edi, 1
    lea rsi, [rip+txb_path_a]
    call txb_write_cstr
    xor eax, eax
    jmp .aud_ret

.aud_close_manifest_err:
    mov edi, ebx
    call txfmt_close_fd
.aud_err_manifest:
    lea rdi, [rip+aud_msg_manifest]
    call txb_audit_fail
    jmp .aud_ret
.aud_close_shard_err:
    mov edi, ebx
    call txfmt_close_fd
    jmp .aud_err_shard
.aud_unmap_shard_err:
    mov rdi, r12
    mov rsi, r13
    mov eax, 11
    syscall
.aud_err_shard:
    lea rdi, [rip+aud_msg_shard]
    call txb_audit_fail
    jmp .aud_ret
.aud_unmap_sort_err:
    mov rdi, r12
    mov rsi, r13
    mov eax, 11
    syscall
    lea rdi, [rip+aud_msg_sort]
    call txb_audit_fail
    jmp .aud_ret
.aud_err_count:
    lea rdi, [rip+aud_msg_count]
    call txb_audit_fail
    jmp .aud_ret
.aud_close_br_crc_err:
    mov edi, r12d
    call txfmt_close_fd
    mov edi, r13d
    call txfmt_close_fd
    lea rdi, [rip+aud_msg_tail_crc]
    call txb_audit_fail
    jmp .aud_ret
.aud_close_br_cont_err:
    mov edi, r12d
    call txfmt_close_fd
    mov edi, r13d
    call txfmt_close_fd
    lea rdi, [rip+aud_msg_cont]
    call txb_audit_fail
    jmp .aud_ret
.aud_close_br_torn_err:
    mov edi, r13d
    call txfmt_close_fd
.aud_close_b_torn_err:
    mov edi, r12d
    call txfmt_close_fd
.aud_err_torn:
    lea rdi, [rip+aud_msg_torn]
    call txb_audit_fail
    jmp .aud_ret
.aud_close_br_tail_err:
    mov edi, r13d
    call txfmt_close_fd
.aud_close_b_tail_err:
    mov edi, r12d
    call txfmt_close_fd
.aud_err_tail:
    lea rdi, [rip+aud_msg_tail]
    call txb_audit_fail
.aud_ret:
    add rsp, 120
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

.section .rodata
.balign 8
.weak fp_mainnet_bootnode_count, fp_mainnet_bootnodes
fp_mainnet_bootnode_count: .quad 0
fp_mainnet_bootnodes:      .quad 0
txb_word_index:       .asciz "index"
txb_opt_help:         .asciz "--help"
txb_opt_h:            .asciz "-h"
txb_opt_follow:       .asciz "--follow"
txb_opt_compact:      .asciz "--compact"
txb_opt_audit:        .asciz "--audit"
txb_opt_datadir:      .asciz "--data-dir"
txb_opt_datadir_eq:   .asciz "--data-dir="
txb_opt_txindex:      .asciz "--tx-index"
txb_opt_start:        .asciz "--start-block"
txb_opt_start_eq:     .asciz "--start-block="
txb_opt_end:          .asciz "--end-block"
txb_opt_end_eq:       .asciz "--end-block="
txb_opt_conf:         .asciz "--confirmations"
txb_opt_conf_eq:      .asciz "--confirmations="
txb_opt_bbits:        .asciz "--bucket-bits"
txb_opt_bbits_eq:     .asciz "--bucket-bits="
txb_opt_peer:         .asciz "--peer"
txb_opt_peers:        .asciz "--peers"
txb_opt_peer_eq:      .asciz "--peer="

txb_rel_shards:       .asciz "shards"
txb_rel_manifest:     .asciz "manifest.bin"
txb_rel_manifest_tmp: .asciz "manifest.bin.tmp"
txb_rel_tail_blocks:  .asciz "tail_blocks.log"
txb_rel_tail_recs:    .asciz "tail.log"

txb_help_text:
    .ascii "Usage: free-polygon index --data-dir DIR [options]\n"
    .ascii "Options:\n"
    .ascii "  --data-dir DIR          Index directory path (required)\n"
    .ascii "  --start-block N         Start block number (default: resume or 0)\n"
    .ascii "  --end-block M           Exclusive end block number\n"
    .ascii "  --follow                Continuously index confirmed head blocks\n"
    .ascii "  --confirmations N       Confirmation depth (default: 128)\n"
    .ascii "  --bucket-bits B         Bucket bits 8..22 on creation (default: 16)\n"
    .ascii "  --peer IP:PORT:NODEID   Explicit ETH/68-69 peer (repeatable)\n"
    .ascii "  --compact               Atomically compact tail into 256 sorted shards\n"
    .ascii "  --audit                 Read-only deep CRC32 and continuity verification\n"
    .byte 0

aud_fail_p1: .asciz "{\"ok\":false,\"error\":\""
aud_fail_p2: .asciz "\"}\n"
aud_msg_manifest: .asciz "invalid_manifest"
aud_msg_shard:    .asciz "invalid_or_corrupt_shard"
aud_msg_sort:     .asciz "unsorted_or_misplaced_shard_record"
aud_msg_count:    .asciz "manifest_record_count_mismatch"
aud_msg_tail_crc: .asciz "tail_crc32_mismatch"
aud_msg_cont:     .asciz "block_continuity_mismatch"
aud_msg_torn:     .asciz "torn_trailing_tail_bytes"
aud_msg_tail:     .asciz "invalid_tail_log"

aud_ok_p1: .ascii "{\"ok\":true,\"version\":1,\"chain_id\":137,\"bucket_bits\":"
.equ aud_ok_p1_len, . - aud_ok_p1
aud_ok_p2: .ascii ",\"shards_verified\":"
.equ aud_ok_p2_len, . - aud_ok_p2
aud_ok_p3: .ascii ",\"base_start_block\":"
.equ aud_ok_p3_len, . - aud_ok_p3
aud_ok_p4: .ascii ",\"base_end_block_excl\":"
.equ aud_ok_p4_len, . - aud_ok_p4
aud_ok_p5: .ascii ",\"base_records\":"
.equ aud_ok_p5_len, . - aud_ok_p5
aud_ok_p6: .ascii ",\"tail_blocks\":"
.equ aud_ok_p6_len, . - aud_ok_p6
aud_ok_p7: .ascii ",\"tail_records\":"
.equ aud_ok_p7_len, . - aud_ok_p7
aud_ok_p8: .ascii ",\"total_records\":"
.equ aud_ok_p8_len, . - aud_ok_p8

msg_wait_peers:  .asciz "index: waiting for Polygon P2P peers...\n"
msg_rot_p1:      .asciz "index: peer failed at block "
msg_rot_p2:      .asciz ", rotating (retry "
msg_rot_p3:      .asciz "/8)...\n"
msg_done_p1:     .asciz "index: indexed blocks ["
msg_done_p2:     .asciz ", "
msg_done_p3:     .asciz ") ("
msg_done_p4:     .asciz " blocks, "
msg_done_p5:     .asciz " txs)\n"
msg_uptodate_p1: .asciz "index: up to date at block "
msg_uptodate_p2: .asciz " (0 new blocks)\n"
msg_cmp_p1:      .asciz "index: compacted 256 shards ("
msg_cmp_p2:      .asciz " total records)\n"

msg_err_args:    .asciz "index: error: invalid or missing CLI arguments\n"
msg_err_dir:     .asciz "index: error: failed to initialize or validate index directory\n"
msg_err_connect: .asciz "index: error: unable to connect to any Polygon P2P peer\n"
msg_err_reval:   .asciz "index: error: failed to revalidate tail against peer chain\n"
msg_err_disk:    .asciz "index: error: failed writing to tail log\n"
msg_err_compact: .asciz "index: error: shard compaction failed\n"
msg_err_blk_p1:  .asciz "index: error: failed to fetch verified block "
msg_err_blk_p2:  .asciz " after 8 peer retries\n"

.section .data
.balign 8
pool_enabled: .quad 0
discv4_fd:    .quad -1

.section .bss
.balign 16
txb_cfg_dir:            .quad 0
txb_cfg_has_start:      .quad 0
txb_cfg_start_block:    .quad 0
txb_cfg_has_end:        .quad 0
txb_cfg_end_block:      .quad 0
txb_cfg_follow:         .quad 0
txb_cfg_has_conf:       .quad 0
txb_cfg_confirmations:  .quad 0
txb_cfg_bucket_bits:    .quad 0
txb_cfg_compact:        .quad 0
txb_cfg_audit:          .quad 0
txb_peer_count:         .quad 0
txb_peers_configured:   .quad 0
txb_stop_flag:          .quad 0
txb_owns_peer:          .quad 0
txb_owns_pool:          .quad 0
txb_cur_retries:        .quad 0
txb_run_first_block:    .quad 0
txb_blocks_indexed_run: .quad 0
txb_txs_indexed_run:    .quad 0
txb_pollfds:            .skip 65 * 8

txb_manifest_buf:       .skip 64
txb_peer_triples:       .skip 16 * 24
txb_peer_bufs:          .skip 16 * 256
txb_tail_counts:        .skip 256 * 4
txb_tail_offs:          .skip 256 * 4
txb_tail_cur:           .skip 256 * 4
txb_bucket_work:        .skip 16385 * 4
txb_audit_rec_buf:      .skip 2048 * 12
txb_path_a:             .skip 4096
txb_path_b:             .skip 4096

.section .note.GNU-stack,"",@progbits
