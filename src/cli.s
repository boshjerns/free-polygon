.intel_syntax noprefix
# Operator CLI parser & strong runtime configuration globals (INTERNAL_ABI.md).
# Supports both modern flag syntax:
#   free-polygon serve [--mode all|rpc|mempool] [--listen HOST:PORT] ...
#   free-polygon index [args...]
#   free-polygon version | help | --help | -h
# AND 100% backward-compatible positional syntax:
#   free-polygon serve PORT [IP PORT NODEID ... (max 16)]
#   free-polygon probe|head IP PORT NODEID
#   free-polygon hash HEX

.section .data
.global fp_cfg_mode, fp_cfg_listen_ip, fp_cfg_listen_port
.global fp_cfg_mempool_ip, fp_cfg_mempool_port
.global fp_cfg_max_peers, fp_cfg_max_peers_per_ip
.global fp_cfg_no_discovery, fp_cfg_mempool_cap
.global fp_cfg_tx_index_dir, fp_cfg_tx_index_tail
.global fp_cfg_rules_path, fp_cfg_log_level, fp_cfg_cors
.global fp_cfg_legacy, fp_cfg_max_peers_per_ip_explicit, fp_cfg_mempool_listen_enabled

.balign 8
fp_cfg_mode:                     .quad 0
fp_cfg_listen_ip:                .long 0x0100007f
fp_cfg_listen_port:              .word 8545
.balign 4
fp_cfg_mempool_ip:               .long 0x0100007f
fp_cfg_mempool_port:             .word 0
.balign 8
fp_cfg_max_peers:                .quad 24
fp_cfg_max_peers_per_ip:         .quad 2
fp_cfg_no_discovery:             .quad 0
fp_cfg_mempool_cap:              .quad 8192
fp_cfg_tx_index_dir:             .quad 0
fp_cfg_tx_index_tail:            .quad 0
fp_cfg_rules_path:               .quad 0
fp_cfg_log_level:                .quad 1
fp_cfg_cors:                     .quad 1
fp_cfg_legacy:                   .quad 0
fp_cfg_max_peers_per_ip_explicit:.quad 0
fp_cfg_mempool_listen_enabled:   .quad 0

.section .bss
.balign 16
cli_hash_buf:    .skip 8192
cli_hash_digest: .skip 32
cli_hash_hex:    .skip 66
cli_pub_tmp:     .skip 64
cli_pub_chk:     .skip 64
cli_idx_argv:    .skip 128 * 8
cli_idx_pfds:    .skip 66 * 8

.section .text
.global cli_dispatch, cli_parse_host_port, cli_parse_peer_spec

# cli_dispatch(rdi = initial_rsp_ptr) ->
#   returns 0 when caller (_start) should proceed to run `serve`;
#   otherwise executes the requested subcommand (help/version/hash/probe/head/index)
#   or prints usage to stderr and exits directly via sys_exit (60).
cli_dispatch:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 24
    mov r12, rdi
    mov r13, [r12]
    lea r14, [r12+8]

    cmp r13, 2
    jb .cli_bad_usage

    mov r15, [r14+8]

    # help / --help / -h
    mov rdi, r15
    lea rsi, [rip+cmd_help]
    call c_streq
    test eax, eax
    jnz .cli_print_help
    mov rdi, r15
    lea rsi, [rip+cmd_help_long]
    call c_streq
    test eax, eax
    jnz .cli_print_help
    mov rdi, r15
    lea rsi, [rip+cmd_help_short]
    call c_streq
    test eax, eax
    jnz .cli_print_help

    # version / --version / -v
    mov rdi, r15
    lea rsi, [rip+cmd_version]
    call c_streq
    test eax, eax
    jnz .cli_print_version
    mov rdi, r15
    lea rsi, [rip+cmd_version_long]
    call c_streq
    test eax, eax
    jnz .cli_print_version
    mov rdi, r15
    lea rsi, [rip+cmd_version_short]
    call c_streq
    test eax, eax
    jnz .cli_print_version

    # index -> filter --no-discovery, optionally bootstrap discv4 pool, then txindex_cli_main(argc, argv)
    mov rdi, r15
    lea rsi, [rip+cmd_index]
    call c_streq
    test eax, eax
    jz .cli_not_index

    xor ebx, ebx
    xor ebp, ebp
    xor r12d, r12d
    lea r15, [rip+cli_idx_argv]
.cli_idx_copy:
    cmp rbx, r13
    jae .cli_idx_copied
    cmp ebp, 127
    jae .cli_idx_copied
    mov rdi, [r14+rbx*8]
    push rdi
    lea rsi, [rip+flg_no_discovery]
    call c_streq
    pop rdi
    test eax, eax
    jz .cli_idx_chk_offline
    mov qword ptr [rip+fp_cfg_no_discovery], 1
    mov r12d, 1
    inc rbx
    jmp .cli_idx_copy
.cli_idx_chk_offline:
    push rdi
    lea rsi, [rip+flg_peer]
    call c_streq
    test eax, eax
    jnz .cli_idx_mark_offline
    mov rdi, [rsp]
    lea rsi, [rip+flg_peers_alias]
    call c_streq
    test eax, eax
    jnz .cli_idx_mark_offline
    mov rdi, [rsp]
    lea rsi, [rip+flg_idx_compact]
    call c_streq
    test eax, eax
    jnz .cli_idx_mark_offline
    mov rdi, [rsp]
    lea rsi, [rip+flg_idx_audit]
    call c_streq
    test eax, eax
    jnz .cli_idx_mark_offline
    mov rdi, [rsp]
    lea rsi, [rip+cmd_help_long]
    call c_streq
    test eax, eax
    jnz .cli_idx_mark_offline
    mov rdi, [rsp]
    lea rsi, [rip+cmd_help_short]
    call c_streq
    test eax, eax
    jz .cli_idx_keep
.cli_idx_mark_offline:
    mov r12d, 1
.cli_idx_keep:
    pop rdi
    mov [r15+rbp*8], rdi
    inc ebp
    inc rbx
    jmp .cli_idx_copy

.cli_idx_copied:
    mov qword ptr [r15+rbp*8], 0
    test r12d, r12d
    jnz .cli_idx_invoke
    cmp ebp, 3
    jb .cli_idx_invoke

    # Zero-peer live index: bootstrap multi-peer pool via discv4 up to 15s!
    mov eax, 1
    cpuid
    test ecx, 0x02000000
    jz .cli_idx_invoke
    mov qword ptr [rip+pool_enabled], 1
    call pool_init
    test eax, eax
    js .cli_idx_invoke
    mov ebx, 300
.cli_idx_boot_spin:
    call pool_active_count
    cmp rax, 3
    jae .cli_idx_ready
    cmp ebx, 220
    ja .cli_idx_poll
    cmp rax, 1
    jae .cli_idx_ready
.cli_idx_poll:
    lea rdi, [rip+cli_idx_pfds+8]
    call pool_fill_pollfds
    mov rax, [rip+discv4_fd]
    mov [rip+cli_idx_pfds], eax
    mov word ptr [rip+cli_idx_pfds+4], 1
    mov word ptr [rip+cli_idx_pfds+6], 0
    mov eax, 7
    lea rdi, [rip+cli_idx_pfds]
    mov esi, 65
    mov edx, 50
    syscall
    call io_now
    mov r12, rax
    test word ptr [rip+cli_idx_pfds+6], 1
    jz .cli_idx_spin_pool
    mov rdi, r12
    call discv4_on_readable
.cli_idx_spin_pool:
    lea rdi, [rip+cli_idx_pfds+8]
    mov rsi, r12
    call pool_on_poll
    mov rdi, r12
    call pool_tick
    dec ebx
    jnz .cli_idx_boot_spin

.cli_idx_ready:
    # Set chain_active=0 so txindex_cli_main routes all block fetches through pool_fetch_block_by_number!
    mov qword ptr [rip+chain_active], 0

.cli_idx_invoke:
    mov rdi, rbp
    lea rsi, [rip+cli_idx_argv]
    call txindex_cli_main
    push rax
    cmp qword ptr [rip+pool_enabled], 1
    jne .cli_idx_exit_now
    call pool_shutdown
.cli_idx_exit_now:
    pop rdi
    jmp .cli_exit

.cli_not_index:
    # probe / head -> legacy 5-arg peer_main(initial_rsp)
    mov rdi, r15
    lea rsi, [rip+cmd_probe]
    call c_streq
    test eax, eax
    jnz .cli_run_peer_main
    mov rdi, r15
    lea rsi, [rip+cmd_head]
    call c_streq
    test eax, eax
    jnz .cli_run_peer_main

    # hash <HEX>
    mov rdi, r15
    lea rsi, [rip+cmd_hash]
    call c_streq
    test eax, eax
    jnz .cli_run_hash

    # serve ...
    mov rdi, r15
    lea rsi, [rip+cmd_serve]
    call c_streq
    test eax, eax
    jz .cli_bad_usage

    # `serve` with zero extra args -> modern defaults!
    cmp r13, 2
    je .cli_serve_modern_ok

    # Inspect argv[2]: if it starts with '-', parse modern flags; else legacy positional!
    mov rsi, [r14+16]
    cmp byte ptr [rsi], 45
    je .cli_serve_flags

    # Legacy positional syntax: serve PORT [IP PORT NODEID ... (max 16)]
    mov rdi, rsi
    call .parse_u16_port_strict
    test eax, eax
    js .cli_bad_usage
    mov [rip+fp_cfg_listen_port], ax
    mov dword ptr [rip+fp_cfg_listen_ip], 0x0100007f
    mov qword ptr [rip+fp_cfg_legacy], 1
    mov qword ptr [rip+fp_cfg_no_discovery], 1
    mov qword ptr [rip+pool_enabled], 0

    cmp r13, 3
    je .cli_serve_ok

    mov rax, r13
    sub rax, 3
    xor edx, edx
    mov ecx, 3
    div rcx
    test rdx, rdx
    jnz .cli_bad_usage
    cmp rax, 16
    ja .cli_bad_usage
    mov rdi, rax
    lea rsi, [r14+24]
    call peers_configure
    test eax, eax
    js .cli_bad_usage
    jmp .cli_serve_ok

.cli_serve_modern_ok:
    mov qword ptr [rip+fp_cfg_legacy], 0
    mov qword ptr [rip+pool_enabled], 1
    jmp .cli_serve_ok

.cli_serve_flags:
    mov qword ptr [rip+fp_cfg_legacy], 0
    mov qword ptr [rip+pool_enabled], 1
    mov ebx, 2

.cli_flag_loop:
    cmp rbx, r13
    jae .cli_serve_ok
    mov r15, [r14+rbx*8]

    # --help / -h inside serve
    mov rdi, r15
    lea rsi, [rip+cmd_help_long]
    call c_streq
    test eax, eax
    jnz .cli_print_help
    mov rdi, r15
    lea rsi, [rip+cmd_help_short]
    call c_streq
    test eax, eax
    jnz .cli_print_help

    # Boolean flags (no value)
    mov rdi, r15
    lea rsi, [rip+flg_no_discovery]
    call c_streq
    test eax, eax
    jz .cf_not_nodisc
    mov qword ptr [rip+fp_cfg_no_discovery], 1
    inc rbx
    jmp .cli_flag_loop

.cf_not_nodisc:
    mov rdi, r15
    lea rsi, [rip+flg_index_tail]
    call c_streq
    test eax, eax
    jz .cf_not_tail
    mov qword ptr [rip+fp_cfg_tx_index_tail], 1
    inc rbx
    jmp .cli_flag_loop

.cf_not_tail:
    mov rdi, r15
    lea rsi, [rip+flg_no_cors]
    call c_streq
    test eax, eax
    jz .cf_valued
    mov qword ptr [rip+fp_cfg_cors], 0
    inc rbx
    jmp .cli_flag_loop

.cf_valued:
    # Match `--name VALUE` or `--name=VALUE`.
    # Helper .match_opt(r15, opt_cstr) -> rax = value_ptr (and advances rbx by 1 or 2), or 0 if not matched, -1 if missing value.
    lea rsi, [rip+flg_mode]
    call .match_opt
    cmp rax, -1
    je .cli_bad_usage
    test rax, rax
    jnz .cf_set_mode

    lea rsi, [rip+flg_listen]
    call .match_opt
    cmp rax, -1
    je .cli_bad_usage
    test rax, rax
    jnz .cf_set_listen

    lea rsi, [rip+flg_mempool_listen]
    call .match_opt
    cmp rax, -1
    je .cli_bad_usage
    test rax, rax
    jnz .cf_set_mempool_listen

    lea rsi, [rip+flg_max_peers]
    call .match_opt
    cmp rax, -1
    je .cli_bad_usage
    test rax, rax
    jnz .cf_set_max_peers

    lea rsi, [rip+flg_max_peers_ip]
    call .match_opt
    cmp rax, -1
    je .cli_bad_usage
    test rax, rax
    jnz .cf_set_max_peers_ip

    lea rsi, [rip+flg_peer]
    call .match_opt
    cmp rax, -1
    je .cli_bad_usage
    test rax, rax
    jnz .cf_set_peer

    lea rsi, [rip+flg_peers_alias]
    call .match_opt
    cmp rax, -1
    je .cli_bad_usage
    test rax, rax
    jnz .cf_set_peer

    lea rsi, [rip+flg_bootnode]
    call .match_opt
    cmp rax, -1
    je .cli_bad_usage
    test rax, rax
    jnz .cf_set_bootnode

    lea rsi, [rip+flg_tx_index]
    call .match_opt
    cmp rax, -1
    je .cli_bad_usage
    test rax, rax
    jnz .cf_set_tx_index

    lea rsi, [rip+flg_rules]
    call .match_opt
    cmp rax, -1
    je .cli_bad_usage
    test rax, rax
    jnz .cf_set_rules

    lea rsi, [rip+flg_mempool_cap]
    call .match_opt
    cmp rax, -1
    je .cli_bad_usage
    test rax, rax
    jnz .cf_set_mempool_cap

    lea rsi, [rip+flg_log_level]
    call .match_opt
    cmp rax, -1
    je .cli_bad_usage
    test rax, rax
    jnz .cf_set_log_level

    jmp .cli_bad_usage

.cf_set_mode:
    mov rbp, rax
    mov rdi, rbp
    lea rsi, [rip+val_all]
    call c_streq
    test eax, eax
    jz .cf_mode_rpc
    mov qword ptr [rip+fp_cfg_mode], 0
    jmp .cli_flag_loop
.cf_mode_rpc:
    mov rdi, rbp
    lea rsi, [rip+val_rpc]
    call c_streq
    test eax, eax
    jz .cf_mode_mp
    mov qword ptr [rip+fp_cfg_mode], 1
    jmp .cli_flag_loop
.cf_mode_mp:
    mov rdi, rbp
    lea rsi, [rip+val_mempool]
    call c_streq
    test eax, eax
    jz .cli_bad_usage
    mov qword ptr [rip+fp_cfg_mode], 2
    jmp .cli_flag_loop

.cf_set_listen:
    mov rdi, rax
    lea rsi, [rip+fp_cfg_listen_ip]
    lea rdx, [rip+fp_cfg_listen_port]
    call cli_parse_host_port
    test eax, eax
    js .cli_bad_usage
    jmp .cli_flag_loop

.cf_set_mempool_listen:
    mov rdi, rax
    lea rsi, [rip+fp_cfg_mempool_ip]
    lea rdx, [rip+fp_cfg_mempool_port]
    call cli_parse_host_port
    test eax, eax
    js .cli_bad_usage
    mov qword ptr [rip+fp_cfg_mempool_listen_enabled], 1
    jmp .cli_flag_loop

.cf_set_max_peers:
    mov rdi, rax
    call .parse_u64_strict
    test rdx, rdx
    js .cli_bad_usage
    cmp rax, 1
    jb .cli_bad_usage
    cmp rax, 64
    ja .cli_bad_usage
    mov [rip+fp_cfg_max_peers], rax
    jmp .cli_flag_loop

.cf_set_max_peers_ip:
    mov rdi, rax
    call .parse_u64_strict
    test rdx, rdx
    js .cli_bad_usage
    cmp rax, 1
    jb .cli_bad_usage
    cmp rax, 64
    ja .cli_bad_usage
    mov [rip+fp_cfg_max_peers_per_ip], rax
    mov qword ptr [rip+fp_cfg_max_peers_per_ip_explicit], 1
    jmp .cli_flag_loop

.cf_set_peer:
    mov rdi, rax
    mov rsi, rsp
    lea rdx, [rsp+8]
    lea rcx, [rip+cli_pub_tmp]
    call cli_parse_peer_spec
    test eax, eax
    js .cli_bad_usage
    mov edi, [rsp]
    movzx esi, word ptr [rsp+8]
    lea rdx, [rip+cli_pub_tmp]
    call pool_add_static_peer
    test eax, eax
    js .cli_bad_usage
    jmp .cli_flag_loop

.cf_set_bootnode:
    mov rdi, rax
    mov rsi, rsp
    lea rdx, [rsp+8]
    lea rcx, [rip+cli_pub_tmp]
    call cli_parse_peer_spec
    test eax, eax
    js .cli_bad_usage
    mov edi, [rsp]
    movzx esi, word ptr [rsp+8]
    lea rdx, [rip+cli_pub_tmp]
    call discv4_add_bootnode
    test eax, eax
    js .cli_bad_usage
    jmp .cli_flag_loop

.cf_set_tx_index:
    cmp byte ptr [rax], 0
    je .cli_bad_usage
    mov [rip+fp_cfg_tx_index_dir], rax
    jmp .cli_flag_loop

.cf_set_rules:
    cmp byte ptr [rax], 0
    je .cli_bad_usage
    mov [rip+fp_cfg_rules_path], rax
    jmp .cli_flag_loop

.cf_set_mempool_cap:
    mov rdi, rax
    call .parse_u64_strict
    test rdx, rdx
    js .cli_bad_usage
    cmp rax, 256
    jb .cli_bad_usage
    cmp rax, 32768
    ja .cli_bad_usage
    mov [rip+fp_cfg_mempool_cap], rax
    jmp .cli_flag_loop

.cf_set_log_level:
    mov rbp, rax
    mov rdi, rbp
    lea rsi, [rip+val_quiet]
    call c_streq
    test eax, eax
    jz .cf_ll_info
    mov qword ptr [rip+fp_cfg_log_level], 0
    jmp .cli_flag_loop
.cf_ll_info:
    mov rdi, rbp
    lea rsi, [rip+val_info]
    call c_streq
    test eax, eax
    jz .cf_ll_debug
    mov qword ptr [rip+fp_cfg_log_level], 1
    jmp .cli_flag_loop
.cf_ll_debug:
    mov rdi, rbp
    lea rsi, [rip+val_debug]
    call c_streq
    test eax, eax
    jz .cli_bad_usage
    mov qword ptr [rip+fp_cfg_log_level], 2
    jmp .cli_flag_loop

.cli_serve_ok:
    xor eax, eax
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

.cli_run_peer_main:
    cmp r13, 5
    jne .cli_bad_usage
    mov rdi, r12
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    jmp peer_main

.cli_run_hash:
    cmp r13, 3
    jne .cli_bad_usage
    mov rdi, [r14+16]
    cmp word ptr [rdi], 0x7830
    jne .cli_hash_measure
    add rdi, 2
.cli_hash_measure:
    xor esi, esi
.cli_hash_len:
    cmp byte ptr [rdi+rsi], 0
    je .cli_hash_decode
    inc esi
    cmp esi, 16384
    jbe .cli_hash_len
    jmp .cli_bad_usage
.cli_hash_decode:
    lea rdx, [rip+cli_hash_buf]
    call hex_decode
    test rax, rax
    js .cli_bad_usage
    mov rsi, rax
    lea rdi, [rip+cli_hash_buf]
    lea rdx, [rip+cli_hash_digest]
    call keccak256
    lea rdi, [rip+cli_hash_digest]
    mov esi, 32
    lea rdx, [rip+cli_hash_hex]
    call hex_encode
    mov byte ptr [rip+cli_hash_hex+64], 10
    mov eax, 1
    mov edi, 1
    lea rsi, [rip+cli_hash_hex]
    mov edx, 65
    syscall
    xor edi, edi
    jmp .cli_exit

.cli_print_help:
    mov eax, 1
    mov edi, 1
    lea rsi, [rip+help_text]
    mov edx, OFFSET FLAT:help_text_len
    syscall
    xor edi, edi
    jmp .cli_exit

.cli_print_version:
    mov eax, 1
    mov edi, 1
    lea rsi, [rip+version_text]
    mov edx, OFFSET FLAT:version_text_len
    syscall
    xor edi, edi
    jmp .cli_exit

.cli_bad_usage:
    mov eax, 1
    mov edi, 2
    lea rsi, [rip+err_usage_text]
    mov edx, OFFSET FLAT:err_usage_text_len
    syscall
    mov edi, 2

.cli_exit:
    mov eax, 60
    syscall

# .match_opt(r15=arg, rsi=opt_name) ->
#   rax = value cstr ptr (advances rbx), 0 if opt_name doesn't match, -1 if missing value
.match_opt:
    xor ecx, ecx
.mo_cmp:
    mov dl, [rsi+rcx]
    test dl, dl
    jz .mo_end_name
    cmp dl, [r15+rcx]
    jne .mo_no
    inc rcx
    jmp .mo_cmp
.mo_end_name:
    mov al, [r15+rcx]
    test al, al
    jz .mo_next_arg
    cmp al, 61
    jne .mo_no
    lea rax, [r15+rcx+1]
    inc rbx
    ret
.mo_next_arg:
    inc rbx
    cmp rbx, r13
    jae .mo_missing
    mov rax, [r14+rbx*8]
    inc rbx
    ret
.mo_missing:
    mov rax, -1
    ret
.mo_no:
    xor eax, eax
    ret

# .parse_u16_port_strict(rdi=cstr) -> eax = 0..65535 (max 5 digits), or -1
.parse_u16_port_strict:
    xor eax, eax
    xor ecx, ecx
    cmp byte ptr [rdi], 0
    je .pup_bad
.pup_loop:
    movzx edx, byte ptr [rdi]
    test dl, dl
    jz .pup_done
    sub edx, 48
    cmp edx, 9
    ja .pup_bad
    inc ecx
    cmp ecx, 5
    ja .pup_bad
    imul eax, eax, 10
    add eax, edx
    cmp eax, 65535
    ja .pup_bad
    inc rdi
    jmp .pup_loop
.pup_done:
    ret
.pup_bad:
    mov eax, -1
    ret

# .parse_u64_strict(rdi=cstr) -> rax = value, rdx = 0 ok / -1 bad
.parse_u64_strict:
    xor eax, eax
    xor ecx, ecx
    cmp byte ptr [rdi], 0
    je .pu64_bad
.pu64_loop:
    movzx edx, byte ptr [rdi]
    test dl, dl
    jz .pu64_ok
    sub edx, 48
    cmp edx, 9
    ja .pu64_bad
    inc ecx
    cmp ecx, 19
    ja .pu64_bad
    imul rax, rax, 10
    add rax, rdx
    inc rdi
    jmp .pu64_loop
.pu64_ok:
    xor edx, edx
    ret
.pu64_bad:
    mov rdx, -1
    ret

# cli_parse_host_port(rdi=cstr, rsi=&ip4_nbo_out, rdx=&port_u16_hbo_out) -> 0/-1
# Accepts "IP:PORT", "localhost:PORT", ":PORT" (0.0.0.0:PORT), or bare "PORT" (127.0.0.1:PORT).
cli_parse_host_port:
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 8
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx

    # Find ':'
    xor ecx, ecx
.cphp_colon:
    mov al, [r12+rcx]
    test al, al
    jz .cphp_bare_port
    cmp al, 58
    je .cphp_has_host
    inc rcx
    jmp .cphp_colon

.cphp_bare_port:
    mov rdi, r12
    call .parse_u16_port_strict
    test eax, eax
    js .cphp_bad
    mov dword ptr [r13], 0x0100007f
    mov [r14], ax
    xor eax, eax
    jmp .cphp_ret

.cphp_has_host:
    mov rbx, rcx
    lea rdi, [r12+rbx+1]
    call .parse_u16_port_strict
    test eax, eax
    js .cphp_bad
    mov [r14], ax
    test rbx, rbx
    jnz .cphp_check_localhost
    mov dword ptr [r13], 0
    xor eax, eax
    jmp .cphp_ret

.cphp_check_localhost:
    cmp rbx, 9
    jne .cphp_ipv4
    mov rax, 0x686c61636f6c
    mov rdx, [r12]
    mov rcx, 0xffffffffffff
    and rdx, rcx
    cmp rdx, rax
    jne .cphp_ipv4
    cmp word ptr [r12+6], 0x736f
    jne .cphp_ipv4
    cmp byte ptr [r12+8], 116
    jne .cphp_ipv4
    mov dword ptr [r13], 0x0100007f
    xor eax, eax
    jmp .cphp_ret

.cphp_ipv4:
    mov rdi, r12
    mov rsi, rbx
    mov rdx, r13
    call .parse_ipv4_slice
    jmp .cphp_ret

.cphp_bad:
    mov eax, -1
.cphp_ret:
    add rsp, 8
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# .parse_ipv4_slice(rdi=ptr, rsi=len, rdx=&ip4_nbo_out) -> 0/-1
.parse_ipv4_slice:
    push rbx
    lea r8, [rdi+rsi]
    mov r9, rdx
    mov ebx, 4
.piv_octet:
    xor eax, eax
    xor ecx, ecx
.piv_digit:
    cmp rdi, r8
    jae .piv_oct_end
    movzx edx, byte ptr [rdi]
    sub edx, 48
    cmp edx, 9
    ja .piv_oct_end
    imul eax, eax, 10
    add eax, edx
    cmp eax, 255
    ja .piv_bad
    inc ecx
    cmp ecx, 3
    ja .piv_bad
    inc rdi
    jmp .piv_digit
.piv_oct_end:
    test ecx, ecx
    jz .piv_bad
    mov [r9], al
    inc r9
    dec ebx
    jz .piv_done
    cmp rdi, r8
    jae .piv_bad
    cmp byte ptr [rdi], 46
    jne .piv_bad
    inc rdi
    jmp .piv_octet
.piv_done:
    cmp rdi, r8
    jne .piv_bad
    xor eax, eax
    pop rbx
    ret
.piv_bad:
    mov eax, -1
    pop rbx
    ret

# cli_parse_peer_spec(rdi=cstr, rsi=&ip4_nbo_out, rdx=&port_u16_out, rcx=pub64_out) -> 0/-1
# Accepts "IP:PORT:PUBKEY128" OR "enode://PUBKEY128@IP:PORT[?discport=...]".
# Validates non-zero port 1..65535 and secp256k1 curve membership!
cli_parse_peer_spec:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx

    # Check "enode://" prefix (0x2f2f3a65646f6e65)
    mov rax, 0x2f2f3a65646f6e65
    cmp [r12], rax
    je .cpps_enode

    # Format: IP:PORT:PUBKEY128
    xor ecx, ecx
.cpps_c1:
    mov al, [r12+rcx]
    test al, al
    jz .cpps_bad
    cmp al, 58
    je .cpps_got_c1
    inc rcx
    jmp .cpps_c1
.cpps_got_c1:
    mov rbx, rcx
    mov rdi, r12
    mov rsi, rbx
    mov rdx, r13
    call .parse_ipv4_slice
    test eax, eax
    js .cpps_bad

    lea rbp, [r12+rbx+1]
    xor ecx, ecx
.cpps_c2:
    mov al, [rbp+rcx]
    test al, al
    jz .cpps_bad
    cmp al, 58
    je .cpps_got_c2
    inc rcx
    jmp .cpps_c2
.cpps_got_c2:
    test rcx, rcx
    jz .cpps_bad
    cmp rcx, 5
    ja .cpps_bad
    xor eax, eax
    xor edx, edx
.cpps_p_loop:
    movzx r8d, byte ptr [rbp+rdx]
    sub r8d, 48
    cmp r8d, 9
    ja .cpps_bad
    imul eax, eax, 10
    add eax, r8d
    cmp eax, 65535
    ja .cpps_bad
    inc rdx
    cmp rdx, rcx
    jb .cpps_p_loop
    test eax, eax
    jz .cpps_bad
    mov [r14], ax

    lea rdi, [rbp+rcx+1]
    cmp word ptr [rdi], 0x7830
    jne .cpps_pub_len
    add rdi, 2
.cpps_pub_len:
    xor ecx, ecx
.cpps_plen_loop:
    cmp byte ptr [rdi+rcx], 0
    je .cpps_plen_done
    inc ecx
    cmp ecx, 129
    jb .cpps_plen_loop
    jmp .cpps_bad
.cpps_plen_done:
    cmp ecx, 128
    jne .cpps_bad
    jmp .cpps_decode_pub

.cpps_enode:
    lea rbp, [r12+8]
    xor ecx, ecx
.cpps_at:
    mov al, [rbp+rcx]
    test al, al
    jz .cpps_bad
    cmp al, 64
    je .cpps_got_at
    inc rcx
    cmp ecx, 130
    jb .cpps_at
    jmp .cpps_bad
.cpps_got_at:
    cmp ecx, 128
    jne .cpps_bad
    lea rbx, [rbp+129]
    xor ecx, ecx
.cpps_ecolon:
    mov al, [rbx+rcx]
    test al, al
    jz .cpps_bad
    cmp al, 58
    je .cpps_got_ecolon
    inc rcx
    jmp .cpps_ecolon
.cpps_got_ecolon:
    push rcx
    mov rdi, rbx
    mov rsi, rcx
    mov rdx, r13
    call .parse_ipv4_slice
    pop rcx
    test eax, eax
    js .cpps_bad
    lea rdi, [rbx+rcx+1]
    xor eax, eax
    xor edx, edx
.cpps_eport:
    movzx r8d, byte ptr [rdi+rdx]
    test r8d, r8d
    jz .cpps_eport_done
    cmp r8d, 63
    je .cpps_eport_done
    sub r8d, 48
    cmp r8d, 9
    ja .cpps_bad
    inc edx
    cmp edx, 5
    ja .cpps_bad
    imul eax, eax, 10
    add eax, r8d
    cmp eax, 65535
    ja .cpps_bad
    jmp .cpps_eport
.cpps_eport_done:
    test edx, edx
    jz .cpps_bad
    test eax, eax
    jz .cpps_bad
    mov [r14], ax
    mov rdi, rbp

.cpps_decode_pub:
    mov esi, 128
    mov rdx, r15
    call hex_decode
    cmp rax, 64
    jne .cpps_bad
    lea rdi, [rip+cli_scalar_one]
    mov rsi, r15
    lea rdx, [rip+cli_pub_chk]
    call secp_multiply
    test eax, eax
    js .cpps_bad
    xor eax, eax
    jmp .cpps_ret

.cpps_bad:
    mov eax, -1
.cpps_ret:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

.section .rodata
cli_scalar_one: .zero 31
    .byte 1

cmd_serve:         .asciz "serve"
cmd_index:         .asciz "index"
cmd_probe:         .asciz "probe"
cmd_head:          .asciz "head"
cmd_hash:          .asciz "hash"
cmd_version:       .asciz "version"
cmd_version_long:  .asciz "--version"
cmd_version_short: .asciz "-v"
cmd_help:          .asciz "help"
cmd_help_long:     .asciz "--help"
cmd_help_short:    .asciz "-h"

flg_mode:           .asciz "--mode"
flg_listen:         .asciz "--listen"
flg_mempool_listen: .asciz "--mempool-listen"
flg_max_peers:      .asciz "--max-peers"
flg_max_peers_ip:   .asciz "--max-peers-per-ip"
flg_peer:           .asciz "--peer"
flg_peers_alias:    .asciz "--peers"
flg_bootnode:       .asciz "--bootnode"
flg_no_discovery:   .asciz "--no-discovery"
flg_tx_index:       .asciz "--tx-index"
flg_index_tail:     .asciz "--index-tail"
flg_rules:          .asciz "--rules"
flg_mempool_cap:    .asciz "--mempool-cap"
flg_no_cors:        .asciz "--no-cors"
flg_log_level:      .asciz "--log-level"
flg_idx_compact:    .asciz "--compact"
flg_idx_audit:      .asciz "--audit"

val_all:     .asciz "all"
val_rpc:     .asciz "rpc"
val_mempool: .asciz "mempool"
val_quiet:   .asciz "quiet"
val_info:    .asciz "info"
val_debug:   .asciz "debug"

version_text:
    .ascii "free-polygon 1.0.0 (x86_64-linux-asm)\n"
.set version_text_len, . - version_text

help_text:
    .ascii "Free Polygon - Pure x86-64 Assembly Polygon JSON-RPC, Streaming Mempool & Tx Index\n\n"
    .ascii "Usage:\n"
    .ascii "  free-polygon serve [options]\n"
    .ascii "  free-polygon index --data-dir DIR [options]\n"
    .ascii "  free-polygon probe IP PORT PUBKEY_HEX\n"
    .ascii "  free-polygon head  IP PORT PUBKEY_HEX\n"
    .ascii "  free-polygon hash  HEX\n"
    .ascii "  free-polygon version | help\n\n"
    .ascii "Serve Options:\n"
    .ascii "  --mode all|rpc|mempool       Operating mode (default: all)\n"
    .ascii "  --listen HOST:PORT           HTTP/WS bind address (default: 127.0.0.1:8545)\n"
    .ascii "  --mempool-listen HOST:PORT   Optional dedicated mempool WebSocket address\n"
    .ascii "  --max-peers N                Target active P2P peers, 1..64 (default: 24)\n"
    .ascii "  --max-peers-per-ip N         Max peers per remote IPv4 (default: 2)\n"
    .ascii "  --peer IP:PORT:NODEID        Add static peer (repeatable; also accepts enode://)\n"
    .ascii "  --bootnode IP:PORT:NODEID    Add custom discv4 bootnode (repeatable)\n"
    .ascii "  --no-discovery               Disable UDP discv4 discovery (explicit --peer only)\n"
    .ascii "  --tx-index DIR               Attach compact inverted tx-hash index directory\n"
    .ascii "  --index-tail                 Follow confirmed tail blocks into --tx-index\n"
    .ascii "  --rules FILE                 Load JSON mempool filter rules file\n"
    .ascii "  --mempool-cap N              Max cached pending txs, 256..32768 (default: 8192)\n"
    .ascii "  --no-cors                    Disable Access-Control-Allow-Origin headers\n"
    .ascii "  --log-level quiet|info|debug Log verbosity on stderr (default: info)\n"
.set help_text_len, . - help_text

err_usage_text:
    .ascii "Invalid arguments. Run 'free-polygon --help' for usage.\n"
.set err_usage_text_len, . - err_usage_text

.section .note.GNU-stack,"",@progbits
