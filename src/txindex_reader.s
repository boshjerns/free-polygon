.intel_syntax noprefix

# Pure-Assembly mmap Reader for Compact 256-Shard Inverted Tx-Hash Index
# Implements strong definitions of:
#   txindex_open(rdi=dir_path_cstr) -> rax (0 ok, -1 err)
#   txindex_close() -> void
#   txindex_is_open() -> rax (1 open, 0 closed)
#   txindex_lookup(rdi=txhash32, rsi=out_blocks_u64_ptr, rdx=max_out) -> rax (count or -1)
#   txindex_status_json(rdi=buf, rsi=cap) -> rax (bytes_written)

.section .text
.global txindex_open, txindex_close, txindex_is_open, txindex_lookup, txindex_status_json
.global txidx_open_flag, txidx_dir_path
.global txidx_bucket_bits, txidx_bucket_count
.global txidx_base_start, txidx_base_end_excl, txidx_base_records

txindex_is_open:
    mov rax, [rip+txidx_open_flag]
    ret

# txindex_open(rdi=dir_path_cstr) -> rax (0 ok, -1 err)
txindex_open:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 88
    mov r12, rdi
    test r12, r12
    jz .txo_fail_early
    cmp byte ptr [r12], 0
    je .txo_fail_early
    cmp qword ptr [rip+txidx_open_flag], 0
    je .txo_copy_dir
    call txindex_close
.txo_copy_dir:
    mov rdi, r12
    call txfmt_c_strlen
    cmp rax, 4000
    jae .txo_fail_early
    mov rcx, rax
    inc rcx
    lea rdi, [rip+txidx_dir_path]
    mov rsi, r12
    rep movsb
    # Read & validate manifest.bin (exact 64 bytes)
    lea rdi, [rip+txidx_dir_path]
    lea rsi, [rip+txidx_manifest_name]
    lea rdx, [rip+txidx_tmp_path]
    mov ecx, 4096
    call txfmt_join_path
    test rax, rax
    js .txo_fail
    lea rdi, [rip+txidx_tmp_path]
    call txfmt_open_ro
    test rax, rax
    js .txo_fail
    mov ebx, eax
    mov edi, ebx
    call txfmt_file_size
    cmp rax, 64
    jne .txo_close_manifest_fail
    mov edi, ebx
    lea rsi, [rsp+0]
    mov edx, 64
    xor ecx, ecx
    call txfmt_pread_exact
    push rax
    mov edi, ebx
    call txfmt_close_fd
    pop rax
    test rax, rax
    js .txo_fail
    lea rdi, [rsp+0]
    call txfmt_manifest_validate
    test rax, rax
    js .txo_fail
    mov eax, dword ptr [rsp+20]
    mov [rip+txidx_bucket_bits], rax
    mov ecx, eax
    sub ecx, 8
    mov edx, 1
    shl edx, cl
    mov [rip+txidx_bucket_count], rdx
    mov rax, [rsp+24]
    mov [rip+txidx_base_start], rax
    mov rax, [rsp+32]
    mov [rip+txidx_base_end_excl], rax
    mov rax, [rsp+40]
    mov [rip+txidx_base_records], rax

    # Map existing shards/shard_00.idx .. shard_ff.idx read-only, closing each FD immediately
    xor ebp, ebp
    xor r14d, r14d
    xor r15d, r15d
.txo_shard_loop:
    cmp ebp, 256
    jae .txo_shards_done
    lea rdi, [rip+txidx_dir_path]
    mov esi, ebp
    xor edx, edx
    lea rcx, [rip+txidx_tmp_path]
    mov r8d, 4096
    call txfmt_shard_path
    test rax, rax
    js .txo_fail
    lea rdi, [rip+txidx_tmp_path]
    call txfmt_open_ro
    cmp rax, -2
    je .txo_shard_next
    test rax, rax
    js .txo_fail
    mov ebx, eax
    mov edi, ebx
    call txfmt_file_size
    cmp rax, 36
    jb .txo_close_shard_fail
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
    jae .txo_fail
    mov rdi, r12
    mov rsi, r13
    mov edx, ebp
    mov rcx, [rip+txidx_bucket_count]
    xor r8d, r8d
    call txfmt_shard_validate
    test rax, rax
    js .txo_unmap_cur_fail
    inc r15
    add r14, rax
    test rax, rax
    jnz .txo_keep_shard
    # Unmap empty shard immediately so 0 VMAs and 0 RSS are held for empty shards
    mov rdi, r12
    mov rsi, r13
    mov eax, 11
    syscall
    jmp .txo_shard_next
.txo_keep_shard:
    lea rdx, [rip+txidx_shard_ptrs]
    mov [rdx+rbp*8], r12
    lea rdx, [rip+txidx_shard_sizes]
    mov [rdx+rbp*8], r13
    lea rdx, [rip+txidx_shard_recs]
    mov dword ptr [rdx+rbp*4], eax
.txo_shard_next:
    inc ebp
    jmp .txo_shard_loop

.txo_shards_done:
    mov [rip+txidx_shards_loaded], r15
    cmp r14, [rip+txidx_base_records]
    jne .txo_fail
    # Open tail_blocks.log + tail.log
    lea rdi, [rip+txidx_dir_path]
    xor esi, esi
    cmp qword ptr [rip+fp_cfg_tx_index_tail], 0
    setne sil
    call txtail_open
    test rax, rax
    js .txo_fail
    mov qword ptr [rip+txidx_open_flag], 1
    xor eax, eax
    jmp .txo_done

.txo_unmap_cur_fail:
    mov rdi, r12
    mov rsi, r13
    mov eax, 11
    syscall
    jmp .txo_fail
.txo_close_shard_fail:
    mov edi, ebx
    call txfmt_close_fd
    jmp .txo_fail
.txo_close_manifest_fail:
    mov edi, ebx
    call txfmt_close_fd
.txo_fail:
    call txindex_close
.txo_fail_early:
    mov rax, -1
.txo_done:
    add rsp, 88
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# txindex_close() -> void
txindex_close:
    push rbx
    push r12
    push r13
    xor ebx, ebx
    lea r12, [rip+txidx_shard_ptrs]
    lea r13, [rip+txidx_shard_sizes]
.txc_loop:
    cmp ebx, 256
    jae .txc_shards_done
    mov rdi, [r12+rbx*8]
    test rdi, rdi
    jz .txc_next
    mov rsi, [r13+rbx*8]
    mov eax, 11
    syscall
    mov qword ptr [r12+rbx*8], 0
    mov qword ptr [r13+rbx*8], 0
.txc_next:
    lea rax, [rip+txidx_shard_recs]
    mov dword ptr [rax+rbx*4], 0
    inc ebx
    jmp .txc_loop
.txc_shards_done:
    call txtail_close
    mov qword ptr [rip+txidx_open_flag], 0
    mov qword ptr [rip+txidx_base_start], 0
    mov qword ptr [rip+txidx_base_end_excl], 0
    mov qword ptr [rip+txidx_base_records], 0
    mov qword ptr [rip+txidx_shards_loaded], 0
    pop r13
    pop r12
    pop rbx
    ret

# txindex_lookup(rdi=txhash32, rsi=out_blocks_u64_ptr, rdx=max_out) -> rax (candidate_count or -1)
txindex_lookup:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    test rdi, rdi
    jz .txl_bad
    test rdx, rdx
    jz .txl_zero
    test rsi, rsi
    jz .txl_bad
    cmp qword ptr [rip+txidx_open_flag], 1
    jne .txl_zero
    movzx ebx, byte ptr [rdi]
    mov r12, [rdi]
    bswap r12
    mov r13, rsi
    mov r14, rdx
    # 1. Search confirmed tail hash table first
    mov rdi, r12
    mov rsi, r13
    mov rdx, r14
    xor ecx, ecx
    call txtail_lookup
    mov r15, rax
    cmp r15, r14
    jae .txl_ok
    # 2. O(1) bucket jump + binary search inside mmap shard
    lea rax, [rip+txidx_shard_ptrs]
    mov rbp, [rax+rbx*8]
    test rbp, rbp
    jz .txl_ok
    mov rdi, r12
    mov rsi, [rip+txidx_bucket_bits]
    call txfmt_local_bucket
    mov ecx, dword ptr [rbp+32+rax*4]
    mov edx, dword ptr [rbp+36+rax*4]
    cmp ecx, edx
    jae .txl_ok
    lea rax, [rip+txidx_shard_recs]
    cmp edx, dword ptr [rax+rbx*4]
    ja .txl_ok
    mov rax, [rip+txidx_bucket_count]
    inc rax
    shl rax, 2
    lea rbx, [rbp+32+rax]
    # lower_bound in [ecx, edx) for fp64 == r12
    mov r8d, ecx
    mov r9d, edx
.txl_bsearch:
    cmp r8d, r9d
    jae .txl_scan
    lea eax, [r8+r9]
    shr eax, 1
    imul r10, rax, 12
    mov r11, [rbx+r10]
    bswap r11
    cmp r11, r12
    jae .txl_bs_hi
    lea r8d, [rax+1]
    jmp .txl_bsearch
.txl_bs_hi:
    mov r9d, eax
    jmp .txl_bsearch

.txl_scan:
    cmp r8d, edx
    jae .txl_ok
    imul r10, r8, 12
    mov r11, [rbx+r10]
    bswap r11
    cmp r11, r12
    jne .txl_ok
    mov eax, dword ptr [rbx+r10+8]
    xor ecx, ecx
.txl_dedup:
    cmp rcx, r15
    jae .txl_push
    cmp [r13+rcx*8], rax
    je .txl_next_match
    inc rcx
    jmp .txl_dedup
.txl_push:
    mov [r13+r15*8], rax
    inc r15
    cmp r15, r14
    jae .txl_ok
.txl_next_match:
    inc r8d
    jmp .txl_scan

.txl_ok:
    mov rax, r15
    jmp .txl_ret
.txl_zero:
    xor eax, eax
    jmp .txl_ret
.txl_bad:
    mov rax, -1
.txl_ret:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# txindex_status_json(rdi=buf, rsi=cap) -> rax (bytes_written)
txindex_status_json:
    push rbx
    push r12
    push r13
    sub rsp, 256
    mov r12, rdi
    mov r13, rsi
    test r12, r12
    jz .tsj_zero
    cmp qword ptr [rip+txidx_open_flag], 1
    je .tsj_loaded
    cmp r13, OFFSET FLAT:st_unloaded_len
    jb .tsj_zero
    mov rdi, r12
    lea rsi, [rip+st_unloaded]
    mov ecx, OFFSET FLAT:st_unloaded_len
    rep movsb
    mov eax, OFFSET FLAT:st_unloaded_len
    jmp .tsj_ret

.tsj_loaded:
    mov rdi, rsp
    lea rsi, [rip+st_p1]
    mov ecx, OFFSET FLAT:st_p1_len
    rep movsb
    mov rbx, rdi
    mov rdi, [rip+txidx_base_end_excl]
    sub rdi, [rip+txidx_base_start]
    mov rsi, rbx
    call u64_decimal
    lea rdi, [rbx+rax]
    lea rsi, [rip+st_p2]
    mov ecx, OFFSET FLAT:st_p2_len
    rep movsb
    mov rbx, rdi
    mov rdi, [rip+txtail_last_block]
    cmp qword ptr [rip+txtail_block_count], 0
    jne .tsj_fmt_tail
    xor edi, edi
    mov rax, [rip+txidx_base_end_excl]
    cmp rax, [rip+txidx_base_start]
    jbe .tsj_fmt_tail
    lea rdi, [rax-1]
.tsj_fmt_tail:
    mov rsi, rbx
    call u64_decimal
    lea rdi, [rbx+rax]
    lea rsi, [rip+st_p3]
    mov ecx, OFFSET FLAT:st_p3_len
    rep movsb
    mov rbx, rdi
    mov rdi, [rip+txidx_base_records]
    add rdi, [rip+txtail_record_count]
    mov rsi, rbx
    call u64_decimal
    lea rdi, [rbx+rax]
    lea rsi, [rip+st_p4]
    mov ecx, OFFSET FLAT:st_p4_len
    rep movsb
    mov rax, rdi
    sub rax, rsp
    cmp rax, r13
    ja .tsj_zero
    mov rcx, rax
    mov rdi, r12
    mov rsi, rsp
    rep movsb
    jmp .tsj_ret

.tsj_zero:
    xor eax, eax
.tsj_ret:
    add rsp, 256
    pop r13
    pop r12
    pop rbx
    ret

.section .rodata
txidx_manifest_name: .asciz "manifest.bin"
st_unloaded: .ascii "{\"loaded\":false}"
.equ st_unloaded_len, . - st_unloaded
st_p1: .ascii "{\"loaded\":true,\"base_blocks\":"
.equ st_p1_len, . - st_p1
st_p2: .ascii ",\"tail_block\":"
.equ st_p2_len, . - st_p2
st_p3: .ascii ",\"records\":"
.equ st_p3_len, . - st_p3
st_p4: .ascii ",\"shards\":256}"
.equ st_p4_len, . - st_p4

.section .bss
.balign 16
txidx_open_flag:     .quad 0
txidx_bucket_bits:   .quad 0
txidx_bucket_count:  .quad 0
txidx_base_start:    .quad 0
txidx_base_end_excl: .quad 0
txidx_base_records:  .quad 0
txidx_shards_loaded: .quad 0
txidx_shard_ptrs:    .skip 256 * 8
txidx_shard_sizes:   .skip 256 * 8
txidx_shard_recs:    .skip 256 * 4
txidx_dir_path:      .skip 4096
txidx_tmp_path:      .skip 4096

.section .note.GNU-stack,"",@progbits
