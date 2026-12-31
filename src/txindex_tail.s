.intel_syntax noprefix

# Crash-Safe Append-Only Confirmed-Block Tail & Bounded In-Memory Hash Table
#
# Arena layout (4,456,448 bytes = 4.25 MiB mmap, allocated only when open):
#   0 .. 262144         : u32 bucket_heads[65536] (0xFFFFFFFF = empty)
#   262144 .. 4456448   : node16 nodes[262144]
#     node16:
#       +0  : u64 fp64 (host integer = be64(txhash32[0..8]))
#       +8  : u32 block_num
#       +12 : u32 prev_in_bucket (0xFFFFFFFF = end)

.equ TXTAIL_BUCKETS,    65536
.equ TXTAIL_NODES_OFF,  262144
.equ TXTAIL_MAX_NODES,  262144
.equ TXTAIL_ARENA_SIZE, 4456448
.equ TXTAIL_BATCH_RECS, 2048

.section .text
.global txtail_open, txtail_close, txtail_ensure_writable
.global txtail_lookup, txtail_append_block, txtail_rewind_to_block
.global txtail_get_block_entry, txtail_sync, txtail_reset_empty
.global txindex_on_confirmed_block

# txtail_hash_bucket(rdi=fp64) -> eax (0..65535)
txtail_hash_bucket:
    mov rax, rdi
    shr rax, 32
    xor rax, rdi
    mov ecx, 0x9e3779b1
    imul eax, ecx
    shr eax, 16
    ret

# txtail_mem_clear() -> resets in-memory buckets and node count
txtail_mem_clear:
    mov rdi, [rip+txtail_arena_ptr]
    test rdi, rdi
    jz .tmc_done
    mov rax, -1
    mov ecx, TXTAIL_NODES_OFF / 8
    rep stosq
.tmc_done:
    mov qword ptr [rip+txtail_mem_count], 0
    mov qword ptr [rip+txtail_mem_base_rec], 0
    ret

# txtail_mem_insert_one(rdi=fp64, esi=block_u32)
txtail_mem_insert_one:
    push rbx
    push r12
    push r13
    mov r12, rdi
    mov r13d, esi
    mov rbx, [rip+txtail_arena_ptr]
    test rbx, rbx
    jz .tmio_done
    mov rax, [rip+txtail_mem_count]
    cmp rax, TXTAIL_MAX_NODES
    jb .tmio_push
    # Evict oldest half (131072 nodes) so bounded memory never overflows
    lea rdi, [rbx+TXTAIL_NODES_OFF]
    lea rsi, [rdi+131072*16]
    mov ecx, 131072*2
    rep movsq
    add qword ptr [rip+txtail_mem_base_rec], 131072
    mov qword ptr [rip+txtail_mem_count], 131072
    mov rdi, rbx
    mov rax, -1
    mov ecx, TXTAIL_NODES_OFF / 8
    rep stosq
    xor edx, edx
.tmio_relink:
    cmp edx, 131072
    jae .tmio_relinked
    mov eax, edx
    shl eax, 4
    lea r8, [rbx+TXTAIL_NODES_OFF+rax]
    mov rdi, [r8]
    push rdx
    push r8
    call txtail_hash_bucket
    pop r8
    pop rdx
    mov ecx, dword ptr [rbx+rax*4]
    mov dword ptr [r8+12], ecx
    mov dword ptr [rbx+rax*4], edx
    inc edx
    jmp .tmio_relink
.tmio_relinked:
    mov eax, 131072
.tmio_push:
    mov rdi, r12
    push rax
    call txtail_hash_bucket
    pop rdx
    mov r8, rdx
    shl r8, 4
    lea r9, [rbx+TXTAIL_NODES_OFF+r8]
    mov [r9], r12
    mov dword ptr [r9+8], r13d
    mov ecx, dword ptr [rbx+rax*4]
    mov dword ptr [r9+12], ecx
    mov dword ptr [rbx+rax*4], edx
    inc rdx
    mov [rip+txtail_mem_count], rdx
.tmio_done:
    pop r13
    pop r12
    pop rbx
    ret

# txtail_open(rdi=dir_cstr, esi=need_write) -> rax (0 ok, -1 err)
txtail_open:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 104
    mov r12, rdi
    mov r13d, esi
    call txtail_close
    # Allocate 4.25 MiB arena
    mov eax, 9
    xor edi, edi
    mov esi, TXTAIL_ARENA_SIZE
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    syscall
    cmp rax, -4095
    jae .tto_bad
    mov [rip+txtail_arena_ptr], rax
    call txtail_mem_clear
    # Build paths
    mov rdi, r12
    lea rsi, [rip+txtail_blocks_name]
    lea rdx, [rip+txtail_blocks_path]
    mov ecx, 4096
    call txfmt_join_path
    test rax, rax
    js .tto_bad
    mov rdi, r12
    lea rsi, [rip+txtail_recs_name]
    lea rdx, [rip+txtail_recs_path]
    mov ecx, 4096
    call txfmt_join_path
    test rax, rax
    js .tto_bad
    test r13d, r13d
    jz .tto_try_ro_or_rw
    lea rdi, [rip+txtail_blocks_path]
    call txfmt_open_rw_create
    test rax, rax
    js .tto_bad
    mov [rip+txtail_blocks_fd], rax
    lea rdi, [rip+txtail_recs_path]
    call txfmt_open_rw_create
    test rax, rax
    js .tto_bad
    mov [rip+txtail_recs_fd], rax
    mov qword ptr [rip+txtail_writable], 1
    jmp .tto_scan
.tto_try_ro_or_rw:
    # Try O_RDWR on existing files so crash-torn tail bytes can be truncated cleanly
    lea rdi, [rip+txtail_blocks_path]
    call txfmt_open_rw_existing
    cmp rax, -2
    je .tto_no_tail_files
    test rax, rax
    js .tto_fallback_ro
    mov [rip+txtail_blocks_fd], rax
    lea rdi, [rip+txtail_recs_path]
    call txfmt_open_rw_create
    test rax, rax
    js .tto_fallback_close_b
    mov [rip+txtail_recs_fd], rax
    mov qword ptr [rip+txtail_writable], 1
    jmp .tto_scan
.tto_fallback_close_b:
    mov rdi, [rip+txtail_blocks_fd]
    call txfmt_close_fd
    mov qword ptr [rip+txtail_blocks_fd], -1
.tto_fallback_ro:
    lea rdi, [rip+txtail_blocks_path]
    call txfmt_open_ro
    cmp rax, -2
    je .tto_no_tail_files
    test rax, rax
    js .tto_bad
    mov [rip+txtail_blocks_fd], rax
    lea rdi, [rip+txtail_recs_path]
    call txfmt_open_ro
    cmp rax, -2
    je .tto_ro_no_recs
    test rax, rax
    js .tto_bad
    mov [rip+txtail_recs_fd], rax
.tto_ro_no_recs:
    mov qword ptr [rip+txtail_writable], 0
    jmp .tto_scan
.tto_no_tail_files:
    xor eax, eax
    jmp .tto_done

.tto_scan:
    mov rdi, [rip+txtail_blocks_fd]
    call txfmt_file_size
    test rax, rax
    js .tto_bad
    mov [rsp+0], rax
    mov qword ptr [rsp+8], 0
    mov rdi, [rip+txtail_recs_fd]
    test rdi, rdi
    js .tto_sizes_ready
    call txfmt_file_size
    test rax, rax
    js .tto_bad
    mov [rsp+8], rax
.tto_sizes_ready:
    # [rsp+0]  = blocks_file_size
    # [rsp+8]  = recs_file_size
    # [rsp+16] = valid_blocks (k)
    # [rsp+24] = valid_recs (total_recs)
    # [rsp+32] = Entry48 buffer (48 bytes: [rsp+32..rsp+79])
    mov qword ptr [rsp+16], 0
    mov qword ptr [rsp+24], 0
    xor r14d, r14d
    xor r15d, r15d
.tto_blk_loop:
    lea rax, [r14+48]
    cmp rax, [rsp+0]
    ja .tto_scan_done
    mov rdi, [rip+txtail_blocks_fd]
    lea rsi, [rsp+32]
    mov edx, 48
    mov rcx, r14
    call txfmt_pread_exact
    test rax, rax
    js .tto_scan_done
    mov rbx, [rsp+32]
    cmp qword ptr [rsp+16], 0
    je .tto_cont_ok
    mov rax, [rip+txtail_last_block]
    inc rax
    cmp rbx, rax
    jne .tto_scan_done
.tto_cont_ok:
    mov eax, dword ptr [rsp+72]
    mov ebp, eax
    imul rax, rax, 12
    lea rdx, [r15+rax]
    cmp rdx, [rsp+8]
    ja .tto_scan_done
    lea rdi, [rsp+32]
    mov esi, 44
    xor edx, edx
    call crc32_ieee
    mov dword ptr [rsp+80], eax
    # Verify CRC32 and block_u32 across all tx_count records in chunks
    mov qword ptr [rsp+88], 0
.tto_crc_chunk:
    mov ecx, dword ptr [rsp+88]
    cmp ecx, ebp
    jae .tto_crc_check
    mov eax, ebp
    sub eax, ecx
    cmp eax, TXTAIL_BATCH_RECS
    jbe .tto_chunk_n
    mov eax, TXTAIL_BATCH_RECS
.tto_chunk_n:
    mov dword ptr [rsp+96], eax
    imul edx, eax, 12
    mov eax, ecx
    imul rax, rax, 12
    lea rcx, [r15+rax]
    mov rdi, [rip+txtail_recs_fd]
    lea rsi, [rip+txtail_batch_buf]
    call txfmt_pread_exact
    test rax, rax
    js .tto_scan_done
    # Check block_u32 on every record in chunk
    mov ecx, dword ptr [rsp+96]
    lea rsi, [rip+txtail_batch_buf]
    xor edx, edx
.tto_verify_rec_blk:
    cmp edx, ecx
    jae .tto_crc_update
    cmp dword ptr [rsi+8], ebx
    jne .tto_scan_done
    add rsi, 12
    inc edx
    jmp .tto_verify_rec_blk
.tto_crc_update:
    mov esi, dword ptr [rsp+96]
    imul rsi, rsi, 12
    lea rdi, [rip+txtail_batch_buf]
    mov edx, dword ptr [rsp+80]
    call crc32_ieee
    mov dword ptr [rsp+80], eax
    mov eax, dword ptr [rsp+96]
    add dword ptr [rsp+88], eax
    jmp .tto_crc_chunk
.tto_crc_check:
    mov eax, dword ptr [rsp+80]
    cmp eax, dword ptr [rsp+76]
    jne .tto_scan_done
    # Entry is 100% valid! Insert its records into the in-memory hash table
    mov qword ptr [rsp+88], 0
.tto_ins_chunk:
    mov ecx, dword ptr [rsp+88]
    cmp ecx, ebp
    jae .tto_ins_done
    mov eax, ebp
    sub eax, ecx
    cmp eax, TXTAIL_BATCH_RECS
    jbe .tto_ins_n
    mov eax, TXTAIL_BATCH_RECS
.tto_ins_n:
    mov dword ptr [rsp+96], eax
    imul edx, eax, 12
    mov eax, ecx
    imul rax, rax, 12
    lea rcx, [r15+rax]
    mov rdi, [rip+txtail_recs_fd]
    lea rsi, [rip+txtail_batch_buf]
    call txfmt_pread_exact
    test rax, rax
    js .tto_bad
    xor ecx, ecx
.tto_ins_each:
    cmp ecx, dword ptr [rsp+96]
    jae .tto_ins_next
    imul eax, ecx, 12
    lea rdx, [rip+txtail_batch_buf]
    mov rdi, [rdx+rax]
    bswap rdi
    mov esi, dword ptr [rdx+rax+8]
    push rcx
    call txtail_mem_insert_one
    pop rcx
    inc ecx
    jmp .tto_ins_each
.tto_ins_next:
    mov eax, dword ptr [rsp+96]
    add dword ptr [rsp+88], eax
    jmp .tto_ins_chunk
.tto_ins_done:
    cmp qword ptr [rsp+16], 0
    jne .tto_not_first
    mov [rip+txtail_first_block], rbx
.tto_not_first:
    mov [rip+txtail_last_block], rbx
    lea rdi, [rip+txtail_last_hash]
    lea rsi, [rsp+40]
    mov ecx, 4
    rep movsq
    inc qword ptr [rsp+16]
    mov eax, ebp
    add [rsp+24], rax
    add r14, 48
    imul rax, rbp, 12
    add r15, rax
    jmp .tto_blk_loop

.tto_scan_done:
    mov rax, [rsp+16]
    mov [rip+txtail_block_count], rax
    mov rax, [rsp+24]
    mov [rip+txtail_record_count], rax
    # Truncate any torn crash tail bytes if writable
    cmp qword ptr [rip+txtail_writable], 1
    jne .tto_maybe_close_ro
    cmp r14, [rsp+0]
    je .tto_check_recs_trunc
    mov eax, 77
    mov rdi, [rip+txtail_blocks_fd]
    mov rsi, r14
    syscall
    mov eax, 75
    mov rdi, [rip+txtail_blocks_fd]
    syscall
.tto_check_recs_trunc:
    cmp r15, [rsp+8]
    je .tto_maybe_close_ro
    mov eax, 77
    mov rdi, [rip+txtail_recs_fd]
    mov rsi, r15
    syscall
    mov eax, 75
    mov rdi, [rip+txtail_recs_fd]
    syscall
.tto_maybe_close_ro:
    # When opened for read-only lookup (need_write == 0) and all records fit in
    # the 4.25 MiB arena, close FDs so 0 open FDs are held during serve!
    test r13d, r13d
    jnz .tto_ok
    cmp qword ptr [rip+txtail_mem_base_rec], 0
    jne .tto_ok
    mov rdi, [rip+txtail_blocks_fd]
    call txfmt_close_fd
    mov qword ptr [rip+txtail_blocks_fd], -1
    mov rdi, [rip+txtail_recs_fd]
    call txfmt_close_fd
    mov qword ptr [rip+txtail_recs_fd], -1
    mov qword ptr [rip+txtail_writable], 0
.tto_ok:
    xor eax, eax
    jmp .tto_done
.tto_bad:
    call txtail_close
    mov rax, -1
.tto_done:
    add rsp, 104
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# txtail_ensure_writable() -> rax (0 ok, -1 err)
txtail_ensure_writable:
    cmp qword ptr [rip+txtail_writable], 1
    jne .tew_open
    cmp qword ptr [rip+txtail_blocks_fd], 0
    jl .tew_open
    cmp qword ptr [rip+txtail_recs_fd], 0
    jl .tew_open
    xor eax, eax
    ret
.tew_open:
    sub rsp, 8
    mov rdi, [rip+txtail_blocks_fd]
    call txfmt_close_fd
    mov qword ptr [rip+txtail_blocks_fd], -1
    mov rdi, [rip+txtail_recs_fd]
    call txfmt_close_fd
    mov qword ptr [rip+txtail_recs_fd], -1
    lea rdi, [rip+txtail_blocks_path]
    call txfmt_open_rw_create
    test rax, rax
    js .tew_bad
    mov [rip+txtail_blocks_fd], rax
    lea rdi, [rip+txtail_recs_path]
    call txfmt_open_rw_create
    test rax, rax
    js .tew_bad_b
    mov [rip+txtail_recs_fd], rax
    mov qword ptr [rip+txtail_writable], 1
    xor eax, eax
    add rsp, 8
    ret
.tew_bad_b:
    mov rdi, [rip+txtail_blocks_fd]
    call txfmt_close_fd
    mov qword ptr [rip+txtail_blocks_fd], -1
.tew_bad:
    mov qword ptr [rip+txtail_writable], 0
    mov rax, -1
    add rsp, 8
    ret

# txtail_sync() -> rax (0 ok, -1 err)
txtail_sync:
    cmp qword ptr [rip+txtail_writable], 1
    jne .ts_ok
    mov rdi, [rip+txtail_recs_fd]
    test rdi, rdi
    js .ts_b
    mov eax, 75
    syscall
.ts_b:
    mov rdi, [rip+txtail_blocks_fd]
    test rdi, rdi
    js .ts_ok
    mov eax, 75
    syscall
.ts_ok:
    xor eax, eax
    ret

# txtail_close() -> void
txtail_close:
    sub rsp, 8
    call txtail_sync
    mov rdi, [rip+txtail_blocks_fd]
    call txfmt_close_fd
    mov qword ptr [rip+txtail_blocks_fd], -1
    mov rdi, [rip+txtail_recs_fd]
    call txfmt_close_fd
    mov qword ptr [rip+txtail_recs_fd], -1
    mov rdi, [rip+txtail_arena_ptr]
    test rdi, rdi
    jz .ttc_clear
    mov esi, TXTAIL_ARENA_SIZE
    mov eax, 11
    syscall
.ttc_clear:
    mov qword ptr [rip+txtail_arena_ptr], 0
    mov qword ptr [rip+txtail_writable], 0
    mov qword ptr [rip+txtail_block_count], 0
    mov qword ptr [rip+txtail_record_count], 0
    mov qword ptr [rip+txtail_mem_count], 0
    mov qword ptr [rip+txtail_mem_base_rec], 0
    mov qword ptr [rip+txtail_first_block], 0
    mov qword ptr [rip+txtail_last_block], 0
    add rsp, 8
    ret

# txtail_lookup(rdi=fp64, rsi=out_blocks_u64_ptr, rdx=max_out, rcx=cur_count) -> rax (new_count)
txtail_lookup:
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
    cmp r15, r14
    jae .ttl_done
    mov rbx, [rip+txtail_arena_ptr]
    test rbx, rbx
    jz .ttl_done
    cmp qword ptr [rip+txtail_record_count], 0
    je .ttl_done
    mov rdi, r12
    call txtail_hash_bucket
    mov ebp, dword ptr [rbx+rax*4]
.ttl_chain:
    cmp ebp, -1
    je .ttl_older
    mov eax, ebp
    shl rax, 4
    lea r8, [rbx+TXTAIL_NODES_OFF+rax]
    mov ebp, dword ptr [r8+12]
    cmp [r8], r12
    jne .ttl_chain
    mov eax, dword ptr [r8+8]
    # Deduplicate candidate block number
    xor ecx, ecx
.ttl_dedup:
    cmp rcx, r15
    jae .ttl_add
    cmp [r13+rcx*8], rax
    je .ttl_chain
    inc rcx
    jmp .ttl_dedup
.ttl_add:
    mov [r13+r15*8], rax
    inc r15
    cmp r15, r14
    jae .ttl_done
    jmp .ttl_chain

.ttl_older:
    # Fallback scan if uncompacted tail exceeded 262,144 records
    mov rbp, [rip+txtail_mem_base_rec]
    test rbp, rbp
    jz .ttl_done
    cmp qword ptr [rip+txtail_recs_fd], 0
    jl .ttl_done
    xor ebx, ebx
.ttl_old_chunk:
    cmp rbx, rbp
    jae .ttl_done
    mov rax, rbp
    sub rax, rbx
    cmp rax, TXTAIL_BATCH_RECS
    jbe .ttl_old_n
    mov eax, TXTAIL_BATCH_RECS
.ttl_old_n:
    push rax
    imul rdx, rax, 12
    imul rcx, rbx, 12
    mov rdi, [rip+txtail_recs_fd]
    lea rsi, [rip+txtail_batch_buf]
    call txfmt_pread_exact
    pop r8
    test rax, rax
    js .ttl_done
    xor edx, edx
    lea rsi, [rip+txtail_batch_buf]
.ttl_old_scan:
    cmp rdx, r8
    jae .ttl_old_next
    mov rax, [rsi]
    bswap rax
    cmp rax, r12
    jne .ttl_old_step
    mov eax, dword ptr [rsi+8]
    xor ecx, ecx
.ttl_old_dedup:
    cmp rcx, r15
    jae .ttl_old_push
    cmp [r13+rcx*8], rax
    je .ttl_old_step
    inc rcx
    jmp .ttl_old_dedup
.ttl_old_push:
    mov [r13+r15*8], rax
    inc r15
    cmp r15, r14
    jae .ttl_done
.ttl_old_step:
    add rsi, 12
    inc rdx
    jmp .ttl_old_scan
.ttl_old_next:
    add rbx, r8
    jmp .ttl_old_chunk

.ttl_done:
    mov rax, r15
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# txtail_get_block_entry(rdi=block_idx, rsi=out48) -> rax (0 ok, -1 err)
txtail_get_block_entry:
    push r12
    push r13
    mov r12, rdi
    mov r13, rsi
    cmp r12, [rip+txtail_block_count]
    jae .tgbe_bad
    cmp qword ptr [rip+txtail_blocks_fd], 0
    jge .tgbe_read
    call txtail_ensure_writable
    test rax, rax
    js .tgbe_bad
.tgbe_read:
    imul rcx, r12, 48
    mov rdi, [rip+txtail_blocks_fd]
    mov rsi, r13
    mov edx, 48
    call txfmt_pread_exact
    pop r13
    pop r12
    ret
.tgbe_bad:
    mov rax, -1
    pop r13
    pop r12
    ret

# txtail_rewind_to_block(rdi=first_removed_block_num) -> rax (0 ok, -1 err)
# Removes all tail blocks with block_num >= first_removed_block_num.
txtail_rewind_to_block:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 56
    mov r12, rdi
    cmp qword ptr [rip+txtail_block_count], 0
    je .trw_ok
    cmp r12, [rip+txtail_last_block]
    ja .trw_ok
    call txtail_ensure_writable
    test rax, rax
    js .trw_bad
    mov r13, [rip+txtail_block_count]
    mov r14, [rip+txtail_record_count]
.trw_back:
    test r13, r13
    jz .trw_truncate_all
    lea rdi, [r13-1]
    mov rsi, rsp
    call txtail_get_block_entry
    test rax, rax
    js .trw_bad
    mov rax, [rsp]
    cmp rax, r12
    jb .trw_found_keep
    mov eax, dword ptr [rsp+40]
    sub r14, rax
    dec r13
    jmp .trw_back

.trw_truncate_all:
    xor r13d, r13d
    xor r14d, r14d
    mov qword ptr [rip+txtail_first_block], 0
    mov qword ptr [rip+txtail_last_block], 0
    lea rdi, [rip+txtail_last_hash]
    xor eax, eax
    mov ecx, 4
    rep stosq
    jmp .trw_apply_trunc

.trw_found_keep:
    mov rax, [rsp]
    mov [rip+txtail_last_block], rax
    lea rdi, [rip+txtail_last_hash]
    lea rsi, [rsp+8]
    mov ecx, 4
    rep movsq

.trw_apply_trunc:
    imul rsi, r13, 48
    mov rdi, [rip+txtail_blocks_fd]
    mov eax, 77
    syscall
    test rax, rax
    js .trw_bad
    imul rsi, r14, 12
    mov rdi, [rip+txtail_recs_fd]
    mov eax, 77
    syscall
    test rax, rax
    js .trw_bad
    call txtail_sync
    mov [rip+txtail_block_count], r13
    mov [rip+txtail_record_count], r14
    # Update in-memory hash table by O(1) LIFO pop if within arena window
    mov rax, [rip+txtail_mem_base_rec]
    cmp r14, rax
    jb .trw_reload_mem
    mov r15, r14
    sub r15, rax
    mov rbx, [rip+txtail_arena_ptr]
    mov rbp, [rip+txtail_mem_count]
.trw_pop_loop:
    cmp rbp, r15
    jbe .trw_pop_done
    dec rbp
    mov rax, rbp
    shl rax, 4
    lea r8, [rbx+TXTAIL_NODES_OFF+rax]
    mov rdi, [r8]
    push r8
    call txtail_hash_bucket
    pop r8
    mov ecx, dword ptr [r8+12]
    mov dword ptr [rbx+rax*4], ecx
    jmp .trw_pop_loop
.trw_pop_done:
    mov [rip+txtail_mem_count], r15
    jmp .trw_ok

.trw_reload_mem:
    call txtail_mem_clear
    xor ebx, ebx
.trw_rel_chunk:
    cmp rbx, r14
    jae .trw_ok
    mov rax, r14
    sub rax, rbx
    cmp rax, TXTAIL_BATCH_RECS
    jbe .trw_rel_n
    mov eax, TXTAIL_BATCH_RECS
.trw_rel_n:
    mov r15, rax
    imul rdx, rax, 12
    imul rcx, rbx, 12
    mov rdi, [rip+txtail_recs_fd]
    lea rsi, [rip+txtail_batch_buf]
    call txfmt_pread_exact
    test rax, rax
    js .trw_bad
    xor ebp, ebp
.trw_rel_each:
    cmp rbp, r15
    jae .trw_rel_next
    imul rax, rbp, 12
    lea rdx, [rip+txtail_batch_buf]
    mov rdi, [rdx+rax]
    bswap rdi
    mov esi, dword ptr [rdx+rax+8]
    call txtail_mem_insert_one
    inc rbp
    jmp .trw_rel_each
.trw_rel_next:
    add rbx, r15
    jmp .trw_rel_chunk

.trw_ok:
    xor eax, eax
    jmp .trw_done
.trw_bad:
    mov rax, -1
.trw_done:
    add rsp, 56
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# txtail_append_block(rdi=block_num, rsi=block_hash32, rdx=tx_hashes_ptr, rcx=tx_count) -> rax (0 ok, -1 err)
txtail_append_block:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 72
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
    mov rax, 0xffffffff
    cmp r12, rax
    ja .tab_bad
    cmp r15, 65536
    ja .tab_bad
    call txtail_ensure_writable
    test rax, rax
    js .tab_bad
    cmp qword ptr [rip+txtail_block_count], 0
    je .tab_ready
    cmp r12, [rip+txtail_last_block]
    ja .tab_check_cont
    jb .tab_rewind
    # block_num == txtail_last_block: check idempotent duplicate
    mov rdi, r13
    lea rsi, [rip+txtail_last_hash]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jnz .tab_ok
.tab_rewind:
    mov rdi, r12
    call txtail_rewind_to_block
    test rax, rax
    js .tab_bad
    cmp qword ptr [rip+txtail_block_count], 0
    je .tab_ready
.tab_check_cont:
    mov rax, [rip+txtail_last_block]
    inc rax
    cmp r12, rax
    jne .tab_bad

.tab_ready:
    # Prepare 48-byte tail_blocks.log entry in [rsp+0..47]
    mov [rsp+0], r12
    lea rdi, [rsp+8]
    mov rsi, r13
    mov ecx, 4
    rep movsq
    mov dword ptr [rsp+40], r15d
    mov rdi, rsp
    mov esi, 44
    xor edx, edx
    call crc32_ieee
    mov dword ptr [rsp+56], eax
    # Write tx_count * 12 records to tail.log in chunks
    mov rax, [rip+txtail_record_count]
    imul rax, rax, 12
    mov [rsp+48], rax
    xor ebx, ebx
.tab_write_chunk:
    cmp rbx, r15
    jae .tab_write_hdr
    mov rax, r15
    sub rax, rbx
    cmp rax, TXTAIL_BATCH_RECS
    jbe .tab_chunk_n
    mov eax, TXTAIL_BATCH_RECS
.tab_chunk_n:
    mov rbp, rax
    xor ecx, ecx
    lea rdi, [rip+txtail_batch_buf]
    mov rax, rbx
    shl rax, 5
    lea rsi, [r14+rax]
.tab_pack_loop:
    cmp rcx, rbp
    jae .tab_packed
    mov rax, [rsi]
    mov [rdi], rax
    mov dword ptr [rdi+8], r12d
    add rsi, 32
    add rdi, 12
    inc rcx
    jmp .tab_pack_loop
.tab_packed:
    lea rdi, [rip+txtail_batch_buf]
    imul rsi, rbp, 12
    mov edx, dword ptr [rsp+56]
    call crc32_ieee
    mov dword ptr [rsp+56], eax
    mov rdi, [rip+txtail_recs_fd]
    lea rsi, [rip+txtail_batch_buf]
    imul rdx, rbp, 12
    mov rcx, [rsp+48]
    call txfmt_pwrite_exact
    test rax, rax
    js .tab_bad
    imul rax, rbp, 12
    add [rsp+48], rax
    add rbx, rbp
    jmp .tab_write_chunk

.tab_write_hdr:
    mov eax, dword ptr [rsp+56]
    mov dword ptr [rsp+44], eax
    mov rax, [rip+txtail_block_count]
    imul rcx, rax, 48
    mov rdi, [rip+txtail_blocks_fd]
    mov rsi, rsp
    mov edx, 48
    call txfmt_pwrite_exact
    test rax, rax
    js .tab_bad
    # Update in-memory hash table
    xor ebx, ebx
.tab_mem_loop:
    cmp rbx, r15
    jae .tab_commit_meta
    mov rax, rbx
    shl rax, 5
    mov rdi, [r14+rax]
    bswap rdi
    mov esi, r12d
    call txtail_mem_insert_one
    inc rbx
    jmp .tab_mem_loop

.tab_commit_meta:
    cmp qword ptr [rip+txtail_block_count], 0
    jne .tab_not_first
    mov [rip+txtail_first_block], r12
.tab_not_first:
    inc qword ptr [rip+txtail_block_count]
    add [rip+txtail_record_count], r15
    mov [rip+txtail_last_block], r12
    lea rdi, [rip+txtail_last_hash]
    lea rsi, [rsp+8]
    mov ecx, 4
    rep movsq
.tab_ok:
    xor eax, eax
    jmp .tab_done
.tab_bad:
    mov rax, -1
.tab_done:
    add rsp, 72
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# txtail_reset_empty() -> rax (0 ok, -1 err)
txtail_reset_empty:
    sub rsp, 8
    call txtail_ensure_writable
    test rax, rax
    js .tre_done
    mov eax, 77
    mov rdi, [rip+txtail_blocks_fd]
    xor esi, esi
    syscall
    test rax, rax
    js .tre_bad
    mov eax, 77
    mov rdi, [rip+txtail_recs_fd]
    xor esi, esi
    syscall
    test rax, rax
    js .tre_bad
    call txtail_sync
    call txtail_mem_clear
    mov qword ptr [rip+txtail_block_count], 0
    mov qword ptr [rip+txtail_record_count], 0
    mov qword ptr [rip+txtail_first_block], 0
    mov qword ptr [rip+txtail_last_block], 0
    lea rdi, [rip+txtail_last_hash]
    xor eax, eax
    mov ecx, 4
    rep stosq
    xor eax, eax
    add rsp, 8
    ret
.tre_bad:
    mov rax, -1
.tre_done:
    add rsp, 8
    ret

# Strong ABI hook: txindex_on_confirmed_block(rdi=block_num, rsi=block_hash32, rdx=tx_hashes_ptr, rcx=tx_count) -> rax
txindex_on_confirmed_block:
    cmp qword ptr [rip+txidx_open_flag], 1
    jne .tocb_noop
    cmp qword ptr [rip+fp_cfg_tx_index_tail], 1
    jne .tocb_noop
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 56
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
    test r13, r13
    jz .tocb_bad
    test r15, r15
    jz .tocb_check_reorg
    test r14, r14
    jz .tocb_bad
.tocb_check_reorg:
    # Check if block_num == txtail_last_block + 1 and current decoded block_header
    # indicates a parentHash mismatch against txtail_last_hash.
    cmp qword ptr [rip+txtail_block_count], 0
    je .tocb_append
    mov rax, [rip+txtail_last_block]
    inc rax
    cmp r12, rax
    jne .tocb_append
    cmp qword ptr [rip+block_valid], 1
    jne .tocb_append
    cmp [rip+block_number], r12
    jne .tocb_append
    mov rdi, r13
    lea rsi, [rip+block_hash]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jz .tocb_append
    mov rdi, [rip+block_fields]
    lea rsi, [rip+txtail_last_hash]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jnz .tocb_append
    # Parent hash diverged! Snapshot caller's args before touching peer block_* buffers
    lea rdi, [rsp]
    mov rsi, r13
    mov ecx, 4
    rep movsq
    mov rbp, r15
    shl rbp, 5
    xor ebx, ebx
    test rbp, rbp
    jz .tocb_reorg_sync
    mov eax, 9
    xor edi, edi
    mov rsi, rbp
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    syscall
    cmp rax, -4095
    jae .tocb_bad
    mov rbx, rax
    mov rdi, rbx
    mov rsi, r14
    mov rcx, rbp
    rep movsb
.tocb_reorg_sync:
    lea rdi, [r12-1]
    call txtail_sync_peer_ancestors
    test rax, rax
    js .tocb_free_snap_bad
    mov rdi, r12
    mov rsi, rsp
    mov rdx, rbx
    mov rcx, r15
    call txtail_append_block
    mov r12, rax
    test rbx, rbx
    jz .tocb_after_snap
    mov rdi, rbx
    mov rsi, rbp
    mov eax, 11
    syscall
.tocb_after_snap:
    test r12, r12
    js .tocb_bad
    call txtail_sync
    xor eax, eax
    jmp .tocb_ret
.tocb_free_snap_bad:
    test rbx, rbx
    jz .tocb_bad
    mov rdi, rbx
    mov rsi, rbp
    mov eax, 11
    syscall
    jmp .tocb_bad

.tocb_append:
    mov rdi, r12
    mov rsi, r13
    mov rdx, r14
    mov rcx, r15
    call txtail_append_block
    test rax, rax
    js .tocb_bad
    call txtail_sync
    xor eax, eax
    jmp .tocb_ret
.tocb_bad:
    mov rax, -1
.tocb_ret:
    add rsp, 56
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.tocb_noop:
    xor eax, eax
    ret

# txtail_sync_peer_ancestors(rdi=target_last_block) -> rax (0 ok, -1 err)
# Walks tail_blocks.log backwards to common ancestor on peer, rewinds, and replays up to target_last_block.
.global txtail_sync_peer_ancestors
txtail_sync_peer_ancestors:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 64
    mov r12, rdi
.tspa_walk:
    mov r13, [rip+txtail_block_count]
    test r13, r13
    jz .tspa_done
    lea rdi, [r13-1]
    mov rsi, rsp
    call txtail_get_block_entry
    test rax, rax
    js .tspa_bad
    mov r14, [rsp]
    cmp r14, r12
    ja .tspa_rewind_one
    cmp qword ptr [rip+chain_active], 1
    jne .tspa_try_pool_hdr
    cmp qword ptr [rip+peer_fd], 0
    jge .tspa_remote_hdr
.tspa_try_pool_hdr:
    call pool_active_count
    test rax, rax
    jz .tspa_remote_hdr
    mov rdi, r14
    call pool_fetch_block_by_number
    cmp rax, 1
    je .tspa_cmp_hdr
    test rax, rax
    jz .tspa_rewind_one
    jmp .tspa_bad
.tspa_remote_hdr:
    mov rdi, r14
    call block_by_number_remote
    test rax, rax
    js .tspa_bad
    jz .tspa_rewind_one
.tspa_cmp_hdr:
    lea rdi, [rsp+8]
    lea rsi, [rip+block_hash]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jnz .tspa_replay
.tspa_rewind_one:
    mov rdi, r14
    call txtail_rewind_to_block
    test rax, rax
    js .tspa_bad
    jmp .tspa_walk

.tspa_replay:
    mov rbx, [rip+txtail_last_block]
    inc rbx
.tspa_replay_loop:
    cmp rbx, r12
    ja .tspa_done
    cmp qword ptr [rip+chain_active], 1
    jne .tspa_try_pool_rep
    cmp qword ptr [rip+peer_fd], 0
    jge .tspa_rep_remote
.tspa_try_pool_rep:
    call pool_active_count
    test rax, rax
    jz .tspa_rep_remote
    mov rdi, rbx
    call pool_fetch_block_by_number
    cmp rax, 1
    je .tspa_rep_body
    test rax, rax
    jz .tspa_done
    jmp .tspa_bad
.tspa_rep_remote:
    mov rdi, rbx
    call block_by_number_remote
    test rax, rax
    js .tspa_bad
    jz .tspa_done
.tspa_rep_body:
    cmp qword ptr [rip+block_body_valid], 1
    je .tspa_rep_append
    call block_body
    test eax, eax
    js .tspa_bad
.tspa_rep_append:
    mov rdi, rbx
    lea rsi, [rip+block_hash]
    lea rdx, [rip+block_tx_hashes]
    mov rcx, [rip+block_tx_count]
    call txtail_append_block
    test rax, rax
    js .tspa_bad
    inc rbx
    jmp .tspa_replay_loop

.tspa_done:
    xor eax, eax
    jmp .tspa_ret
.tspa_bad:
    mov rax, -1
.tspa_ret:
    add rsp, 64
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

.section .rodata
txtail_blocks_name: .asciz "tail_blocks.log"
txtail_recs_name:   .asciz "tail.log"

.section .data
.balign 8
.global txtail_blocks_fd, txtail_recs_fd
txtail_blocks_fd: .quad -1
txtail_recs_fd:   .quad -1

.section .bss
.balign 16
.global txtail_arena_ptr, txtail_writable
.global txtail_block_count, txtail_record_count
.global txtail_first_block, txtail_last_block, txtail_last_hash
txtail_arena_ptr:    .quad 0
txtail_writable:     .quad 0
txtail_block_count:  .quad 0
txtail_record_count: .quad 0
txtail_mem_count:    .quad 0
txtail_mem_base_rec: .quad 0
txtail_first_block:  .quad 0
txtail_last_block:   .quad 0
txtail_last_hash:    .skip 32
txtail_blocks_path:  .skip 4096
txtail_recs_path:    .skip 4096
txtail_batch_buf:    .skip TXTAIL_BATCH_RECS * 12

.section .note.GNU-stack,"",@progbits
