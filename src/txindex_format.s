.intel_syntax noprefix

# Compact Zero-DB On-Disk Inverted Tx-Hash Index Format & File I/O Primitives
#
# Directory layout (--tx-index DIR):
#   manifest.bin (64 bytes):
#     0..8   : magic "FPTXIDX1"
#     8..12  : version = 1 (u32 LE)
#     12..16 : chain_id = 137 (u32 LE)
#     16..20 : shard_count = 256 (u32 LE)
#     20..24 : bucket_bits = 8..22, default 16 (u32 LE)
#     24..32 : base_start_block (u64 LE)
#     32..40 : base_end_block_excl (u64 LE)
#     40..48 : total_records (u64 LE)
#     48..52 : flags (u32 LE)
#     52..56 : header_crc32 = crc32_ieee(manifest[0..52], 52, 0) (u32 LE)
#     56..64 : reserved = 0 (8B)
#
#   shards/shard_XX.idx (00..ff lowercase hex):
#     0..8   : magic "FPSHRD01"
#     8..12  : shard_id (u32 LE, 0..255)
#     12..16 : bucket_count = 1 << (bucket_bits - 8) (u32 LE)
#     16..20 : record_count (u32 LE)
#     20..24 : payload_crc32 = crc32_ieee(offsets + records) (u32 LE)
#     24..28 : header_crc32 = crc32_ieee(header[0..24], 24, 0) (u32 LE)
#     28..32 : reserved = 0 (u32 LE)
#     32 .. 32+(bucket_count+1)*4 : u32 LE record offsets (monotonic 0..record_count)
#     32+(bucket_count+1)*4 .. end: sorted 12-byte records (fp64_be[8], block_u32_le[4])
#
#   tail_blocks.log (48 bytes per confirmed block):
#     0..8   : block_num (u64 LE)
#     8..40  : block_hash (32B)
#     40..44 : tx_count (u32 LE)
#     44..48 : entry_crc32 = crc32_ieee(tail_recs[tx_count*12], crc32_ieee(entry[0..44], 44, 0))
#
#   tail.log (12 bytes per tx record):
#     0..8   : fingerprint64 (txhash32[0..8], big-endian u64 bytes)
#     8..12  : block_num (u32 LE)

.section .text
.global txfmt_c_strlen, txfmt_join_path, txfmt_shard_path
.global txfmt_open_ro, txfmt_open_rw_existing, txfmt_open_rw_create, txfmt_open_trunc
.global txfmt_close_fd, txfmt_file_size
.global txfmt_pread_exact, txfmt_pwrite_exact, txfmt_write_all
.global txfmt_atomic_write, txfmt_fsync_dir
.global txfmt_local_bucket, txfmt_manifest_encode, txfmt_manifest_validate
.global txfmt_shard_validate

# txfmt_c_strlen(rdi=cstr) -> rax
txfmt_c_strlen:
    xor eax, eax
    test rdi, rdi
    jz .strlen_done
.strlen_loop:
    cmp byte ptr [rdi+rax], 0
    je .strlen_done
    inc rax
    jmp .strlen_loop
.strlen_done:
    ret

# txfmt_join_path(rdi=dir_cstr, rsi=rel_cstr, rdx=out_buf, rcx=out_cap) -> rax (len or -1)
txfmt_join_path:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
    test r12, r12
    jz .jp_bad
    test r13, r13
    jz .jp_bad
    test r14, r14
    jz .jp_bad
    mov rdi, r12
    call txfmt_c_strlen
    test rax, rax
    jz .jp_bad
    mov rbx, rax
.jp_trim:
    cmp rbx, 1
    jbe .jp_rel
    cmp byte ptr [r12+rbx-1], 47
    jne .jp_rel
    dec rbx
    jmp .jp_trim
.jp_rel:
    mov rdi, r13
    call txfmt_c_strlen
    test rax, rax
    jz .jp_bad
    lea rdx, [rbx+rax+2]
    cmp rdx, r15
    ja .jp_bad
    mov r8, rax
    mov rdi, r14
    mov rsi, r12
    mov rcx, rbx
    rep movsb
    cmp byte ptr [rdi-1], 47
    je .jp_copy_rel
    mov byte ptr [rdi], 47
    inc rdi
.jp_copy_rel:
    mov rsi, r13
    mov rcx, r8
    rep movsb
    mov byte ptr [rdi], 0
    mov rax, rdi
    sub rax, r14
    jmp .jp_done
.jp_bad:
    mov rax, -1
.jp_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# txfmt_shard_path(rdi=dir_cstr, esi=shard_id, edx=is_tmp, rcx=out_buf, r8=out_cap) -> rax (len or -1)
txfmt_shard_path:
    push r12
    push r13
    push r14
    sub rsp, 32
    mov r12, rdi
    mov r13, rcx
    mov r14, r8
    cmp esi, 255
    ja .sp_bad
    mov rdi, rsp
    push rsi
    push rdx
    lea rsi, [rip+txfmt_shard_prefix]
    mov ecx, 13
    rep movsb
    pop rdx
    pop rsi
    lea r9, [rip+txfmt_hex_chars]
    mov eax, esi
    shr eax, 4
    and eax, 15
    mov al, [r9+rax]
    mov [rsp+13], al
    mov eax, esi
    and eax, 15
    mov al, [r9+rax]
    mov [rsp+14], al
    mov dword ptr [rsp+15], 0x7864692e
    test edx, edx
    jnz .sp_tmp
    mov byte ptr [rsp+19], 0
    jmp .sp_join
.sp_tmp:
    mov dword ptr [rsp+19], 0x706d742e
    mov byte ptr [rsp+23], 0
.sp_join:
    mov rdi, r12
    mov rsi, rsp
    mov rdx, r13
    mov rcx, r14
    call txfmt_join_path
    jmp .sp_done
.sp_bad:
    mov rax, -1
.sp_done:
    add rsp, 32
    pop r14
    pop r13
    pop r12
    ret

# EINTR-safe openat helpers
txfmt_open_ro:
    mov rsi, rdi
    mov edi, -100
    mov edx, 0x80000
    xor r10d, r10d
.oro_retry:
    mov eax, 257
    syscall
    cmp rax, -4
    je .oro_retry
    ret

txfmt_open_rw_existing:
    mov rsi, rdi
    mov edi, -100
    mov edx, 0x80002
    xor r10d, r10d
.orwe_retry:
    mov eax, 257
    syscall
    cmp rax, -4
    je .orwe_retry
    ret

txfmt_open_rw_create:
    mov rsi, rdi
    mov edi, -100
    mov edx, 0x80042
    mov r10d, 0644
.orwc_retry:
    mov eax, 257
    syscall
    cmp rax, -4
    je .orwc_retry
    ret

txfmt_open_trunc:
    mov rsi, rdi
    mov edi, -100
    mov edx, 0x80242
    mov r10d, 0644
.ot_retry:
    mov eax, 257
    syscall
    cmp rax, -4
    je .ot_retry
    ret

txfmt_close_fd:
    test edi, edi
    js .cfd_done
    mov eax, 3
    syscall
.cfd_done:
    ret

# txfmt_file_size(edi=fd) -> rax (size >= 0 or -1)
txfmt_file_size:
    push r12
    push r13
    mov r12d, edi
    mov eax, 8
    mov edi, r12d
    xor esi, esi
    mov edx, 2
    syscall
    test rax, rax
    js .fs_bad
    mov r13, rax
    mov eax, 8
    mov edi, r12d
    xor esi, esi
    xor edx, edx
    syscall
    test rax, rax
    js .fs_bad
    mov rax, r13
    jmp .fs_done
.fs_bad:
    mov rax, -1
.fs_done:
    pop r13
    pop r12
    ret

# txfmt_pread_exact(edi=fd, rsi=buf, rdx=len, rcx=offset) -> rax (0 ok, -1 err)
txfmt_pread_exact:
    push r12
    push r13
    push r14
    push r15
    mov r12d, edi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
.pre_loop:
    test r14, r14
    jz .pre_ok
    mov eax, 17
    mov edi, r12d
    mov rsi, r13
    mov rdx, r14
    mov r10, r15
    syscall
    cmp rax, -4
    je .pre_loop
    test rax, rax
    jle .pre_bad
    add r13, rax
    add r15, rax
    sub r14, rax
    jmp .pre_loop
.pre_ok:
    xor eax, eax
    jmp .pre_done
.pre_bad:
    mov rax, -1
.pre_done:
    pop r15
    pop r14
    pop r13
    pop r12
    ret

# txfmt_pwrite_exact(edi=fd, rsi=buf, rdx=len, rcx=offset) -> rax (0 ok, -1 err)
txfmt_pwrite_exact:
    push r12
    push r13
    push r14
    push r15
    mov r12d, edi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
.pwe_loop:
    test r14, r14
    jz .pwe_ok
    mov eax, 18
    mov edi, r12d
    mov rsi, r13
    mov rdx, r14
    mov r10, r15
    syscall
    cmp rax, -4
    je .pwe_loop
    test rax, rax
    jle .pwe_bad
    add r13, rax
    add r15, rax
    sub r14, rax
    jmp .pwe_loop
.pwe_ok:
    xor eax, eax
    jmp .pwe_done
.pwe_bad:
    mov rax, -1
.pwe_done:
    pop r15
    pop r14
    pop r13
    pop r12
    ret

# txfmt_write_all(edi=fd, rsi=buf, rdx=len) -> rax (0 ok, -1 err)
txfmt_write_all:
    push r12
    push r13
    push r14
    mov r12d, edi
    mov r13, rsi
    mov r14, rdx
.wa_loop:
    test r14, r14
    jz .wa_ok
    mov eax, 1
    mov edi, r12d
    mov rsi, r13
    mov rdx, r14
    syscall
    cmp rax, -4
    je .wa_loop
    test rax, rax
    jle .wa_bad
    add r13, rax
    sub r14, rax
    jmp .wa_loop
.wa_ok:
    xor eax, eax
    jmp .wa_done
.wa_bad:
    mov rax, -1
.wa_done:
    pop r14
    pop r13
    pop r12
    ret

# txfmt_atomic_write(rdi=tmp_path, rsi=final_path, rdx=buf, rcx=len) -> rax (0 ok, -1 err)
txfmt_atomic_write:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
    call txfmt_open_trunc
    test rax, rax
    js .aw_fail_no_fd
    mov ebx, eax
    mov edi, ebx
    mov rsi, r14
    mov rdx, r15
    call txfmt_write_all
    test rax, rax
    js .aw_fail_fd
    mov eax, 74
    mov edi, ebx
    syscall
    test rax, rax
    js .aw_fail_fd
    mov edi, ebx
    call txfmt_close_fd
    mov eax, 82
    mov rdi, r12
    mov rsi, r13
    syscall
    test rax, rax
    js .aw_fail_unlink
    xor eax, eax
    jmp .aw_done
.aw_fail_fd:
    mov edi, ebx
    call txfmt_close_fd
.aw_fail_unlink:
    mov eax, 87
    mov rdi, r12
    syscall
.aw_fail_no_fd:
    mov rax, -1
.aw_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# txfmt_fsync_dir(rdi=dir_path) -> rax (0 ok, -1 err)
txfmt_fsync_dir:
    push r12
    call txfmt_open_ro
    test rax, rax
    js .fsd_bad
    mov r12d, eax
    mov eax, 74
    mov edi, r12d
    syscall
    push rax
    mov edi, r12d
    call txfmt_close_fd
    pop rax
    test rax, rax
    js .fsd_bad
    xor eax, eax
    pop r12
    ret
.fsd_bad:
    mov rax, -1
    pop r12
    ret

# txfmt_local_bucket(rdi=fp64, esi=bucket_bits) -> eax
# Assumes 8 <= bucket_bits <= 22.
txfmt_local_bucket:
    mov ecx, 64
    sub ecx, esi
    mov rax, rdi
    shr rax, cl
    mov ecx, esi
    sub ecx, 8
    mov edx, 1
    shl edx, cl
    dec edx
    and eax, edx
    ret

# txfmt_manifest_encode(rdi=buf64, esi=bucket_bits, rdx=base_start, rcx=base_end_excl, r8=total_records, r9d=flags)
txfmt_manifest_encode:
    push r12
    mov r12, rdi
    xor eax, eax
    push rcx
    mov ecx, 8
    rep stosq
    pop rcx
    mov rax, [rip+txfmt_manifest_magic]
    mov [r12], rax
    mov dword ptr [r12+8], 1
    mov dword ptr [r12+12], 137
    mov dword ptr [r12+16], 256
    mov dword ptr [r12+20], esi
    mov [r12+24], rdx
    mov [r12+32], rcx
    mov [r12+40], r8
    mov dword ptr [r12+48], r9d
    mov rdi, r12
    mov esi, 52
    xor edx, edx
    call crc32_ieee
    mov dword ptr [r12+52], eax
    pop r12
    ret

# txfmt_manifest_validate(rdi=buf64) -> rax (0 ok, -1 invalid)
txfmt_manifest_validate:
    push r12
    mov r12, rdi
    test r12, r12
    jz .mv_bad
    mov rax, [rip+txfmt_manifest_magic]
    cmp [r12], rax
    jne .mv_bad
    cmp dword ptr [r12+8], 1
    jne .mv_bad
    cmp dword ptr [r12+12], 137
    jne .mv_bad
    cmp dword ptr [r12+16], 256
    jne .mv_bad
    mov eax, dword ptr [r12+20]
    cmp eax, 8
    jb .mv_bad
    cmp eax, 22
    ja .mv_bad
    mov rax, [r12+24]
    cmp [r12+32], rax
    jb .mv_bad
    cmp qword ptr [r12+56], 0
    jne .mv_bad
    mov rdi, r12
    mov esi, 52
    xor edx, edx
    call crc32_ieee
    cmp eax, dword ptr [r12+52]
    jne .mv_bad
    xor eax, eax
    pop r12
    ret
.mv_bad:
    mov rax, -1
    pop r12
    ret

# txfmt_shard_validate(rdi=map_ptr, rsi=map_size, edx=expected_shard_id, ecx=expected_bucket_count, r8d=verify_payload_crc)
# -> rax (record_count >= 0 or -1 invalid)
txfmt_shard_validate:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13, rsi
    mov r14d, edx
    mov r15d, ecx
    mov ebx, r8d
    test r12, r12
    jz .sv_bad
    cmp r13, 36
    jb .sv_bad
    mov rax, [rip+txfmt_shard_magic]
    cmp [r12], rax
    jne .sv_bad
    cmp dword ptr [r12+8], r14d
    jne .sv_bad
    cmp dword ptr [r12+12], r15d
    jne .sv_bad
    cmp dword ptr [r12+28], 0
    jne .sv_bad
    mov rdi, r12
    mov esi, 24
    xor edx, edx
    call crc32_ieee
    cmp eax, dword ptr [r12+24]
    jne .sv_bad
    mov eax, dword ptr [r12+16]
    mov r14, rax
    lea rcx, [r15+1]
    shl rcx, 2
    imul rax, r14, 12
    add rax, rcx
    add rax, 32
    cmp rax, r13
    jne .sv_bad
    cmp dword ptr [r12+32], 0
    jne .sv_bad
    mov eax, dword ptr [r12+32+r15*4]
    cmp rax, r14
    jne .sv_bad
    test ebx, ebx
    jz .sv_ok
    lea rdi, [r12+32]
    lea rsi, [r13-32]
    xor edx, edx
    call crc32_ieee
    cmp eax, dword ptr [r12+20]
    jne .sv_bad
    xor ecx, ecx
    lea rdx, [r12+32]
.sv_mono:
    cmp ecx, r15d
    jae .sv_ok
    mov eax, dword ptr [rdx+rcx*4]
    cmp eax, dword ptr [rdx+rcx*4+4]
    ja .sv_bad
    inc ecx
    jmp .sv_mono
.sv_ok:
    mov rax, r14
    jmp .sv_done
.sv_bad:
    mov rax, -1
.sv_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.section .rodata
.balign 8
.global txfmt_manifest_magic, txfmt_shard_magic
txfmt_manifest_magic: .ascii "FPTXIDX1"
txfmt_shard_magic:    .ascii "FPSHRD01"
txfmt_shard_prefix:   .ascii "shards/shard_"
txfmt_hex_chars:      .ascii "0123456789abcdef"

.section .note.GNU-stack,"",@progbits
