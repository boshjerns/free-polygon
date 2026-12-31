.intel_syntax noprefix
# Transaction-scoped journaled EVM host. No filesystem/network/runtime library.
# Public interfaces: private/evm-host-status.md and private/evm-abi.md.
.section .text
.global evm_host_new, evm_host_free, evm_host_snapshot, evm_host_rollback
.global evm_host_alloc, evm_host_journal, evm_host_account, evm_host_code
.global evm_host_account_access, evm_host_storage_access
.global evm_host_get_balance, evm_host_get_code_size, evm_host_get_code_hash
.global evm_host_copy_code, evm_host_is_empty, evm_host_get_storage
.global evm_host_set_storage, evm_host_get_transient, evm_host_set_transient
.global evm_host_emit_log, evm_host_get_block_hash

# Host offsets: size8, bump10, backend18, backend-vtable20, env28, revision30,
# frame-memory38, step-limit40, code-limit48, accounts50, storage58, transient60,
# journal68, log-head70, log-count78. Header 256 bytes.
# Account record: next0,address8[20],exists20,nonce28,balance30[32],storage50[32],
# codehash70[32],codeptr90,codelen98(-1=unloaded),warm a0,created a8,deleted b0,
# touched b8. Size192.
# Storage record: next0,account8,key10[32],current30[32],original50[32],warm70.

evm_host_new:
    push r12
    mov r12, rdi
    mov rsi, [r12+32]
    test rsi, rsi
    jnz .ehn_size
    mov esi, 16777216
.ehn_size:
    cmp rsi, 4096
    jb .ehn_fail
    cmp rsi, 268435456
    ja .ehn_fail
    add rsi, 4095
    and rsi, -4096
    xor edi, edi
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
    cmp rax, -4095
    jae .ehn_fail
    mov qword ptr [rax], 0x45564d48
    mov [rax+8], rsi
    mov qword ptr [rax+16], 256
    mov rdx, [r12]
    mov [rax+24], rdx
    mov rdx, [r12+8]
    mov [rax+32], rdx
    mov rdx, [r12+16]
    mov [rax+40], rdx
    mov rdx, [r12+24]
    mov [rax+48], rdx
    mov rdx, [r12+40]
    mov [rax+56], rdx
    mov rdx, [r12+48]
    mov [rax+64], rdx
    mov rdx, [r12+56]
    test rdx, rdx
    jnz .ehn_code
    mov edx, 32768
.ehn_code:
    mov [rax+72], rdx
    pop r12
    ret
.ehn_fail:
    xor eax, eax
    pop r12
    ret

evm_host_free:
    test rdi, rdi
    jz .ehf_done
    mov rsi, [rdi+8]
    mov eax, 11
    syscall
.ehf_done:
    ret

# alloc(host,size): 16-byte aligned zero-initialized arena allocation, or NULL.
evm_host_alloc:
    add rsi, 15
    jc .eha_fail
    and rsi, -16
    mov rax, [rdi+16]
    mov rdx, rax
    add rdx, rsi
    jc .eha_fail
    cmp rdx, [rdi+8]
    ja .eha_fail
    mov [rdi+16], rdx
    add rax, rdi
    ret
.eha_fail:
    xor eax, eax
    ret

# journal(host,destination,length): save old bytes before a mutation.
evm_host_journal:
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    lea rsi, [rdx+24]
    cmp rsi, rdx
    jb .ehj_fail
    call evm_host_alloc
    test rax, rax
    jz .ehj_fail
    mov rdx, [r12+104]
    mov [rax], rdx
    mov [rax+8], r13
    mov [rax+16], r14
    mov [r12+104], rax
    lea rdi, [rax+24]
    mov rsi, r13
    mov rcx, r14
    rep movsb
    xor eax, eax
    jmp .ehj_done
.ehj_fail:
    mov eax, 67
.ehj_done:
    pop r14
    pop r13
    pop r12
    ret

evm_host_snapshot:
    mov rax, [rdi+104]
    ret

# Only markers obtained from this host's active journal are valid.
evm_host_rollback:
    mov r8, rdi
    mov r9, rsi
    mov rax, [r8+104]
.ehr_validate:
    cmp rax, r9
    je .ehr_begin
    test rax, rax
    jz .ehr_bad
    mov rax, [rax]
    jmp .ehr_validate
.ehr_begin:
    mov r10, [r8+104]
.ehr_loop:
    cmp r10, r9
    je .ehr_done
    mov rdi, [r10+8]
    mov rcx, [r10+16]
    lea rsi, [r10+24]
    rep movsb
    mov r10, [r10]
    jmp .ehr_loop
.ehr_done:
    mov [r8+104], r9
    xor eax, eax
    ret
.ehr_bad:
    mov eax, 70
    ret

# account(host,address)->rax cached record, rdx status.
evm_host_account:
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rsi
    mov rax, [r12+80]
.ehac_find:
    test rax, rax
    jz .ehac_fetch
    mov rdx, [r13]
    cmp [rax+8], rdx
    jne .ehac_next
    mov rdx, [r13+8]
    cmp [rax+16], rdx
    jne .ehac_next
    mov edx, [r13+16]
    cmp [rax+24], edx
    je .ehac_ok
.ehac_next:
    mov rax, [rax]
    jmp .ehac_find
.ehac_fetch:
    mov esi, 192
    call evm_host_alloc
    test rax, rax
    jz .ehac_memory
    mov r14, rax
    lea rdi, [rax+8]
    mov rsi, r13
    mov ecx, 20
    rep movsb
    mov qword ptr [r14+152], -1
    mov rax, [r12+32]
    test rax, rax
    jz .ehac_missing
    mov rax, [rax]
    test rax, rax
    jz .ehac_missing
    mov rdi, [r12+24]
    mov rsi, r13
    lea rdx, [r14+32]
    call rax
    test rax, rax
    jnz .ehac_error
    cmp qword ptr [r14+32], 1
    ja .ehac_missing
    mov rdx, [r12+80]
    mov [r14], rdx
    mov [r12+80], r14
    mov rax, r14
.ehac_ok:
    xor edx, edx
    jmp .ehac_done
.ehac_memory:
    mov eax, 67
    jmp .ehac_error
.ehac_missing:
    mov eax, 64
.ehac_error:
    mov rdx, rax
    xor eax, eax
.ehac_done:
    pop r14
    pop r13
    pop r12
    ret

# code(host,account)->eax rc, loading immutable code lazily into the host arena.
evm_host_code:
    cmp qword ptr [rsi+152], -1
    je .ehc_load
    xor eax, eax
    ret
.ehc_load:
    push r12
    push r13
    push r14
    sub rsp, 16
    mov r12, rdi
    mov r13, rsi
    cmp qword ptr [r13+32], 0
    je .ehc_empty
    lea rdi, [r13+112]
    lea rsi, [rip+evm_empty_code_hash]
    mov ecx, 32
    repe cmpsb
    je .ehc_empty
    mov rdi, r12
    mov esi, 32768
    call evm_host_alloc
    test rax, rax
    jz .ehc_memory
    mov r14, rax
    mov rax, [r12+32]
    mov rax, [rax+16]
    test rax, rax
    jz .ehc_missing
    mov rdi, [r12+24]
    lea rsi, [r13+8]
    lea rdx, [r13+112]
    mov rcx, r14
    mov r8d, 32768
    mov r9, rsp
    mov qword ptr [rsp], 0
    call rax
    test rax, rax
    jnz .ehc_done
    mov rdx, [rsp]
    cmp rdx, 32768
    ja .ehc_missing
    mov [r13+144], r14
    mov [r13+152], rdx
    xor eax, eax
    jmp .ehc_done
.ehc_empty:
    mov qword ptr [r13+152], 0
    xor eax, eax
    jmp .ehc_done
.ehc_memory:
    mov eax, 67
    jmp .ehc_done
.ehc_missing:
    mov eax, 64
.ehc_done:
    add rsp, 16
    pop r14
    pop r13
    pop r12
    ret

evm_host_account_access:
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rdx
    mov r14, rsi
    call evm_precompile_id
    test rax, rax
    jz .ehaa_ordinary
    mov qword ptr [r13], 1
    jmp .ehaa_ok
.ehaa_ordinary:
    mov rdi, r12
    mov rsi, r14
    call evm_host_account
    test rdx, rdx
    jnz .ehaa_error
    mov r14, rax
    mov rax, [r14+160]
    mov [r13], rax
    test rax, rax
    jnz .ehaa_ok
    mov rdi, r12
    lea rsi, [r14+160]
    mov edx, 8
    call evm_host_journal
    test rax, rax
    jnz .ehaa_done
    mov qword ptr [r14+160], 1
.ehaa_ok:
    xor eax, eax
    jmp .ehaa_done
.ehaa_error:
    mov rax, rdx
.ehaa_done:
    pop r14
    pop r13
    pop r12
    ret

evm_host_get_balance:
    push r12
    mov r12, rdx
    call evm_host_account
    test rdx, rdx
    jnz .ehgb_err
    mov rdi, r12
    lea rsi, [rax+48]
    mov ecx, 4
    rep movsq
    xor eax, eax
    pop r12
    ret
.ehgb_err:
    mov rax, rdx
    pop r12
    ret

evm_host_get_code_size:
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rdx
    call evm_host_account
    test rdx, rdx
    jnz .ehgs_err
    mov r14, rax
    mov rdi, r12
    mov rsi, r14
    call evm_host_code
    test rax, rax
    jnz .ehgs_done
    mov rdx, [r14+152]
    mov [r13], rdx
    jmp .ehgs_done
.ehgs_err:
    mov rax, rdx
.ehgs_done:
    pop r14
    pop r13
    pop r12
    ret

# Empty status without reading bytecode. Input account pointer in rdi.
.eh_empty:
    cmp qword ptr [rdi+40], 0
    jne .ehe_not
    mov rax, [rdi+48]
    or rax, [rdi+56]
    or rax, [rdi+64]
    or rax, [rdi+72]
    jnz .ehe_not
    cmp qword ptr [rdi+32], 0
    je .ehe_yes
    add rdi, 112
    lea rsi, [rip+evm_empty_code_hash]
    mov ecx, 32
    repe cmpsb
    jne .ehe_not
.ehe_yes:
    mov eax, 1
    ret
.ehe_not:
    xor eax, eax
    ret

evm_host_is_empty:
    push r12
    mov r12, rdx
    call evm_host_account
    test rdx, rdx
    jnz .ehie_err
    mov rdi, rax
    call .eh_empty
    mov [r12], rax
    xor eax, eax
    pop r12
    ret
.ehie_err:
    mov rax, rdx
    pop r12
    ret

evm_host_get_code_hash:
    push r12
    push r13
    sub rsp, 8
    mov r12, rdx
    call evm_host_account
    test rdx, rdx
    jnz .ehgh_err
    mov r13, rax
    mov rdi, rax
    call .eh_empty
    mov rdi, r12
    mov ecx, 4
    test rax, rax
    jnz .ehgh_zero
    lea rsi, [r13+112]
    rep movsq
    jmp .ehgh_ok
.ehgh_zero:
    xor eax, eax
    rep stosq
.ehgh_ok:
    xor eax, eax
    jmp .ehgh_done
.ehgh_err:
    mov rax, rdx
.ehgh_done:
    add rsp, 8
    pop r13
    pop r12
    ret

evm_host_copy_code:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov r12, rdi
    mov r13, rdx
    mov r14, rcx
    mov r15, r8
    mov rbp, r9
    call evm_host_account
    test rdx, rdx
    jnz .ehcc_err
    mov rbx, rax
    mov rdi, r12
    mov rsi, rbx
    call evm_host_code
    test rax, rax
    jnz .ehcc_done
    mov rcx, [rbx+152]
    cmp r13, rcx
    jae .ehcc_empty
    sub rcx, r13
    cmp rcx, r15
    cmova rcx, r15
    mov [rbp], rcx
    mov rsi, [rbx+144]
    add rsi, r13
    mov rdi, r14
    rep movsb
    jmp .ehcc_ok
.ehcc_empty:
    mov qword ptr [rbp], 0
.ehcc_ok:
    xor eax, eax
    jmp .ehcc_done
.ehcc_err:
    mov rax, rdx
.ehcc_done:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# storage_record(host,addr,key,transient-flag) -> rax record, rdx rc.
.eh_storage_record:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13, rdx
    mov r14, rcx
    call evm_host_account
    test rdx, rdx
    jnz .ehsr_done
    mov r15, rax
    lea rbx, [r12+88]
    test r14, r14
    jz .ehsr_select
    add rbx, 8
.ehsr_select:
    mov rax, [rbx]
.ehsr_find:
    test rax, rax
    jz .ehsr_new
    cmp [rax+8], r15
    jne .ehsr_next
    mov rdx, [r13]
    cmp [rax+16], rdx
    jne .ehsr_next
    mov rdx, [r13+8]
    cmp [rax+24], rdx
    jne .ehsr_next
    mov rdx, [r13+16]
    cmp [rax+32], rdx
    jne .ehsr_next
    mov rdx, [r13+24]
    cmp [rax+40], rdx
    je .ehsr_ok
.ehsr_next:
    mov rax, [rax]
    jmp .ehsr_find
.ehsr_new:
    mov rdi, r12
    mov esi, 128
    call evm_host_alloc
    test rax, rax
    jz .ehsr_memory
    mov [rax+8], r15
    lea rdi, [rax+16]
    mov rsi, r13
    mov ecx, 4
    rep movsq
    mov r13, rax
    test r14, r14
    jnz .ehsr_link
    cmp qword ptr [r15+32], 0
    je .ehsr_link
    cmp qword ptr [r15+168], 0
    jne .ehsr_link
    mov rax, [r12+32]
    mov rax, [rax+8]
    test rax, rax
    jz .ehsr_missing
    mov rdi, [r12+24]
    lea rsi, [r15+8]
    lea rdx, [r13+16]
    lea rcx, [r13+48]
    call rax
    test rax, rax
    jnz .ehsr_error
    lea rdi, [r13+80]
    lea rsi, [r13+48]
    mov ecx, 4
    rep movsq
.ehsr_link:
    mov rax, [rbx]
    mov [r13], rax
    mov [rbx], r13
    mov rax, r13
.ehsr_ok:
    xor edx, edx
    jmp .ehsr_done
.ehsr_memory:
    mov eax, 67
    jmp .ehsr_error
.ehsr_missing:
    mov eax, 64
.ehsr_error:
    mov rdx, rax
    xor eax, eax
.ehsr_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

evm_host_storage_access:
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rcx
    xor ecx, ecx
    call .eh_storage_record
    test rdx, rdx
    jnz .ehsa_err
    mov r14, rax
    mov rax, [r14+112]
    mov [r13], rax
    test rax, rax
    jnz .ehsa_ok
    mov rdi, r12
    lea rsi, [r14+112]
    mov edx, 8
    call evm_host_journal
    test rax, rax
    jnz .ehsa_done
    mov qword ptr [r14+112], 1
.ehsa_ok:
    xor eax, eax
    jmp .ehsa_done
.ehsa_err:
    mov rax, rdx
.ehsa_done:
    pop r14
    pop r13
    pop r12
    ret

evm_host_get_storage:
    push r12
    push r13
    sub rsp, 8
    mov r12, rcx
    mov r13, r8
    xor ecx, ecx
    call .eh_storage_record
    test rdx, rdx
    jnz .ehget_err
    lea rsi, [rax+48]
    mov rdi, r12
    mov ecx, 4
    rep movsq
    test r13, r13
    jz .ehget_ok
    mov rdi, r13
    mov ecx, 4
    rep movsq
.ehget_ok:
    xor eax, eax
    jmp .ehget_done
.ehget_err:
    mov rax, rdx
.ehget_done:
    add rsp, 8
    pop r13
    pop r12
    ret

evm_host_get_transient:
    push r12
    mov r12, rcx
    mov ecx, 1
    call .eh_storage_record
    test rdx, rdx
    jnz .ehgt_err
    lea rsi, [rax+48]
    mov rdi, r12
    mov ecx, 4
    rep movsq
    xor eax, eax
    pop r12
    ret
.ehgt_err:
    mov rax, rdx
    pop r12
    ret

evm_host_set_storage:
    xor r8d, r8d
    jmp .eh_set_value
evm_host_set_transient:
    mov r8d, 1
.eh_set_value:
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rcx
    mov rcx, r8
    call .eh_storage_record
    test rdx, rdx
    jnz .ehsv_err
    mov r14, rax
    lea rsi, [r14+48]
    mov rdi, r12
    mov edx, 32
    call evm_host_journal
    test rax, rax
    jnz .ehsv_done
    lea rdi, [r14+48]
    mov rsi, r13
    mov ecx, 4
    rep movsq
    xor eax, eax
    jmp .ehsv_done
.ehsv_err:
    mov rax, rdx
.ehsv_done:
    pop r14
    pop r13
    pop r12
    ret

# Log record: next0,address8[20],topic_count20,data_len28,data_ptr30,
# topics38[128]. Linked newest-first; rollback restores head+count.
evm_host_emit_log:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 24
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
    mov rbp, r8
    mov [rsp], r9
    cmp r9, 4
    ja .ehl_bad
    mov esi, 192
    call evm_host_alloc
    test rax, rax
    jz .ehl_memory
    mov rbx, rax
    lea rdi, [rbx+8]
    mov rsi, r13
    mov ecx, 20
    rep movsb
    mov rax, [rsp]
    mov [rbx+32], rax
    mov [rbx+40], r15
    lea rdi, [rbx+56]
    mov rsi, rbp
    mov rcx, rax
    shl rcx, 5
    rep movsb
    mov rdi, r12
    mov rsi, r15
    call evm_host_alloc
    test rax, rax
    jz .ehl_memory
    mov [rbx+48], rax
    mov rdi, rax
    mov rsi, r14
    mov rcx, r15
    rep movsb
    mov rdi, r12
    lea rsi, [r12+112]
    mov edx, 16
    call evm_host_journal
    test rax, rax
    jnz .ehl_done
    mov rax, [r12+112]
    mov [rbx], rax
    mov [r12+112], rbx
    inc qword ptr [r12+120]
    xor eax, eax
    jmp .ehl_done
.ehl_memory:
    mov eax, 67
    jmp .ehl_done
.ehl_bad:
    mov eax, 70
.ehl_done:
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

evm_host_get_block_hash:
    mov rax, [rdi+32]
    test rax, rax
    jz .ehbh_missing
    mov rax, [rax+24]
    test rax, rax
    jz .ehbh_missing
    mov rdi, [rdi+24]
    jmp rax
.ehbh_missing:
    mov eax, 64
    ret

.section .rodata
.global evm_empty_code_hash
evm_empty_code_hash:
    .byte 0xc5,0xd2,0x46,0x01,0x86,0xf7,0x23,0x3c
    .byte 0x92,0x7e,0x7d,0xb2,0xdc,0xc7,0x03,0xc0
    .byte 0xe5,0x00,0xb6,0x53,0xca,0x82,0x27,0x3b
    .byte 0x7b,0xfa,0xd8,0x04,0x5d,0x85,0xa4,0x70
.section .note.GNU-stack,"",@progbits
