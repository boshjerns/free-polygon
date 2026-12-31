.intel_syntax noprefix
.section .text
.global filters_criteria, filters_clone_criteria

# receipt_filter_parse validates clauses first. Resolve only event range bounds
# here: latest/default stays unbounded for FUTURE events, never backfills.
filters_criteria:
    push r12
    push r13
    sub rsp, 8
    lea r12, [rdi+32]
    mov r13, [rdi+24]
    mov qword ptr [rsp], 1
.fcr_field:
    cmp r12, r13
    jae .fcr_done
    mov rdi, r12
    lea rsi, [rip+fcr_from]
    call json_streq
    test eax, eax
    jnz .fcr_from_value
    mov rdi, r12
    lea rsi, [rip+fcr_to]
    call json_streq
    test eax, eax
    jnz .fcr_to_value
    mov rdi, r12
    lea rsi, [rip+fcr_hash]
    call json_streq
    test eax, eax
    jz .fcr_next
    mov rdi, [r12+24]
    cmp qword ptr [rdi], 110
    je .fcr_next
    lea rsi, [rip+filters_work+120]
    mov edx, 32
    call json_hex
    cmp rax, 32
    jne .fcr_bad
    mov qword ptr [rip+filters_work+112], 1
    jmp .fcr_next
.fcr_from_value:
    mov rdi, [r12+24]
    call .fcr_number
    test edx, edx
    js .fcr_error
    cmp edx, 1
    je .fcr_next
    mov [rip+filters_work+96], rax
    mov qword ptr [rsp], 0
    jmp .fcr_next
.fcr_to_value:
    mov rdi, [r12+24]
    call .fcr_number
    test edx, edx
    js .fcr_error
    cmp edx, 1
    je .fcr_next
    mov [rip+filters_work+104], rax
.fcr_next:
    mov rax, [r12+24]
    mov r12, [rax+24]
    jmp .fcr_field
.fcr_done:
    cmp qword ptr [rip+filters_work+104], -1
    je .fcr_good
    # Bor accepts numeric..numeric, numeric..latest, latest..latest.
    cmp qword ptr [rsp], 0
    jne .fcr_bad
    mov rax, [rip+filters_work+96]
    cmp rax, [rip+filters_work+104]
    ja .fcr_bad
.fcr_good:
    xor eax, eax
    jmp .fcr_return
.fcr_error:
    movsxd rax, edx
    jmp .fcr_return
.fcr_bad:
    mov rax, -32602
.fcr_return:
    add rsp, 8
    pop r13
    pop r12
    ret
.fcr_number:
    push r12
    mov r12, rdi
    cmp qword ptr [rdi], 110
    je .fcn_latest
    lea rsi, [rip+fcr_latest]
    call json_streq
    test eax, eax
    jnz .fcn_latest
    mov rdi, r12
    lea rsi, [rip+fcr_earliest]
    call json_streq
    test eax, eax
    jnz .fcn_zero
    mov rdi, r12
    lea rsi, [rip+fcr_pending]
    call json_streq
    test eax, eax
    jnz .fcn_latest
    mov rdi, r12
    lea rsi, [rip+fcr_safe]
    call json_streq
    test eax, eax
    jnz .fcn_unavailable
    mov rdi, r12
    lea rsi, [rip+fcr_finalized]
    call json_streq
    test eax, eax
    jnz .fcn_unavailable
    mov rdi, r12
    call json_u64
    test edx, edx
    js .fcn_bad
    # Bor's block number domain is signed63 bits.
    test rax, rax
    js .fcn_bad
    pop r12
    ret
.fcn_bad:
    mov edx, -32602
    pop r12
    ret
.fcn_zero:
    xor eax, eax
    xor edx, edx
    pop r12
    ret
.fcn_latest:
    xor eax, eax
    mov edx, 1
    pop r12
    ret
.fcn_unavailable:
    mov edx, -32000
    pop r12
    ret

# Clone an object tree and its exact original bytes, prepending a synthetic
# params-array token. Relocate byte and descendant pointers into this mapping.
# No json_parse call and no modification of outer request/batch token globals.
filters_clone_criteria:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov r12, rdi
    mov r13, [rdi+24]
    sub r13, rdi
    cmp r13, 32768
    ja .fcc_limit
    mov r14, [rdi+16]
    cmp r14, 65536
    ja .fcc_limit
    lea rbp, [r13+r14+32+4095]
    and rbp, -4096
    mov eax, 9
    xor edi, edi
    mov rsi, rbp
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    syscall
    cmp rax, -4095
    jae .fcc_limit
    mov r15, rax
    mov [rip+filters_work+72], rax
    mov [rip+filters_work+80], rbp
    mov [rip+filters_work+88], rax
    add [rip+filters_mapped], rbp
    mov qword ptr [rax], 91
    lea rdx, [rax+r13+32]
    mov [rax+8], rdx
    mov qword ptr [rax+16], 0
    mov [rax+24], rdx
    mov rdi, rdx
    mov rsi, [r12+8]
    mov rcx, r14
    rep movsb
    lea rdi, [r15+32]
    mov rsi, r12
    mov rcx, r13
    rep movsb
    lea rbx, [r15+32]
    lea r8, [r15+r13+32]
    sub r8, [r12+8]
    lea r9, [r15+32]
    sub r9, r12
    lea r14, [rbx+r13]
.fcc_relocate:
    add [rbx+8], r8
    add [rbx+24], r9
    add rbx, 32
    cmp rbx, r14
    jb .fcc_relocate
    xor eax, eax
    jmp .fcc_return
.fcc_limit:
    mov rax, -32005
.fcc_return:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.section .rodata
fcr_from: .asciz "fromBlock"
fcr_to: .asciz "toBlock"
fcr_hash: .asciz "blockHash"
fcr_latest: .asciz "latest"
fcr_earliest: .asciz "earliest"
fcr_pending: .asciz "pending"
fcr_safe: .asciz "safe"
fcr_finalized: .asciz "finalized"
.section .note.GNU-stack,"",@progbits
