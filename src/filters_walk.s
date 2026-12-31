.intel_syntax noprefix
.section .text
.global filters_walk, filters_old_blocks, filters_new_blocks
.global filters_old_count, filters_new_count

# (oldhash32,oldnum,newhash32,newnum)->0 or negative JSON error. Both paths
# are followed by exact header hash, never by a moving canonical number.
# Entries40 contain hash32/number. New entries run newest->oldest; emit reverse.
filters_walk:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov [rip+filters_old_tip+32], rsi
    mov [rip+filters_new_tip+32], rcx
    mov rsi, rdi
    lea rdi, [rip+filters_old_tip]
    mov ecx, 4
    rep movsq
    mov rsi, rdx
    lea rdi, [rip+filters_new_tip]
    mov ecx, 4
    rep movsq
    mov qword ptr [rip+filters_old_count], 0
    mov qword ptr [rip+filters_new_count], 0
.fw_compare:
    mov rax, [rip+filters_old_tip+32]
    cmp rax, [rip+filters_new_tip+32]
    jne .fw_choose
    lea rdi, [rip+filters_old_tip]
    lea rsi, [rip+filters_new_tip]
    mov edx, 32
    call bytes_equal
    test eax, eax
    jnz .fw_common
.fw_choose:
    mov rax, [rip+filters_old_count]
    add rax, [rip+filters_new_count]
    cmp rax, 256
    jae .fw_limit
    cmp qword ptr [rip+filters_work_blocks], 4096
    jae .fw_limit
    lea r12, [rip+filters_old_tip]
    lea r13, [rip+filters_old_blocks]
    lea r14, [rip+filters_old_count]
    mov rax, [r12+32]
    cmp rax, [rip+filters_new_tip+32]
    jae .fw_fetch
    lea r12, [rip+filters_new_tip]
    lea r13, [rip+filters_new_blocks]
    lea r14, [rip+filters_new_count]
.fw_fetch:
    cmp qword ptr [r12+32], 0
    je .fw_bad
    mov rdi, r12
    call block_by_hash
    cmp rax, 1
    jne .fw_bad
    mov rax, [rip+block_number]
    cmp rax, [r12+32]
    jne .fw_bad
    mov rax, [r14]
    imul rax, rax, 40
    lea rdi, [r13+rax]
    mov rsi, r12
    mov ecx, 5
    rep movsq
    inc qword ptr [r14]
    inc qword ptr [rip+filters_work_blocks]
    mov rdi, r12
    mov rsi, [rip+block_fields]
    mov ecx, 4
    rep movsq
    dec qword ptr [r12+32]
    jmp .fw_compare
.fw_common:
    lea rdi, [rip+filters_old_tip]
    call block_by_hash
    cmp rax, 1
    jne .fw_bad
    mov rax, [rip+block_number]
    cmp rax, [rip+filters_old_tip+32]
    jne .fw_bad
    xor eax, eax
    jmp .fw_return
.fw_bad:
    mov rax, -32000
    jmp .fw_return
.fw_limit:
    mov rax, -32005
.fw_return:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.section .bss
.balign 16
filters_old_tip: .skip 40
filters_new_tip: .skip 40
filters_old_count: .quad 0
filters_new_count: .quad 0
filters_old_blocks: .skip 256*40
filters_new_blocks: .skip 256*40
.section .note.GNU-stack,"",@progbits
