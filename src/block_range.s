.intel_syntax noprefix
.section .text
.global block_range_begin, block_range_select, block_range_release

# One request-local bounded header batch. No cache survives receipt_rpc.
# begin(start,count1..128)->0/-1. Peers may supply a nonempty shorter prefix;
# the caller requests the next batch when select reports cache absence.
block_range_begin:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 88
    mov r12, rdi
    mov r13, rsi
    call block_range_release
    test r13, r13
    jz .brg_bad
    cmp r13, 128
    ja .brg_bad
    mov rax, r12
    add rax, r13
    jc .brg_bad
    cmp qword ptr [rip+chain_active], 1
    jne .brg_bad
    call block_next_id
    mov r14, rax
    mov rdi, rax
    lea rsi, [rsp+1]
    call rlp_u64
    lea r15, [rsp+rax+1]
    mov rdi, r12
    lea rsi, [r15+1]
    call rlp_u64
    lea rbx, [r15+rax+1]
    mov rdi, r13
    mov rsi, rbx
    call rlp_u64
    add rbx, rax
    mov word ptr [rbx], 0x8080
    add rbx, 2
    mov rax, rbx
    sub rax, r15
    add eax, 0xbf
    mov [r15], al
    mov rcx, rbx
    sub rcx, rsp
    lea eax, [ecx+0xbf]
    mov [rsp], al
    mov rdi, [rip+peer_fd]
    mov esi, 0x13
    mov rdx, rsp
    call eth_send
    test eax, eax
    js .brg_bad
    mov rdi, [rip+peer_fd]
    mov esi, 0x14
    call eth_receive
    test rax, rax
    js .brg_bad
    mov rsi, rax
    mov rdi, r14
    call block_response
    test rax, rax
    jz .brg_bad
    test rdx, rdx
    jz .brg_bad
    cmp rdx, 10485760
    ja .brg_bad
    mov r14, rax
    mov r15, rdx
    mov eax, 9
    xor edi, edi
    mov rsi, r15
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    syscall
    cmp rax, -4095
    jae .brg_bad
    mov [rip+range_data], rax
    mov [rip+range_size], r15
    mov [rip+range_start], r12
    mov rdi, rax
    mov rsi, r14
    mov rcx, r15
    rep movsb
    mov rbx, [rip+range_data]
    lea r15, [rbx+r15]
    xor ebp, ebp
.brg_header:
    cmp rbx, r15
    jae .brg_complete
    cmp rbp, r13
    jae .brg_bad
    mov rdi, rbx
    mov rsi, r15
    sub rsi, rbx
    call rlp_view
    test rax, rax
    jz .brg_bad
    cmp r8d, 1
    jne .brg_bad
    cmp rcx, 131072
    ja .brg_bad
    mov rax, rbp
    shl rax, 4
    lea rdx, [rip+range_entries]
    mov [rdx+rax], rbx
    mov [rdx+rax+8], rcx
    add rbx, rcx
    inc rbp
    jmp .brg_header
.brg_complete:
    mov [rip+range_count], rbp
    xor eax, eax
    jmp .brg_return
.brg_bad:
    call block_range_release
    mov eax, -1
.brg_return:
    add rsp, 88
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

# Select validates the exact header and requested number; the range caller
# additionally compares adjacent parent hashes before returning any result.
block_range_select:
    mov rax, rdi
    sub rax, [rip+range_start]
    jc .brs_absent
    cmp rax, [rip+range_count]
    jae .brs_absent
    push r12
    mov r12, rdi
    shl rax, 4
    lea rdx, [rip+range_entries]
    mov rdi, [rdx+rax]
    mov rsi, [rdx+rax+8]
    call block_header_decode
    cmp rax, 1
    jne .brs_bad
    cmp r12, [rip+block_number]
    jne .brs_bad
    pop r12
    ret
.brs_bad:
    mov rax, -1
    pop r12
    ret
.brs_absent:
    xor eax, eax
    ret

block_range_release:
    mov rdi, [rip+range_data]
    test rdi, rdi
    jz .brr_clear
    mov rsi, [rip+range_size]
    mov eax, 11
    syscall
.brr_clear:
    mov qword ptr [rip+range_data], 0
    mov qword ptr [rip+range_size], 0
    mov qword ptr [rip+range_count], 0
    ret
.section .bss
.balign 16
range_data: .skip 8
range_size: .skip 8
range_start: .skip 8
range_count: .skip 8
range_entries: .skip 128*16
.section .note.GNU-stack,"",@progbits
