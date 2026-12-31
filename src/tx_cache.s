.intel_syntax noprefix
.section .text
.global tx_sender_get, tx_sender_put, tx_locator_get, tx_locator_put

# Bounded direct-mapped caches. Full hashes are compared after bucket selection;
# collisions can evict a hint, never select another transaction. No disk writes.
# Sender cache entries exist only after successful signature recovery.
# sender_get(hash32,out20) ->1 hit/0 miss; sender_put(hash32,sender20).
tx_sender_get:
    mov rax, [rdi]
    and eax, 4095
    shl eax, 6
    lea rdx, [rip+sender_cache]
    add rdx, rax
    cmp qword ptr [rdx+56], 1
    jne .tc_miss
    xor ecx, ecx
.tsg_compare:
    mov rax, [rdi+rcx]
    cmp rax, [rdx+rcx]
    jne .tc_miss
    add ecx, 8
    cmp ecx, 32
    jb .tsg_compare
    mov rax, [rdx+32]
    mov [rsi], rax
    mov rax, [rdx+40]
    mov [rsi+8], rax
    mov eax, [rdx+48]
    mov [rsi+16], eax
    mov eax, 1
    ret
tx_sender_put:
    mov rax, [rdi]
    and eax, 4095
    shl eax, 6
    lea rdx, [rip+sender_cache]
    add rdx, rax
    mov r8, rsi
    mov rsi, rdi
    mov rdi, rdx
    mov ecx, 4
    rep movsq
    mov rsi, r8
    mov ecx, 20
    rep movsb
    mov qword ptr [rdx+56], 1
    ret

# locator_put(txHash32,blockHash32,blockNumber,index).
tx_locator_put:
    mov r8, rdx
    mov r9, rcx
    mov r10, rsi
    mov rax, [rdi]
    and eax, 8191
    imul rax, rax, 96
    lea rdx, [rip+locator_cache]
    add rdx, rax
    mov rsi, rdi
    mov rdi, rdx
    mov ecx, 4
    rep movsq
    mov rsi, r10
    mov ecx, 4
    rep movsq
    mov [rdx+64], r8
    mov [rdx+72], r9
    mov qword ptr [rdx+80], 1
    ret
# locator_get(txHash32,out48{blockHash32,number8,index8}) ->1/0.
tx_locator_get:
    mov rax, [rdi]
    and eax, 8191
    imul rax, rax, 96
    lea rdx, [rip+locator_cache]
    add rdx, rax
    cmp qword ptr [rdx+80], 1
    jne .tc_miss
    xor ecx, ecx
.tlg_compare:
    mov rax, [rdi+rcx]
    cmp rax, [rdx+rcx]
    jne .tc_miss
    add ecx, 8
    cmp ecx, 32
    jb .tlg_compare
    mov rdi, rsi
    lea rsi, [rdx+32]
    mov ecx, 6
    rep movsq
    mov eax, 1
    ret
.tc_miss:
    xor eax, eax
    ret

.section .bss
.balign 64
sender_cache: .skip 4096*64
locator_cache: .skip 8192*96
.section .note.GNU-stack,"",@progbits
