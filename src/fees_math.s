.intel_syntax noprefix
.section .text
.global fees_next_base,fees_tx_tip,fees_rows_sort

# (parentNumber,gasLimit,gasUsed,baseFeeBE32,outBE32) ->0/-1.
# Polygon mainnet fork schedule and Bor's default post-Lisovo prediction policy.
# Wide intermediates preserve all256 fee bits; malformed/overflowed input fails.
fees_next_base:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,128
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,r8
    mov rbx,rcx
    cmp r12,-1
    je .fb_bad
    mov rdi,rsp
    xor eax,eax
    mov ecx,16
    rep stosq
    cmp r12,23849999
    jb .fb_zero
    je .fb_initial
    test rbx,rbx
    jz .fb_bad
    cmp r13,2
    jb .fb_bad
    test r13,r13
    js .fb_bad
    cmp r14,r13
    ja .fb_bad
    mov rdi,rbx
    mov rsi,rsp
    call .fees_reverse32
    mov rbx,r13
    shr rbx,1
    cmp r12,81424000
    jb .fb_target
    mov rax,r13
    mov ecx,65
    mul rcx
    mov ecx,100
    div rcx
    mov rbx,rax
.fb_target:
    cmp r14,rbx
    je .fb_encode
    mov r13,r14
    sub r13,rbx
    ja .fb_delta
    neg r13
.fb_delta:
    # Five-limb numerator=baseFee*abs(gasUsed-target).
    xor r8d,r8d
    xor ecx,ecx
.fb_multiply:
    mov rax,[rsp+rcx*8]
    mul r13
    add rax,r8
    adc rdx,0
    mov [rsp+32+rcx*8],rax
    mov r8,rdx
    inc ecx
    cmp ecx,4
    jb .fb_multiply
    mov [rsp+64],r8
    lea rdi,[rsp+32]
    mov rsi,rbx
    mov edx,5
    call .fees_div64
    mov esi,8
    cmp r12,38189056
    jb .fb_denominator
    mov esi,16
    cmp r12,73440256
    jb .fb_denominator
    mov esi,64
.fb_denominator:
    lea rdi,[rsp+32]
    mov edx,5
    call .fees_div64
    cmp r12,83756500
    jb .fb_cap_ready
    # Post-Lisovo cap=max(1,floor(baseFee/20)).
    lea rdi,[rsp+80]
    mov rsi,rsp
    mov ecx,4
    rep movsq
    lea rdi,[rsp+80]
    mov esi,20
    mov edx,4
    call .fees_div64
    mov rax,[rsp+80]
    or rax,[rsp+88]
    or rax,[rsp+96]
    or rax,[rsp+104]
    jnz .fb_cap_compare
    mov qword ptr [rsp+80],1
.fb_cap_compare:
    cmp qword ptr [rsp+64],0
    jne .fb_cap_copy
    mov ecx,24
.fb_cap_limb:
    mov rax,[rsp+32+rcx]
    cmp rax,[rsp+80+rcx]
    ja .fb_cap_copy
    jb .fb_cap_ready
    sub ecx,8
    jnc .fb_cap_limb
    jmp .fb_cap_ready
.fb_cap_copy:
    lea rdi,[rsp+32]
    lea rsi,[rsp+80]
    mov ecx,4
    rep movsq
    mov qword ptr [rsp+64],0
.fb_cap_ready:
    cmp qword ptr [rsp+64],0
    jne .fb_bad
    cmp r14,rbx
    jb .fb_decrease
    mov rax,[rsp+32]
    or rax,[rsp+40]
    or rax,[rsp+48]
    or rax,[rsp+56]
    jnz .fb_increase
    mov qword ptr [rsp+32],1
.fb_increase:
    mov rax,[rsp+32]
    add [rsp],rax
    mov rax,[rsp+40]
    adc [rsp+8],rax
    mov rax,[rsp+48]
    adc [rsp+16],rax
    mov rax,[rsp+56]
    adc [rsp+24],rax
    jc .fb_bad
    jmp .fb_encode
.fb_decrease:
    mov rax,[rsp+32]
    sub [rsp],rax
    mov rax,[rsp+40]
    sbb [rsp+8],rax
    mov rax,[rsp+48]
    sbb [rsp+16],rax
    mov rax,[rsp+56]
    sbb [rsp+24],rax
    jnc .fb_encode
.fb_zero:
    xor eax,eax
    mov rdi,rsp
    mov ecx,4
    rep stosq
    jmp .fb_encode
.fb_initial:
    mov qword ptr [rsp],1000000000
.fb_encode:
    mov rdi,rsp
    mov rsi,r15
    call .fees_reverse32
    xor eax,eax
    jmp .fb_done
.fb_bad:
    mov eax,-1
.fb_done:
    add rsp,128
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# LE limbs in place / u64. Exact quotient; remainder is intentionally discarded.
.fees_div64:
    mov ecx,edx
    xor edx,edx
.fees_div64_loop:
    dec ecx
    mov rax,[rdi+rcx*8]
    div rsi
    mov [rdi+rcx*8],rax
    test ecx,ecx
    jnz .fees_div64_loop
    ret
.fees_reverse32:
    mov rax,[rdi]
    mov rdx,[rdi+8]
    mov r8,[rdi+16]
    mov r9,[rdi+24]
    bswap rax
    bswap rdx
    bswap r8
    bswap r9
    mov [rsi+24],rax
    mov [rsi+16],rdx
    mov [rsi+8],r8
    mov [rsi],r9
    ret

# Fee-only parsing of header-committed, canonical transaction bytes.
# (raw,len,baseFeeBE32,outBE32) ->0/-1. No sender recovery is needed for fees.
# Types0/1: price-base;2/4:min(tipcap,feecap-base);0x7f:zero protocol fee.
fees_tx_tip:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,128
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    test rsi,rsi
    jz .ft_bad
    movzx ebx,byte ptr [rdi]
    cmp ebx,0xc0
    jae .ft_legacy
    cmp ebx,1
    je .ft_typed
    cmp ebx,2
    je .ft_typed
    cmp ebx,4
    je .ft_typed
    cmp ebx,0x7f
    jne .ft_bad
.ft_typed:
    inc r12
    dec r13
    jmp .ft_validate
.ft_legacy:
    xor ebx,ebx
.ft_validate:
    mov rdi,r12
    mov rsi,r13
    call rlp_validate
    test eax,eax
    js .ft_bad
    mov rdi,r12
    mov rsi,r13
    call rlp_view
    test rax,rax
    jz .ft_bad
    cmp r8d,1
    jne .ft_bad
    cmp rcx,r13
    jne .ft_bad
    mov r12,rax
    mov r13,rdx
    mov rdi,rsp
    xor eax,eax
    mov ecx,16
    rep stosq
    cmp ebx,0x7f
    je .ft_encode
    # Check exact outer field count before interpreting fee columns.
    mov edx,9
    test ebx,ebx
    jz .ft_count
    mov edx,11
    cmp ebx,1
    je .ft_count
    mov edx,12
    cmp ebx,2
    je .ft_count
    mov edx,13
.ft_count:
    mov [rsp+112],rdx
    mov rdi,r12
    mov rsi,r13
    call rlp_nth
    test rax,rax
    jnz .ft_bad
    mov rdi,r12
    mov rsi,r13
    mov rdx,[rsp+112]
    dec rdx
    call rlp_nth
    test rax,rax
    jz .ft_bad
    mov edx,1
    test ebx,ebx
    jz .ft_fee_index
    mov edx,2
    cmp ebx,1
    je .ft_fee_index
    mov edx,3
.ft_fee_index:
    mov rdi,r12
    mov rsi,r13
    call rlp_nth
    test rax,rax
    jz .ft_bad
    test r8d,r8d
    jnz .ft_bad
    mov rdi,rax
    mov rsi,rdx
    lea rdx,[rsp]
    call .fees_rlp_word
    test eax,eax
    jnz .ft_bad
    test r14,r14
    jz .ft_base_ready
    mov rdi,r14
    lea rsi,[rsp+32]
    call .fees_reverse32
.ft_base_ready:
    mov rax,[rsp+32]
    sub [rsp],rax
    mov rax,[rsp+40]
    sbb [rsp+8],rax
    mov rax,[rsp+48]
    sbb [rsp+16],rax
    mov rax,[rsp+56]
    sbb [rsp+24],rax
    jc .ft_bad
    cmp ebx,2
    jb .ft_encode
    mov rdi,r12
    mov rsi,r13
    mov edx,2
    call rlp_nth
    test rax,rax
    jz .ft_bad
    test r8d,r8d
    jnz .ft_bad
    mov rdi,rax
    mov rsi,rdx
    lea rdx,[rsp+64]
    call .fees_rlp_word
    test eax,eax
    jnz .ft_bad
    mov ecx,24
.ft_min_compare:
    mov rax,[rsp+rcx]
    cmp rax,[rsp+64+rcx]
    jb .ft_encode
    ja .ft_use_tipcap
    sub ecx,8
    jnc .ft_min_compare
    jmp .ft_encode
.ft_use_tipcap:
    mov rdi,rsp
    lea rsi,[rsp+64]
    mov ecx,4
    rep movsq
.ft_encode:
    mov rdi,rsp
    mov rsi,r15
    call .fees_reverse32
    xor eax,eax
    jmp .ft_done
.ft_bad:
    mov eax,-1
.ft_done:
    add rsp,128
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# Canonical variable-length RLP integer payload -> zero-padded LE32.
.fees_rlp_word:
    cmp rsi,32
    ja .frw_bad
    test rsi,rsi
    jz .frw_ok
    cmp byte ptr [rdi],0
    je .frw_bad
    lea rdi,[rdi+rsi-1]
    xor ecx,ecx
.frw_loop:
    mov al,[rdi]
    mov [rdx+rcx],al
    dec rdi
    inc rcx
    cmp rcx,rsi
    jb .frw_loop
.frw_ok:
    xor eax,eax
    ret
.frw_bad:
    mov eax,-1
    ret

# In-place heapsort rows{tipBE32,gasUsedu64}, ascending tip; O(n log n).
fees_rows_sort:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12,rdi
    mov r13,rsi
    cmp r13,2
    jb .fs_done
    mov r14,r13
    shr r14,1
.fs_build:
    dec r14
    mov r15,r14
    call .fees_sift
    test r14,r14
    jnz .fs_build
.fs_extract:
    dec r13
    xor r15d,r15d
    mov rbx,r13
    call .fees_swap
    call .fees_sift
    cmp r13,1
    ja .fs_extract
.fs_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
.fees_sift:
    sub rsp,8
.fs_sift_loop:
    lea rbx,[r15*2+1]
    cmp rbx,r13
    jae .fs_sift_done
    lea rax,[rbx+1]
    cmp rax,r13
    jae .fs_child
    imul rdi,rbx,40
    add rdi,r12
    lea rsi,[rdi+40]
    call .fees_compare
    test eax,eax
    jns .fs_child
    inc rbx
.fs_child:
    imul rdi,r15,40
    add rdi,r12
    imul rsi,rbx,40
    add rsi,r12
    call .fees_compare
    test eax,eax
    jns .fs_sift_done
    call .fees_swap
    mov r15,rbx
    jmp .fs_sift_loop
.fs_sift_done:
    add rsp,8
    ret
.fees_swap:
    imul rdi,r15,40
    add rdi,r12
    imul rsi,rbx,40
    add rsi,r12
    xor ecx,ecx
.fs_swap_loop:
    mov rax,[rdi+rcx]
    mov rdx,[rsi+rcx]
    mov [rdi+rcx],rdx
    mov [rsi+rcx],rax
    add ecx,8
    cmp ecx,40
    jb .fs_swap_loop
    ret
.fees_compare:
    xor ecx,ecx
.fs_cmp_loop:
    mov rax,[rdi+rcx]
    mov rdx,[rsi+rcx]
    bswap rax
    bswap rdx
    cmp rax,rdx
    ja .fs_cmp_gt
    jb .fs_cmp_lt
    add ecx,8
    cmp ecx,32
    jb .fs_cmp_loop
    xor eax,eax
    ret
.fs_cmp_gt:
    mov eax,1
    ret
.fs_cmp_lt:
    mov eax,-1
    ret
.section .note.GNU-stack,"",@progbits
