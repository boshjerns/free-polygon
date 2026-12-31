.intel_syntax noprefix
.section .text
.global fees_percentile,fees_j_ratio,fees_weighted_tip
# JSON decimal -> correctly rounded binary64 in [0,100], including subnormals.
# Exact rational conversion uses fixed80-limb integers. Retaining1100 significant
# decimal digits exceeds every finite binary64 midpoint's decimal expansion;
# any further nonzero digit is a sticky bit for exact ties. No libc/FPU parser.
# (JSON number token) -> xmm0 value,edx0/-1.
fees_percentile:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,1360
    test rdi,rdi
    jz .fn_bad
    cmp qword ptr [rdi],35
    jne .fn_bad
    mov r12,[rdi+8]
    mov r13,[rdi+16]
    add r13,r12
    mov r15,rsp
    mov rdi,rsp
    xor eax,eax
    mov ecx,170
    rep stosq
    xor ebx,ebx
    cmp byte ptr [r12],45
    jne .fn_digits
    mov qword ptr [r15+1280],1
    inc r12
.fn_digits:
    cmp r12,r13
    jae .fn_no_exp
    movzx esi,byte ptr [r12]
    inc r12
    cmp esi,46
    je .fn_dot
    cmp esi,101
    je .fn_exponent
    cmp esi,69
    je .fn_exponent
    sub esi,48
    cmp esi,9
    ja .fn_bad
    cmp qword ptr [r15+1296],0
    je .fn_digit_integer
    inc qword ptr [r15+1288]
.fn_digit_integer:
    test rbx,rbx
    jnz .fn_significant
    test esi,esi
    jz .fn_digits
.fn_significant:
    cmp rbx,1100
    jae .fn_discard
    mov rdi,r15
    call .fn_mul10_add
    inc rbx
    jmp .fn_digits
.fn_discard:
    inc qword ptr [r15+1312]
    test esi,esi
    jz .fn_digits
    mov qword ptr [r15+1320],1
    jmp .fn_digits
.fn_dot:
    mov qword ptr [r15+1296],1
    jmp .fn_digits
.fn_exponent:
    xor r14d,r14d
    cmp r12,r13
    jae .fn_bad
    cmp byte ptr [r12],43
    je .fn_exp_sign
    cmp byte ptr [r12],45
    jne .fn_exp_begin
    inc r14d
.fn_exp_sign:
    inc r12
.fn_exp_begin:
    xor eax,eax
.fn_exp_digit:
    cmp r12,r13
    jae .fn_exp_end
    movzx edx,byte ptr [r12]
    inc r12
    sub edx,48
    cmp edx,9
    ja .fn_bad
    cmp rax,1000000
    jae .fn_exp_digit
    imul rax,rax,10
    add rax,rdx
    jmp .fn_exp_digit
.fn_exp_end:
    test r14d,r14d
    jz .fn_exp_ready
    neg rax
    jmp .fn_exp_ready
.fn_no_exp:
    xor eax,eax
.fn_exp_ready:
    test rbx,rbx
    jz .fn_zero
    sub rax,[r15+1288]
    add rax,[r15+1312]
    lea rdx,[rax+rbx-1]
    cmp rdx,3
    jge .fn_bad
    cmp rdx,-325
    jl .fn_zero
    mov qword ptr [r15+640],1
    mov r14,rax
    test r14,r14
    js .fn_denominator
.fn_positive_exp:
    test r14,r14
    jz .fn_ratio
    mov rdi,r15
    xor esi,esi
    call .fn_mul10_add
    dec r14
    jmp .fn_positive_exp
.fn_denominator:
    neg r14
.fn_den_loop:
    lea rdi,[r15+640]
    xor esi,esi
    call .fn_mul10_add
    dec r14
    jnz .fn_den_loop
.fn_ratio:
    mov rdi,r15
    call .fn_bits
    mov ebx,eax
    lea rdi,[r15+640]
    call .fn_bits
    sub ebx,eax
    dec ebx
    movsxd rax,ebx
    mov [r15+1328],rax
    mov r14d,52
    sub r14d,ebx
    cmp ebx,-1022
    jge .fn_num_shift
    mov qword ptr [r15+1336],1
    mov r14d,1074
.fn_num_shift:
    mov rdi,r15
    call .fn_shl
    dec r14
    jnz .fn_num_shift
    mov rdi,r15
    call .fn_bits
    mov ebx,eax
    lea rdi,[r15+640]
    call .fn_bits
    sub ebx,eax
    movsxd r14,ebx
    xor ebx,ebx
    test r14,r14
    js .fn_round_remainder
    mov r12,r14
.fn_divisor_shift:
    test r12,r12
    jz .fn_divide
    lea rdi,[r15+640]
    call .fn_shl
    dec r12
    jmp .fn_divisor_shift
.fn_divide:
    shl rbx,1
    mov rdi,r15
    lea rsi,[r15+640]
    call .fn_compare
    test eax,eax
    js .fn_divided_bit
    mov rdi,r15
    lea rsi,[r15+640]
    call .fn_subtract
    or rbx,1
.fn_divided_bit:
    test r14,r14
    jz .fn_quotient
    lea rdi,[r15+640]
    call .fn_shr
    dec r14
    jmp .fn_divide
.fn_quotient:
    cmp qword ptr [r15+1336],0
    jne .fn_round_remainder
    bt rbx,53
    jnc .fn_round_remainder
    inc qword ptr [r15+1328]
    shr rbx,1
    jnc .fn_pack
    mov rdi,r15
    call .fn_bits
    test eax,eax
    jnz .fn_round_up
    jmp .fn_tie
.fn_round_remainder:
    mov rdi,r15
    call .fn_shl
    mov rdi,r15
    lea rsi,[r15+640]
    call .fn_compare
    test eax,eax
    jg .fn_round_up
    jl .fn_pack
.fn_tie:
    cmp qword ptr [r15+1320],0
    jne .fn_round_up
    test bl,1
    jz .fn_pack
.fn_round_up:
    inc rbx
.fn_pack:
    cmp qword ptr [r15+1336],0
    jne .fn_packed
    bt rbx,53
    jnc .fn_exponent_pack
    shr rbx,1
    inc qword ptr [r15+1328]
.fn_exponent_pack:
    mov rax,[r15+1328]
    add rax,1023
    shl rax,52
    btr rbx,52
    or rbx,rax
.fn_packed:
    mov rax,rbx
    jmp .fn_sign
.fn_zero:
    xor eax,eax
.fn_sign:
    cmp qword ptr [r15+1280],0
    je .fn_range
    bts rax,63
.fn_range:
    movq xmm0,rax
    ucomisd xmm0,qword ptr [rip+.fn_hundred]
    ja .fn_bad
    pxor xmm1,xmm1
    ucomisd xmm0,xmm1
    jb .fn_bad
    xor edx,edx
    jmp .fn_done
.fn_bad:
    mov edx,-1
.fn_done:
    add rsp,1360
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.fn_mul10_add:
    mov r8,rsi
    mov r9d,10
    mov ecx,80
.fn_mul10_loop:
    mov rax,[rdi]
    mul r9
    add rax,r8
    adc rdx,0
    mov [rdi],rax
    mov r8,rdx
    add rdi,8
    dec ecx
    jnz .fn_mul10_loop
    ret
.fn_bits:
    mov ecx,79
.fn_bits_loop:
    mov rax,[rdi+rcx*8]
    test rax,rax
    jnz .fn_bits_found
    dec ecx
    jns .fn_bits_loop
    xor eax,eax
    ret
.fn_bits_found:
    bsr rax,rax
    shl ecx,6
    lea eax,[rax+rcx+1]
    ret
.fn_shl:
    mov ecx,80
    clc
.fn_shl_loop:
    rcl qword ptr [rdi],1
    lea rdi,[rdi+8]
    dec ecx
    jnz .fn_shl_loop
    ret
.fn_shr:
    lea rdi,[rdi+632]
    mov ecx,80
    clc
.fn_shr_loop:
    rcr qword ptr [rdi],1
    lea rdi,[rdi-8]
    dec ecx
    jnz .fn_shr_loop
    ret
.fn_compare:
    mov ecx,79
.fn_compare_loop:
    mov rax,[rdi+rcx*8]
    cmp rax,[rsi+rcx*8]
    ja .fn_cmp_gt
    jb .fn_cmp_lt
    dec ecx
    jns .fn_compare_loop
    xor eax,eax
    ret
.fn_cmp_gt:
    mov eax,1
    ret
.fn_cmp_lt:
    mov eax,-1
    ret
.fn_subtract:
    mov ecx,80
    clc
.fn_sub_loop:
    mov rax,[rsi]
    sbb [rdi],rax
    lea rsi,[rsi+8]
    lea rdi,[rdi+8]
    dec ecx
    jnz .fn_sub_loop
    ret

# Append Bor's binary64(gasUsed)/binary64(gasLimit) as a JSON number. The
# binary64 fraction fits exactly in Q0.128; decimal long multiplication emits
# enough digits for JSON consumers to recover exactly the same binary64.
fees_j_ratio:
    push rbx
    push r12
    push r13
    cmp rdi,rsi
    ja .fjr_bad
    test rsi,rsi
    jle .fjr_bad
    cvtsi2sd xmm0,rdi
    cvtsi2sd xmm1,rsi
    divsd xmm0,xmm1
    movq rax,xmm0
    mov rcx,rax
    shr rcx,52
    cmp ecx,1023
    je .fjr_one
    test rax,rax
    jz .fjr_zero
    mov rdx,0xfffffffffffff
    and rax,rdx
    bts rax,52
    sub ecx,947
    cmp ecx,64
    jae .fjr_high
    xor edx,edx
    shld rdx,rax,cl
    shl rax,cl
    mov r12,rax
    mov r13,rdx
    jmp .fjr_fraction
.fjr_high:
    sub ecx,64
    shl rax,cl
    mov r13,rax
    xor r12d,r12d
.fjr_fraction:
    mov edi,48
    call j_char
    mov edi,46
    call j_char
    mov ebx,60
.fjr_digit:
    mov rax,r12
    mov ecx,10
    mul rcx
    mov r12,rax
    mov r8,rdx
    mov rax,r13
    mul rcx
    add rax,r8
    adc rdx,0
    mov r13,rax
    lea edi,[rdx+48]
    call j_char
    mov rax,r12
    or rax,r13
    jz .fjr_good
    dec ebx
    jnz .fjr_digit
    jmp .fjr_good
.fjr_zero:
    mov edi,48
    call j_char
    jmp .fjr_good
.fjr_one:
    mov edi,49
    call j_char
.fjr_good:
    xor eax,eax
    jmp .fjr_done
.fjr_bad:
    mov eax,-1
.fjr_done:
    pop r13
    pop r12
    pop rbx
    ret

# (sorted rows,count,totalGasUsed,xmm0 percentile) -> pointer to chosen tip/0.
# Match Bor's float64 threshold and cumulative gas selection including p=0.
fees_weighted_tip:
    test rsi,rsi
    jz .fwt_empty
    cvtsi2sd xmm1,rdx
    mulsd xmm0,xmm1
    divsd xmm0,qword ptr [rip+.fn_hundred]
    cvttsd2si rdx,xmm0
    mov rcx,[rdi+32]
    dec rsi
.fwt_loop:
    cmp rcx,rdx
    jae .fwt_found
    test rsi,rsi
    jz .fwt_found
    add rdi,40
    add rcx,[rdi+32]
    dec rsi
    jmp .fwt_loop
.fwt_found:
    mov rax,rdi
    ret
.fwt_empty:
    xor eax,eax
    ret
.section .rodata
.balign 8
.fn_hundred: .double 100.0
.section .note.GNU-stack,"",@progbits
