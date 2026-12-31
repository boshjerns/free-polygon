.intel_syntax noprefix
.section .text
.global evm_precompile_bls,bls_precompile_gas
# EIP2537 with Polygon Chicago/PIP88 prices. Returns saturated u64 gas.
# (numeric_id,input_length,revision) -> gas, without reading the input buffer.
bls_precompile_gas:
    cmp rdi,11
    jb .bd_gas_overflow
    cmp rdi,17
    ja .bd_gas_overflow
    cmp edi,12
    je .bd_gas_msm1
    cmp edi,14
    je .bd_gas_msm2
    cmp edi,15
    je .bd_gas_pair
    sub edi,11
    lea rcx,[rip+.bd_fixed_prague]
    cmp rdx,8
    jb .bd_gas_fixed
    lea rcx,[rip+.bd_fixed_chicago]
.bd_gas_fixed:
    mov rax,[rcx+rdi*8]
    ret
.bd_gas_msm1:
    mov r8d,12000
    cmp rdx,8
    jb .bd_gas_msm1_old
    mov r8d,73200
.bd_gas_msm1_old:
    mov ecx,160
    lea r9,[rip+.bd_discount_g1]
    jmp .bd_gas_msm
.bd_gas_msm2:
    mov r8d,22500
    cmp rdx,8
    jb .bd_gas_msm2_old
    mov r8d,144000
.bd_gas_msm2_old:
    mov ecx,288
    lea r9,[rip+.bd_discount_g2]
.bd_gas_msm:
    mov rax,rsi
    xor edx,edx
    div rcx
    test rax,rax
    jz .bd_gas_return
    mov ecx,128
    cmp rax,rcx
    cmovb rcx,rax
    movzx ecx,word ptr [r9+rcx*2-2]
    imul rcx,r8
    mul rcx
    mov ecx,1000
    cmp rdx,rcx
    jae .bd_gas_overflow
    div rcx
    ret
.bd_gas_pair:
    mov r8d,32600
    mov r9d,37700
    cmp rdx,8
    jb .bd_gas_pair_calc
    mov r8d,94540
    mov r9d,109330
.bd_gas_pair_calc:
    mov rax,rsi
    xor edx,edx
    mov ecx,384
    div rcx
    mul r8
    test rdx,rdx
    jnz .bd_gas_overflow
    add rax,r9
    jc .bd_gas_overflow
.bd_gas_return:
    ret
.bd_gas_overflow:
    mov rax,-1
    ret

# (host,id,msg,result) -> rc; dispatcher supplies fork activation.
# A real EVM error has rc0 and status2/14 with no gas left. Host resource errors
# are fatal return codes, never fabricated curve/precompile failure outputs.
evm_precompile_bls:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,640
    mov r12,rdi
    mov rbx,rsi
    mov r13,rdx
    mov r14,rcx
    mov rdi,r14
    xor eax,eax
    mov ecx,9
    rep stosq
    cmp rbx,11
    jb .bd_context
    cmp rbx,17
    ja .bd_context
    cmp qword ptr [r13+24],0
    jl .bd_context
    mov rdi,rbx
    mov rsi,[r13+144]
    mov rdx,[r12+48]
    call bls_precompile_gas
    mov rdx,[r13+24]
    cmp rdx,rax
    jb .bd_oog
    sub rdx,rax
    mov [r14+8],rdx
    mov r15,[r13+136]
    mov r13,[r13+144]
    cmp ebx,11
    je .bd_g1_add
    cmp ebx,12
    je .bd_g1_msm
    cmp ebx,13
    je .bd_g2_add
    cmp ebx,14
    je .bd_g2_msm
    cmp ebx,15
    je .bd_pairing
    cmp ebx,16
    je .bd_map1
    jmp .bd_map2
.bd_g1_add:
    cmp r13,256
    jne .bd_invalid
    mov rdi,r15
    mov rsi,rsp
    call bls_g1_decode
    test eax,eax
    jnz .bd_invalid
    lea rdi,[r15+128]
    lea rsi,[rsp+96]
    call bls_g1_decode
    test eax,eax
    jnz .bd_invalid
    mov rdi,rsp
    lea rsi,[rsp+96]
    mov rdx,rsp
    call bls_g1_add
    jmp .bd_encode1
.bd_g2_add:
    cmp r13,512
    jne .bd_invalid
    mov rdi,r15
    mov rsi,rsp
    call bls_g2_decode
    test eax,eax
    jnz .bd_invalid
    lea rdi,[r15+256]
    lea rsi,[rsp+192]
    call bls_g2_decode
    test eax,eax
    jnz .bd_invalid
    mov rdi,rsp
    lea rsi,[rsp+192]
    mov rdx,rsp
    call bls_g2_add
    jmp .bd_encode2
.bd_g1_msm:
    mov rdi,r15
    mov rsi,r13
    lea rdx,[rsp+384]
    call bls_g1_msm
    mov ebx,128
    jmp .bd_math_result
.bd_g2_msm:
    mov rdi,r15
    mov rsi,r13
    lea rdx,[rsp+384]
    call bls_g2_msm
    mov ebx,256
    jmp .bd_math_result
.bd_pairing:
    mov rdi,r15
    mov rsi,r13
    lea rdx,[rsp+384]
    call bls_pairing
    mov ebx,32
    jmp .bd_math_result
.bd_map1:
    cmp r13,64
    jne .bd_invalid
    mov rdi,r15
    mov rsi,rsp
    call bls_fp_decode
    test eax,eax
    jnz .bd_invalid
    mov rdi,rsp
    mov rsi,rsp
    call bls_map_g1
    test eax,eax
    jnz .bd_math_result
.bd_encode1:
    mov rdi,rsp
    lea rsi,[rsp+384]
    call bls_g1_encode
    mov ebx,128
    jmp .bd_success
.bd_map2:
    cmp r13,128
    jne .bd_invalid
    mov rdi,r15
    mov rsi,rsp
    call bls_fp_decode
    test eax,eax
    jnz .bd_invalid
    lea rdi,[r15+64]
    lea rsi,[rsp+48]
    call bls_fp_decode
    test eax,eax
    jnz .bd_invalid
    mov rdi,rsp
    mov rsi,rsp
    call bls_map_g2
    test eax,eax
    jnz .bd_math_result
.bd_encode2:
    mov rdi,rsp
    lea rsi,[rsp+384]
    call bls_g2_encode
    mov ebx,256
    jmp .bd_success
.bd_math_result:
    test eax,eax
    jz .bd_success
    cmp eax,64
    jae .bd_done
.bd_invalid:
    mov qword ptr [r14],14
    mov qword ptr [r14+8],0
    xor eax,eax
    jmp .bd_done
.bd_success:
    mov rdi,r12
    mov rsi,rbx
    call evm_host_alloc
    test rax,rax
    jz .bd_memory
    mov [r14+24],rax
    mov [r14+32],rbx
    mov rdi,rax
    lea rsi,[rsp+384]
    mov rcx,rbx
    rep movsb
    xor eax,eax
    jmp .bd_done
.bd_oog:
    mov qword ptr [r14],2
    xor eax,eax
    jmp .bd_done
.bd_context:
    mov eax,70
    jmp .bd_done
.bd_memory:
    mov eax,67
.bd_done:
    add rsp,640
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.section .rodata
.balign 8
.bd_fixed_prague:
    .quad 375,0,600,0,37700,5500,23800
.bd_fixed_chicago:
    .quad 1050,0,1620,0,109330,15400,66640
.bd_discount_g1:
    .word 1000,949,848,797,764,750,738,728,719,712,705,698,692,687,682,677
    .word 673,669,665,661,658,654,651,648,645,642,640,637,635,632,630,627
    .word 625,623,621,619,617,615,613,611,609,608,606,604,603,601,599,598
    .word 596,595,593,592,591,589,588,586,585,584,582,581,580,579,577,576
    .word 575,574,573,572,570,569,568,567,566,565,564,563,562,561,560,559
    .word 558,557,556,555,554,553,552,551,550,549,548,547,547,546,545,544
    .word 543,542,541,540,540,539,538,537,536,536,535,534,533,532,532,531
    .word 530,529,528,528,527,526,525,525,524,523,522,522,521,520,520,519
.bd_discount_g2:
    .word 1000,1000,923,884,855,832,812,796,782,770,759,749,740,732,724,717
    .word 711,704,699,693,688,683,679,674,670,666,663,659,655,652,649,646
    .word 643,640,637,634,632,629,627,624,622,620,618,615,613,611,609,607
    .word 606,604,602,600,598,597,595,593,592,590,589,587,586,584,583,582
    .word 580,579,578,576,575,574,573,571,570,569,568,567,566,565,563,562
    .word 561,560,559,558,557,556,555,554,553,552,552,551,550,549,548,547
    .word 546,545,545,544,543,542,541,541,540,539,538,537,537,536,535,535
    .word 534,533,532,532,531,530,530,529,528,528,527,526,526,525,524,524
.section .note.GNU-stack,"",@progbits
