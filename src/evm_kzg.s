.intel_syntax noprefix
.section .text
.global evm_kzg_decode_g1,evm_kzg_verify,evm_precompile_kzg
# EIP4844 compressed G1 decoding and verification. Field/group/pairing helpers
# are the experiment's handwritten BLS code. Public ceremony constants only.

# (compressed48,outAffineMont96) ->0/-1, accepting canonical infinity.
# Sign is lexicographic-largest y, distinct from map-to-curve's parity sgn0.
evm_kzg_decode_g1:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,256
    mov r12,rdi
    mov r13,rsi
    mov r15,rsp
    movzx ebx,byte ptr [r12]
    test ebx,0x80
    jz .kd_invalid
    mov qword ptr [r15+96],0
    mov qword ptr [r15+104],0
    lea rdi,[r15+112]
    mov rsi,r12
    mov ecx,6
    rep movsq
    and byte ptr [r15+112],31
    test ebx,0x40
    jz .kd_finite
    cmp ebx,0xc0
    jne .kd_invalid
    xor eax,eax
    xor ecx,ecx
.kd_infinity_check:
    or rax,[r15+112+rcx]
    add ecx,8
    cmp ecx,48
    jb .kd_infinity_check
    test rax,rax
    jnz .kd_invalid
    mov rdi,r13
    xor eax,eax
    mov ecx,12
    rep stosq
    jmp .kd_return
.kd_finite:
    lea rdi,[r15+96]
    mov rsi,r15
    call bls_fp_decode
    test eax,eax
    jnz .kd_invalid
    mov rdi,r15
    mov rsi,r15
    lea rdx,[r15+160]
    call bls_fp_mul
    lea rdi,[r15+160]
    mov rsi,r15
    mov rdx,rdi
    call bls_fp_mul
    lea rdi,[r15+160]
    lea rsi,[rip+kzg_fp_four]
    mov rdx,rdi
    call bls_fp_add
    lea rdi,[r15+160]
    lea rsi,[r15+48]
    call bls_fp_sqrt
    test eax,eax
    jz .kd_invalid
    lea rdi,[r15+48]
    lea rsi,[r15+208]
    call bls_fp_from_mont
    lea rdx,[rip+kzg_fp_half]
    mov ecx,40
    xor r14d,r14d
.kd_sign_compare:
    mov rax,[r15+208+rcx]
    cmp rax,[rdx+rcx]
    ja .kd_sign_largest
    jb .kd_sign_ready
    sub ecx,8
    jnc .kd_sign_compare
    jmp .kd_sign_ready
.kd_sign_largest:
    mov r14d,1
.kd_sign_ready:
    shr ebx,5
    and ebx,1
    cmp r14d,ebx
    je .kd_subgroup
    lea rdi,[r15+48]
    mov rsi,rdi
    call bls_fp_neg
.kd_subgroup:
    mov rdi,r15
    call bls_g1_subgroup
    test eax,eax
    jz .kd_invalid
    mov rdi,r13
    mov rsi,r15
    mov ecx,12
    rep movsq
    xor eax,eax
    jmp .kd_return
.kd_invalid:
    mov eax,-1
.kd_return:
    add rsp,256
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# Canonical scalar BE32 -> ordinary LE32. Zero is valid; r is not.
.kzg_scalar:
    xor ecx,ecx
    mov edx,24
.ks_reverse:
    mov rax,[rdi+rcx]
    bswap rax
    mov [rsi+rdx],rax
    add ecx,8
    sub edx,8
    jnc .ks_reverse
    lea rdi,[rip+bls_subgroup_order]
    mov ecx,24
.ks_compare:
    mov rax,[rsi+rcx]
    cmp rax,[rdi+rcx]
    jb .ks_valid
    ja .ks_invalid
    sub ecx,8
    jnc .ks_compare
.ks_invalid:
    mov eax,-1
    ret
.ks_valid:
    xor eax,eax
    ret

# Fixed192-byte input ->0 valid,14 invalid,>=64 fatal helper/resource failure.
# Verify e(C-yG1,G2) * e(-proof,[s]G2-zG2) == 1.
evm_kzg_verify:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,1408
    mov r12,rdi
    mov r15,rsp
    lea rdi,[r12+96]
    mov esi,48
    lea rdx,[r15+64]
    call sha256
    mov byte ptr [r15+64],1
    xor ecx,ecx
.kv_hash_compare:
    mov rax,[r15+64+rcx]
    cmp rax,[r12+rcx]
    jne .kv_invalid
    add ecx,8
    cmp ecx,32
    jb .kv_hash_compare
    lea rdi,[r12+32]
    mov rsi,r15
    call .kzg_scalar
    test eax,eax
    jnz .kv_invalid
    lea rdi,[r12+64]
    lea rsi,[r15+32]
    call .kzg_scalar
    test eax,eax
    jnz .kv_invalid
    lea rdi,[r12+96]
    lea rsi,[r15+96]
    call evm_kzg_decode_g1
    test eax,eax
    jnz .kv_invalid
    lea rdi,[r12+144]
    lea rsi,[r15+192]
    call evm_kzg_decode_g1
    test eax,eax
    jnz .kv_invalid
    lea rdi,[rip+kzg_g1_generator]
    lea rsi,[r15+32]
    mov edx,256
    lea rcx,[r15+288]
    call bls_g1_mul
    lea rdi,[r15+336]
    mov rsi,rdi
    call bls_fp_neg
    lea rdi,[r15+96]
    lea rsi,[r15+288]
    mov rdx,rdi
    call bls_g1_add
    lea rdi,[rip+kzg_g2_generator]
    mov rsi,r15
    mov edx,256
    lea rcx,[r15+384]
    call bls_g2_mul
    lea rdi,[r15+480]
    mov rsi,rdi
    call bls_fp2_neg
    lea rdi,[rip+kzg_g2_s]
    lea rsi,[r15+384]
    mov rdx,rsi
    call bls_g2_add
    lea rdi,[r15+240]
    mov rsi,rdi
    call bls_fp_neg
    lea rdi,[r15+96]
    lea rsi,[r15+576]
    call bls_g1_encode
    lea rdi,[rip+kzg_g2_generator]
    lea rsi,[r15+704]
    call bls_g2_encode
    lea rdi,[r15+192]
    lea rsi,[r15+960]
    call bls_g1_encode
    lea rdi,[r15+384]
    lea rsi,[r15+1088]
    call bls_g2_encode
    lea rdi,[r15+576]
    mov esi,768
    lea rdx,[r15+1344]
    call bls_pairing
    test eax,eax
    jnz .kv_return
    cmp byte ptr [r15+1375],1
    jne .kv_invalid
    xor eax,eax
    jmp .kv_return
.kv_invalid:
    mov eax,14
.kv_return:
    add rsp,1408
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# Established family wrapper. Historical activation is the parent's dispatcher.
evm_precompile_kzg:
    push r12
    push r13
    push r14
    mov r12,rdi
    mov r13,rdx
    mov r14,rcx
    mov rdi,r14
    xor eax,eax
    mov ecx,9
    rep stosq
    cmp rsi,10
    jne .kw_context
    cmp qword ptr [r13+24],0
    jl .kw_context
    cmp qword ptr [r13+24],50000
    jb .kw_oog
    mov rax,[r13+24]
    sub rax,50000
    mov [r14+8],rax
    cmp qword ptr [r13+144],192
    jne .kw_invalid
    mov rdi,[r13+136]
    call evm_kzg_verify
    test eax,eax
    jz .kw_success
    cmp eax,64
    jae .kw_done
.kw_invalid:
    mov qword ptr [r14],14
    mov qword ptr [r14+8],0
    xor eax,eax
    jmp .kw_done
.kw_success:
    mov rdi,r12
    mov esi,64
    call evm_host_alloc
    test rax,rax
    jz .kw_memory
    mov [r14+24],rax
    mov qword ptr [r14+32],64
    mov rdi,rax
    lea rsi,[rip+kzg_success_output]
    mov ecx,8
    rep movsq
    xor eax,eax
    jmp .kw_done
.kw_oog:
    mov qword ptr [r14],2
    xor eax,eax
    jmp .kw_done
.kw_context:
    mov eax,70
    jmp .kw_done
.kw_memory:
    mov eax,67
.kw_done:
    pop r14
    pop r13
    pop r12
    ret
.section .note.GNU-stack,"",@progbits
