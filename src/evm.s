.intel_syntax noprefix
.section .text
.global evm_run, evm_release, evm_trace_callback, evm_trace_user, evm_call_trace_callback

# One Polygon EVM frame. See private/evm-abi.md for the public SysV ABI.
# r12=context, r13=next stack word, r14=code, r15=pc, rbx=frame locals.
# Locals: 0 stack/map, 8 jump bitmap, 16 map size, 24 memory, 32 mmap size,
# 40 EVM memory size, 48 returndata, 56 returndata length, 64 mapping size,
# 80 opcode, 88..120 scalars, 128..255 BE words, 256..383 arithmetic scratch,
# 384 message, 568 child result, 640..1023 operation scratch.
# Trace locals: 720 callback,728 user,736 gas before,752 original stack top,
# 760 emitted,768 active opcode,776 frozen gas cost,784 failed charge,
# 792 original memory size. Globals are serialized request configuration.

.macro NEED n
    lea rax, [r13-32*\n]
    cmp rax, [rbx]
    jb .err_underflow
.endm
.macro ROOM
    mov rcx, [rbx]
    add rcx, 32768
    cmp r13, rcx
    jae .err_overflow
.endm
.macro GAS n
    cmp qword ptr [r12+0x18], \n
    jae .gas_ok\@
    mov qword ptr [rbx+784], \n
    jmp .err_oog
.gas_ok\@:
    sub qword ptr [r12+0x18], \n
.endm
.macro TRACE
    cmp qword ptr [rbx+720], 0
    je .trace_skip\@
    call .trace_step
.trace_skip\@:
.endm
.macro CB off
    mov r11, [r12+0xa8]
    test r11, r11
    jz .err_missing_host
    mov r11, [r11+\off]
    test r11, r11
    jz .err_missing_host
    mov rdi, [r12+0xa0]
    call r11
    test rax, rax
    jnz .err_host
.endm

evm_run:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 1032
    mov rbx, rsp
    mov r12, rdi
    xor eax, eax
    mov ecx, 129
    mov rdi, rsp
    rep stosq
    mov rax, [rip+evm_trace_callback]
    mov [rbx+720], rax
    mov rax, [rip+evm_trace_user]
    mov [rbx+728], rax
    xor eax, eax
    mov [r12+0x20], rax
    lea rdi, [r12+0xc0]
    mov ecx, 8
    rep stosq
    cmp qword ptr [r12], 8
    ja .err_revision
    mov rax, 1<<44
    cmp [r12+0x18], rax
    ja .err_context
    cmp qword ptr [r12+0x30], 16777216
    ja .err_context
    mov r14, [r12+0x28]
    cmp qword ptr [r12+0x30], 0
    je .validate_input
    test r14, r14
    jz .err_context
.validate_input:
    mov rax, 0x100000000
    cmp [r12+0x40], rax
    ja .err_context
    cmp qword ptr [r12+0x40], 0
    je .validate_memory
    cmp qword ptr [r12+0x38], 0
    je .err_context
.validate_memory:
    mov rcx, [r12+0xb0]
    test rcx, rcx
    jnz .memory_limit_set
    mov ecx, 67108864
    mov [r12+0xb0], rcx
.memory_limit_set:
    cmp rcx, rax
    ja .err_context
    mov rsi, [r12+0x30]
    add rsi, 32768+4095
    and rsi, -4096
    mov [rbx+16], rsi
    xor edi, edi
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
    cmp rax, -4095
    jae .err_oom
    mov [rbx], rax
    mov r13, rax
    add rax, 32768
    mov [rbx+8], rax
    xor r15d, r15d
.analyze:
    cmp r15, [r12+0x30]
    jae .analyzed
    movzx ecx, byte ptr [r14+r15]
    cmp ecx, 0x5b
    jne .analyze_push
    mov byte ptr [rax+r15], 1
.analyze_push:
    inc r15
    sub ecx, 0x60
    cmp ecx, 31
    ja .analyze
    lea r15, [r15+rcx+1]
    jmp .analyze
.analyzed:
    xor r15d, r15d
.loop:
    mov qword ptr [rbx+768], 0
    cmp qword ptr [r12+0x30], 0
    je .success
    mov rax, [r12+0xb8]
    test rax, rax
    jz .step
    cmp [r12+0xe0], rax
    jae .err_steps
.step:
    inc qword ptr [r12+0xe0]
    mov [r12+0xe8], r15
    xor eax, eax
    cmp r15, [r12+0x30]
    jae .opcode_ready
    movzx eax, byte ptr [r14+r15]
.opcode_ready:
    inc r15
    mov [rbx+80], rax
    cmp qword ptr [rbx+720], 0
    je .trace_prepared
    mov rcx, [r12+0x18]
    mov [rbx+736], rcx
    mov [rbx+752], r13
    mov qword ptr [rbx+760], 0
    mov qword ptr [rbx+768], 1
    mov qword ptr [rbx+784], 0
    mov qword ptr [rbx+816], 0
    mov qword ptr [rbx+856], 0
    mov rcx, [rbx+40]
    mov [rbx+792], rcx
.trace_prepared:
    cmp eax, 0x60
    jb .dispatch_low
    cmp eax, 0x80
    jb .push
    cmp eax, 0x90
    jb .dup
    cmp eax, 0xa0
    jb .swap
    cmp eax, 0xa5
    jb .log
    cmp eax, 0xf0
    je .create
    cmp eax, 0xf1
    je .call
    cmp eax, 0xf2
    je .call
    cmp eax, 0xf3
    je .return
    cmp eax, 0xf4
    je .call
    cmp eax, 0xf5
    je .create
    cmp eax, 0xfa
    je .call
    cmp eax, 0xfd
    je .revert
    cmp eax, 0xfe
    je .err_invalid
    cmp eax, 0xff
    je .selfdestruct
    jmp .err_undefined
.dispatch_low:
    lea rdx, [rip+.op_table]
    movsxd rax, dword ptr [rdx+rax*4]
    add rax, rdx
    jmp rax

.push:
    ROOM
    GAS 3
    TRACE
    mov r8, [rbx+80]
    sub r8, 0x5f
    mov qword ptr [r13], 0
    mov qword ptr [r13+8], 0
    mov qword ptr [r13+16], 0
    mov qword ptr [r13+24], 0
    xor ecx, ecx
.push_byte:
    xor eax, eax
    cmp r15, [r12+0x30]
    jae .push_zero
    mov al, [r14+r15]
.push_zero:
    mov rdx, r8
    sub rdx, rcx
    mov [r13+rdx-1], al
    inc r15
    inc rcx
    cmp rcx, r8
    jb .push_byte
    add r13, 32
    jmp .loop
.push0:
    cmp qword ptr [r12], 4
    jb .err_undefined
    ROOM
    GAS 2
    TRACE
    xor eax, eax
    jmp .push_u64
.dup:
    mov rax, [rbx+80]
    sub eax, 0x7f
    shl eax, 5
    mov rsi, r13
    sub rsi, rax
    cmp rsi, [rbx]
    jb .err_underflow
    ROOM
    GAS 3
    TRACE
    mov rdi, r13
    mov ecx, 4
    rep movsq
    add r13, 32
    jmp .loop
.swap:
    mov rax, [rbx+80]
    sub eax, 0x8e
    shl eax, 5
    mov rdi, r13
    sub rdi, rax
    cmp rdi, [rbx]
    jb .err_underflow
    GAS 3
    TRACE
    xor ecx, ecx
.swap_limb:
    mov rax, [r13+rcx-32]
    mov rdx, [rdi+rcx]
    mov [rdi+rcx], rax
    mov [r13+rcx-32], rdx
    add ecx, 8
    cmp ecx, 32
    jb .swap_limb
    jmp .loop
.pop:
    NEED 1
    GAS 2
    TRACE
    sub r13, 32
    jmp .loop
.add:
    NEED 2
    GAS 3
    TRACE
    mov rax, [r13-32]
    mov rcx, [r13-24]
    mov rdx, [r13-16]
    mov rsi, [r13-8]
    add [r13-64], rax
    adc [r13-56], rcx
    adc [r13-48], rdx
    adc [r13-40], rsi
    sub r13, 32
    jmp .loop
.sub:
    NEED 2
    GAS 3
    TRACE
    mov rax, [r13-32]
    mov rcx, [r13-24]
    mov rdx, [r13-16]
    mov rsi, [r13-8]
    sub rax, [r13-64]
    sbb rcx, [r13-56]
    sbb rdx, [r13-48]
    sbb rsi, [r13-40]
    mov [r13-64], rax
    mov [r13-56], rcx
    mov [r13-48], rdx
    mov [r13-40], rsi
    sub r13, 32
    jmp .loop
.mul:
    NEED 2
    GAS 5
    TRACE
    lea rdi, [r13-32]
    lea rsi, [r13-64]
    mov rdx, rsi
    call evm_u256_mul
    sub r13, 32
    jmp .loop
.divmod:
    NEED 2
    GAS 5
    TRACE
    lea rdi, [r13-32]
    lea rsi, [r13-64]
    lea rdx, [rbx+256]
    lea rcx, [rbx+288]
    test byte ptr [rbx+80], 1
    jnz .signed_div
    call evm_u256_divmod
    jmp .div_result
.signed_div:
    call evm_u256_sdivmod
.div_result:
    lea rsi, [rbx+256]
    cmp qword ptr [rbx+80], 6
    jb .div_copy
    add rsi, 32
.div_copy:
    lea rdi, [r13-64]
    mov ecx, 4
    rep movsq
    sub r13, 32
    jmp .loop
.modular:
    NEED 3
    GAS 8
    TRACE
    lea rdi, [r13-32]
    lea rsi, [r13-64]
    lea rdx, [r13-96]
    mov rcx, rdx
    cmp qword ptr [rbx+80], 8
    jne .mulmod
    call evm_u256_addmod
    jmp .mod_done
.mulmod:
    call evm_u256_mulmod
.mod_done:
    sub r13, 64
    jmp .loop
.exp:
    NEED 2
    mov ecx, 32
.exp_size:
    cmp byte ptr [r13+rcx-65], 0
    jne .exp_charge
    dec ecx
    jnz .exp_size
.exp_charge:
    imul rax, rcx, 50
    add rax, 10
    call .charge
    TRACE
    lea rdi, [r13-32]
    lea rsi, [r13-64]
    mov rdx, rsi
    call evm_u256_exp
    sub r13, 32
    jmp .loop
.signextend:
    NEED 2
    GAS 5
    TRACE
    lea rdi, [r13-32]
    call .word_saturate
    cmp rax, 31
    jae .binary_pop
    lea rdi, [r13-64]
    movsx edx, byte ptr [rdi+rax]
    sar edx, 31
    inc eax
.sign_fill:
    mov [rdi+rax], dl
    inc eax
    cmp eax, 32
    jb .sign_fill
.binary_pop:
    sub r13, 32
    jmp .loop
.compare:
    NEED 2
    GAS 3
    TRACE
    xor ebp, ebp
    mov ecx, 24
    mov rax, [r13-8]
    cmp rax, [r13-40]
    je .compare_lower
    cmp qword ptr [rbx+80], 0x12
    jb .compare_unsigned_high
    cmp qword ptr [rbx+80], 0x13
    ja .compare_unsigned_high
    cmp rax, [r13-40]
    setl bpl
    jmp .compare_relation
.compare_unsigned_high:
    cmp rax, [r13-40]
    setb bpl
    jmp .compare_relation
.compare_lower:
    sub ecx, 8
    js .compare_equal
    mov rax, [r13+rcx-32]
    cmp rax, [r13+rcx-64]
    je .compare_lower
    setb bpl
.compare_relation:
    cmp qword ptr [rbx+80], 0x14
    je .compare_false
    test byte ptr [rbx+80], 1
    jz .compare_result
    xor ebp, 1
    jmp .compare_result
.compare_equal:
    cmp qword ptr [rbx+80], 0x14
    sete bpl
    jmp .compare_result
.compare_false:
    xor ebp, ebp
.compare_result:
    sub r13, 64
    mov eax, ebp
    jmp .push_u64
.iszero:
    NEED 1
    GAS 3
    TRACE
    lea rdi, [r13-32]
    call .word_zero
    sete al
    movzx eax, al
    sub r13, 32
    jmp .push_u64
.bitwise:
    NEED 2
    GAS 3
    TRACE
    xor ecx, ecx
.bitwise_limb:
    mov rax, [r13+rcx-32]
    cmp qword ptr [rbx+80], 0x16
    je .bit_and
    cmp qword ptr [rbx+80], 0x17
    je .bit_or
    xor rax, [r13+rcx-64]
    jmp .bit_store
.bit_and:
    and rax, [r13+rcx-64]
    jmp .bit_store
.bit_or:
    or rax, [r13+rcx-64]
.bit_store:
    mov [r13+rcx-64], rax
    add ecx, 8
    cmp ecx, 32
    jb .bitwise_limb
    jmp .binary_pop
.not:
    NEED 1
    GAS 3
    TRACE
    not qword ptr [r13-32]
    not qword ptr [r13-24]
    not qword ptr [r13-16]
    not qword ptr [r13-8]
    jmp .loop
.byte:
    NEED 2
    GAS 3
    TRACE
    lea rdi, [r13-32]
    call .word_saturate
    xor edx, edx
    cmp rax, 31
    ja .byte_result
    mov ecx, 31
    sub ecx, eax
    movzx edx, byte ptr [r13+rcx-64]
.byte_result:
    sub r13, 64
    mov eax, edx
    jmp .push_u64
.shift:
    NEED 2
    GAS 3
    TRACE
    lea rdi, [r13-32]
    call .word_saturate
    mov [rbx+88], rax
    mov rsi, r13
    sub rsi, 64
    lea rdi, [rbx+256]
    mov ecx, 4
    rep movsq
    xor ebp, ebp
    cmp qword ptr [rbx+80], 0x1d
    jne .shift_sign_ready
    mov rbp, [rbx+280]
    sar rbp, 63
.shift_sign_ready:
    sub r13, 32
    cmp qword ptr [rbx+88], 256
    jb .shift_normal
    mov [r13-32], rbp
    mov [r13-24], rbp
    mov [r13-16], rbp
    mov [r13-8], rbp
    jmp .loop
.shift_normal:
    mov r8, [rbx+88]
    mov ecx, r8d
    shr r8, 6
    and ecx, 63
    xor r9d, r9d
.shift_limb:
    cmp qword ptr [rbx+80], 0x1b
    je .shift_left
    lea r10, [r9+r8]
    mov rax, rbp
    cmp r10, 4
    jae .shift_store
    mov rax, [rbx+r10*8+256]
    mov rdx, rbp
    cmp r10, 3
    jae .shift_right_combine
    mov rdx, [rbx+r10*8+264]
.shift_right_combine:
    shrd rax, rdx, cl
    jmp .shift_store
.shift_left:
    # Preserve SUB's sign flag: negative source limbs are zero-filled. Scratch
    # before the copied word may hold a preceding SSTORE's original value.
    xor eax, eax
    mov r10, r9
    sub r10, r8
    js .shift_store
    mov rax, [rbx+r10*8+256]
    xor edx, edx
    test r10, r10
    jz .shift_left_combine
    mov rdx, [rbx+r10*8+248]
.shift_left_combine:
    shld rax, rdx, cl
.shift_store:
    mov [r13+r9*8-32], rax
    inc r9
    cmp r9, 4
    jb .shift_limb
    jmp .loop
.clz:
    cmp qword ptr [r12], 7
    jb .err_undefined
    NEED 1
    GAS 5
    TRACE
    mov ecx, 3
.clz_limb:
    mov rax, [r13+rcx*8-32]
    test rax, rax
    jnz .clz_found
    dec ecx
    jns .clz_limb
    mov eax, 256
    jmp .clz_done
.clz_found:
    bsr rax, rax
    shl ecx, 6
    add eax, ecx
    mov ecx, 255
    sub ecx, eax
    mov eax, ecx
.clz_done:
    sub r13, 32
    jmp .push_u64

# Helpers deliberately jump to the frame unwind on fatal/exceptional failure.
.charge:
    cmp [r12+0x18], rax
    jae .charge_available
    mov [rbx+784], rax
    jmp .err_oog
.charge_available:
    sub [r12+0x18], rax
    ret
.word_zero:
    mov rax, [rdi]
    or rax, [rdi+8]
    or rax, [rdi+16]
    or rax, [rdi+24]
    ret
.word_saturate:
    mov rax, [rdi+8]
    or rax, [rdi+16]
    or rax, [rdi+24]
    jnz .saturate
    mov rax, [rdi]
    ret
.saturate:
    mov rax, -1
    ret
.word_u64:
    call .word_saturate
    cmp rax, -1
    je .err_memory_overflow
    ret
# Byte reversal also supports an aliased source/destination.
.reverse_word:
    mov rax, [rdi]
    mov rcx, [rdi+8]
    mov rdx, [rdi+16]
    mov r8, [rdi+24]
    bswap rax
    bswap rcx
    bswap rdx
    bswap r8
    mov [rsi+24], rax
    mov [rsi+16], rcx
    mov [rsi+8], rdx
    mov [rsi], r8
    ret
.push_u64:
    mov [r13], rax
    mov qword ptr [r13+8], 0
    mov qword ptr [r13+16], 0
    mov qword ptr [r13+24], 0
    add r13, 32
    jmp .loop
.push_be:
    mov rsi, r13
    call .reverse_word
    add r13, 32
    jmp .loop
.success:
    TRACE
    xor eax, eax
    jmp .halt
.err_oog: mov eax, 2
    jmp .halt
.err_memory_overflow:
    mov qword ptr [rbx+856], 1
    jmp .err_oog
.err_invalid: mov eax, 3
    jmp .halt
.err_undefined: mov eax, 4
    jmp .halt
.err_overflow: mov eax, 5
    jmp .halt
.err_underflow: mov eax, 6
    jmp .halt
.err_jump: mov eax, 7
    jmp .halt
.err_return_bounds: mov eax, 8
    jmp .halt
.err_static: mov eax, 9
    jmp .halt
.err_initcode: mov eax, 10
    jmp .halt
.err_missing_host:
    mov rax, -1
.err_host:
    mov [r12+0xd8], rax
    mov eax, 64
    jmp .halt
.err_revision: mov eax, 65
    jmp .halt
.err_unsupported: mov eax, 66
    jmp .halt
.err_memlimit: mov eax, 67
    jmp .halt
.err_steps: mov eax, 68
    jmp .halt
.err_oom: mov eax, 69
    jmp .halt
.err_context: mov eax, 70
.halt:
    mov rsp, rbx
    mov [r12+0xc0], rax
    cmp qword ptr [rbx+720], 0
    je .halt_untraced
    test rax, rax
    jz .halt_untraced
    cmp qword ptr [rbx+768], 0
    je .halt_untraced
    call .trace_fault
    mov rax, [r12+0xc0]
.halt_untraced:
    test rax, rax
    jz .halt_keep_refund
    mov qword ptr [r12+0x20], 0
.halt_keep_refund:
    cmp rax, 2
    jb .halt_keep_gas
    cmp rax, 64
    jae .halt_keep_gas
    mov qword ptr [r12+0x18], 0
.halt_keep_gas:
    cmp qword ptr [r12+0xd0], 0
    je .unmap_memory
    mov rax, [rbx+24]
    mov [r12+0xf0], rax
    mov rax, [rbx+32]
    mov [r12+0xf8], rax
    jmp .unmap_return
.unmap_memory:
    mov rdi, [rbx+24]
    mov rsi, [rbx+32]
    test rdi, rdi
    jz .unmap_return
    mov eax, 11
    syscall
.unmap_return:
    mov rdi, [rbx+48]
    mov rsi, [rbx+64]
    test rdi, rdi
    jz .unmap_stack
    mov eax, 11
    syscall
.unmap_stack:
    mov rdi, [rbx]
    mov rsi, [rbx+16]
    test rdi, rdi
    jz .finished
    mov eax, 11
    syscall
.finished:
    mov rax, [r12+0xc0]
    add rsp, 1032
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

evm_release:
    push rbx
    mov rbx, rdi
    mov rdi, [rbx+0xf0]
    test rdi, rdi
    jz .released
    mov rsi, [rbx+0xf8]
    mov eax, 11
    syscall
.released:
    mov qword ptr [rbx+0xc8], 0
    mov qword ptr [rbx+0xd0], 0
    mov qword ptr [rbx+0xf0], 0
    mov qword ptr [rbx+0xf8], 0
    pop rbx
    ret

.section .text
# Expand EVM memory after charging its exact quadratic gas cost. Linux mmap
# capacity is page rounded; MSIZE is independently rounded to 32 bytes.
.mem_expand:
    sub rsp, 24
    mov [rsp], rax
    cmp rax, [rbx+40]
    jbe .mem_done
    mov rcx, [rbx+40]
    call .mem_quote
    call .charge
    mov rax, [rsp]
    add rax, 31
    and rax, -32
    mov [rsp], rax
.mem_install:
    mov rax, [rsp]
    cmp rax, [r12+0xb0]
    ja .err_memlimit
    add rax, 4095
    and rax, -4096
    cmp rax, [rbx+32]
    jbe .mem_grew
    mov [rsp+8], rax
    mov rdi, [rbx+24]
    test rdi, rdi
    jz .mem_first
    mov rsi, [rbx+32]
    mov rdx, rax
    mov r10d, 1
    mov eax, 25
    syscall
    jmp .mem_mapped
# Resize after a caller has included the full memory quote in one gas debit.
.mem_paid_expand:
    sub rsp, 24
    cmp rax, [rbx+40]
    jbe .mem_done
    add rax, 31
    and rax, -32
    mov [rsp], rax
    jmp .mem_install
# (end in rax, old rounded memory bytes in rcx) -> exact incremental gas.
.mem_quote:
    cmp rax, rcx
    jbe .mem_quote_zero
    mov rdx, 0x1fffffffe0
    cmp rax, rdx
    ja .err_memory_overflow
    add rax, 31
    shr rax, 5
    mov rdx, rax
    imul rax, rax
    shr rax, 9
    lea rdx, [rdx+rdx*2]
    add rax, rdx
    shr rcx, 5
    mov rdx, rcx
    imul rcx, rcx
    shr rcx, 9
    lea rdx, [rdx+rdx*2]
    add rcx, rdx
    sub rax, rcx
    ret
.mem_quote_zero:
    xor eax, eax
    ret
.mem_first:
    mov rsi, rax
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
.mem_mapped:
    cmp rax, -4095
    jae .err_oom
    mov [rbx+24], rax
    mov rax, [rsp+8]
    mov [rbx+32], rax
.mem_grew:
    mov rax, [rsp]
    mov [rbx+40], rax
.mem_done:
    add rsp, 24
    ret
# rdi offset word, rsi length word -> rax offset, rdx length. Zero length
# ignores even a 256-bit offset; positive ranges reject integer overflow.
.range:
    sub rsp, 40
    mov [rsp], rdi
    mov rdi, rsi
    call .word_u64
    mov [rsp+16], rax
    test rax, rax
    jz .range_empty
    mov rdi, [rsp]
    call .word_u64
    mov [rsp+8], rax
    add rax, [rsp+16]
    jc .err_memory_overflow
    call .mem_expand
    mov rax, [rsp+8]
    mov rdx, [rsp+16]
    add rsp, 40
    ret
.range_empty:
    xor eax, eax
    xor edx, edx
    add rsp, 40
    ret
# Validate a range without paying gas or touching memory; return r8=end too.
.range_quote:
    sub rsp, 24
    mov [rsp], rdi
    mov rdi, rsi
    call .word_u64
    mov [rsp+8], rax
    test rax, rax
    jz .range_quote_zero
    mov rdi, [rsp]
    call .word_u64
    mov rdx, [rsp+8]
    mov r8, rax
    add r8, rdx
    jc .err_memory_overflow
    add rsp, 24
    ret
.range_quote_zero:
    xor eax, eax
    xor edx, edx
    xor r8d, r8d
    add rsp, 24
    ret
# Range with a complete dynamic gas quote before allocation or opcode effects.
# rax flat gas, rcx gas per ceil(length/32), rdx gas per byte. The interpreter
# has already charged any declared constant cost. Returns offset/length.
.range_charged:
    sub rsp, 72
    mov [rsp], rax
    mov [rsp+8], rcx
    mov [rsp+16], rdx
    call .range_quote
    mov [rsp+24], rax
    mov [rsp+32], rdx
    mov [rsp+40], r8
    mov rax, r8
    mov rcx, [rbx+40]
    call .mem_quote
    add rax, [rsp]
    mov rdx, [rsp+32]
    add rdx, 31
    shr rdx, 5
    imul rdx, [rsp+8]
    add rax, rdx
    mov rdx, [rsp+32]
    imul rdx, [rsp+16]
    add rax, rdx
    call .charge
    mov rax, [rsp+40]
    call .mem_paid_expand
    mov rax, [rsp+24]
    mov rdx, [rsp+32]
    add rsp, 72
    ret
.fixed_range:
    sub rsp, 24
    mov [rsp+8], rdx
    call .word_u64
    mov [rsp], rax
    add rax, [rsp+8]
    jc .err_memory_overflow
    call .mem_expand
    mov rax, [rsp]
    add rsp, 24
    ret
.mload:
    NEED 1
    GAS 3
    lea rdi, [r13-32]
    mov edx, 32
    call .fixed_range
    TRACE
    mov rdi, [rbx+24]
    add rdi, rax
    lea rsi, [r13-32]
    call .reverse_word
    jmp .loop
.mstore:
    NEED 2
    GAS 3
    lea rdi, [r13-32]
    mov edx, 32
    call .fixed_range
    TRACE
    mov rsi, [rbx+24]
    add rsi, rax
    lea rdi, [r13-64]
    call .reverse_word
    sub r13, 64
    jmp .loop
.mstore8:
    NEED 2
    GAS 3
    lea rdi, [r13-32]
    mov edx, 1
    call .fixed_range
    TRACE
    mov rdi, [rbx+24]
    mov dl, [r13-64]
    mov [rdi+rax], dl
    sub r13, 64
    jmp .loop
.copy:
    NEED 3
    GAS 3
    lea rdi, [r13-32]
    lea rsi, [r13-96]
    xor eax, eax
    mov ecx, 3
    xor edx, edx
    call .range_charged
    mov [rbx+88], rax
    mov [rbx+96], rdx
    TRACE
    lea rdi, [r13-64]
    call .word_saturate
    mov r8, [r12+0x38]
    mov r9, [r12+0x40]
    cmp qword ptr [rbx+80], 0x37
    je .copy_source
    mov r8, r14
    mov r9, [r12+0x30]
    cmp qword ptr [rbx+80], 0x39
    je .copy_source
    mov r8, [rbx+48]
    mov r9, [rbx+56]
    cmp rax, r9
    ja .err_return_bounds
    mov rcx, r9
    sub rcx, rax
    cmp [rbx+96], rcx
    ja .err_return_bounds
.copy_source:
    mov rdi, [rbx+24]
    add rdi, [rbx+88]
    mov rdx, [rbx+96]
    test rdx, rdx
    jz .copy_done
    xor ecx, ecx
    cmp rax, r9
    jae .copy_zeros
    mov rcx, r9
    sub rcx, rax
    cmp rcx, rdx
    cmova rcx, rdx
    sub rdx, rcx
    lea rsi, [r8+rax]
    rep movsb
.copy_zeros:
    mov rcx, rdx
    xor eax, eax
    rep stosb
.copy_done:
    sub r13, 96
    jmp .loop
.mcopy:
    cmp qword ptr [r12], 5
    jb .err_undefined
    NEED 3
    GAS 3
    lea rdi, [r13-32]
    mov ecx, 3
.mcopy_max:
    mov rax, [r13+rcx*8-32]
    cmp rax, [r13+rcx*8-64]
    ja .mcopy_selected
    jb .mcopy_source_max
    dec ecx
    jns .mcopy_max
    jmp .mcopy_selected
.mcopy_source_max:
    lea rdi, [r13-64]
.mcopy_selected:
    lea rsi, [r13-96]
    xor eax, eax
    mov ecx, 3
    xor edx, edx
    call .range_charged
    mov [rbx+96], rdx
    TRACE
    lea rdi, [r13-32]
    call .word_saturate
    mov [rbx+88], rax
    lea rdi, [r13-64]
    call .word_saturate
    mov [rbx+104], rax
    mov rcx, [rbx+96]
    test rcx, rcx
    jz .copy_done
    mov rdi, [rbx+24]
    mov rsi, rdi
    add rdi, [rbx+88]
    add rsi, [rbx+104]
    cmp rdi, rsi
    jbe .mcopy_forward
    lea rdi, [rdi+rcx-1]
    lea rsi, [rsi+rcx-1]
    std
    rep movsb
    cld
    jmp .copy_done
.mcopy_forward:
    rep movsb
    jmp .copy_done
.keccak:
    NEED 2
    GAS 30
    lea rdi, [r13-32]
    lea rsi, [r13-64]
    xor eax, eax
    mov ecx, 6
    xor edx, edx
    call .range_charged
    mov [rbx+88], rax
    mov [rbx+96], rdx
    TRACE
    mov rdi, [rbx+24]
    add rdi, [rbx+88]
    mov rsi, [rbx+96]
    lea rdx, [rbx+128]
    call keccak256
    sub r13, 64
    lea rdi, [rbx+128]
    jmp .push_be
.return:
    xor ebp, ebp
    jmp .return_common
.revert:
    mov ebp, 1
.return_common:
    NEED 2
    lea rdi, [r13-32]
    lea rsi, [r13-64]
    call .range
    TRACE
    test rdx, rdx
    jz .return_empty
    add rax, [rbx+24]
    mov [r12+0xc8], rax
    mov [r12+0xd0], rdx
.return_empty:
    mov eax, ebp
    jmp .halt
.calldataload:
    NEED 1
    GAS 3
    TRACE
    lea rdi, [r13-32]
    call .word_saturate
    mov r8, rax
    mov qword ptr [rbx+128], 0
    mov qword ptr [rbx+136], 0
    mov qword ptr [rbx+144], 0
    mov qword ptr [rbx+152], 0
    cmp r8, [r12+0x40]
    jae .calldata_loaded
    mov rcx, [r12+0x40]
    sub rcx, r8
    mov eax, 32
    cmp rcx, rax
    cmova rcx, rax
    mov rsi, [r12+0x38]
    add rsi, r8
    lea rdi, [rbx+128]
    rep movsb
.calldata_loaded:
    sub r13, 32
    lea rdi, [rbx+128]
    jmp .push_be
.address:
    ROOM
    GAS 2
    TRACE
    lea rdi, [r12+0x68]
    jmp .push_address
.caller:
    ROOM
    GAS 2
    TRACE
    lea rdi, [r12+0x80]
    jmp .push_address
.origin:
    ROOM
    GAS 2
    TRACE
    call .environment
    mov rdi, rax
    jmp .push_address
.coinbase:
    ROOM
    GAS 2
    TRACE
    call .environment
    lea rdi, [rax+0x18]
.push_address:
    # Convert the 20 BE bytes using a zero-padded BE word.
    mov qword ptr [rbx+128], 0
    mov dword ptr [rbx+136], 0
    mov rax, [rdi]
    mov [rbx+140], rax
    mov rax, [rdi+8]
    mov [rbx+148], rax
    mov eax, [rdi+16]
    mov [rbx+156], eax
    lea rdi, [rbx+128]
    jmp .push_be
.callvalue:
    ROOM
    GAS 2
    TRACE
    lea rdi, [r12+0x48]
    jmp .push_be
.gasprice:
    ROOM
    GAS 2
    TRACE
    call .environment
    lea rdi, [rax+0x30]
    jmp .push_be
.difficulty:
    ROOM
    GAS 2
    TRACE
    call .environment
    lea rdi, [rax+0x50]
    jmp .push_be
.basefee:
    cmp qword ptr [r12], 3
    jb .err_undefined
    ROOM
    GAS 2
    TRACE
    call .environment
    lea rdi, [rax+0x70]
    jmp .push_be
.calldatasize:
    ROOM
    GAS 2
    TRACE
    mov rax, [r12+0x40]
    jmp .push_u64
.codesize:
    ROOM
    GAS 2
    TRACE
    mov rax, [r12+0x30]
    jmp .push_u64
.returndatasize:
    ROOM
    GAS 2
    TRACE
    mov rax, [rbx+56]
    jmp .push_u64
.number:
    ROOM
    GAS 2
    TRACE
    call .environment
    mov rax, [rax+0x90]
    jmp .push_u64
.timestamp:
    ROOM
    GAS 2
    TRACE
    call .environment
    mov rax, [rax+0x98]
    jmp .push_u64
.gaslimit:
    ROOM
    GAS 2
    TRACE
    call .environment
    mov rax, [rax+0xa0]
    jmp .push_u64
.chainid:
    cmp qword ptr [r12], 1
    jb .err_undefined
    ROOM
    GAS 2
    TRACE
    call .environment
    mov rax, [rax+0xa8]
    jmp .push_u64
.pc:
    ROOM
    GAS 2
    TRACE
    lea rax, [r15-1]
    jmp .push_u64
.msize:
    ROOM
    GAS 2
    TRACE
    mov rax, [rbx+40]
    jmp .push_u64
.gas:
    ROOM
    GAS 2
    TRACE
    mov rax, [r12+0x18]
    jmp .push_u64
.jumpdest:
    GAS 1
    TRACE
    jmp .loop
.jump:
    NEED 1
    GAS 8
    TRACE
    lea rdi, [r13-32]
    sub r13, 32
    jmp .jump_taken
.jumpi:
    NEED 2
    GAS 10
    TRACE
    lea rdi, [r13-64]
    call .word_zero
    lea rdi, [r13-32]
    sub r13, 64
    test rax, rax
    jz .loop
.jump_taken:
    call .word_saturate
    cmp rax, [r12+0x30]
    jae .err_jump
    mov rcx, [rbx+8]
    cmp byte ptr [rcx+rax], 1
    jne .err_jump
    mov r15, rax
    jmp .loop
.environment:
    mov rax, [r12+0x98]
    test rax, rax
    jz .err_context
    ret

# Account access is charged by the caller before reading any account field.
# Input rsi points to 20 BE address bytes; all callbacks use private BE scratch.
.account_gas:
    sub rsp, 8
    cmp qword ptr [r12], 2
    jb .account_istanbul
    mov eax, 100
    call .charge
    lea rdx, [rbx+120]
    CB 0
    xor eax, eax
    cmp qword ptr [rbx+120], 0
    jne .account_charge
    mov eax, 2500
    jmp .account_charge
.account_istanbul:
    mov eax, 700
    cmp qword ptr [r12], 1
    jae .account_charge
    cmp qword ptr [rbx+80], 0x31
    je .account_petersburg
    cmp qword ptr [rbx+80], 0x3f
    jne .account_charge
.account_petersburg:
    mov eax, 400
.account_charge:
    call .charge
    add rsp, 8
    ret
.top_address:
    lea rdi, [r13-32]
    lea rsi, [rbx+128]
    call .reverse_word
    ret
.balance:
    NEED 1
    call .top_address
    lea rsi, [rbx+140]
    call .account_gas
    TRACE
    lea rsi, [rbx+140]
    lea rdx, [rbx+160]
    CB 0x10
    sub r13, 32
    lea rdi, [rbx+160]
    jmp .push_be
.selfbalance:
    cmp qword ptr [r12], 1
    jb .err_undefined
    ROOM
    GAS 5
    TRACE
    lea rsi, [r12+0x68]
    lea rdx, [rbx+160]
    CB 0x10
    lea rdi, [rbx+160]
    jmp .push_be
.extcodesize:
    NEED 1
    call .top_address
    lea rsi, [rbx+140]
    call .account_gas
    TRACE
    lea rsi, [rbx+140]
    lea rdx, [rbx+88]
    CB 0x18
    sub r13, 32
    mov rax, [rbx+88]
    jmp .push_u64
.extcodehash:
    NEED 1
    call .top_address
    lea rsi, [rbx+140]
    call .account_gas
    TRACE
    lea rsi, [rbx+140]
    lea rdx, [rbx+160]
    CB 0x20
    sub r13, 32
    lea rdi, [rbx+160]
    jmp .push_be
.extcodecopy:
    NEED 4
    mov eax, 700
    cmp qword ptr [r12], 2
    jb .extcopy_constant
    mov eax, 100
.extcopy_constant:
    call .charge
    lea rdi, [r13-64]
    lea rsi, [r13-128]
    call .range_quote
    mov [rbx+88], rax
    mov [rbx+96], rdx
    mov [rbx+872], r8
    mov rax, r8
    mov rcx, [rbx+40]
    call .mem_quote
    mov rdx, [rbx+96]
    add rdx, 31
    shr rdx, 5
    lea rdx, [rdx+rdx*2]
    add rax, rdx
    mov [rbx+864], rax
    call .top_address
    cmp qword ptr [r12], 2
    jb .extcopy_charge
    lea rsi, [rbx+140]
    lea rdx, [rbx+120]
    CB 0
    cmp qword ptr [rbx+120], 0
    jne .extcopy_charge
    add qword ptr [rbx+864], 2500
.extcopy_charge:
    mov rax, [rbx+864]
    call .charge
    mov rax, [rbx+872]
    call .mem_paid_expand
    TRACE
    lea rdi, [r13-96]
    call .word_saturate
    mov [rbx+104], rax
    mov rdi, [rbx+24]
    add rdi, [rbx+88]
    mov rcx, [rbx+96]
    test rcx, rcx
    jz .extcopy_done
    xor eax, eax
    rep stosb
    lea rsi, [rbx+140]
    mov rdx, [rbx+104]
    mov rcx, [rbx+24]
    add rcx, [rbx+88]
    mov r8, [rbx+96]
    lea r9, [rbx+112]
    CB 0x28
    mov rax, [rbx+112]
    cmp rax, [rbx+96]
    ja .err_missing_host
.extcopy_done:
    sub r13, 128
    jmp .loop
.blockhash:
    NEED 1
    GAS 20
    TRACE
    call .environment
    mov rbp, [rax+0x90]
    lea rdi, [r13-32]
    call .word_saturate
    cmp rax, rbp
    jae .blockhash_zero
    sub rbp, rax
    cmp rbp, 256
    ja .blockhash_zero
    mov rsi, rax
    lea rdx, [rbx+128]
    CB 0x70
    sub r13, 32
    lea rdi, [rbx+128]
    jmp .push_be
.blockhash_zero:
    sub r13, 32
    xor eax, eax
    jmp .push_u64
.sload:
    NEED 1
    call .top_address
    mov eax, 800
    cmp qword ptr [r12], 0
    jne .sload_istanbul
    mov eax, 200
.sload_istanbul:
    cmp qword ptr [r12], 2
    jb .sload_charge
    lea rsi, [r12+0x68]
    lea rdx, [rbx+128]
    lea rcx, [rbx+120]
    CB 8
    mov eax, 100
    cmp qword ptr [rbx+120], 0
    jne .sload_charge
    mov eax, 2100
    cmp qword ptr [r12], 8
    jb .sload_charge
    mov eax, 5460
.sload_charge:
    call .charge
    TRACE
    lea rsi, [r12+0x68]
    lea rdx, [rbx+128]
    lea rcx, [rbx+160]
    xor r8d, r8d
    CB 0x38
    sub r13, 32
    lea rdi, [rbx+160]
    jmp .push_be
.sstore:
    NEED 2
    cmp qword ptr [r12], 0
    je .sstore_no_sentry
    cmp qword ptr [r12+0x18], 2300
    jbe .err_oog
.sstore_no_sentry:
    call .top_address
    lea rdi, [r13-64]
    lea rsi, [rbx+160]
    call .reverse_word
    cmp qword ptr [r12], 0
    je .sstore_legacy
    mov qword ptr [rbx+88], 800
    mov qword ptr [rbx+96], 5000
    mov qword ptr [rbx+104], 15000
    mov qword ptr [rbx+112], 0
    cmp qword ptr [r12], 2
    jb .sstore_fetch
    mov qword ptr [rbx+88], 100
    mov qword ptr [rbx+96], 2900
    cmp qword ptr [r12], 3
    jb .sstore_warm
    mov qword ptr [rbx+104], 4800
    cmp qword ptr [r12], 8
    jb .sstore_warm
    mov qword ptr [rbx+96], 2060
    mov qword ptr [rbx+104], 3960
.sstore_warm:
    lea rsi, [r12+0x68]
    lea rdx, [rbx+128]
    lea rcx, [rbx+120]
    CB 8
    cmp qword ptr [rbx+120], 0
    jne .sstore_fetch
    mov qword ptr [rbx+112], 2100
    cmp qword ptr [r12], 8
    jb .sstore_fetch
    mov qword ptr [rbx+112], 2940
.sstore_fetch:
    lea rsi, [r12+0x68]
    lea rdx, [rbx+128]
    lea rcx, [rbx+192]
    lea r8, [rbx+224]
    CB 0x38
    lea rdi, [rbx+160]
    lea rsi, [rbx+192]
    call .words_equal
    jz .sstore_read_cost
    lea rdi, [rbx+192]
    lea rsi, [rbx+224]
    call .words_equal
    jnz .sstore_dirty
    lea rdi, [rbx+224]
    call .word_zero
    jz .sstore_create
    lea rdi, [rbx+160]
    call .word_zero
    jnz .sstore_reset_cost
    mov rax, [rbx+104]
    add [r12+0x20], rax
.sstore_reset_cost:
    mov rax, [rbx+96]
    jmp .sstore_charge
.sstore_create:
    mov eax, 20000
    jmp .sstore_charge
.sstore_dirty:
    lea rdi, [rbx+224]
    call .word_zero
    jz .sstore_restored
    lea rdi, [rbx+192]
    call .word_zero
    jnz .sstore_dirty_newzero
    mov rax, [rbx+104]
    sub [r12+0x20], rax
.sstore_dirty_newzero:
    lea rdi, [rbx+160]
    call .word_zero
    jnz .sstore_restored
    mov rax, [rbx+104]
    add [r12+0x20], rax
.sstore_restored:
    lea rdi, [rbx+160]
    lea rsi, [rbx+224]
    call .words_equal
    jnz .sstore_read_cost
    lea rdi, [rbx+224]
    call .word_zero
    mov rax, [rbx+96]
    jnz .sstore_refund_restore
    mov eax, 20000
.sstore_refund_restore:
    sub rax, [rbx+88]
    add [r12+0x20], rax
.sstore_read_cost:
    mov rax, [rbx+88]
.sstore_charge:
    add rax, [rbx+112]
    call .charge
    TRACE
    test qword ptr [r12+8], 1
    jnz .err_static
    lea rsi, [r12+0x68]
    lea rdx, [rbx+128]
    lea rcx, [rbx+160]
    CB 0x40
    sub r13, 64
    jmp .loop
.sstore_legacy:
    mov qword ptr [rbx+112], 0
    lea rsi, [r12+0x68]
    lea rdx, [rbx+128]
    lea rcx, [rbx+192]
    xor r8d, r8d
    CB 0x38
    lea rdi, [rbx+192]
    call .word_zero
    jz .sstore_legacy_empty
    lea rdi, [rbx+160]
    call .word_zero
    jnz .sstore_legacy_reset
    add qword ptr [r12+0x20], 15000
.sstore_legacy_reset:
    mov eax, 5000
    jmp .sstore_charge
.sstore_legacy_empty:
    lea rdi, [rbx+160]
    call .word_zero
    jz .sstore_legacy_reset
    mov eax, 20000
    jmp .sstore_charge
.words_equal:
    mov rax, [rdi]
    xor rax, [rsi]
    mov rcx, [rdi+8]
    xor rcx, [rsi+8]
    or rax, rcx
    mov rcx, [rdi+16]
    xor rcx, [rsi+16]
    or rax, rcx
    mov rcx, [rdi+24]
    xor rcx, [rsi+24]
    or rax, rcx
    ret
.tload:
    cmp qword ptr [r12], 5
    jb .err_undefined
    NEED 1
    GAS 100
    TRACE
    call .top_address
    lea rsi, [r12+0x68]
    lea rdx, [rbx+128]
    lea rcx, [rbx+160]
    CB 0x48
    sub r13, 32
    lea rdi, [rbx+160]
    jmp .push_be
.tstore:
    cmp qword ptr [r12], 5
    jb .err_undefined
    NEED 2
    GAS 100
    TRACE
    test qword ptr [r12+8], 1
    jnz .err_static
    call .top_address
    lea rdi, [r13-64]
    lea rsi, [rbx+160]
    call .reverse_word
    lea rsi, [r12+0x68]
    lea rdx, [rbx+128]
    lea rcx, [rbx+160]
    CB 0x50
    sub r13, 64
    jmp .loop
.log:
    mov rax, [rbx+80]
    sub rax, 0xa0
    mov [rbx+104], rax
    lea rcx, [rax+2]
    shl rcx, 5
    mov rdx, r13
    sub rdx, rcx
    cmp rdx, [rbx]
    jb .err_underflow
    lea rdi, [r13-32]
    lea rsi, [r13-64]
    mov rax, [rbx+104]
    inc rax
    imul rax, rax, 375
    xor ecx, ecx
    mov edx, 8
    call .range_charged
    mov [rbx+88], rax
    mov [rbx+96], rdx
    TRACE
    test qword ptr [r12+8], 1
    jnz .err_static
    xor ebp, ebp
.log_topic:
    cmp rbp, [rbx+104]
    jae .log_emit
    mov rax, rbp
    shl rax, 5
    lea rsi, [rbx+rax+256]
    mov rdi, r13
    sub rdi, rax
    sub rdi, 96
    call .reverse_word
    inc rbp
    jmp .log_topic
.log_emit:
    lea rsi, [r12+0x68]
    mov rdx, [rbx+24]
    add rdx, [rbx+88]
    mov rcx, [rbx+96]
    lea r8, [rbx+256]
    mov r9, [rbx+104]
    CB 0x58
    mov rax, [rbx+104]
    add rax, 2
    shl rax, 5
    sub r13, rax
    jmp .loop

.call:
    mov ebp, 0
    cmp eax, 0xf1
    je .call_value_args
    inc ebp
    cmp eax, 0xf2
    je .call_value_args
    inc ebp
    cmp eax, 0xf4
    je .call_six_args
    inc ebp
.call_six_args:
    NEED 6
    mov qword ptr [rbx+688], 192
    jmp .call_init
.call_value_args:
    NEED 7
    mov qword ptr [rbx+688], 224
.call_init:
    mov eax, 700
    cmp qword ptr [r12], 2
    jb .call_base_gas
    mov eax, 100
.call_base_gas:
    call .charge
    call .message_init
    mov qword ptr [rbx+808], 0
    mov qword ptr [rbx+816], 0
    mov [rbx+640], rbp
    mov [rbx+384], rbp
    lea rdi, [r13-32]
    call .word_saturate
    mov [rbx+648], rax
    lea rdi, [r13-64]
    lea rsi, [rbx+128]
    call .reverse_word
    lea rsi, [rbx+140]
    lea rdi, [rbx+464]
    mov ecx, 20
    rep movsb
    lea rsi, [rbx+464]
    cmp ebp, 1
    je .call_own_recipient
    cmp ebp, 2
    jne .call_copy_recipient
.call_own_recipient:
    lea rsi, [r12+0x68]
.call_copy_recipient:
    lea rdi, [rbx+416]
    mov ecx, 20
    rep movsb
    lea rsi, [r12+0x68]
    cmp ebp, 2
    jne .call_sender
    lea rsi, [r12+0x80]
.call_sender:
    lea rdi, [rbx+440]
    mov ecx, 20
    rep movsb
    mov qword ptr [rbx+696], 0
    cmp ebp, 2
    ja .call_static_flag
    je .call_delegate_value
    lea rdi, [r13-96]
    call .word_zero
    setnz byte ptr [rbx+696]
    lea rdi, [r13-96]
    lea rsi, [rbx+488]
    call .reverse_word
    jmp .call_ranges
.call_delegate_value:
    lea rsi, [r12+0x48]
    lea rdi, [rbx+488]
    mov ecx, 4
    rep movsq
    jmp .call_ranges
.call_static_flag:
    or qword ptr [rbx+392], 1
.call_ranges:
    mov rax, [rbx+688]
    lea rdi, [r13+96]
    sub rdi, rax
    lea rsi, [rdi-32]
    call .range_quote
    mov [rbx+656], rax
    mov [rbx+664], rdx
    mov [rbx+832], r8
    mov rax, [rbx+688]
    lea rdi, [r13+32]
    sub rdi, rax
    lea rsi, [rdi-32]
    call .range_quote
    mov [rbx+672], rax
    mov [rbx+680], rdx
    cmp r8, [rbx+832]
    cmovb r8, [rbx+832]
    mov [rbx+832], r8
    mov rax, r8
    mov rcx, [rbx+40]
    call .mem_quote
    mov [rbx+840], rax
    cmp qword ptr [r12], 2
    jb .call_value_cost
    lea rsi, [rbx+464]
    lea rdx, [rbx+120]
    CB 0
    cmp qword ptr [rbx+120], 0
    jne .call_delegation_gas
    GAS 2500
.call_delegation_gas:
    cmp qword ptr [r12], 6
    jb .call_value_cost
    lea rsi, [rbx+464]
    lea rdx, [rbx+120]
    CB 0x18
    cmp qword ptr [rbx+120], 23
    jne .call_value_cost
    lea rsi, [rbx+464]
    xor edx, edx
    lea rcx, [rbx+128]
    mov r8d, 23
    lea r9, [rbx+120]
    CB 0x28
    cmp qword ptr [rbx+120], 23
    jne .err_missing_host
    cmp word ptr [rbx+128], 0x01ef
    jne .call_value_cost
    cmp byte ptr [rbx+130], 0
    jne .call_value_cost
    lea rsi, [rbx+131]
    call .account_gas
.call_value_cost:
    mov qword ptr [rbx+816], 1
    cmp qword ptr [rbx+696], 0
    je .call_limit_gas
    mov qword ptr [rbx+808], 9000
    cmp qword ptr [rbx+640], 0
    jne .call_limit_gas
    lea rsi, [rbx+464]
    lea rdx, [rbx+120]
    CB 0x30
    cmp qword ptr [rbx+120], 0
    je .call_limit_gas
    add qword ptr [rbx+808], 25000
.call_limit_gas:
    mov rdx, [rbx+840]
    add rdx, [rbx+808]
    mov rax, [r12+0x18]
    sub rax, rdx
    mov rcx, rax
    shr rcx, 6
    sub rax, rcx
    cmp rax, [rbx+648]
    cmova rax, [rbx+648]
    mov [rbx+704], rax
    add rax, rdx
    jc .call_cost_overflow
    call .charge
    mov rax, [rbx+832]
    call .mem_paid_expand
    mov rax, [rbx+704]
    cmp qword ptr [rbx+696], 0
    je .call_set_gas
    add rax, 2300
.call_set_gas:
    mov [rbx+408], rax
    jmp .invoke_child
.call_cost_overflow:
    mov qword ptr [rbx+816], 0
    jmp .err_oog

.create:
    cmp qword ptr [rbx+80], 0xf5
    je .create2_args
    NEED 3
    mov ebp, 4
    mov qword ptr [rbx+688], 96
    jmp .create_init
.create2_args:
    NEED 4
    mov ebp, 5
    mov qword ptr [rbx+688], 128
.create_init:
    GAS 32000
    call .message_init
    mov [rbx+640], rbp
    mov [rbx+384], rbp
    mov qword ptr [rbx+672], 0
    mov qword ptr [rbx+680], 0
    lea rdi, [r13-96]
    call .word_u64
    xor ecx, ecx
    cmp qword ptr [r12], 4
    jb .create_hash_cost
    cmp rax, 49152
    ja .err_initcode
    mov ecx, 2
.create_hash_cost:
    cmp ebp, 5
    jne .create_word_cost
    add ecx, 6
.create_word_cost:
    lea rdi, [r13-64]
    lea rsi, [r13-96]
    xor eax, eax
    xor edx, edx
    call .range_charged
    mov [rbx+656], rax
    mov [rbx+664], rdx
    TRACE
    test qword ptr [r12+8], 1
    jnz .err_static
    cmp ebp, 5
    jne .create_sender
    lea rdi, [r13-128]
    lea rsi, [rbx+536]
    call .reverse_word
.create_sender:
    lea rsi, [r12+0x68]
    lea rdi, [rbx+440]
    mov ecx, 20
    rep movsb
    lea rdi, [r13-32]
    call .word_zero
    mov qword ptr [rbx+696], 0
    setnz byte ptr [rbx+696]
    lea rdi, [r13-32]
    lea rsi, [rbx+488]
    call .reverse_word
    mov rax, [r12+0x18]
    mov rcx, rax
    shr rcx, 6
    sub rax, rcx
    sub [r12+0x18], rax
    mov [rbx+704], rax
    mov [rbx+408], rax
.invoke_child:
    TRACE
    cmp qword ptr [rbx+640], 0
    jne .invoke_allowed
    cmp qword ptr [rbx+696], 0
    je .invoke_allowed
    test qword ptr [r12+8], 1
    jnz .err_static
.invoke_allowed:
    mov rax, [rbx+24]
    add rax, [rbx+656]
    mov [rbx+520], rax
    mov rax, [rbx+664]
    mov [rbx+528], rax
    cmp qword ptr [r12+0x10], 1024
    jae .child_depth
    cmp qword ptr [rbx+696], 0
    je .child_call
    lea rsi, [r12+0x68]
    lea rdx, [rbx+160]
    CB 0x10
    lea rsi, [rbx+160]
    lea rdi, [rbx+488]
    mov ecx, 32
    repe cmpsb
    jb .child_balance
.child_call:
    lea rsi, [rbx+384]
    lea rdx, [rbx+568]
    CB 0x68
    jmp .child_result
.child_depth:
    mov qword ptr [rbx+568], 17
    jmp .child_soft
.child_balance:
    mov qword ptr [rbx+568], 15
.child_soft:
    mov rax, [rbx+408]
    mov [rbx+576], rax
    # Depth/balance prechecks avoid invoking the host, but are real attempted
    # child calls. Deliver balanced trace events with their unchanged gas.
    mov rax, [rip+evm_call_trace_callback]
    test rax, rax
    jz .child_result
    mov rdi, [r12+0xa0]
    lea rsi, [rbx+384]
    lea rdx, [rbx+568]
    xor ecx, ecx
    call rax
    test rax, rax
    jnz .err_steps
    mov rdi, [r12+0xa0]
    lea rsi, [rbx+384]
    lea rdx, [rbx+568]
    mov ecx, 1
    call [rip+evm_call_trace_callback]
    test rax, rax
    jnz .err_steps
.child_result:
    mov rax, [rbx+568]
    cmp rax, 64
    jb .child_evm_result
    mov rcx, [rbx+632]
    mov [r12+0xd8], rcx
    jmp .halt
.child_evm_result:
    cmp rax, 17
    ja .err_missing_host
    mov rcx, [rbx+576]
    cmp rcx, [rbx+408]
    ja .err_missing_host
    add [r12+0x18], rcx
    test rax, rax
    jnz .child_no_refund
    mov rcx, [rbx+584]
    add [r12+0x20], rcx
.child_no_refund:
    mov qword ptr [rbx+56], 0
    cmp qword ptr [rbx+640], 4
    jb .child_output
    cmp rax, 1
    jne .child_output_done
.child_output:
    cmp rax, 1
    ja .child_output_done
    mov rax, [rbx+600]
    test rax, rax
    jz .child_output_done
    cmp rax, [r12+0xb0]
    ja .err_memlimit
    cmp qword ptr [rbx+592], 0
    je .err_missing_host
    mov [rbx+56], rax
    cmp rax, [rbx+64]
    jbe .child_copy_output
    mov rdi, [rbx+48]
    test rdi, rdi
    jz .child_allocate_output
    mov rsi, [rbx+64]
    mov eax, 11
    syscall
    mov qword ptr [rbx+48], 0
    mov qword ptr [rbx+64], 0
.child_allocate_output:
    xor edi, edi
    mov rsi, [rbx+56]
    add rsi, 4095
    and rsi, -4096
    mov [rbx+64], rsi
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
    cmp rax, -4095
    jae .err_oom
    mov [rbx+48], rax
.child_copy_output:
    mov rdi, [rbx+48]
    mov rsi, [rbx+592]
    mov rcx, [rbx+56]
    rep movsb
.child_output_done:
    sub r13, [rbx+688]
    cmp qword ptr [rbx+640], 4
    jae .child_create_result
    mov rax, [rbx+568]
    cmp rax, 1
    ja .child_push_success
    mov rcx, [rbx+680]
    cmp rcx, [rbx+56]
    cmova rcx, [rbx+56]
    mov rdi, [rbx+24]
    add rdi, [rbx+672]
    mov rsi, [rbx+48]
    rep movsb
.child_push_success:
    cmp qword ptr [rbx+568], 0
    sete al
    movzx eax, al
    jmp .push_u64
.child_create_result:
    cmp qword ptr [rbx+568], 0
    jne .child_create_failed
    lea rdi, [rbx+608]
    jmp .push_address
.child_create_failed:
    xor eax, eax
    jmp .push_u64
.message_init:
    lea rdi, [rbx+384]
    xor eax, eax
    mov ecx, 32
    rep stosq
    mov rax, [r12+8]
    and eax, 1
    mov [rbx+392], rax
    mov rax, [r12+0x10]
    inc rax
    mov [rbx+400], rax
    ret

.selfdestruct:
    NEED 1
    mov qword ptr [rbx+848], 5000
    cmp qword ptr [r12], 2
    jb .selfdestruct_address
    GAS 5000
    mov qword ptr [rbx+848], 0
.selfdestruct_address:
    call .top_address
    cmp qword ptr [r12], 2
    jb .selfdestruct_balance
    lea rsi, [rbx+140]
    lea rdx, [rbx+120]
    CB 0
    cmp qword ptr [rbx+120], 0
    jne .selfdestruct_balance
    add qword ptr [rbx+848], 2600
.selfdestruct_balance:
    lea rsi, [r12+0x68]
    lea rdx, [rbx+160]
    CB 0x10
    lea rdi, [rbx+160]
    call .word_zero
    jz .selfdestruct_apply
    lea rsi, [rbx+140]
    lea rdx, [rbx+120]
    CB 0x30
    cmp qword ptr [rbx+120], 0
    je .selfdestruct_apply
    add qword ptr [rbx+848], 25000
.selfdestruct_apply:
    mov rax, [rbx+848]
    call .charge
    TRACE
    test qword ptr [r12+8], 1
    jnz .err_static
    lea rsi, [r12+0x68]
    lea rdx, [rbx+140]
    lea rcx, [rbx+120]
    CB 0x60
    cmp qword ptr [r12], 3
    jae .success
    cmp qword ptr [rbx+120], 0
    je .success
    add qword ptr [r12+0x20], 24000
    jmp .success

# Optional read-only opcode observation. Preserve all volatile registers so
# enabling tracing cannot alter instruction operands. Callback data is borrowed
# only during this call. Phase0 appends a step; phase1 amends that step's fault.
.trace_step:
    cmp qword ptr [rbx+768], 0
    je .trace_return
    cmp qword ptr [rbx+760], 0
    jne .trace_return
    push rax
    push rcx
    push rdx
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    sub rsp, 128
    mov rax, [rbx+736]
    sub rax, [r12+0x18]
    mov [rbx+776], rax
    mov qword ptr [rsp+80], 0
    mov qword ptr [rsp+88], 0
    mov qword ptr [rbx+760], 1
    jmp .trace_emit
.trace_fault:
    push rax
    push rcx
    push rdx
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    sub rsp, 128
    mov rax, [rbx+760]
    mov [rsp+80], rax
    test rax, rax
    jnz .trace_fault_known
    cmp qword ptr [r12+0xc0], 2
    jne .trace_fault_paid
    cmp qword ptr [rbx+856], 0
    jne .trace_fault_constant
    cmp qword ptr [rbx+816], 0
    jne .trace_fault_paid
    mov rax, [rbx+80]
    cmp eax, 0xf1
    je .trace_fault_constant
    cmp eax, 0xf2
    je .trace_fault_constant
    cmp eax, 0xf4
    je .trace_fault_constant
    cmp eax, 0xfa
    je .trace_fault_constant
.trace_fault_paid:
    mov rax, [rbx+736]
    sub rax, [r12+0x18]
    add rax, [rbx+784]
    jnz .trace_fault_cost
.trace_fault_constant:
    call .trace_constant_cost
.trace_fault_cost:
    mov [rbx+776], rax
.trace_fault_known:
    mov rax, [r12+0xc0]
    mov [rsp+88], rax
.trace_emit:
    mov [rsp], r12
    mov rax, [r12+0xe8]
    mov [rsp+8], rax
    mov rax, [rbx+80]
    mov [rsp+16], rax
    mov rax, [rbx+736]
    mov [rsp+24], rax
    mov rax, [rbx+776]
    mov [rsp+32], rax
    mov rax, [rbx]
    mov [rsp+40], rax
    mov rcx, [rbx+752]
    sub rcx, rax
    shr rcx, 5
    mov [rsp+48], rcx
    mov rax, [rbx+24]
    mov [rsp+56], rax
    mov rax, [rbx+40]
    mov [rsp+64], rax
    mov rax, [r12+0x10]
    mov [rsp+72], rax
    mov rax, [rbx+728]
    mov [rsp+96], rax
    mov rax, [rbx+48]
    mov [rsp+104], rax
    mov rax, [rbx+56]
    mov [rsp+112], rax
    mov qword ptr [rsp+120], 0
    mov rdi, rsp
    call qword ptr [rbx+720]
    test rax, rax
    jnz .trace_failed
    add rsp, 128
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rax
.trace_return:
    ret
.trace_failed:
    mov [r12+0xd8], rax
    mov qword ptr [rbx+720], 0
    jmp .err_steps

# Bor reports the declared constant cost even on a pre-gas stack fault.
.trace_constant_cost:
    mov rax, [rbx+80]
    cmp eax, 0x60
    jb .trace_constant_low
    cmp eax, 0xa0
    jb .trace_constant_three
    cmp eax, 0xf0
    je .trace_constant_create
    cmp eax, 0xf5
    je .trace_constant_create
    cmp eax, 0xf1
    je .trace_constant_account
    cmp eax, 0xf2
    je .trace_constant_account
    cmp eax, 0xf4
    je .trace_constant_account
    cmp eax, 0xfa
    je .trace_constant_account
    cmp eax, 0xff
    je .trace_constant_selfdestruct
    xor eax, eax
    ret
.trace_constant_selfdestruct:
    xor eax, eax
    cmp qword ptr [r12], 2
    jb .trace_constant_done
    mov eax, 5000
    ret
.trace_constant_three:
    mov eax, 3
    ret
.trace_constant_create:
    mov eax, 32000
    ret
.trace_constant_low:
    cmp eax, 0x31
    je .trace_constant_account
    cmp eax, 0x3b
    je .trace_constant_account
    cmp eax, 0x3c
    je .trace_constant_account
    cmp eax, 0x3f
    je .trace_constant_account
    cmp eax, 0x54
    je .trace_constant_storage
    cmp eax, 0x46
    je .trace_gate_istanbul
    cmp eax, 0x47
    je .trace_gate_istanbul
    cmp eax, 0x48
    jne .trace_gate_shanghai
    cmp qword ptr [r12], 3
    jb .trace_constant_zero
.trace_gate_shanghai:
    cmp eax, 0x5f
    jne .trace_gate_cancun
    cmp qword ptr [r12], 4
    jb .trace_constant_zero
.trace_gate_cancun:
    cmp eax, 0x5c
    jb .trace_gate_clz
    cmp eax, 0x5e
    ja .trace_gate_clz
    cmp qword ptr [r12], 5
    jb .trace_constant_zero
.trace_gate_clz:
    cmp eax, 0x1e
    jne .trace_constant_table
    cmp qword ptr [r12], 7
    jb .trace_constant_zero
    jmp .trace_constant_table
.trace_gate_istanbul:
    cmp qword ptr [r12], 1
    jb .trace_constant_zero
.trace_constant_table:
    lea rcx, [rip+.trace_constants]
    movzx eax, word ptr [rcx+rax*2]
    ret
.trace_constant_account:
    mov eax, 100
    cmp qword ptr [r12], 2
    jae .trace_constant_done
    mov eax, 700
    cmp qword ptr [r12], 1
    jae .trace_constant_done
    cmp qword ptr [rbx+80], 0x31
    je .trace_constant_fourhundred
    cmp qword ptr [rbx+80], 0x3f
    jne .trace_constant_done
.trace_constant_fourhundred:
    mov eax, 400
    ret
.trace_constant_storage:
    xor eax, eax
    cmp qword ptr [r12], 2
    jae .trace_constant_done
    mov eax, 800
    cmp qword ptr [r12], 1
    jae .trace_constant_done
    mov eax, 200
.trace_constant_done:
    ret
.trace_constant_zero:
    xor eax, eax
    ret

.section .bss
.align 8
evm_trace_callback: .quad 0
evm_trace_user: .quad 0
# Serialized optional host-call trace hook, also used for core precheck exits.
evm_call_trace_callback: .quad 0
.section .rodata
.trace_constants:
    .word 0,3,5,3,5,5,5,5,8,8,0,5,0,0,0,0
    .word 3,3,3,3,3,3,3,3,3,3,3,3,3,3,5,0
    .word 30,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
    .word 2,0,2,2,2,3,2,3,2,3,2,0,0,2,3,0
    .word 20,2,2,2,2,2,2,5,2,0,0,0,0,0,0,0
    .word 2,3,3,3,0,0,8,10,2,2,2,1,100,100,3,2

.section .rodata
.align 4
.op_table:
    .long .success-.op_table, .add-.op_table, .mul-.op_table, .sub-.op_table
    .long .divmod-.op_table, .divmod-.op_table, .divmod-.op_table, .divmod-.op_table
    .long .modular-.op_table, .modular-.op_table, .exp-.op_table, .signextend-.op_table
    .long .err_undefined-.op_table, .err_undefined-.op_table, .err_undefined-.op_table, .err_undefined-.op_table
    .long .compare-.op_table, .compare-.op_table, .compare-.op_table, .compare-.op_table
    .long .compare-.op_table, .iszero-.op_table, .bitwise-.op_table, .bitwise-.op_table
    .long .bitwise-.op_table, .not-.op_table, .byte-.op_table, .shift-.op_table
    .long .shift-.op_table, .shift-.op_table, .clz-.op_table, .err_undefined-.op_table
    .long .keccak-.op_table
    .rept 15
    .long .err_undefined-.op_table
    .endr
    .long .address-.op_table, .balance-.op_table, .origin-.op_table, .caller-.op_table
    .long .callvalue-.op_table, .calldataload-.op_table, .calldatasize-.op_table, .copy-.op_table
    .long .codesize-.op_table, .copy-.op_table, .gasprice-.op_table, .extcodesize-.op_table
    .long .extcodecopy-.op_table, .returndatasize-.op_table, .copy-.op_table, .extcodehash-.op_table
    .long .blockhash-.op_table, .coinbase-.op_table, .timestamp-.op_table, .number-.op_table
    .long .difficulty-.op_table, .gaslimit-.op_table, .chainid-.op_table, .selfbalance-.op_table
    .long .basefee-.op_table
    .rept 7
    .long .err_undefined-.op_table
    .endr
    .long .pop-.op_table, .mload-.op_table, .mstore-.op_table, .mstore8-.op_table
    .long .sload-.op_table, .sstore-.op_table, .jump-.op_table, .jumpi-.op_table
    .long .pc-.op_table, .msize-.op_table, .gas-.op_table, .jumpdest-.op_table
    .long .tload-.op_table, .tstore-.op_table, .mcopy-.op_table, .push0-.op_table
.section .note.GNU-stack,"",@progbits
