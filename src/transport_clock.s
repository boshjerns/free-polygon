.intel_syntax noprefix
.section .text
.global transport_now, transport_pause, transport_resume

# Transport deadlines measure time when the single event loop can service
# sockets. Synchronous RPC/peer work pauses this clock, never the separate
# wall-clock P2P/RPC deadlines. Millisecond accumulation avoids rounding each
# application interval to whole seconds. Nested pauses count an interval once.
# All entries preserve callee-saved registers and use no allocation or threads.
transport_now:
    sub rsp, 8
    cmp qword ptr [rip+transport_pause_depth], 0
    jne .tc_frozen
    call .tc_real
    jmp .tc_seconds
.tc_frozen:
    mov rax, [rip+transport_pause_start]
.tc_seconds:
    sub rax, [rip+transport_paused_ms]
    xor edx, edx
    mov ecx, 1000
    div rcx
    add rsp, 8
    ret

transport_pause:
    sub rsp, 8
    cmp qword ptr [rip+transport_pause_depth], 0
    jne .tc_pause_nested
    call .tc_real
    mov [rip+transport_pause_start], rax
.tc_pause_nested:
    inc qword ptr [rip+transport_pause_depth]
    add rsp, 8
    ret

transport_resume:
    sub rsp, 8
    cmp qword ptr [rip+transport_pause_depth], 0
    je .tc_resume_done
    dec qword ptr [rip+transport_pause_depth]
    jne .tc_resume_done
    call .tc_real
    sub rax, [rip+transport_pause_start]
    add [rip+transport_paused_ms], rax
.tc_resume_done:
    add rsp, 8
    ret

# CLOCK_MONOTONIC milliseconds. Retain the last reading on a clock failure
# rather than fabricating a huge elapsed interval or moving time backwards.
.tc_real:
    sub rsp, 24
    mov eax, 228
    mov edi, 1
    mov rsi, rsp
    syscall
    test eax, eax
    js .tc_last
    mov rax, [rsp+8]
    xor edx, edx
    mov ecx, 1000000
    div rcx
    imul rcx, [rsp], 1000
    add rax, rcx
    cmp rax, [rip+transport_last_ms]
    jb .tc_last
    mov [rip+transport_last_ms], rax
.tc_last:
    mov rax, [rip+transport_last_ms]
    add rsp, 24
    ret

.section .bss
.balign 8
transport_pause_depth: .quad 0
transport_pause_start: .quad 0
transport_paused_ms: .quad 0
transport_last_ms: .quad 0
.section .note.GNU-stack,"",@progbits
