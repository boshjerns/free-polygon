.intel_syntax noprefix
.section .text
.global peer_main, peer_connect, rlpx_handshake, peer_stage, peer_detail, peer_fd, peer_snap
.global peer_report_error, peer_identity_init
.global peer_eth_version, peer_snap_base, peer_earliest, peer_latest
.global local_static, local_public, local_identity_ready

# peer_connect(ip_string,port_string,public_id_string) -> fd/-1.
# Shared assembly transport entry for the HTTP server.
peer_connect:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 48
    mov [rsp+24], rdi
    mov [rsp+32], rsi
    mov [rsp+40], rdx
    mov r12, rsp
    mov qword ptr [rip+peer_return_mode], 1
    mov qword ptr [rip+peer_fd], -1
    mov qword ptr [rip+peer_snap], 0
    mov qword ptr [rip+peer_eth_version], 0
    mov qword ptr [rip+peer_detail], 0
    jmp .peer_command_ok
.peer_connected_return:
    mov rax, [rip+peer_fd]
    jmp .peer_function_return
.peer_failed_return:
    mov rdi, [rip+peer_fd]
    test rdi, rdi
    js .peer_no_close
    mov eax, 3
    syscall
.peer_no_close:
    mov qword ptr [rip+peer_fd], -1
    mov rax, -1
.peer_function_return:
    mov qword ptr [rip+peer_return_mode], 0
    add rsp, 48
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# Explicit opt-in diagnostic: polygon-asm probe IPv4 PORT PUBLIC_NODE_KEY_HEX.
# No discovery daemon, no listening P2P socket, no transaction messages.
peer_main:
    mov r12, rdi
    mov rsi, [r12+16]
    cmp dword ptr [rsi], 0x64616568
    jne .peer_probe_command
    cmp byte ptr [rsi+4], 0
    jne .peer_usage
    mov qword ptr [rip+peer_fetch_header], 1
    jmp .peer_command_ok
.peer_probe_command:
    cmp dword ptr [rsi], 0x626f7270
    jne .peer_usage
    cmp word ptr [rsi+4], 101
    jne .peer_usage
.peer_command_ok:
    # AES-NI capability before any optional instructions.
    mov eax, 1
    cpuid
    test ecx, 0x02000000
    jz .peer_usage
    mov rsi, [r12+24]
    lea rdi, [rip+peer_address+4]
    mov ebp, 4
.ip_octet:
    xor eax, eax
    xor ecx, ecx
.ip_digits:
    movzx edx, byte ptr [rsi]
    sub edx, 48
    cmp edx, 9
    ja .ip_end_octet
    imul eax, eax, 10
    add eax, edx
    cmp eax, 255
    ja .peer_usage
    inc ecx
    cmp ecx, 3
    ja .peer_usage
    inc rsi
    jmp .ip_digits
.ip_end_octet:
    test ecx, ecx
    jz .peer_usage
    mov [rdi], al
    inc rdi
    dec ebp
    jz .ip_end
    cmp byte ptr [rsi], 46
    jne .peer_usage
    inc rsi
    jmp .ip_octet
.ip_end:
    cmp byte ptr [rsi], 0
    jne .peer_usage
    mov rsi, [r12+32]
    xor eax, eax
    cmp byte ptr [rsi], 0
    je .peer_usage
.pp_digits:
    movzx edx, byte ptr [rsi]
    test edx, edx
    jz .pp_end
    sub edx, 48
    cmp edx, 9
    ja .peer_usage
    imul eax, eax, 10
    add eax, edx
    cmp eax, 65535
    ja .peer_usage
    inc rsi
    jmp .pp_digits
.pp_end:
    test eax, eax
    jz .peer_usage
    rol ax, 8
    mov [rip+peer_address+2], ax
    mov rdi, [r12+40]
    xor ecx, ecx
.pk_len:
    cmp byte ptr [rdi+rcx], 0
    je .pk_end
    inc ecx
    cmp ecx, 128
    jbe .pk_len
    jmp .peer_usage
.pk_end:
    cmp ecx, 128
    jne .peer_usage
    mov esi, 128
    lea rdx, [rip+remote_static]
    call hex_decode
    cmp eax, 64
    jne .peer_usage
    mov qword ptr [rip+peer_stage], 0
    mov eax, 41
    mov edi, 2
    mov esi, 0x80001
    xor edx, edx
    syscall
    test rax, rax
    js .peer_failed
    mov [rip+peer_fd], rax
    mov ebp, 20
.peer_timeout:
    mov eax, 54
    mov rdi, [rip+peer_fd]
    mov esi, 1
    mov edx, ebp
    lea r10, [rip+peer_timeval]
    mov r8d, 16
    syscall
    test eax, eax
    js .peer_failed
    inc ebp
    cmp ebp, 22
    jb .peer_timeout
    mov eax, 42
    mov rdi, [rip+peer_fd]
    lea rsi, [rip+peer_address]
    mov edx, 16
    syscall
    test eax, eax
    js .peer_failed
    mov rdi, [rip+peer_fd]
    lea rsi, [rip+remote_static]
    call rlpx_handshake
    test eax, eax
    js .peer_failed
    cmp qword ptr [rip+peer_return_mode], 1
    je .peer_connected_return
    cmp qword ptr [rip+peer_fetch_header], 0
    je .peer_hello_only
    mov rdi, [rip+peer_fd]
    call eth_probe_header
    test eax, eax
    js .peer_failed
    xor edi, edi
    jmp .peer_exit
.peer_hello_only:
    mov eax, 1
    mov edi, 1
    lea rsi, [rip+peer_success]
    mov edx, OFFSET FLAT:peer_success_len
    syscall
    xor edi, edi
    jmp .peer_exit
.peer_failed:
    call peer_report_error
    cmp qword ptr [rip+peer_return_mode], 1
    je .peer_failed_return
    mov edi, 1
    jmp .peer_exit
peer_report_error:
    lea rdi, [rip+peer_line]
    lea rsi, [rip+peer_failure]
    mov ecx, OFFSET FLAT:peer_failure_len
    rep movsb
    mov rsi, rdi
    mov rdi, [rip+peer_stage]
    call u64_decimal
    lea rdx, [rax+peer_failure_len]
    lea rsi, [rip+peer_line]
    mov byte ptr [rsi+rdx], 10
    inc rdx
    mov eax, 1
    mov edi, 2
    syscall
    cmp qword ptr [rip+peer_detail], 0
    je .peer_report_done
    lea rdi, [rip+peer_line]
    lea rsi, [rip+peer_detail_text]
    mov ecx, OFFSET FLAT:peer_detail_len
    rep movsb
    mov rsi, rdi
    mov rdi, [rip+peer_detail]
    call u64_decimal
    lea rdx, [rax+peer_detail_len]
    lea rsi, [rip+peer_line]
    mov byte ptr [rsi+rdx], 10
    inc rdx
    mov eax, 1
    mov edi, 2
    syscall
.peer_report_done:
    ret
.peer_usage:
    cmp qword ptr [rip+peer_return_mode], 1
    je .peer_failed_return
    mov eax, 1
    mov edi, 2
    lea rsi, [rip+peer_usage_text]
    mov edx, OFFSET FLAT:peer_usage_len
    syscall
    mov edi, 2
.peer_exit:
    mov eax, 60
    syscall

# rlpx_handshake(fd,remote_static64BE) -> 0/-1.
# One random static identity per process. No private key is stored on disk.
peer_identity_init:
    cmp qword ptr [rip+local_identity_ready], 0
    jne .pi_ready
    sub rsp, 8
    lea rdi, [rip+local_static]
    mov esi, 32
    call random_bytes
    test eax, eax
    js .pi_return
    lea rdi, [rip+local_static]
    lea rsi, [rip+local_public]
    call secp_pubkey
    test eax, eax
    js .pi_return
    mov qword ptr [rip+local_identity_ready], 1
.pi_return:
    add rsp, 8
    ret
.pi_ready:
    xor eax, eax
    ret

rlpx_handshake:
    push rbp
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13, rsi
    mov qword ptr [rip+peer_snap], 0
    mov qword ptr [rip+peer_stage], 1
    call peer_identity_init
    test eax, eax
    js .hs_bad
    # These three adjacent values are newly generated for every handshake:
    # ephemeral scalar, auth nonce, and ECDSA signature nonce.
    lea rdi, [rip+local_ephemeral]
    mov esi, 96
    call random_bytes
    test eax, eax
    js .hs_bad
    lea rdi, [rip+local_ephemeral]
    lea rsi, [rip+local_ephemeral_public]
    call secp_pubkey
    test eax, eax
    js .hs_bad
    lea rdi, [rip+local_static]
    mov rsi, r13
    lea rdx, [rip+shared_point]
    call secp_multiply
    test eax, eax
    js .hs_bad
    lea rdi, [rip+sign_input]
    lea rsi, [rip+shared_point]
    lea rdx, [rip+local_nonce]
    xor ecx, ecx
.hs_xor_nonce:
    mov rax, [rsi+rcx*8]
    xor rax, [rdx+rcx*8]
    mov [rdi+rcx*8], rax
    inc ecx
    cmp ecx, 4
    jb .hs_xor_nonce
    mov qword ptr [rip+peer_stage], 2
    lea rdi, [rip+sign_input]
    lea rsi, [rip+local_ephemeral]
    lea rdx, [rip+signature_nonce]
    lea rcx, [rip+auth_plain+4]
    call secp_sign
    test eax, eax
    js .hs_bad
    lea rax, [rip+auth_plain]
    mov dword ptr [rax], 0x41b8a7f8
    mov word ptr [rax+69], 0x40b8
    lea rdi, [rax+71]
    lea rsi, [rip+local_public]
    mov ecx, 8
    rep movsq
    mov byte ptr [rax+135], 0xa0
    lea rdi, [rax+136]
    lea rsi, [rip+local_nonce]
    mov ecx, 4
    rep movsq
    mov byte ptr [rax+168], 4
    lea rdi, [rax+169]
    mov esi, 100
    call random_bytes
    test eax, eax
    js .hs_bad
    mov word ptr [rip+auth_packet], 0x7e01
    mov rdi, r13
    lea rsi, [rip+auth_plain]
    mov edx, 269
    lea rcx, [rip+auth_packet+2]
    lea r8, [rip+auth_packet]
    call ecies_encrypt
    cmp eax, 382
    jne .hs_bad
    mov qword ptr [rip+peer_stage], 3
    mov rdi, r12
    lea rsi, [rip+auth_packet]
    mov edx, 384
    call write_exact
    test eax, eax
    js .hs_bad
    mov qword ptr [rip+peer_stage], 4
    mov rdi, r12
    lea rsi, [rip+ack_packet]
    mov edx, 2
    call read_exact
    test eax, eax
    js .hs_bad
    movzx ebp, word ptr [rip+ack_packet]
    rol bp, 8
    cmp ebp, 113
    jb .hs_bad
    cmp ebp, 1119
    ja .hs_bad
    mov rdi, r12
    lea rsi, [rip+ack_packet+2]
    mov edx, ebp
    call read_exact
    test eax, eax
    js .hs_bad
    mov qword ptr [rip+peer_stage], 5
    lea rdi, [rip+local_static]
    lea rsi, [rip+ack_packet+2]
    mov edx, ebp
    lea rcx, [rip+ack_packet]
    lea r8, [rip+ack_plain]
    call ecies_decrypt
    test eax, eax
    js .hs_bad
    mov rsi, rax
    lea rdi, [rip+ack_plain]
    call rlp_view
    test rax, rax
    jz .hs_bad
    cmp r8d, 1
    jne .hs_bad
    mov r14, rax
    mov r15, rdx
    # Authenticate canonical first RLP object; EIP-8 padding is outside it.
    lea rdi, [rip+ack_plain]
    mov rsi, rcx
    call rlp_validate
    test eax, eax
    js .hs_bad
    mov rdi, r14
    mov rsi, r15
    xor edx, edx
    call rlp_nth
    test rax, rax
    jz .hs_bad
    test r8d, r8d
    jnz .hs_bad
    cmp rdx, 64
    jne .hs_bad
    mov rsi, rax
    lea rdi, [rip+remote_ephemeral]
    mov ecx, 8
    rep movsq
    mov rdi, r14
    mov rsi, r15
    mov edx, 1
    call rlp_nth
    test rax, rax
    jz .hs_bad
    test r8d, r8d
    jnz .hs_bad
    cmp rdx, 32
    jne .hs_bad
    mov rsi, rax
    lea rdi, [rip+remote_nonce]
    mov ecx, 4
    rep movsq
    mov qword ptr [rip+peer_stage], 6
    lea rdi, [rip+local_ephemeral]
    lea rsi, [rip+remote_ephemeral]
    lea rdx, [rip+shared_point]
    call secp_multiply
    test eax, eax
    js .hs_bad
    lea rdi, [rip+hash_material]
    lea rsi, [rip+remote_nonce]
    mov ecx, 4
    rep movsq
    lea rsi, [rip+local_nonce]
    mov ecx, 4
    rep movsq
    lea rdi, [rip+hash_material]
    mov esi, 64
    lea rdx, [rip+hash_material+32]
    call keccak256
    lea rsi, [rip+shared_point]
    lea rdi, [rip+hash_material]
    mov ecx, 4
    rep movsq
    lea rdi, [rip+hash_material]
    mov esi, 64
    lea rdx, [rip+hash_material+32]
    call keccak256
    # ephemeral || shared -> AES secret.
    lea rdi, [rip+hash_material]
    mov esi, 64
    lea rdx, [rip+aes_secret]
    call keccak256
    lea rsi, [rip+aes_secret]
    lea rdi, [rip+hash_material+32]
    mov ecx, 4
    rep movsq
    lea rdi, [rip+hash_material]
    mov esi, 64
    lea rdx, [rip+mac_secret]
    call keccak256
    lea rdi, [rip+aes_secret]
    lea rsi, [rip+frame_aes_keys]
    call aes256_expand
    lea rdi, [rip+mac_secret]
    lea rsi, [rip+frame_mac_keys]
    call aes256_expand
    lea rdi, [rip+frame_in_counter]
    xor eax, eax
    mov ecx, 2
    rep stosq
    lea rdi, [rip+frame_out_counter]
    mov ecx, 2
    rep stosq
    lea rdi, [rip+frame_egress_mac]
    call keccak_init
    lea rdi, [rip+frame_ingress_mac]
    call keccak_init
    lea rsi, [rip+remote_nonce]
    call .hs_mac_seed
    lea rdi, [rip+frame_egress_mac]
    lea rsi, [rip+hash_material]
    mov edx, 32
    call keccak_update
    lea rdi, [rip+frame_egress_mac]
    lea rsi, [rip+auth_packet]
    mov edx, 384
    call keccak_update
    lea rsi, [rip+local_nonce]
    call .hs_mac_seed
    lea rdi, [rip+frame_ingress_mac]
    lea rsi, [rip+hash_material]
    mov edx, 32
    call keccak_update
    lea rdi, [rip+frame_ingress_mac]
    lea rsi, [rip+ack_packet]
    lea rdx, [rbp+2]
    call keccak_update
    mov qword ptr [rip+peer_stage], 7
    lea rdi, [rip+hello_buffer]
    lea rsi, [rip+hello_prefix]
    mov ecx, OFFSET FLAT:hello_prefix_len
    rep movsb
    lea rsi, [rip+local_public]
    mov ecx, 8
    rep movsq
    mov rdi, r12
    lea rsi, [rip+hello_buffer]
    mov edx, OFFSET FLAT:hello_prefix_len+64
    call rlpx_write_frame
    test eax, eax
    js .hs_bad
    mov qword ptr [rip+peer_stage], 8
    mov rdi, r12
    lea rsi, [rip+peer_message]
    mov edx, 65536
    call rlpx_read_frame
    cmp rax, 2
    jl .hs_frame_bad
    cmp byte ptr [rip+peer_message], 0x80
    jne .hs_first_message
    mov qword ptr [rip+peer_stage], 9
    lea rdi, [rip+peer_message+1]
    lea rsi, [rax-1]
    mov rbp, rsi
    call rlp_validate
    test eax, eax
    js .hs_bad
    lea rdi, [rip+peer_message+1]
    mov rsi, rbp
    call rlp_view
    test rax, rax
    jz .hs_bad
    cmp r8d, 1
    jne .hs_bad
    mov r14, rax
    mov r15, rdx
    mov rdi, r14
    mov rsi, r15
    mov edx, 4
    call rlp_nth
    test rax, rax
    jz .hs_bad
    cmp rdx, 64
    jne .hs_bad
    test r8d, r8d
    jnz .hs_bad
    mov rdi, rax
    mov rsi, r13
    mov edx, 64
    call bytes_equal
    test eax, eax
    jz .hs_bad
    # Negotiate the highest mutually advertised ETH version, never infer it
    # from a peer name. SNAP's absolute offset depends on that version.
    mov rdi, r14
    mov rsi, r15
    mov edx, 2
    call rlp_nth
    test rax, rax
    jz .hs_bad
    cmp r8d, 1
    jne .hs_bad
    mov r14, rax
    mov r15, rdx
    mov qword ptr [rip+peer_eth_found], 0
    mov qword ptr [rip+peer_eth_version], 0
    xor ebp, ebp
.hs_cap_loop:
    cmp ebp, 32
    jae .hs_bad
    mov rdi, r14
    mov rsi, r15
    mov edx, ebp
    call rlp_nth
    test rax, rax
    jz .hs_caps_done
    cmp r8d, 1
    jne .hs_bad
    mov rdi, rax
    mov rsi, rdx
    # ["eth",version] has a canonical five-byte payload for versions68/69.
    cmp rdx, 5
    jne .hs_snap_cap
    cmp dword ptr [rdi], 0x68746583
    jne .hs_cap_next
    movzx eax, byte ptr [rdi+4]
    cmp eax, 68
    jb .hs_cap_next
    cmp eax, 69
    ja .hs_cap_next
    cmp rax, [rip+peer_eth_version]
    jbe .hs_cap_next
    mov [rip+peer_eth_version], rax
    mov qword ptr [rip+peer_eth_found], 1
    jmp .hs_cap_next
.hs_snap_cap:
    cmp rdx, 6
    jne .hs_cap_next
    cmp dword ptr [rdi], 0x616e7384
    jne .hs_cap_next
    cmp word ptr [rdi+4], 0x0170
    jne .hs_cap_next
    mov qword ptr [rip+peer_snap], 1
.hs_cap_next:
    inc ebp
    jmp .hs_cap_loop
.hs_caps_done:
    cmp qword ptr [rip+peer_eth_found], 1
    jne .hs_bad
    mov rax, [rip+peer_eth_version]
    lea rdx, [rax-35]
    mov [rip+peer_snap_base], rdx
    sub eax, 60
    add eax, 48
    mov [rip+peer_success_eth+1], al
.hs_good:
    xor eax, eax
    jmp .hs_return
.hs_frame_bad:
    mov rax, [rip+frame_last_error]
    add rax, 80
    mov [rip+peer_stage], rax
    jmp .hs_bad
.hs_first_message:
    cmp byte ptr [rip+peer_message], 1
    jne .hs_bad
    # Disconnect before Hello is uncompressed; expose only its numeric code.
    cmp rax, 3
    jne .hs_bad
    cmp byte ptr [rip+peer_message+1], 0xc1
    jne .hs_bad
    movzx eax, byte ptr [rip+peer_message+2]
    add rax, 100
    mov [rip+peer_stage], rax
.hs_bad:
    mov eax, -1
.hs_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    ret
.hs_mac_seed:
    lea rdi, [rip+hash_material]
    lea rdx, [rip+mac_secret]
    xor ecx, ecx
.hs_mac_seed_loop:
    mov rax, [rsi+rcx*8]
    xor rax, [rdx+rcx*8]
    mov [rdi+rcx*8], rax
    inc ecx
    cmp ecx, 4
    jb .hs_mac_seed_loop
    ret

.section .rodata
hello_prefix:
    .byte 0x80,0xf8,0x68,5,0x8f
    .ascii "polygon-asm/0.1"
    .byte 0xd3,0xc5,0x83,0x65,0x74,0x68,68
    .byte 0xc5,0x83,0x65,0x74,0x68,69
    .byte 0xc6,0x84,0x73,0x6e,0x61,0x70,1,0x80,0xb8,0x40
.set hello_prefix_len, .-hello_prefix
.section .data
peer_success: .ascii "{\"rlpx\":true,\"hello\":true,\"eth\":"
peer_success_eth: .ascii "68}\n"
.set peer_success_len, .-peer_success
.section .rodata
peer_failure: .ascii "PEER FAILED stage="
.set peer_failure_len, .-peer_failure
peer_detail_text: .ascii "DETAIL="
.set peer_detail_len, .-peer_detail_text
peer_usage_text: .ascii "Usage (AES-NI): polygon-asm probe|head IPv4 PORT PUBLIC_NODE_KEY_HEX\n"
.set peer_usage_len, .-peer_usage_text
.section .data
peer_address: .word 2,0
    .long 0
    .quad 0
peer_timeval: .quad 3,0
.section .bss
.align 16
peer_fd: .quad 0
peer_stage: .quad 0
peer_eth_version: .quad 0
peer_snap_base: .quad 0
peer_earliest: .quad 0
peer_latest: .quad 0
peer_detail: .quad 0
peer_fetch_header: .quad 0
peer_return_mode: .quad 0
peer_snap: .quad 0
peer_eth_found: .quad 0
peer_line: .skip 128
remote_static: .skip 64
local_identity_ready: .quad 0
local_static: .skip 32
local_ephemeral: .skip 32
local_nonce: .skip 32
signature_nonce: .skip 32
local_public: .skip 64
local_ephemeral_public: .skip 64
remote_ephemeral: .skip 64
remote_nonce: .skip 32
shared_point: .skip 64
sign_input: .skip 32
auth_plain: .skip 269
auth_packet: .skip 384
ack_packet: .skip 1121
ack_plain: .skip 1006
hash_material: .skip 64
aes_secret: .skip 32
mac_secret: .skip 32
hello_buffer: .skip 128
.global peer_message
peer_message: .skip 10485760
.section .note.GNU-stack,"",@progbits
