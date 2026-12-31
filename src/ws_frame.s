.intel_syntax noprefix
.section .text
.global ws_frame_parse,ws_unmask,ws_utf8,ws_close_valid,ws_frame_header
# (raw,len,meta48) ->1 full frame,0 incomplete,-1002 protocol,-1009 bound.
# meta:opcode0,FIN8,len16,headerLen24,payloadPtr32,totalLen40.
# Does not mutate raw input; the caller unmasks once after accepting a frame.
ws_frame_parse:
    cmp rsi,2
    jb .wfp_more
    movzx r8d,byte ptr [rdi]
    test r8d,0x70
    jnz .wfp_bad
    mov eax,r8d
    and eax,15
    cmp eax,2
    jbe .wfp_opcode
    cmp eax,8
    jb .wfp_bad
    cmp eax,10
    ja .wfp_bad
.wfp_opcode:
    mov [rdx],rax
    shr r8d,7
    mov [rdx+8],r8
    cmp eax,8
    jb .wfp_length
    test r8d,r8d
    jz .wfp_bad
.wfp_length:
    movzx r9d,byte ptr [rdi+1]
    test r9d,128
    jz .wfp_bad
    and r9d,127
    mov r10d,2
    cmp r9d,126
    jb .wfp_length_done
    je .wfp_16
    cmp rsi,10
    jb .wfp_more
    mov r9,[rdi+2]
    bswap r9
    test r9,r9
    js .wfp_bad
    cmp r9,65536
    jb .wfp_bad
    mov r10d,10
    jmp .wfp_length_done
.wfp_16:
    cmp rsi,4
    jb .wfp_more
    movzx r9d,word ptr [rdi+2]
    rol r9w,8
    cmp r9d,126
    jb .wfp_bad
    mov r10d,4
.wfp_length_done:
    cmp qword ptr [rdx],8
    jb .wfp_data
    cmp r9,125
    ja .wfp_bad
.wfp_data:
    cmp r9,131072
    ja .wfp_large
    add r10,4
    lea rax,[r10+r9]
    cmp rax,rsi
    ja .wfp_more
    mov [rdx+16],r9
    mov [rdx+24],r10
    mov [rdx+40],rax
    add r10,rdi
    mov [rdx+32],r10
    mov eax,1
    ret
.wfp_more:
    xor eax,eax
    ret
.wfp_bad:
    mov rax,-1002
    ret
.wfp_large:
    mov rax,-1009
    ret

# (payload,len,mask4) ->unmask in place, including zero-length payloads.
ws_unmask:
    xor ecx,ecx
.wum_loop:
    cmp rcx,rsi
    jae .wum_done
    mov eax,ecx
    and eax,3
    mov al,[rdx+rax]
    xor [rdi+rcx],al
    inc rcx
    jmp .wum_loop
.wum_done:
    ret

# Complete UTF-8 scalar stream; rejects overlongs,surrogates,>U+10ffff.
ws_utf8:
    lea rsi,[rdi+rsi]
.wu_next:
    cmp rdi,rsi
    jae .wu_good
    movzx eax,byte ptr [rdi]
    inc rdi
    cmp eax,128
    jb .wu_next
    cmp eax,0xc2
    jb .wu_bad
    mov ecx,1
    mov r8d,0x80
    mov r9d,0xbf
    cmp eax,0xdf
    jbe .wu_sequence
    inc ecx
    cmp eax,0xef
    ja .wu_four
    cmp eax,0xe0
    jne .wu_no_e0
    mov r8d,0xa0
.wu_no_e0:
    cmp eax,0xed
    jne .wu_sequence
    mov r9d,0x9f
    jmp .wu_sequence
.wu_four:
    inc ecx
    cmp eax,0xf4
    ja .wu_bad
    cmp eax,0xf0
    jne .wu_no_f0
    mov r8d,0x90
.wu_no_f0:
    cmp eax,0xf4
    jne .wu_sequence
    mov r9d,0x8f
.wu_sequence:
    lea rax,[rdi+rcx]
    cmp rax,rsi
    ja .wu_bad
    movzx eax,byte ptr [rdi]
    inc rdi
    cmp eax,r8d
    jb .wu_bad
    cmp eax,r9d
    ja .wu_bad
    dec ecx
    jz .wu_next
.wu_tail:
    movzx eax,byte ptr [rdi]
    inc rdi
    and eax,0xc0
    cmp eax,0x80
    jne .wu_bad
    dec ecx
    jnz .wu_tail
    jmp .wu_next
.wu_good:
    xor eax,eax
    ret
.wu_bad:
    mov rax,-1
    ret

# (close payload,len<=125) ->0,-1002 malformed code,-1007 malformed reason.
ws_close_valid:
    test rsi,rsi
    jz .wcv_good
    cmp rsi,2
    jb .wcv_bad
    movzx eax,word ptr [rdi]
    rol ax,8
    cmp eax,3000
    jb .wcv_registered
    cmp eax,4999
    ja .wcv_bad
    jmp .wcv_reason
.wcv_registered:
    cmp eax,1000
    jb .wcv_bad
    cmp eax,1014
    ja .wcv_bad
    cmp eax,1004
    jb .wcv_reason
    cmp eax,1006
    jbe .wcv_bad
.wcv_reason:
    add rdi,2
    sub rsi,2
    sub rsp,8
    call ws_utf8
    add rsp,8
    test eax,eax
    jnz .wcv_utf8
.wcv_good:
    xor eax,eax
    ret
.wcv_bad:
    mov rax,-1002
    ret
.wcv_utf8:
    mov rax,-1007
    ret

# Frame already has payload at rdi with10 writable prefix bytes.
# (payload,len,opcode) ->rax wire start,rdx wire length,FIN1/no mask.
ws_frame_header:
    or edx,0x80
    cmp rsi,126
    jb .wfh_short
    cmp rsi,65536
    jb .wfh_medium
    lea rax,[rdi-10]
    mov [rax],dl
    mov byte ptr [rax+1],127
    mov rdx,rsi
    bswap rdx
    mov [rax+2],rdx
    lea rdx,[rsi+10]
    ret
.wfh_medium:
    lea rax,[rdi-4]
    mov [rax],dl
    mov byte ptr [rax+1],126
    mov rdx,rsi
    rol dx,8
    mov [rax+2],dx
    lea rdx,[rsi+4]
    ret
.wfh_short:
    lea rax,[rdi-2]
    mov [rax],dl
    mov [rax+1],sil
    lea rdx,[rsi+2]
    ret
.section .note.GNU-stack,"",@progbits
