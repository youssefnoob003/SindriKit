; ===========================================================================
; spoofed_x64.asm  -  SindriKit x64 Synthetic Call-Stack Spoofing Stub
; ===========================================================================
;
; Exports:
;   snd_syscall_spoofed_invoke_asm
;
; Constructs an unwind-clean synthetic call stack inside a 2048-byte local
; frame reservation (avoiding heap allocations and keeping RSP 16B-aligned
; minus 8 before transitioning into the NTDLL syscall stub). When NTDLL
; executes `syscall; ret`, execution pops Frame 0's `JMP QWORD PTR [reg]`
; gadget (RBX/RSI/RDI pointing to [rbp-8] = &Fixup), returning directly to
; Fixup without leaving `&Fixup` inside the unwound synthetic stack.
;
; Falls back to legacy single-frame spoofing when `args->spoof_chain == NULL`.
; ===========================================================================

.code

PUBLIC snd_syscall_spoofed_invoke_asm

; snd_syscall_spoofed_invoke_asm(snd_syscall_args_t *args)
; Struct offsets (x64):
;   [rcx +   0] : WORD  ssn
;   [rcx +   8] : PVOID arg1 .. [rcx + 88] : PVOID arg11
;   [rcx +  96] : PVOID sys_addr
;   [rcx + 104] : PVOID spoof_addr
;   [rcx + 112] : DWORD spoof_frame_size
;   [rcx + 120] : PVOID spoof_chain (snd_spoof_chain_t *)
snd_syscall_spoofed_invoke_asm PROC FRAME
    push rbp
    .PUSHREG rbp
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    push rdi
    .PUSHREG rdi
    push r12
    .PUSHREG r12
    push r13
    .PUSHREG r13
    mov rbp, rsp
    .SETFRAME rbp, 0
    sub rsp, 2048
    .ALLOCSTACK 2048
    .ENDPROLOG

    ; Commit stack page cleanly within the 2KB reservation (< 4KB __chkstk bound)
    mov qword ptr [rsp], 0

    ; Validate NTDLL syscall instruction gadget pointer
    mov r11, [rcx+96]
    test r11, r11
    jnz SysAddrValid
    mov eax, 0C000000Dh     ; STATUS_INVALID_PARAMETER
    jmp Fixup

SysAddrValid:
    ; Dispatch between full synthetic chain and legacy single-frame fallback
    mov rax, [rcx+120]
    test rax, rax
    jz LegacySingleFrame

    ; Validate synthetic chain bounds (1..4 frames, 16B aligned, total <= 1792)
    mov r8d, dword ptr [rax]
    test r8d, r8d
    jz ChainInvalid
    cmp r8d, 4
    ja ChainInvalid

    mov r9d, dword ptr [rax+16] ; frames[0].frame_size >= 96 (shadow + arg5..11 + ret0)
    cmp r9d, 96
    jb ChainInvalid

    xor r10d, r10d          ; total_size accumulator
    xor edx, edx            ; frame index
    lea r12, [rax+8]        ; &chain->frames[0]

ValidateLoop:
    mov r13, [r12]          ; frames[i].ret_addr
    test r13, r13
    jz ChainInvalid
    mov r9d, dword ptr [r12+8] ; frames[i].frame_size
    test r9d, r9d
    jz ChainInvalid
    test r9d, 0Fh
    jnz ChainInvalid
    cmp r9d, 512
    ja ChainInvalid
    add r10d, r9d
    cmp r10d, 1792
    ja ChainInvalid
    add r12, 16
    inc edx
    cmp edx, r8d
    jb ValidateLoop

    ; syn_rsp = (rbp - 16) - total_size  (rbp % 16 == 8 => syn_rsp % 16 == 8)
    lea rsi, [rbp-16]
    mov eax, r10d
    sub rsi, rax

; SND_NO_MUTATE_START
    ; Zero synthetic stack range [syn_rsp .. rbp), terminating [rbp - 16] = 0x0
    mov rdi, rsi
    xor rax, rax
ZeroChainLoop:
    mov [rdi], rax
    add rdi, 8
    cmp rdi, rbp
    jb ZeroChainLoop

    ; Populate chained frame return addresses at exact unwound boundaries
    mov rax, [rcx+120]
    mov rdi, rsi
    lea r12, [rax+8]
    xor edx, edx
WriteFramesLoop:
    mov r13, [r12]
    mov [rdi], r13
    mov r9d, dword ptr [r12+8]
    add rdi, r9
    add r12, 16
    inc edx
    cmp edx, r8d
    jb WriteFramesLoop
    jmp DispatchSyscall
; SND_NO_MUTATE_END

LegacySingleFrame:
    mov r12, [rcx+104]      ; spoof_addr
    test r12, r12
    jz ChainInvalid
    mov r9d, dword ptr [rcx+112] ; spoof_frame_size
    cmp r9d, 96
    jb ChainInvalid
    cmp r9d, 512
    ja ChainInvalid
    test r9d, 0Fh
    jnz ChainInvalid

    lea rsi, [rbp-16]
    sub rsi, r9

; SND_NO_MUTATE_START
    mov rdi, rsi
    xor rax, rax
ZeroLegacyLoop:
    mov [rdi], rax
    add rdi, 8
    cmp rdi, rbp
    jb ZeroLegacyLoop

    lea rax, Fixup
    mov [rsi], r12          ; [syn_rsp] = spoof_addr
    mov [rsi+8], rax        ; Support single-frame RET gadget fallback
    xor eax, eax
    mov [rsi+r9], rax       ; Terminate legacy unwind at 0x0 instead of splicing caller frame

DispatchSyscall:
    ; Store Fixup target above 0x0 terminator for JMP QWORD PTR [rbx/rsi/rdi]
    lea rax, Fixup
    mov [rbp-8], rax

    ; Populate stack arguments arg5..arg11 at [syn_rsp + 40..88]
    mov rax, [rcx+40]
    mov [rsi+40], rax
    mov rax, [rcx+48]
    mov [rsi+48], rax
    mov rax, [rcx+56]
    mov [rsi+56], rax
    mov rax, [rcx+64]
    mov [rsi+64], rax
    mov rax, [rcx+72]
    mov [rsi+72], rax
    mov rax, [rcx+80]
    mov [rsi+80], rax
    mov rax, [rcx+88]
    mov [rsi+88], rax

    ; Load SSN and register arguments arg1..arg4 while rcx still holds args
    movzx eax, word ptr [rcx]
    mov r10, [rcx+8]
    mov rdx, [rcx+16]
    mov r8,  [rcx+24]
    mov r9,  [rcx+32]

    ; Switch RSP to synthetic stack and point RBX/RSI/RDI to [rbp-8] = &Fixup
    mov rsp, rsi
    lea rbx, [rbp-8]
    mov rsi, rbx
    mov rdi, rbx

    jmp r11

ChainInvalid:
    mov eax, 0C000000Dh     ; STATUS_INVALID_PARAMETER

Fixup:
    mov rsp, rbp
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    pop rbp
    ret
; SND_NO_MUTATE_END
snd_syscall_spoofed_invoke_asm ENDP

end
