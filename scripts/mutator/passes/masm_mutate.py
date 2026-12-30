import os
import random
import re

def get_junk_math(reg):
    return [
        f"lea {reg}, [{reg}]",
        f"lea {reg}, [{reg} + 0]",
        f"lea {reg}, [{reg}*1]",
        f"mov {reg}, {reg}"
    ]

_SKIP_MNEMONICS = (
    'db', 'dw', 'dd', 'dq', 'dt',
    'public', 'extern', 'extrn', 'proto', 'proc', 'endp', 'end',
    'struc', 'ends', 'align', 'option', 'include', 'includelib',
    'equ', 'textequ', 'macro', 'endm',
    'ret', 'retf', 'retn', 'call', 'jmp', 'syscall', 'sysenter', 'int',
    'je', 'jz', 'jne', 'jnz',
    'jg', 'jnle', 'jge', 'jnl',
    'jl', 'jnge', 'jle', 'jng',
    'ja', 'jnbe', 'jae', 'jnb',
    'jb', 'jnae', 'jbe', 'jna',
    'js', 'jns', 'jc', 'jnc', 'jo',
    'jno', 'jp', 'jpe', 'jnp', 'jpo',
    'jcxz', 'jecxz', 'jrcxz',
    'loop', 'loope', 'loopz', 'loopne', 'loopnz',
)

_PROC_FRAME_RE = re.compile(r'\bproc\s+frame\b', re.IGNORECASE)
_INSTR_RE = re.compile(r'^[a-zA-Z]+\b')


def mutate_masm_file(filepath):
    """
    Reads an assembly file, injects metamorphic mutations, and overwrites it.
    """
    if not filepath.endswith(".asm"):
        return

    is_x64 = "x64" in os.path.basename(filepath).lower()

    if is_x64:
        volatile_registers = ['r8', 'r9', 'rax']
        functional_nops = [
            "nop",
            "xchg rax, rax",
            "xchg rbx, rbx",
            "xchg rdx, rdx"
        ]
    else:
        volatile_registers = ['eax', 'edx']
        functional_nops = [
            "nop",
            "xchg eax, eax",
            "xchg ebx, ebx",
            "xchg edx, edx"
        ]

    with open(filepath, 'r', encoding='utf-8') as f:
        lines = f.readlines()

    mutated_lines = []

    has_ended = False
    no_mutate = False
    in_prolog = False

    for line in lines:
        raw_stripped = line.strip()
        upper_stripped = raw_stripped.upper()

        mutated_lines.append(line)

        if "SND_NO_MUTATE_START" in upper_stripped:
            no_mutate = True
            continue
        if "SND_NO_MUTATE_END" in upper_stripped:
            no_mutate = False
            continue

        code_part = line.split(';', 1)[0].strip()
        lower_code = code_part.lower()

        if lower_code == "end":
            has_ended = True
            in_prolog = False
            continue

        if lower_code.endswith("endp") or " endp" in lower_code:
            in_prolog = False

        if _PROC_FRAME_RE.search(lower_code):
            in_prolog = True
            continue
        if in_prolog:
            if lower_code == ".endprolog":
                in_prolog = False
            continue

        if not code_part or code_part.startswith('.') or ':' in code_part:
            continue

        tokens = lower_code.split()
        mnemonic = tokens[0] if tokens else ""

        is_cmp_or_test = mnemonic in ('test', 'cmp')
        is_skipped = mnemonic in _SKIP_MNEMONICS

        can_mutate = (
            not has_ended
            and not no_mutate
            and _INSTR_RE.match(code_part)
            and not is_skipped
            and not is_cmp_or_test
        )

        if can_mutate:
            if random.random() < 0.50:
                choice = random.choice(['nop', 'math'])
                indent = line[:len(line) - len(line.lstrip())]
                if choice == 'nop':
                    nop_instr = random.choice(functional_nops)
                    mutated_lines.append(f"{indent}{nop_instr} ; [mutator: functional nop]\n")
                else:
                    reg = random.choice(volatile_registers)
                    math_instr = random.choice(get_junk_math(reg))
                    mutated_lines.append(f"{indent}{math_instr} ; [mutator: junk math]\n")

    with open(filepath, 'w', encoding='utf-8') as f:
        f.writelines(mutated_lines)

def run(build_dir):
    """
    Entry point for the pass. Iterates through the src directory in the build_tmp.
    """
    src_dir = os.path.join(build_dir, "src")
    if not os.path.exists(src_dir):
        return

    for root, dirs, files in os.walk(src_dir):
        dirs.sort()
        for file in sorted(files):
            if file.endswith(".asm"):
                filepath = os.path.join(root, file)
                mutate_masm_file(filepath)
                print(f"[masm_mutate] Mutated {filepath}")
