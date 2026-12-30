import os
import random
import re

_CONTROL_FLOW_RE = re.compile(r'\b(return|break|continue|goto)\b')
_BRACELESS_CTRL_RE = re.compile(r'^(if|else|for|while)\b')
_DATA_BLOCK_RE = re.compile(r'(\b(?:struct|enum|typedef|union)\b|=\s*\{)')
_ELSE_START_RE = re.compile(r'^else\b')
_SWITCH_RE = re.compile(r'\bswitch\s*\(')
_CASE_LABEL_RE = re.compile(r'^(case\b|default\s*:)')


def generate_dead_functions(count):
    funcs = {}
    names = []
    for _ in range(count):
        name = f"snd_dead_func_{random.randint(0x1000, 0xFFFF):x}{random.randint(0x1000, 0xFFFF):x}"
        names.append(name)

        val1 = random.randint(3, 999)
        val2 = random.randint(11, 4000)
        val3 = random.randint(2, 8)
        shift = random.randint(1, 3)

        func_body = f"""
static int {name}(int a, int b) {{
    unsigned int v = (unsigned int)(a ^ b);
    unsigned int ub = (unsigned int)b;
    for (int i = 0; i < {val3}; i++) {{
        v = (v << {shift}u) | (v >> {32 - shift}u);
        v += ub * {val1}u;
    }}
    return (int)(v ^ {val2}u);
}}
"""
        funcs[name] = func_body
    return funcs, names


def get_opaque_predicate_block(dead_funcs=None):
    """
    Returns (code_block, called_func_name_or_None) containing a C block with a
    volatile-backed opaque predicate.
    """
    entropy = random.randint(0x10000000, 0x7FFFFFFF)
    entropy2 = random.randint(1000, 9999999)
    magic_cmp = random.randint(0x10000000, 0x7FFFFFFF)

    shape_choice = random.randint(0, 3)

    called_func = None
    call_graph_injection = ""
    if dead_funcs and shape_choice != 3:
        called_func = random.choice(dead_funcs)
        arg1_val = random.randint(1, 100)
        call_graph_injection = f"v_sink_{entropy:x} += {called_func}(v_sink_{entropy:x}, {arg1_val});"

    if shape_choice == 0:
        block = f"""
    {{
        // [mutator: opaque predicate shape A + call graph]
        volatile int v_sink_{entropy:x} = __LINE__;
        if (v_sink_{entropy:x} == {hex(magic_cmp)}) {{
            v_sink_{entropy:x} ^= {hex(entropy2)};
            {call_graph_injection}
            v_sink_{entropy:x} = 0;
        }}
    }}
"""
    elif shape_choice == 1:
        block = f"""
    {{
        // [mutator: opaque predicate shape B + call graph]
        volatile int v_sink_{entropy:x} = __LINE__;
        while (v_sink_{entropy:x} == {hex(magic_cmp)}) {{
            v_sink_{entropy:x} ^= {hex(entropy2)};
            {call_graph_injection}
            v_sink_{entropy:x} = 0;
        }}
    }}
"""
    elif shape_choice == 2:
        block = f"""
    {{
        // [mutator: opaque predicate shape C + call graph]
        volatile int v_sink_{entropy:x} = __LINE__;
        switch (v_sink_{entropy:x}) {{
            case {hex(magic_cmp)}:
                v_sink_{entropy:x} = {hex(entropy2)};
                {call_graph_injection}
                break;
            default:
                break;
        }}
    }}
"""
    else:
        block = f"""
    {{
        // [mutator: opaque predicate shape D]
        volatile int v_sink_{entropy:x} = 0;
        do {{
            v_sink_{entropy:x} = 1;
        }} while (v_sink_{entropy:x} == {hex(magic_cmp)});
    }}
"""
    return block, called_func


def _strip_comments_and_literals(line, in_block_comment):
    out = []
    i = 0
    n = len(line)
    in_str = None

    while i < n:
        ch = line[i]
        if in_block_comment:
            end = line.find("*/", i)
            if end == -1:
                break
            in_block_comment = False
            i = end + 2
            continue
        if in_str is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch == "/" and i + 1 < n and line[i + 1] == "/":
            break
        if ch == "/" and i + 1 < n and line[i + 1] == "*":
            in_block_comment = True
            i += 2
            continue
        if ch in ('"', "'"):
            in_str = ch
            i += 1
            continue
        out.append(ch)
        i += 1

    return "".join(out).strip(), in_block_comment


def mutate_c_file(filepath):
    """
    Reads a C file and injects opaque predicates randomly inside function bodies.
    """
    if not filepath.endswith(".c"):
        return
    if os.path.basename(filepath) == "crt_manifest.c":
        return

    with open(filepath, 'r', encoding='utf-8') as f:
        lines = f.readlines()

    dead_funcs_map, dead_func_names = generate_dead_functions(random.randint(1, 3))
    used_dead_funcs = []

    # Locate last top-level #include (outside #if/#ifdef/#ifndef blocks and comments).
    last_top_include_idx = -1
    scan_block_comment = False
    scan_pp_cont = False
    scan_pp_depth = 0
    for idx, line in enumerate(lines):
        if scan_pp_cont:
            scan_pp_cont = line.rstrip('\r\n').endswith('\\')
            continue
        clean, scan_block_comment = _strip_comments_and_literals(line, scan_block_comment)
        if clean.startswith('#'):
            directive = clean[1:].strip().split()
            kw = directive[0] if directive else ""
            if kw in ('if', 'ifdef', 'ifndef'):
                scan_pp_depth += 1
            elif kw == 'endif' and scan_pp_depth > 0:
                scan_pp_depth -= 1
            elif kw == 'include' and scan_pp_depth == 0:
                last_top_include_idx = idx
            scan_pp_cont = line.rstrip('\r\n').endswith('\\')

    mutated_lines = []
    block_stack = []
    brace_depth = 0
    prev_line = ""
    current_statement = ""
    in_block_comment = False
    in_pp_continuation = False
    pp_cond_depth = 0
    switch_seen_label = []

    for i, line in enumerate(lines):
        raw_no_nl = line.rstrip('\r\n')
        mutated_lines.append(line)

        if in_pp_continuation:
            in_pp_continuation = raw_no_nl.endswith('\\')
            continue

        was_in_comment = in_block_comment
        clean_line, in_block_comment = _strip_comments_and_literals(line, in_block_comment)
        if was_in_comment and not clean_line:
            continue

        if clean_line.startswith('#'):
            directive = clean_line[1:].strip().split()
            kw = directive[0] if directive else ""
            if kw in ('if', 'ifdef', 'ifndef'):
                pp_cond_depth += 1
            elif kw == 'endif' and pp_cond_depth > 0:
                pp_cond_depth -= 1
            in_pp_continuation = raw_no_nl.endswith('\\')
            continue

        if not clean_line:
            continue

        current_statement += " " + clean_line
        context = prev_line + " " + clean_line

        if _CASE_LABEL_RE.match(clean_line) and block_stack and block_stack[-1] == 'SWITCH':
            if switch_seen_label:
                switch_seen_label[-1] = True

        for char in clean_line:
            if char == '{':
                brace_depth += 1
                if _SWITCH_RE.search(current_statement) or _SWITCH_RE.search(context):
                    block_stack.append('SWITCH')
                    switch_seen_label.append(False)
                elif _DATA_BLOCK_RE.search(context):
                    block_stack.append('DATA')
                else:
                    block_stack.append('CODE')
            elif char == '}':
                if brace_depth > 0:
                    brace_depth -= 1
                if block_stack:
                    popped = block_stack.pop()
                    if popped == 'SWITCH' and switch_seen_label:
                        switch_seen_label.pop()

        if brace_depth == 0:
            block_stack = []
            switch_seen_label = []

        if clean_line.startswith('}') or clean_line.endswith('}') or clean_line.endswith('{'):
            current_statement = ""
        elif clean_line.endswith(';'):
            top_kind = block_stack[-1] if block_stack else None
            safe_switch = (top_kind == 'SWITCH' and switch_seen_label and switch_seen_label[-1])
            in_safe_code = (top_kind == 'CODE' or safe_switch)

            next_code = ""
            peek_block_comment = in_block_comment
            for next_line in lines[i + 1:]:
                next_clean, peek_block_comment = _strip_comments_and_literals(next_line, peek_block_comment)
                if next_clean:
                    next_code = next_clean
                    break

            if (
                in_safe_code
                and pp_cond_depth == 0
                and not in_block_comment
                and not _CONTROL_FLOW_RE.search(current_statement)
                and not _BRACELESS_CTRL_RE.match(current_statement.strip())
                and not _ELSE_START_RE.match(next_code)
                and random.random() < 0.05
            ):
                indent = line[:len(line) - len(line.lstrip())]
                predicate_block, called_func = get_opaque_predicate_block(dead_funcs=dead_func_names)
                if called_func and called_func not in used_dead_funcs:
                    used_dead_funcs.append(called_func)
                indented_block = "\n".join([indent + l if l.strip() else l for l in predicate_block.split('\n')])
                mutated_lines.append(indented_block + "\n")

            current_statement = ""

        prev_line = clean_line

    if used_dead_funcs:
        dead_header = ["\n// [mutator: dead function generation]\n"]
        for name in used_dead_funcs:
            dead_header.append(dead_funcs_map[name])
        dead_header.append("\n")

        if last_top_include_idx != -1:
            insert_at = last_top_include_idx + 1
            mutated_lines = mutated_lines[:insert_at] + dead_header + mutated_lines[insert_at:]
        else:
            mutated_lines = dead_header + mutated_lines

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
            if file.endswith(".c"):
                filepath = os.path.join(root, file)
                mutate_c_file(filepath)
                print(f"[junk_c] Mutated {filepath}")
