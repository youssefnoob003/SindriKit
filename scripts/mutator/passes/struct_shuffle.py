import os
import random

def _strip_c_comments(line, in_block_comment):
    out = []
    i = 0
    n = len(line)

    while i < n:
        ch = line[i]
        if in_block_comment:
            end = line.find("*/", i)
            if end == -1:
                break
            in_block_comment = False
            i = end + 2
            continue
        if ch == "/" and i + 1 < n and line[i + 1] == "/":
            break
        if ch == "/" and i + 1 < n and line[i + 1] == "*":
            in_block_comment = True
            i += 2
            continue
        out.append(ch)
        i += 1

    return "".join(out).strip(), in_block_comment


def shuffle_struct_block(lines):
    """
    Given a list of lines representing the inner members of a struct,
    shuffles them. It treats inner structs/unions as single atomic blocks
    so their internal braces don't get scrambled.
    """
    if any(line.strip().startswith('#') for line in lines):
        return lines

    blocks = []
    current_block = []
    brace_depth = 0
    in_block_comment = False

    for line in lines:
        if not line.strip():
            continue

        current_block.append(line)
        clean, in_block_comment = _strip_c_comments(line, in_block_comment)
        brace_depth += clean.count('{') - clean.count('}')

        if brace_depth == 0 and clean.endswith(';'):
            blocks.append(current_block)
            current_block = []

    trailing_lines = current_block

    random.shuffle(blocks)

    shuffled_lines = []
    for block in blocks:
        shuffled_lines.extend(block)
    shuffled_lines.extend(trailing_lines)

    return shuffled_lines

def mutate_header_file(filepath):
    """
    Reads a header file, looks for SND_SHUFFLE_START and SND_SHUFFLE_END,
    and shuffles the fields of structs contained within.
    """
    if not filepath.endswith(".h"):
        return

    with open(filepath, 'r', encoding='utf-8') as f:
        lines = f.readlines()

    mutated_lines = []
    in_shuffle_block = False
    in_struct_body = False
    current_struct_lines = []
    brace_depth = 0
    in_block_comment = False

    for line in lines:
        stripped = line.strip()
        clean, in_block_comment = _strip_c_comments(line, in_block_comment)

        if stripped == "SND_SHUFFLE_START":
            in_shuffle_block = True
            continue
        elif stripped == "SND_SHUFFLE_END":
            in_shuffle_block = False
            continue

        if in_shuffle_block:
            if not in_struct_body:
                if "{" in clean:
                    in_struct_body = True
                    brace_depth = clean.count('{') - clean.count('}')
                    mutated_lines.append(line)
                else:
                    mutated_lines.append(line)
            else:
                brace_depth += clean.count('{') - clean.count('}')

                if brace_depth == 0 and "}" in clean:
                    in_struct_body = False

                    shuffled = shuffle_struct_block(current_struct_lines)
                    mutated_lines.extend(shuffled)
                    current_struct_lines = []
                    mutated_lines.append(line)
                else:
                    current_struct_lines.append(line)
        else:
            mutated_lines.append(line)

    with open(filepath, 'w', encoding='utf-8') as f:
        f.writelines(mutated_lines)

def run(build_dir):
    """
    Entry point for the pass. Iterates through the include directory in the build_tmp.
    """
    include_dir = os.path.join(build_dir, "include")
    if not os.path.exists(include_dir):
        return

    for root, dirs, files in os.walk(include_dir):
        dirs.sort()
        for file in sorted(files):
            if file.endswith(".h"):
                filepath = os.path.join(root, file)
                with open(filepath, 'r', encoding='utf-8') as f:
                    content = f.read()
                if "SND_SHUFFLE_START" in content:
                    mutate_header_file(filepath)
                    print(f"[struct_shuffle] Shuffled {filepath}")
