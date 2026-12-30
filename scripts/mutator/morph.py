import argparse
import os
import random
import shutil
import sys

import passes.masm_mutate
import passes.struct_shuffle
import passes.junk_c

def parse_args():
    parser = argparse.ArgumentParser(description="SindriKit Pre-Compilation Polymorphic Mutation Engine")
    parser.add_argument("--in-dir", required=True, help="source directory")
    parser.add_argument("--out-dir", required=True, help="Output directory for morphed source")
    parser.add_argument("--seed", type=int, default=None, help="Optional PRNG seed for reproducible output")
    return parser.parse_args()

def setup_tmp_workspace(src_dir, build_tmp_dir):
    """
    Creates the output directory and copies necessary directories into it.
    """
    print(f"[*] Setting up morphed workspace at {build_tmp_dir}...")
    if os.path.exists(build_tmp_dir):
        shutil.rmtree(build_tmp_dir)

    os.makedirs(build_tmp_dir)

    dirs_to_copy = ["src", "include", "asm", "tests", "pocs", "scripts", "config"]
    for d in dirs_to_copy:
        src_path = os.path.join(src_dir, d)
        dst_path = os.path.join(build_tmp_dir, d)
        if os.path.exists(src_path):
            shutil.copytree(src_path, dst_path)

    for root_file in ["CMakeLists.txt"]:
        src_file = os.path.join(src_dir, root_file)
        if os.path.isfile(src_file):
            shutil.copy2(src_file, os.path.join(build_tmp_dir, root_file))

def run_mutation_passes(build_tmp_dir):
    """
    Executes the configured mutation passes against the tmp workspace.
    """
    print("[*] Running Mutation Passes...")

    print("  [-] Executing pass: masm_mutate")
    passes.masm_mutate.run(build_tmp_dir)

    print("  [-] Executing pass: struct_shuffle")
    passes.struct_shuffle.run(build_tmp_dir)

    print("  [-] Executing pass: junk_c")
    passes.junk_c.run(build_tmp_dir)

def main():
    args = parse_args()

    if args.seed is not None:
        random.seed(args.seed)

    try:
        setup_tmp_workspace(args.in_dir, args.out_dir)
        run_mutation_passes(args.out_dir)
        print("[+] Morphing completed successfully.")
    except Exception as e:
        print(f"[-] Morphing failed: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
