#!/usr/bin/env python3
"""Check the 21H461 binding inputs and linked NativeAES diagnostic."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess


KERNELCACHE_SHA256 = "f18b4df865405f2a287b84977d7aca745e056d656d9fc9df1662970ce2969de7"
BINDINGS_SHA256 = "69576361ea9a462cfed936e36e5c08458bb8b710ed1ee523e96f7ec7cf0a960a"
CRYPTO_FAMILY = "com.apple.iokit.IOCryptoAcceleratorFamily"
BINDING = re.compile(r"^\.set\s+(\S+),\s*(0x[0-9a-f]+)$", re.MULTILINE)
START = "__ZN9NativeAES5startEP9IOService"
CHECKPOINTS = ("_native_aes_kat_status", "_native_aes_registered")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kernel", type=Path)
    parser.add_argument("bindings", type=Path)
    parser.add_argument("--linked", action="store_true")
    parser.add_argument("--expect-no-personality", action="store_true")
    args = parser.parse_args()
    if args.expect_no_personality and not args.linked:
        parser.error("--expect-no-personality requires --linked")

    plan = json.loads(args.kernel.with_suffix(".json").read_text(encoding="utf-8"))
    image = args.kernel.read_bytes()
    digest = hashlib.sha256(image).hexdigest()
    if digest != plan["candidate_sha256"] or plan["original_sha256"] != KERNELCACHE_SHA256:
        raise SystemExit("Kernel or original 21H461 input identity mismatch")
    if plan["slide"] != -0x1000000:
        raise SystemExit("NativeAES bindings require the fixed 21H461 slide")

    binding_data = args.bindings.read_bytes()
    binding_digest = hashlib.sha256(binding_data).hexdigest()
    if binding_digest != BINDINGS_SHA256:
        raise SystemExit("NativeAES binding table differs from the pinned upstream revision")
    bindings = BINDING.findall(binding_data.decode("utf-8"))
    extents = [row for row in plan["extents"] if row["module"] == CRYPTO_FAMILY]
    if len(bindings) != 22 or len({name for name, _ in bindings}) != len(bindings):
        raise SystemExit("Unexpected NativeAES binding table")
    for name, value in bindings:
        address = int(value, 16)
        if not any(row["va"] <= address < row["va"] + row["size"] for row in extents):
            raise SystemExit(f"{name} resolves outside the 21H461 crypto family")

    personality_present = b"= NativeAES;" in image
    if args.linked:
        symbols = set(subprocess.check_output(
            ["llvm-nm", "--defined-only", "--just-symbol-name", str(args.kernel)], text=True
        ).splitlines())
        missing = {START, *CHECKPOINTS} - symbols
        if missing:
            raise SystemExit(f"Missing NativeAES symbols: {', '.join(sorted(missing))}")
        if personality_present == args.expect_no_personality:
            raise SystemExit("NativeAES IOKit personality differs from the selected mode")

    print(json.dumps({
        "kernel_sha256": digest,
        "original_sha256": plan["original_sha256"],
        "binding_count": len(bindings),
        "bindings_sha256": binding_digest,
        "native_aes_linked": args.linked,
        "native_aes_personality": personality_present,
    }, indent=2))


if __name__ == "__main__":
    main()
