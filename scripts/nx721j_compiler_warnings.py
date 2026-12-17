"""Compiler warning groups shared by the NX721J archive builders."""
import os
import subprocess


def optional_virtual_specifier_warning(compiler, cwd):
    """Suppress the group only when the selected C++ compiler knows it."""
    warning = "unnecessary-virtual-specifier"
    result = subprocess.run(
        [compiler, "-Werror=unknown-warning-option", f"-W{warning}",
         "-x", "c++", "-fsyntax-only", os.devnull],
        cwd=cwd, capture_output=True, text=True,
    )
    if result.returncode == 0:
        return [f"-Wno-{warning}"]
    if f"unknown warning option '-W{warning}'" in result.stderr:
        return []
    raise SystemExit(result.stderr.strip() or f"Compiler warning probe failed: {result.returncode}")
