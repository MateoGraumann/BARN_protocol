"""Compile barn_core.c into a platform shared library for ctypes."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

_DIR = Path(__file__).resolve().parent
_SRC = _DIR / "barn_core.c"


def _library_name():
    system = platform.system()
    if system == "Windows":
        return "barn_core.dll"
    if system == "Darwin":
        return "barn_core.dylib"
    return "barn_core.so"


def _find_compiler():
    system = platform.system()
    candidates = []
    if system == "Windows":
        candidates = ["gcc", "clang", "cl"]
    elif system == "Darwin":
        candidates = ["clang", "gcc"]
    else:
        candidates = ["gcc", "clang"]
    for name in candidates:
        path = shutil.which(name)
        if path:
            return name, path
    return None, None


def build(verbose=True):
    if not _SRC.is_file():
        raise FileNotFoundError("missing %s" % (_SRC,))

    compiler, comp_path = _find_compiler()
    if not compiler:
        raise RuntimeError(
            "No C compiler found (tried gcc, clang, cl). "
            "Install a toolchain or keep using the pure-Python fallback."
        )

    out = _DIR / _library_name()
    if verbose:
        print("Compiling %s with %s (%s)" % (_SRC.name, compiler, comp_path))
        print("Output: %s" % (out,))

    if compiler == "cl":
        # MSVC: produce DLL next to the object file
        obj = _DIR / "barn_core.obj"
        cmd = [
            "cl",
            "/nologo",
            "/O2",
            "/LD",
            "/TC",
            str(_SRC),
            "/Fe:%s" % (out,),
            "/Fo:%s" % (obj,),
        ]
    else:
        # gcc / clang
        cmd = [
            compiler,
            "-std=c99",
            "-O2",
            "-fPIC",
            "-shared",
            str(_SRC),
            "-o",
            str(out),
        ]
        if platform.system() == "Windows" and compiler == "gcc":
            # MinGW
            cmd = [
                compiler,
                "-std=c99",
                "-O2",
                "-shared",
                str(_SRC),
                "-o",
                str(out),
            ]

    env = os.environ.copy()
    proc = subprocess.run(cmd, cwd=str(_DIR), env=env, capture_output=True, text=True)
    if verbose and proc.stdout:
        print(proc.stdout)
    if proc.returncode != 0:
        if verbose and proc.stderr:
            print(proc.stderr, file=sys.stderr)
        raise RuntimeError("compile failed (exit %d): %s" % (proc.returncode, " ".join(cmd)))

    # Clean MSVC extras
    for junk in ("barn_core.obj", "barn_core.exp", "barn_core.lib"):
        p = _DIR / junk
        if p.is_file():
            try:
                p.unlink()
            except OSError:
                pass

    if not out.is_file():
        raise RuntimeError("compiler reported success but %s missing" % (out,))
    if verbose:
        print("OK — native library ready: %s" % (out,))
    return out


def main(argv=None):
    try:
        build(verbose=True)
        return 0
    except Exception as exc:  # noqa: BLE001 — CLI surface
        print("ERROR: %s" % (exc,), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
