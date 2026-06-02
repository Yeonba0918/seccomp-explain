from __future__ import annotations

import shlex
import shutil
import subprocess


def dump_with_seccomp_tools(command: list[str], *, shell: bool = False) -> str:
    if not command:
        raise ValueError("missing command to dump")

    seccomp_tools = shutil.which("seccomp-tools")
    if seccomp_tools is None:
        raise RuntimeError("seccomp-tools is not installed or not in PATH")

    if shell:
        dump_command = [seccomp_tools, "dump", "-f", "disasm", "-c", " ".join(command)]
    else:
        dump_command = [seccomp_tools, "dump", "-f", "disasm", "-c", shlex.join(command)]

    result = subprocess.run(
        dump_command,
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or f"seccomp-tools exited with {result.returncode}")
    return result.stdout
