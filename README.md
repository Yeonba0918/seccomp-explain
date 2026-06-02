# seccomp-explain

`seccomp-explain` turns a `seccomp-tools dump` into the part you actually care
about during CTF pwn work: which syscalls are usable, whether `execve` is dead,
whether ORW is still available, and which sandbox escape directions are worth
checking.

It is not a seccomp verifier and it does not exploit anything. It is a fast
triage helper for authorized local challenge analysis.

## Install

```bash
python3 -m pip install -e .
```

The `explain` mode has no external Python dependencies. The `dump` mode uses the
system `seccomp-tools` command.

## Usage

Explain an existing dump:

```bash
seccomp-tools dump -f disasm ./chall > filter.txt
seccomp-explain filter.txt
```

Run `seccomp-tools dump` and explain the result in one step:

```bash
seccomp-explain dump -- ./chall
```

For targets that need shell redirection or arguments:

```bash
seccomp-explain dump --shell -- './chall < input.txt'
```

Emit JSON for scripts:

```bash
seccomp-explain explain filter.txt --json
```

## Example

```text
seccomp-explain report

arch: ARCH_X86_64
default action: KILL
parsed rules: 5

Allowed syscalls:
  close, exit, openat, read, write

Critical syscalls:
  read                 ALLOW
  write                ALLOW
  open                 KILL
  openat               ALLOW
  mprotect             KILL
  execve               KILL

Findings:
  [info] exec is blocked or unknown
      Plan for ORW, fd reuse, or syscall-oriented ROP instead of a direct execve shell.
  [high] ORW path is available
      open/openat plus read plus write/sendfile is enough for a classic flag-read chain.
```

## What It Looks For

- Direct shell viability: `execve`, `execveat`
- Classic flag read: `open` or `openat`, `read`, `write` or `sendfile`
- Shellcode staging: `mmap`, `mprotect`
- SROP utility: `rt_sigreturn`
- Network callbacks: `socket`, `connect`
- Cross-process primitives: `ptrace`, `process_vm_readv`, `process_vm_writev`
- Kernel-oriented surface: `io_uring_setup`, `io_uring_enter`

## Input Format

The parser targets the default disassembly format from:

```bash
seccomp-tools dump -f disasm ./chall
```

It intentionally keeps the implementation small. Complex argument filters and
unusual BPF control flow may need manual review, and parse warnings are printed
when the tool cannot connect a syscall comparison to a return action.
