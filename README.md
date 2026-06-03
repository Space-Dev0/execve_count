# execve_count - eBPF Execve Tracing Utility

This repository contains a simple yet powerful eBPF tracing utility designed to count process execution calls (`execve`) dynamically across the system using libbpf.

## Features
- Hooks the target-architecture-specific `execve` entry point (`ksyscall/execve`).
- Maintains an in-kernel `BPF_MAP_TYPE_HASH` map to track task invocation rates by PID.
- Prints real-time process execution count statistics on a periodic console loop.

## Prerequisites
Ensure your Linux system has the following installed:
- `clang` & `llvm`
- `libbpf-devel` (or library development packages)
- `bpftool`
- Root / sudo privileges (required to load eBPF programs into the kernel).

## Building the Project

Run `make` to compile the BPF program, generate the skeleton header, and compile the user space client:
```bash
make
```

## Running the Tracer

Execute the compiled binary with administrative privileges:
```bash
sudo ./ebpf-probe
```

Generate system activity in another terminal (e.g., executing commands like `ls`, `mkdir`, `curl`) to witness counts incrementing live in the console.

## Cleaning Up
To clear build artifacts:
```bash
make clean
```
