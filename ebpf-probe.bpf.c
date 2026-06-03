#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

/*
 * Hash map to store process execution counts.
 * Key: PID (tgid) of the process triggering the execve system call.
 * Value: Total count of execve invocations by that process.
 */
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, u64);
    __type(value, u64);
} exec_counts SEC(".maps");

/*
 * eBPF Program hooked to the execve system call entry point.
 * We hook via ksyscall which handles target arch-specific syscall wrapping.
 */
SEC("ksyscall/execve")
int BPF_KSYSCALL(handle_execve_ksys, const char *pathname, char **argv, char **envp)
{
    u64 pid;
    u64 *count, init_val = 1;
    
    // Get the current TGID (Process ID) which occupies the upper 32 bits
    pid = bpf_get_current_pid_tgid() >> 32;
    
    // Check if we already have an entry for this PID in our map
    count = bpf_map_lookup_elem(&exec_counts, &pid);
    
    char comm[32];
    // Safely copy the file path (pathname) from user space memory to kernel space
    bpf_probe_read_user_str(&comm, sizeof(comm), pathname);
    
    if (count)
    {
        // Atomically increment the count to prevent race conditions on multi-core systems
        __sync_fetch_and_add(count, 1);
        bpf_printk("Execve triggered by COMM %s PID %d COUNT %d", comm, pid, *count);
    }
    else
    {
        // Insert the initial count value of 1 for the new PID
        bpf_map_update_elem(&exec_counts, &pid, &init_val, BPF_ANY);
        bpf_printk("Execve triggered by COMM %s PID %d COUNT 1", comm, pid);
    }
    
    return 0;
}

char LICENSE[] SEC("license") = "GPL";