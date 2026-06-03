#include <unistd.h>
#include <stdio.h>
#include <sys/resource.h>
#include <bpf/libbpf.h>
#include "ebpf-probe.skel.h"

int main()
{
    struct ebpf_probe_bpf *skel;
    
    // Open and load the eBPF program into the kernel
    skel = ebpf_probe_bpf__open_and_load();
    if (!skel)
    {
        fprintf(stderr, "Failed to open and load BPF skeleton\n");
        return 0;
    }
    
    int err;
    // Attach the load BPF program to target syscall tracepoints
    err = ebpf_probe_bpf__attach(skel);
    if (err)
    {
        fprintf(stderr, "Failed to attach BPF skeleton\n");
        goto cleanup;
    }
    
    printf("Tracing execve... Press Ctrl-C to stop.\n");
    printf("%-16s %-10s\n", "PROCESS", "COUNT");

    // Live display loop
    while (1)
    {
        // ANSI escape code to clear the screen and move cursor to the top-left
        printf("\033[H\033[J");
        __u64 key, next_key;
        void *curr_key = NULL;
        struct bpf_map *map_fd = skel->maps.exec_counts;
        __u64 value;
        
        // Iterate over the elements in the BPF hash map
        while (bpf_map__get_next_key(map_fd, curr_key, &next_key, sizeof(next_key)) == 0)
        {
            err = bpf_map__lookup_elem(map_fd, &next_key, sizeof(next_key), &value, sizeof(value), 0);
            if (err == 0)
            {
                printf("PID: %-10llu Execve Count: %-10llu\n", next_key, value);
            }
            key = next_key;
            curr_key = &key;
        }
        sleep(1); // Sleep for 1 second before clearing and printing updated stats
    }

cleanup:
    // Destroys and cleans up resources allocated for the skeleton
    ebpf_probe_bpf__destroy(skel);
    return 0;
}