#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <arpa/inet.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "network_telemetry.h"

#define PERF_BUFFER_PAGES 16

static volatile int exiting = 0;

static void sig_handler(int sig)
{
    exiting = 1;
}

static const char *protocol_name(__u8 proto)
{
    switch (proto) {
    case PROTO_TCP:  return "TCP";
    case PROTO_UDP:  return "UDP";
    case PROTO_ICMP: return "ICMP";
    default:         return "UNKNOWN";
    }
}

static void handle_event(void *ctx, int cpu,
                         void *data, __u32 data_sz)
{
    const struct network_event *e = data;
    char src[INET6_ADDRSTRLEN];
    char dst[INET6_ADDRSTRLEN];
    int  af;

    af = (e->af == AF_INET6) ? AF_INET6 : AF_INET;

    if (af == AF_INET) {
        inet_ntop(AF_INET, &e->saddr_v4, src, sizeof(src));
        inet_ntop(AF_INET, &e->daddr_v4, dst, sizeof(dst));
    } else {
        inet_ntop(AF_INET6, e->saddr_v6, src, sizeof(src));
        inet_ntop(AF_INET6, e->daddr_v6, dst, sizeof(dst));
    }

    printf("%-7d %-16s %-8s %-4s %-20s %-20s %-6d\n",
        e->pid,
        e->comm,
        protocol_name(e->protocol),
        af == AF_INET ? "IPv4" : "IPv6",
        src,
        dst,
        ntohs(e->dport)
    );
}

static void handle_lost_events(void *ctx, int cpu, __u64 lost_cnt)
{
    fprintf(stderr, "Lost %llu events on CPU %d\n", lost_cnt, cpu);
}

int main(int argc, char **argv)
{
    struct perf_buffer_opts pb_opts = {};
    struct perf_buffer     *pb   = NULL;
    struct bpf_object      *obj  = NULL;
    struct bpf_program     *prog = NULL;
    struct bpf_link        *links[10] = {};
    struct bpf_map         *map  = NULL;
    struct bpf_object_open_opts open_opts = {};
    int map_fd, err = 0, i = 0;

    signal(SIGINT,  sig_handler);
    signal(SIGTERM, sig_handler);

    printf("\n=== Network Telemetry Collector ===\n");
    printf("Collecting: destination.ip, destination.port, "
           "network.protocol, process.pid\n\n");
    printf("%-7s %-16s %-8s %-4s %-20s %-20s %-6s\n",
        "PID", "COMM", "PROTOCOL", "IP",
        "SRC_ADDR", "DST_ADDR", "DPORT");
    printf("%-s\n", "---------------------------------------------------------------"
                    "---------------------------------");

    /* Tắt BTF loading — kernel 4.x không có BTF */
    open_opts.sz = sizeof(open_opts);
    open_opts.btf_custom_path = "";  /* empty = skip BTF */

    obj = bpf_object__open_file("network_telemetry.bpf.o", &open_opts);
    if (!obj) {
        /* Fallback: thử open thường */
        obj = bpf_object__open("network_telemetry.bpf.o");
        if (!obj) {
            fprintf(stderr, "ERROR: Failed to open BPF object\n");
            return 1;
        }
    }

    /* Tắt BTF loading sau khi open */
    bpf_object__for_each_program(prog, obj) {
        bpf_program__set_expected_attach_type(prog, BPF_CGROUP_INET_INGRESS);
        /* Tắt CO-RE relocation */
        bpf_program__set_type(prog, BPF_PROG_TYPE_KPROBE);
    }

    err = bpf_object__load(obj);
    if (err) {
        fprintf(stderr, "ERROR: Failed to load BPF object: %d\n", err);
        fprintf(stderr, "Try: sudo dmesg | tail -20\n");
        goto cleanup;
    }

    bpf_object__for_each_program(prog, obj) {
        links[i] = bpf_program__attach(prog);
        if (!links[i]) {
            fprintf(stderr, "ERROR: Failed to attach '%s'\n",
                    bpf_program__name(prog));
            goto cleanup;
        }
        fprintf(stderr, "Attached: %s\n", bpf_program__name(prog));
        i++;
    }

    map = bpf_object__find_map_by_name(obj, "events");
    if (!map) {
        fprintf(stderr, "ERROR: Failed to find map 'events'\n");
        goto cleanup;
    }
    map_fd = bpf_map__fd(map);

    pb_opts.sample_cb = handle_event;
    pb_opts.lost_cb   = handle_lost_events;
    pb = perf_buffer__new(map_fd, PERF_BUFFER_PAGES, &pb_opts);
    if (!pb) {
        fprintf(stderr, "ERROR: Failed to create perf buffer\n");
        goto cleanup;
    }

    fprintf(stderr, "\nListening for TCP connections... (Ctrl+C to stop)\n\n");

    while (!exiting) {
        err = perf_buffer__poll(pb, 100);
        if (err < 0 && err != -EINTR) {
            fprintf(stderr, "ERROR polling: %d\n", err);
            break;
        }
        err = 0;
    }

cleanup:
    perf_buffer__free(pb);
    for (int j = 0; j < i; j++)
        bpf_link__destroy(links[j]);
    bpf_object__close(obj);

    printf("\nDone.\n");
    return err < 0 ? -err : 0;
}