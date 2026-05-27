// SPDX-License-Identifier: GPL-2.0
// Network Telemetry eBPF Program - Kernel 4.x compatible
// Dùng vmlinux.h nhưng không dùng CO-RE/BTF

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "network_telemetry.h"

/* Định nghĩa thủ công các constant cần thiết */
#ifndef TCP_SYN_SENT
#define TCP_SYN_SENT  2
#endif

#ifndef AF_INET
#define AF_INET   2
#endif

#ifndef AF_INET6
#define AF_INET6  10
#endif

#ifndef BPF_F_CURRENT_CPU
#define BPF_F_CURRENT_CPU 0xffffffffULL
#endif

/* ============================================================
 * BPF MAPS - dùng legacy style (không cần BTF)
 * ============================================================ */

struct piddata {
    char comm[TASK_COMM_LEN];
    __u32 pid;
};

struct bpf_map_def SEC("maps") start = {
    .type        = BPF_MAP_TYPE_HASH,
    .key_size    = sizeof(struct sock *),
    .value_size  = sizeof(struct piddata),
    .max_entries = 4096,
};

struct bpf_map_def SEC("maps") events = {
    .type        = BPF_MAP_TYPE_PERF_EVENT_ARRAY,
    .key_size    = sizeof(__u32),
    .value_size  = sizeof(__u32),
    .max_entries = 1024,
};

/* ============================================================
 * HELPER FUNCTIONS
 * ============================================================ */

static int trace_connect(struct sock *sk)
{
    struct piddata data = {};
    data.pid = bpf_get_current_pid_tgid() >> 32;
    bpf_get_current_comm(&data.comm, sizeof(data.comm));
    bpf_map_update_elem(&start, &sk, &data, BPF_ANY);
    return 0;
}

static int handle_tcp_rcv(void *ctx, struct sock *sk)
{
    struct piddata *datap;
    struct network_event event = {};
    __u8  state  = 0;
    __u16 family = 0;

    /* Dùng bpf_probe_read thay vì BPF_CORE_READ */
    bpf_probe_read_kernel(&state, sizeof(state),
                          &sk->__sk_common.skc_state);
    if (state != TCP_SYN_SENT)
        return 0;

    datap = bpf_map_lookup_elem(&start, &sk);
    if (!datap)
        return 0;

    event.pid = datap->pid;
    __builtin_memcpy(&event.comm, datap->comm, sizeof(event.comm));

    bpf_probe_read_kernel(&family, sizeof(family),
                          &sk->__sk_common.skc_family);
    event.af = (__u8)family;

    if (family == AF_INET) {
        bpf_probe_read_kernel(&event.daddr_v4, sizeof(event.daddr_v4),
                              &sk->__sk_common.skc_daddr);
        bpf_probe_read_kernel(&event.saddr_v4, sizeof(event.saddr_v4),
                              &sk->__sk_common.skc_rcv_saddr);
    } else {
        bpf_probe_read_kernel(&event.daddr_v6, sizeof(event.daddr_v6),
                    &sk->__sk_common.skc_v6_daddr.in6_u.u6_addr32);
        bpf_probe_read_kernel(&event.saddr_v6, sizeof(event.saddr_v6),
                    &sk->__sk_common.skc_v6_rcv_saddr.in6_u.u6_addr32);
    }

    bpf_probe_read_kernel(&event.dport, sizeof(event.dport),
                          &sk->__sk_common.skc_dport);
    bpf_probe_read_kernel(&event.sport, sizeof(event.sport),
                          &sk->__sk_common.skc_num);

    event.protocol = PROTO_TCP;

    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU,
                          &event, sizeof(event));
    bpf_map_delete_elem(&start, &sk);
    return 0;
}

/* ============================================================
 * HOOK POINTS
 * ============================================================ */

SEC("kprobe/tcp_v4_connect")
int BPF_KPROBE(tcp_v4_connect, struct sock *sk)
{
    return trace_connect(sk);
}

SEC("kprobe/tcp_v6_connect")
int BPF_KPROBE(tcp_v6_connect, struct sock *sk)
{
    return trace_connect(sk);
}

SEC("kprobe/tcp_rcv_state_process")
int BPF_KPROBE(tcp_rcv_state_process, struct sock *sk)
{
    return handle_tcp_rcv(ctx, sk);
}

char LICENSE[] SEC("license") = "GPL";