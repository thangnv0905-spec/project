#ifndef __NETWORK_TELEMETRY_H
#define __NETWORK_TELEMETRY_H

#define TASK_COMM_LEN 16

/* Protocol numbers */
#define PROTO_TCP  6
#define PROTO_UDP  17
#define PROTO_ICMP 1

/* Address families */
#define AF_INET   2
#define AF_INET6  10

/**
 * struct network_event - Chứa toàn bộ telemetry mạng
 *
 * Struct này được kernel space điền vào và
 * gửi lên user space qua perf event array.
 */
struct network_event {
    /* ===== destination.ip ===== */
    union {
        __u32 daddr_v4;      /* Destination IPv4 (e.g. 142.250.80.46) */
        __u8  daddr_v6[16];  /* Destination IPv6                       */
    };

    /* ===== source IP (thêm để debug) ===== */
    union {
        __u32 saddr_v4;
        __u8  saddr_v6[16];
    };

    /* ===== destination.port ===== */
    __u16 dport;             /* Destination port (e.g. 80, 443, 22)   */
    __u16 sport;             /* Source port                            */

    /* ===== network.protocol ===== */
    __u8  protocol;          /* PROTO_TCP=6, PROTO_UDP=17, PROTO_ICMP=1 */
    __u8  af;                /* AF_INET=2 (IPv4) hoặc AF_INET6=10      */

    /* ===== process.pid ===== */
    __u32 pid;               /* Process ID lấy từ bpf_get_current_pid_tgid() */
    char  comm[TASK_COMM_LEN]; /* Tên process (curl, wget, ssh...)      */
};

#endif /* __NETWORK_TELEMETRY_H */