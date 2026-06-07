#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <signal.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdint.h>
#include <time.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <arpa/inet.h>
#include <linux/bpf.h>
#include <linux/perf_event.h>
#include <elf.h>
#include "tcp_common.h"

#define BPF_OBJ_FILE  "tcp_kern.o"
#define PERF_PAGES    8

static int sys_bpf(enum bpf_cmd cmd, union bpf_attr *attr, unsigned int size)
{
    return (int)syscall(__NR_bpf, cmd, attr, size);
}

static int bpf_create_map(enum bpf_map_type type,
                          unsigned int key_size,
                          unsigned int value_size,
                          unsigned int max_entries)
{
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_type    = type;
    attr.key_size    = key_size;
    attr.value_size  = value_size;
    attr.max_entries = max_entries;
    return sys_bpf(BPF_MAP_CREATE, &attr, sizeof(attr));
}

static int bpf_map_update(int fd, void *key, void *value, uint64_t flags)
{
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd  = fd;
    attr.key     = (uint64_t)(uintptr_t)key;
    attr.value   = (uint64_t)(uintptr_t)value;
    attr.flags   = flags;
    return sys_bpf(BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr));
}

static int bpf_prog_load(enum bpf_prog_type type,
                         const struct bpf_insn *insns, int insn_cnt,
                         const char *license, uint32_t kern_version)
{
    char log_buf[4096];
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    memset(log_buf, 0, sizeof(log_buf));
    attr.prog_type    = type;
    attr.insns        = (uint64_t)(uintptr_t)insns;
    attr.insn_cnt     = insn_cnt;
    attr.license      = (uint64_t)(uintptr_t)license;
    attr.kern_version = kern_version;
    attr.log_buf      = (uint64_t)(uintptr_t)log_buf;
    attr.log_size     = sizeof(log_buf);
    attr.log_level    = 1;
    int fd = sys_bpf(BPF_PROG_LOAD, &attr, sizeof(attr));
    if (fd < 0 && log_buf[0])
        fprintf(stderr, "BPF verifier:\n%s\n", log_buf);
    return fd;
}

static uint8_t *read_file(const char *path, size_t *out_size)
{
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); return NULL; }
    fseek(f, 0, SEEK_END);
    size_t sz = (size_t)ftell(f);
    rewind(f);
    uint8_t *buf = malloc(sz);
    if (!buf) { fclose(f); return NULL; }
    if (fread(buf, 1, sz, f) != sz) { free(buf); fclose(f); return NULL; }
    fclose(f);
    *out_size = sz;
    return buf;
}

struct bpf_map_def {
    unsigned int type;
    unsigned int key_size;
    unsigned int value_size;
    unsigned int max_entries;
    unsigned int map_flags;
};

#define MAP_IDX_CURRSOCK   0
#define MAP_IDX_TCP_EVENTS 1

typedef struct { struct bpf_insn *insns; int insn_cnt; } BpfProg;
typedef struct { int fd_currsock; int fd_tcp_events; } Maps;

static int parse_elf(const uint8_t *buf, size_t buf_sz,
                     BpfProg *kp, BpfProg *kr,
                     Maps *maps, char *license, uint32_t *kern_ver)
{
    (void)buf_sz;
    const Elf64_Ehdr *ehdr  = (const Elf64_Ehdr *)buf;
    const Elf64_Shdr *shdrs = (const Elf64_Shdr *)(buf + ehdr->e_shoff);
    const char *shstrtab = (const char *)(buf + shdrs[ehdr->e_shstrndx].sh_offset);
    const Elf64_Sym *symtab = NULL;
    int i;

    for (i = 0; i < ehdr->e_shnum; i++) {
        const char    *name = shstrtab + shdrs[i].sh_name;
        const uint8_t *data = buf + shdrs[i].sh_offset;
        if (shdrs[i].sh_type == SHT_SYMTAB)
            symtab = (const Elf64_Sym *)data;
        if (strcmp(name, "license") == 0)
            strncpy(license, (const char *)data, 63);
        if (strcmp(name, "version") == 0)
            memcpy(kern_ver, data, sizeof(*kern_ver));
        if (strcmp(name, "maps") == 0) {
            size_t n = shdrs[i].sh_size / sizeof(struct bpf_map_def);
            size_t j;
            for (j = 0; j < n; j++) {
                const struct bpf_map_def *m =
                    (const struct bpf_map_def *)(data + j * sizeof(*m));
                int fd = bpf_create_map(m->type, m->key_size,
                                        m->value_size, m->max_entries);
                if (fd < 0) {
                    fprintf(stderr, "[-] bpf_create_map[%zu]: %s\n", j, strerror(errno));
                    return -1;
                }
                if (j == MAP_IDX_CURRSOCK)   maps->fd_currsock   = fd;
                if (j == MAP_IDX_TCP_EVENTS) maps->fd_tcp_events = fd;
            }
        }
    }

    if (!symtab) { fprintf(stderr, "[-] no symtab\n"); return -1; }

    for (i = 0; i < ehdr->e_shnum; i++) {
        const char *name = shstrtab + shdrs[i].sh_name;
        if (shdrs[i].sh_type != SHT_PROGBITS) continue;
        BpfProg *prog = NULL;
        if (strncmp(name, "kprobe/",    7)  == 0) prog = kp;
        if (strncmp(name, "kretprobe/", 10) == 0) prog = kr;
        if (!prog) continue;
        size_t insn_bytes = shdrs[i].sh_size;
        prog->insns = malloc(insn_bytes);
        if (!prog->insns) return -1;
        memcpy(prog->insns, buf + shdrs[i].sh_offset, insn_bytes);
        prog->insn_cnt = (int)(insn_bytes / sizeof(struct bpf_insn));
        int r;
        for (r = 0; r < ehdr->e_shnum; r++) {
            if (shdrs[r].sh_type != SHT_REL) continue;
            if ((int)shdrs[r].sh_info != i)  continue;
            const Elf64_Rel *rels = (const Elf64_Rel *)(buf + shdrs[r].sh_offset);
            int rel_cnt = (int)(shdrs[r].sh_size / sizeof(Elf64_Rel));
            int k;
            for (k = 0; k < rel_cnt; k++) {
                uint32_t sym_idx = ELF64_R_SYM(rels[k].r_info);
                const Elf64_Sym *sym = &symtab[sym_idx];
                int map_idx = (int)(sym->st_value / sizeof(struct bpf_map_def));
                int map_fd = -1;
                if (map_idx == MAP_IDX_CURRSOCK)   map_fd = maps->fd_currsock;
                if (map_idx == MAP_IDX_TCP_EVENTS) map_fd = maps->fd_tcp_events;
                int insn_idx = (int)(rels[k].r_offset / sizeof(struct bpf_insn));
                prog->insns[insn_idx].src_reg = 1;
                prog->insns[insn_idx].imm     = map_fd;
            }
            break;
        }
    }
    return 0;
}

static int attach_kprobe(const char *func, int is_ret, int prog_fd)
{
    char cmd[256], event_name[64];
    snprintf(event_name, sizeof(event_name),
             "%s_tcpv4_%d", is_ret ? "ret" : "kp", getpid());
    snprintf(cmd, sizeof(cmd), "%s:%s %s",
             is_ret ? "r" : "p", event_name, func);

    int fd = open("/sys/kernel/debug/tracing/kprobe_events", O_WRONLY|O_APPEND);
    if (fd < 0) {
        fprintf(stderr, "[-] open kprobe_events: %s\n", strerror(errno));
        return -1;
    }
    if (write(fd, cmd, strlen(cmd)) < 0) {
        fprintf(stderr, "[-] write kprobe_events: %s\n", strerror(errno));
        close(fd); return -1;
    }
    close(fd);

    char event_path[256];
    snprintf(event_path, sizeof(event_path),
             "/sys/kernel/debug/tracing/events/kprobes/%s/id", event_name);
    FILE *f = fopen(event_path, "r");
    if (!f) {
        fprintf(stderr, "[-] read kprobe id %s: %s\n", event_path, strerror(errno));
        return -1;
    }
    int kprobe_id = 0;
    fscanf(f, "%d", &kprobe_id);
    fclose(f);

    struct perf_event_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.type   = PERF_TYPE_TRACEPOINT;
    attr.config = (uint64_t)kprobe_id;
    attr.size   = sizeof(attr);

    int pfd = (int)syscall(__NR_perf_event_open, &attr, -1, 0, -1, PERF_FLAG_FD_CLOEXEC);
    if (pfd < 0) {
        fprintf(stderr, "[-] perf_event_open kprobe: %s\n", strerror(errno));
        return -1;
    }
    if (ioctl(pfd, PERF_EVENT_IOC_SET_BPF, prog_fd) < 0) {
        fprintf(stderr, "[-] SET_BPF: %s\n", strerror(errno));
        close(pfd); return -1;
    }
    if (ioctl(pfd, PERF_EVENT_IOC_ENABLE, 0) < 0) {
        fprintf(stderr, "[-] IOC_ENABLE: %s\n", strerror(errno));
        close(pfd); return -1;
    }
    return pfd;
}

static int     *g_perf_fds   = NULL;
static void   **g_perf_mmaps = NULL;
static int      g_ncpus      = 0;
static volatile int g_running = 1;
static void sig_handler(int sig) { (void)sig; g_running = 0; }

static int open_perf_output(int map_fd, int cpu)
{
    struct perf_event_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.type          = PERF_TYPE_SOFTWARE;
    attr.config        = PERF_COUNT_SW_BPF_OUTPUT;
    attr.sample_type   = PERF_SAMPLE_RAW;
    attr.sample_period = 1;
    attr.wakeup_events = 1;
    attr.size          = sizeof(attr);
    int pfd = (int)syscall(__NR_perf_event_open, &attr, -1, cpu, -1, PERF_FLAG_FD_CLOEXEC);
    if (pfd < 0) { fprintf(stderr, "[-] perf output cpu%d: %s\n", cpu, strerror(errno)); return -1; }
    if (ioctl(pfd, PERF_EVENT_IOC_ENABLE, 0) < 0) { close(pfd); return -1; }
    if (bpf_map_update(map_fd, &cpu, &pfd, 0) < 0) { close(pfd); return -1; }
    return pfd;
}

static void ip_str(uint32_t addr, char *buf)
{
    struct in_addr in; in.s_addr = addr;
    strcpy(buf, inet_ntoa(in));
}

static void process_perf_buffer(void *base)
{
    struct perf_event_mmap_page *hdr = (struct perf_event_mmap_page *)base;
    char  *data      = (char *)base + getpagesize();
    size_t data_size = (size_t)getpagesize() * PERF_PAGES;
    uint64_t head = __atomic_load_n(&hdr->data_head, __ATOMIC_ACQUIRE);
    uint64_t tail = hdr->data_tail;
    __sync_synchronize();
    while (tail < head) {
        size_t off = (size_t)(tail & (data_size - 1));
        struct perf_event_header *eh = (struct perf_event_header *)(data + off);
        if (eh->type == PERF_RECORD_SAMPLE) {
            size_t   raw_off = (off + sizeof(*eh)) & (data_size - 1);
            uint32_t raw_sz  = 0;
            memcpy(&raw_sz, data + raw_off, 4);
            size_t evt_off = (raw_off + 4) & (data_size - 1);
            if (raw_sz == sizeof(struct tcp_event)) {
                struct tcp_event e;
                size_t tail_sp = data_size - evt_off;
                if (tail_sp >= raw_sz)
                    memcpy(&e, data + evt_off, raw_sz);
                else {
                    memcpy(&e, data + evt_off, tail_sp);
                    memcpy((char *)&e + tail_sp, data, raw_sz - tail_sp);
                }
                char sip[INET_ADDRSTRLEN], dip[INET_ADDRSTRLEN];
                ip_str(e.saddr, sip); ip_str(e.daddr, dip);
                struct timespec ts;
                clock_gettime(CLOCK_MONOTONIC, &ts);
                printf("%-8lu  %-7u  %-6u  %-16s  %-16s  %s:%u\n",
                       (unsigned long)ts.tv_sec, e.pid, e.uid, e.comm, sip, dip, e.dport);
                fflush(stdout);
            }
        } else if (eh->type == PERF_RECORD_LOST) {
            size_t lost_off = (off + sizeof(*eh) + 8) & (data_size - 1);
            uint64_t lost = 0;
            memcpy(&lost, data + lost_off, 8);
            fprintf(stderr, "[!] Lost %lu events\n", (unsigned long)lost);
        }
        tail += eh->size;
    }
    __atomic_store_n(&hdr->data_tail, tail, __ATOMIC_RELEASE);
}

static void cleanup(void)
{
    size_t msz = (size_t)getpagesize() * (PERF_PAGES + 1);
    int i;
    for (i = 0; i < g_ncpus; i++) {
        if (g_perf_mmaps && g_perf_mmaps[i]) munmap(g_perf_mmaps[i], msz);
        if (g_perf_fds   && g_perf_fds[i] > 0) close(g_perf_fds[i]);
    }
    free(g_perf_fds);
    free(g_perf_mmaps);
}

int main(void)
{
    if (geteuid() != 0) { fprintf(stderr, "[-] need root\n"); return 1; }
    signal(SIGINT, sig_handler); signal(SIGTERM, sig_handler);

    size_t obj_sz = 0;
    uint8_t *obj_buf = read_file(BPF_OBJ_FILE, &obj_sz);
    if (!obj_buf) return 1;
    fprintf(stderr, "[*] read %s OK (%zu bytes)\n", BPF_OBJ_FILE, obj_sz);

    BpfProg  kp = {NULL,0}, kr = {NULL,0};
    Maps     maps = {-1,-1};
    char     license[64] = "GPL";
    uint32_t kern_ver = 0;
    if (parse_elf(obj_buf, obj_sz, &kp, &kr, &maps, license, &kern_ver) < 0) return 1;
    fprintf(stderr, "[+] maps: currsock=%d tcp_events=%d kern_ver=%u\n",
            maps.fd_currsock, maps.fd_tcp_events, kern_ver);

    int fd_kp = bpf_prog_load(BPF_PROG_TYPE_KPROBE, kp.insns, kp.insn_cnt, license, kern_ver);
    if (fd_kp < 0) { fprintf(stderr, "[-] load kprobe: %s\n", strerror(errno)); return 1; }
    int fd_kr = bpf_prog_load(BPF_PROG_TYPE_KPROBE, kr.insns, kr.insn_cnt, license, kern_ver);
    if (fd_kr < 0) { fprintf(stderr, "[-] load kretprobe: %s\n", strerror(errno)); return 1; }
    fprintf(stderr, "[+] BPF loaded kp=%d kr=%d\n", fd_kp, fd_kr);

    int kp_pfd = attach_kprobe("tcp_v4_connect", 0, fd_kp);
    if (kp_pfd < 0) return 1;
    int kr_pfd = attach_kprobe("tcp_v4_connect", 1, fd_kr);
    if (kr_pfd < 0) return 1;
    fprintf(stderr, "[+] kprobe/kretprobe attached\n");

    g_ncpus      = get_nprocs_conf();
    g_perf_fds   = calloc((size_t)g_ncpus, sizeof(int));
    g_perf_mmaps = calloc((size_t)g_ncpus, sizeof(void *));
    size_t msz   = (size_t)getpagesize() * (PERF_PAGES + 1);
    int cpu;
    for (cpu = 0; cpu < g_ncpus; cpu++) {
        int pfd = open_perf_output(maps.fd_tcp_events, cpu);
        if (pfd < 0) { cleanup(); return 1; }
        g_perf_fds[cpu] = pfd;
        void *base = mmap(NULL, msz, PROT_READ|PROT_WRITE, MAP_SHARED, pfd, 0);
        if (base == MAP_FAILED) { fprintf(stderr,"[-] mmap: %s\n",strerror(errno)); cleanup(); return 1; }
        g_perf_mmaps[cpu] = base;
    }
    fprintf(stderr, "[+] perf buffers OK on %d CPUs\n", g_ncpus);

    printf("\n%-8s  %-7s  %-6s  %-16s  %-16s  %s\n",
           "TIME_S","PID","UID","COMM","SRC_IP","DST_IP:PORT");
    printf("%.80s\n","--------------------------------------------------------------------------------");
    fflush(stdout);
    fprintf(stderr, "[*] Listening... (Ctrl+C to stop)\n\n");

    while (g_running) {
        fd_set rfds; FD_ZERO(&rfds);
        int maxfd = 0, i;
        for (i = 0; i < g_ncpus; i++) {
            FD_SET(g_perf_fds[i], &rfds);
            if (g_perf_fds[i] > maxfd) maxfd = g_perf_fds[i];
        }
        struct timeval tv; tv.tv_sec = 0; tv.tv_usec = 100000;
        select(maxfd+1, &rfds, NULL, NULL, &tv);
        for (i = 0; i < g_ncpus; i++)
            process_perf_buffer(g_perf_mmaps[i]);
    }

    fprintf(stderr, "\n[*] cleaning up...\n");
    close(kp_pfd); close(kr_pfd);
    cleanup(); free(obj_buf); free(kp.insns); free(kr.insns);
    return 0;
}