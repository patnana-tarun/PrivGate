/* bpf_timing.c - which /dev/bpf read mode actually delivers frames on io-sock?
 * Each mode reads for 3 s of wall-clock time and reports how many reads,
 * how long they took, how many bytes/frames came back, and bs_recv.
 *   ./bpf_timing genet0          runs all modes
 *   ./bpf_timing genet0 N        runs mode N only */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <time.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/time.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/if.h>
#include <net/bpf.h>
#include <pcap/pcap.h>

static double now_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

struct mode { const char *name; int immediate; long timeout_us; int use_poll; };
static const struct mode MODES[] = {
    { "privgw: IMMEDIATE + 100 ms timeout",   1, 100000,  0 },
    { "IMMEDIATE + 1 s timeout",              1, 1000000, 0 },
    { "no IMMEDIATE + 1 s timeout (tcpdump)", 0, 1000000, 0 },
    { "no IMMEDIATE + 100 ms timeout",        0, 100000,  0 },
    { "IMMEDIATE, no timeout, poll() 100 ms", 1, -1,      1 },
};
#define NMODES ((int)(sizeof(MODES) / sizeof(MODES[0])))

static void run_bpf(const char *ifname, const struct mode *m)
{
    printf("== %s\n", m->name);
    int fd = open("/dev/bpf", O_RDWR);
    if (fd < 0) { printf("   open: %s\n", strerror(errno)); return; }
    u_int v = 512u * 1024u;
    ioctl(fd, BIOCSBLEN, &v);
    struct ifreq ifr; memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name) - 1);
    if (ioctl(fd, BIOCSETIF, &ifr) != 0) { printf("   BIOCSETIF: %s\n", strerror(errno)); close(fd); return; }
    if (m->immediate) { v = 1; if (ioctl(fd, BIOCIMMEDIATE, &v) != 0) printf("   BIOCIMMEDIATE: %s\n", strerror(errno)); }
    if (m->timeout_us >= 0) {
        struct timeval tv = { m->timeout_us / 1000000, m->timeout_us % 1000000 };
        if (ioctl(fd, BIOCSRTIMEOUT, &tv) != 0) printf("   BIOCSRTIMEOUT: %s\n", strerror(errno));
    }
    u_int blen = 0; ioctl(fd, BIOCGBLEN, &blen);
    unsigned char *buf = calloc(1, blen);

    double start = now_s(), slowest = 0, fastest = 1e9;
    long reads = 0, zero = 0, errs = 0, polls_idle = 0, frames = 0, bytes = 0;
    int first_err = 0;
    while (now_s() - start < 3.0) {
        if (m->use_poll) {
            struct pollfd p = { fd, POLLIN, 0 };
            int r = poll(&p, 1, 100);
            if (r <= 0) { polls_idle++; continue; }
        }
        double t0 = now_s();
        ssize_t got = read(fd, buf, blen);
        double dt = now_s() - t0;
        reads++;
        if (dt > slowest) slowest = dt;
        if (dt < fastest) fastest = dt;
        if (got < 0) { errs++; if (!first_err) first_err = errno; continue; }
        if (got == 0) { zero++; continue; }
        bytes += got;
        for (ssize_t off = 0; off + (ssize_t)sizeof(struct bpf_hdr) <= got; ) {
            struct bpf_hdr h; memcpy(&h, buf + off, sizeof(h));
            if (h.bh_hdrlen == 0) break;
            frames++;
            off += BPF_WORDALIGN(h.bh_hdrlen + h.bh_caplen);
        }
    }
    struct bpf_stat st; memset(&st, 0, sizeof(st));
    ioctl(fd, BIOCGSTATS, &st);
    printf("   reads=%ld (returned 0: %ld, errors: %ld%s%s) poll-idle=%ld\n", reads, zero, errs,
           first_err ? " first=" : "", first_err ? strerror(first_err) : "", polls_idle);
    printf("   read time fastest=%.6f s slowest=%.6f s\n", reads ? fastest : 0, slowest);
    printf("   FRAMES=%ld bytes=%ld   bs_recv=%u bs_drop=%u\n", frames, bytes,
           (unsigned)st.bs_recv, (unsigned)st.bs_drop);
    free(buf);
    close(fd);
}

static void run_pcap(const char *ifname, int to_ms, int immediate)
{
    printf("== libpcap: timeout %d ms, immediate %d\n", to_ms, immediate);
    char err[PCAP_ERRBUF_SIZE] = "";
    pcap_t *p = pcap_create(ifname, err);
    if (p == NULL) { printf("   pcap_create: %s\n", err); return; }
    pcap_set_snaplen(p, 262144);
    pcap_set_timeout(p, to_ms);
    pcap_set_immediate_mode(p, immediate);
    int r = pcap_activate(p);
    if (r < 0) { printf("   pcap_activate: %s\n", pcap_geterr(p)); pcap_close(p); return; }
    double start = now_s();
    long frames = 0, empty = 0;
    while (now_s() - start < 3.0) {
        struct pcap_pkthdr *h; const u_char *d;
        r = pcap_next_ex(p, &h, &d);
        if (r == 1) frames++; else if (r == 0) empty++; else break;
    }
    struct pcap_stat st; memset(&st, 0, sizeof(st));
    pcap_stats(p, &st);
    printf("   FRAMES=%ld empty=%ld   recv=%u drop=%u\n", frames, empty, st.ps_recv, st.ps_drop);
    pcap_close(p);
}

int main(int argc, char **argv)
{
    const char *ifname = argc > 1 ? argv[1] : "genet0";
    int only = argc > 2 ? atoi(argv[2]) : -1;
    setvbuf(stdout, NULL, _IOLBF, 0);
    for (int i = 0; i < NMODES; i++)
        if (only < 0 || only == i) { printf("[mode %d] ", i); run_bpf(ifname, &MODES[i]); }
    if (only < 0 || only == NMODES)     { printf("[mode %d] ", NMODES);     run_pcap(ifname, 100, 1); }
    if (only < 0 || only == NMODES + 1) { printf("[mode %d] ", NMODES + 1); run_pcap(ifname, 1000, 0); }
    return 0;
}
