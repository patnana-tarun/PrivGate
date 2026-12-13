/* bpf_diff.c - isolate what tcpdump does that privgw does not.
 *   ./bpf_diff genet0 MODE      MODE = A..G, each reads 3 s and prints FRAMES */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <time.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/time.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/if.h>
#include <net/bpf.h>
#include <pcap/pcap.h>

static double now_s(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }

static void pcap_mode(const char *ifname, int promisc, int setfilter)
{
    char err[PCAP_ERRBUF_SIZE] = "";
    pcap_t *p = pcap_create(ifname, err);
    if (!p) { printf("   pcap_create: %s\n", err); return; }
    pcap_set_snaplen(p, 262144); pcap_set_promisc(p, promisc); pcap_set_timeout(p, 1000);
    if (pcap_activate(p) < 0) { printf("   activate: %s\n", pcap_geterr(p)); return; }
    if (setfilter) {
        struct bpf_program prog;
        if (pcap_compile(p, &prog, "", 1, PCAP_NETMASK_UNKNOWN) != 0 || pcap_setfilter(p, &prog) != 0)
            printf("   setfilter: %s\n", pcap_geterr(p));
        else printf("   setfilter ok (%u insns)\n", prog.bf_len);
    }
    long frames = 0; double s = now_s();
    while (now_s() - s < 3.0) { struct pcap_pkthdr *h; const u_char *d; int r = pcap_next_ex(p, &h, &d); if (r == 1) frames++; else if (r < 0) break; }
    struct pcap_stat st; memset(&st, 0, sizeof(st)); pcap_stats(p, &st);
    printf("   FRAMES=%ld recv=%u\n", frames, st.ps_recv);
    pcap_close(p);
}

static void raw_mode(const char *ifname, int nsetf, int two_insn, int rdonly)
{
    int fd = open("/dev/bpf", rdonly ? O_RDONLY : O_RDWR);
    if (fd < 0) { printf("   open: %s\n", strerror(errno)); return; }
    u_int v = 512u * 1024u; ioctl(fd, BIOCSBLEN, &v);
    struct ifreq ifr; memset(&ifr, 0, sizeof(ifr)); strncpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name) - 1);
    if (ioctl(fd, BIOCSETIF, &ifr)) printf("   BIOCSETIF: %s\n", strerror(errno));
    v = 1; ioctl(fd, BIOCIMMEDIATE, &v);
    struct timeval tv = { 0, 100000 }; ioctl(fd, BIOCSRTIMEOUT, &tv);
    struct bpf_insn one[] = { BPF_STMT(BPF_RET + BPF_K, 262144) };
    struct bpf_insn two[] = { BPF_STMT(BPF_LD + BPF_W + BPF_LEN, 0), BPF_STMT(BPF_RET + BPF_A, 0) };
    for (int i = 0; i < nsetf; i++) {
        struct bpf_program prog = two_insn ? (struct bpf_program){ 2, two } : (struct bpf_program){ 1, one };
        if (ioctl(fd, BIOCSETF, &prog)) printf("   BIOCSETF #%d: %s\n", i, strerror(errno));
    }
    u_int blen = 0; ioctl(fd, BIOCGBLEN, &blen);
    unsigned char *buf = calloc(1, blen);
    long frames = 0; double s = now_s();
    while (now_s() - s < 3.0) {
        ssize_t got = read(fd, buf, blen);
        for (ssize_t off = 0; got > 0 && off + (ssize_t)sizeof(struct bpf_hdr) <= got; ) {
            struct bpf_hdr h; memcpy(&h, buf + off, sizeof(h)); if (!h.bh_hdrlen) break;
            frames++; off += BPF_WORDALIGN(h.bh_hdrlen + h.bh_caplen);
        }
    }
    struct bpf_stat st; memset(&st, 0, sizeof(st)); ioctl(fd, BIOCGSTATS, &st);
    printf("   FRAMES=%ld recv=%u\n", frames, (unsigned)st.bs_recv);
    free(buf); close(fd);
}

int main(int argc, char **argv)
{
    const char *ifn = argc > 1 ? argv[1] : "genet0";
    char m = argc > 2 ? argv[2][0] : 'A';
    setvbuf(stdout, NULL, _IOLBF, 0);
    switch (m) {
    case 'A': puts("[A] libpcap, promisc 0, + pcap_setfilter(\"\")");      pcap_mode(ifn, 0, 1); break;
    case 'B': puts("[B] libpcap, promisc 1, no setfilter");                pcap_mode(ifn, 1, 0); break;
    case 'C': puts("[C] libpcap, promisc 1, + setfilter  (= tcpdump)");    pcap_mode(ifn, 1, 1); break;
    case 'D': puts("[D] raw bpf, BIOCSETF ret#k twice");                    raw_mode(ifn, 2, 0, 0); break;
    case 'E': puts("[E] raw bpf, BIOCSETF 2-insn accept-all once");         raw_mode(ifn, 1, 1, 0); break;
    case 'F': puts("[F] raw bpf, opened O_RDONLY, no filter");              raw_mode(ifn, 0, 0, 1); break;
    case 'G': puts("[G] raw bpf, O_RDONLY + 2-insn filter");                raw_mode(ifn, 1, 1, 1); break;
    }
    return 0;
}
