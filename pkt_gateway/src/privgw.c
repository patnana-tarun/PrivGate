/*
 * privgw.c
 * ----------------------------------------------------------------------------
 * PrivGate streaming gateway: the only PrivGate process that ever holds raw
 * frames. Command line: docs/INTERFACES.md ("privgw command line").
 *
 *   privgw -r tests/sample.pcap -o out --policy strict
 *   privgw -i genet0 -o /data/privgw -s 8M -k 10      (QNX, as root)
 *   privgw --can mcp2515:0 -o /data/privgw_can        (QNX, Pi 4 + CAN HAT)
 *   privgw --can vcan0 -o /tmp/pg_can                 (Linux SocketCAN)
 *   privgw -r tests/datasets/can_bench.pcap -o out    (CAN replay, link 227)
 *
 * main() parses the options, opens the capture, allocates everything once
 * (ring, tap, writer buffer, latency samples), starts the 5 pipeline
 * threads (gw_pipeline.c) and then runs the main loop every 100 ms:
 *   - heartbeat to privgw-sup, ONLY while every stage is making progress
 *   - every 250 ms: --state-dir mirror (Linux) incl. external policy edits
 *   - --duration, end of replay, SIGINT / SIGTERM
 * On stop: capture stops, the ring drains, the current file is closed and
 * renamed, --lat-csv is written, a summary is printed, exit 0.
 * SIGUSR1 (test hook): the L4 thread hangs for 3 s, so the supervisor's
 * hang detection can be shown.
 * ----------------------------------------------------------------------------
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include "gw_internal.h"
#include "gw_api.h"
#include "../../common/pg_ml.h"

static volatile sig_atomic_t stop_signals;

static void on_stop_signal(int signo)
{
    (void)signo;
    stop_signals++;
    if (stop_signals >= 3) {
        _exit(130);                 /* third Ctrl-C: give up draining       */
    }
}

static void on_stall_signal(int signo)
{
    (void)signo;
    atomic_store(&g_gw.stall_l4, 1);
}

static void usage(FILE *out)
{
    fprintf(out,
        "usage: privgw (-i IFNAME | --can SPEC | -r FILE.pcap) [options]\n"
        "  -i IFNAME            live capture (QNX: /dev/bpf, Linux: AF_PACKET)\n"
        "  --can SPEC           live CAN capture, SPEC is one of\n"
        "                         vcan0 | can0        Linux SocketCAN\n"
        "                         /dev/can1/rx0       QNX CAN driver (can-mcp2515 -m raw)\n"
        "                         mcp2515:0 | :1      MCP2515 on SPI0 CE0/CE1 (Pi 4 HAT)\n"
        "                         slcan:/dev/ttyACM0  slcan adapter (QNX: /dev/serusb1)\n"
        "  --can-bitrate N      CAN bit rate (default 500000)\n"
        "  --can-osc HZ         MCP2515 crystal (default 16000000)\n"
        "  --spi-div N          SPI0 clock divider, even 2..65534 (default 64)\n"
        "  --can-active         allow the controller to ACK (default: listen-only)\n"
        "  --can-rules FILE     per-id CAN rules, replace the built-in bench rules\n"
        "  --can-acker N        mcp2515: other HAT channel N ACKs frames (2-node desk bus)\n"
        "  --can-tx FILE        mcp2515 self-test: other channel sends FILE (slcan lines,\n"
        "                       tools/can_sim.py --slcan-file); needs --can-active\n"
        "  --can-tx-rate N      --can-tx frames per second (default 200)\n"
        "  -r FILE.pcap         replay a classic pcap (Ethernet or CAN 227)\n"
        "  --speed max|real     replay pace (default max)\n"
        "  -o DIR               output folder for clean pcaps (default ./privgw_out)\n"
        "  -s SIZE              rotate after SIZE bytes, K/M/G suffix (default 8M)\n"
        "  -k N                 keep the newest N finished files (default 10, 0 = all)\n"
        "  --policy NAME        lenient | standard | strict (default standard)\n"
        "  --prio-cap P         capture thread priority   (default 21)\n"
        "  --prio-pipe P        L2/L3/L4 thread priority  (default 20)\n"
        "  --prio-wr P          writer thread priority    (default 12)\n"
        "  --prio-rm P          resource manager priority (default 15)\n"
        "  --ring N             ring slots, power of two  (default 1024)\n"
        "  --zero-headers       store with L2-L4 headers zeroed (original mode)\n"
        "  --no-csum            do not recompute TCP/UDP checksums after masking\n"
        "  --promisc            put the interface in promiscuous mode\n"
        "  --ignore-ports LIST|none  TCP/UDP ports never stored or tapped, e.g. 22,8088\n"
        "                       (default for -i: 22,8088 = SSH + dashboard; else none)\n"
        "  --dev DIR|none       resource manager mount (QNX default /dev/privgw)\n"
        "  --state-dir DIR|none mirror stats/recent/policy as plain files\n"
        "                       (Linux default /tmp/privgw; QNX default none)\n"
        "  --lat-csv FILE       write per-frame latency samples (ns) on exit\n"
        "  --duration SEC       stop after SEC seconds (0 = run until signal)\n"
        "  --replay-lossy       (testing) replay drops frames when the ring is full,\n"
        "                       like live capture, instead of waiting\n"
        "  -q                   quiet\n"
        "All priorities must be 1..63. SIGUSR1 = test hook: L4 hangs for 3 s.\n");
}

/* "8M" -> 8388608. Returns 0 or -1. */
static int parse_size(const char *text, uint64_t *out)
{
    char *end;
    errno = 0;
    unsigned long long value = strtoull(text, &end, 10);
    if (errno != 0 || end == text) {
        return -1;
    }
    switch (*end) {
    case '\0':                  break;
    case 'k': case 'K': value <<= 10; end++; break;
    case 'm': case 'M': value <<= 20; end++; break;
    case 'g': case 'G': value <<= 30; end++; break;
    default: return -1;
    }
    if (*end == 'B' || *end == 'b') {
        end++;
    }
    if (*end != '\0' || value < 1024u) {
        return -1;
    }
    *out = value;
    return 0;
}

static int parse_int(const char *text, long low, long high, long *out)
{
    char *end;
    errno = 0;
    long value = strtol(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || value < low || value > high) {
        return -1;
    }
    *out = value;
    return 0;
}

/* "22,8088" -> ports; "none" -> 0 ports. Returns the count or -1. */
static int parse_ports(const char *text, uint16_t *ports, int max)
{
    if (strcmp(text, "none") == 0) {
        return 0;
    }
    int count = 0;
    const char *cursor = text;
    while (*cursor != '\0') {
        char *end;
        errno = 0;
        long value = strtol(cursor, &end, 10);
        if (errno != 0 || end == cursor || value < 1 || value > 65535 || count >= max ||
            (*end != ',' && *end != '\0')) {
            return -1;
        }
        ports[count++] = (uint16_t)value;
        cursor = *end == ',' ? end + 1 : end;
        if (*end == ',' && *cursor == '\0') {
            return -1;                                   /* trailing comma   */
        }
    }
    return count > 0 ? count : -1;
}

static const char *base_name(const char *path)
{
    const char *slash = strrchr(path, '/');
    return slash != NULL ? slash + 1 : path;
}

/* Parse argv into g_gw.cfg. Returns 0, 1 (help printed) or -1 (error). */
static int parse_args(int argc, char **argv)
{
    gw_config_t *cfg = &g_gw.cfg;
    memset(cfg, 0, sizeof(*cfg));
    cfg->out_dir      = "./privgw_out";
    cfg->rotate_bytes = 8ull << 20;
    cfg->keep_files   = 10;
    cfg->policy       = PG_POLICY_STANDARD;
    cfg->prio_cap     = 21;
    cfg->prio_pipe    = 20;
    cfg->prio_wr      = 12;
    cfg->prio_rm      = 15;
    cfg->ring_slots   = GW_DEFAULT_RING;
    cfg->can_opts.bitrate     = 500000;
    cfg->can_opts.osc_hz      = 16000000;
    cfg->can_opts.spi_div     = 64;
    cfg->can_opts.listen_only = 1;
    cfg->can_opts.acker_ch    = -1;
    cfg->can_opts.tx_rate     = 200;
    int out_set = 0, dev_set = 0, state_set = 0, ignore_set = 0;
#ifdef __QNX__
    cfg->dev_dir      = "/dev/privgw";
    cfg->state_dir    = NULL;
#else
    cfg->dev_dir      = NULL;
    cfg->state_dir    = "/tmp/privgw";
#endif

    for (int index = 1; index < argc; index++) {
        const char *option = argv[index];
        const char *value  = index + 1 < argc ? argv[index + 1] : NULL;
        long number;
        int takes_value = 1;

        if (strcmp(option, "-h") == 0 || strcmp(option, "--help") == 0) {
            usage(stdout);
            return 1;
        } else if (strcmp(option, "-q") == 0) {
            cfg->quiet = 1; takes_value = 0;
        } else if (strcmp(option, "--zero-headers") == 0) {
            cfg->zero_headers = 1; takes_value = 0;
        } else if (strcmp(option, "--no-csum") == 0) {
            cfg->no_csum = 1; takes_value = 0;
        } else if (strcmp(option, "--promisc") == 0) {
            cfg->promisc = 1; takes_value = 0;
        } else if (strcmp(option, "--replay-lossy") == 0) {
            cfg->replay_lossy = 1; takes_value = 0;
        } else if (strcmp(option, "--can-active") == 0) {
            cfg->can_opts.listen_only = 0; takes_value = 0;
        } else if (value == NULL) {
            fprintf(stderr, "privgw: option %s needs a value (or is unknown)\n", option);
            return -1;
        } else if (strcmp(option, "-i") == 0) {
            cfg->iface = value;
        } else if (strcmp(option, "-r") == 0) {
            cfg->replay_path = value;
        } else if (strcmp(option, "--can") == 0) {
            cfg->can_spec = value;
        } else if (strcmp(option, "--can-rules") == 0) {
            cfg->can_rules = value;
        } else if (strcmp(option, "--can-tx") == 0) {
            cfg->can_opts.tx_file = value;
        } else if (strcmp(option, "--can-acker") == 0) {
            if (parse_int(value, 0, 1, &number) != 0) {
                fprintf(stderr, "privgw: --can-acker must be 0 or 1\n");
                return -1;
            }
            cfg->can_opts.acker_ch = (int)number;
        } else if (strcmp(option, "--can-tx-rate") == 0) {
            if (parse_int(value, 1, 5000, &number) != 0) {
                fprintf(stderr, "privgw: --can-tx-rate must be 1..5000\n");
                return -1;
            }
            cfg->can_opts.tx_rate = (uint32_t)number;
        } else if (strcmp(option, "--can-bitrate") == 0) {
            if (parse_int(value, 10000, 1000000, &number) != 0) {
                fprintf(stderr, "privgw: --can-bitrate must be 10000..1000000\n");
                return -1;
            }
            cfg->can_opts.bitrate = (uint32_t)number;
        } else if (strcmp(option, "--can-osc") == 0) {
            if (parse_int(value, 1000000, 40000000, &number) != 0) {
                fprintf(stderr, "privgw: --can-osc must be 1000000..40000000 Hz\n");
                return -1;
            }
            cfg->can_opts.osc_hz = (uint32_t)number;
        } else if (strcmp(option, "--spi-div") == 0) {
            if (parse_int(value, 2, 65534, &number) != 0 || (number & 1)) {
                fprintf(stderr, "privgw: --spi-div must be even, 2..65534\n");
                return -1;
            }
            cfg->can_opts.spi_div = (uint32_t)number;
        } else if (strcmp(option, "--speed") == 0) {
            if (strcmp(value, "max") == 0) {
                cfg->speed_real = 0;
            } else if (strcmp(value, "real") == 0) {
                cfg->speed_real = 1;
            } else {
                fprintf(stderr, "privgw: --speed must be max or real\n");
                return -1;
            }
        } else if (strcmp(option, "-o") == 0) {
            cfg->out_dir = value;
            out_set = 1;
        } else if (strcmp(option, "-s") == 0) {
            if (parse_size(value, &cfg->rotate_bytes) != 0) {
                fprintf(stderr, "privgw: bad size '%s' (e.g. 512K, 8M, 1G; >= 1K)\n", value);
                return -1;
            }
        } else if (strcmp(option, "-k") == 0) {
            if (parse_int(value, 0, 100000, &number) != 0) {
                fprintf(stderr, "privgw: bad -k '%s'\n", value);
                return -1;
            }
            cfg->keep_files = (unsigned)number;
        } else if (strcmp(option, "--policy") == 0) {
            if (pg_policy_parse(value, &cfg->policy) != 0) {
                fprintf(stderr, "privgw: unknown policy '%s' (lenient|standard|strict)\n", value);
                return -1;
            }
        } else if (strcmp(option, "--prio-cap") == 0 || strcmp(option, "--prio-pipe") == 0 ||
                   strcmp(option, "--prio-wr") == 0 || strcmp(option, "--prio-rm") == 0) {
            if (parse_int(value, 1, 63, &number) != 0) {
                fprintf(stderr, "privgw: %s must be 1..63 (NFR-6), got '%s'\n", option, value);
                return -1;
            }
            if (option[7] == 'c') {
                cfg->prio_cap = (int)number;
            } else if (option[7] == 'p') {
                cfg->prio_pipe = (int)number;
            } else if (option[7] == 'w') {
                cfg->prio_wr = (int)number;
            } else {
                cfg->prio_rm = (int)number;
            }
        } else if (strcmp(option, "--ring") == 0) {
            if (parse_int(value, 2, GW_MAX_RING, &number) != 0 ||
                (number & (number - 1)) != 0) {
                fprintf(stderr, "privgw: --ring must be a power of two, 2..%u\n", GW_MAX_RING);
                return -1;
            }
            cfg->ring_slots = (uint32_t)number;
        } else if (strcmp(option, "--dev") == 0) {
            cfg->dev_dir = strcmp(value, "none") == 0 ? NULL : value;
            dev_set = 1;
        } else if (strcmp(option, "--state-dir") == 0) {
            cfg->state_dir = strcmp(value, "none") == 0 ? NULL : value;
            state_set = 1;
        } else if (strcmp(option, "--ignore-ports") == 0) {
            int count = parse_ports(value, cfg->ignore_ports, GW_MAX_IGNORE_PORTS);
            if (count < 0) {
                fprintf(stderr, "privgw: --ignore-ports takes 'none' or up to %d ports "
                        "1..65535 separated by commas, got '%s'\n", GW_MAX_IGNORE_PORTS, value);
                return -1;
            }
            cfg->ignore_count = count;
            ignore_set = 1;
        } else if (strcmp(option, "--lat-csv") == 0) {
            cfg->lat_csv = value;
        } else if (strcmp(option, "--duration") == 0) {
            char *end;
            cfg->duration_s = strtod(value, &end);
            if (end == value || *end != '\0' || cfg->duration_s < 0) {
                fprintf(stderr, "privgw: bad --duration '%s'\n", value);
                return -1;
            }
        } else {
            fprintf(stderr, "privgw: unknown option '%s'\n", option);
            return -1;
        }
        if (takes_value) {
            index++;
        }
    }
    if ((cfg->iface != NULL) + (cfg->replay_path != NULL) + (cfg->can_spec != NULL) != 1) {
        fprintf(stderr, "privgw: give exactly one of -i IFNAME, --can SPEC or -r FILE.pcap\n");
        return -1;
    }
    if (cfg->can_spec != NULL) {
        /* a CAN gateway normally runs next to the Ethernet one: own names */
        if (!out_set) {
            cfg->out_dir = "./privgw_can_out";
        }
#ifdef __QNX__
        if (!dev_set) {
            cfg->dev_dir = "/dev/privgw_can";
        }
#else
        if (!state_set) {
            cfg->state_dir = "/tmp/privgw_can";
        }
#endif
    }
    if (!ignore_set && cfg->iface != NULL) {
        /* live Ethernet: leave out the gateway's own SSH and dashboard */
        cfg->ignore_ports[0] = 22;
        cfg->ignore_ports[1] = 8088;
        cfg->ignore_count    = 2;
    }
    (void)dev_set;
    (void)state_set;
    return 0;
}

static int install_signals(void)
{
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = on_stop_signal;
    if (sigemptyset(&action.sa_mask) != 0 ||
        sigaction(SIGINT, &action, NULL) != 0 ||
        sigaction(SIGTERM, &action, NULL) != 0) {
        perror("privgw: sigaction");
        return -1;
    }
    action.sa_handler = on_stall_signal;
    if (sigaction(SIGUSR1, &action, NULL) != 0) {
        perror("privgw: sigaction");
        return -1;
    }
    action.sa_handler = SIG_IGN;                 /* heartbeat pipe closed   */
    if (sigaction(SIGPIPE, &action, NULL) != 0) {
        perror("privgw: sigaction");
        return -1;
    }
    return 0;
}

/* Block (how = SIG_BLOCK) or unblock the signals main handles, so that the
 * pipeline threads (which inherit the mask) never run the handlers. */
static void mask_signals(int how)
{
    sigset_t set;
    if (sigemptyset(&set) != 0 || sigaddset(&set, SIGINT) != 0 ||
        sigaddset(&set, SIGTERM) != 0 || sigaddset(&set, SIGUSR1) != 0) {
        return;
    }
    int result = pthread_sigmask(how, &set, NULL);
    if (result != 0) {
        fprintf(stderr, "privgw: pthread_sigmask: %s\n", strerror(result));
    }
}

static void sleep_ms(long ms)
{
    struct timespec pause = { ms / 1000, (ms % 1000) * 1000000L };
    if (nanosleep(&pause, NULL) != 0 && errno != EINTR) {
        perror("privgw: nanosleep");
    }
}

/* --lat-csv: frame_no,lat_ns for every frame (up to GW_LAT_CSV_MAX). */
static void write_latency_csv(const char *path)
{
    FILE *file = fopen(path, "w");
    if (file == NULL) {
        fprintf(stderr, "privgw: cannot write '%s': %s\n", path, strerror(errno));
        return;
    }
    int failed = fprintf(file, "frame_no,lat_ns\n") < 0;
    for (uint64_t index = 0; index < g_gw.lat_count && !failed; index++) {
        failed = fprintf(file, "%llu,%u\n", (unsigned long long)index + 1,
                         g_gw.lat_samples[index]) < 0;
    }
    if (fclose(file) != 0 || failed) {
        fprintf(stderr, "privgw: error writing '%s'\n", path);
    } else if (!g_gw.cfg.quiet) {
        printf("[privgw] wrote %llu latency samples to %s%s\n",
               (unsigned long long)g_gw.lat_count, path,
               g_gw.lat_count >= GW_LAT_CSV_MAX ? " (limit reached)" : "");
    }
}

static void print_summary(void)
{
    const gw_l4_stats_t *l4 = &g_gw.snap;      /* threads joined: no race    */
    uint64_t masked = 0;
    for (int type = 0; type < PG_MASK_COUNT; type++) {
        masked += l4->counts.masked[type];
    }
    printf("[privgw] summary: %llu frames in (%llu bytes), %llu written, "
           "drops ring %llu kernel %llu\n",
           (unsigned long long)atomic_load(&g_gw.pkts),
           (unsigned long long)atomic_load(&g_gw.bytes),
           (unsigned long long)atomic_load(&g_gw.frames_written),
           (unsigned long long)atomic_load(&g_gw.drops_ring),
           (unsigned long long)atomic_load(&g_gw.drops_kernel));
    printf("[privgw] rejects l2 %llu l3 %llu l4 %llu trunc %llu decode %llu; "
           "wiped %llu; masked %llu (ai %llu, flagged %llu, ml scored %llu)\n",
           (unsigned long long)atomic_load(&g_gw.rejects_l2),
           (unsigned long long)atomic_load(&g_gw.rejects_l3),
           (unsigned long long)l4->rejects_l4,
           (unsigned long long)l4->rejects_trunc,
           (unsigned long long)(l4->counts.decode_errors + l4->decode_extra),
           (unsigned long long)atomic_load(&g_gw.wiped),
           (unsigned long long)masked,
           (unsigned long long)l4->counts.masked[PG_MASK_AI],
           (unsigned long long)l4->counts.ai_flagged,
           (unsigned long long)l4->counts.ml_scored);
    if (gw_is_can()) {
        const pg_can_counts_t *can = &l4->can;
        printf("[privgw] CAN: %llu records (%llu ids, %llu 29-bit, %llu FD), "
               "ISO-TP msgs %llu errors %llu, J1939 TP %llu, masked bytes %llu, "
               "unknown wiped %llu, malformed %llu, vin %llu gps %llu id %llu token %llu\n",
               (unsigned long long)can->frames, (unsigned long long)can->ids_seen,
               (unsigned long long)can->ext_ids, (unsigned long long)can->fd_frames,
               (unsigned long long)can->isotp_msgs, (unsigned long long)can->isotp_errors,
               (unsigned long long)can->j1939_tp_msgs, (unsigned long long)can->masked_bytes,
               (unsigned long long)can->unknown_wiped,
               (unsigned long long)(can->malformed + atomic_load(&g_gw.rejects_l2)),
               (unsigned long long)l4->counts.masked[PG_MASK_VIN],
               (unsigned long long)l4->counts.masked[PG_MASK_GPS],
               (unsigned long long)l4->counts.masked[PG_MASK_ID],
               (unsigned long long)l4->counts.masked[PG_MASK_TOKEN]);
    }
    printf("[privgw] latency capture->L4 us: p50 %.1f p99 %.1f max %.1f (n=%llu); "
           "ML ns p50 %llu p99 %llu; write errors %llu\n",
           (double)pg_lat_percentile(&l4->lat, 50.0) / 1000.0,
           (double)pg_lat_percentile(&l4->lat, 99.0) / 1000.0,
           (double)l4->lat.max_ns / 1000.0, (unsigned long long)l4->lat.count,
           (unsigned long long)pg_lat_percentile(&l4->ml, 50.0),
           (unsigned long long)pg_lat_percentile(&l4->ml, 99.0),
           (unsigned long long)atomic_load(&g_gw.write_errors));
}

int main(int argc, char **argv)
{
    int parsed = parse_args(argc, argv);
    if (parsed != 0) {
        if (parsed < 0) {
            usage(stderr);
        }
        return parsed > 0 ? 0 : 2;
    }
    gw_config_t *cfg = &g_gw.cfg;
    setvbuf(stdout, NULL, _IOLBF, 0);

    for (int id = 0; id < PG_POLICY_COUNT; id++) {
        pg_policy_get((pg_policy_id_t)id, &g_gw.policies[id]);
    }
    atomic_store(&g_gw.policy_id, (int)cfg->policy);
    g_gw.start_ns   = pg_now_ns();
    g_gw.start_wall = time(NULL);

    if (install_signals() != 0) {
        return 1;
    }
    if (cfg->replay_path != NULL) {
        g_gw.mode = "replay";
        snprintf(g_gw.source, sizeof(g_gw.source), "%s", base_name(cfg->replay_path));
        if (capture_open_replay(&g_gw.cap, cfg->replay_path, cfg->speed_real) != 0) {
            return 1;
        }
    } else if (cfg->can_spec != NULL) {
        g_gw.mode = "live";
        snprintf(g_gw.source, sizeof(g_gw.source), "%s", cfg->can_spec);
        if (capture_open_can(&g_gw.cap, cfg->can_spec, &cfg->can_opts) != 0) {
            return 1;
        }
    } else {
        g_gw.mode = "live";
        snprintf(g_gw.source, sizeof(g_gw.source), "%s", cfg->iface);
        if (capture_open_live(&g_gw.cap, cfg->iface, cfg->promisc) != 0) {
            return 1;
        }
    }
    g_gw.linktype = g_gw.cap.linktype != 0 ? g_gw.cap.linktype : PG_LINKTYPE_ETHERNET;
    if (gw_is_can() && cfg->zero_headers) {
        fprintf(stderr, "privgw: --zero-headers is for Ethernet; a CAN record "
                "without its id is useless (the id is not personal data)\n");
        g_gw.cap.close(&g_gw.cap);
        return 2;
    }
    if (gw_state_init() != 0 || gw_pipeline_alloc() != 0) {
        g_gw.cap.close(&g_gw.cap);
        gw_pipeline_free();
        gw_state_free();
        return 1;
    }
    if (pg_hb_init() != 0) {
        fprintf(stderr, "[privgw] warning: heartbeat to the supervisor not available\n");
    }
    /* before the first frame: a restart must not mask with --policy if the
     * operator had chosen another one (saved by gw_set_policy_by_name) */
    gw_policy_restore();
    int resmgr_started = 0;
    if (cfg->dev_dir != NULL) {
        if (pg_resmgr_start(cfg->dev_dir, cfg->prio_rm) != 0) {
            fprintf(stderr, "[privgw] warning: resource manager %s not started; "
                    "continuing without it\n", cfg->dev_dir);
        } else {
            resmgr_started = 1;
        }
    }

    mask_signals(SIG_BLOCK);                      /* threads inherit this    */
    int started = gw_pipeline_start();
    mask_signals(SIG_UNBLOCK);
    if (started != 0) {
        atomic_store(&g_gw.stop_capture, 1);
        gw_pipeline_join();
        return 1;
    }
    gw_set_self_priority(cfg->prio_pipe);         /* heartbeat keeps pace    */
    gw_policy_save();                             /* out_dir exists now      */

    if (!cfg->quiet) {
        printf("[privgw] %s %s -> %s  policy %s  ring %u  rotate %llu B keep %u  "
               "prio cap/pipe/wr/rm %d/%d/%d/%d%s%s\n",
               g_gw.mode, g_gw.source, cfg->out_dir,
               pg_policy_name((pg_policy_id_t)atomic_load(&g_gw.policy_id)), cfg->ring_slots,
               (unsigned long long)cfg->rotate_bytes, cfg->keep_files,
               cfg->prio_cap, cfg->prio_pipe, cfg->prio_wr, cfg->prio_rm,
               cfg->zero_headers ? "  zero-headers" : "",
               cfg->state_dir != NULL ? "  (state mirror on)" : "");
        if (cfg->ignore_count > 0) {
            printf("[privgw] not stored (--ignore-ports):");
            for (int index = 0; index < cfg->ignore_count; index++) {
                printf("%s%u", index == 0 ? " " : ",", (unsigned)cfg->ignore_ports[index]);
            }
            printf("\n");
        }
        if (gw_is_can()) {
            printf("[privgw] link: CAN (LINKTYPE_CAN_SOCKETCAN 227), %d per-id rule(s)%s\n",
                   pg_can_rule_count(g_gw.can_state),
                   cfg->can_spec == NULL ? "" :
                   cfg->can_opts.listen_only ? ", listen-only" : ", ACTIVE (acks frames)");
        } else {
            printf("[privgw] model: %s\n", pg_ml_model_name());
        }
    }

    /* ---------------------------------------------------- main loop -- */
    uint64_t last_alive[GW_STAGES], last_change[GW_STAGES];
    uint64_t now = pg_now_ns(), next_mirror = 0;
    uint32_t beat = 0;
    int beating = 1;
    for (int k = 0; k < GW_STAGES; k++) {
        last_alive[k]  = atomic_load(&g_gw.stage[k].alive);
        last_change[k] = now;
    }
    while (stop_signals == 0) {
        sleep_ms(GW_WAIT_MS);
        now = pg_now_ns();
        if (gw_pipeline_finished()) {
            break;                                /* replay done            */
        }
        if (cfg->duration_s > 0 &&
            (double)(now - g_gw.start_ns) / 1e9 >= cfg->duration_s) {
            break;
        }
        int stuck = -1;
        for (int k = 0; k < GW_STAGES; k++) {
            uint64_t alive = atomic_load(&g_gw.stage[k].alive);
            if (alive != last_alive[k] || atomic_load(&g_gw.stage[k].exited)) {
                last_alive[k]  = alive;
                last_change[k] = now;
            } else if (now - last_change[k] > (uint64_t)GW_STALL_MS * 1000000ull) {
                stuck = k;
            }
        }
        if (stuck < 0) {
            pg_hb_beat(++beat);
            if (!beating) {
                fprintf(stderr, "[privgw] pipeline moving again: heartbeat resumed\n");
            }
            beating = 1;
        } else if (beating) {
            fprintf(stderr, "[privgw] stage %s is stuck: heartbeat paused\n",
                    g_gw.stage[stuck].name);
            beating = 0;
        }
        if (cfg->state_dir != NULL && now >= next_mirror) {
            gw_mirror_tick(cfg->state_dir);
            next_mirror = now + 250000000ull;
        }
    }

    /* ------------------------------------------------------ shutdown -- */
    if (!cfg->quiet && !gw_pipeline_finished()) {
        printf("[privgw] stopping: draining the ring\n");
    }
    atomic_store(&g_gw.stop_capture, 1);
    gw_pipeline_join();
    if (resmgr_started) {
        pg_resmgr_stop();
    }
    if (cfg->state_dir != NULL) {
        gw_mirror_tick(cfg->state_dir);           /* final numbers          */
    }
    if (cfg->lat_csv != NULL) {
        write_latency_csv(cfg->lat_csv);
    }
    if (!cfg->quiet) {
        print_summary();
    }
    pg_hb_close();
    g_gw.cap.close(&g_gw.cap);
    gw_pipeline_free();
    gw_state_free();
    return atomic_load(&g_gw.capture_error) ? 1 : 0;
}
