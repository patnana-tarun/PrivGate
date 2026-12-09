/*
 * capture_mcp2515.c
 * ----------------------------------------------------------------------------
 * PrivGate's own MCP2515 CAN driver for the Raspberry Pi 4 (BCM2711), e.g.
 * the Waveshare 2-CH CAN HAT (two MCP2515, 16 MHz crystal, SPI0 CE0 / CE1).
 *
 *   privgw --can mcp2515:0                    capture on CAN_0, listen-only
 *   privgw --can mcp2515:0 --can-acker 1      ... and CAN_1 ACKs frames
 *   privgw --can mcp2515:0 --can-active --can-tx bench.slcan
 *                                             Pi-only self-test: CAN_1 sends
 *                                             the bench file, CAN_0 captures
 *
 * Why a driver of our own: a privacy tap must be PASSIVE. The QNX sample
 * driver (can-mcp2515) runs the controller in normal mode, so it ACKs every
 * frame and can send error frames onto the bench bus. Here the capturing
 * MCP2515 is put in LISTEN-ONLY mode (CANCTRL.REQOP = 011): it receives
 * every valid frame, never drives the bus, never ACKs. --can-active selects
 * normal mode instead.
 *
 * A listen-only node does not ACK, so a frame only completes when some
 * other node ACKs it. On a vehicle / test-bench bus the ECUs do that. On a
 * two-node desk setup (laptop USB-CAN adapter -> HAT) --can-acker N puts the
 * other HAT channel in normal mode as a silent ACK-giver: it is configured
 * once and then never touched (it ACKs in hardware even with full buffers).
 *
 * --can-tx FILE (bench self-test without a laptop adapter): the other
 * channel transmits the frames of FILE (slcan lines, made by
 * tools/can_sim.py --slcan-file) in a loop at --can-tx-rate frames/s,
 * interleaved with the receive polling in this one thread, so the two chips
 * never fight over SPI0. A sender's frames need an ACK, so the capturing
 * channel must be --can-active in this mode (privgw refuses otherwise).
 *
 * Hardware access, no driver needed (root):
 *   SPI0 registers at 0xFE204000, GPIO at 0xFE200000 (BCM2711 "low
 *   peripheral" addresses, the same ones the QNX Pi 4 SPI config uses);
 *   QNX: mmap_device_memory(), Linux on the Pi: /dev/mem.
 *   GPIO 7..11 are set to ALT0 (SPI0 CE1, CE0, MISO, MOSI, SCLK).
 *   SPI is driven in polled mode (BCM2835 ARM Peripherals, section 10.6.1):
 *   CS.TA = 1, push / pull the FIFOs, wait for CS.DONE, CS.TA = 0.
 *   SCLK = core clock (500 MHz on a Pi 4) / --spi-div (default 64 = 7.8 MHz;
 *   the MCP2515 allows 10 MHz).
 * Do not run io-spi clients or the can-mcp2515 driver on SPI0 at the same
 * time: they would program the same registers.
 *
 * Receive path: READ STATUS (RX0IF / RX1IF), then READ RX BUFFER, which
 * clears the flag when CS rises. RXB0 rolls over into RXB1 (BUKT), so the
 * chip buffers two frames. At 500 kbit/s a full bus brings a frame about
 * every 130 us, so the loop polls without sleeping while frames arrive and
 * only naps (200 us) after 2 ms of silence. Overflows (EFLG.RXnOVR) are
 * counted as kernel drops, never hidden. The INT pin is not used.
 * Timestamps are taken by the host on receipt (the MCP2515 has no clock).
 * ----------------------------------------------------------------------------
 */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include "capture.h"
#include "mcp2515.h"
#include "../../common/pg_can.h"
#include "../../common/pg_lat.h"
#ifdef __QNX__
#include <sys/neutrino.h>
#include <sys/syspage.h>
#endif

#define BCM2711_GPIO_BASE   0xFE200000u
#define BCM2711_SPI0_BASE   0xFE204000u
#define MAP_LEN             4096u

/* SPI0 registers (word offsets) and CS bits */
#define SPI_CS              0u
#define SPI_FIFO            1u
#define SPI_CLK             2u
#define SPI_CS_CLEAR        0x00000030u   /* clear TX and RX FIFOs           */
#define SPI_CS_TA           0x00000080u   /* transfer active                 */
#define SPI_CS_DONE         0x00010000u
#define SPI_CS_RXD          0x00020000u   /* RX FIFO has data                */
#define SPI_CS_TXD          0x00040000u   /* TX FIFO has space               */
#define SPI_SPIN_MAX        2000000u      /* polls before a transfer fails   */

#define POLL_BUSY_NS        2000000ull    /* spin this long after a frame    */
#define POLL_NAP_NS         200000L
#define POLL_WINDOW_NS      100000000ull  /* next() returns within 100 ms    */
#define EFLG_EVERY          64u           /* check overflow every N idle polls */
#define TX_MAX_FRAMES       4096u

typedef struct {
    uint32_t id;
    uint8_t  ext, rtr, len;
    uint8_t  data[8];
} tx_frame_t;

typedef struct {
    volatile uint32_t *spi;
    volatile uint32_t *gpio;
    int                ch;                /* capturing chip: 0 = CE0, 1 = CE1 */
    int                other;             /* acker / sender chip, -1 = none   */
    uint32_t           clk_div;
    uint64_t           drops;
    uint64_t           last_frame_ns;
    unsigned           idle_polls;
    int                spi_failed;
    /* --can-tx */
    tx_frame_t        *tx;
    uint32_t           tx_count, tx_next;
    uint64_t           tx_period_ns, tx_due_ns, tx_sent;
#ifndef __QNX__
    int                memfd;
#endif
} mcp_t;

/* ------------------------------------------------------- board check -- */
/* The register addresses are the Pi 4's (BCM2711). On any other board,
 * a Pi 5 (BCM2712 + RP1) in particular, the same physical addresses are
 * other devices, so refuse to touch them. PRIVGW_MCP2515_ANY_BOARD=1
 * overrides the check (e.g. a Compute Module 4 whose name is unknown).
 * Returns 1 for a Pi 4, 0 otherwise; prints what it found. */
static int board_is_pi4(void)
{
    const char *force = getenv("PRIVGW_MCP2515_ANY_BOARD");
    if (force != NULL && strcmp(force, "1") == 0) {
        fprintf(stderr, "[mcp2515] board check skipped (PRIVGW_MCP2515_ANY_BOARD=1)\n");
        return 1;
    }
#ifdef __QNX__
    /* cpuinfo: the CPU name lives in the syspage strings section; on ARM
     * the cpu field holds MIDR (part number bits 15..4: 0xD08 Cortex-A72,
     * the Pi 4's core; the Pi 5 has 0xD0B Cortex-A76). */
    const struct cpuinfo_entry *ci = SYSPAGE_ENTRY(cpuinfo);
    const char *name = SYSPAGE_ENTRY(strings)->data + ci->name;
    unsigned part = (unsigned)((ci->cpu >> 4) & 0xFFFu);
    if (strstr(name, "A72") != NULL || part == 0xD08u) {
        return 1;
    }
    fprintf(stderr, "[mcp2515] CPU '%s' (part 0x%03X) is not the Pi 4's Cortex-A72: the\n"
            "          BCM2711 SPI0 / GPIO addresses would hit other devices here.\n", name, part);
#else
    char model[128] = "";
    FILE *file = fopen("/proc/device-tree/model", "r");
    if (file != NULL) {
        size_t n = fread(model, 1, sizeof(model) - 1, file);
        model[n] = '\0';
        fclose(file);
    }
    if (strstr(model, "Raspberry Pi 4") != NULL || strstr(model, "Raspberry Pi 400") != NULL ||
        strstr(model, "Compute Module 4") != NULL) {
        return 1;
    }
    fprintf(stderr, "[mcp2515] board '%s' is not a Raspberry Pi 4: the BCM2711 SPI0 / GPIO\n"
            "          addresses would hit other devices here.\n", model[0] ? model : "unknown");
#endif
    fprintf(stderr, "          Use a Pi 4, or a CAN adapter: --can slcan:TTY / can0.\n"
            "          (PRIVGW_MCP2515_ANY_BOARD=1 skips this check.)\n");
    return 0;
}

/* ------------------------------------------------------ memory mapping -- */
static volatile uint32_t *map_phys(mcp_t *mcp, uint32_t phys)
{
#ifdef __QNX__
    (void)mcp;
    void *ptr = mmap_device_memory(NULL, MAP_LEN, PROT_READ | PROT_WRITE | PROT_NOCACHE,
                                   0, phys);
    if (ptr == MAP_FAILED) {
        fprintf(stderr, "[mcp2515] mmap_device_memory(0x%08X): %s (run as root)\n",
                phys, strerror(errno));
        return NULL;
    }
    return (volatile uint32_t *)ptr;
#else
    if (mcp->memfd < 0) {
        mcp->memfd = open("/dev/mem", O_RDWR | O_SYNC);
        if (mcp->memfd < 0) {
            fprintf(stderr, "[mcp2515] open /dev/mem: %s (needs root on a Raspberry Pi)\n",
                    strerror(errno));
            return NULL;
        }
    }
    void *ptr = mmap(NULL, MAP_LEN, PROT_READ | PROT_WRITE, MAP_SHARED, mcp->memfd, phys);
    if (ptr == MAP_FAILED) {
        fprintf(stderr, "[mcp2515] mmap /dev/mem at 0x%08X: %s\n", phys, strerror(errno));
        return NULL;
    }
    return (volatile uint32_t *)ptr;
#endif
}

static void unmap(volatile uint32_t *ptr)
{
    if (ptr == NULL) {
        return;
    }
#ifdef __QNX__
    if (munmap_device_memory((void *)ptr, MAP_LEN) != 0) {
        fprintf(stderr, "[mcp2515] munmap_device_memory: %s\n", strerror(errno));
    }
#else
    if (munmap((void *)ptr, MAP_LEN) != 0) {
        fprintf(stderr, "[mcp2515] munmap: %s\n", strerror(errno));
    }
#endif
}

static void sleep_ns(long ns)
{
    struct timespec pause = { ns / 1000000000L, ns % 1000000000L };
    while (nanosleep(&pause, &pause) != 0 && errno == EINTR) {
    }
}

/* GPIO 7..11 -> ALT0 (function code 4): SPI0 CE1 CE0 MISO MOSI SCLK. */
static void gpio_spi0_alt0(volatile uint32_t *gpio)
{
    static const unsigned pins[] = { 7, 8, 9, 10, 11 };
    for (unsigned k = 0; k < sizeof(pins) / sizeof(pins[0]); k++) {
        unsigned pin = pins[k], reg = pin / 10u, shift = (pin % 10u) * 3u;
        uint32_t value = gpio[reg];
        value &= ~(7u << shift);
        value |= 4u << shift;
        gpio[reg] = value;
    }
}

/* ----------------------------------------------------------------- SPI -- */
/* Full-duplex transfer of n bytes to chip ce (tx may equal rx). 0 or -1. */
static int spi_xfer(mcp_t *mcp, int ce, const uint8_t *tx, uint8_t *rx, unsigned n)
{
    volatile uint32_t *spi = mcp->spi;
    unsigned sent = 0, got = 0;
    uint32_t spins = 0;

    spi[SPI_CLK] = mcp->clk_div;
    spi[SPI_CS]  = (uint32_t)ce | SPI_CS_CLEAR | SPI_CS_TA;        /* mode 0 */
    while (got < n) {
        uint32_t cs = spi[SPI_CS];
        if (sent < n && (cs & SPI_CS_TXD)) {
            spi[SPI_FIFO] = tx[sent++];
            continue;
        }
        if (cs & SPI_CS_RXD) {
            uint32_t byte = spi[SPI_FIFO];
            if (rx != NULL) {
                rx[got] = (uint8_t)byte;
            }
            got++;
            continue;
        }
        if (++spins > SPI_SPIN_MAX) {
            spi[SPI_CS] = SPI_CS_CLEAR;
            if (!mcp->spi_failed) {
                fprintf(stderr, "[mcp2515] SPI0 transfer timed out (CS=0x%08X)\n", cs);
            }
            mcp->spi_failed = 1;
            return -1;
        }
    }
    spins = 0;
    while (!(spi[SPI_CS] & SPI_CS_DONE) && ++spins < SPI_SPIN_MAX) {
    }
    spi[SPI_CS] = SPI_CS_CLEAR;                     /* TA = 0: CS goes high  */
    return 0;
}

static int mcp_write(mcp_t *mcp, int ce, uint8_t reg, uint8_t value)
{
    uint8_t buf[3] = { MCP_WRITE, reg, value };
    return spi_xfer(mcp, ce, buf, buf, 3);
}

static int mcp_read(mcp_t *mcp, int ce, uint8_t reg, uint8_t *value)
{
    uint8_t buf[3] = { MCP_READ, reg, 0 };
    if (spi_xfer(mcp, ce, buf, buf, 3) != 0) {
        return -1;
    }
    *value = buf[2];
    return 0;
}

static int mcp_modify(mcp_t *mcp, int ce, uint8_t reg, uint8_t mask, uint8_t value)
{
    uint8_t buf[4] = { MCP_BIT_MODIFY, reg, mask, value };
    return spi_xfer(mcp, ce, buf, buf, 4);
}

/* Request an operation mode and wait (<= 50 ms) until CANSTAT shows it. */
static int mcp_set_mode(mcp_t *mcp, int ce, uint8_t mode)
{
    if (mcp_modify(mcp, ce, MCP_CANCTRL, MCP_MODE_MASK, mode) != 0) {
        return -1;
    }
    for (int tries = 0; tries < 50; tries++) {
        uint8_t stat;
        if (mcp_read(mcp, ce, MCP_CANSTAT, &stat) != 0) {
            return -1;
        }
        if ((stat & MCP_MODE_MASK) == mode) {
            return 0;
        }
        sleep_ns(1000000L);
    }
    return -1;
}

/* Reset chip ce, check it answers, program bit timing + receive-any, enter
 * mode. Returns 0 or -1 (message printed). */
static int mcp_init_chip(mcp_t *mcp, int ce, const uint8_t cnf[3], uint8_t mode)
{
    uint8_t reset = MCP_RESET, stat = 0, check = 0;
    if (spi_xfer(mcp, ce, &reset, NULL, 1) != 0) {
        return -1;
    }
    sleep_ns(10000000L);                            /* oscillator start-up    */
    if (mcp_read(mcp, ce, MCP_CANSTAT, &stat) != 0 || (stat & MCP_MODE_MASK) != MCP_MODE_CONFIG) {
        fprintf(stderr, "[mcp2515] no MCP2515 answers on SPI0 CE%d (CANSTAT 0x%02X, "
                "expected 0x80 after reset). Is the HAT fitted, and is SPI0 free "
                "(no can-mcp2515 driver running on it)?\n", ce, stat);
        return -1;
    }
    if (mcp_write(mcp, ce, MCP_CNF1, cnf[0]) != 0 || mcp_write(mcp, ce, MCP_CNF2, cnf[1]) != 0 ||
        mcp_write(mcp, ce, MCP_CNF3, cnf[2]) != 0 ||
        mcp_write(mcp, ce, MCP_RXB0CTRL, MCP_RXB_ANY | MCP_RXB0_BUKT) != 0 ||
        mcp_write(mcp, ce, MCP_RXB1CTRL, MCP_RXB_ANY) != 0 ||
        mcp_write(mcp, ce, MCP_CANINTE, MCP_INTF_RX0IF | MCP_INTF_RX1IF) != 0 ||
        mcp_write(mcp, ce, MCP_CANINTF, 0) != 0 || mcp_write(mcp, ce, MCP_EFLG, 0) != 0 ||
        mcp_read(mcp, ce, MCP_CNF1, &check) != 0 || check != cnf[0]) {
        fprintf(stderr, "[mcp2515] CE%d: configuration did not stick (CNF1 0x%02X != 0x%02X)\n",
                ce, check, cnf[0]);
        return -1;
    }
    if (mcp_set_mode(mcp, ce, mode) != 0) {
        fprintf(stderr, "[mcp2515] CE%d: could not enter mode 0x%02X\n", ce, mode);
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------ --can-tx -- */
static int load_tx_file(mcp_t *mcp, const char *path)
{
    FILE *file = fopen(path, "r");
    if (file == NULL) {
        fprintf(stderr, "[mcp2515] cannot open --can-tx '%s': %s\n", path, strerror(errno));
        return -1;
    }
    mcp->tx = calloc(TX_MAX_FRAMES, sizeof(tx_frame_t));
    if (mcp->tx == NULL) {
        fprintf(stderr, "[mcp2515] out of memory\n");
        fclose(file);
        return -1;
    }
    char line[256];
    unsigned lineno = 0, skipped = 0;
    while (fgets(line, sizeof(line), file) != NULL && mcp->tx_count < TX_MAX_FRAMES) {
        lineno++;
        size_t n = strcspn(line, "\r\n");
        if (n == 0 || line[0] == '#') {
            continue;
        }
        tx_frame_t *f = &mcp->tx[mcp->tx_count];
        uint32_t id;
        int ext, rtr, fd;
        uint8_t data[64], len;
        if (slcan_parse_line(line, n, &id, &ext, &rtr, &fd, data, &len) != 0 || fd) {
            skipped++;                     /* MCP2515: classic CAN only       */
            continue;
        }
        f->id = id;
        f->ext = (uint8_t)ext;
        f->rtr = (uint8_t)rtr;
        f->len = len;
        memcpy(f->data, data, len);
        mcp->tx_count++;
    }
    if (fclose(file) != 0) {
        fprintf(stderr, "[mcp2515] fclose: %s\n", strerror(errno));
    }
    if (mcp->tx_count == 0) {
        fprintf(stderr, "[mcp2515] --can-tx '%s': no classic CAN frames in %u lines\n",
                path, lineno);
        return -1;
    }
    printf("[mcp2515] --can-tx: %u frames from %s (%u CAN FD / bad lines skipped)\n",
           mcp->tx_count, path, skipped);
    return 0;
}

/* Send the next bench frame from the other chip when it is due and TXB0 is
 * free. Called between receive polls (same thread: no SPI0 contention). */
static void tx_service(mcp_t *mcp, uint64_t now)
{
    if (mcp->tx == NULL || now < mcp->tx_due_ns) {
        return;
    }
    uint8_t ctrl;
    if (mcp_read(mcp, mcp->other, 0x30u /* TXB0CTRL */, &ctrl) != 0 || (ctrl & 0x08u)) {
        return;                                     /* TXREQ: still sending  */
    }
    const tx_frame_t *f = &mcp->tx[mcp->tx_next];
    uint8_t buf[14];
    buf[0] = 0x40u;                                 /* LOAD TX BUFFER TXB0SIDH */
    if (f->ext) {
        buf[1] = (uint8_t)(f->id >> 21);
        buf[2] = (uint8_t)(((f->id >> 13) & 0xE0u) | MCP_SIDL_IDE | ((f->id >> 16) & 0x03u));
        buf[3] = (uint8_t)(f->id >> 8);
        buf[4] = (uint8_t)f->id;
    } else {
        buf[1] = (uint8_t)(f->id >> 3);
        buf[2] = (uint8_t)((f->id & 0x07u) << 5);
        buf[3] = 0;
        buf[4] = 0;
    }
    buf[5] = (uint8_t)(f->len | (f->rtr ? MCP_DLC_RTR : 0u));
    memcpy(buf + 6, f->data, 8);
    uint8_t rts = 0x81u;                            /* RTS TXB0               */
    if (spi_xfer(mcp, mcp->other, buf, NULL, sizeof(buf)) != 0 ||
        spi_xfer(mcp, mcp->other, &rts, NULL, 1) != 0) {
        return;
    }
    mcp->tx_sent++;
    mcp->tx_next = (mcp->tx_next + 1u) % mcp->tx_count;
    mcp->tx_due_ns = now + mcp->tx_period_ns;
}

/* --------------------------------------------------------- capture_t -- */
static uint64_t mcp_drops(capture_t *cap)
{
    return ((mcp_t *)cap->impl)->drops;
}

/* Overflow flags -> drops; clear them. */
static void check_overflow(mcp_t *mcp)
{
    uint8_t eflg;
    if (mcp_read(mcp, mcp->ch, MCP_EFLG, &eflg) != 0) {
        return;
    }
    uint8_t ovr = eflg & (MCP_EFLG_RX0OVR | MCP_EFLG_RX1OVR);
    if (ovr) {
        mcp->drops += ((ovr & MCP_EFLG_RX0OVR) ? 1u : 0u) + ((ovr & MCP_EFLG_RX1OVR) ? 1u : 0u);
        if (mcp_modify(mcp, mcp->ch, MCP_EFLG, ovr, 0) != 0 ||
            mcp_modify(mcp, mcp->ch, MCP_CANINTF, MCP_INTF_MERRF | MCP_INTF_ERRIF, 0) != 0) {
            /* reported by spi_xfer */
        }
    }
}

static int mcp_next(capture_t *cap, uint8_t *buf, uint32_t size, cap_frame_t *frame)
{
    mcp_t *mcp = cap->impl;
    uint64_t start = pg_now_ns();
    for (;;) {
        uint8_t st[2] = { MCP_READ_STATUS, 0 };
        if (spi_xfer(mcp, mcp->ch, st, st, 2) != 0) {
            return CAP_ERROR;
        }
        uint8_t instr = (st[1] & MCP_STAT_RX0IF) ? MCP_READ_RXB0 :
                        (st[1] & MCP_STAT_RX1IF) ? MCP_READ_RXB1 : 0;
        if (instr != 0) {
            uint8_t rx[14];
            memset(rx, 0, sizeof(rx));
            rx[0] = instr;
            if (spi_xfer(mcp, mcp->ch, rx, rx, sizeof(rx)) != 0) {   /* clears RXnIF */
                return CAP_ERROR;
            }
            uint32_t id;
            int ext, rtr;
            uint8_t len;
            mcp2515_decode_rx(rx + 1, &id, &ext, &rtr, &len);
            mcp->last_frame_ns = pg_now_ns();
            int made = can_make_record(buf, size, id, ext, rtr, rx + 6, len, 0, frame);
            memset(rx, 0, sizeof(rx));
            return made == 0 ? CAP_FRAME : CAP_TIMEOUT;
        }
        uint64_t now = pg_now_ns();
        tx_service(mcp, now);
        if (++mcp->idle_polls % EFLG_EVERY == 0) {
            check_overflow(mcp);
        }
        if (now - start >= POLL_WINDOW_NS) {
            return CAP_TIMEOUT;
        }
        if (mcp->tx == NULL && now - mcp->last_frame_ns > POLL_BUSY_NS) {
            sleep_ns(POLL_NAP_NS);                  /* bus quiet: nap         */
        }
    }
}

static void mcp_close(capture_t *cap)
{
    mcp_t *mcp = cap->impl;
    if (mcp == NULL) {
        return;
    }
    if (mcp->spi != NULL && !mcp->spi_failed) {
        /* configuration mode: both chips stop taking part in the bus */
        if (mcp_set_mode(mcp, mcp->ch, MCP_MODE_CONFIG) != 0 ||
            (mcp->other >= 0 && mcp_set_mode(mcp, mcp->other, MCP_MODE_CONFIG) != 0)) {
            fprintf(stderr, "[mcp2515] could not return to configuration mode\n");
        }
        if (mcp->tx != NULL) {
            printf("[mcp2515] --can-tx: %llu frames sent from CE%d\n",
                   (unsigned long long)mcp->tx_sent, mcp->other);
        }
    }
    unmap(mcp->spi);
    unmap(mcp->gpio);
#ifndef __QNX__
    if (mcp->memfd >= 0 && close(mcp->memfd) != 0) {
        fprintf(stderr, "[mcp2515] close /dev/mem: %s\n", strerror(errno));
    }
#endif
    free(mcp->tx);
    free(mcp);
    cap->impl = NULL;
}

int capture_open_mcp2515(capture_t *cap, int channel, const can_opts_t *opts)
{
    memset(cap, 0, sizeof(*cap));
    if (channel < 0 || channel > 1) {
        fprintf(stderr, "[mcp2515] channel must be 0 (CE0) or 1 (CE1)\n");
        return -1;
    }
    int other = opts->tx_file != NULL ? 1 - channel : opts->acker_ch;
    if (other == channel || other > 1) {
        fprintf(stderr, "[mcp2515] --can-acker must be the other channel (%d)\n", 1 - channel);
        return -1;
    }
    if (opts->tx_file != NULL && opts->listen_only) {
        fprintf(stderr, "[mcp2515] --can-tx needs --can-active: a listen-only node never "
                "ACKs, so the self-test frames from CE%d would never complete\n", 1 - channel);
        return -1;
    }
    if (!board_is_pi4()) {
        return -1;
    }
    uint8_t cnf[3];
    unsigned sample = 0;
    if (mcp2515_bit_timing(opts->osc_hz, opts->bitrate, cnf, &sample) != 0) {
        fprintf(stderr, "[mcp2515] %u bit/s cannot be made from a %u Hz crystal\n",
                opts->bitrate, opts->osc_hz);
        return -1;
    }
    mcp_t *mcp = calloc(1, sizeof(*mcp));
    if (mcp == NULL) {
        fprintf(stderr, "[mcp2515] out of memory\n");
        return -1;
    }
    mcp->ch      = channel;
    mcp->other   = other;
    mcp->clk_div = opts->spi_div ? opts->spi_div : 64u;
#ifndef __QNX__
    mcp->memfd = -1;
#else
    if (ThreadCtl(_NTO_TCTL_IO, 0) == -1) {
        fprintf(stderr, "[mcp2515] ThreadCtl(_NTO_TCTL_IO): %s (run as root)\n",
                strerror(errno));
    }
#endif
    cap->impl  = mcp;
    cap->close = mcp_close;
    if (opts->tx_file != NULL && load_tx_file(mcp, opts->tx_file) != 0) {
        mcp->spi_failed = 1;
        mcp_close(cap);
        return -1;
    }
    mcp->gpio = map_phys(mcp, BCM2711_GPIO_BASE);
    mcp->spi  = map_phys(mcp, BCM2711_SPI0_BASE);
    if (mcp->gpio == NULL || mcp->spi == NULL) {
        mcp->spi_failed = 1;
        mcp_close(cap);
        return -1;
    }
    gpio_spi0_alt0(mcp->gpio);

    uint8_t mode = opts->listen_only ? MCP_MODE_LISTEN : MCP_MODE_NORMAL;
    if (mcp_init_chip(mcp, channel, cnf, mode) != 0 ||
        (other >= 0 && mcp_init_chip(mcp, other, cnf, MCP_MODE_NORMAL) != 0)) {
        mcp->spi_failed = 1;
        mcp_close(cap);
        return -1;
    }
    if (mcp->tx != NULL) {
        uint32_t rate = opts->tx_rate ? opts->tx_rate : 200u;
        mcp->tx_period_ns = 1000000000ull / rate;
        mcp->tx_due_ns = pg_now_ns();
    }
    mcp->last_frame_ns = pg_now_ns();
    printf("[mcp2515] SPI0 CE%d: %u bit/s from %u Hz (CNF 0x%02X 0x%02X 0x%02X, sample "
           "point %u%%), SPI clock = core / %u, mode %s\n", channel, opts->bitrate,
           opts->osc_hz, cnf[0], cnf[1], cnf[2], sample, mcp->clk_div,
           opts->listen_only ? "LISTEN-ONLY (passive)" : "NORMAL (acks frames)");
    if (other >= 0) {
        printf("[mcp2515] SPI0 CE%d: normal mode, %s\n", other,
               mcp->tx != NULL ? "sends the --can-tx bench frames" : "ACK-giver only (never read)");
    }

    cap->kind         = "live";
    cap->linktype     = PG_LINKTYPE_CAN;
    cap->lossless     = 0;
    cap->next         = mcp_next;
    cap->kernel_drops = mcp_drops;
    return 0;
}
