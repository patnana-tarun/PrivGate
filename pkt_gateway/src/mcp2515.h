/*
 * mcp2515.h
 * ----------------------------------------------------------------------------
 * Microchip MCP2515 stand-alone CAN controller: SPI instructions, registers
 * and the bit-timing calculation used by capture_mcp2515.c (PrivGate's own
 * listen-only driver for the Waveshare 2-CH CAN HAT on a Raspberry Pi 4).
 * Values from the MCP2515 data sheet (DS20001801), sections 5, 10, 11, 12.
 *
 * Header-only and OS-free, so tests/test_can.c checks the timing on Linux.
 * ----------------------------------------------------------------------------
 */
#ifndef MCP2515_H
#define MCP2515_H

#include <stdint.h>

/* SPI instructions */
#define MCP_RESET          0xC0u
#define MCP_READ           0x03u
#define MCP_WRITE          0x02u
#define MCP_READ_RXB0      0x90u    /* READ RX BUFFER from RXB0SIDH          */
#define MCP_READ_RXB1      0x94u    /* READ RX BUFFER from RXB1SIDH          */
#define MCP_READ_STATUS    0xA0u
#define MCP_BIT_MODIFY     0x05u

/* Registers */
#define MCP_CANSTAT        0x0Eu
#define MCP_CANCTRL        0x0Fu
#define MCP_TEC            0x1Cu
#define MCP_REC            0x1Du
#define MCP_CNF3           0x28u
#define MCP_CNF2           0x29u
#define MCP_CNF1           0x2Au
#define MCP_CANINTE        0x2Bu
#define MCP_CANINTF        0x2Cu
#define MCP_EFLG           0x2Du
#define MCP_RXB0CTRL       0x60u
#define MCP_RXB1CTRL       0x70u

/* CANCTRL.REQOP / CANSTAT.OPMOD (bits 7..5) */
#define MCP_MODE_MASK      0xE0u
#define MCP_MODE_NORMAL    0x00u
#define MCP_MODE_SLEEP     0x20u
#define MCP_MODE_LOOPBACK  0x40u
#define MCP_MODE_LISTEN    0x60u    /* listen-only: never ACKs, never sends  */
#define MCP_MODE_CONFIG    0x80u

/* READ STATUS bits */
#define MCP_STAT_RX0IF     0x01u
#define MCP_STAT_RX1IF     0x02u

/* CANINTF / EFLG bits */
#define MCP_INTF_RX0IF     0x01u
#define MCP_INTF_RX1IF     0x02u
#define MCP_INTF_ERRIF     0x20u
#define MCP_INTF_MERRF     0x80u
#define MCP_EFLG_RX0OVR    0x40u
#define MCP_EFLG_RX1OVR    0x80u

/* RXBnCTRL: RXM = 11 (receive any message, filters off), BUKT = rollover */
#define MCP_RXB_ANY        0x60u
#define MCP_RXB0_BUKT      0x04u

/* RX buffer bytes (READ RX BUFFER returns SIDH SIDL EID8 EID0 DLC D0..D7) */
#define MCP_SIDL_IDE       0x08u    /* extended identifier                   */
#define MCP_SIDL_SRR       0x10u    /* standard frame: remote request        */
#define MCP_DLC_RTR        0x40u    /* extended frame: remote request        */

/*
 * Bit timing (data sheet section 5): one bit = N time quanta,
 *   TQ = 2 (BRP + 1) / Fosc,  N = 1 (sync) + PropSeg + PS1 + PS2,  8 <= N <= 25
 * Searches the smallest BRP that gives an integer N in range (largest N, best
 * resolution), puts the sample point near 75-80 %, SJW = 1, BTLMODE = 1.
 * Returns 0 and cnf[0..2] = CNF1, CNF2, CNF3, or -1 if the rate cannot be
 * made exactly from this crystal. *sample_pct gets the sample point (%).
 */
static inline int mcp2515_bit_timing(uint32_t osc_hz, uint32_t bitrate,
                                     uint8_t cnf[3], unsigned *sample_pct)
{
    if (osc_hz == 0 || bitrate == 0) {
        return -1;
    }
    for (uint32_t brp = 0; brp < 64u; brp++) {
        uint64_t div = 2ull * (brp + 1u) * bitrate;
        if (osc_hz % div != 0) {
            continue;
        }
        uint32_t n = (uint32_t)(osc_hz / div);
        if (n < 8u || n > 25u) {
            continue;
        }
        uint32_t ps2 = (n + 2u) / 4u;
        if (ps2 < 2u) ps2 = 2u;
        if (ps2 > 8u) ps2 = 8u;
        uint32_t rest = n - 1u - ps2;                 /* PropSeg + PS1         */
        uint32_t ps1  = (rest + 1u) / 2u;
        if (ps1 > 8u) ps1 = 8u;
        uint32_t prop = rest - ps1;
        if (prop > 8u) {
            prop = 8u;
            ps1  = rest - 8u;
        }
        if (prop < 1u || ps1 < 1u || ps1 > 8u || prop + ps1 < ps2) {
            continue;
        }
        cnf[0] = (uint8_t)(brp & 0x3Fu);                      /* SJW = 1      */
        cnf[1] = (uint8_t)(0x80u | ((ps1 - 1u) << 3) | (prop - 1u));
        cnf[2] = (uint8_t)(ps2 - 1u);
        if (sample_pct != NULL) {
            *sample_pct = (unsigned)((1u + prop + ps1) * 100u / n);
        }
        return 0;
    }
    return -1;
}

/* Decode one RX buffer (13 bytes from READ RX BUFFER). */
static inline void mcp2515_decode_rx(const uint8_t rx[13], uint32_t *id, int *ext,
                                     int *rtr, uint8_t *len)
{
    uint32_t std = ((uint32_t)rx[0] << 3) | ((uint32_t)rx[1] >> 5);
    if (rx[1] & MCP_SIDL_IDE) {
        *ext = 1;
        *id  = (std << 18) | ((uint32_t)(rx[1] & 0x03u) << 16) |
               ((uint32_t)rx[2] << 8) | rx[3];
        *rtr = (rx[4] & MCP_DLC_RTR) ? 1 : 0;
    } else {
        *ext = 0;
        *id  = std;
        *rtr = (rx[1] & MCP_SIDL_SRR) ? 1 : 0;
    }
    *len = (uint8_t)(rx[4] & 0x0Fu);
    if (*len > 8u) {
        *len = 8u;                                  /* DLC 9..15 = 8 bytes   */
    }
}

#endif /* MCP2515_H */
