/*
 * pkt_layers.h
 * ----------------------------------------------------------------------------
 * Protocol knowledge shared by the client and the server:
 *   - parse   Layer 2 (Ethernet II), Layer 3 (IPv4), Layer 4 (TCP / UDP)
 *   - print   each layer in the same style as Wireshark's "Packet Details"
 *   - mask    sensitive text in the application payload
 *
 * The parse functions only READ the frame, so the client can use them to
 * display the original packet and the server can use them before zeroing.
 * All multi-byte fields are read byte by byte (network order), which avoids
 * unaligned memory access on the Raspberry Pi's ARM CPU.
 *
 * Plain C99 + POSIX, no QNX calls, so it can also be unit-tested on Linux.
 * ----------------------------------------------------------------------------
 */
#ifndef PKT_LAYERS_H
#define PKT_LAYERS_H

#include <stdint.h>
#include "pkt_common.h"

#define ETH_HEADER_LEN       14u
#define ETHERTYPE_IPV4       0x0800u
#define IPV4_MIN_HEADER_LEN  20u
#define IP_PROTO_TCP         6u
#define IP_PROTO_UDP         17u
#define TCP_MIN_HEADER_LEN   20u
#define UDP_HEADER_LEN       8u

/* Everything decoded from one frame. Each layer fills its own part. */
typedef struct {
    /* ---- Layer 2: Ethernet II ---- */
    uint8_t  dst_mac[6];
    uint8_t  src_mac[6];
    uint16_t ether_type;

    /* ---- Layer 3: IPv4 ---- */
    uint8_t  ip_version;
    uint8_t  ip_header_len;      /* bytes (IHL * 4)                           */
    uint8_t  ip_dscp_ecn;
    uint8_t  ip_ttl;
    uint8_t  ip_protocol;
    uint16_t ip_total_len;
    uint16_t ip_id;
    uint16_t ip_flags_fragment;  /* 3 flag bits + 13-bit fragment offset      */
    uint16_t ip_checksum;
    int      ip_checksum_ok;     /* 1 = header checksum verified              */
    uint8_t  src_ip[4];
    uint8_t  dst_ip[4];

    /* ---- Layer 4: TCP or UDP ---- */
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t l4_header_len;      /* bytes                                     */
    uint16_t l4_checksum;
    uint32_t tcp_seq;            /* TCP only                                  */
    uint32_t tcp_ack;
    uint16_t tcp_flags;          /* 9 flag bits (NS ... FIN)                  */
    uint16_t tcp_window;
    uint16_t udp_length;         /* UDP only                                  */

    /* ---- application payload (what is left after the 3 headers) ---- */
    uint32_t payload_offset;     /* from start of frame                       */
    uint32_t payload_len;        /* bytes present in the capture              */
} frame_layers_t;

/* Each parse function returns FRAME_OK or a FRAME_ERR_* code (pkt_common.h).
 *   captured_len : bytes available in memory
 *   original_len : length of the frame on the wire (from the pcap record)
 * layer3 needs layer2 to have succeeded, layer4 needs layer3.             */
frame_status_t layer2_parse(const uint8_t *frame, uint32_t captured_len,
                            frame_layers_t *layers);
frame_status_t layer3_parse(const uint8_t *frame, uint32_t captured_len,
                            uint32_t original_len, frame_layers_t *layers);
frame_status_t layer4_parse(const uint8_t *frame, uint32_t captured_len,
                            frame_layers_t *layers);

/* Run all three in order; stops at the first failing layer. */
frame_status_t frame_parse_all(const uint8_t *frame, uint32_t captured_len,
                               uint32_t original_len, frame_layers_t *layers);

/* Wireshark-style printing of each layer to stdout. */
void layer2_print(const frame_layers_t *layers);
void layer3_print(const frame_layers_t *layers);
void layer4_print(const frame_layers_t *layers);

/* Replace sensitive values in the payload with '*'. Returns how many fields
 * were masked. Masks: password=/passwd=/pwd=/pass= values, HTTP
 * Authorization and Cookie header values, e-mail user names, and card-like
 * numbers of 13-19 digits (last 4 digits kept). */
uint16_t payload_sanitize(uint8_t *payload, uint32_t payload_len);

/* Hex + ASCII dump, 16 bytes per line, like Wireshark's "Packet Bytes". */
void hex_dump(const uint8_t *data, uint32_t length, uint32_t max_bytes);

/* Print payload as text: printable characters kept, others shown as '.'. */
void payload_print_text(const uint8_t *payload, uint32_t length,
                        uint32_t max_bytes);

/* Short protocol name for summaries: "TCP", "UDP", "ARP", "IPv6", ... */
const char *frame_protocol_name(const frame_layers_t *layers);

#endif /* PKT_LAYERS_H */
