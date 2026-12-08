/*
 * pkt_layers.c
 * ----------------------------------------------------------------------------
 * Implementation of pkt_layers.h: Ethernet / IPv4 / TCP / UDP parsing,
 * Wireshark-style printing and payload sanitizing.
 * ----------------------------------------------------------------------------
 */
#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include "pkt_layers.h"

/* ------------------------------------------------------- byte helpers -- */
static uint16_t read_be16(const uint8_t *bytes)
{
    return (uint16_t)((bytes[0] << 8) | bytes[1]);
}

static uint32_t read_be32(const uint8_t *bytes)
{
    return ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16) |
           ((uint32_t)bytes[2] << 8)  |  (uint32_t)bytes[3];
}

/* RFC 1071 one's-complement sum. A correct IPv4 header sums to 0xFFFF. */
static uint16_t ones_complement_sum(const uint8_t *data, uint32_t length)
{
    uint32_t sum = 0;
    for (uint32_t index = 0; index + 1 < length; index += 2) {
        sum += read_be16(data + index);
    }
    if (length & 1u) {
        sum += (uint32_t)data[length - 1] << 8;
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return (uint16_t)sum;
}

/* ============================================================ LAYER 2 == */
frame_status_t layer2_parse(const uint8_t *frame, uint32_t captured_len,
                            frame_layers_t *layers)
{
    memset(layers, 0, sizeof(*layers));
    if (captured_len < ETH_HEADER_LEN) {
        return FRAME_ERR_TOO_SHORT;
    }
    memcpy(layers->dst_mac, frame, 6);
    memcpy(layers->src_mac, frame + 6, 6);
    layers->ether_type = read_be16(frame + 12);

    if (layers->ether_type != ETHERTYPE_IPV4) {
        return FRAME_ERR_NOT_IPV4;       /* ARP, IPv6, VLAN-tagged, ...      */
    }
    if (captured_len < ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN) {
        return FRAME_ERR_TOO_SHORT;
    }
    return FRAME_OK;
}

/* ============================================================ LAYER 3 == */
frame_status_t layer3_parse(const uint8_t *frame, uint32_t captured_len,
                            uint32_t original_len, frame_layers_t *layers)
{
    const uint8_t *ip_header = frame + ETH_HEADER_LEN;

    layers->ip_version    = ip_header[0] >> 4;
    layers->ip_header_len = (uint8_t)((ip_header[0] & 0x0Fu) * 4u);
    if (layers->ip_version != 4 || layers->ip_header_len < IPV4_MIN_HEADER_LEN) {
        return FRAME_ERR_IP_HEADER;
    }
    if (captured_len < ETH_HEADER_LEN + layers->ip_header_len) {
        return FRAME_ERR_TOO_SHORT;      /* options cut off by the capture   */
    }

    layers->ip_dscp_ecn       = ip_header[1];
    layers->ip_total_len      = read_be16(ip_header + 2);
    layers->ip_id             = read_be16(ip_header + 4);
    layers->ip_flags_fragment = read_be16(ip_header + 6);
    layers->ip_ttl            = ip_header[8];
    layers->ip_protocol       = ip_header[9];
    layers->ip_checksum       = read_be16(ip_header + 10);
    memcpy(layers->src_ip, ip_header + 12, 4);
    memcpy(layers->dst_ip, ip_header + 16, 4);

    layers->ip_checksum_ok =
        ones_complement_sum(ip_header, layers->ip_header_len) == 0xFFFFu;
    if (!layers->ip_checksum_ok) {
        return FRAME_ERR_IP_CHECKSUM;
    }

    /* Total length must cover the header and fit in the frame on the wire
     * (frames may be longer because of Ethernet padding, never shorter). */
    if (layers->ip_total_len < layers->ip_header_len ||
        ETH_HEADER_LEN + (uint32_t)layers->ip_total_len > original_len) {
        return FRAME_ERR_IP_LENGTH;
    }
    return FRAME_OK;
}

/* ============================================================ LAYER 4 == */
frame_status_t layer4_parse(const uint8_t *frame, uint32_t captured_len,
                            frame_layers_t *layers)
{
    uint32_t l4_offset   = ETH_HEADER_LEN + layers->ip_header_len;
    uint32_t l4_wire_len = (uint32_t)layers->ip_total_len - layers->ip_header_len;
    uint32_t payload_wire_len;

    /* Fragments after the first one carry no TCP/UDP header. */
    if ((layers->ip_flags_fragment & 0x1FFFu) != 0) {
        return FRAME_ERR_L4_UNSUPPORTED;
    }

    if (layers->ip_protocol == IP_PROTO_TCP) {
        if (l4_wire_len < TCP_MIN_HEADER_LEN ||
            captured_len < l4_offset + TCP_MIN_HEADER_LEN) {
            return FRAME_ERR_L4_HEADER;
        }
        const uint8_t *tcp = frame + l4_offset;
        layers->src_port      = read_be16(tcp);
        layers->dst_port      = read_be16(tcp + 2);
        layers->tcp_seq       = read_be32(tcp + 4);
        layers->tcp_ack       = read_be32(tcp + 8);
        layers->l4_header_len = (uint16_t)((tcp[12] >> 4) * 4u);
        layers->tcp_flags     = (uint16_t)(((tcp[12] & 0x01u) << 8) | tcp[13]);
        layers->tcp_window    = read_be16(tcp + 14);
        layers->l4_checksum   = read_be16(tcp + 16);
        if (layers->l4_header_len < TCP_MIN_HEADER_LEN ||
            layers->l4_header_len > l4_wire_len ||
            captured_len < l4_offset + layers->l4_header_len) {
            return FRAME_ERR_L4_HEADER;
        }
        payload_wire_len = l4_wire_len - layers->l4_header_len;
    } else if (layers->ip_protocol == IP_PROTO_UDP) {
        if (l4_wire_len < UDP_HEADER_LEN ||
            captured_len < l4_offset + UDP_HEADER_LEN) {
            return FRAME_ERR_L4_HEADER;
        }
        const uint8_t *udp = frame + l4_offset;
        layers->src_port      = read_be16(udp);
        layers->dst_port      = read_be16(udp + 2);
        layers->udp_length    = read_be16(udp + 4);
        layers->l4_checksum   = read_be16(udp + 6);
        layers->l4_header_len = UDP_HEADER_LEN;
        if (layers->udp_length < UDP_HEADER_LEN ||
            layers->udp_length > l4_wire_len) {
            return FRAME_ERR_L4_HEADER;
        }
        payload_wire_len = layers->udp_length - UDP_HEADER_LEN;
    } else {
        return FRAME_ERR_L4_UNSUPPORTED; /* ICMP, IGMP, ...                  */
    }

    /* Payload = what remains, limited to the bytes actually captured. */
    layers->payload_offset = l4_offset + layers->l4_header_len;
    uint32_t captured_after = captured_len - layers->payload_offset;
    layers->payload_len = payload_wire_len < captured_after
                          ? payload_wire_len : captured_after;
    return FRAME_OK;
}

frame_status_t frame_parse_all(const uint8_t *frame, uint32_t captured_len,
                               uint32_t original_len, frame_layers_t *layers)
{
    frame_status_t status = layer2_parse(frame, captured_len, layers);
    if (status == FRAME_OK) {
        status = layer3_parse(frame, captured_len, original_len, layers);
    }
    if (status == FRAME_OK) {
        status = layer4_parse(frame, captured_len, layers);
    }
    return status;
}

/* ============================================================= PRINTING == */
static const char *ether_type_name(uint16_t ether_type)
{
    switch (ether_type) {
    case 0x0800: return "IPv4";
    case 0x0806: return "ARP";
    case 0x86DD: return "IPv6";
    case 0x8100: return "802.1Q VLAN";
    default:     return "unknown";
    }
}

static const char *ip_protocol_name(uint8_t protocol)
{
    switch (protocol) {
    case 1:            return "ICMP";
    case IP_PROTO_TCP: return "TCP";
    case IP_PROTO_UDP: return "UDP";
    default:           return "other";
    }
}

const char *frame_protocol_name(const frame_layers_t *layers)
{
    if (layers->ether_type != ETHERTYPE_IPV4) {
        return ether_type_name(layers->ether_type);
    }
    return ip_protocol_name(layers->ip_protocol);
}

void layer2_print(const frame_layers_t *layers)
{
    const uint8_t *dst = layers->dst_mac, *src = layers->src_mac;
    printf("----- Layer 2: Ethernet II -----\n");
    printf("  Destination     : %02x:%02x:%02x:%02x:%02x:%02x\n",
           dst[0], dst[1], dst[2], dst[3], dst[4], dst[5]);
    printf("  Source          : %02x:%02x:%02x:%02x:%02x:%02x\n",
           src[0], src[1], src[2], src[3], src[4], src[5]);
    printf("  Type            : %s (0x%04x)\n",
           ether_type_name(layers->ether_type), layers->ether_type);
}

void layer3_print(const frame_layers_t *layers)
{
    unsigned flags = layers->ip_flags_fragment >> 13;
    printf("----- Layer 3: Internet Protocol Version 4 -----\n");
    printf("  Version         : %u\n", layers->ip_version);
    printf("  Header Length   : %u bytes (%u)\n",
           layers->ip_header_len, layers->ip_header_len / 4u);
    printf("  DSCP/ECN        : 0x%02x\n", layers->ip_dscp_ecn);
    printf("  Total Length    : %u\n", layers->ip_total_len);
    printf("  Identification  : 0x%04x (%u)\n", layers->ip_id, layers->ip_id);
    printf("  Flags           : 0x%x%s%s\n", flags,
           (flags & 2u) ? ", Don't fragment" : "",
           (flags & 1u) ? ", More fragments" : "");
    printf("  Fragment Offset : %u\n", layers->ip_flags_fragment & 0x1FFFu);
    printf("  Time to Live    : %u\n", layers->ip_ttl);
    printf("  Protocol        : %s (%u)\n",
           ip_protocol_name(layers->ip_protocol), layers->ip_protocol);
    printf("  Header Checksum : 0x%04x [%s]\n", layers->ip_checksum,
           layers->ip_checksum_ok ? "correct" : "INCORRECT");
    printf("  Source Address  : %u.%u.%u.%u\n", layers->src_ip[0],
           layers->src_ip[1], layers->src_ip[2], layers->src_ip[3]);
    printf("  Destination     : %u.%u.%u.%u\n", layers->dst_ip[0],
           layers->dst_ip[1], layers->dst_ip[2], layers->dst_ip[3]);
}

void layer4_print(const frame_layers_t *layers)
{
    if (layers->ip_protocol == IP_PROTO_TCP) {
        static const char *const flag_names[9] =
            { "FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR", "NS" };
        char flag_text[64] = "";
        for (int bit = 0; bit <= 8; bit++) {   /* Wireshark order: PSH, ACK */
            if (layers->tcp_flags & (1u << bit)) {
                if (flag_text[0] != '\0') {
                    strcat(flag_text, ", ");
                }
                strcat(flag_text, flag_names[bit]);
            }
        }
        printf("----- Layer 4: Transmission Control Protocol -----\n");
        printf("  Source Port     : %u\n", layers->src_port);
        printf("  Destination Port: %u\n", layers->dst_port);
        printf("  Sequence Number : %u (raw)\n", (unsigned)layers->tcp_seq);
        printf("  Ack Number      : %u (raw)\n", (unsigned)layers->tcp_ack);
        printf("  Header Length   : %u bytes (%u)\n",
               layers->l4_header_len, layers->l4_header_len / 4u);
        printf("  Flags           : 0x%03x (%s)\n", layers->tcp_flags, flag_text);
        printf("  Window          : %u\n", layers->tcp_window);
        printf("  Checksum        : 0x%04x\n", layers->l4_checksum);
    } else {
        printf("----- Layer 4: User Datagram Protocol -----\n");
        printf("  Source Port     : %u\n", layers->src_port);
        printf("  Destination Port: %u\n", layers->dst_port);
        printf("  Length          : %u\n", layers->udp_length);
        printf("  Checksum        : 0x%04x\n", layers->l4_checksum);
    }
    printf("  Payload         : %u bytes\n", (unsigned)layers->payload_len);
}

void hex_dump(const uint8_t *data, uint32_t length, uint32_t max_bytes)
{
    uint32_t shown = length < max_bytes ? length : max_bytes;
    for (uint32_t line = 0; line < shown; line += 16) {
        printf("  %04x  ", (unsigned)line);
        for (uint32_t column = 0; column < 16; column++) {
            if (line + column < shown) {
                printf("%02x ", data[line + column]);
            } else {
                printf("   ");
            }
            if (column == 7) {
                printf(" ");
            }
        }
        printf(" ");
        for (uint32_t column = 0; column < 16 && line + column < shown; column++) {
            uint8_t byte = data[line + column];
            putchar(isprint(byte) ? byte : '.');
        }
        printf("\n");
    }
    if (shown < length) {
        printf("  ... (%u more bytes)\n", (unsigned)(length - shown));
    }
}

void payload_print_text(const uint8_t *payload, uint32_t length,
                        uint32_t max_bytes)
{
    uint32_t shown = length < max_bytes ? length : max_bytes;
    int at_line_start = 1;
    for (uint32_t index = 0; index < shown; index++) {
        uint8_t byte = payload[index];
        if (at_line_start) {
            printf("  | ");
            at_line_start = 0;
        }
        if (byte == '\n') {
            putchar('\n');
            at_line_start = 1;
        } else if (byte != '\r') {
            putchar(isprint(byte) ? byte : '.');
        }
    }
    if (!at_line_start) {
        putchar('\n');
    }
    if (shown < length) {
        printf("  ... (%u more bytes)\n", (unsigned)(length - shown));
    }
}

/* ============================================================ SANITIZER == */
/* Case-insensitive search for key inside payload[start, length). Returns the
 * index of the match or -1. The payload is NOT a C string. */
static int32_t find_key(const uint8_t *payload, uint32_t length,
                        uint32_t start, const char *key)
{
    uint32_t key_len = (uint32_t)strlen(key);
    for (uint32_t index = start; index + key_len <= length; index++) {
        uint32_t matched = 0;
        while (matched < key_len &&
               tolower(payload[index + matched]) == tolower((unsigned char)key[matched])) {
            matched++;
        }
        if (matched == key_len) {
            return (int32_t)index;
        }
    }
    return -1;
}

/* Mask from position until a terminator character. Returns bytes masked. */
static uint32_t mask_until(uint8_t *payload, uint32_t length, uint32_t position,
                           const char *terminators)
{
    uint32_t masked = 0;
    while (position < length && strchr(terminators, payload[position]) == NULL &&
           payload[position] != '\0') {
        payload[position++] = '*';
        masked++;
    }
    return masked;
}

static int is_email_local_char(uint8_t byte)
{
    return isalnum(byte) || byte == '.' || byte == '_' || byte == '%' ||
           byte == '+' || byte == '-';
}

uint16_t payload_sanitize(uint8_t *payload, uint32_t payload_len)
{
    /* key=value fields in URLs and form posts (the card security code too:
     * it is never allowed to be stored, so a capture must not keep it) */
    static const char *const value_keys[] =
        { "password=", "passwd=", "pwd=", "pass=", "cvv=", "cvc=" };
    /* HTTP headers whose whole value is secret ("Cookie:" also matches
     * "Set-Cookie:") */
    static const char *const header_keys[] = { "authorization:", "cookie:" };
    uint16_t masked_fields = 0;

    for (size_t key = 0; key < sizeof(value_keys) / sizeof(value_keys[0]); key++) {
        int32_t found = 0;
        while ((found = find_key(payload, payload_len, (uint32_t)found,
                                 value_keys[key])) >= 0) {
            uint32_t value_start = (uint32_t)found + (uint32_t)strlen(value_keys[key]);
            if (mask_until(payload, payload_len, value_start, "& \t\r\n;\"") > 0) {
                masked_fields++;
            }
            found = (int32_t)value_start;
        }
    }

    for (size_t key = 0; key < sizeof(header_keys) / sizeof(header_keys[0]); key++) {
        int32_t found = 0;
        while ((found = find_key(payload, payload_len, (uint32_t)found,
                                 header_keys[key])) >= 0) {
            uint32_t value_start = (uint32_t)found + (uint32_t)strlen(header_keys[key]);
            while (value_start < payload_len && payload[value_start] == ' ') {
                value_start++;           /* keep the space after the colon   */
            }
            if (mask_until(payload, payload_len, value_start, "\r\n") > 0) {
                masked_fields++;
            }
            found = (int32_t)value_start;
        }
    }

    /* e-mail addresses: hide the user name, keep "@domain". Web forms send
     * the "@" URL-encoded as "%40" (alice%40example.com), so accept both.
     * In that encoded form a '+' is a space (a real '+' is sent as %2B), so
     * it ends the user name there: "Reach+me+at+priya%40..." masks "priya". */
    for (uint32_t index = 1; index + 3 < payload_len; index++) {
        uint32_t at_len;
        if (payload[index] == '@') {
            at_len = 1;
        } else if (payload[index] == '%' && payload[index + 1] == '4' &&
                   payload[index + 2] == '0') {
            at_len = 3;
        } else {
            continue;
        }
        uint32_t local_start = index;
        while (local_start > 0 && is_email_local_char(payload[local_start - 1]) &&
               !(at_len == 3 && payload[local_start - 1] == '+')) {
            local_start--;
        }

        /* The domain must end in a dot and a name of 2+ letters (".com",
         * ".in"), so "Admin@123." or "v1@2.0" are not taken for addresses. */
        uint32_t domain_start = index + at_len, domain_end = domain_start;
        while (domain_end < payload_len &&
               (isalnum(payload[domain_end]) || payload[domain_end] == '.' ||
                payload[domain_end] == '-')) {
            domain_end++;
        }
        while (domain_end > domain_start &&
               (payload[domain_end - 1] == '.' || payload[domain_end - 1] == '-')) {
            domain_end--;                        /* "...example.com." at a full stop */
        }
        uint32_t top_level_len = 0;
        while (top_level_len < domain_end - domain_start &&
               isalpha(payload[domain_end - 1 - top_level_len])) {
            top_level_len++;
        }
        int domain_ok = top_level_len >= 2 &&
                        domain_end - top_level_len - 1 > domain_start &&
                        payload[domain_end - top_level_len - 1] == '.';

        if (local_start < index && domain_ok) {
            memset(payload + local_start, '*', index - local_start);
            masked_fields++;
        }
    }

    /* card-like numbers: 13-19 digits, single spaces, dashes or '+' (a
     * space inside a web form) allowed between them; keep the last 4
     * digits visible */
    uint32_t index = 0;
    while (index < payload_len) {
        if (!isdigit(payload[index]) ||
            (index > 0 && isalnum(payload[index - 1]))) {
            index++;
            continue;
        }
        uint32_t run_end = index, digit_count = 0;
        while (run_end < payload_len) {
            if (isdigit(payload[run_end])) {
                digit_count++;
                run_end++;
            } else if ((payload[run_end] == ' ' || payload[run_end] == '-' ||
                        payload[run_end] == '+') &&
                       run_end + 1 < payload_len && isdigit(payload[run_end + 1])) {
                run_end++;
            } else {
                break;
            }
        }
        if (digit_count >= 13 && digit_count <= 19 &&
            (run_end >= payload_len || !isalnum(payload[run_end]))) {
            uint32_t digits_to_mask = digit_count - 4;
            for (uint32_t pos = index; digits_to_mask > 0; pos++) {
                if (isdigit(payload[pos])) {
                    payload[pos] = '*';
                    digits_to_mask--;
                }
            }
            masked_fields++;
        }
        index = run_end;
    }
    return masked_fields;
}
