/*
 * bench_sink.c
 * ----------------------------------------------------------------------------
 * Traffic sink for the PrivGate test bench (runs on the Pi next to privgw).
 * The laptop simulator sends MQTT, HTTP and UDP-JSON telemetry to the Pi;
 * bench_sink accepts it and throws it away so the connections complete and
 * privgw sees realistic two-way TCP traffic. It never stores anything.
 *
 *   bench_sink [-t 1883,8080] [-u 5555] [-b 0.0.0.0] [-H 8080] [-m 1883]
 *              [-s SEC] [-q]
 *     -t PORTS   TCP ports to listen on (comma list or "none")
 *     -u PORTS   UDP ports to bind (datagrams are discarded)
 *     -b ADDR    IPv4 address to bind (default 0.0.0.0)
 *     -H PORTS   TCP ports that speak minimal HTTP/1.1 (default 8080): each
 *                request (headers up to "\r\n\r\n" + Content-Length body) gets
 *                "HTTP/1.1 200 OK" with Content-Length: 0 (keep-alive)
 *     -m PORTS   TCP ports that speak minimal MQTT 3.1.1 (default 1883):
 *                CONNECT->CONNACK, PUBLISH qos1/2->PUBACK/PUBREC,
 *                PUBREL->PUBCOMP, SUBSCRIBE->SUBACK, PINGREQ->PINGRESP
 *     other TCP ports: read and discard
 *     -s SEC     print counters every SEC seconds (default: only at exit)
 *
 * One thread, non-blocking sockets and a poll() loop: any number of clients.
 * Portable POSIX sockets (QNX: link with -lsocket). Chunked HTTP request
 * bodies are not supported (the simulator sends Content-Length).
 * ----------------------------------------------------------------------------
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/types.h>

#define MAX_PORTS      16
#define HTTP_HDR_MAX   16384
#define MQTT_KEEP      512           /* bytes of each MQTT packet kept      */
#define OUT_MAX        2048
#define RECV_CHUNK     65536

typedef enum { PROTO_RAW = 0, PROTO_HTTP, PROTO_MQTT } proto_t;

typedef struct {
    int      fd;
    proto_t  proto;
    int      close_after_send;
    /* HTTP */
    char     hdr[HTTP_HDR_MAX];
    size_t   hdr_len;
    uint64_t body_left;
    /* MQTT */
    uint8_t  m_first;
    uint32_t m_len;                  /* remaining length                    */
    int      m_len_bytes;            /* varint bytes read so far            */
    int      m_state;                /* 0 first byte, 1 length, 2 body      */
    uint32_t m_got;
    uint8_t  m_keep[MQTT_KEEP];
    /* replies */
    uint8_t  out[OUT_MAX];
    size_t   out_len;
} conn_t;

typedef struct {
    uint64_t tcp_accepted, tcp_bytes, udp_datagrams, udp_bytes;
    uint64_t http_requests, mqtt_packets;
} counters_t;

static volatile sig_atomic_t stop_requested;
static counters_t counters;
static conn_t   **conns;
static size_t     conn_count, conn_cap;
static int        quiet;

static void on_stop(int signo)
{
    (void)signo;
    stop_requested = 1;
}

/* "1883,8080" -> ports[]; "none" or "" -> 0 ports. Returns count or -1. */
static int parse_ports(const char *text, int *ports)
{
    if (text == NULL || *text == '\0' || strcmp(text, "none") == 0) {
        return 0;
    }
    int count = 0;
    const char *cursor = text;
    while (*cursor != '\0') {
        char *end = NULL;
        errno = 0;
        long port = strtol(cursor, &end, 10);
        if (errno != 0 || end == cursor || port < 1 || port > 65535 || count >= MAX_PORTS) {
            return -1;
        }
        ports[count++] = (int)port;
        if (*end == ',') {
            end++;
        } else if (*end != '\0') {
            return -1;
        }
        cursor = end;
    }
    return count;
}

static int in_list(int port, const int *ports, int count)
{
    for (int index = 0; index < count; index++) {
        if (ports[index] == port) {
            return 1;
        }
    }
    return 0;
}

static int set_nonblocking(int fd)
{
    int flags = fcntl(fd, F_GETFL);
    return (flags == -1 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) == -1) ? -1 : 0;
}

/* socket + bind (+ listen for TCP). Returns the fd or -1. */
static int open_listener(int type, const char *addr, int port)
{
    int fd = socket(AF_INET, type, 0);
    if (fd == -1) {
        perror("bench_sink: socket");
        return -1;
    }
    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) == -1) {
        perror("bench_sink: SO_REUSEADDR");
    }
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, addr, &sa.sin_addr) != 1) {
        fprintf(stderr, "bench_sink: bad address %s\n", addr);
        close(fd);
        return -1;
    }
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) == -1) {
        fprintf(stderr, "bench_sink: bind %s:%d/%s: %s\n", addr, port,
                type == SOCK_STREAM ? "tcp" : "udp", strerror(errno));
        close(fd);
        return -1;
    }
    if (type == SOCK_STREAM && listen(fd, 128) == -1) {
        perror("bench_sink: listen");
        close(fd);
        return -1;
    }
    if (set_nonblocking(fd) == -1) {
        perror("bench_sink: fcntl");
        close(fd);
        return -1;
    }
    return fd;
}

/* ------------------------------------------------------- connections -- */
static void conn_close(size_t index)
{
    conn_t *conn = conns[index];
    if (close(conn->fd) == -1) {
        perror("bench_sink: close");
    }
    free(conn);
    conns[index] = conns[--conn_count];
}

static int conn_add(int fd, proto_t proto)
{
    if (conn_count == conn_cap) {
        size_t cap = conn_cap ? conn_cap * 2 : 64;
        conn_t **grown = realloc(conns, cap * sizeof(*conns));
        if (grown == NULL) {
            return -1;
        }
        conns = grown;
        conn_cap = cap;
    }
    conn_t *conn = calloc(1, sizeof(*conn));
    if (conn == NULL) {
        return -1;
    }
    conn->fd = fd;
    conn->proto = proto;
    conns[conn_count++] = conn;
    return 0;
}

/* Queue a reply. Returns -1 if the client does not read its replies. */
static int conn_queue(conn_t *conn, const void *data, size_t length)
{
    if (conn->out_len + length > OUT_MAX) {
        return -1;
    }
    memcpy(conn->out + conn->out_len, data, length);
    conn->out_len += length;
    return 0;
}

/* Send queued replies. Returns -1 on a fatal socket error. */
static int conn_flush(conn_t *conn)
{
    while (conn->out_len > 0) {
        int flags = 0;
#ifdef MSG_NOSIGNAL
        flags = MSG_NOSIGNAL;
#endif
        ssize_t sent = send(conn->fd, conn->out, conn->out_len, flags);
        if (sent > 0) {
            memmove(conn->out, conn->out + sent, conn->out_len - (size_t)sent);
            conn->out_len -= (size_t)sent;
        } else if (sent == -1 && errno == EINTR) {
            continue;
        } else if (sent == -1 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return 0;
        } else {
            return -1;
        }
    }
    return 0;
}

/* Find the value of a header (case-insensitive name) in a request head. */
static const char *http_header(const char *head, const char *name)
{
    size_t name_len = strlen(name);
    const char *line = strstr(head, "\r\n");
    while (line != NULL) {
        line += 2;
        if (strncasecmp(line, name, name_len) == 0 && line[name_len] == ':') {
            const char *value = line + name_len + 1;
            while (*value == ' ' || *value == '\t') {
                value++;
            }
            return value;
        }
        line = strstr(line, "\r\n");
    }
    return NULL;
}

/* Feed request bytes; answer every complete request. -1 = close. */
static int http_feed(conn_t *conn, const uint8_t *data, size_t length)
{
    static const char reply[] = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n"
                                "Content-Type: text/plain\r\n\r\n";
    static const char reply_close[] = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n"
                                      "Connection: close\r\n\r\n";
    while (length > 0) {
        if (conn->body_left > 0) {                      /* discard body    */
            size_t skip = (length < conn->body_left) ? length : (size_t)conn->body_left;
            conn->body_left -= skip;
            data += skip;
            length -= skip;
            continue;
        }
        size_t room = HTTP_HDR_MAX - 1 - conn->hdr_len;
        size_t take = (length < room) ? length : room;
        if (take == 0) {
            return -1;                                  /* header too big  */
        }
        memcpy(conn->hdr + conn->hdr_len, data, take);
        size_t old_len = conn->hdr_len;
        conn->hdr_len += take;
        conn->hdr[conn->hdr_len] = '\0';
        char *end = strstr(conn->hdr + (old_len > 3 ? old_len - 3 : 0), "\r\n\r\n");
        if (end == NULL) {
            data += take;
            length -= take;
            continue;
        }
        /* complete head: bytes of this chunk after it belong to the body */
        size_t head_len = (size_t)(end - conn->hdr) + 4;
        size_t used = head_len - old_len;
        end[2] = '\0';                                  /* keep last CRLF  */
        const char *cl = http_header(conn->hdr, "Content-Length");
        conn->body_left = (cl != NULL) ? strtoull(cl, NULL, 10) : 0;
        const char *connection = http_header(conn->hdr, "Connection");
        int close_it = connection != NULL && strncasecmp(connection, "close", 5) == 0;
        counters.http_requests++;
        conn->hdr_len = 0;
        if (close_it) {
            conn->close_after_send = 1;
            return conn_queue(conn, reply_close, sizeof(reply_close) - 1);
        }
        if (conn_queue(conn, reply, sizeof(reply) - 1) != 0) {
            return -1;
        }
        data += used;
        length -= used;
    }
    return 0;
}

/* Answer one complete MQTT packet. -1 = close the connection. */
static int mqtt_packet(conn_t *conn)
{
    uint8_t type = conn->m_first >> 4;
    uint32_t kept = (conn->m_len < MQTT_KEEP) ? conn->m_len : MQTT_KEEP;
    const uint8_t *p = conn->m_keep;
    counters.mqtt_packets++;
    switch (type) {
    case 1: {                                            /* CONNECT         */
        static const uint8_t connack[] = { 0x20, 0x02, 0x00, 0x00 };
        return conn_queue(conn, connack, sizeof(connack));
    }
    case 3: {                                            /* PUBLISH         */
        int qos = (conn->m_first >> 1) & 3;
        if (qos == 0 || kept < 2) {
            return 0;
        }
        uint32_t topic_len = ((uint32_t)p[0] << 8) | p[1];
        if (2 + topic_len + 2 > kept) {
            return 0;                                    /* id not kept     */
        }
        uint8_t ack[4] = { (uint8_t)(qos == 1 ? 0x40 : 0x50), 0x02,
                           p[2 + topic_len], p[3 + topic_len] };
        return conn_queue(conn, ack, sizeof(ack));
    }
    case 6:                                              /* PUBREL          */
        if (kept >= 2) {
            uint8_t comp[4] = { 0x70, 0x02, p[0], p[1] };
            return conn_queue(conn, comp, sizeof(comp));
        }
        return 0;
    case 8: {                                            /* SUBSCRIBE       */
        if (kept < 2) {
            return 0;
        }
        uint8_t ack[3 + 64];
        size_t filters = 0, at = 2;
        while (at + 2 <= kept && filters < 64) {
            size_t len = ((size_t)p[at] << 8) | p[at + 1];
            at += 2 + len + 1;
            if (at > kept) {
                break;
            }
            ack[4 + filters] = 0;                        /* granted QoS 0   */
            filters++;
        }
        if (filters == 0) {
            filters = 1;
            ack[4] = 0;
        }
        ack[0] = 0x90;
        ack[1] = (uint8_t)(2 + filters);
        ack[2] = p[0];
        ack[3] = p[1];
        return conn_queue(conn, ack, 4 + filters);
    }
    case 10:                                             /* UNSUBSCRIBE     */
        if (kept >= 2) {
            uint8_t ack[4] = { 0xB0, 0x02, p[0], p[1] };
            return conn_queue(conn, ack, sizeof(ack));
        }
        return 0;
    case 12: {                                           /* PINGREQ         */
        static const uint8_t pong[] = { 0xD0, 0x00 };
        return conn_queue(conn, pong, sizeof(pong));
    }
    case 14:                                             /* DISCONNECT      */
        return -1;
    default:
        return 0;
    }
}

/* Feed MQTT bytes through the fixed-header / body state machine. */
static int mqtt_feed(conn_t *conn, const uint8_t *data, size_t length)
{
    for (size_t index = 0; index < length; index++) {
        uint8_t byte = data[index];
        if (conn->m_state == 0) {
            conn->m_first = byte;
            conn->m_len = 0;
            conn->m_len_bytes = 0;
            conn->m_got = 0;
            conn->m_state = 1;
        } else if (conn->m_state == 1) {
            conn->m_len |= (uint32_t)(byte & 0x7F) << (7 * conn->m_len_bytes);
            conn->m_len_bytes++;
            if (byte & 0x80) {
                if (conn->m_len_bytes >= 4) {
                    return -1;                           /* malformed       */
                }
                continue;
            }
            if (conn->m_len == 0) {
                conn->m_state = 0;
                if (mqtt_packet(conn) != 0) {
                    return -1;
                }
            } else {
                conn->m_state = 2;
            }
        } else {
            /* body: keep the start, skip the rest in one step */
            size_t want = conn->m_len - conn->m_got;
            size_t have = length - index;
            size_t take = (have < want) ? have : want;
            for (size_t k = 0; k < take; k++) {
                if (conn->m_got + k < MQTT_KEEP) {
                    conn->m_keep[conn->m_got + k] = data[index + k];
                }
            }
            conn->m_got += (uint32_t)take;
            index += take - 1;
            if (conn->m_got == conn->m_len) {
                conn->m_state = 0;
                if (mqtt_packet(conn) != 0) {
                    return -1;
                }
            }
        }
    }
    return 0;
}

/* Read everything available. Returns -1 when the connection must close. */
static int conn_read(conn_t *conn, uint8_t *buf)
{
    for (;;) {
        ssize_t got = recv(conn->fd, buf, RECV_CHUNK, 0);
        if (got > 0) {
            counters.tcp_bytes += (uint64_t)got;
            int rc = 0;
            if (conn->proto == PROTO_HTTP) {
                rc = http_feed(conn, buf, (size_t)got);
            } else if (conn->proto == PROTO_MQTT) {
                rc = mqtt_feed(conn, buf, (size_t)got);
            }
            if (rc != 0 || conn_flush(conn) != 0) {
                return -1;
            }
            if (conn->close_after_send && conn->out_len == 0) {
                return -1;
            }
            continue;
        }
        if (got == 0) {
            return -1;                                   /* peer closed     */
        }
        if (errno == EINTR) {
            continue;
        }
        return (errno == EAGAIN || errno == EWOULDBLOCK) ? 0 : -1;
    }
}

static void print_counters(const char *when)
{
    printf("bench_sink %s: tcp %llu conns (%zu open) %llu bytes, http %llu req, "
           "mqtt %llu pkts, udp %llu dgrams %llu bytes\n", when,
           (unsigned long long)counters.tcp_accepted, conn_count,
           (unsigned long long)counters.tcp_bytes,
           (unsigned long long)counters.http_requests,
           (unsigned long long)counters.mqtt_packets,
           (unsigned long long)counters.udp_datagrams,
           (unsigned long long)counters.udp_bytes);
    fflush(stdout);
}

/* ================================================================ main == */
int main(int argc, char **argv)
{
    int tcp_ports[MAX_PORTS], udp_ports[MAX_PORTS], http_ports[MAX_PORTS], mqtt_ports[MAX_PORTS];
    int n_tcp = parse_ports("1883,8080", tcp_ports);
    int n_udp = parse_ports("5555", udp_ports);
    int n_http = parse_ports("8080", http_ports);
    int n_mqtt = parse_ports("1883", mqtt_ports);
    const char *bind_addr = "0.0.0.0";
    long stats_every = 0;
    int option;
    while ((option = getopt(argc, argv, "t:u:b:H:m:s:qh")) != -1) {
        int *target = NULL, *count = NULL;
        switch (option) {
        case 't': target = tcp_ports;  count = &n_tcp;  break;
        case 'u': target = udp_ports;  count = &n_udp;  break;
        case 'H': target = http_ports; count = &n_http; break;
        case 'm': target = mqtt_ports; count = &n_mqtt; break;
        case 'b': bind_addr = optarg; break;
        case 's': stats_every = strtol(optarg, NULL, 10); break;
        case 'q': quiet = 1; break;
        default:
            fprintf(stderr, "usage: bench_sink [-t 1883,8080] [-u 5555] [-b ADDR] "
                    "[-H 8080] [-m 1883] [-s SEC] [-q]\n");
            return option == 'h' ? 0 : 2;
        }
        if (target != NULL && (*count = parse_ports(optarg, target)) < 0) {
            fprintf(stderr, "bench_sink: bad port list \"%s\"\n", optarg);
            return 2;
        }
    }

    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = on_stop;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGINT, &action, NULL) == -1 || sigaction(SIGTERM, &action, NULL) == -1) {
        perror("bench_sink: sigaction");
        return 1;
    }
    action.sa_handler = SIG_IGN;
    if (sigaction(SIGPIPE, &action, NULL) == -1) {
        perror("bench_sink: sigaction(SIGPIPE)");
        return 1;
    }

    int listen_fd[MAX_PORTS * 2];
    int listen_port[MAX_PORTS * 2];
    int listen_udp[MAX_PORTS * 2];
    int n_listen = 0;
    for (int index = 0; index < n_tcp; index++) {
        int fd = open_listener(SOCK_STREAM, bind_addr, tcp_ports[index]);
        if (fd == -1) {
            return 1;
        }
        listen_fd[n_listen] = fd;
        listen_port[n_listen] = tcp_ports[index];
        listen_udp[n_listen++] = 0;
    }
    for (int index = 0; index < n_udp; index++) {
        int fd = open_listener(SOCK_DGRAM, bind_addr, udp_ports[index]);
        if (fd == -1) {
            return 1;
        }
        listen_fd[n_listen] = fd;
        listen_port[n_listen] = udp_ports[index];
        listen_udp[n_listen++] = 1;
    }
    if (n_listen == 0) {
        fprintf(stderr, "bench_sink: no ports to listen on\n");
        return 2;
    }
    if (!quiet) {
        for (int index = 0; index < n_listen; index++) {
            int port = listen_port[index];
            printf("bench_sink: %s:%d/%s %s\n", bind_addr, port, listen_udp[index] ? "udp" : "tcp",
                   listen_udp[index] ? "discard" :
                   in_list(port, http_ports, n_http) ? "http 200" :
                   in_list(port, mqtt_ports, n_mqtt) ? "mqtt ack" : "discard");
        }
        fflush(stdout);
    }

    uint8_t *buf = malloc(RECV_CHUNK);
    struct pollfd *pfds = NULL;
    size_t pfd_cap = 0;
    if (buf == NULL) {
        fprintf(stderr, "bench_sink: out of memory\n");
        return 1;
    }
    time_t last_stats = time(NULL);

    while (!stop_requested) {
        size_t need = (size_t)n_listen + conn_count;
        if (need > pfd_cap) {
            struct pollfd *grown = realloc(pfds, need * 2 * sizeof(*pfds));
            if (grown == NULL) {
                fprintf(stderr, "bench_sink: out of memory\n");
                break;
            }
            pfds = grown;
            pfd_cap = need * 2;
        }
        for (int index = 0; index < n_listen; index++) {
            pfds[index].fd = listen_fd[index];
            pfds[index].events = POLLIN;
            pfds[index].revents = 0;
        }
        size_t polled_conns = conn_count;
        for (size_t index = 0; index < polled_conns; index++) {
            struct pollfd *pfd = &pfds[n_listen + index];
            pfd->fd = conns[index]->fd;
            pfd->events = POLLIN | (conns[index]->out_len > 0 ? POLLOUT : 0);
            pfd->revents = 0;
        }
        int ready = poll(pfds, (nfds_t)(n_listen + polled_conns), 1000);
        if (ready == -1) {
            if (errno == EINTR) {
                continue;
            }
            perror("bench_sink: poll");
            break;
        }
        /* connections first (indices stay valid: close swaps from the end,
         * so walk backwards) */
        for (size_t index = polled_conns; index-- > 0;) {
            short revents = pfds[n_listen + index].revents;
            if (revents == 0) {
                continue;
            }
            conn_t *conn = conns[index];
            int rc = 0;
            if (revents & POLLOUT) {
                rc = conn_flush(conn);
                if (rc == 0 && conn->close_after_send && conn->out_len == 0) {
                    rc = -1;
                }
            }
            if (rc == 0 && (revents & (POLLIN | POLLHUP | POLLERR))) {
                rc = conn_read(conn, buf);
            }
            if (rc != 0) {
                conn_close(index);
            }
        }
        for (int index = 0; index < n_listen; index++) {
            if (!(pfds[index].revents & POLLIN)) {
                continue;
            }
            if (listen_udp[index]) {
                for (;;) {
                    ssize_t got = recv(listen_fd[index], buf, RECV_CHUNK, 0);
                    if (got < 0) {
                        break;                           /* EAGAIN: drained */
                    }
                    counters.udp_datagrams++;
                    counters.udp_bytes += (uint64_t)got;
                }
                continue;
            }
            for (;;) {
                int fd = accept(listen_fd[index], NULL, NULL);
                if (fd == -1) {
                    break;                               /* EAGAIN: none    */
                }
                proto_t proto = in_list(listen_port[index], http_ports, n_http) ? PROTO_HTTP
                              : in_list(listen_port[index], mqtt_ports, n_mqtt) ? PROTO_MQTT
                              : PROTO_RAW;
                if (set_nonblocking(fd) == -1 || conn_add(fd, proto) == -1) {
                    close(fd);
                    continue;
                }
                counters.tcp_accepted++;
            }
        }
        if (stats_every > 0 && time(NULL) - last_stats >= stats_every) {
            last_stats = time(NULL);
            print_counters("stats");
        }
    }

    print_counters("total");
    while (conn_count > 0) {
        conn_close(conn_count - 1);
    }
    for (int index = 0; index < n_listen; index++) {
        close(listen_fd[index]);
    }
    free(conns);
    free(pfds);
    free(buf);
    return 0;
}
