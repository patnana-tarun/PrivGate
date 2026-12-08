/*
 * privgw_web.c  -  privgw-web
 * ----------------------------------------------------------------------------
 * The PrivGate dashboard server: a small HTTP/1.1 server that shows what the
 * gateway is doing, live, without ever touching raw data.
 *
 * Usage:   privgw-web [-p 8088] [-b 0.0.0.0] [--dev DIR] [--www DIR]
 *                     [--raw-url http://10.0.0.2:8090/raw] [--prio 10] [-v]
 *
 * Routes (docs/INTERFACES.md):
 *   GET  /               dashboard (www/index.html + assets)
 *   GET  /api/stats      contents of DEV/stats   (read fresh per request)
 *   GET  /api/recent     contents of DEV/recent  (read fresh per request)
 *   GET  /api/config     {"raw_url":"...","dev":"..."}
 *   GET  /api/policy     {"policy":"standard"}
 *   POST /api/policy     body "strict" or {"policy":"strict"}: validated
 *                        against the 3 names, then written to DEV/policy
 *
 * Only the files DEV/stats, DEV/recent and DEV/policy are ever opened in
 * DEV. DEV/clean and any raw data are never read or served (NFR-5).
 *
 * Design: one thread, poll() over non-blocking sockets, a fixed table of
 * connections, a size limit on every request and a deadline on every
 * connection, so a slow or hostile client cannot stall the dashboard.
 * HTTP/1.1 keep-alive is supported. SIGPIPE is ignored.
 *
 * The process asks for SCHED_RR priority 10 (--prio, 1..63, 0 = leave the
 * scheduling alone): below the gateway's capture (21), pipeline (20) and
 * writer (12) threads, so the dashboard can never delay the filter.
 *
 * Build (QNX):  qcc -Vgcc_ntoaarch64le -Wall -O2 -o privgw-web privgw_web.c -lsocket
 * Build (Linux): gcc -std=gnu11 -Wall -Wextra -O2 -pthread -o privgw-web privgw_web.c
 * ----------------------------------------------------------------------------
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>

#ifndef PATH_MAX
#define PATH_MAX 1024
#endif

#ifdef MSG_NOSIGNAL
#define SEND_FLAGS MSG_NOSIGNAL
#else
#define SEND_FLAGS 0
#endif

#ifdef __QNX__
#define DEFAULT_DEV_DIR "/dev/privgw"
#else
#define DEFAULT_DEV_DIR "/tmp/privgw"
#endif

#define DEFAULT_PORT        8088
#define DEFAULT_BIND        "0.0.0.0"
#define DEFAULT_RAW_URL     "http://10.0.0.2:8090/raw"
#define DEFAULT_PRIO        10

#define MAX_CONNS           64          /* open connections at once          */
#define HEADER_MAX          8192        /* request line + headers            */
#define BODY_MAX            1024        /* POST body (a policy name)         */
#define TARGET_MAX          2048        /* request target (URL)              */
#define DEV_FILE_MAX        (64 * 1024) /* DEV/stats, DEV/recent             */
#define STATIC_FILE_MAX     (4 * 1024 * 1024)
#define HEADER_TIMEOUT_MS   5000        /* whole request must arrive in this */
#define IDLE_TIMEOUT_MS     10000       /* keep-alive idle time              */
#define WRITE_TIMEOUT_MS    10000       /* response must drain in this       */
#define MAX_REQS_PER_CONN   10000

/* ------------------------------------------------------------- settings -- */

typedef struct {
    int         port;
    const char *bind_addr;
    const char *dev_dir;
    const char *raw_url;
    char        www_dir[PATH_MAX];      /* realpath of the static folder     */
    int         prio;
    int         verbose;
} web_config_t;

/* One client connection. in[] holds the request being received, out the
 * response being sent (malloc'ed, freed when sent). */
typedef struct {
    int      fd;                         /* -1 = free slot                    */
    char     in[HEADER_MAX + BODY_MAX + 1];
    size_t   in_len;
    char    *out;
    size_t   out_len;
    size_t   out_off;
    int      close_after;                /* close once out is sent            */
    int64_t  deadline_ms;
    unsigned requests;
    char     peer[64];
} conn_t;

/* A parsed request (pointers into conn_t.in, NUL-terminated in place). */
typedef struct {
    char       *method;
    char       *target;
    int         http_minor;              /* 0 = HTTP/1.0, 1 = HTTP/1.1        */
    const char *host;
    const char *origin;
    const char *connection;
    const char *body;
    size_t      body_len;
} request_t;

static web_config_t g_cfg;
static conn_t       g_conns[MAX_CONNS];
static volatile sig_atomic_t g_running = 1;

static const char *const POLICY_NAMES[] = { "lenient", "standard", "strict" };

/* ------------------------------------------------------------ utilities -- */

/* Monotonic time in milliseconds. */
static int64_t now_ms(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        return 0;
    }
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/* Log one line to stderr with a wall-clock time prefix. */
static void log_line(const char *format, ...) __attribute__((format(printf, 1, 2)));

static void log_line(const char *format, ...)
{
    char stamp[16] = "--:--:--";
    time_t now = time(NULL);
    struct tm local;
    if (localtime_r(&now, &local) != NULL) {
        if (strftime(stamp, sizeof(stamp), "%H:%M:%S", &local) == 0) {
            stamp[0] = '\0';
        }
    }
    va_list args;
    va_start(args, format);
    fprintf(stderr, "[privgw-web %s] ", stamp);
    vfprintf(stderr, format, args);
    fputc('\n', stderr);
    va_end(args);
}

/* Signal handler for SIGINT / SIGTERM: stop the main loop. */
static void handle_stop_signal(int signal_number)
{
    (void)signal_number;
    g_running = 0;
}

/* Install the signal handlers: ignore SIGPIPE (a client closing early must
 * not kill the server), stop cleanly on SIGINT/SIGTERM. Returns 0 or -1. */
static int install_signals(void)
{
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    sigemptyset(&action.sa_mask);
    action.sa_handler = SIG_IGN;
    if (sigaction(SIGPIPE, &action, NULL) != 0) {
        return -1;
    }
    action.sa_handler = handle_stop_signal;   /* no SA_RESTART: poll() wakes */
    if (sigaction(SIGINT, &action, NULL) != 0 || sigaction(SIGTERM, &action, NULL) != 0) {
        return -1;
    }
    return 0;
}

/* Ask for SCHED_RR at prio for this (only) thread; warn and go on if the
 * system refuses (Linux without privileges). */
static void apply_priority(int prio)
{
    if (prio <= 0) {
        return;
    }
    struct sched_param param;
    memset(&param, 0, sizeof(param));
    param.sched_priority = prio;
    int rc = pthread_setschedparam(pthread_self(), SCHED_RR, &param);
    if (rc != 0) {
        log_line("warning: cannot set SCHED_RR priority %d (%s); "
                 "continuing with normal scheduling", prio, strerror(rc));
    } else if (g_cfg.verbose) {
        log_line("running at SCHED_RR priority %d", prio);
    }
}

/* Parse a decimal int in [low, high]. Returns 0 and sets *out, or -1. */
static int parse_int(const char *text, int low, int high, int *out)
{
    char *end = NULL;
    errno = 0;
    long value = strtol(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || value < low || value > high) {
        return -1;
    }
    *out = (int)value;
    return 0;
}

/* 1 if name is one of the three policy names (exact, lower case). */
static int is_policy_name(const char *name)
{
    for (size_t i = 0; i < sizeof(POLICY_NAMES) / sizeof(POLICY_NAMES[0]); i++) {
        if (strcmp(name, POLICY_NAMES[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

/* Append text to buf as a JSON string body (no quotes). Returns the new
 * length, or (size_t)-1 if it did not fit. */
static size_t json_escape(char *buf, size_t size, size_t len, const char *text)
{
    for (const unsigned char *p = (const unsigned char *)text; *p != '\0'; p++) {
        char tmp[8];
        size_t n;
        if (*p == '"' || *p == '\\') {
            tmp[0] = '\\';
            tmp[1] = (char)*p;
            n = 2;
        } else if (*p < 0x20) {
            int w = snprintf(tmp, sizeof(tmp), "\\u%04x", *p);
            if (w < 0) {
                return (size_t)-1;
            }
            n = (size_t)w;
        } else {
            tmp[0] = (char)*p;
            n = 1;
        }
        if (len + n >= size) {
            return (size_t)-1;
        }
        memcpy(buf + len, tmp, n);
        len += n;
    }
    buf[len] = '\0';
    return len;
}

/* Set O_NONBLOCK on fd. Returns 0 or -1. */
static int set_nonblocking(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0 ? -1 : 0;
}

/* ------------------------------------------------------- www discovery -- */

/* Folder that holds the running binary, into out. Returns 0 or -1. */
static int exe_dir(const char *argv0, char *out, size_t size)
{
    char path[PATH_MAX];
    ssize_t n = -1;
#ifdef __QNX__
    int fd = open("/proc/self/exefile", O_RDONLY);
    if (fd >= 0) {
        n = read(fd, path, sizeof(path) - 1);
        if (close(fd) != 0) {
            n = -1;
        }
        if (n > 0 && path[n - 1] == '\n') {
            n--;
        }
    }
#else
    n = readlink("/proc/self/exe", path, sizeof(path) - 1);
#endif
    if (n > 0) {
        path[n] = '\0';
    } else if (argv0 != NULL && strchr(argv0, '/') != NULL) {
        if (realpath(argv0, path) == NULL) {
            return -1;
        }
    } else {
        return -1;
    }
    char *slash = strrchr(path, '/');
    if (slash == NULL) {
        return -1;
    }
    *slash = '\0';
    if (snprintf(out, size, "%s", path[0] != '\0' ? path : "/") >= (int)size) {
        return -1;
    }
    return 0;
}

/* 1 if dir/index.html is a regular file. */
static int has_index(const char *dir)
{
    char path[PATH_MAX];
    struct stat info;
    if (snprintf(path, sizeof(path), "%s/index.html", dir) >= (int)sizeof(path)) {
        return 0;
    }
    return stat(path, &info) == 0 && S_ISREG(info.st_mode);
}

/* Resolve the static folder: --www, else www/ next to the binary, else
 * ./privgw_web/www. Stores the realpath in g_cfg.www_dir. Returns 0 or -1. */
static int find_www(const char *option, const char *argv0)
{
    char candidates[3][PATH_MAX];
    int count = 0;
    if (option != NULL) {
        if (snprintf(candidates[count++], PATH_MAX, "%s", option) >= PATH_MAX) {
            return -1;
        }
    } else {
        char dir[PATH_MAX];
        if (exe_dir(argv0, dir, sizeof(dir)) == 0) {
            if (snprintf(candidates[count], PATH_MAX, "%s/www", dir) < PATH_MAX) {
                count++;
            }
        }
        if (snprintf(candidates[count++], PATH_MAX, "./privgw_web/www") >= PATH_MAX) {
            return -1;
        }
    }
    for (int i = 0; i < count; i++) {
        if (!has_index(candidates[i])) {
            continue;
        }
        if (realpath(candidates[i], g_cfg.www_dir) != NULL) {
            return 0;
        }
    }
    return -1;
}

/* ------------------------------------------------------------ responses -- */

/* Reason phrase for a status code. */
static const char *status_text(int status)
{
    switch (status) {
    case 200: return "OK";
    case 400: return "Bad Request";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 408: return "Request Timeout";
    case 413: return "Payload Too Large";
    case 414: return "URI Too Long";
    case 415: return "Unsupported Media Type";
    case 431: return "Request Header Fields Too Large";
    case 500: return "Internal Server Error";
    case 501: return "Not Implemented";
    case 502: return "Bad Gateway";
    case 503: return "Service Unavailable";
    case 505: return "HTTP Version Not Supported";
    default:  return "Error";
    }
}

/* Queue a complete response on c (headers + body unless head_only).
 * cache is the Cache-Control value, extra more header lines (each ending
 * in \r\n) or NULL. Returns 0, or -1 (out of memory: connection closes). */
static int queue_response(conn_t *c, int status, const char *type, const char *cache,
                          const char *extra, const char *body, size_t body_len,
                          int head_only)
{
    char head[1024];
    int n = snprintf(head, sizeof(head),
        "HTTP/1.1 %d %s\r\n"
        "Server: privgw-web\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Cache-Control: %s\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "X-Frame-Options: DENY\r\n"
        "Referrer-Policy: no-referrer\r\n"
        "Content-Security-Policy: default-src 'self'; connect-src 'self' http: https:; "
        "img-src 'self' data:; style-src 'self'; script-src 'self'; base-uri 'none'; "
        "form-action 'none'; frame-ancestors 'none'\r\n"
        "Connection: %s\r\n"
        "%s"
        "\r\n",
        status, status_text(status), type, body_len, cache,
        c->close_after ? "close" : "keep-alive", extra != NULL ? extra : "");
    if (n < 0 || n >= (int)sizeof(head)) {
        return -1;
    }
    size_t total = (size_t)n + (head_only ? 0 : body_len);
    char *out = malloc(total > 0 ? total : 1);
    if (out == NULL) {
        return -1;
    }
    memcpy(out, head, (size_t)n);
    if (!head_only && body_len > 0) {
        memcpy(out + n, body, body_len);
    }
    free(c->out);
    c->out = out;
    c->out_len = total;
    c->out_off = 0;
    return 0;
}

/* Queue a JSON response {"error":"message"}. */
static int queue_json_error(conn_t *c, int status, const char *message, int head_only)
{
    char body[512] = "{\"error\":\"";
    size_t len = json_escape(body, sizeof(body) - 4, strlen(body), message);
    if (len == (size_t)-1) {
        len = (size_t)snprintf(body, sizeof(body), "{\"error\":\"%s\"", status_text(status));
    }
    len += (size_t)snprintf(body + len, sizeof(body) - len, "\"}\n");
    if (len >= sizeof(body)) {
        len = sizeof(body) - 1;
    }
    const char *extra = status == 405 ? "Allow: GET, HEAD, POST\r\n" : NULL;
    return queue_response(c, status, "application/json; charset=utf-8", "no-store",
                          extra, body, len, head_only);
}

/* Queue a short plain-text error page (non-API paths). */
static int queue_text_error(conn_t *c, int status, int head_only)
{
    char body[128];
    int n = snprintf(body, sizeof(body), "%d %s\n", status, status_text(status));
    if (n < 0) {
        return -1;
    }
    const char *extra = status == 405 ? "Allow: GET, HEAD\r\n" : NULL;
    return queue_response(c, status, "text/plain; charset=utf-8", "no-store", extra,
                          body, (size_t)n, head_only);
}

/* ------------------------------------------------------------ DEV files -- */

/* Read DEV/name (name is one of a fixed set chosen by the code, never by
 * the client) into buf (cap bytes, NUL-terminated). Returns 0, or -1 with
 * errno set (E2BIG if the file is larger than cap - 1). */
static int read_dev_file(const char *name, char *buf, size_t cap, size_t *len_out)
{
    char path[PATH_MAX];
    if (snprintf(path, sizeof(path), "%s/%s", g_cfg.dev_dir, name) >= (int)sizeof(path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        return -1;
    }
    size_t len = 0;
    int result = 0;
    for (;;) {
        if (len == cap - 1) {
            char extra;
            ssize_t more = read(fd, &extra, 1);
            if (more > 0) {
                errno = E2BIG;
                result = -1;
            } else if (more < 0 && errno != EINTR) {
                result = -1;
            }
            break;
        }
        ssize_t got = read(fd, buf + len, cap - 1 - len);
        if (got < 0) {
            if (errno == EINTR) {
                continue;
            }
            result = -1;
            break;
        }
        if (got == 0) {
            break;
        }
        len += (size_t)got;
    }
    int saved = errno;
    if (close(fd) != 0 && result == 0) {
        return -1;
    }
    errno = saved;
    if (result != 0) {
        return -1;
    }
    buf[len] = '\0';
    *len_out = len;
    return 0;
}

/* Answer GET /api/stats or /api/recent with the fresh contents of DEV/name. */
static int serve_dev_json(conn_t *c, const char *name, int head_only)
{
    static char data[DEV_FILE_MAX + 2];
    size_t len = 0;
    char message[256];
    if (read_dev_file(name, data, DEV_FILE_MAX + 1, &len) != 0) {
        if (errno == ENOENT || errno == ENOTDIR || errno == ENXIO) {
            return queue_json_error(c, 503, "gateway not running", head_only);
        }
        if (errno == E2BIG) {
            snprintf(message, sizeof(message), "%s is larger than %d bytes", name, DEV_FILE_MAX);
            return queue_json_error(c, 502, message, head_only);
        }
        snprintf(message, sizeof(message), "cannot read %s: %s", name, strerror(errno));
        return queue_json_error(c, 500, message, head_only);
    }
    while (len > 0 && (data[len - 1] == '\n' || data[len - 1] == '\r' ||
                       data[len - 1] == ' ' || data[len - 1] == '\t' || data[len - 1] == '\0')) {
        len--;
    }
    size_t start = 0;
    while (start < len && (data[start] == ' ' || data[start] == '\n' || data[start] == '\t')) {
        start++;
    }
    if (start == len) {
        return queue_json_error(c, 503, "gateway starting (no data yet)", head_only);
    }
    if (data[start] != '{') {
        snprintf(message, sizeof(message), "%s does not hold a JSON object", name);
        return queue_json_error(c, 502, message, head_only);
    }
    data[len++] = '\n';
    return queue_response(c, 200, "application/json; charset=utf-8", "no-store", NULL,
                          data + start, len - start, head_only);
}

/* Answer GET /api/config. */
static int serve_config(conn_t *c, int head_only)
{
    char body[2 * PATH_MAX + 64] = "{\"raw_url\":\"";
    size_t len = json_escape(body, sizeof(body), strlen(body), g_cfg.raw_url);
    if (len != (size_t)-1 && len + 9 < sizeof(body)) {
        memcpy(body + len, "\",\"dev\":\"", 9);
        len = json_escape(body, sizeof(body), len + 9, g_cfg.dev_dir);
    }
    if (len == (size_t)-1 || len + 4 >= sizeof(body)) {
        return queue_json_error(c, 500, "configuration too long", head_only);
    }
    memcpy(body + len, "\"}\n", 3);
    len += 3;
    return queue_response(c, 200, "application/json; charset=utf-8", "no-store", NULL,
                          body, len, head_only);
}

/* Answer GET /api/policy with the current policy name from DEV/policy. */
static int serve_policy_get(conn_t *c, int head_only)
{
    char text[64];
    size_t len = 0;
    if (read_dev_file("policy", text, sizeof(text), &len) != 0) {
        if (errno == ENOENT || errno == ENOTDIR || errno == ENXIO) {
            return queue_json_error(c, 503, "gateway not running", head_only);
        }
        return queue_json_error(c, 500, "cannot read policy", head_only);
    }
    while (len > 0 && (text[len - 1] == '\n' || text[len - 1] == '\r' || text[len - 1] == ' ')) {
        text[--len] = '\0';
    }
    if (!is_policy_name(text)) {
        return queue_json_error(c, 502, "policy file holds an unknown name", head_only);
    }
    char body[96];
    int n = snprintf(body, sizeof(body), "{\"policy\":\"%s\"}\n", text);
    if (n < 0 || n >= (int)sizeof(body)) {
        return -1;
    }
    return queue_response(c, 200, "application/json; charset=utf-8", "no-store", NULL,
                          body, (size_t)n, head_only);
}

/* Pull the policy name out of a POST body: "strict", "strict\n",
 * {"policy":"strict"} or policy=strict. Writes at most size-1 chars into
 * name. Returns 0, or -1 if the body has none of these shapes. */
static int extract_policy_name(const char *body, size_t body_len, char *name, size_t size)
{
    char text[BODY_MAX + 1];
    if (body_len > BODY_MAX) {
        return -1;
    }
    memcpy(text, body, body_len);
    text[body_len] = '\0';
    if (strlen(text) != body_len) {
        return -1;                                  /* embedded NUL           */
    }
    char *start = text;
    while (*start == ' ' || *start == '\t' || *start == '\r' || *start == '\n') {
        start++;
    }
    char *end = start + strlen(start);
    while (end > start && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r' || end[-1] == '\n')) {
        *--end = '\0';
    }
    const char *value = start;
    size_t value_len = strlen(start);
    if (*start == '{') {
        char *key = strstr(start, "\"policy\"");
        if (key == NULL) {
            return -1;
        }
        char *p = key + 8;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
            p++;
        }
        if (*p != ':') {
            return -1;
        }
        p++;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
            p++;
        }
        if (*p != '"') {
            return -1;
        }
        value = ++p;
        char *close_quote = strchr(p, '"');
        if (close_quote == NULL) {
            return -1;
        }
        value_len = (size_t)(close_quote - p);
    } else if (strncmp(start, "policy=", 7) == 0) {
        value = start + 7;
        value_len = strlen(value);
    }
    if (value_len == 0 || value_len >= size) {
        return -1;
    }
    memcpy(name, value, value_len);
    name[value_len] = '\0';
    return 0;
}

/* Write all of text to fd. Returns 0 or -1. */
static int write_all(int fd, const char *text, size_t len)
{
    while (len > 0) {
        ssize_t n = write(fd, text, len);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        text += n;
        len -= (size_t)n;
    }
    return 0;
}

/* Write "name\n" to DEV/policy. A plain file (the Linux mirror) is replaced
 * atomically (temp file + rename); a QNX resource-manager entry, or a file
 * in a folder we cannot create files in, is written in place. The file
 * must already exist (the gateway creates it): it is never created here.
 * Returns 0, or -1 with errno set. */
static int write_policy(const char *name)
{
    char path[PATH_MAX];
    char text[32];
    struct stat info;
    int len = snprintf(text, sizeof(text), "%s\n", name);
    if (len < 0 || len >= (int)sizeof(text)) {
        errno = EINVAL;
        return -1;
    }
    if (snprintf(path, sizeof(path), "%s/policy", g_cfg.dev_dir) >= (int)sizeof(path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    if (stat(path, &info) != 0) {
        return -1;
    }
    if (S_ISREG(info.st_mode)) {
        char temp[PATH_MAX];
        if (snprintf(temp, sizeof(temp), "%s/.policy.web.%ld", g_cfg.dev_dir,
                     (long)getpid()) < (int)sizeof(temp)) {
            int fd = open(temp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (fd >= 0) {
                int ok = write_all(fd, text, (size_t)len) == 0;
                if (close(fd) != 0) {
                    ok = 0;
                }
                if (ok && rename(temp, path) == 0) {
                    return 0;
                }
                if (unlink(temp) != 0) {
                    log_line("warning: cannot remove %s: %s", temp, strerror(errno));
                }
            }
        }
    }
    /* In place: resource manager, or no permission to create the temp file. */
    int flags = O_WRONLY | (S_ISREG(info.st_mode) ? O_TRUNC : 0);
    int fd = open(path, flags);
    if (fd < 0 && (flags & O_TRUNC) && (errno == EINVAL || errno == ENOSYS)) {
        fd = open(path, O_WRONLY);
    }
    if (fd < 0) {
        return -1;
    }
    int result = write_all(fd, text, (size_t)len);
    int saved = errno;
    if (close(fd) != 0 && result == 0) {
        return -1;
    }
    errno = saved;
    return result;
}

/* 1 if the request's Origin header (if any) names the same host:port as
 * its Host header. Browsers always send Origin on cross-site POSTs, so this
 * stops another web page from switching the policy (CSRF). curl and other
 * tools send no Origin and are allowed. */
static int origin_allowed(const request_t *req)
{
    if (req->origin == NULL) {
        return 1;
    }
    if (req->host == NULL) {
        return 0;
    }
    const char *after_scheme = strstr(req->origin, "://");
    if (after_scheme == NULL) {
        return 0;
    }
    after_scheme += 3;
    return strcasecmp(after_scheme, req->host) == 0;
}

/* Answer POST /api/policy. */
static int serve_policy_post(conn_t *c, const request_t *req)
{
    char name[32];
    char message[256];
    if (!origin_allowed(req)) {
        return queue_json_error(c, 403, "cross-origin policy change refused", 0);
    }
    if (extract_policy_name(req->body, req->body_len, name, sizeof(name)) != 0 ||
        !is_policy_name(name)) {
        return queue_json_error(c, 400, "unknown policy: use lenient, standard or strict", 0);
    }
    if (write_policy(name) != 0) {
        int err = errno;
        if (err == ENOENT || err == ENOTDIR || err == ENXIO) {
            return queue_json_error(c, 503, "gateway not running", 0);
        }
        if (err == EACCES || err == EPERM || err == EROFS) {
            snprintf(message, sizeof(message),
                     "cannot write %s/policy: %s (it is writable by root only)",
                     g_cfg.dev_dir, strerror(err));
            return queue_json_error(c, 403, message, 0);
        }
        snprintf(message, sizeof(message), "cannot write %s/policy: %s",
                 g_cfg.dev_dir, strerror(err));
        return queue_json_error(c, 500, message, 0);
    }
    log_line("policy set to %s by %s", name, c->peer);
    char body[96];
    int n = snprintf(body, sizeof(body), "{\"policy\":\"%s\"}\n", name);
    if (n < 0 || n >= (int)sizeof(body)) {
        return -1;
    }
    return queue_response(c, 200, "application/json; charset=utf-8", "no-store", NULL,
                          body, (size_t)n, 0);
}

/* --------------------------------------------------------- static files -- */

/* Content type from the file name extension. */
static const char *content_type(const char *path)
{
    static const struct { const char *ext; const char *type; } types[] = {
        { ".html", "text/html; charset=utf-8" },
        { ".js",   "text/javascript; charset=utf-8" },
        { ".css",  "text/css; charset=utf-8" },
        { ".json", "application/json; charset=utf-8" },
        { ".svg",  "image/svg+xml" },
        { ".png",  "image/png" },
        { ".ico",  "image/x-icon" },
        { ".txt",  "text/plain; charset=utf-8" },
        { ".woff2", "font/woff2" },
    };
    const char *dot = strrchr(path, '.');
    if (dot != NULL && strchr(dot, '/') == NULL) {
        for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
            if (strcasecmp(dot, types[i].ext) == 0) {
                return types[i].type;
            }
        }
    }
    return "application/octet-stream";
}

/* Value of one hex digit, or -1. */
static int hex_value(char ch)
{
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

/* Percent-decode the path part of a URL into out and check it is a safe
 * relative path below the static folder: starts with '/', only
 * [A-Za-z0-9._-/] after decoding, no empty, "." or ".." segment and no
 * segment starting with '.'. A trailing '/' maps to index.html.
 * Returns 0, or the HTTP status to answer (400 / 404). */
static int clean_static_path(const char *url_path, char *out, size_t size)
{
    size_t len = 0;
    if (url_path[0] != '/') {
        return 400;
    }
    for (const char *p = url_path; *p != '\0'; p++) {
        char ch = *p;
        if (ch == '%') {
            int high = hex_value(p[1]);
            int low = high < 0 ? -1 : hex_value(p[2]);
            if (low < 0) {
                return 400;
            }
            ch = (char)(high * 16 + low);
            p += 2;
        }
        int ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                 (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-' || ch == '/';
        if (!ok) {
            return 404;                 /* includes NUL, '\\', spaces, ':'   */
        }
        if (len + 1 >= size) {
            return 404;
        }
        out[len++] = ch;
    }
    out[len] = '\0';
    if (len > 0 && out[len - 1] == '/') {
        const char *index = "index.html";
        if (len + strlen(index) + 1 > size) {
            return 404;
        }
        memcpy(out + len, index, strlen(index) + 1);
        len += strlen(index);
    }
    /* Walk the segments after the leading '/'. */
    const char *segment = out + 1;
    for (;;) {
        const char *slash = strchr(segment, '/');
        size_t seg_len = slash != NULL ? (size_t)(slash - segment) : strlen(segment);
        if (seg_len == 0 || segment[0] == '.') {
            return seg_len == 0 ? 404 : (segment[1] == '.' ? 400 : 404);
        }
        if (slash == NULL) {
            break;
        }
        segment = slash + 1;
    }
    return 0;
}

/* Answer GET / HEAD for a static file below the www folder. */
static int serve_static(conn_t *c, const char *url_path, int head_only)
{
    char rel[TARGET_MAX + 16];
    char joined[PATH_MAX];
    char real[PATH_MAX];
    int status = clean_static_path(url_path, rel, sizeof(rel));
    if (status != 0) {
        return queue_text_error(c, status, head_only);
    }
    if (snprintf(joined, sizeof(joined), "%s%s", g_cfg.www_dir, rel) >= (int)sizeof(joined)) {
        return queue_text_error(c, 404, head_only);
    }
    /* realpath() follows symlinks: the result must still be inside www. */
    if (realpath(joined, real) == NULL) {
        return queue_text_error(c, 404, head_only);
    }
    size_t root_len = strlen(g_cfg.www_dir);
    if (strncmp(real, g_cfg.www_dir, root_len) != 0 || real[root_len] != '/') {
        return queue_text_error(c, 404, head_only);
    }
    int fd = open(real, O_RDONLY);
    if (fd < 0) {
        return queue_text_error(c, 404, head_only);
    }
    struct stat info;
    char *data = NULL;
    size_t len = 0;
    int result = -2;                                   /* -2: answer 404/500 */
    if (fstat(fd, &info) == 0 && S_ISREG(info.st_mode) && info.st_size <= STATIC_FILE_MAX) {
        data = malloc((size_t)info.st_size + 1);
        if (data != NULL) {
            for (;;) {
                ssize_t got = read(fd, data + len, (size_t)info.st_size + 1 - len);
                if (got < 0 && errno == EINTR) {
                    continue;
                }
                if (got <= 0) {
                    result = got < 0 ? -2 : 0;
                    break;
                }
                len += (size_t)got;
                if (len > (size_t)info.st_size) {
                    result = -2;                       /* grew while reading  */
                    break;
                }
            }
        }
    }
    if (close(fd) != 0) {
        result = -2;
    }
    if (result == 0) {
        result = queue_response(c, 200, content_type(real), "no-cache", NULL, data, len,
                                head_only);
    } else {
        result = queue_text_error(c, 404, head_only);
    }
    free(data);
    return result;
}

/* ------------------------------------------------------- request parsing -- */

/* Offset just past the blank line that ends the header block, or 0 if the
 * block is not complete yet. Accepts CRLF and bare LF line ends. */
static size_t header_end(const char *buf, size_t len)
{
    for (size_t i = 0; i + 1 < len; i++) {
        if (buf[i] != '\n') {
            continue;
        }
        if (buf[i + 1] == '\n') {
            return i + 2;
        }
        if (buf[i + 1] == '\r' && i + 2 < len && buf[i + 2] == '\n') {
            return i + 3;
        }
    }
    return 0;
}

/* Trim spaces and tabs at both ends, in place. */
static char *trim(char *text)
{
    while (*text == ' ' || *text == '\t') {
        text++;
    }
    char *end = text + strlen(text);
    while (end > text && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r')) {
        *--end = '\0';
    }
    return text;
}

/* Route one complete request. Returns 0 (response queued) or -1. */
static int route(conn_t *c, request_t *req)
{
    int is_get = strcmp(req->method, "GET") == 0;
    int is_head = strcmp(req->method, "HEAD") == 0;
    int is_post = strcmp(req->method, "POST") == 0;
    char *query = strchr(req->target, '?');
    if (query != NULL) {
        *query = '\0';
    }
    char *fragment = strchr(req->target, '#');
    if (fragment != NULL) {
        *fragment = '\0';
    }
    const char *path = req->target;

    if (strncmp(path, "/api/", 5) == 0) {
        const char *api = path + 5;
        if (strcmp(api, "policy") == 0) {
            if (is_post) {
                return serve_policy_post(c, req);
            }
            if (is_get || is_head) {
                return serve_policy_get(c, is_head);
            }
            return queue_json_error(c, 405, "method not allowed", is_head);
        }
        int known = strcmp(api, "stats") == 0 || strcmp(api, "recent") == 0 ||
                    strcmp(api, "config") == 0;
        if (!known) {
            return queue_json_error(c, 404, "no such API route", is_head);
        }
        if (!is_get && !is_head) {
            return queue_json_error(c, 405, "method not allowed", 0);
        }
        if (strcmp(api, "config") == 0) {
            return serve_config(c, is_head);
        }
        return serve_dev_json(c, api, is_head);
    }
    if (!is_get && !is_head) {
        return queue_text_error(c, 405, 0);
    }
    return serve_static(c, path, is_head);
}

/* Try to handle one request from c->in. Returns 1 if a response was
 * queued, 0 if more bytes are needed, -1 to drop the connection. */
static int process_request(conn_t *c)
{
    size_t head_len = header_end(c->in, c->in_len);
    if (head_len == 0) {
        if (c->in_len >= HEADER_MAX) {
            c->close_after = 1;
            return queue_text_error(c, 431, 0) == 0 ? 1 : -1;
        }
        return 0;
    }
    if (head_len > HEADER_MAX) {
        c->close_after = 1;
        return queue_text_error(c, 431, 0) == 0 ? 1 : -1;
    }

    /* Parse a copy of the header block so in[] stays intact for pipelining. */
    char head[HEADER_MAX + 1];
    memcpy(head, c->in, head_len);
    head[head_len] = '\0';

    request_t req;
    memset(&req, 0, sizeof(req));
    long content_length = 0;
    int bad = 0;
    int chunked = 0;
    char *save = NULL;
    char *line = strtok_r(head, "\n", &save);
    if (line == NULL) {
        bad = 400;
    } else {
        line = trim(line);
        char *version = NULL;
        req.method = strtok_r(line, " ", &version);
        req.target = req.method != NULL ? strtok_r(NULL, " ", &version) : NULL;
        char *proto = req.target != NULL ? strtok_r(NULL, " ", &version) : NULL;
        if (req.method == NULL || req.target == NULL || proto == NULL) {
            bad = 400;
        } else if (strcmp(proto, "HTTP/1.1") == 0) {
            req.http_minor = 1;
        } else if (strcmp(proto, "HTTP/1.0") == 0) {
            req.http_minor = 0;
        } else {
            bad = strncmp(proto, "HTTP/", 5) == 0 ? 505 : 400;
        }
        if (bad == 0 && strlen(req.target) > TARGET_MAX) {
            bad = 414;
        }
    }
    while (bad == 0 && (line = strtok_r(NULL, "\n", &save)) != NULL) {
        char *colon = strchr(line, ':');
        if (colon == NULL) {
            if (trim(line)[0] == '\0') {
                break;                                       /* blank line   */
            }
            bad = 400;
            break;
        }
        *colon = '\0';
        char *value = trim(colon + 1);
        char *name = trim(line);
        if (strcasecmp(name, "Content-Length") == 0) {
            char *end = NULL;
            errno = 0;
            content_length = strtol(value, &end, 10);
            if (errno != 0 || end == value || *end != '\0' || content_length < 0) {
                bad = 400;
            } else if (content_length > BODY_MAX) {
                bad = 413;
            }
        } else if (strcasecmp(name, "Transfer-Encoding") == 0) {
            chunked = 1;
        } else if (strcasecmp(name, "Host") == 0) {
            req.host = value;
        } else if (strcasecmp(name, "Origin") == 0) {
            req.origin = value;
        } else if (strcasecmp(name, "Connection") == 0) {
            req.connection = value;
        }
    }
    if (bad == 0 && chunked) {
        bad = 501;                        /* bodies are tiny: no chunking     */
    }
    if (bad != 0) {
        c->close_after = 1;
        return queue_text_error(c, bad, 0) == 0 ? 1 : -1;
    }
    if (head_len + (size_t)content_length > c->in_len) {
        return 0;                                         /* body incomplete */
    }
    req.body = c->in + head_len;
    req.body_len = (size_t)content_length;

    /* Keep-alive: HTTP/1.1 unless "close"; HTTP/1.0 only with "keep-alive". */
    if (req.http_minor == 0) {
        c->close_after = req.connection == NULL || strcasecmp(req.connection, "keep-alive") != 0;
    } else {
        c->close_after = req.connection != NULL && strcasecmp(req.connection, "close") == 0;
    }
    if (++c->requests >= MAX_REQS_PER_CONN) {
        c->close_after = 1;
    }

    /* Copy the body out before shifting in[] (route reads req.body). */
    char body_copy[BODY_MAX + 1];
    memcpy(body_copy, req.body, req.body_len);
    body_copy[req.body_len] = '\0';
    req.body = body_copy;
    size_t used = head_len + req.body_len;
    memmove(c->in, c->in + used, c->in_len - used);
    c->in_len -= used;

    int result = route(c, &req);
    if (g_cfg.verbose) {
        log_line("%s %s %s", c->peer, req.method, req.target);
    }
    return result == 0 ? 1 : -1;
}

/* ---------------------------------------------------------- connections -- */

/* Close a connection and free its slot. */
static void conn_close(conn_t *c)
{
    if (c->fd >= 0 && close(c->fd) != 0 && g_cfg.verbose) {
        log_line("close: %s", strerror(errno));
    }
    c->fd = -1;
    free(c->out);
    c->out = NULL;
    c->out_len = c->out_off = 0;
    c->in_len = 0;
}

/* Send as much of the pending response as the socket takes. Returns 0
 * (keep the connection) or -1 (close it). */
static int conn_write(conn_t *c)
{
    while (c->out_off < c->out_len) {
        ssize_t n = send(c->fd, c->out + c->out_off, c->out_len - c->out_off, SEND_FLAGS);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return 0;
            }
            return -1;
        }
        c->out_off += (size_t)n;
    }
    free(c->out);
    c->out = NULL;
    c->out_len = c->out_off = 0;
    if (c->close_after) {
        return -1;
    }
    c->deadline_ms = now_ms() + (c->in_len > 0 ? HEADER_TIMEOUT_MS : IDLE_TIMEOUT_MS);
    /* A pipelined request may already be waiting in in[]. */
    if (c->in_len > 0) {
        int handled = process_request(c);
        if (handled < 0) {
            return -1;
        }
        if (handled > 0) {
            c->deadline_ms = now_ms() + WRITE_TIMEOUT_MS;
            return conn_write(c);
        }
    }
    return 0;
}

/* Read what the client sent and answer complete requests. Returns 0 or -1. */
static int conn_read(conn_t *c)
{
    size_t room = sizeof(c->in) - 1 - c->in_len;
    if (room == 0) {
        return -1;               /* cannot happen: limits answer before this */
    }
    ssize_t n = recv(c->fd, c->in + c->in_len, room, 0);
    if (n < 0) {
        return (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) ? 0 : -1;
    }
    if (n == 0) {
        return -1;                                       /* client closed   */
    }
    if (c->in_len == 0) {
        c->deadline_ms = now_ms() + HEADER_TIMEOUT_MS;   /* new request     */
    }
    c->in_len += (size_t)n;
    int handled = process_request(c);
    if (handled < 0) {
        return -1;
    }
    if (handled > 0) {
        c->deadline_ms = now_ms() + WRITE_TIMEOUT_MS;
        return conn_write(c);
    }
    return 0;
}

/* Accept every pending connection. Extra clients beyond MAX_CONNS get a
 * best-effort 503 and are closed. */
static void accept_clients(int listen_fd)
{
    for (;;) {
        struct sockaddr_storage addr;
        socklen_t addr_len = sizeof(addr);
        int fd = accept(listen_fd, (struct sockaddr *)&addr, &addr_len);
        if (fd < 0) {
            if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR &&
                errno != ECONNABORTED) {
                log_line("accept: %s", strerror(errno));
            }
            return;
        }
        conn_t *slot = NULL;
        for (int i = 0; i < MAX_CONNS; i++) {
            if (g_conns[i].fd < 0) {
                slot = &g_conns[i];
                break;
            }
        }
        if (slot == NULL || set_nonblocking(fd) != 0) {
            static const char busy[] = "HTTP/1.1 503 Service Unavailable\r\n"
                "Content-Length: 0\r\nConnection: close\r\n\r\n";
            if (set_nonblocking(fd) == 0 && send(fd, busy, sizeof(busy) - 1, SEND_FLAGS) < 0 &&
                g_cfg.verbose) {
                log_line("busy reply: %s", strerror(errno));
            }
            if (close(fd) != 0) {
                log_line("close: %s", strerror(errno));
            }
            continue;
        }
        slot->fd = fd;
        slot->in_len = 0;
        slot->out = NULL;
        slot->out_len = slot->out_off = 0;
        slot->close_after = 0;
        slot->requests = 0;
        slot->deadline_ms = now_ms() + HEADER_TIMEOUT_MS;
        char host[INET6_ADDRSTRLEN] = "?";
        int port = 0;
        if (addr.ss_family == AF_INET) {
            struct sockaddr_in *in4 = (struct sockaddr_in *)&addr;
            if (inet_ntop(AF_INET, &in4->sin_addr, host, sizeof(host)) == NULL) {
                strcpy(host, "?");
            }
            port = ntohs(in4->sin_port);
        } else if (addr.ss_family == AF_INET6) {
            struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)&addr;
            if (inet_ntop(AF_INET6, &in6->sin6_addr, host, sizeof(host)) == NULL) {
                strcpy(host, "?");
            }
            port = ntohs(in6->sin6_port);
        }
        snprintf(slot->peer, sizeof(slot->peer), "%s:%d", host, port);
    }
}

/* Create the listening socket on g_cfg.bind_addr:g_cfg.port. Returns the
 * fd or -1. */
static int open_listener(void)
{
    char port_text[16];
    struct addrinfo hints;
    struct addrinfo *list = NULL;
    snprintf(port_text, sizeof(port_text), "%d", g_cfg.port);
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE | AI_NUMERICSERV;
    int rc = getaddrinfo(g_cfg.bind_addr, port_text, &hints, &list);
    if (rc != 0) {
        log_line("bad bind address %s: %s", g_cfg.bind_addr, gai_strerror(rc));
        return -1;
    }
    int fd = -1;
    for (struct addrinfo *ai = list; ai != NULL; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) {
            continue;
        }
        int one = 1;
        if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0) {
            log_line("warning: SO_REUSEADDR: %s", strerror(errno));
        }
        if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 && listen(fd, 32) == 0 &&
            set_nonblocking(fd) == 0) {
            break;
        }
        log_line("cannot listen on %s:%d: %s", g_cfg.bind_addr, g_cfg.port, strerror(errno));
        if (close(fd) != 0) {
            log_line("close: %s", strerror(errno));
        }
        fd = -1;
    }
    freeaddrinfo(list);
    return fd;
}

/* The poll() loop. Returns when SIGINT/SIGTERM arrives. */
static void serve(int listen_fd)
{
    struct pollfd fds[MAX_CONNS + 1];
    int slot_of[MAX_CONNS + 1];
    while (g_running) {
        int64_t now = now_ms();
        int64_t next_deadline = now + 1000;
        int count = 0;
        fds[count].fd = listen_fd;
        fds[count].events = POLLIN;
        fds[count].revents = 0;
        slot_of[count++] = -1;
        for (int i = 0; i < MAX_CONNS; i++) {
            conn_t *c = &g_conns[i];
            if (c->fd < 0) {
                continue;
            }
            if (c->deadline_ms <= now) {
                conn_close(c);                          /* timed out        */
                continue;
            }
            if (c->deadline_ms < next_deadline) {
                next_deadline = c->deadline_ms;
            }
            fds[count].fd = c->fd;
            fds[count].events = c->out != NULL ? POLLOUT : POLLIN;
            fds[count].revents = 0;
            slot_of[count++] = i;
        }
        int timeout = (int)(next_deadline - now);
        int ready = poll(fds, (nfds_t)count, timeout > 0 ? timeout : 0);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            log_line("poll: %s", strerror(errno));
            break;
        }
        for (int k = 1; k < count; k++) {
            if (fds[k].revents == 0) {
                continue;
            }
            conn_t *c = &g_conns[slot_of[k]];
            int keep;
            if (fds[k].revents & POLLNVAL) {
                keep = -1;
            } else if (c->out != NULL) {
                keep = (fds[k].revents & (POLLOUT | POLLERR | POLLHUP)) ? conn_write(c) : 0;
            } else {
                keep = conn_read(c);                    /* also sees EOF    */
            }
            if (keep != 0) {
                conn_close(c);
            }
        }
        if (fds[0].revents & POLLIN) {
            accept_clients(listen_fd);
        }
    }
}

/* ----------------------------------------------------------------- main -- */

/* Print the command-line help to stream. */
static void usage(FILE *stream)
{
    fprintf(stream,
        "usage: privgw-web [-p PORT] [-b ADDR] [--dev DIR] [--www DIR]\n"
        "                  [--raw-url URL] [--prio P] [-v]\n"
        "  -p PORT        TCP port (default %d)\n"
        "  -b ADDR        bind address (default %s; use the bench address,\n"
        "                 e.g. 10.0.0.1, so only the bench network can reach it)\n"
        "  --dev DIR      gateway files stats/recent/policy (default %s)\n"
        "  --www DIR      dashboard files (default: www/ next to the binary,\n"
        "                 then ./privgw_web/www)\n"
        "  --raw-url URL  simulator raw view the page fetches (default %s)\n"
        "  --prio P       SCHED_RR priority 1..63, 0 = unchanged (default %d)\n"
        "  -v             log every request\n",
        DEFAULT_PORT, DEFAULT_BIND, DEFAULT_DEV_DIR, DEFAULT_RAW_URL, DEFAULT_PRIO);
}

int main(int argc, char **argv)
{
    const char *www_option = NULL;
    g_cfg.port = DEFAULT_PORT;
    g_cfg.bind_addr = DEFAULT_BIND;
    g_cfg.dev_dir = DEFAULT_DEV_DIR;
    g_cfg.raw_url = DEFAULT_RAW_URL;
    g_cfg.prio = DEFAULT_PRIO;

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        const char *value = i + 1 < argc ? argv[i + 1] : NULL;
        int takes_value = strcmp(arg, "-p") == 0 || strcmp(arg, "-b") == 0 ||
                          strcmp(arg, "--dev") == 0 || strcmp(arg, "--www") == 0 ||
                          strcmp(arg, "--raw-url") == 0 || strcmp(arg, "--prio") == 0;
        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            usage(stdout);
            return 0;
        }
        if (strcmp(arg, "-v") == 0) {
            g_cfg.verbose = 1;
            continue;
        }
        if (!takes_value) {
            fprintf(stderr, "privgw-web: unknown option %s\n", arg);
            usage(stderr);
            return 2;
        }
        if (value == NULL || value[0] == '\0') {
            fprintf(stderr, "privgw-web: %s needs a value\n", arg);
            return 2;
        }
        i++;
        if (strcmp(arg, "-p") == 0) {
            if (parse_int(value, 0, 65535, &g_cfg.port) != 0) {
                fprintf(stderr, "privgw-web: bad port %s\n", value);
                return 2;
            }
        } else if (strcmp(arg, "-b") == 0) {
            g_cfg.bind_addr = value;
        } else if (strcmp(arg, "--dev") == 0) {
            g_cfg.dev_dir = value;
        } else if (strcmp(arg, "--www") == 0) {
            www_option = value;
        } else if (strcmp(arg, "--raw-url") == 0) {
            if (strncmp(value, "http://", 7) != 0 && strncmp(value, "https://", 8) != 0) {
                fprintf(stderr, "privgw-web: --raw-url must start with http:// or https://\n");
                return 2;
            }
            g_cfg.raw_url = value;
        } else if (parse_int(value, 0, 63, &g_cfg.prio) != 0) {
            fprintf(stderr, "privgw-web: --prio must be 0..63 (NFR-6)\n");
            return 2;
        }
    }
    if (strlen(g_cfg.raw_url) > 512 || strlen(g_cfg.dev_dir) > 512) {
        fprintf(stderr, "privgw-web: --raw-url / --dev too long\n");
        return 2;
    }
    if (find_www(www_option, argv[0]) != 0) {
        fprintf(stderr, "privgw-web: no dashboard files (index.html) in %s; use --www DIR\n",
                www_option != NULL ? www_option : "www/ next to the binary or ./privgw_web/www");
        return 1;
    }
    /* Refuse to serve the gateway folder itself as static files. */
    char dev_real[PATH_MAX];
    if (realpath(g_cfg.dev_dir, dev_real) != NULL) {
        size_t dev_len = strlen(dev_real);
        if (strncmp(g_cfg.www_dir, dev_real, dev_len) == 0 &&
            (g_cfg.www_dir[dev_len] == '\0' || g_cfg.www_dir[dev_len] == '/')) {
            fprintf(stderr, "privgw-web: --www must not be inside --dev\n");
            return 1;
        }
    }
    if (install_signals() != 0) {
        fprintf(stderr, "privgw-web: cannot install signal handlers: %s\n", strerror(errno));
        return 1;
    }
    for (int i = 0; i < MAX_CONNS; i++) {
        g_conns[i].fd = -1;
    }
    int listen_fd = open_listener();
    if (listen_fd < 0) {
        return 1;
    }
    struct sockaddr_storage bound;
    socklen_t bound_len = sizeof(bound);
    int port = g_cfg.port;
    if (getsockname(listen_fd, (struct sockaddr *)&bound, &bound_len) == 0) {
        if (bound.ss_family == AF_INET) {
            port = ntohs(((struct sockaddr_in *)&bound)->sin_port);
        } else if (bound.ss_family == AF_INET6) {
            port = ntohs(((struct sockaddr_in6 *)&bound)->sin6_port);
        }
    }
    apply_priority(g_cfg.prio);
    log_line("listening on http://%s:%d/  dev=%s  www=%s  raw=%s",
             g_cfg.bind_addr, port, g_cfg.dev_dir, g_cfg.www_dir, g_cfg.raw_url);

    serve(listen_fd);

    for (int i = 0; i < MAX_CONNS; i++) {
        if (g_conns[i].fd >= 0) {
            conn_close(&g_conns[i]);
        }
    }
    if (close(listen_fd) != 0) {
        log_line("close: %s", strerror(errno));
    }
    log_line("stopped");
    return 0;
}
