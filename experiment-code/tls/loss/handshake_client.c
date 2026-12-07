/* Fresh-connection TLS loss collector. No packet-loss policy is set here.
 * Link only against the approved OpenSSL 3.2.1 stack. Credentials and SSL_CTX
 * preparation precede timing; TCP connect and SSL_connect are inside timing.
 * READY/GO permits /proc mapping validation before any attempted handshake.
 */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifndef CLOCK_MONOTONIC_RAW
/* Non-Linux builds are syntax/test builds only, never accepted measurements. */
#define CLOCK_MONOTONIC_RAW CLOCK_MONOTONIC
#define NOT_RAW_CLOCK 1
#endif

static uint64_t stamp(clockid_t clock) {
    struct timespec value;
    if (clock_gettime(clock, &value)) { perror("clock_gettime"); exit(3); }
    return (uint64_t)value.tv_sec * UINT64_C(1000000000) + value.tv_nsec;
}

static void quoted(const char *text) {
    putchar('"');
    for (const unsigned char *p = (const unsigned char *)text; *p; ++p) {
        if (*p == '"' || *p == '\\') { putchar('\\'); putchar(*p); }
        else if (*p < 32) printf("\\u%04x", *p);
        else putchar(*p);
    }
    putchar('"');
}

static int wait_fd(int fd, short event, uint64_t deadline) {
    for (;;) {
        uint64_t now = stamp(CLOCK_MONOTONIC_RAW);
        if (now >= deadline) { errno = ETIMEDOUT; return 0; }
        uint64_t ms = (deadline - now + 999999) / 1000000;
        struct pollfd entry = {fd, event, 0};
        int result = poll(&entry, 1, ms > INT_MAX ? INT_MAX : (int)ms);
        if (result > 0) return 1; /* Error/hangup is diagnosed by the caller. */
        if (result == 0) { errno = ETIMEDOUT; return 0; }
        if (errno != EINTR) return 0;
    }
}

static long number(const char *input, long min, long max) {
    char *tail = NULL;
    errno = 0;
    long n = strtol(input, &tail, 10);
    if (errno || !tail || *tail || n < min || n > max) {
        fprintf(stderr, "invalid numeric argument\n"); exit(2);
    }
    return n;
}

struct record {
    uint64_t start, finish, start_epoch, finish_epoch;
    unsigned local_port;
    int saved_errno, ssl_error, session_reused;
    long verification;
    unsigned long openssl_error;
    const char *status, *stage;
    char group[128];
};

static void emit(const struct record *row, int attempt, const char *prefix,
                 const char *address, int port) {
    printf("{\"event\":\"attempt\",\"attempt_index\":%d,\"attempt_id\":", attempt);
    char id[512];
    snprintf(id, sizeof id, "%s-%06d", prefix, attempt);
    quoted(id);
    printf(",\"status\":"); quoted(row->status);
    printf(",\"stage\":"); quoted(row->stage);
    printf(",\"start_raw_ns\":%" PRIu64 ",\"finish_raw_ns\":%" PRIu64
           ",\"start_epoch_ns\":%" PRIu64 ",\"finish_epoch_ns\":%" PRIu64
           ",\"observed_elapsed_ns\":%" PRIu64 ",\"latency_ns\":",
           row->start, row->finish, row->start_epoch, row->finish_epoch, row->finish - row->start);
    if (!strcmp(row->status, "ok")) printf("%" PRIu64, row->finish - row->start); else printf("null");
    printf(",\"local_port\":%u,\"remote_port\":%d,\"remote_ip\":", row->local_port, port);
    quoted(address);
    printf(",\"errno\":%d,\"ssl_error\":%d,\"openssl_error\":%lu,\"verify_result\":%ld"
           ",\"session_reused\":%d,\"negotiated_group\":", row->saved_errno, row->ssl_error,
           row->openssl_error, row->verification, row->session_reused);
    if (row->group[0]) quoted(row->group); else printf("null");
    puts("}");
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "--help")) {
        puts("handshake_client ADDRESS PORT CAFILE GROUP SERVERNAME ATTEMPTS_OR_WINDOW_SECONDS BUDGET_SECONDS ID_PREFIX [--window]");
        return 0;
    }
    const int window = argc == 10 && !strcmp(argv[9], "--window");
    if (argc != 9 && !window) { fprintf(stderr, "use --help\n"); return 2; }
#ifndef __linux__
    fprintf(stderr, "Linux is required for measurement\n");
    return 2;
#endif
#ifdef NOT_RAW_CLOCK
    fprintf(stderr, "Linux CLOCK_MONOTONIC_RAW is required for measurement\n");
    return 2;
#endif
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, NULL, _IOLBF, 0);
    const int port = (int)number(argv[2], 1, 65535);
    const int count = (int)number(argv[6], 1, 10000);
    const int maximum = window ? 65536 : count;
    struct record *records = window ? calloc((size_t)maximum, sizeof *records) : NULL;
    if (window && !records) return 5;
    if (window) {
        /* Prefault the record pages before READY/GO, not while measuring. */
        volatile unsigned char *pages = (volatile unsigned char *)records;
        const size_t bytes = (size_t)maximum * sizeof *records;
        for (size_t offset = 0; offset < bytes; offset += 4096) pages[offset] = 0;
        pages[bytes - 1] = 0;
    }
    const uint64_t budget = (uint64_t)number(argv[7], 1, 3600) * 1000000000;
    struct sockaddr_in remote = {0};
    remote.sin_family = AF_INET;
    remote.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, argv[1], &remote.sin_addr) != 1) return 2;

    if (!OPENSSL_init_ssl(OPENSSL_INIT_LOAD_CONFIG, NULL)) return 3;
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx || !SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION)
        || !SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION)
        || !SSL_CTX_set1_groups_list(ctx, argv[4])
        || !SSL_CTX_load_verify_locations(ctx, argv[3], NULL)) {
        ERR_print_errors_fp(stderr); return 3;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL); /* Fail closed. */
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
    printf("{\"event\":\"ready\",\"pid\":%ld,\"openssl\":", (long)getpid());
    quoted(OpenSSL_version(OPENSSL_VERSION));
    printf(",\"clock\":\"CLOCK_MONOTONIC_RAW\",\"mode\":\"%s\",\"verify_mode\":%d,\"session_cache_mode\":%ld,\"record_capacity\":%d}\n",
           window ? "window" : "attempts", SSL_CTX_get_verify_mode(ctx), SSL_CTX_get_session_cache_mode(ctx), maximum);
    char line[16];
    if (!fgets(line, sizeof line, stdin) || strcmp(line, "GO\n")) return 4;

    unsigned successes = 0;
    int attempts = 0, fatal = 0;
    const uint64_t window_start_mono = window ? stamp(CLOCK_MONOTONIC) : 0;
    const uint64_t window_start_raw = window ? stamp(CLOCK_MONOTONIC_RAW) : 0;
    const uint64_t window_deadline = window ? window_start_raw + (uint64_t)count * 1000000000 : UINT64_MAX;
    for (int attempt = 0; attempt < maximum; ++attempt) {
        if (window && stamp(CLOCK_MONOTONIC_RAW) >= window_deadline) break;
        ERR_clear_error();
        SSL *ssl = SSL_new(ctx);
        int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        struct sockaddr_in local = {0};
        local.sin_family = AF_INET;
        local.sin_addr.s_addr = htonl(INADDR_ANY);
        if (!ssl || fd < 0 || bind(fd, (struct sockaddr *)&local, sizeof local)) {
            fprintf(stderr, "pre-attempt resource setup failed\n"); return 5;
        }
        socklen_t local_len = sizeof local;
        if (getsockname(fd, (struct sockaddr *)&local, &local_len)
            || !SSL_set_fd(ssl, fd) || !SSL_set_tlsext_host_name(ssl, argv[5])
            || !SSL_set1_host(ssl, argv[5])) return 5;
        const unsigned local_port = ntohs(local.sin_port);
        const uint64_t start_epoch = stamp(CLOCK_REALTIME);
        const uint64_t start = stamp(CLOCK_MONOTONIC_RAW);
        /* The window stops issuing connections at its deadline. An already
         * issued connection retains its full budget and drains before t_end. */
        const uint64_t deadline = start + budget;
        const char *status = "failed", *stage = "connect";
        int saved_errno = 0, ssl_error = 0, result = 0;
        long verification = -1;
        result = connect(fd, (struct sockaddr *)&remote, sizeof remote);
        if (result && errno == EINPROGRESS) {
            if (!wait_fd(fd, POLLOUT, deadline)) { saved_errno = errno; goto finished; }
            socklen_t size = sizeof saved_errno;
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &saved_errno, &size)) {
                saved_errno = errno; goto finished;
            }
            if (saved_errno) goto finished;
        } else if (result) { saved_errno = errno; goto finished; }
        stage = "SSL_connect";
        for (;;) {
            if (stamp(CLOCK_MONOTONIC_RAW) >= deadline) {
                saved_errno = ETIMEDOUT; goto finished;
            }
            result = SSL_connect(ssl);
            if (result == 1) { ssl_error = 0; break; }
            ssl_error = SSL_get_error(ssl, result);
            short event = ssl_error == SSL_ERROR_WANT_READ ? POLLIN :
                          ssl_error == SSL_ERROR_WANT_WRITE ? POLLOUT : 0;
            if (!event) { saved_errno = errno; goto finished; }
            if (!wait_fd(fd, event, deadline)) { saved_errno = errno; goto finished; }
        }
        stage = "verification";
        verification = SSL_get_verify_result(ssl);
        if (verification != X509_V_OK || SSL_session_reused(ssl)
            || SSL_version(ssl) != TLS1_3_VERSION) goto finished;
        if (stamp(CLOCK_MONOTONIC_RAW) > deadline) {
            saved_errno = ETIMEDOUT; goto finished;
        }
        status = "ok";
        ++successes;
finished: ;
        const uint64_t finish = stamp(CLOCK_MONOTONIC_RAW);
        const uint64_t finish_epoch = stamp(CLOCK_REALTIME);
        verification = SSL_get_verify_result(ssl);
        if (saved_errno == ETIMEDOUT) status = "timeout";
        unsigned long openssl_error = ERR_peek_last_error();
        const char *negotiated = result == 1 ? SSL_group_to_name(ssl, SSL_get_negotiated_group(ssl)) : NULL;
        struct record row = { .start = start, .finish = finish, .start_epoch = start_epoch,
            .finish_epoch = finish_epoch, .local_port = local_port, .saved_errno = saved_errno,
            .ssl_error = ssl_error, .session_reused = SSL_session_reused(ssl), .verification = verification,
            .openssl_error = openssl_error, .status = status, .stage = stage };
        if (negotiated) snprintf(row.group, sizeof row.group, "%s", negotiated);
        ++attempts;
        if (window) records[attempt] = row;
        else emit(&row, attempt, argv[8], argv[1], port);
        /* Teardown is outside the reported bracket and cannot wait on loss. */
        /* One nonblocking close_notify write; never wait for the peer. */
        if (!strcmp(status, "ok")) (void)SSL_shutdown(ssl);
        SSL_set_quiet_shutdown(ssl, 1);
        SSL_free(ssl);
        close(fd);
        /* Do not overlap Python archival/fsync work with the next handshake. */
        if (!window && attempt + 1 < count && (!fgets(line, sizeof line, stdin) || strcmp(line, "NEXT\n"))) return 4;
        if (window && (verification != X509_V_OK || row.session_reused)) { fatal = 1; break; }
    }
    const uint64_t window_finish_raw = window ? stamp(CLOCK_MONOTONIC_RAW) : 0;
    const uint64_t window_finish_mono = window ? stamp(CLOCK_MONOTONIC) : 0;
    if (window && attempts == maximum && window_finish_raw < window_deadline) fatal = 1;
    if (window) {
        for (int index = 0; index < attempts; ++index) emit(&records[index], index, argv[8], argv[1], port);
        printf("{\"event\":\"window\",\"configured_seconds\":%d,\"start_monotonic_ns\":%" PRIu64
               ",\"finish_monotonic_ns\":%" PRIu64 ",\"elapsed_ns\":%" PRIu64
               ",\"start_raw_ns\":%" PRIu64 ",\"finish_raw_ns\":%" PRIu64
               ",\"attempts\":%d,\"completed\":%u,\"fatal_gate\":%s}\n",
               count, window_start_mono, window_finish_mono, window_finish_mono - window_start_mono,
               window_start_raw, window_finish_raw, attempts, successes, fatal ? "true" : "false");
    }
    printf("{\"event\":\"complete\",\"attempts\":%d,\"successes\":%u}\n", attempts, successes);
    free(records);
    SSL_CTX_free(ctx);
    return fatal ? 6 : 0; /* Ordinary failures remain part of the planned workload. */
}
