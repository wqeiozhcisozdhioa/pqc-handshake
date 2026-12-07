/* Fixed-count worker for concurrent TLS-only latency; local candidate, not approved.
 * Link only against the approved OpenSSL 3.2.1 stack. Credentials, SSL_CTX and
 * TCP establishment precede TLS timing; the first SSL_connect prepares key shares.
 * READY/GO permits /proc mapping validation before any attempted handshake.
 * A coordinator releases independent workers; this program sets no network policy.
 * Records are buffered until the worker finishes, without per-attempt archival.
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
    uint64_t tcp_start, tcp_finish, tls_start, tls_finish;
    unsigned local_port;
    int saved_errno, ssl_error, session_reused;
    long verification;
    unsigned long openssl_error;
    const char *status, *stage;
    char group[128], version[32], peer_key[128];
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
    if (!strcmp(row->status, "ok")) printf("%" PRIu64, row->tls_finish - row->tls_start); else printf("null");
    printf(",\"tcp_start_raw_ns\":%" PRIu64 ",\"tcp_finish_raw_ns\":", row->tcp_start);
    if (row->tcp_finish) printf("%" PRIu64, row->tcp_finish); else printf("null");
    printf(",\"tls_start_raw_ns\":");
    if (row->tls_start) printf("%" PRIu64, row->tls_start); else printf("null");
    printf(",\"tls_finish_raw_ns\":");
    if (row->tls_finish) printf("%" PRIu64, row->tls_finish); else printf("null");
    printf(",\"local_port\":%u,\"remote_port\":%d,\"remote_ip\":", row->local_port, port);
    quoted(address);
    printf(",\"errno\":%d,\"ssl_error\":%d,\"openssl_error\":%lu,\"verify_result\":%ld"
           ",\"session_reused\":%d,\"negotiated_group\":", row->saved_errno, row->ssl_error,
           row->openssl_error, row->verification, row->session_reused);
    if (row->group[0]) quoted(row->group); else printf("null");
    printf(",\"tls_version\":");
    if (row->version[0]) quoted(row->version); else printf("null");
    printf(",\"peer_key_algorithm\":");
    if (row->peer_key[0]) quoted(row->peer_key); else printf("null");
    puts("}");
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "--help")) {
        puts("handshake_client ADDRESS PORT CAFILE GROUP SERVERNAME FIXED_ATTEMPTS BUDGET_SECONDS ID_PREFIX");
        return 0;
    }
    if (argc != 9) { fprintf(stderr, "use --help\n"); return 2; }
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
    const int maximum = count;
    struct record *records = calloc((size_t)maximum, sizeof *records);
    if (!records) return 5;
    {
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
    printf(",\"clock\":\"CLOCK_MONOTONIC_RAW\",\"mode\":\"fixed_tls_latency\",\"timing\":\"after TCP before initial SSL_connect to verified handshake completion\",\"verify_mode\":%d,\"session_cache_mode\":%ld,\"record_capacity\":%d,\"budget_seconds\":%" PRIu64 "}\n",
           SSL_CTX_get_verify_mode(ctx), SSL_CTX_get_session_cache_mode(ctx), maximum,
           budget / UINT64_C(1000000000));
    char line[16];
    if (!fgets(line, sizeof line, stdin) || strcmp(line, "GO\n")) return 4;

    unsigned successes = 0;
    int attempts = 0, fatal = 0;
    for (int attempt = 0; attempt < maximum; ++attempt) {
        ERR_clear_error();
        SSL *ssl = SSL_new(ctx);
#ifdef __linux__
        int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
#else
        /* Syntax-only portability; non-Linux measurement exits above. */
        int fd = socket(AF_INET, SOCK_STREAM, 0);
#endif
        struct sockaddr_in local = {0};
        local.sin_family = AF_INET;
        local.sin_addr.s_addr = htonl(INADDR_ANY);
        if (!ssl || fd < 0 || bind(fd, (struct sockaddr *)&local, sizeof local)) {
            fprintf(stderr, "pre-attempt resource setup failed; preserving prior records\n");
            if (ssl) SSL_free(ssl);
            if (fd >= 0) close(fd);
            fatal = 1;
            break;
        }
        socklen_t local_len = sizeof local;
        if (getsockname(fd, (struct sockaddr *)&local, &local_len)
            || !SSL_set_fd(ssl, fd) || !SSL_set_tlsext_host_name(ssl, argv[5])
            || !SSL_set1_host(ssl, argv[5])) {
            fprintf(stderr, "pre-attempt TLS setup failed; preserving prior records\n");
            SSL_free(ssl);
            close(fd);
            fatal = 1;
            break;
        }
        const unsigned local_port = ntohs(local.sin_port);
        const uint64_t start_epoch = stamp(CLOCK_REALTIME);
        const uint64_t start = stamp(CLOCK_MONOTONIC_RAW);
        /* Total attempt budget includes TCP; primary latency excludes TCP. */
        const uint64_t deadline = start + budget;
        uint64_t tcp_finish = 0, tls_start = 0, tls_finish = 0;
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
        tcp_finish = stamp(CLOCK_MONOTONIC_RAW);
        stage = "SSL_connect";
        /* No earlier SSL handshake, early-data call, session assignment or
         * explicit key-share preparation is permitted in this worker. */
        tls_start = stamp(CLOCK_MONOTONIC_RAW);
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
            || SSL_version(ssl) != TLS1_3_VERSION) { fatal = 1; goto finished; }
        if (stamp(CLOCK_MONOTONIC_RAW) > deadline) {
            saved_errno = ETIMEDOUT; goto finished;
        }
        status = "ok";
        tls_finish = stamp(CLOCK_MONOTONIC_RAW);
        ++successes;
finished: ;
        const uint64_t finish = stamp(CLOCK_MONOTONIC_RAW);
        const uint64_t finish_epoch = stamp(CLOCK_REALTIME);
        verification = SSL_get_verify_result(ssl);
        if (saved_errno == ETIMEDOUT) status = "timeout";
        unsigned long openssl_error = ERR_peek_last_error();
        const char *negotiated = result == 1 ? SSL_group_to_name(ssl, SSL_get_negotiated_group(ssl)) : NULL;
        struct record row = { .start = start, .finish = finish, .start_epoch = start_epoch,
            .tcp_start = start, .tcp_finish = tcp_finish, .tls_start = tls_start, .tls_finish = tls_finish,
            .finish_epoch = finish_epoch, .local_port = local_port, .saved_errno = saved_errno,
            .ssl_error = ssl_error, .session_reused = SSL_session_reused(ssl), .verification = verification,
            .openssl_error = openssl_error, .status = status, .stage = stage };
        if (negotiated) snprintf(row.group, sizeof row.group, "%s", negotiated);
        if (!strcmp(status, "ok")) {
            X509 *cert = SSL_get0_peer_certificate(ssl);
            EVP_PKEY *key = cert ? X509_get0_pubkey(cert) : NULL;
            const char *key_name = key ? EVP_PKEY_get0_type_name(key) : NULL;
            snprintf(row.version, sizeof row.version, "%s", SSL_get_version(ssl));
            if (key_name) snprintf(row.peer_key, sizeof row.peer_key, "%s", key_name);
        }
        ++attempts;
        records[attempt] = row;
        /* Teardown is outside the reported bracket and cannot wait on loss. */
        /* One nonblocking close_notify write; never wait for the peer. */
        if (!strcmp(status, "ok")) (void)SSL_shutdown(ssl);
        SSL_set_quiet_shutdown(ssl, 1);
        SSL_free(ssl);
        close(fd);
        /* Security/identity failure stops the worker and is not topped up.
         * Ordinary network failures consume their fixed slots and continue. */
        if (verification != X509_V_OK || row.session_reused || fatal) { fatal = 1; break; }
    }
    for (int index = 0; index < attempts; ++index) emit(&records[index], index, argv[8], argv[1], port);
    printf("{\"event\":\"complete\",\"attempts\":%d,\"successes\":%u}\n", attempts, successes);
    free(records);
    SSL_CTX_free(ctx);
    return fatal ? 6 : 0; /* Ordinary failures remain part of the planned workload. */
}
