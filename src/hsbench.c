/*
 * hsbench: measure full TLS 1.3 handshakes against a running server.
 *
 * For each of N fresh connections (no session resumption) it records the
 * wall-clock handshake time and the bytes the client sent and received on
 * the socket during the handshake. It prints one CSV line:
 *
 *   label,group,mode,n,median_ms,p95_ms,mean_ms,client_sent_B,client_recv_B
 *
 * With -r it measures resumed (PSK) handshakes instead: it gets a session
 * ticket once, then resumes with it on every connection.
 *
 * Usage:
 *   hsbench -H host -p port -g group -C cafile [-n N] [-w warmup] [-r]
 *           [-P provider_dir] [-l label]
 */
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/provider.h>
#include <openssl/ssl.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static double now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e3 + t.tv_nsec / 1e6;
}

static int cmp_double(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static void die(const char *msg) {
    fprintf(stderr, "hsbench: %s\n", msg);
    ERR_print_errors_fp(stderr);
    exit(1);
}

/* One handshake (resumed if sess != NULL). Returns elapsed ms; fills
 * sent/recv byte counts. If ticket_out != NULL, also fetches a session
 * ticket by sending one HTTP request and reading the reply. */
static double one_handshake(SSL_CTX *ctx, const char *hostport, SSL_SESSION *sess,
                            unsigned long *sent, unsigned long *recv,
                            char *group_out, size_t group_len,
                            SSL_SESSION **ticket_out) {
    BIO *bio = BIO_new_connect(hostport);
    if (bio == NULL) die("BIO_new_connect failed");
    if (BIO_do_connect(bio) <= 0) die("TCP connect failed (is the server up?)");

    SSL *ssl = SSL_new(ctx);
    if (ssl == NULL) die("SSL_new failed");
    SSL_set_bio(ssl, bio, bio);
    SSL_set_tlsext_host_name(ssl, "localhost");
    if (sess != NULL) SSL_set_session(ssl, sess);

    double t0 = now_ms();
    if (SSL_connect(ssl) != 1) die("TLS handshake failed");
    double t1 = now_ms();

    *sent = BIO_number_written(bio);
    *recv = BIO_number_read(bio);
    if (sess != NULL && !SSL_session_reused(ssl)) die("server did not resume the session");

    if (group_out != NULL) {
#if OPENSSL_VERSION_NUMBER >= 0x30200000L
        const char *g = SSL_get0_group_name(ssl);
        snprintf(group_out, group_len, "%s", g ? g : "unknown");
#else
        (void)group_len;
        group_out[0] = '\0'; /* OpenSSL < 3.2 cannot report it */
#endif
    }

    if (ticket_out != NULL) {
        const char req[] = "GET / HTTP/1.0\r\n\r\n";
        char buf[4096];
        if (SSL_write(ssl, req, (int)sizeof req - 1) <= 0) die("SSL_write failed");
        while (SSL_read(ssl, buf, sizeof buf) > 0) {}
        *ticket_out = SSL_get1_session(ssl);
        if (*ticket_out == NULL || !SSL_SESSION_is_resumable(*ticket_out))
            die("no resumable session ticket (server must send tickets)");
    }

    SSL_shutdown(ssl);
    SSL_free(ssl); /* also frees bio */
    return t1 - t0;
}

int main(int argc, char **argv) {
    const char *host = "localhost", *port = "4433", *group = NULL;
    const char *cafile = NULL, *provdir = NULL, *label = "";
    int n = 200, warmup = 10, resume = 0, opt;

    while ((opt = getopt(argc, argv, "H:p:g:C:n:w:P:l:r")) != -1) {
        switch (opt) {
        case 'H': host = optarg; break;
        case 'p': port = optarg; break;
        case 'g': group = optarg; break;
        case 'C': cafile = optarg; break;
        case 'n': n = atoi(optarg); break;
        case 'w': warmup = atoi(optarg); break;
        case 'P': provdir = optarg; break;
        case 'l': label = optarg; break;
        case 'r': resume = 1; break;
        default:
            fprintf(stderr, "usage: %s -H host -p port -g group -C cafile "
                            "[-n N] [-w warmup] [-r] [-P provider_dir] [-l label]\n",
                    argv[0]);
            return 2;
        }
    }
    if (group == NULL || cafile == NULL || n <= 0) die("need -g group, -C cafile and n > 0");

    if (provdir != NULL) {
        OSSL_PROVIDER_set_default_search_path(NULL, provdir);
        if (OSSL_PROVIDER_load(NULL, "oqsprovider") == NULL) die("cannot load oqsprovider");
    }
    if (OSSL_PROVIDER_load(NULL, "default") == NULL) die("cannot load default provider");

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL) die("SSL_CTX_new failed");
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    if (SSL_CTX_set1_groups_list(ctx, group) != 1) die("unknown group");
    if (SSL_CTX_load_verify_locations(ctx, cafile, NULL) != 1) die("cannot load CA file");
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

    char hostport[256];
    snprintf(hostport, sizeof hostport, "%s:%s", host, port);

    unsigned long sent = 0, recv = 0;
    char neg_group[128] = "";
    SSL_SESSION *sess = NULL;
    if (resume)
        one_handshake(ctx, hostport, NULL, &sent, &recv, NULL, 0, &sess);
    for (int i = 0; i < warmup; i++)
        one_handshake(ctx, hostport, sess, &sent, &recv, NULL, 0, NULL);

    double *t = malloc(sizeof(double) * (size_t)n);
    if (t == NULL) die("out of memory");
    double sum = 0;
    for (int i = 0; i < n; i++) {
        t[i] = one_handshake(ctx, hostport, sess, &sent, &recv,
                             i == 0 ? neg_group : NULL, sizeof neg_group, NULL);
        sum += t[i];
    }
    qsort(t, (size_t)n, sizeof(double), cmp_double);
    double median = t[n / 2];
    double p95 = t[(int)(0.95 * (n - 1))];

    printf("%s,%s,%s,%d,%.3f,%.3f,%.3f,%lu,%lu\n", label, neg_group[0] ? neg_group : group,
           resume ? "resumed" : "full", n, median, p95, sum / n, sent, recv);

    free(t);
    SSL_SESSION_free(sess);
    SSL_CTX_free(ctx);
    return 0;
}
