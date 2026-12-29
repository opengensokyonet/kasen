/* Standalone OpenSSL peer for the early-data tests. Each connection uses a
 * fresh BIO pair, but we retain the context and tickets across connections. */
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr) do {                                         \
    if (!(expr)) {                                               \
        fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr); \
        ERR_print_errors_fp(stderr);                             \
        exit(EXIT_FAILURE);                                      \
    }                                                            \
} while (0)

/* Same length-prefixed flight protocol as openssl.py. */
static void transfer(SSL *ssl, int last)
{
    BIO *out = SSL_get_wbio(ssl);
    char *data;
    long len = BIO_get_mem_data(out, &data);
    CHECK(len >= 0 && len <= INT32_MAX);
    uint32_t frame = (uint32_t)len | ((uint32_t)last << 31);
    for (int shift = 24; shift >= 0; shift -= 8)
        CHECK(putchar((frame >> shift) & 255) != EOF);
    if (len)
        CHECK(fwrite(data, len, 1, stdout) == 1);
    CHECK(fflush(stdout) == 0 && BIO_reset(out) == 1);
    if (last)
        return;

    frame = 0;
    for (int i = 0; i < 4; i++) {
        int byte = getchar();
        CHECK(byte != EOF);
        frame = (frame << 8) | byte;
    }
    unsigned char incoming[65536];
    CHECK(frame > 0 && frame <= sizeof(incoming));
    CHECK(fread(incoming, frame, 1, stdin) == 1);
    CHECK(BIO_write(SSL_get_rbio(ssl), incoming, frame) == (int)frame);
}

static void want_read(SSL *ssl, int ret)
{
    CHECK(SSL_get_error(ssl, ret) == SSL_ERROR_WANT_READ);
    transfer(ssl, 0);
}

static void receive_early(SSL *ssl, int accepted)
{
    char buf[16];
    size_t used = 0;
    for (;;) {
        size_t len;
        int ret = SSL_read_early_data(ssl, buf + used, sizeof(buf) - used, &len);
        if (ret == SSL_READ_EARLY_DATA_FINISH)
            break;
        if (ret == SSL_READ_EARLY_DATA_SUCCESS) {
            used += len;
            CHECK(used <= 5);
        } else {
            want_read(ssl, ret);
        }
    }
    CHECK(accepted ? (used == 5 && memcmp(buf, "early", 5) == 0) : used == 0);
}

static int reject(SSL *ssl, void *arg)
{
    (void)ssl;
    (void)arg;
    return 0;
}

static const unsigned char h2[] = { 2, 'h', '2' };

static int alpn(SSL *ssl, const unsigned char **out, unsigned char *len,
                const unsigned char *in, unsigned int n, void *arg)
{
    (void)ssl;
    (void)arg;
    CHECK(n >= sizeof(h2) && memcmp(in, h2, sizeof(h2)) == 0);
    *out = h2 + 1;
    *len = 2;
    return SSL_TLSEXT_ERR_OK;
}

static void exchange(SSL *ssl)
{
    char reply[8];
    int ret;
    CHECK(SSL_write(ssl, "ping", 4) == 4);
    while ((ret = SSL_read(ssl, reply, sizeof(reply))) < 0)
        want_read(ssl, ret);
    CHECK(ret == 4 && memcmp(reply, "pong", 4) == 0);
    while ((ret = SSL_read(ssl, reply, sizeof(reply))) < 0)
        want_read(ssl, ret);
    CHECK(ret == 0 && SSL_get_error(ssl, ret) == SSL_ERROR_ZERO_RETURN);
    CHECK(SSL_shutdown(ssl) == 1);
    transfer(ssl, 1);
}

int main(int argc, char **argv)
{
    CHECK(argc == 4);
    int server = strcmp(argv[1], "server") == 0;
    SSL_CTX *ctx = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
    CHECK(ctx && SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION));
    CHECK(SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION));
    CHECK(SSL_CTX_set_ciphersuites(ctx, "TLS_AES_128_GCM_SHA256"));
    CHECK(SSL_CTX_set1_groups_list(ctx, "X25519"));
    if (server) {
        CHECK(SSL_CTX_use_certificate_file(ctx, argv[2], SSL_FILETYPE_PEM));
        CHECK(SSL_CTX_use_PrivateKey_file(ctx, argv[2], SSL_FILETYPE_PEM));
        CHECK(SSL_CTX_set_max_early_data(ctx, 5));
        SSL_CTX_set_alpn_select_cb(ctx, alpn, NULL);
    } else {
        CHECK(SSL_CTX_load_verify_locations(ctx, argv[3], NULL));
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
        CHECK(SSL_CTX_set_alpn_protos(ctx, h2, sizeof(h2)) == 0);
    }

    SSL_SESSION *ticket = NULL;
    int expected[] = { SSL_EARLY_DATA_NOT_SENT, SSL_EARLY_DATA_ACCEPTED,
                       SSL_EARLY_DATA_REJECTED };
    for (int i = 0; i < 3; i++) {
        SSL *ssl = SSL_new(ctx);
        CHECK(ssl);
        SSL_set_bio(ssl, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
        CHECK(SSL_get_rbio(ssl) && SSL_get_wbio(ssl));
        if (server) {
            SSL_set_accept_state(ssl);
            if (i == 2)
                SSL_set_allow_early_data_cb(ssl, reject, NULL);
            receive_early(ssl, i == 1);
        } else {
            SSL_set_connect_state(ssl);
            CHECK(SSL_set_tlsext_host_name(ssl, "example.com"));
#if OPENSSL_VERSION_NUMBER >= 0x40000000L
            CHECK(SSL_set1_dnsname(ssl, "example.com"));
#else
            CHECK(SSL_set1_host(ssl, "example.com"));
#endif
            if (i > 0) {
                size_t sent;
                CHECK(ticket && SSL_SESSION_get_max_early_data(ticket) == 5);
                CHECK(SSL_set_session(ssl, ticket));
                SSL_SESSION_free(ticket);
                ticket = NULL;
                CHECK(SSL_write_early_data(ssl, "early", 5, &sent) && sent == 5);
            }
        }
        int ret;
        while ((ret = SSL_do_handshake(ssl)) != 1)
            want_read(ssl, ret);
        CHECK(SSL_session_reused(ssl) == (i > 0));
        CHECK(SSL_get_early_data_status(ssl) == expected[i]);
        exchange(ssl);
        if (!server && i < 2)
            ticket = SSL_get1_session(ssl);
        SSL_free(ssl);
    }
    SSL_CTX_free(ctx);
    return EXIT_SUCCESS;
}
