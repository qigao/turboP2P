#ifndef M3_GATEWAY_TEST_HTTP_H
#define M3_GATEWAY_TEST_HTTP_H

#include "m3_gateway_chttp.h"
#include <core/clock.h>
#include <http_client/http.h>
#include <stdio.h>
#include <time.h>

enum { GATEWAY_TEST_IO_TIMEOUT_MS = 5000 };

static const char EMPTY_PAYLOAD_SHA256[] =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
static const char *const GATEWAY_TEST_H1[] = {"http/1.1"};
static const cnet_tls_server_config GATEWAY_TEST_SERVER_TLS = {
    .size = sizeof(GATEWAY_TEST_SERVER_TLS),
    .cert_file = M3_GATEWAY_TEST_TLS_DIR "/server-current-cert.pem",
    .key_file = M3_GATEWAY_TEST_TLS_DIR "/server-current-key.pem",
    .client_auth = CNET_TLS_CLIENT_AUTH_NONE, .alpn_protocols = GATEWAY_TEST_H1, .alpn_protocol_count = 1u
};

typedef struct {
    chttp_client client;
    chttp_tls_profile tls;
    char authority[32], uri[40];
    uint32_t timeout_ms;
} gateway_http_client;

typedef struct {
    chttp_method method;
    const char *target;
    const char *signed_target;
    const m3_sigv4_credential_v1_t *credential;
    const char *payload_hash;
    const void *body;
    size_t body_size;
} gateway_request;

static inline int gateway_http_client_close(gateway_http_client *http) {
    if (http->client.impl) {
        const int status = chttp_client_destroy(&http->client, GATEWAY_TEST_IO_TIMEOUT_MS);
        if (status != SALTS_OK) return status;
    }
    return http->tls.impl ? chttp_tls_profile_destroy(&http->tls) : SALTS_OK;
}

static inline int gateway_http_client_open(gateway_http_client *http, uint16_t port,
    size_t max_request_bytes, size_t max_response_bytes, uint32_t timeout_ms) {
    const cnet_tls_client_config tls = {
        .size = sizeof(tls), .ca_file = M3_GATEWAY_TEST_TLS_DIR "/ca.pem",
        .server_name = "localhost", .alpn_protocols = GATEWAY_TEST_H1, .alpn_protocol_count = 1u
    };
    const chttp_client_config config = {
        .network = {
            .backend =
#if defined(_WIN32)
                NATIVE_IO_BACKEND_IOCP,
#elif defined(__linux__)
                NATIVE_IO_BACKEND_EPOLL,
#else
                NATIVE_IO_BACKEND_KQUEUE,
#endif
            .connection_capacity = 1u, .command_capacity = 32u, .event_capacity = 32u,
            .request_capacity = 16u, .completion_batch_capacity = 8u,
            .max_send_bytes = 128u * 1024u, .receive_buffer_bytes = 16u * 1024u,
            .command_buffer_bytes = 512u * 1024u, .event_buffer_bytes = 512u * 1024u,
            .connect_timeout_ms = GATEWAY_TEST_IO_TIMEOUT_MS, .write_timeout_ms = GATEWAY_TEST_IO_TIMEOUT_MS,
            .tls_handshake_timeout_ms = GATEWAY_TEST_IO_TIMEOUT_MS,
            .tls_io_buffer_bytes = CNET_TLS_MIN_IO_BUFFER_BYTES
        },
        .request_capacity = 1u, .max_start_line_bytes = 2048u,
        .max_header_count = 32u, .max_header_bytes = 4096u,
        .max_request_body_bytes = max_request_bytes, .max_response_body_bytes = max_response_bytes,
        .max_informational_responses = 2u
    };
    snprintf(http->authority, sizeof(http->authority), "127.0.0.1:%u", (unsigned)port);
    snprintf(http->uri, sizeof(http->uri), "tls://%s", http->authority);
    http->timeout_ms = timeout_ms;
    int result = chttp_tls_profile_init(&http->tls, &tls);
    if (result != SALTS_OK) return result;
    result = chttp_client_init(&http->client, &config);
    if (result != SALTS_OK) (void)gateway_http_client_close(http);
    return result;
}

static inline int gateway_http_request(gateway_http_client *http, const gateway_request *request,
    chttp_response *response) {
    const time_t epoch = time(NULL);
    const struct tm *utc = gmtime(&epoch);
    char date[17], authorization[512];
    if (!utc || strftime(date, sizeof(date), "%Y%m%dT%H%M%SZ", utc) != 16u) return SALTS_EIO;
    const chttp_header headers[] = {
        {"x-amz-date", date}, {"x-amz-content-sha256", request->payload_hash},
        {"Authorization", authorization}
    };
    const m3_sigv4_credential_v1_t *credential = request->credential;
    if (credential && m3_sigv4_sign_request_v1(request->method == CHTTP_METHOD_PUT ? "PUT" : "GET",
            request->signed_target, NULL, request->payload_hash, credential->secret_key,
            credential->access_key, credential->region, credential->service, http->authority, date,
            authorization, sizeof(authorization)) != M3_SIGV4_OK)
        return SALTS_EINVAL;
    const chttp_options options = {
        .connection_uri = http->uri, .authority = http->authority, .target = request->target,
        .tls = &http->tls, .timeout_ms = http->timeout_ms, .protocol = CHTTP_HTTP_1_1,
        .headers = headers, .header_count = credential ? 3u : 2u,
        .body = request->body, .body_size = request->body_size
    };
    chttp_error error = {0};
    return request->method == CHTTP_METHOD_PUT ? chttp_put(&http->client, &options, response, &error) :
        chttp_get(&http->client, &options, response, &error);
}

typedef struct {
    gateway_request request;
    uint16_t port;
    size_t max_response_bytes;
    uint32_t timeout_ms;
    int result, close_result;
    chttp_response response;
} gateway_http_job;

static inline m3_chunk_store_result_t gateway_test_payload_hash(const uint8_t *body,size_t size,
    char hex[2u*M3_CHUNK_CID_DIGEST_SIZE+1u]) {
    m3_chunk_cid_v1_t cid={0};
    const m3_chunk_store_result_t result=m3_chunk_cid_calculate_v1(body,size,&cid);
    if(result!=M3_CHUNK_STORE_OK) return result;
    for(size_t i=0u;i<sizeof(cid.digest);++i)
        snprintf(hex+2u*i,3u,"%02x",(unsigned)cid.digest[i]);
    return M3_CHUNK_STORE_OK;
}

static inline void gateway_http_job_run(void *context) {
    gateway_http_job *job = context;
    gateway_http_client http = {0};
    const size_t request_limit = job->request.body_size ? job->request.body_size : 1u;
    job->result = gateway_http_client_open(&http, job->port, request_limit, job->max_response_bytes, job->timeout_ms);
    if (job->result == SALTS_OK)
        job->result = gateway_http_request(&http, &job->request, &job->response);
    job->close_result = gateway_http_client_close(&http);
}

static inline int gateway_test_wait_claim(m3_gateway_chttp_v1_t *gateway,
    m3_gateway_mesh_read_work_v1_t *work) {
    const uint64_t deadline = monotonic_ms() + GATEWAY_TEST_IO_TIMEOUT_MS;
    do {
        const int status = m3_gateway_mesh_read_claim_v1(&gateway->read_handoff, work);
        if (status != SALTS_ENOENT) return status;
        sleep_ms(1u);
    } while (monotonic_ms() < deadline);
    return SALTS_ETIMEDOUT;
}

static inline int gateway_test_poll_local_read(m3_gateway_chttp_v1_t *gateway,
    const m3_namespace_lookup_adapter_v1_t *lookup, const m3_chunk_store_v1_t *cas) {
    const uint64_t deadline = monotonic_ms() + GATEWAY_TEST_IO_TIMEOUT_MS;
    do {
        const int status = m3_gateway_chttp_poll_local_read_v1(gateway, lookup, cas);
        if (status != SALTS_ENOENT) return status;
        sleep_ms(1u);
    } while (monotonic_ms() < deadline);
    return SALTS_ETIMEDOUT;
}

#endif
