#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef SOCKET ws_sock_t;
#define WS_INVALID_SOCK INVALID_SOCKET
static void ws_close_sock(ws_sock_t s) { closesocket(s); }
static int ws_set_nonblocking(ws_sock_t s, int nb) {
  u_long mode = nb ? 1u : 0u;
  return ioctlsocket(s, FIONBIO, &mode) == 0 ? 0 : -1;
}
static int ws_would_block(void) {
  int e = WSAGetLastError();
  return e == WSAEWOULDBLOCK || e == WSAEINPROGRESS;
}
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
typedef int ws_sock_t;
#define WS_INVALID_SOCK (-1)
static void ws_close_sock(ws_sock_t s) { close(s); }
static int ws_set_nonblocking(ws_sock_t s, int nb) {
  int fl = fcntl(s, F_GETFL, 0);
  if (fl < 0) return -1;
  if (nb) fl |= O_NONBLOCK;
  else fl &= ~O_NONBLOCK;
  return fcntl(s, F_SETFL, fl) == 0 ? 0 : -1;
}
static int ws_would_block(void) {
  return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINPROGRESS;
}
#endif

#include "mesh_ws_tunnel.h"

#include <core/tlog.h>
#include <crypto/symmetric.h>
#include <crypto/tls_stream.h>
#include <threads/threads.h>

#include <ctype.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WS_GUID "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
#define WS_SUBPROTOCOL "turbop2p-noise-v2"
#define WS_MAX_FRAME_PAYLOAD 65536u
#define WS_SEND_CHUNK_BYTES 16384u
#define WS_HANDSHAKE_BUF_CAP 4096u
#define WS_MAX_SESSIONS_CAP 64u

/* =========================================================================
 * URL Parsing
 * ========================================================================= */

int mesh_ws_is_url(const char *s) {
  if (!s) return 0;
  return strncmp(s, "ws://", 5u) == 0 || strncmp(s, "wss://", 6u) == 0;
}

int mesh_ws_parse_url(const char *url, mesh_ws_url_t *out) {
  const char *p;
  const char *slash;
  const char *colon;
  size_t host_len;

  if (!url || !out) return MESH_WS_INVALID_ARG;
  memset(out, 0, sizeof(*out));
  if (strncmp(url, "wss://", 6u) == 0) {
    out->use_tls = 1;
    out->port = 443u;
    p = url + 6u;
  } else if (strncmp(url, "ws://", 5u) == 0) {
    out->use_tls = 0;
    out->port = 80u;
    p = url + 5u;
  } else {
    return MESH_WS_INVALID_ARG;
  }
  if (!*p) return MESH_WS_INVALID_ARG;

  /* Reject whitespace or control characters (header injection defense). */
  for (const char *c = url; *c; c++) {
    unsigned char ch = (unsigned char)*c;
    if (ch <= 0x20u || ch == 0x7fu) return MESH_WS_INVALID_ARG;
  }

  slash = strchr(p, '/');
  {
    const char *hostport_end = slash ? slash : (p + strlen(p));
    colon = NULL;
    for (const char *c = p; c < hostport_end; c++) {
      if (*c == ':') {
        colon = c;
        break;
      }
    }
    if (colon) {
      unsigned long pv = 0u;
      const char *pp = colon + 1u;
      if (pp >= hostport_end) return MESH_WS_INVALID_ARG;
      for (const char *c = pp; c < hostport_end; c++) {
        if (!isdigit((unsigned char)*c)) return MESH_WS_INVALID_ARG;
      }
      pv = strtoul(pp, NULL, 10);
      if (pv == 0u || pv > 65535u) return MESH_WS_INVALID_ARG;
      out->port = (uint16_t)pv;
      host_len = (size_t)(colon - p);
    } else {
      host_len = (size_t)(hostport_end - p);
    }
  }
  if (host_len == 0u || host_len >= sizeof(out->host)) return MESH_WS_INVALID_ARG;
  memcpy(out->host, p, host_len);
  out->host[host_len] = '\0';

  if (slash) {
    size_t plen = strlen(slash);
    if (plen == 0u || plen >= sizeof(out->path)) return MESH_WS_INVALID_ARG;
    memcpy(out->path, slash, plen + 1u);
  } else {
    snprintf(out->path, sizeof(out->path), "/mesh-ws");
  }
  return MESH_WS_OK;
}

/* =========================================================================
 * RFC 3174 SHA-1 (for RFC 6455 Sec-WebSocket-Accept only) & Base64
 * ========================================================================= */

static uint32_t ws_rol32(uint32_t v, unsigned n) {
  return (v << n) | (v >> (32u - n));
}

static void ws_sha1(const uint8_t *data, size_t len, uint8_t out[20]) {
  uint32_t h[5] = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u,
                   0xC3D2E1F0u};
  uint64_t bit_len = (uint64_t)len * 8u;
  size_t total = ((len + 9u + 63u) / 64u) * 64u;
  uint8_t *buf = (uint8_t *)calloc(1u, total);
  if (!buf) {
    memset(out, 0, 20u);
    return;
  }
  if (len > 0u) memcpy(buf, data, len);
  buf[len] = 0x80u;
  for (int i = 0; i < 8; i++) {
    buf[total - 1u - (size_t)i] = (uint8_t)((bit_len >> (i * 8)) & 0xffu);
  }
  for (size_t off = 0u; off < total; off += 64u) {
    uint32_t w[80];
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
    for (int i = 0; i < 16; i++) {
      const uint8_t *q = buf + off + (size_t)i * 4u;
      w[i] = ((uint32_t)q[0] << 24u) | ((uint32_t)q[1] << 16u) |
             ((uint32_t)q[2] << 8u) | (uint32_t)q[3];
    }
    for (int i = 16; i < 80; i++) {
      w[i] = ws_rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1u);
    }
    for (int i = 0; i < 80; i++) {
      uint32_t f, k;
      if (i < 20) {
        f = (b & c) | ((~b) & d);
        k = 0x5A827999u;
      } else if (i < 40) {
        f = b ^ c ^ d;
        k = 0x6ED9EBA1u;
      } else if (i < 60) {
        f = (b & c) | (b & d) | (c & d);
        k = 0x8F1BBCDCu;
      } else {
        f = b ^ c ^ d;
        k = 0xCA62C1D6u;
      }
      {
        uint32_t tmp = ws_rol32(a, 5u) + f + e + k + w[i];
        e = d;
        d = c;
        c = ws_rol32(b, 30u);
        b = a;
        a = tmp;
      }
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
  }
  free(buf);
  for (int i = 0; i < 5; i++) {
    out[i * 4 + 0] = (uint8_t)((h[i] >> 24u) & 0xffu);
    out[i * 4 + 1] = (uint8_t)((h[i] >> 16u) & 0xffu);
    out[i * 4 + 2] = (uint8_t)((h[i] >> 8u) & 0xffu);
    out[i * 4 + 3] = (uint8_t)(h[i] & 0xffu);
  }
}

static size_t ws_b64_encode(const uint8_t *in, size_t len, char *out,
                            size_t cap) {
  static const char tbl[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t pos = 0u;
  for (size_t i = 0u; i < len; i += 3u) {
    uint32_t v = ((uint32_t)in[i]) << 16u;
    if (i + 1u < len) v |= ((uint32_t)in[i + 1u]) << 8u;
    if (i + 2u < len) v |= (uint32_t)in[i + 2u];
    if (pos + 4u >= cap) break;
    out[pos++] = tbl[(v >> 18u) & 0x3fu];
    out[pos++] = tbl[(v >> 12u) & 0x3fu];
    out[pos++] = (i + 1u < len) ? tbl[(v >> 6u) & 0x3fu] : '=';
    out[pos++] = (i + 2u < len) ? tbl[v & 0x3fu] : '=';
  }
  if (pos < cap) out[pos] = '\0';
  return pos;
}

static void ws_compute_accept(const char *client_key, char out_accept[64]) {
  char concat[160];
  uint8_t digest[20];
  int n = snprintf(concat, sizeof(concat), "%s%s", client_key, WS_GUID);
  if (n <= 0 || (size_t)n >= sizeof(concat)) {
    out_accept[0] = '\0';
    return;
  }
  ws_sha1((const uint8_t *)concat, (size_t)n, digest);
  ws_b64_encode(digest, sizeof(digest), out_accept, 64u);
}

/* =========================================================================
 * Unified TCP / TLS Stream Wrapper
 * ========================================================================= */

typedef struct {
  ws_sock_t sock;
  crypto_tls_stream *tls; /* NULL => plaintext TCP */
} ws_stream_t;

static int ws_sock_send_all(ws_sock_t s, const uint8_t *data, size_t len,
                            volatile int *stop) {
  size_t off = 0u;
  while (off < len) {
    int n;
    if (stop && *stop) return -1;
    n = (int)send(s, (const char *)(data + off), (int)(len - off), 0);
    if (n > 0) {
      off += (size_t)n;
      continue;
    }
    if (n < 0 && ws_would_block()) {
      fd_set wfds;
      struct timeval tv;
      FD_ZERO(&wfds);
      FD_SET(s, &wfds);
      tv.tv_sec = 0;
      tv.tv_usec = 50000;
      if (select((int)s + 1, NULL, &wfds, NULL, &tv) < 0) return -1;
      continue;
    }
    return -1;
  }
  return 0;
}

static int ws_tls_flush_cipher(ws_stream_t *st, volatile int *stop) {
  uint8_t cbuf[4096];
  if (!st->tls) return 0;
  for (;;) {
    size_t out_n = 0u;
    int rc = crypto_tls_stream_take_cipher(st->tls, cbuf, sizeof(cbuf), &out_n);
    if (rc != CRYPTO_TLS_STREAM_OK || out_n == 0u) break;
    if (ws_sock_send_all(st->sock, cbuf, out_n, stop) != 0) return -1;
  }
  return 0;
}

static int ws_stream_tls_handshake(ws_stream_t *st, volatile int *stop) {
  uint8_t cbuf[4096];
  if (!st->tls) return 0;
  for (int iter = 0; iter < 512; iter++) {
    bool done = false;
    int hrc;
    if (stop && *stop) return -1;
    hrc = crypto_tls_stream_handshake(st->tls, &done);
    if (ws_tls_flush_cipher(st, stop) != 0) return -1;
    if (hrc != CRYPTO_TLS_STREAM_OK) return -1;
    if (done) return crypto_tls_stream_handshake_complete(st->tls) ? 0 : -1;

    /* Wait for cipher bytes from peer */
    {
      fd_set rfds;
      struct timeval tv;
      int sr;
      FD_ZERO(&rfds);
      FD_SET(st->sock, &rfds);
      tv.tv_sec = 0;
      tv.tv_usec = 50000;
      sr = select((int)st->sock + 1, &rfds, NULL, NULL, &tv);
      if (sr < 0) return -1;
      if (sr == 0) continue;
      {
        int n = (int)recv(st->sock, (char *)cbuf, sizeof(cbuf), 0);
        if (n <= 0) {
          if (n < 0 && ws_would_block()) continue;
          return -1;
        }
        if (crypto_tls_stream_feed_cipher(st->tls, cbuf, (size_t)n) !=
            CRYPTO_TLS_STREAM_OK)
          return -1;
      }
    }
  }
  return -1;
}

static int ws_stream_write_all(ws_stream_t *st, const uint8_t *data, size_t len,
                               volatile int *stop) {
  if (!st->tls) {
    return ws_sock_send_all(st->sock, data, len, stop);
  }
  {
    size_t off = 0u;
    while (off < len) {
      size_t chunk = len - off;
      bool done = false;
      if (chunk > 8192u) chunk = 8192u;
      while (!done) {
        int rc;
        if (stop && *stop) return -1;
        rc = crypto_tls_stream_write(st->tls, data + off, chunk, &done);
        if (ws_tls_flush_cipher(st, stop) != 0) return -1;
        if (rc != CRYPTO_TLS_STREAM_OK) return -1;
      }
      off += chunk;
    }
  }
  return 0;
}

/* Non-blocking read into `out`. Returns >0 bytes read, 0 if would-block, -1 on EOF/error. */
static int ws_stream_read_nb(ws_stream_t *st, uint8_t *out, size_t cap) {
  if (!st->tls) {
    int n = (int)recv(st->sock, (char *)out, (int)cap, 0);
    if (n > 0) return n;
    if (n < 0 && ws_would_block()) return 0;
    return -1;
  }
  /* First try draining any plaintext/control records already buffered inside TLS engine. */
  for (int i = 0; i < 8; i++) {
    size_t got = 0u;
    bool peer_closed = false;
    int rc = crypto_tls_stream_read(st->tls, out, cap, &got, &peer_closed);
    (void)ws_tls_flush_cipher(st, NULL);
    if (rc == CRYPTO_TLS_STREAM_OK && got > 0u) return (int)got;
    if (peer_closed || rc == CRYPTO_TLS_STREAM_EOF) return -1;
    if (rc == CRYPTO_TLS_STREAM_EBUSY) break;
    if (rc != CRYPTO_TLS_STREAM_OK) return -1;
  }
  /* Pull ciphertext from non-blocking socket and feed TLS engine. */
  {
    uint8_t cbuf[8192];
    int n = (int)recv(st->sock, (char *)cbuf, sizeof(cbuf), 0);
    if (n < 0 && ws_would_block()) return 0;
    if (n <= 0) return -1;
    if (crypto_tls_stream_feed_cipher(st->tls, cbuf, (size_t)n) !=
        CRYPTO_TLS_STREAM_OK)
      return -1;
    for (int i = 0; i < 8; i++) {
      size_t got = 0u;
      bool peer_closed = false;
      int rc = crypto_tls_stream_read(st->tls, out, cap, &got, &peer_closed);
      (void)ws_tls_flush_cipher(st, NULL);
      if (rc == CRYPTO_TLS_STREAM_OK && got > 0u) return (int)got;
      if (peer_closed || rc == CRYPTO_TLS_STREAM_EOF) return -1;
      if (rc == CRYPTO_TLS_STREAM_EBUSY) return 0;
      if (rc != CRYPTO_TLS_STREAM_OK) return -1;
    }
    return 0;
  }
}

/* =========================================================================
 * RFC 6455 Handshake + Framing
 * ========================================================================= */

static int ws_ci_prefix(const char *s, size_t len, const char *prefix) {
  size_t plen = strlen(prefix);
  if (len < plen) return 0;
  for (size_t i = 0u; i < plen; i++) {
    if (tolower((unsigned char)s[i]) != tolower((unsigned char)prefix[i]))
      return 0;
  }
  return 1;
}

static int ws_read_http_headers(ws_stream_t *st, char *buf, size_t cap,
                                size_t *out_hdr_end, size_t *out_total,
                                volatile int *stop) {
  size_t len = 0u;
  for (int iter = 0; iter < 400; iter++) {
    int n;
    if (stop && *stop) return -1;
    n = ws_stream_read_nb(st, (uint8_t *)(buf + len), cap - 1u - len);
    if (n < 0) return -1;
    if (n > 0) {
      len += (size_t)n;
      buf[len] = '\0';
      for (size_t i = 0u; i + 3u < len; i++) {
        if (buf[i] == '\r' && buf[i + 1u] == '\n' && buf[i + 2u] == '\r' &&
            buf[i + 3u] == '\n') {
          *out_hdr_end = i + 4u;
          *out_total = len;
          return 0;
        }
      }
      if (len + 1u >= cap) return -1;
      continue;
    }
    {
      fd_set rfds;
      struct timeval tv;
      FD_ZERO(&rfds);
      FD_SET(st->sock, &rfds);
      tv.tv_sec = 0;
      tv.tv_usec = 25000;
      if (select((int)st->sock + 1, &rfds, NULL, NULL, &tv) < 0) return -1;
    }
  }
  return -1;
}

static int ws_send_frame(ws_stream_t *st, uint8_t opcode, int mask_client,
                         const uint8_t *payload, size_t len,
                         volatile int *stop) {
  uint8_t hdr[14];
  size_t hlen = 0u;
  uint8_t mask_key[4] = {0};

  if (len > WS_MAX_FRAME_PAYLOAD) return -1;
  hdr[hlen++] = (uint8_t)(0x80u | (opcode & 0x0fu)); /* FIN=1 */
  if (len <= 125u) {
    hdr[hlen++] = (uint8_t)((mask_client ? 0x80u : 0x00u) | (uint8_t)len);
  } else if (len <= 65535u) {
    hdr[hlen++] = (uint8_t)((mask_client ? 0x80u : 0x00u) | 126u);
    hdr[hlen++] = (uint8_t)((len >> 8u) & 0xffu);
    hdr[hlen++] = (uint8_t)(len & 0xffu);
  } else {
    hdr[hlen++] = (uint8_t)((mask_client ? 0x80u : 0x00u) | 127u);
    for (int i = 7; i >= 0; i--) {
      hdr[hlen++] = (uint8_t)(((uint64_t)len >> (i * 8)) & 0xffu);
    }
  }
  if (mask_client) {
    if (salts_crypto_random(mask_key, 4u) != SALTS_CRYPTO_OK) return -1;
    memcpy(hdr + hlen, mask_key, 4u);
    hlen += 4u;
  }

  if (ws_stream_write_all(st, hdr, hlen, stop) != 0) return -1;
  if (len == 0u) return 0;

  if (!mask_client) {
    return ws_stream_write_all(st, payload, len, stop);
  }
  {
    uint8_t masked[WS_SEND_CHUNK_BYTES];
    size_t off = 0u;
    while (off < len) {
      size_t chunk = len - off;
      if (chunk > sizeof(masked)) chunk = sizeof(masked);
      for (size_t i = 0u; i < chunk; i++) {
        masked[i] = (uint8_t)(payload[off + i] ^ mask_key[(off + i) & 3u]);
      }
      if (ws_stream_write_all(st, masked, chunk, stop) != 0) return -1;
      off += chunk;
    }
  }
  return 0;
}

static int ws_client_handshake(ws_stream_t *st, const mesh_ws_url_t *url,
                               uint8_t *leftover, size_t leftover_cap,
                               size_t *out_leftover_len, volatile int *stop) {
  uint8_t key_raw[16];
  char key_b64[32];
  char expected_accept[64];
  char req[1024];
  char resp[WS_HANDSHAKE_BUF_CAP];
  size_t hdr_end = 0u;
  size_t total = 0u;
  int n;
  int status = 0;
  int accept_ok = 0;

  if (salts_crypto_random(key_raw, sizeof(key_raw)) != SALTS_CRYPTO_OK)
    return -1;
  ws_b64_encode(key_raw, sizeof(key_raw), key_b64, sizeof(key_b64));
  ws_compute_accept(key_b64, expected_accept);

  if ((url->use_tls && url->port == 443u) || (!url->use_tls && url->port == 80u)) {
    n = snprintf(req, sizeof(req),
                 "GET %s HTTP/1.1\r\n"
                 "Host: %s\r\n"
                 "Upgrade: websocket\r\n"
                 "Connection: Upgrade\r\n"
                 "Sec-WebSocket-Key: %s\r\n"
                 "Sec-WebSocket-Version: 13\r\n"
                 "Sec-WebSocket-Protocol: %s\r\n\r\n",
                 url->path, url->host, key_b64, WS_SUBPROTOCOL);
  } else {
    n = snprintf(req, sizeof(req),
                 "GET %s HTTP/1.1\r\n"
                 "Host: %s:%u\r\n"
                 "Upgrade: websocket\r\n"
                 "Connection: Upgrade\r\n"
                 "Sec-WebSocket-Key: %s\r\n"
                 "Sec-WebSocket-Version: 13\r\n"
                 "Sec-WebSocket-Protocol: %s\r\n\r\n",
                 url->path, url->host, (unsigned)url->port, key_b64,
                 WS_SUBPROTOCOL);
  }
  if (n <= 0 || (size_t)n >= sizeof(req)) return -1;
  if (ws_stream_write_all(st, (const uint8_t *)req, (size_t)n, stop) != 0)
    return -1;
  if (ws_read_http_headers(st, resp, sizeof(resp), &hdr_end, &total, stop) != 0)
    return -1;

  if (sscanf(resp, "HTTP/%*d.%*d %d", &status) != 1 || status != 101) return -1;

  {
    const char *cur = strstr(resp, "\r\n");
    const char *end = resp + hdr_end - 2u;
    if (!cur) return -1;
    cur += 2u;
    while (cur < end) {
      const char *eol = strstr(cur, "\r\n");
      size_t llen;
      if (!eol || eol > end) break;
      llen = (size_t)(eol - cur);
      if (ws_ci_prefix(cur, llen, "sec-websocket-accept:")) {
        const char *v = cur + 21u;
        size_t vlen = llen - 21u;
        while (vlen > 0u && (*v == ' ' || *v == '\t')) {
          v++;
          vlen--;
        }
        while (vlen > 0u && (v[vlen - 1u] == ' ' || v[vlen - 1u] == '\t'))
          vlen--;
        if (vlen == strlen(expected_accept) &&
            memcmp(v, expected_accept, vlen) == 0) {
          accept_ok = 1;
        }
      }
      cur = eol + 2u;
    }
  }
  if (!accept_ok) return -1;

  *out_leftover_len = 0u;
  if (total > hdr_end) {
    size_t rem = total - hdr_end;
    if (rem > leftover_cap) return -1;
    memcpy(leftover, resp + hdr_end, rem);
    *out_leftover_len = rem;
  }
  return 0;
}

static int ws_server_handshake(ws_stream_t *st, const char *expected_path,
                               uint8_t *leftover, size_t leftover_cap,
                               size_t *out_leftover_len, volatile int *stop) {
  char req[WS_HANDSHAKE_BUF_CAP];
  size_t hdr_end = 0u;
  size_t total = 0u;
  char method[16] = {0};
  char path[256] = {0};
  char ws_key[64] = {0};
  int has_upgrade_ws = 0;
  int wants_proto = 0;
  char accept_val[64];
  char resp[512];
  int rlen;

  if (ws_read_http_headers(st, req, sizeof(req), &hdr_end, &total, stop) != 0)
    return -1;
  if (sscanf(req, "%15s %255s", method, path) != 2 ||
      strcmp(method, "GET") != 0) {
    const char *bad = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n";
    (void)ws_stream_write_all(st, (const uint8_t *)bad, strlen(bad), stop);
    return -1;
  }
  if (expected_path && expected_path[0]) {
    size_t elen = strlen(expected_path);
    if (strncmp(path, expected_path, elen) != 0 ||
        (path[elen] != '\0' && path[elen] != '?')) {
      const char *nf = "HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n";
      (void)ws_stream_write_all(st, (const uint8_t *)nf, strlen(nf), stop);
      return -1;
    }
  }

  {
    const char *cur = strstr(req, "\r\n");
    const char *end = req + hdr_end - 2u;
    if (!cur) return -1;
    cur += 2u;
    while (cur < end) {
      const char *eol = strstr(cur, "\r\n");
      size_t llen;
      if (!eol || eol > end) break;
      llen = (size_t)(eol - cur);
      if (ws_ci_prefix(cur, llen, "sec-websocket-key:")) {
        const char *v = cur + 18u;
        size_t vlen = llen - 18u;
        while (vlen > 0u && (*v == ' ' || *v == '\t')) {
          v++;
          vlen--;
        }
        while (vlen > 0u && (v[vlen - 1u] == ' ' || v[vlen - 1u] == '\t'))
          vlen--;
        if (vlen > 0u && vlen < sizeof(ws_key)) {
          memcpy(ws_key, v, vlen);
          ws_key[vlen] = '\0';
        }
      } else if (ws_ci_prefix(cur, llen, "upgrade:")) {
        const char *v = cur + 8u;
        size_t vlen = llen - 8u;
        while (vlen > 0u && (*v == ' ' || *v == '\t')) {
          v++;
          vlen--;
        }
        if (ws_ci_prefix(v, vlen, "websocket")) has_upgrade_ws = 1;
      } else if (ws_ci_prefix(cur, llen, "sec-websocket-protocol:")) {
        char pval[128] = {0};
        size_t vlen = llen - 23u;
        if (vlen >= sizeof(pval)) vlen = sizeof(pval) - 1u;
        memcpy(pval, cur + 23u, vlen);
        if (strstr(pval, WS_SUBPROTOCOL) != NULL) wants_proto = 1;
      }
      cur = eol + 2u;
    }
  }
  if (!has_upgrade_ws || !ws_key[0]) {
    const char *bad = "HTTP/1.1 426 Upgrade Required\r\nUpgrade: websocket\r\nConnection: close\r\n\r\n";
    (void)ws_stream_write_all(st, (const uint8_t *)bad, strlen(bad), stop);
    return -1;
  }

  ws_compute_accept(ws_key, accept_val);
  rlen = snprintf(resp, sizeof(resp),
                  "HTTP/1.1 101 Switching Protocols\r\n"
                  "Upgrade: websocket\r\n"
                  "Connection: Upgrade\r\n"
                  "Sec-WebSocket-Accept: %s\r\n"
                  "%s%s%s\r\n",
                  accept_val,
                  wants_proto ? "Sec-WebSocket-Protocol: " : "",
                  wants_proto ? WS_SUBPROTOCOL : "",
                  wants_proto ? "\r\n" : "");
  if (rlen <= 0 || (size_t)rlen >= sizeof(resp)) return -1;
  if (ws_stream_write_all(st, (const uint8_t *)resp, (size_t)rlen, stop) != 0)
    return -1;

  *out_leftover_len = 0u;
  if (total > hdr_end) {
    size_t rem = total - hdr_end;
    if (rem > leftover_cap) return -1;
    memcpy(leftover, req + hdr_end, rem);
    *out_leftover_len = rem;
  }
  return 0;
}

/* =========================================================================
 * Bidirectional WebSocket <-> Raw TCP Session Pump
 * ========================================================================= */

static void ws_pump_session(ws_stream_t *ws_st, int is_client_role,
                            ws_sock_t tcp_sock, const uint8_t *initial_ws,
                            size_t initial_ws_len, volatile int *stop) {
  size_t ws_in_cap = WS_MAX_FRAME_PAYLOAD + 64u;
  uint8_t *ws_in = (uint8_t *)malloc(ws_in_cap);
  uint8_t tcp_buf[WS_SEND_CHUNK_BYTES];
  size_t ws_in_len = 0u;

  if (!ws_in) return;
  if (initial_ws && initial_ws_len > 0u && initial_ws_len <= ws_in_cap) {
    memcpy(ws_in, initial_ws, initial_ws_len);
    ws_in_len = initial_ws_len;
  }

  (void)ws_set_nonblocking(ws_st->sock, 1);
  (void)ws_set_nonblocking(tcp_sock, 1);

  while (!(*stop)) {
    /* 1. Process all complete WebSocket frames currently in ws_in. */
    int closed = 0;
    while (ws_in_len >= 2u) {
      uint8_t b0 = ws_in[0];
      uint8_t b1 = ws_in[1];
      uint8_t opcode = (uint8_t)(b0 & 0x0fu);
      int masked = (b1 & 0x80u) != 0u;
      uint64_t plen = (uint64_t)(b1 & 0x7fu);
      size_t hdr_len = 2u;
      if (plen == 126u) {
        if (ws_in_len < 4u) break;
        plen = ((uint64_t)ws_in[2] << 8u) | (uint64_t)ws_in[3];
        hdr_len = 4u;
      } else if (plen == 127u) {
        if (ws_in_len < 10u) break;
        plen = 0u;
        for (int i = 0; i < 8; i++) plen = (plen << 8u) | (uint64_t)ws_in[2 + i];
        hdr_len = 10u;
      }
      if (plen > WS_MAX_FRAME_PAYLOAD) {
        closed = 1;
        break;
      }
      if (masked) hdr_len += 4u;
      if (ws_in_len < hdr_len + (size_t)plen) break;

      {
        uint8_t *payload = ws_in + hdr_len;
        if (masked) {
          const uint8_t *mk = ws_in + (hdr_len - 4u);
          for (size_t i = 0u; i < (size_t)plen; i++) {
            payload[i] = (uint8_t)(payload[i] ^ mk[i & 3u]);
          }
        }
        if (opcode == 0x02u || opcode == 0x00u) {
          if (plen > 0u &&
              ws_sock_send_all(tcp_sock, payload, (size_t)plen, stop) != 0) {
            closed = 1;
            break;
          }
        } else if (opcode == 0x09u) {
          /* Ping -> reply Pong */
          if (ws_send_frame(ws_st, 0x0Au, is_client_role, payload, (size_t)plen,
                            stop) != 0) {
            closed = 1;
            break;
          }
        } else if (opcode == 0x08u) {
          /* Close */
          (void)ws_send_frame(ws_st, 0x08u, is_client_role, NULL, 0u, stop);
          closed = 1;
          break;
        }
      }
      {
        size_t consumed = hdr_len + (size_t)plen;
        if (consumed < ws_in_len) {
          memmove(ws_in, ws_in + consumed, ws_in_len - consumed);
        }
        ws_in_len -= consumed;
      }
    }
    if (closed) break;

    /* 2. Drain any immediately available TLS plaintext before sleeping in select(). */
    if (ws_st->tls && ws_in_len < ws_in_cap) {
      int n = ws_stream_read_nb(ws_st, ws_in + ws_in_len, ws_in_cap - ws_in_len);
      if (n < 0) break;
      if (n > 0) {
        ws_in_len += (size_t)n;
        continue;
      }
    }

    /* 3. Wait for readiness on either socket. */
    {
      fd_set rfds;
      struct timeval tv;
      ws_sock_t maxfd = (ws_st->sock > tcp_sock) ? ws_st->sock : tcp_sock;
      int sr;
      FD_ZERO(&rfds);
      if (ws_in_len < ws_in_cap) FD_SET(ws_st->sock, &rfds);
      FD_SET(tcp_sock, &rfds);
      tv.tv_sec = 0;
      tv.tv_usec = 20000;
      sr = select((int)maxfd + 1, &rfds, NULL, NULL, &tv);
      if (sr < 0) break;
      if (sr == 0) continue;

      if (FD_ISSET(ws_st->sock, &rfds) && ws_in_len < ws_in_cap) {
        int n = ws_stream_read_nb(ws_st, ws_in + ws_in_len, ws_in_cap - ws_in_len);
        if (n < 0) break;
        if (n > 0) ws_in_len += (size_t)n;
      }
      if (FD_ISSET(tcp_sock, &rfds)) {
        int n = (int)recv(tcp_sock, (char *)tcp_buf, sizeof(tcp_buf), 0);
        if (n < 0 && ws_would_block()) continue;
        if (n <= 0) {
          (void)ws_send_frame(ws_st, 0x08u, is_client_role, NULL, 0u, stop);
          break;
        }
        if (ws_send_frame(ws_st, 0x02u, is_client_role, tcp_buf, (size_t)n,
                          stop) != 0)
          break;
      }
    }
  }
  free(ws_in);
}

static ws_sock_t ws_tcp_connect(const char *host, uint16_t port,
                                uint32_t timeout_ms) {
  struct addrinfo hints;
  struct addrinfo *res = NULL;
  char port_s[16];
  ws_sock_t sock = WS_INVALID_SOCK;

  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  snprintf(port_s, sizeof(port_s), "%u", (unsigned)port);
  if (getaddrinfo(host, port_s, &hints, &res) != 0 || !res)
    return WS_INVALID_SOCK;

  sock = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
  if (sock == WS_INVALID_SOCK) {
    freeaddrinfo(res);
    return WS_INVALID_SOCK;
  }
  {
    int one = 1;
    setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
  }
  if (timeout_ms == 0u) timeout_ms = 8000u;
  (void)ws_set_nonblocking(sock, 1);
  if (connect(sock, res->ai_addr, (int)res->ai_addrlen) != 0) {
    if (!ws_would_block()) {
      freeaddrinfo(res);
      ws_close_sock(sock);
      return WS_INVALID_SOCK;
    }
    {
      fd_set wfds;
      struct timeval tv;
      int so_err = 0;
#ifdef _WIN32
      int slen = (int)sizeof(so_err);
#else
      socklen_t slen = (socklen_t)sizeof(so_err);
#endif
      FD_ZERO(&wfds);
      FD_SET(sock, &wfds);
      tv.tv_sec = (long)(timeout_ms / 1000u);
      tv.tv_usec = (long)((timeout_ms % 1000u) * 1000u);
      if (select((int)sock + 1, NULL, &wfds, NULL, &tv) <= 0 ||
          getsockopt(sock, SOL_SOCKET, SO_ERROR, (char *)&so_err, &slen) != 0 ||
          so_err != 0) {
        freeaddrinfo(res);
        ws_close_sock(sock);
        return WS_INVALID_SOCK;
      }
    }
  }
  freeaddrinfo(res);
  return sock;
}

static ws_sock_t ws_tcp_listen(const char *host, uint16_t port,
                               uint16_t *out_port) {
  ws_sock_t s = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in addr;
  int one = 1;
#ifdef _WIN32
  int alen = (int)sizeof(addr);
#else
  socklen_t alen = (socklen_t)sizeof(addr);
#endif
  if (s == WS_INVALID_SOCK) return WS_INVALID_SOCK;
  setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  if (!host || !host[0] || strcmp(host, "0.0.0.0") == 0) {
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
  } else if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
    ws_close_sock(s);
    return WS_INVALID_SOCK;
  }
  if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
      listen(s, 32) != 0 ||
      getsockname(s, (struct sockaddr *)&addr, &alen) != 0) {
    ws_close_sock(s);
    return WS_INVALID_SOCK;
  }
  (void)ws_set_nonblocking(s, 1);
  if (out_port) *out_port = ntohs(addr.sin_port);
  return s;
}

/* =========================================================================
 * Server Bridge (`mesh_ws_server_t`)
 * ========================================================================= */

typedef struct {
  int in_use;
  int done;
  ws_sock_t client_sock;
  struct mesh_ws_server *srv;
  sync_thread_t thread;
} ws_srv_session_t;

struct mesh_ws_server {
  ws_sock_t listen_sock;
  uint16_t bound_port;
  char ws_path[192];
  char target_host[128];
  uint16_t target_port;
  crypto_tls_stream_context *tls_ctx; /* optional direct WSS */
  uint32_t max_sessions;
  volatile int stop;
  sync_thread_t accept_thread;
  ws_srv_session_t sessions[WS_MAX_SESSIONS_CAP];
};

static void ws_srv_session_main(void *arg) {
  ws_srv_session_t *sess = (ws_srv_session_t *)arg;
  mesh_ws_server_t *srv = sess->srv;
  ws_stream_t ws_st;
  ws_sock_t upstream = WS_INVALID_SOCK;
  uint8_t leftover[WS_HANDSHAKE_BUF_CAP];
  size_t leftover_len = 0u;

  memset(&ws_st, 0, sizeof(ws_st));
  ws_st.sock = sess->client_sock;
  (void)ws_set_nonblocking(ws_st.sock, 1);

  if (srv->tls_ctx) {
    int crc = crypto_tls_stream_create(srv->tls_ctx, true, NULL,
                                       CRYPTO_TLS_STREAM_MIN_IO_BUFFER_BYTES,
                                       &ws_st.tls);
    if (crc != CRYPTO_TLS_STREAM_OK || !ws_st.tls) {
      TLOG_WARNF("ws server tls_stream_create failed: {}", crc);
      goto cleanup;
    }
    if (ws_stream_tls_handshake(&ws_st, &srv->stop) != 0) {
      TLOG_WARN("ws server tls handshake failed");
      goto cleanup;
    }
  }
  if (ws_server_handshake(&ws_st, srv->ws_path, leftover, sizeof(leftover),
                          &leftover_len, &srv->stop) != 0) {
    TLOG_WARN("ws server HTTP upgrade failed");
    goto cleanup;
  }
  upstream = ws_tcp_connect(srv->target_host, srv->target_port, 5000u);
  if (upstream == WS_INVALID_SOCK) goto cleanup;

  ws_pump_session(&ws_st, 0, upstream, leftover, leftover_len, &srv->stop);

cleanup:
  if (upstream != WS_INVALID_SOCK) ws_close_sock(upstream);
  if (ws_st.tls) crypto_tls_stream_destroy(ws_st.tls);
  ws_close_sock(ws_st.sock);
  sess->done = 1;
}

static void ws_srv_accept_main(void *arg) {
  mesh_ws_server_t *srv = (mesh_ws_server_t *)arg;
  while (!srv->stop) {
    fd_set rfds;
    struct timeval tv;
    /* Reap finished session threads */
    for (uint32_t i = 0u; i < srv->max_sessions; i++) {
      if (srv->sessions[i].in_use && srv->sessions[i].done) {
        (void)sync_thread_join(&srv->sessions[i].thread);
        sync_thread_destroy(&srv->sessions[i].thread);
        srv->sessions[i].in_use = 0;
        srv->sessions[i].done = 0;
      }
    }
    FD_ZERO(&rfds);
    FD_SET(srv->listen_sock, &rfds);
    tv.tv_sec = 0;
    tv.tv_usec = 50000;
    if (select((int)srv->listen_sock + 1, &rfds, NULL, NULL, &tv) <= 0)
      continue;
    {
      ws_sock_t cfd = accept(srv->listen_sock, NULL, NULL);
      uint32_t slot = srv->max_sessions;
      if (cfd == WS_INVALID_SOCK) continue;
      for (uint32_t i = 0u; i < srv->max_sessions; i++) {
        if (!srv->sessions[i].in_use) {
          slot = i;
          break;
        }
      }
      if (slot >= srv->max_sessions) {
        ws_close_sock(cfd);
        continue;
      }
      srv->sessions[slot].in_use = 1;
      srv->sessions[slot].done = 0;
      srv->sessions[slot].client_sock = cfd;
      srv->sessions[slot].srv = srv;
      if (sync_thread_create(&srv->sessions[slot].thread, ws_srv_session_main,
                             &srv->sessions[slot]) != 0) {
        srv->sessions[slot].in_use = 0;
        ws_close_sock(cfd);
      }
    }
  }
}

int mesh_ws_server_create(const mesh_ws_server_config_v1_t *cfg,
                          mesh_ws_server_t **out_srv) {
  mesh_ws_server_t *srv;
  if (!cfg || !out_srv || !cfg->target_host || !cfg->target_host[0] ||
      cfg->target_port == 0u)
    return MESH_WS_INVALID_ARG;
  *out_srv = NULL;

  srv = (mesh_ws_server_t *)calloc(1u, sizeof(*srv));
  if (!srv) return MESH_WS_RESOURCE;
  srv->listen_sock = WS_INVALID_SOCK;
  snprintf(srv->ws_path, sizeof(srv->ws_path), "%s",
           (cfg->ws_path && cfg->ws_path[0]) ? cfg->ws_path : "/mesh-ws");
  snprintf(srv->target_host, sizeof(srv->target_host), "%s", cfg->target_host);
  srv->target_port = cfg->target_port;
  srv->max_sessions = (cfg->max_sessions > 0u && cfg->max_sessions <= WS_MAX_SESSIONS_CAP)
                          ? cfg->max_sessions
                          : WS_MAX_SESSIONS_CAP;

  if (cfg->tls_cert_file && cfg->tls_cert_file[0] && cfg->tls_key_file &&
      cfg->tls_key_file[0]) {
    crypto_tls_stream_server_config tcfg;
    static const char *const k_alpn[1] = {"http/1.1"};
    memset(&tcfg, 0, sizeof(tcfg));
    tcfg.size = sizeof(tcfg);
    tcfg.cert_file = cfg->tls_cert_file;
    tcfg.key_file = cfg->tls_key_file;
    tcfg.alpn_protocols = k_alpn;
    tcfg.alpn_protocol_count = 1u;
    if (crypto_tls_stream_server_context_create(&tcfg, &srv->tls_ctx) !=
            CRYPTO_TLS_STREAM_OK ||
        !srv->tls_ctx) {
      free(srv);
      return MESH_WS_TLS;
    }
  }

  srv->listen_sock = ws_tcp_listen(
      (cfg->listen_host && cfg->listen_host[0]) ? cfg->listen_host : "127.0.0.1",
      cfg->listen_port, &srv->bound_port);
  if (srv->listen_sock == WS_INVALID_SOCK) {
    if (srv->tls_ctx) crypto_tls_stream_context_release(srv->tls_ctx);
    free(srv);
    return MESH_WS_IO;
  }

  if (sync_thread_create(&srv->accept_thread, ws_srv_accept_main, srv) != 0) {
    ws_close_sock(srv->listen_sock);
    if (srv->tls_ctx) crypto_tls_stream_context_release(srv->tls_ctx);
    free(srv);
    return MESH_WS_RESOURCE;
  }

  *out_srv = srv;
  return MESH_WS_OK;
}

uint16_t mesh_ws_server_port(const mesh_ws_server_t *srv) {
  return srv ? srv->bound_port : 0u;
}

void mesh_ws_server_destroy(mesh_ws_server_t *srv) {
  if (!srv) return;
  srv->stop = 1;
  (void)sync_thread_join(&srv->accept_thread);
  sync_thread_destroy(&srv->accept_thread);
  for (uint32_t i = 0u; i < srv->max_sessions; i++) {
    if (srv->sessions[i].in_use) {
      (void)sync_thread_join(&srv->sessions[i].thread);
      sync_thread_destroy(&srv->sessions[i].thread);
      srv->sessions[i].in_use = 0;
    }
  }
  if (srv->listen_sock != WS_INVALID_SOCK) ws_close_sock(srv->listen_sock);
  if (srv->tls_ctx) crypto_tls_stream_context_release(srv->tls_ctx);
  free(srv);
}

/* =========================================================================
 * Client Bridge (`mesh_ws_client_bridge_t`)
 * ========================================================================= */

typedef struct {
  int in_use;
  int done;
  ws_sock_t local_sock;
  struct mesh_ws_client_bridge *bridge;
  sync_thread_t thread;
} ws_cli_session_t;

struct mesh_ws_client_bridge {
  ws_sock_t listen_sock;
  uint16_t bound_port;
  mesh_ws_url_t remote;
  char server_name[128];
  crypto_tls_stream_context *tls_ctx; /* non-NULL when remote.use_tls */
  uint32_t connect_timeout_ms;
  uint32_t max_sessions;
  volatile int stop;
  sync_thread_t accept_thread;
  ws_cli_session_t sessions[WS_MAX_SESSIONS_CAP];
};

static void ws_cli_session_main(void *arg) {
  ws_cli_session_t *sess = (ws_cli_session_t *)arg;
  mesh_ws_client_bridge_t *b = sess->bridge;
  ws_stream_t ws_st;
  uint8_t leftover[WS_HANDSHAKE_BUF_CAP];
  size_t leftover_len = 0u;

  memset(&ws_st, 0, sizeof(ws_st));
  ws_st.sock = ws_tcp_connect(b->remote.host, b->remote.port,
                              b->connect_timeout_ms);
  if (ws_st.sock == WS_INVALID_SOCK) goto cleanup;

  if (b->remote.use_tls && b->tls_ctx) {
    int crc = crypto_tls_stream_create(b->tls_ctx, false, b->server_name,
                                       CRYPTO_TLS_STREAM_MIN_IO_BUFFER_BYTES,
                                       &ws_st.tls);
    if (crc != CRYPTO_TLS_STREAM_OK || !ws_st.tls) {
      TLOG_WARNF("ws client tls_stream_create failed: {}", crc);
      goto cleanup;
    }
    if (ws_stream_tls_handshake(&ws_st, &b->stop) != 0) {
      TLOG_WARN("ws client tls handshake failed");
      goto cleanup;
    }
  }
  if (ws_client_handshake(&ws_st, &b->remote, leftover, sizeof(leftover),
                          &leftover_len, &b->stop) != 0) {
    TLOG_WARN("ws client HTTP upgrade failed");
    goto cleanup;
  }

  ws_pump_session(&ws_st, 1, sess->local_sock, leftover, leftover_len, &b->stop);

cleanup:
  if (ws_st.tls) crypto_tls_stream_destroy(ws_st.tls);
  if (ws_st.sock != WS_INVALID_SOCK) ws_close_sock(ws_st.sock);
  ws_close_sock(sess->local_sock);
  sess->done = 1;
}

static void ws_cli_accept_main(void *arg) {
  mesh_ws_client_bridge_t *b = (mesh_ws_client_bridge_t *)arg;
  while (!b->stop) {
    fd_set rfds;
    struct timeval tv;
    for (uint32_t i = 0u; i < b->max_sessions; i++) {
      if (b->sessions[i].in_use && b->sessions[i].done) {
        (void)sync_thread_join(&b->sessions[i].thread);
        sync_thread_destroy(&b->sessions[i].thread);
        b->sessions[i].in_use = 0;
        b->sessions[i].done = 0;
      }
    }
    FD_ZERO(&rfds);
    FD_SET(b->listen_sock, &rfds);
    tv.tv_sec = 0;
    tv.tv_usec = 50000;
    if (select((int)b->listen_sock + 1, &rfds, NULL, NULL, &tv) <= 0)
      continue;
    {
      ws_sock_t lfd = accept(b->listen_sock, NULL, NULL);
      uint32_t slot = b->max_sessions;
      if (lfd == WS_INVALID_SOCK) continue;
      for (uint32_t i = 0u; i < b->max_sessions; i++) {
        if (!b->sessions[i].in_use) {
          slot = i;
          break;
        }
      }
      if (slot >= b->max_sessions) {
        ws_close_sock(lfd);
        continue;
      }
      b->sessions[slot].in_use = 1;
      b->sessions[slot].done = 0;
      b->sessions[slot].local_sock = lfd;
      b->sessions[slot].bridge = b;
      if (sync_thread_create(&b->sessions[slot].thread, ws_cli_session_main,
                             &b->sessions[slot]) != 0) {
        b->sessions[slot].in_use = 0;
        ws_close_sock(lfd);
      }
    }
  }
}

int mesh_ws_client_bridge_create(const mesh_ws_client_bridge_config_v1_t *cfg,
                                 mesh_ws_client_bridge_t **out_bridge) {
  mesh_ws_client_bridge_t *b;
  if (!cfg || !out_bridge || !cfg->remote_url) return MESH_WS_INVALID_ARG;
  *out_bridge = NULL;

  b = (mesh_ws_client_bridge_t *)calloc(1u, sizeof(*b));
  if (!b) return MESH_WS_RESOURCE;
  b->listen_sock = WS_INVALID_SOCK;
  if (mesh_ws_parse_url(cfg->remote_url, &b->remote) != MESH_WS_OK) {
    free(b);
    return MESH_WS_INVALID_ARG;
  }
  snprintf(b->server_name, sizeof(b->server_name), "%s",
           (cfg->server_name && cfg->server_name[0]) ? cfg->server_name
                                                     : b->remote.host);
  b->connect_timeout_ms = cfg->connect_timeout_ms ? cfg->connect_timeout_ms : 8000u;
  b->max_sessions = (cfg->max_sessions > 0u && cfg->max_sessions <= WS_MAX_SESSIONS_CAP)
                        ? cfg->max_sessions
                        : 16u;

  if (b->remote.use_tls) {
    crypto_tls_stream_client_config tcfg;
    static const char *const k_alpn[1] = {"http/1.1"};
    memset(&tcfg, 0, sizeof(tcfg));
    tcfg.size = sizeof(tcfg);
    tcfg.ca_file = (cfg->ca_file && cfg->ca_file[0]) ? cfg->ca_file : NULL;
    tcfg.server_name = b->server_name;
    tcfg.alpn_protocols = k_alpn;
    tcfg.alpn_protocol_count = 1u;
    if (crypto_tls_stream_client_context_create(&tcfg, &b->tls_ctx) !=
            CRYPTO_TLS_STREAM_OK ||
        !b->tls_ctx) {
      free(b);
      return MESH_WS_TLS;
    }
  }

  b->listen_sock = ws_tcp_listen("127.0.0.1", 0u, &b->bound_port);
  if (b->listen_sock == WS_INVALID_SOCK) {
    if (b->tls_ctx) crypto_tls_stream_context_release(b->tls_ctx);
    free(b);
    return MESH_WS_IO;
  }

  if (sync_thread_create(&b->accept_thread, ws_cli_accept_main, b) != 0) {
    ws_close_sock(b->listen_sock);
    if (b->tls_ctx) crypto_tls_stream_context_release(b->tls_ctx);
    free(b);
    return MESH_WS_RESOURCE;
  }

  *out_bridge = b;
  return MESH_WS_OK;
}

uint16_t mesh_ws_client_bridge_port(const mesh_ws_client_bridge_t *bridge) {
  return bridge ? bridge->bound_port : 0u;
}

int mesh_ws_client_bridge_local_endpoint(const mesh_ws_client_bridge_t *bridge,
                                         char *out, size_t cap) {
  int n;
  if (!bridge || !out || cap < 16u || bridge->bound_port == 0u)
    return MESH_WS_INVALID_ARG;
  n = snprintf(out, cap, "127.0.0.1:%u", (unsigned)bridge->bound_port);
  return (n > 0 && (size_t)n < cap) ? MESH_WS_OK : MESH_WS_INVALID_ARG;
}

void mesh_ws_client_bridge_destroy(mesh_ws_client_bridge_t *bridge) {
  if (!bridge) return;
  bridge->stop = 1;
  (void)sync_thread_join(&bridge->accept_thread);
  sync_thread_destroy(&bridge->accept_thread);
  for (uint32_t i = 0u; i < bridge->max_sessions; i++) {
    if (bridge->sessions[i].in_use) {
      (void)sync_thread_join(&bridge->sessions[i].thread);
      sync_thread_destroy(&bridge->sessions[i].thread);
      bridge->sessions[i].in_use = 0;
    }
  }
  if (bridge->listen_sock != WS_INVALID_SOCK) ws_close_sock(bridge->listen_sock);
  if (bridge->tls_ctx) crypto_tls_stream_context_release(bridge->tls_ctx);
  free(bridge);
}
