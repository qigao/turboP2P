#include "mesh_auth.h"

#include "mesh_config.h"
#include "mesh_mgmt_crypto.h"
#include "meshd_key_file.h"

#include <crypto/symmetric.h>
#include <json_parser.h>

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET auth_sock_t;
#define AUTH_INVALID_SOCK INVALID_SOCKET
#define auth_close_sock closesocket
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
typedef int auth_sock_t;
#define AUTH_INVALID_SOCK (-1)
#define auth_close_sock close
#endif

#define AUTH_SSH_BEGIN_MARKER "# BEGIN TURBOP2P-MESH-SSH"
#define AUTH_SSH_END_MARKER "# END TURBOP2P-MESH-SSH"

static uint64_t auth_now_sec(void) {
  time_t t = time(NULL);
  return t > 0 ? (uint64_t)t : 0u;
}

static int hex_nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static int hex_decode_exact(const char *hex, uint8_t *out, size_t out_len) {
  if (!hex || !out || strlen(hex) != out_len * 2u) return -1;
  for (size_t i = 0u; i < out_len; i++) {
    int hi = hex_nibble(hex[i * 2u]);
    int lo = hex_nibble(hex[i * 2u + 1u]);
    if (hi < 0 || lo < 0) return -1;
    out[i] = (uint8_t)((hi << 4) | lo);
  }
  return 0;
}

static void hex_encode(const uint8_t *in, size_t len, char *out) {
  static const char lut[] = "0123456789abcdef";
  for (size_t i = 0u; i < len; i++) {
    out[i * 2u] = lut[in[i] >> 4u];
    out[i * 2u + 1u] = lut[in[i] & 0x0fu];
  }
  out[len * 2u] = '\0';
}

static int b64_encode_common(const uint8_t *in, size_t in_len, int urlsafe,
                             int pad, int line_width, char *out, size_t cap,
                             size_t *out_len) {
  const char *abc =
      urlsafe
          ? "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
          : "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t pos = 0u;
  int col = 0;

  if (!out || cap == 0u || (in_len > 0u && !in)) return -1;
  for (size_t i = 0u; i < in_len; i += 3u) {
    uint32_t v = ((uint32_t)in[i]) << 16u;
    char q[4];
    int n_out = 4;
    if (i + 1u < in_len) v |= ((uint32_t)in[i + 1u]) << 8u;
    if (i + 2u < in_len) v |= (uint32_t)in[i + 2u];
    q[0] = abc[(v >> 18u) & 0x3fu];
    q[1] = abc[(v >> 12u) & 0x3fu];
    if (i + 1u < in_len) {
      q[2] = abc[(v >> 6u) & 0x3fu];
    } else if (pad) {
      q[2] = '=';
    } else {
      n_out = 2;
    }
    if (i + 2u < in_len) {
      q[3] = abc[v & 0x3fu];
    } else if (pad && n_out == 4) {
      q[3] = '=';
    } else if (!pad && i + 1u < in_len) {
      n_out = 3;
    }
    for (int j = 0; j < n_out; j++) {
      if (pos + 2u >= cap) return -1;
      out[pos++] = q[j];
      if (line_width > 0) {
        col++;
        if (col == line_width) {
          out[pos++] = '\n';
          col = 0;
        }
      }
    }
  }
  if (line_width > 0 && col != 0) {
    if (pos + 2u >= cap) return -1;
    out[pos++] = '\n';
  }
  out[pos] = '\0';
  if (out_len) *out_len = pos;
  return 0;
}

static int b64url_val(unsigned char ch) {
  if (ch >= 'A' && ch <= 'Z') return (int)(ch - 'A');
  if (ch >= 'a' && ch <= 'z') return (int)(ch - 'a') + 26;
  if (ch >= '0' && ch <= '9') return (int)(ch - '0') + 52;
  if (ch == '-' || ch == '+') return 62;
  if (ch == '_' || ch == '/') return 63;
  return -1;
}

static int b64url_decode(const char *in, size_t in_len, uint8_t *out,
                         size_t cap, size_t *out_len) {
  size_t w = 0u;
  int grp[4];
  int g = 0;
  if (!in || !out || !out_len) return -1;
  for (size_t i = 0u; i < in_len; i++) {
    int v;
    if (in[i] == '=') break;
    v = b64url_val((unsigned char)in[i]);
    if (v < 0) return -1;
    grp[g++] = v;
    if (g == 4) {
      if (w + 3u > cap) return -1;
      out[w++] = (uint8_t)((grp[0] << 2) | (grp[1] >> 4));
      out[w++] = (uint8_t)(((grp[1] & 0x0f) << 4) | (grp[2] >> 2));
      out[w++] = (uint8_t)(((grp[2] & 0x03) << 6) | grp[3]);
      g = 0;
    }
  }
  if (g == 1) return -1;
  if (g == 2) {
    if (w + 1u > cap) return -1;
    out[w++] = (uint8_t)((grp[0] << 2) | (grp[1] >> 4));
  } else if (g == 3) {
    if (w + 2u > cap) return -1;
    out[w++] = (uint8_t)((grp[0] << 2) | (grp[1] >> 4));
    out[w++] = (uint8_t)(((grp[1] & 0x0f) << 4) | (grp[2] >> 2));
  }
  *out_len = w;
  return 0;
}

static int field_safe(const char *s) {
  if (!s) return 1;
  for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
    if (*p == '|' || *p < 0x20u || *p > 0x7eu) return 0;
  }
  return 1;
}

/* =========================================================================
 * Ed25519 Signed HTTP SSO Tokens
 * ========================================================================= */

int mesh_auth_issue_token(const mesh_auth_token_issue_v1_t *req,
                          char *out_token, size_t cap) {
  uint8_t pub32[32];
  char node_id_hex[65];
  uint8_t nonce[8];
  char nonce_hex[17];
  uint64_t now_sec;
  uint32_t ttl;
  uint64_t exp_sec;
  char payload[512];
  int payload_len;
  char sign_msg[544];
  int sign_msg_len;
  uint8_t sig64[64];
  char b64_payload[720];
  char b64_sig[128];
  int n;

  if (!req || !req->private_key_32 || !out_token || cap < 256u)
    return MESH_AUTH_INVALID_ARG;
  if (!field_safe(req->node_name) || !field_safe(req->virtual_ip) ||
      !field_safe(req->audience))
    return MESH_AUTH_INVALID_ARG;

  if (mesh_mgmt_ed25519_public_from_private(req->private_key_32, pub32) !=
      MESH_MGMT_CRYPTO_OK)
    return MESH_AUTH_CRYPTO;
  hex_encode(pub32, sizeof(pub32), node_id_hex);

  if (salts_crypto_random(nonce, sizeof(nonce)) != SALTS_CRYPTO_OK)
    return MESH_AUTH_CRYPTO;
  hex_encode(nonce, sizeof(nonce), nonce_hex);

  now_sec = req->now_sec ? req->now_sec : auth_now_sec();
  if (now_sec == 0u) return MESH_AUTH_INVALID_ARG;
  ttl = req->ttl_seconds ? req->ttl_seconds : MESH_AUTH_DEFAULT_TTL_SECONDS;
  if (ttl > MESH_AUTH_MAX_TTL_SECONDS) ttl = MESH_AUTH_MAX_TTL_SECONDS;
  exp_sec = now_sec + ttl;

  payload_len = snprintf(
      payload, sizeof(payload), "v1|%s|%s|%s|%s|%llu|%llu|%s", node_id_hex,
      (req->node_name && req->node_name[0]) ? req->node_name : "node",
      (req->virtual_ip && req->virtual_ip[0]) ? req->virtual_ip : "",
      (req->audience && req->audience[0]) ? req->audience : "*",
      (unsigned long long)now_sec, (unsigned long long)exp_sec, nonce_hex);
  if (payload_len <= 0 || (size_t)payload_len >= sizeof(payload))
    return MESH_AUTH_INVALID_ARG;

  sign_msg_len = snprintf(sign_msg, sizeof(sign_msg), "mesh-sso-v1:%s", payload);
  if (sign_msg_len <= 0 || (size_t)sign_msg_len >= sizeof(sign_msg))
    return MESH_AUTH_INVALID_ARG;

  if (mesh_mgmt_ed25519_sign(req->private_key_32, (const uint8_t *)sign_msg,
                             (size_t)sign_msg_len, sig64) != MESH_MGMT_CRYPTO_OK)
    return MESH_AUTH_CRYPTO;

  if (b64_encode_common((const uint8_t *)payload, (size_t)payload_len, 1, 0, 0,
                        b64_payload, sizeof(b64_payload), NULL) != 0 ||
      b64_encode_common(sig64, sizeof(sig64), 1, 0, 0, b64_sig, sizeof(b64_sig),
                        NULL) != 0)
    return MESH_AUTH_CRYPTO;

  n = snprintf(out_token, cap, "mesh1.%s.%s", b64_payload, b64_sig);
  if (n <= 0 || (size_t)n >= cap) return MESH_AUTH_INVALID_ARG;
  return MESH_AUTH_OK;
}

static int next_pipe_field(const char **cursor, char *out, size_t cap) {
  const char *p = *cursor;
  const char *bar;
  size_t len;
  if (!p) return -1;
  bar = strchr(p, '|');
  len = bar ? (size_t)(bar - p) : strlen(p);
  if (len >= cap) return -1;
  memcpy(out, p, len);
  out[len] = '\0';
  *cursor = bar ? (bar + 1) : NULL;
  return 0;
}

int mesh_auth_verify_token(const char *token,
                           const mesh_auth_verify_policy_v1_t *policy,
                           mesh_auth_claims_v1_t *out_claims) {
  const char *p1;
  const char *p2;
  uint8_t payload_buf[512];
  size_t payload_len = 0u;
  uint8_t sig64[64];
  size_t sig_len = 0u;
  char ver[16];
  char iat_s[32];
  char exp_s[32];
  const char *cur;
  mesh_auth_claims_v1_t claims;
  uint8_t pub32[32];
  char sign_msg[544];
  int sign_msg_len;
  uint64_t now_sec;
  int trusted = 0;

  if (out_claims) memset(out_claims, 0, sizeof(*out_claims));
  if (!token || !policy || !policy->trusted_node_ids ||
      policy->trusted_node_id_count == 0u)
    return MESH_AUTH_INVALID_ARG;
  if (strncmp(token, "mesh1.", 6u) != 0) return MESH_AUTH_UNAUTHORIZED;

  p1 = token + 6u;
  p2 = strchr(p1, '.');
  if (!p2 || p2 == p1 || strchr(p2 + 1u, '.') != NULL)
    return MESH_AUTH_UNAUTHORIZED;

  if (b64url_decode(p1, (size_t)(p2 - p1), payload_buf, sizeof(payload_buf) - 1u,
                    &payload_len) != 0 ||
      payload_len == 0u)
    return MESH_AUTH_UNAUTHORIZED;
  payload_buf[payload_len] = '\0';

  if (b64url_decode(p2 + 1u, strlen(p2 + 1u), sig64, sizeof(sig64), &sig_len) !=
          0 ||
      sig_len != 64u)
    return MESH_AUTH_UNAUTHORIZED;

  memset(&claims, 0, sizeof(claims));
  cur = (const char *)payload_buf;
  if (next_pipe_field(&cur, ver, sizeof(ver)) != 0 || strcmp(ver, "v1") != 0 ||
      next_pipe_field(&cur, claims.node_id_hex, sizeof(claims.node_id_hex)) != 0 ||
      next_pipe_field(&cur, claims.node_name, sizeof(claims.node_name)) != 0 ||
      next_pipe_field(&cur, claims.virtual_ip, sizeof(claims.virtual_ip)) != 0 ||
      next_pipe_field(&cur, claims.audience, sizeof(claims.audience)) != 0 ||
      next_pipe_field(&cur, iat_s, sizeof(iat_s)) != 0 ||
      next_pipe_field(&cur, exp_s, sizeof(exp_s)) != 0 ||
      next_pipe_field(&cur, claims.nonce_hex, sizeof(claims.nonce_hex)) != 0 ||
      cur != NULL) {
    return MESH_AUTH_UNAUTHORIZED;
  }

  if (hex_decode_exact(claims.node_id_hex, pub32, sizeof(pub32)) != 0)
    return MESH_AUTH_UNAUTHORIZED;

  /* 1. Check node_id is in trusted peer allowlist BEFORE accepting claims. */
  for (size_t i = 0u; i < policy->trusted_node_id_count; i++) {
    const char *allowed = policy->trusted_node_ids[i];
    if (allowed && strlen(allowed) == 64u) {
      int match = 1;
      for (size_t k = 0u; k < 64u; k++) {
        if (tolower((unsigned char)allowed[k]) !=
            tolower((unsigned char)claims.node_id_hex[k])) {
          match = 0;
          break;
        }
      }
      if (match) {
        trusted = 1;
        break;
      }
    }
  }
  if (!trusted) return MESH_AUTH_UNAUTHORIZED;

  /* 2. Cryptographically verify Ed25519 signature over domain-separated payload. */
  sign_msg_len = snprintf(sign_msg, sizeof(sign_msg), "mesh-sso-v1:%s",
                          (const char *)payload_buf);
  if (sign_msg_len <= 0 || (size_t)sign_msg_len >= sizeof(sign_msg))
    return MESH_AUTH_CRYPTO;
  if (mesh_mgmt_ed25519_verify(pub32, (const uint8_t *)sign_msg,
                               (size_t)sign_msg_len, sig64) !=
      MESH_MGMT_CRYPTO_OK) {
    return MESH_AUTH_UNAUTHORIZED;
  }

  /* 3. Enforce validity window. */
  claims.issued_sec = strtoull(iat_s, NULL, 10);
  claims.expires_sec = strtoull(exp_s, NULL, 10);
  now_sec = policy->now_sec ? policy->now_sec : auth_now_sec();
  if (claims.expires_sec <= claims.issued_sec ||
      claims.issued_sec > now_sec + 30u || now_sec >= claims.expires_sec) {
    return MESH_AUTH_EXPIRED;
  }

  /* 4. Enforce audience and optional source mesh IP binding. */
  if (policy->expected_audience && policy->expected_audience[0]) {
    if (strcmp(claims.audience, "*") != 0 &&
        strcmp(claims.audience, policy->expected_audience) != 0) {
      return MESH_AUTH_AUDIENCE;
    }
  }
  if (policy->expected_virtual_ip && policy->expected_virtual_ip[0]) {
    if (strcmp(claims.virtual_ip, policy->expected_virtual_ip) != 0) {
      return MESH_AUTH_IP_MISMATCH;
    }
  }

  if (out_claims) *out_claims = claims;
  return MESH_AUTH_OK;
}

int mesh_auth_verify_self_signed_token(const char *token,
                                       const char *expected_audience,
                                       uint64_t now_sec,
                                       mesh_auth_claims_v1_t *out_claims) {
  const char *p1;
  const char *p2;
  uint8_t payload_buf[512];
  size_t payload_len = 0u;
  char ver[16];
  char node_id_hex[65];
  const char *cur;
  const char *trusted_arr[1];
  mesh_auth_verify_policy_v1_t pol;

  if (!token || strncmp(token, "mesh1.", 6u) != 0) return MESH_AUTH_UNAUTHORIZED;
  p1 = token + 6u;
  p2 = strchr(p1, '.');
  if (!p2 || p2 == p1 || strchr(p2 + 1u, '.') != NULL)
    return MESH_AUTH_UNAUTHORIZED;
  if (b64url_decode(p1, (size_t)(p2 - p1), payload_buf, sizeof(payload_buf) - 1u,
                    &payload_len) != 0 ||
      payload_len == 0u)
    return MESH_AUTH_UNAUTHORIZED;
  payload_buf[payload_len] = '\0';
  cur = (const char *)payload_buf;
  if (next_pipe_field(&cur, ver, sizeof(ver)) != 0 || strcmp(ver, "v1") != 0 ||
      next_pipe_field(&cur, node_id_hex, sizeof(node_id_hex)) != 0 ||
      strlen(node_id_hex) != 64u)
    return MESH_AUTH_UNAUTHORIZED;

  trusted_arr[0] = node_id_hex;
  memset(&pol, 0, sizeof(pol));
  pol.trusted_node_ids = trusted_arr;
  pol.trusted_node_id_count = 1u;
  pol.expected_audience = expected_audience;
  pol.now_sec = now_sec;
  return mesh_auth_verify_token(token, &pol, out_claims);
}

int mesh_auth_load_seed_from_config(const char *config_path,
                                    uint8_t out_seed32[32],
                                    char *out_node_name, size_t name_cap,
                                    char *out_virtual_ip, size_t ip_cap) {
  mesh_node_config_t cfg;
  if (!config_path || !config_path[0] || !out_seed32)
    return MESH_AUTH_INVALID_ARG;
  memset(out_seed32, 0, 32u);
  mesh_node_config_init(&cfg);
  if (mesh_node_config_load(&cfg, config_path) != 0) return MESH_AUTH_IO;

  if (cfg.identity_private_key_file[0] != '\0') {
    if (meshd_private_key_file_read(cfg.identity_private_key_file,
                                    out_seed32) != MESHD_KEY_FILE_OK) {
      /* Fallback: direct bounded hex read for non-daemon user tools */
      FILE *fp = fopen(cfg.identity_private_key_file, "rb");
      char raw[128] = {0};
      size_t n = 0u;
      if (!fp) return MESH_AUTH_IO;
      n = fread(raw, 1u, sizeof(raw) - 1u, fp);
      fclose(fp);
      while (n > 0u && isspace((unsigned char)raw[n - 1u])) raw[--n] = '\0';
      if (hex_decode_exact(raw, out_seed32, 32u) != 0) {
        mesh_mgmt_crypto_wipe(raw, sizeof(raw));
        mesh_mgmt_crypto_wipe(out_seed32, 32u);
        return MESH_AUTH_IO;
      }
      mesh_mgmt_crypto_wipe(raw, sizeof(raw));
    }
  } else if (cfg.identity_secret_hex[0] != '\0') {
    if (hex_decode_exact(cfg.identity_secret_hex, out_seed32, 32u) != 0) {
      mesh_mgmt_crypto_wipe(out_seed32, 32u);
      return MESH_AUTH_INVALID_ARG;
    }
  } else {
    return MESH_AUTH_INVALID_ARG;
  }

  if (out_node_name && name_cap > 0u)
    snprintf(out_node_name, name_cap, "%s", cfg.node_name);
  if (out_virtual_ip && ip_cap > 0u)
    snprintf(out_virtual_ip, ip_cap, "%s", cfg.virtual_ip);
  mesh_mgmt_crypto_wipe(cfg.identity_secret_hex, sizeof(cfg.identity_secret_hex));
  return MESH_AUTH_OK;
}

/* =========================================================================
 * OpenSSH RFC 4253 Public Key & openssh-key-v1 Private Key Export
 * ========================================================================= */

static void put_be32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)((v >> 24u) & 0xffu);
  p[1] = (uint8_t)((v >> 16u) & 0xffu);
  p[2] = (uint8_t)((v >> 8u) & 0xffu);
  p[3] = (uint8_t)(v & 0xffu);
}

static int ssh_append_str(uint8_t *buf, size_t cap, size_t *pos,
                          const void *data, size_t len) {
  if (*pos + 4u + len > cap) return -1;
  put_be32(buf + *pos, (uint32_t)len);
  *pos += 4u;
  if (len > 0u) memcpy(buf + *pos, data, len);
  *pos += len;
  return 0;
}

int mesh_auth_format_openssh_pubkey(const uint8_t pubkey32[32],
                                    const char *comment, char *out_line,
                                    size_t cap) {
  uint8_t blob[64];
  size_t blob_len = 0u;
  char b64[128];
  int n;

  if (!pubkey32 || !out_line || cap < 96u) return MESH_AUTH_INVALID_ARG;
  if (ssh_append_str(blob, sizeof(blob), &blob_len, "ssh-ed25519", 11u) != 0 ||
      ssh_append_str(blob, sizeof(blob), &blob_len, pubkey32, 32u) != 0)
    return MESH_AUTH_CRYPTO;
  if (b64_encode_common(blob, blob_len, 0, 1, 0, b64, sizeof(b64), NULL) != 0)
    return MESH_AUTH_CRYPTO;
  if (comment && comment[0]) {
    n = snprintf(out_line, cap, "ssh-ed25519 %s %s\n", b64, comment);
  } else {
    n = snprintf(out_line, cap, "ssh-ed25519 %s\n", b64);
  }
  if (n <= 0 || (size_t)n >= cap) return MESH_AUTH_INVALID_ARG;
  return MESH_AUTH_OK;
}

int mesh_auth_format_openssh_pubkey_hex(const char *node_id_hex64,
                                        const char *comment, char *out_line,
                                        size_t cap) {
  uint8_t pub32[32];
  if (!node_id_hex64 || hex_decode_exact(node_id_hex64, pub32, 32u) != 0)
    return MESH_AUTH_INVALID_ARG;
  return mesh_auth_format_openssh_pubkey(pub32, comment, out_line, cap);
}

int mesh_auth_export_openssh_privkey(const uint8_t seed32[32],
                                     const char *comment, char *out_pem,
                                     size_t cap, size_t *out_len) {
  uint8_t pub32[32];
  uint8_t pub_blob[64];
  size_t pub_blob_len = 0u;
  uint8_t priv_block[256];
  size_t priv_len = 0u;
  uint8_t full[512];
  size_t full_len = 0u;
  uint8_t checkint[4];
  uint8_t priv64[64];
  char b64[1024];
  size_t b64_len = 0u;
  const char *cmt = (comment && comment[0]) ? comment : "turbop2p-mesh";
  size_t cmt_len = strlen(cmt);
  int n;

  if (!seed32 || !out_pem || cap < 512u || cmt_len > 96u)
    return MESH_AUTH_INVALID_ARG;
  if (mesh_mgmt_ed25519_public_from_private(seed32, pub32) !=
      MESH_MGMT_CRYPTO_OK)
    return MESH_AUTH_CRYPTO;
  if (salts_crypto_random(checkint, sizeof(checkint)) != SALTS_CRYPTO_OK)
    return MESH_AUTH_CRYPTO;

  /* Public key blob: string("ssh-ed25519") || string(pub32) */
  if (ssh_append_str(pub_blob, sizeof(pub_blob), &pub_blob_len, "ssh-ed25519",
                     11u) != 0 ||
      ssh_append_str(pub_blob, sizeof(pub_blob), &pub_blob_len, pub32, 32u) != 0)
    return MESH_AUTH_CRYPTO;

  /* Private block: checkint || checkint || keytype || pub32 || (seed||pub) || comment || pad */
  memcpy(priv_block + priv_len, checkint, 4u);
  priv_len += 4u;
  memcpy(priv_block + priv_len, checkint, 4u);
  priv_len += 4u;
  memcpy(priv64, seed32, 32u);
  memcpy(priv64 + 32u, pub32, 32u);
  if (ssh_append_str(priv_block, sizeof(priv_block), &priv_len, "ssh-ed25519",
                     11u) != 0 ||
      ssh_append_str(priv_block, sizeof(priv_block), &priv_len, pub32, 32u) !=
          0 ||
      ssh_append_str(priv_block, sizeof(priv_block), &priv_len, priv64, 64u) !=
          0 ||
      ssh_append_str(priv_block, sizeof(priv_block), &priv_len, cmt, cmt_len) !=
          0) {
    mesh_mgmt_crypto_wipe(priv64, sizeof(priv64));
    mesh_mgmt_crypto_wipe(priv_block, sizeof(priv_block));
    return MESH_AUTH_CRYPTO;
  }
  mesh_mgmt_crypto_wipe(priv64, sizeof(priv64));
  for (uint8_t pad = 1u; (priv_len % 8u) != 0u; pad++) {
    if (priv_len >= sizeof(priv_block)) {
      mesh_mgmt_crypto_wipe(priv_block, sizeof(priv_block));
      return MESH_AUTH_CRYPTO;
    }
    priv_block[priv_len++] = pad;
  }

  /* Outer openssh-key-v1 container */
  memcpy(full, "openssh-key-v1\0", 15u);
  full_len = 15u;
  if (ssh_append_str(full, sizeof(full), &full_len, "none", 4u) != 0 ||
      ssh_append_str(full, sizeof(full), &full_len, "none", 4u) != 0 ||
      ssh_append_str(full, sizeof(full), &full_len, "", 0u) != 0) {
    mesh_mgmt_crypto_wipe(priv_block, sizeof(priv_block));
    mesh_mgmt_crypto_wipe(full, sizeof(full));
    return MESH_AUTH_CRYPTO;
  }
  put_be32(full + full_len, 1u);
  full_len += 4u;
  if (ssh_append_str(full, sizeof(full), &full_len, pub_blob, pub_blob_len) !=
          0 ||
      ssh_append_str(full, sizeof(full), &full_len, priv_block, priv_len) !=
          0) {
    mesh_mgmt_crypto_wipe(priv_block, sizeof(priv_block));
    mesh_mgmt_crypto_wipe(full, sizeof(full));
    return MESH_AUTH_CRYPTO;
  }
  mesh_mgmt_crypto_wipe(priv_block, sizeof(priv_block));

  if (b64_encode_common(full, full_len, 0, 1, 70, b64, sizeof(b64), &b64_len) !=
      0) {
    mesh_mgmt_crypto_wipe(full, sizeof(full));
    return MESH_AUTH_CRYPTO;
  }
  mesh_mgmt_crypto_wipe(full, sizeof(full));

  n = snprintf(out_pem, cap,
               "-----BEGIN OPENSSH PRIVATE KEY-----\n"
               "%s"
               "-----END OPENSSH PRIVATE KEY-----\n",
               b64);
  mesh_mgmt_crypto_wipe(b64, sizeof(b64));
  if (n <= 0 || (size_t)n >= cap) return MESH_AUTH_INVALID_ARG;
  if (out_len) *out_len = (size_t)n;
  return MESH_AUTH_OK;
}

int mesh_auth_sync_authorized_keys(const char *authorized_keys_path,
                                   const char *const *lines,
                                   size_t line_count) {
  char tmp_path[512];
  FILE *in = NULL;
  FILE *out = NULL;
  int in_block = 0;
  char buf[1024];

  if (!authorized_keys_path || !authorized_keys_path[0])
    return MESH_AUTH_INVALID_ARG;
  if (snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", authorized_keys_path) >=
      (int)sizeof(tmp_path))
    return MESH_AUTH_INVALID_ARG;

  out = fopen(tmp_path, "wb");
  if (!out) return MESH_AUTH_IO;

  in = fopen(authorized_keys_path, "rb");
  if (in) {
    while (fgets(buf, (int)sizeof(buf), in)) {
      if (strncmp(buf, AUTH_SSH_BEGIN_MARKER, strlen(AUTH_SSH_BEGIN_MARKER)) ==
          0) {
        in_block = 1;
        continue;
      }
      if (in_block) {
        if (strncmp(buf, AUTH_SSH_END_MARKER, strlen(AUTH_SSH_END_MARKER)) == 0)
          in_block = 0;
        continue;
      }
      fputs(buf, out);
    }
    fclose(in);
  }

  fprintf(out, "%s\n", AUTH_SSH_BEGIN_MARKER);
  for (size_t i = 0u; i < line_count; i++) {
    const char *l = lines ? lines[i] : NULL;
    size_t len;
    if (!l || !l[0]) continue;
    len = strlen(l);
    fwrite(l, 1u, len, out);
    if (l[len - 1u] != '\n') fputc('\n', out);
  }
  fprintf(out, "%s\n", AUTH_SSH_END_MARKER);
  fflush(out);
  fclose(out);

#ifndef _WIN32
  (void)chmod(tmp_path, 0600);
#endif
  (void)remove(authorized_keys_path);
  if (rename(tmp_path, authorized_keys_path) != 0) {
    (void)remove(tmp_path);
    return MESH_AUTH_IO;
  }
  return MESH_AUTH_OK;
}

/* =========================================================================
 * Lightweight HTTP Clients for meshd /v1/auth/identities & /v1/ssh/authorized-keys
 * ========================================================================= */

static int auth_http_request(const char *method, const char *api_endpoint,
                             const char *path, const char *token,
                             const char *body, size_t body_len,
                             uint32_t timeout_ms, int *out_status,
                             char *out_body, size_t out_cap, size_t *out_len) {
  char host[128] = {0};
  int port = 0;
  struct addrinfo hints;
  struct addrinfo *res = NULL;
  auth_sock_t sock = AUTH_INVALID_SOCK;
  char req[2048];
  int req_len;
  char *raw = NULL;
  size_t raw_len = 0u;
  const char *body_start = NULL;
  int status = 0;
  int rc = MESH_AUTH_UNAVAILABLE;

  if (!method || !api_endpoint || !path || !out_status || !out_body ||
      out_cap == 0u)
    return MESH_AUTH_INVALID_ARG;
  if (strncmp(api_endpoint, "http://", 7u) == 0) api_endpoint += 7u;
  if (!mesh_node_parse_bootstrap_endpoint(api_endpoint, host, sizeof(host),
                                          &port))
    return MESH_AUTH_INVALID_ARG;
  if (timeout_ms == 0u) timeout_ms = 5000u;

  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  {
    char port_s[16];
    snprintf(port_s, sizeof(port_s), "%d", port);
    if (getaddrinfo(host, port_s, &hints, &res) != 0 || !res)
      return MESH_AUTH_UNAVAILABLE;
  }
  sock = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
  if (sock == AUTH_INVALID_SOCK) {
    freeaddrinfo(res);
    return MESH_AUTH_UNAVAILABLE;
  }
#ifdef _WIN32
  {
    DWORD tv = (DWORD)timeout_ms;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
  }
#else
  {
    struct timeval tv;
    tv.tv_sec = (time_t)(timeout_ms / 1000u);
    tv.tv_usec = (suseconds_t)((timeout_ms % 1000u) * 1000u);
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  }
#endif
  if (connect(sock, res->ai_addr, (int)res->ai_addrlen) != 0) {
    freeaddrinfo(res);
    auth_close_sock(sock);
    return MESH_AUTH_UNAVAILABLE;
  }
  freeaddrinfo(res);

  if (body && body_len > 0u) {
    req_len = snprintf(
        req, sizeof(req),
        "%s %s HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n"
        "Content-Type: application/json\r\nContent-Length: %zu\r\n"
        "%s%s%s\r\n",
        method, path, host, port, body_len,
        (token && token[0]) ? "X-Meshd-Token: " : "",
        (token && token[0]) ? token : "",
        (token && token[0]) ? "\r\n" : "");
  } else {
    req_len = snprintf(req, sizeof(req),
                       "%s %s HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n"
                       "%s%s%s\r\n",
                       method, path, host, port,
                       (token && token[0]) ? "X-Meshd-Token: " : "",
                       (token && token[0]) ? token : "",
                       (token && token[0]) ? "\r\n" : "");
  }
  if (req_len <= 0 || (size_t)req_len >= sizeof(req) ||
      send(sock, req, req_len, 0) != req_len) {
    auth_close_sock(sock);
    return MESH_AUTH_UNAVAILABLE;
  }
  if (body && body_len > 0u &&
      send(sock, body, (int)body_len, 0) != (int)body_len) {
    auth_close_sock(sock);
    return MESH_AUTH_UNAVAILABLE;
  }

  raw = (char *)malloc(32768u);
  if (!raw) {
    auth_close_sock(sock);
    return MESH_AUTH_UNAVAILABLE;
  }
  while (raw_len + 1u < 32768u) {
    int n = (int)recv(sock, raw + raw_len, (int)(32767u - raw_len), 0);
    if (n <= 0) break;
    raw_len += (size_t)n;
  }
  raw[raw_len] = '\0';
  if (sscanf(raw, "HTTP/%*d.%*d %d", &status) == 1 &&
      (body_start = strstr(raw, "\r\n\r\n")) != NULL) {
    size_t blen = raw_len - (size_t)((body_start + 4u) - raw);
    if (blen < out_cap) {
      memcpy(out_body, body_start + 4u, blen);
      out_body[blen] = '\0';
      *out_status = status;
      if (out_len) *out_len = blen;
      rc = MESH_AUTH_OK;
    }
  }
  free(raw);
  auth_close_sock(sock);
  return rc;
}

int mesh_auth_fetch_trusted_nodes_http(const char *api_endpoint,
                                       const char *token, uint32_t timeout_ms,
                                       char out_ids[][65], size_t max_ids,
                                       size_t *out_count) {
  char body[32768];
  size_t body_len = 0u;
  int status = 0;
  json_value_t *doc = NULL;
  json_value_t *arr = NULL;
  size_t count = 0u;

  if (!api_endpoint || !out_ids || max_ids == 0u || !out_count)
    return MESH_AUTH_INVALID_ARG;
  *out_count = 0u;
  if (auth_http_request("GET", api_endpoint, "/v1/auth/identities", token, NULL,
                        0u, timeout_ms, &status, body, sizeof(body),
                        &body_len) != MESH_AUTH_OK)
    return MESH_AUTH_UNAVAILABLE;
  if (status == 401 || status == 403) return MESH_AUTH_UNAUTHORIZED;
  if (status != 200) return MESH_AUTH_UNAVAILABLE;

  doc = json_parse(body, body_len);
  if (!doc || json_type(doc) != JSON_OBJECT) {
    if (doc) json_free(doc);
    return MESH_AUTH_UNAVAILABLE;
  }
  arr = json_object_get(doc, "identities");
  if (arr && json_type(arr) == JSON_ARRAY) {
    size_t n = json_array_size(arr);
    for (size_t i = 0u; i < n && count < max_ids; i++) {
      json_value_t *it = json_array_get(arr, i);
      const char *nid =
          (it && json_type(it) == JSON_OBJECT) ? json_get_string(it, "node_id") : NULL;
      if (nid && strlen(nid) == 64u) {
        memcpy(out_ids[count], nid, 65u);
        count++;
      }
    }
  }
  json_free(doc);
  *out_count = count;
  return MESH_AUTH_OK;
}

int mesh_auth_fetch_ssh_keys_http(const char *api_endpoint, const char *token,
                                  uint32_t timeout_ms, char *out_text,
                                  size_t cap, size_t *out_len) {
  int status = 0;
  if (!api_endpoint || !out_text || cap < 32u) return MESH_AUTH_INVALID_ARG;
  if (auth_http_request("GET", api_endpoint, "/v1/ssh/authorized-keys", token,
                        NULL, 0u, timeout_ms, &status, out_text, cap,
                        out_len) != MESH_AUTH_OK)
    return MESH_AUTH_UNAVAILABLE;
  if (status == 401 || status == 403) return MESH_AUTH_UNAUTHORIZED;
  if (status != 200) return MESH_AUTH_UNAVAILABLE;
  return MESH_AUTH_OK;
}

int mesh_auth_register_identity_http(const char *api_endpoint,
                                     const char *rpc_token,
                                     const uint8_t private_key_32[32],
                                     const char *node_name,
                                     const char *virtual_ip,
                                     uint32_t timeout_ms) {
  mesh_auth_token_issue_v1_t req;
  char tok[MESH_AUTH_TOKEN_MAX_BYTES];
  char body[1280];
  char resp[2048];
  int n;
  int status = 0;

  if (!api_endpoint || !private_key_32) return MESH_AUTH_INVALID_ARG;
  memset(&req, 0, sizeof(req));
  req.private_key_32 = private_key_32;
  req.node_name = node_name;
  req.virtual_ip = virtual_ip;
  req.audience = "mesh-identity-register";
  req.ttl_seconds = 60u;
  if (mesh_auth_issue_token(&req, tok, sizeof(tok)) != MESH_AUTH_OK)
    return MESH_AUTH_CRYPTO;

  n = snprintf(body, sizeof(body), "{\"token\":\"%s\"}", tok);
  if (n <= 0 || (size_t)n >= sizeof(body)) return MESH_AUTH_INVALID_ARG;
  if (auth_http_request("POST", api_endpoint, "/v1/auth/identities", rpc_token,
                        body, (size_t)n, timeout_ms, &status, resp,
                        sizeof(resp), NULL) != MESH_AUTH_OK)
    return MESH_AUTH_UNAVAILABLE;
  if (status == 401 || status == 403) return MESH_AUTH_UNAUTHORIZED;
  if (status != 200) return MESH_AUTH_UNAVAILABLE;
  return MESH_AUTH_OK;
}
