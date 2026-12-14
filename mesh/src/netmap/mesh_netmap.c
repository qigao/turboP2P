#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
#endif

#include "mesh_netmap.h"

#include "mesh_config.h"
#include "mesh_mgmt_crypto.h"

#include <crypto/sha256.h>
#include <crypto/symmetric.h>
#include <crypto/tls_stream.h>
#include <json_parser.h>
#include <monocypher.h>
#include <threads/threads.h>

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

struct mesh_netmap_registry {
  sync_mutex_t lock;
  char domain[128];
  char network_id[64];
  char subnet_ip[32];
  uint32_t subnet_base_u32;
  uint8_t subnet_prefix;
  uint32_t subnet_host_count;
  char state_file[260];
  int ca_enabled;
  uint64_t generation;
  mesh_netmap_authkey_v1_t authkeys[MESH_NETMAP_MAX_AUTHKEYS];
  size_t authkey_count;
  mesh_netmap_node_v1_t nodes[MESH_NETMAP_MAX_NODES];
  size_t node_count;
};

/* =========================================================================
 * Helpers: Time, Hex, SHA-256, IPv4, DNS Labels, JSON Escaping
 * ========================================================================= */

static uint64_t nm_now_sec(uint64_t override_sec) {
  if (override_sec != 0u) return override_sec;
  return (uint64_t)time(NULL);
}

static void nm_hex_encode(const uint8_t *in, size_t len, char *out) {
  static const char h[] = "0123456789abcdef";
  for (size_t i = 0u; i < len; i++) {
    out[i * 2u] = h[(in[i] >> 4u) & 0x0fu];
    out[i * 2u + 1u] = h[in[i] & 0x0fu];
  }
  out[len * 2u] = '\0';
}

static int nm_is_hex64(const char *s) {
  if (!s || strlen(s) != 64u) return 0;
  for (size_t i = 0u; i < 64u; i++) {
    if (!isxdigit((unsigned char)s[i])) return 0;
  }
  return 1;
}

static int nm_streq_ci(const char *a, const char *b) {
  if (!a || !b) return 0;
  while (*a && *b) {
    if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
    a++;
    b++;
  }
  return *a == '\0' && *b == '\0';
}

static int nm_ct_eq_str64(const char *a, const char *b) {
  unsigned char diff = 0u;
  if (!a || !b || strlen(a) != 64u || strlen(b) != 64u) return 0;
  for (size_t i = 0u; i < 64u; i++) {
    diff |= (unsigned char)(tolower((unsigned char)a[i]) ^
                            tolower((unsigned char)b[i]));
  }
  return diff == 0u;
}

static void nm_sha256_hex(const char *text, char out_hex[65]) {
  uint8_t digest[32];
  salts_crypto_sha256((const uint8_t *)text, strlen(text), digest);
  nm_hex_encode(digest, sizeof(digest), out_hex);
}

static int nm_parse_ipv4(const char *ip, uint32_t *out_u32) {
  unsigned a = 0, b = 0, c = 0, d = 0;
  char extra = 0;
  if (!ip || !out_u32) return -1;
  if (sscanf(ip, "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra) != 4) return -1;
  if (a > 255u || b > 255u || c > 255u || d > 255u) return -1;
  *out_u32 = ((uint32_t)a << 24u) | ((uint32_t)b << 16u) |
             ((uint32_t)c << 8u) | (uint32_t)d;
  return 0;
}

static void nm_format_ipv4(uint32_t ip, char *out, size_t cap) {
  snprintf(out, cap, "%u.%u.%u.%u", (unsigned)((ip >> 24u) & 0xffu),
           (unsigned)((ip >> 16u) & 0xffu), (unsigned)((ip >> 8u) & 0xffu),
           (unsigned)(ip & 0xffu));
}

static int nm_valid_label(const char *name) {
  size_t len;
  if (!name || !name[0]) return 0;
  len = strlen(name);
  if (len > 63u) return 0;
  for (size_t i = 0u; i < len; i++) {
    unsigned char ch = (unsigned char)name[i];
    if (!(isalnum(ch) || ch == '-')) return 0;
  }
  if (name[0] == '-' || name[len - 1u] == '-') return 0;
  return 1;
}

static int nm_valid_dns_relname(const char *name) {
  size_t len;
  size_t seg = 0u;
  if (!name || !name[0]) return 0;
  len = strlen(name);
  if (len > 127u) return 0;
  for (size_t i = 0u; i < len; i++) {
    unsigned char ch = (unsigned char)name[i];
    if (ch == '.') {
      if (seg == 0u || i + 1u == len) return 0;
      seg = 0u;
    } else if (isalnum(ch) || ch == '-') {
      if (seg == 0u && ch == '-') return 0;
      seg++;
      if (seg > 63u) return 0;
    } else {
      return 0;
    }
  }
  if (name[len - 1u] == '-') return 0;
  return 1;
}

static void nm_buf_raw(char *out, size_t cap, size_t *pos, const char *s) {
  size_t n;
  if (!out || !pos || !s || *pos >= cap) return;
  n = strlen(s);
  if (*pos + n >= cap) n = cap - 1u - *pos;
  if (n > 0u) {
    memcpy(out + *pos, s, n);
    *pos += n;
  }
  out[*pos] = '\0';
}

static void nm_buf_json_str(char *out, size_t cap, size_t *pos, const char *s) {
  if (!out || !pos || *pos >= cap) return;
  nm_buf_raw(out, cap, pos, "\"");
  if (s) {
    for (; *s && *pos + 2u < cap; s++) {
      unsigned char c = (unsigned char)*s;
      if (c == '"' || c == '\\') {
        out[(*pos)++] = '\\';
        out[(*pos)++] = (char)c;
      } else if (c == '\n') {
        nm_buf_raw(out, cap, pos, "\\n");
      } else if (c == '\r') {
        nm_buf_raw(out, cap, pos, "\\r");
      } else if (c == '\t') {
        nm_buf_raw(out, cap, pos, "\\t");
      } else if (c >= 0x20u) {
        out[(*pos)++] = (char)c;
      }
    }
  }
  if (*pos < cap) out[*pos] = '\0';
  nm_buf_raw(out, cap, pos, "\"");
}

static void nm_make_fqdn(const char *label, const char *domain, char *out,
                         size_t cap) {
  if (domain && domain[0]) {
    snprintf(out, cap, "%s.%s", label, domain);
  } else {
    snprintf(out, cap, "%s", label);
  }
}

/* Strip optional trailing `.domain` (or trailing `.`), lower-case result. */
static int nm_normalize_relname(const char *input, const char *domain,
                                char *out, size_t cap) {
  char tmp[192];
  size_t len;
  size_t dlen;
  if (!input || !input[0] || !out || cap < 2u) return -1;
  len = strlen(input);
  if (len >= sizeof(tmp)) return -1;
  for (size_t i = 0u; i < len; i++) {
    tmp[i] = (char)tolower((unsigned char)input[i]);
  }
  tmp[len] = '\0';
  while (len > 0u && tmp[len - 1u] == '.') tmp[--len] = '\0';
  if (domain && domain[0]) {
    char dlow[128];
    dlen = strlen(domain);
    if (dlen < sizeof(dlow)) {
      for (size_t i = 0u; i < dlen; i++) {
        dlow[i] = (char)tolower((unsigned char)domain[i]);
      }
      dlow[dlen] = '\0';
      if (len > dlen + 1u && tmp[len - dlen - 1u] == '.' &&
          strcmp(tmp + len - dlen, dlow) == 0) {
        tmp[len - dlen - 1u] = '\0';
        len -= dlen + 1u;
      }
    }
  }
  if (len == 0u || len >= cap || !nm_valid_dns_relname(tmp)) return -1;
  memcpy(out, tmp, len + 1u);
  return 0;
}

static int nm_write_atomic(const char *path, const char *data, size_t len) {
  char tmp_path[320];
  FILE *fp;
  if (!path || !path[0] || !data) return MESH_NETMAP_INVALID_ARG;
  snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", path);
  fp = fopen(tmp_path, "wb");
  if (!fp) return MESH_NETMAP_IO;
  if (len > 0u && fwrite(data, 1u, len, fp) != len) {
    fclose(fp);
    remove(tmp_path);
    return MESH_NETMAP_IO;
  }
  fclose(fp);
#ifdef _WIN32
  remove(path);
#endif
  if (rename(tmp_path, path) != 0) {
    remove(tmp_path);
    return MESH_NETMAP_IO;
  }
  return MESH_NETMAP_OK;
}

int mesh_netmap_derive_keypair_hex(const uint8_t seed32[32],
                                   char out_ed25519_hex[65],
                                   char out_x25519_hex[65]) {
  uint8_t ed_pub[32];
  uint8_t x_pub[32];
  if (!seed32) return MESH_NETMAP_INVALID_ARG;
  if (mesh_mgmt_ed25519_public_from_private(seed32, ed_pub) !=
      MESH_MGMT_CRYPTO_OK) {
    return MESH_NETMAP_INVALID_ARG;
  }
  crypto_x25519_public_key(x_pub, seed32);
  if (out_ed25519_hex) nm_hex_encode(ed_pub, 32u, out_ed25519_hex);
  if (out_x25519_hex) nm_hex_encode(x_pub, 32u, out_x25519_hex);
  return MESH_NETMAP_OK;
}

/* =========================================================================
 * Persistence (Registry State File)
 * ========================================================================= */

static size_t nm_serialize_netmap_locked(const mesh_netmap_registry_t *reg,
                                         int include_authkeys, char *out,
                                         size_t cap) {
  size_t pos = 0u;
  char num[256];
  char subnet_str[48];
  nm_format_ipv4(reg->subnet_base_u32, subnet_str, sizeof(subnet_str));

  nm_buf_raw(out, cap, &pos, "{\"generation\":");
  snprintf(num, sizeof(num), "%llu", (unsigned long long)reg->generation);
  nm_buf_raw(out, cap, &pos, num);
  nm_buf_raw(out, cap, &pos, ",\"domain\":");
  nm_buf_json_str(out, cap, &pos, reg->domain);
  nm_buf_raw(out, cap, &pos, ",\"network_id\":");
  nm_buf_json_str(out, cap, &pos, reg->network_id);
  nm_buf_raw(out, cap, &pos, ",\"subnet\":");
  snprintf(num, sizeof(num), "%s/%u", subnet_str, (unsigned)reg->subnet_prefix);
  nm_buf_json_str(out, cap, &pos, num);
  nm_buf_raw(out, cap, &pos, ",\"ca_enabled\":");
  nm_buf_raw(out, cap, &pos, reg->ca_enabled ? "true" : "false");

  nm_buf_raw(out, cap, &pos, ",\"nodes\":[");
  {
    int first = 1;
    for (size_t i = 0u; i < reg->node_count; i++) {
      const mesh_netmap_node_v1_t *n = &reg->nodes[i];
      char comment[160];
      char ssh_line[256] = {0};
      size_t slen;
      if (!n->in_use) continue;
      if (!include_authkeys && (!n->approved || n->revoked)) continue;
      snprintf(comment, sizeof(comment), "turbop2p:%s@%s", n->node_name,
               n->virtual_ip);
      (void)mesh_auth_format_openssh_pubkey_hex(n->ed25519_pubkey_hex, comment,
                                                ssh_line, sizeof(ssh_line));
      slen = strlen(ssh_line);
      while (slen > 0u &&
             (ssh_line[slen - 1u] == '\n' || ssh_line[slen - 1u] == '\r'))
        ssh_line[--slen] = '\0';

      if (!first) nm_buf_raw(out, cap, &pos, ",");
      first = 0;
      nm_buf_raw(out, cap, &pos, "{\"node_name\":");
      nm_buf_json_str(out, cap, &pos, n->node_name);
      nm_buf_raw(out, cap, &pos, ",\"fqdn\":");
      nm_buf_json_str(out, cap, &pos, n->fqdn);
      nm_buf_raw(out, cap, &pos, ",\"virtual_ip\":");
      nm_buf_json_str(out, cap, &pos, n->virtual_ip);
      nm_buf_raw(out, cap, &pos, ",\"ed25519_pubkey\":");
      nm_buf_json_str(out, cap, &pos, n->ed25519_pubkey_hex);
      nm_buf_raw(out, cap, &pos, ",\"x25519_pubkey\":");
      nm_buf_json_str(out, cap, &pos, n->x25519_pubkey_hex);
      nm_buf_raw(out, cap, &pos, ",\"ssh_pubkey\":");
      nm_buf_json_str(out, cap, &pos, ssh_line);
      nm_buf_raw(out, cap, &pos, ",\"is_relay\":");
      nm_buf_raw(out, cap, &pos, n->is_relay ? "true" : "false");
      nm_buf_raw(out, cap, &pos, ",\"approved\":");
      nm_buf_raw(out, cap, &pos, n->approved ? "true" : "false");
      nm_buf_raw(out, cap, &pos, ",\"revoked\":");
      nm_buf_raw(out, cap, &pos, n->revoked ? "true" : "false");
      nm_buf_raw(out, cap, &pos, ",\"allowed_dns_suffixes\":");
      nm_buf_json_str(out, cap, &pos, n->allowed_dns_suffixes);
      nm_buf_raw(out, cap, &pos, ",\"endpoints\":[");
      for (size_t e = 0u; e < n->endpoint_count; e++) {
        if (e > 0u) nm_buf_raw(out, cap, &pos, ",");
        nm_buf_json_str(out, cap, &pos, n->endpoints[e]);
      }
      nm_buf_raw(out, cap, &pos, "]}");
    }
  }
  nm_buf_raw(out, cap, &pos, "]");

  if (include_authkeys) {
    nm_buf_raw(out, cap, &pos, ",\"auth_keys\":[");
    for (size_t i = 0u; i < reg->authkey_count; i++) {
      const mesh_netmap_authkey_v1_t *k = &reg->authkeys[i];
      if (i > 0u) nm_buf_raw(out, cap, &pos, ",");
      nm_buf_raw(out, cap, &pos, "{\"id\":");
      nm_buf_json_str(out, cap, &pos, k->id);
      nm_buf_raw(out, cap, &pos, ",\"secret_hash\":");
      nm_buf_json_str(out, cap, &pos, k->secret_hash_hex);
      snprintf(num, sizeof(num),
               ",\"reusable\":%s,\"used_count\":%u,\"max_uses\":%u,"
               "\"created_at_sec\":%llu,\"expires_at_sec\":%llu,\"revoked\":%s",
               k->reusable ? "true" : "false", (unsigned)k->used_count,
               (unsigned)k->max_uses, (unsigned long long)k->created_at_sec,
               (unsigned long long)k->expires_at_sec,
               k->revoked ? "true" : "false");
      nm_buf_raw(out, cap, &pos, num);
      nm_buf_raw(out, cap, &pos, ",\"allowed_dns_suffixes\":");
      nm_buf_json_str(out, cap, &pos, k->allowed_dns_suffixes);
      nm_buf_raw(out, cap, &pos, "}");
    }
    nm_buf_raw(out, cap, &pos, "]");
  }

  nm_buf_raw(out, cap, &pos, "}");
  return pos;
}

static void nm_persist_locked(const mesh_netmap_registry_t *reg) {
  char *buf;
  size_t len;
  if (!reg->state_file[0]) return;
  buf = (char *)calloc(1u, 131072u);
  if (!buf) return;
  len = nm_serialize_netmap_locked(reg, 1, buf, 131072u);
  (void)nm_write_atomic(reg->state_file, buf, len);
  free(buf);
}

static void nm_load_state_locked(mesh_netmap_registry_t *reg) {
  FILE *fp;
  long fsize;
  char *raw;
  json_value_t *doc;
  json_value_t *arr;
  if (!reg->state_file[0]) return;
  fp = fopen(reg->state_file, "rb");
  if (!fp) return;
  if (fseek(fp, 0, SEEK_END) != 0 || (fsize = ftell(fp)) <= 0 ||
      fsize > 131072L) {
    fclose(fp);
    return;
  }
  rewind(fp);
  raw = (char *)calloc(1u, (size_t)fsize + 1u);
  if (!raw) {
    fclose(fp);
    return;
  }
  if (fread(raw, 1u, (size_t)fsize, fp) != (size_t)fsize) {
    fclose(fp);
    free(raw);
    return;
  }
  fclose(fp);
  doc = json_parse(raw, (size_t)fsize);
  free(raw);
  if (!doc || json_type(doc) != JSON_OBJECT) {
    if (doc) json_free(doc);
    return;
  }
  {
    int gen = json_get_int(doc, "generation", 0);
    if (gen > 0) reg->generation = (uint64_t)gen;
  }
  arr = json_object_get(doc, "nodes");
  if (arr && json_type(arr) == JSON_ARRAY) {
    size_t n = json_array_size(arr);
    for (size_t i = 0u; i < n && reg->node_count < MESH_NETMAP_MAX_NODES; i++) {
      json_value_t *it = json_array_get(arr, i);
      mesh_netmap_node_v1_t *dst;
      const char *s;
      json_value_t *eps;
      if (!it || json_type(it) != JSON_OBJECT) continue;
      dst = &reg->nodes[reg->node_count];
      memset(dst, 0, sizeof(*dst));
      s = json_get_string(it, "node_name");
      if (!s || !nm_valid_label(s)) continue;
      snprintf(dst->node_name, sizeof(dst->node_name), "%s", s);
      s = json_get_string(it, "fqdn");
      if (s && s[0])
        snprintf(dst->fqdn, sizeof(dst->fqdn), "%s", s);
      else
        nm_make_fqdn(dst->node_name, reg->domain, dst->fqdn, sizeof(dst->fqdn));
      s = json_get_string(it, "virtual_ip");
      if (!s || !s[0]) continue;
      snprintf(dst->virtual_ip, sizeof(dst->virtual_ip), "%s", s);
      s = json_get_string(it, "ed25519_pubkey");
      if (!s || !nm_is_hex64(s)) continue;
      snprintf(dst->ed25519_pubkey_hex, sizeof(dst->ed25519_pubkey_hex), "%s",
               s);
      s = json_get_string(it, "x25519_pubkey");
      if (s && nm_is_hex64(s))
        snprintf(dst->x25519_pubkey_hex, sizeof(dst->x25519_pubkey_hex), "%s",
                 s);
      s = json_get_string(it, "allowed_dns_suffixes");
      if (s)
        snprintf(dst->allowed_dns_suffixes, sizeof(dst->allowed_dns_suffixes),
                 "%s", s);
      dst->is_relay = json_get_bool(it, "is_relay", false) ? 1 : 0;
      dst->approved = json_get_bool(it, "approved", true) ? 1 : 0;
      dst->revoked = json_get_bool(it, "revoked", false) ? 1 : 0;
      eps = json_object_get(it, "endpoints");
      if (eps && json_type(eps) == JSON_ARRAY) {
        size_t en = json_array_size(eps);
        for (size_t e = 0u; e < en && dst->endpoint_count < MESH_NETMAP_MAX_ENDPOINTS; e++) {
          json_value_t *ev = json_array_get(eps, e);
          const char *es =
              (ev && json_type(ev) == JSON_STRING) ? json_string(ev) : NULL;
          if (es && es[0]) {
            snprintf(dst->endpoints[dst->endpoint_count++], 96u, "%s", es);
          }
        }
      }
      dst->in_use = 1;
      reg->node_count++;
    }
  }
  arr = json_object_get(doc, "auth_keys");
  if (arr && json_type(arr) == JSON_ARRAY) {
    size_t n = json_array_size(arr);
    for (size_t i = 0u; i < n && reg->authkey_count < MESH_NETMAP_MAX_AUTHKEYS;
         i++) {
      json_value_t *it = json_array_get(arr, i);
      mesh_netmap_authkey_v1_t *k;
      const char *id;
      const char *sh;
      const char *suf;
      json_value_t *nv;
      if (!it || json_type(it) != JSON_OBJECT) continue;
      id = json_get_string(it, "id");
      sh = json_get_string(it, "secret_hash");
      if (!id || !id[0] || !sh || !nm_is_hex64(sh)) continue;
      k = &reg->authkeys[reg->authkey_count];
      memset(k, 0, sizeof(*k));
      snprintf(k->id, sizeof(k->id), "%s", id);
      snprintf(k->secret_hash_hex, sizeof(k->secret_hash_hex), "%s", sh);
      k->reusable = json_get_bool(it, "reusable", false) ? 1 : 0;
      k->used_count = (uint32_t)json_get_int(it, "used_count", 0);
      k->max_uses = (uint32_t)json_get_int(it, "max_uses", 1);
      nv = json_object_get(it, "created_at_sec");
      if (nv && json_type(nv) == JSON_NUMBER)
        k->created_at_sec = (uint64_t)json_number(nv);
      nv = json_object_get(it, "expires_at_sec");
      if (nv && json_type(nv) == JSON_NUMBER)
        k->expires_at_sec = (uint64_t)json_number(nv);
      k->revoked = json_get_bool(it, "revoked", false) ? 1 : 0;
      suf = json_get_string(it, "allowed_dns_suffixes");
      if (suf)
        snprintf(k->allowed_dns_suffixes, sizeof(k->allowed_dns_suffixes), "%s",
                 suf);
      reg->authkey_count++;
    }
  }
  json_free(doc);
}

/* =========================================================================
 * Registry Public API
 * ========================================================================= */

int mesh_netmap_registry_create(const mesh_netmap_config_v1_t *cfg,
                                mesh_netmap_registry_t **out_reg) {
  mesh_netmap_registry_t *reg;
  uint32_t ip_u32 = 0u;
  uint8_t prefix;
  uint32_t mask;

  if (!cfg || !out_reg) return MESH_NETMAP_INVALID_ARG;
  *out_reg = NULL;
  prefix = cfg->subnet_prefix ? cfg->subnet_prefix : 24u;
  if (prefix < 16u || prefix > 30u) return MESH_NETMAP_INVALID_ARG;
  if (nm_parse_ipv4((cfg->subnet_ip && cfg->subnet_ip[0]) ? cfg->subnet_ip
                                                          : "10.42.0.0",
                    &ip_u32) != 0)
    return MESH_NETMAP_INVALID_ARG;

  reg = (mesh_netmap_registry_t *)calloc(1u, sizeof(*reg));
  if (!reg) return MESH_NETMAP_UNAVAILABLE;
  sync_mutex_init(&reg->lock);

  mask = (prefix == 32u) ? 0xffffffffu : (~0u << (32u - prefix));
  reg->subnet_base_u32 = ip_u32 & mask;
  reg->subnet_prefix = prefix;
  reg->subnet_host_count = (1u << (32u - prefix));
  nm_format_ipv4(reg->subnet_base_u32, reg->subnet_ip, sizeof(reg->subnet_ip));
  snprintf(reg->domain, sizeof(reg->domain), "%s",
           (cfg->domain && cfg->domain[0]) ? cfg->domain : "mesh.local");
  snprintf(reg->network_id, sizeof(reg->network_id), "%s",
           (cfg->network_id && cfg->network_id[0]) ? cfg->network_id
                                                   : "turbo-mesh");
  if (cfg->state_file && cfg->state_file[0])
    snprintf(reg->state_file, sizeof(reg->state_file), "%s", cfg->state_file);
  reg->ca_enabled = cfg->ca_enabled ? 1 : 0;
  reg->generation = 1u;

  nm_load_state_locked(reg);
  *out_reg = reg;
  return MESH_NETMAP_OK;
}

void mesh_netmap_registry_destroy(mesh_netmap_registry_t *reg) {
  if (!reg) return;
  sync_mutex_destroy(&reg->lock);
  free(reg);
}

int mesh_netmap_registry_upsert_local(mesh_netmap_registry_t *reg,
                                      const char *node_name,
                                      const char *virtual_ip,
                                      const char *ed25519_pubkey_hex,
                                      const char *x25519_pubkey_hex,
                                      const char *endpoint, int is_relay) {
  mesh_netmap_node_v1_t *slot = NULL;
  uint64_t now;
  if (!reg || !node_name || !nm_valid_label(node_name) || !virtual_ip ||
      !virtual_ip[0] || !nm_is_hex64(ed25519_pubkey_hex))
    return MESH_NETMAP_INVALID_ARG;

  now = nm_now_sec(0u);
  sync_mutex_lock(&reg->lock);
  for (size_t i = 0u; i < reg->node_count; i++) {
    if (reg->nodes[i].in_use &&
        nm_streq_ci(reg->nodes[i].ed25519_pubkey_hex, ed25519_pubkey_hex)) {
      slot = &reg->nodes[i];
      break;
    }
  }
  if (!slot) {
    if (reg->node_count >= MESH_NETMAP_MAX_NODES) {
      sync_mutex_unlock(&reg->lock);
      return MESH_NETMAP_EXHAUSTED;
    }
    slot = &reg->nodes[reg->node_count++];
    memset(slot, 0, sizeof(*slot));
    slot->enrolled_at_sec = now;
  }
  slot->in_use = 1;
  snprintf(slot->node_name, sizeof(slot->node_name), "%s", node_name);
  nm_make_fqdn(node_name, reg->domain, slot->fqdn, sizeof(slot->fqdn));
  snprintf(slot->virtual_ip, sizeof(slot->virtual_ip), "%s", virtual_ip);
  snprintf(slot->ed25519_pubkey_hex, sizeof(slot->ed25519_pubkey_hex), "%s",
           ed25519_pubkey_hex);
  if (x25519_pubkey_hex && nm_is_hex64(x25519_pubkey_hex)) {
    snprintf(slot->x25519_pubkey_hex, sizeof(slot->x25519_pubkey_hex), "%s",
             x25519_pubkey_hex);
  }
  if (endpoint && endpoint[0]) {
    slot->endpoint_count = 1u;
    snprintf(slot->endpoints[0], sizeof(slot->endpoints[0]), "%s", endpoint);
  }
  slot->is_relay = is_relay ? 1 : 0;
  slot->approved = 1;
  slot->revoked = 0;
  slot->last_seen_sec = now;
  reg->generation++;
  nm_persist_locked(reg);
  sync_mutex_unlock(&reg->lock);
  return MESH_NETMAP_OK;
}

int mesh_netmap_registry_create_authkey(mesh_netmap_registry_t *reg,
                                        int reusable, uint32_t max_uses,
                                        uint32_t ttl_seconds,
                                        const char *allowed_dns_suffixes,
                                        uint64_t now_sec, char *out_id,
                                        size_t id_cap, char *out_secret,
                                        size_t secret_cap) {
  uint8_t rnd[24];
  char hex_rnd[49];
  char secret[MESH_NETMAP_AUTHKEY_MAX_LEN];
  char id[24];
  mesh_netmap_authkey_v1_t *k;
  uint64_t now;

  if (!reg || !out_id || id_cap < 16u || !out_secret || secret_cap < 64u)
    return MESH_NETMAP_INVALID_ARG;
  if (ttl_seconds == 0u) ttl_seconds = 3600u;
  if (ttl_seconds > 86400u * 30u) ttl_seconds = 86400u * 30u;
  if (!reusable) max_uses = 1u;
  else if (max_uses == 0u) max_uses = 32u;

  if (salts_crypto_random(rnd, sizeof(rnd)) != SALTS_CRYPTO_OK)
    return MESH_NETMAP_UNAVAILABLE;
  nm_hex_encode(rnd, sizeof(rnd), hex_rnd);
  snprintf(id, sizeof(id), "ak_%.12s", hex_rnd);
  snprintf(secret, sizeof(secret), "tskey-mesh-%s", hex_rnd);
  mesh_mgmt_crypto_wipe(rnd, sizeof(rnd));
  mesh_mgmt_crypto_wipe(hex_rnd, sizeof(hex_rnd));

  now = nm_now_sec(now_sec);
  sync_mutex_lock(&reg->lock);
  if (reg->authkey_count >= MESH_NETMAP_MAX_AUTHKEYS) {
    sync_mutex_unlock(&reg->lock);
    mesh_mgmt_crypto_wipe(secret, sizeof(secret));
    return MESH_NETMAP_EXHAUSTED;
  }
  k = &reg->authkeys[reg->authkey_count++];
  memset(k, 0, sizeof(*k));
  snprintf(k->id, sizeof(k->id), "%s", id);
  nm_sha256_hex(secret, k->secret_hash_hex);
  k->reusable = reusable ? 1 : 0;
  k->used_count = 0u;
  k->max_uses = max_uses;
  k->created_at_sec = now;
  k->expires_at_sec = now + ttl_seconds;
  k->revoked = 0;
  if (allowed_dns_suffixes && allowed_dns_suffixes[0]) {
    snprintf(k->allowed_dns_suffixes, sizeof(k->allowed_dns_suffixes), "%s",
             allowed_dns_suffixes);
  }
  nm_persist_locked(reg);
  sync_mutex_unlock(&reg->lock);

  snprintf(out_id, id_cap, "%s", id);
  snprintf(out_secret, secret_cap, "%s", secret);
  mesh_mgmt_crypto_wipe(secret, sizeof(secret));
  return MESH_NETMAP_OK;
}

int mesh_netmap_registry_revoke_authkey(mesh_netmap_registry_t *reg,
                                        const char *key_id) {
  int found = 0;
  if (!reg || !key_id || !key_id[0]) return MESH_NETMAP_INVALID_ARG;
  sync_mutex_lock(&reg->lock);
  for (size_t i = 0u; i < reg->authkey_count; i++) {
    if (strcmp(reg->authkeys[i].id, key_id) == 0) {
      reg->authkeys[i].revoked = 1;
      found = 1;
      break;
    }
  }
  if (found) nm_persist_locked(reg);
  sync_mutex_unlock(&reg->lock);
  return found ? MESH_NETMAP_OK : MESH_NETMAP_NOT_FOUND;
}

size_t mesh_netmap_registry_authkeys_json(mesh_netmap_registry_t *reg,
                                          char *out, size_t cap) {
  size_t pos = 0u;
  char num[128];
  if (!reg || !out || cap == 0u) return 0u;
  sync_mutex_lock(&reg->lock);
  nm_buf_raw(out, cap, &pos, "{\"auth_keys\":[");
  for (size_t i = 0u; i < reg->authkey_count; i++) {
    const mesh_netmap_authkey_v1_t *k = &reg->authkeys[i];
    if (i > 0u) nm_buf_raw(out, cap, &pos, ",");
    nm_buf_raw(out, cap, &pos, "{\"id\":");
    nm_buf_json_str(out, cap, &pos, k->id);
    snprintf(num, sizeof(num),
             ",\"reusable\":%s,\"used_count\":%u,\"max_uses\":%u,"
             "\"expires_at_sec\":%llu,\"revoked\":%s",
             k->reusable ? "true" : "false", (unsigned)k->used_count,
             (unsigned)k->max_uses, (unsigned long long)k->expires_at_sec,
             k->revoked ? "true" : "false");
    nm_buf_raw(out, cap, &pos, num);
    nm_buf_raw(out, cap, &pos, ",\"allowed_dns_suffixes\":");
    nm_buf_json_str(out, cap, &pos, k->allowed_dns_suffixes);
    nm_buf_raw(out, cap, &pos, "}");
  }
  nm_buf_raw(out, cap, &pos, "]}");
  sync_mutex_unlock(&reg->lock);
  return pos;
}

static int nm_ip_in_use_locked(const mesh_netmap_registry_t *reg,
                               uint32_t candidate) {
  char ip_str[32];
  nm_format_ipv4(candidate, ip_str, sizeof(ip_str));
  for (size_t i = 0u; i < reg->node_count; i++) {
    if (reg->nodes[i].in_use && strcmp(reg->nodes[i].virtual_ip, ip_str) == 0)
      return 1;
  }
  return 0;
}

static int nm_alloc_ip_locked(const mesh_netmap_registry_t *reg,
                              const char *hint, char out_ip[32]) {
  if (hint && hint[0]) {
    uint32_t hu32 = 0u;
    if (nm_parse_ipv4(hint, &hu32) == 0 &&
        hu32 > reg->subnet_base_u32 &&
        hu32 < reg->subnet_base_u32 + reg->subnet_host_count - 1u &&
        !nm_ip_in_use_locked(reg, hu32)) {
      nm_format_ipv4(hu32, out_ip, 32u);
      return 0;
    }
  }
  for (uint32_t offset = 1u; offset + 1u < reg->subnet_host_count; offset++) {
    uint32_t cand = reg->subnet_base_u32 + offset;
    if (!nm_ip_in_use_locked(reg, cand)) {
      nm_format_ipv4(cand, out_ip, 32u);
      return 0;
    }
  }
  return -1;
}

int mesh_netmap_registry_enroll(mesh_netmap_registry_t *reg,
                                const mesh_netmap_enroll_request_v1_t *req,
                                mesh_netmap_node_v1_t *out_node) {
  mesh_auth_claims_v1_t claims;
  mesh_netmap_node_v1_t *existing = NULL;
  mesh_netmap_authkey_v1_t *matched_key = NULL;
  char name_low[64];
  uint64_t now;

  if (!reg || !req || !req->proof_token || !req->node_name ||
      !nm_valid_label(req->node_name))
    return MESH_NETMAP_INVALID_ARG;
  if (req->x25519_pubkey_hex && req->x25519_pubkey_hex[0] &&
      !nm_is_hex64(req->x25519_pubkey_hex))
    return MESH_NETMAP_INVALID_ARG;

  now = nm_now_sec(req->now_sec);
  memset(&claims, 0, sizeof(claims));
  if (mesh_auth_verify_self_signed_token(req->proof_token, "mesh-enroll", now,
                                         &claims) != MESH_AUTH_OK) {
    return MESH_NETMAP_UNAUTHORIZED;
  }

  for (size_t i = 0u; req->node_name[i] && i + 1u < sizeof(name_low); i++) {
    name_low[i] = (char)tolower((unsigned char)req->node_name[i]);
    name_low[i + 1u] = '\0';
  }

  sync_mutex_lock(&reg->lock);

  for (size_t i = 0u; i < reg->node_count; i++) {
    if (!reg->nodes[i].in_use) continue;
    if (nm_streq_ci(reg->nodes[i].ed25519_pubkey_hex, claims.node_id_hex)) {
      existing = &reg->nodes[i];
      break;
    }
  }

  if (existing && existing->revoked) {
    sync_mutex_unlock(&reg->lock);
    return MESH_NETMAP_FORBIDDEN;
  }

  /* Check node_name collision against any OTHER node. */
  for (size_t i = 0u; i < reg->node_count; i++) {
    if (!reg->nodes[i].in_use || &reg->nodes[i] == existing) continue;
    if (nm_streq_ci(reg->nodes[i].node_name, name_low)) {
      sync_mutex_unlock(&reg->lock);
      return MESH_NETMAP_CONFLICT;
    }
  }

  /* New nodes MUST present a valid, unexpired, unrevoked AuthKey with remaining uses. */
  if (!existing) {
    char key_hash[65];
    if (!req->auth_key || !req->auth_key[0]) {
      sync_mutex_unlock(&reg->lock);
      return MESH_NETMAP_UNAUTHORIZED;
    }
    nm_sha256_hex(req->auth_key, key_hash);
    for (size_t i = 0u; i < reg->authkey_count; i++) {
      mesh_netmap_authkey_v1_t *k = &reg->authkeys[i];
      if (nm_ct_eq_str64(k->secret_hash_hex, key_hash)) {
        if (!k->revoked && now < k->expires_at_sec &&
            k->used_count < k->max_uses) {
          matched_key = k;
        }
        break;
      }
    }
    if (!matched_key) {
      sync_mutex_unlock(&reg->lock);
      return MESH_NETMAP_UNAUTHORIZED;
    }
    if (reg->node_count >= MESH_NETMAP_MAX_NODES) {
      sync_mutex_unlock(&reg->lock);
      return MESH_NETMAP_EXHAUSTED;
    }
    {
      char allocated_ip[32];
      if (nm_alloc_ip_locked(reg, req->requested_virtual_ip, allocated_ip) != 0) {
        sync_mutex_unlock(&reg->lock);
        return MESH_NETMAP_EXHAUSTED;
      }
      existing = &reg->nodes[reg->node_count++];
      memset(existing, 0, sizeof(*existing));
      existing->in_use = 1;
      existing->approved = 1;
      existing->revoked = 0;
      existing->enrolled_at_sec = now;
      snprintf(existing->virtual_ip, sizeof(existing->virtual_ip), "%s",
               allocated_ip);
      snprintf(existing->ed25519_pubkey_hex,
               sizeof(existing->ed25519_pubkey_hex), "%s", claims.node_id_hex);
      if (matched_key->allowed_dns_suffixes[0]) {
        snprintf(existing->allowed_dns_suffixes,
                 sizeof(existing->allowed_dns_suffixes), "%s",
                 matched_key->allowed_dns_suffixes);
      }
      matched_key->used_count++;
    }
  }

  snprintf(existing->node_name, sizeof(existing->node_name), "%s", name_low);
  nm_make_fqdn(name_low, reg->domain, existing->fqdn, sizeof(existing->fqdn));
  if (req->x25519_pubkey_hex && nm_is_hex64(req->x25519_pubkey_hex)) {
    snprintf(existing->x25519_pubkey_hex, sizeof(existing->x25519_pubkey_hex),
             "%s", req->x25519_pubkey_hex);
  }
  if (req->endpoints && req->endpoint_count > 0u) {
    existing->endpoint_count = 0u;
    for (size_t i = 0u;
         i < req->endpoint_count && existing->endpoint_count < MESH_NETMAP_MAX_ENDPOINTS;
         i++) {
      if (req->endpoints[i] && req->endpoints[i][0]) {
        snprintf(existing->endpoints[existing->endpoint_count++], 96u, "%s",
                 req->endpoints[i]);
      }
    }
  }
  existing->is_relay = req->is_relay ? 1 : 0;
  existing->last_seen_sec = now;
  reg->generation++;
  if (out_node) *out_node = *existing;
  nm_persist_locked(reg);
  sync_mutex_unlock(&reg->lock);
  return MESH_NETMAP_OK;
}

int mesh_netmap_registry_find_by_ed25519(mesh_netmap_registry_t *reg,
                                         const char *ed25519_pubkey_hex,
                                         mesh_netmap_node_v1_t *out_node) {
  int found = 0;
  if (!reg || !nm_is_hex64(ed25519_pubkey_hex)) return MESH_NETMAP_INVALID_ARG;
  sync_mutex_lock(&reg->lock);
  for (size_t i = 0u; i < reg->node_count; i++) {
    if (reg->nodes[i].in_use &&
        nm_streq_ci(reg->nodes[i].ed25519_pubkey_hex, ed25519_pubkey_hex)) {
      if (out_node) *out_node = reg->nodes[i];
      found = 1;
      break;
    }
  }
  sync_mutex_unlock(&reg->lock);
  return found ? MESH_NETMAP_OK : MESH_NETMAP_NOT_FOUND;
}

int mesh_netmap_registry_revoke_node(mesh_netmap_registry_t *reg,
                                     const char *ed25519_pubkey_hex) {
  int found = 0;
  if (!reg || !nm_is_hex64(ed25519_pubkey_hex)) return MESH_NETMAP_INVALID_ARG;
  sync_mutex_lock(&reg->lock);
  for (size_t i = 0u; i < reg->node_count; i++) {
    if (reg->nodes[i].in_use &&
        nm_streq_ci(reg->nodes[i].ed25519_pubkey_hex, ed25519_pubkey_hex)) {
      reg->nodes[i].revoked = 1;
      reg->generation++;
      found = 1;
      break;
    }
  }
  if (found) nm_persist_locked(reg);
  sync_mutex_unlock(&reg->lock);
  return found ? MESH_NETMAP_OK : MESH_NETMAP_NOT_FOUND;
}

size_t mesh_netmap_registry_list_ed25519(mesh_netmap_registry_t *reg,
                                         char out_ids[][65],
                                         char out_names[][96],
                                         char out_vips[][32], size_t cap) {
  size_t count = 0u;
  if (!reg || cap == 0u) return 0u;
  sync_mutex_lock(&reg->lock);
  for (size_t i = 0u; i < reg->node_count && count < cap; i++) {
    const mesh_netmap_node_v1_t *n = &reg->nodes[i];
    if (!n->in_use || !n->approved || n->revoked) continue;
    if (out_ids) memcpy(out_ids[count], n->ed25519_pubkey_hex, 65u);
    if (out_names) snprintf(out_names[count], 96u, "%s", n->node_name);
    if (out_vips) snprintf(out_vips[count], 32u, "%s", n->virtual_ip);
    count++;
  }
  sync_mutex_unlock(&reg->lock);
  return count;
}

size_t mesh_netmap_registry_list_x25519(mesh_netmap_registry_t *reg,
                                        char out_ids[][65], size_t cap) {
  size_t count = 0u;
  if (!reg || !out_ids || cap == 0u) return 0u;
  sync_mutex_lock(&reg->lock);
  for (size_t i = 0u; i < reg->node_count && count < cap; i++) {
    const mesh_netmap_node_v1_t *n = &reg->nodes[i];
    if (!n->in_use || !n->approved || n->revoked ||
        !nm_is_hex64(n->x25519_pubkey_hex))
      continue;
    memcpy(out_ids[count], n->x25519_pubkey_hex, 65u);
    count++;
  }
  sync_mutex_unlock(&reg->lock);
  return count;
}

/* =========================================================================
 * Least-Privilege Authorization (Node-Scoped DNS & Cert Issuance)
 * ========================================================================= */

static int nm_node_owns_relname(const mesh_netmap_node_v1_t *node,
                                const char *relname) {
  size_t rlen = strlen(relname);
  size_t nlen = strlen(node->node_name);
  /* 1. Exact node name: e.g. "bj" */
  if (nm_streq_ci(relname, node->node_name)) return 1;
  /* 2. Subdomain under node name: e.g. "api.bj" */
  if (rlen > nlen + 1u && relname[rlen - nlen - 1u] == '.' &&
      nm_streq_ci(relname + rlen - nlen, node->node_name)) {
    return 1;
  }
  /* 3. Explicit allowlist suffix granted by AuthKey: e.g. "web,api" */
  if (node->allowed_dns_suffixes[0]) {
    const char *p = node->allowed_dns_suffixes;
    while (*p) {
      const char *comma = strchr(p, ',');
      char tok[64];
      size_t tlen = comma ? (size_t)(comma - p) : strlen(p);
      while (tlen > 0u && isspace((unsigned char)*p)) {
        p++;
        tlen--;
      }
      while (tlen > 0u && isspace((unsigned char)p[tlen - 1u])) tlen--;
      if (tlen > 0u && tlen < sizeof(tok)) {
        memcpy(tok, p, tlen);
        tok[tlen] = '\0';
        if (nm_streq_ci(relname, tok)) return 1;
        if (rlen > tlen + 1u && relname[rlen - tlen - 1u] == '.' &&
            nm_streq_ci(relname + rlen - tlen, tok)) {
          return 1;
        }
      }
      if (!comma) break;
      p = comma + 1u;
    }
  }
  return 0;
}

int mesh_netmap_registry_authorize_dns(mesh_netmap_registry_t *reg,
                                       const char *caller_ed25519_hex,
                                       const char *requested_name,
                                       const char *requested_ip,
                                       char *out_normalized_label,
                                       size_t label_cap) {
  mesh_netmap_node_v1_t caller;
  char rel[128];
  if (!reg || !nm_is_hex64(caller_ed25519_hex) || !requested_name ||
      !requested_name[0])
    return MESH_NETMAP_INVALID_ARG;
  if (mesh_netmap_registry_find_by_ed25519(reg, caller_ed25519_hex, &caller) !=
      MESH_NETMAP_OK)
    return MESH_NETMAP_UNAUTHORIZED;
  if (!caller.approved || caller.revoked) return MESH_NETMAP_FORBIDDEN;
  if (requested_ip && requested_ip[0] &&
      strcmp(requested_ip, caller.virtual_ip) != 0)
    return MESH_NETMAP_FORBIDDEN;
  if (nm_normalize_relname(requested_name, reg->domain, rel, sizeof(rel)) != 0)
    return MESH_NETMAP_INVALID_ARG;
  if (!nm_node_owns_relname(&caller, rel)) return MESH_NETMAP_FORBIDDEN;
  if (out_normalized_label && label_cap > 0u)
    snprintf(out_normalized_label, label_cap, "%s", rel);
  return MESH_NETMAP_OK;
}

int mesh_netmap_registry_authorize_cert(mesh_netmap_registry_t *reg,
                                        const char *caller_ed25519_hex,
                                        const char *common_name,
                                        const char *const *dns_sans,
                                        size_t dns_count,
                                        const char *const *ip_sans,
                                        size_t ip_count) {
  mesh_netmap_node_v1_t caller;
  char rel[128];
  if (!reg || !nm_is_hex64(caller_ed25519_hex) || !common_name ||
      !common_name[0])
    return MESH_NETMAP_INVALID_ARG;
  if (mesh_netmap_registry_find_by_ed25519(reg, caller_ed25519_hex, &caller) !=
      MESH_NETMAP_OK)
    return MESH_NETMAP_UNAUTHORIZED;
  if (!caller.approved || caller.revoked) return MESH_NETMAP_FORBIDDEN;

  /* Wildcards are never permitted for node self-service certs. */
  if (strchr(common_name, '*') != NULL) return MESH_NETMAP_FORBIDDEN;
  if (nm_normalize_relname(common_name, reg->domain, rel, sizeof(rel)) != 0 ||
      !nm_node_owns_relname(&caller, rel)) {
    return MESH_NETMAP_FORBIDDEN;
  }
  for (size_t i = 0u; i < dns_count; i++) {
    const char *d = dns_sans ? dns_sans[i] : NULL;
    if (!d || !d[0] || strchr(d, '*') != NULL) return MESH_NETMAP_FORBIDDEN;
    if (nm_normalize_relname(d, reg->domain, rel, sizeof(rel)) != 0 ||
        !nm_node_owns_relname(&caller, rel)) {
      return MESH_NETMAP_FORBIDDEN;
    }
  }
  for (size_t i = 0u; i < ip_count; i++) {
    const char *ip = ip_sans ? ip_sans[i] : NULL;
    if (!ip || strcmp(ip, caller.virtual_ip) != 0) return MESH_NETMAP_FORBIDDEN;
  }
  return MESH_NETMAP_OK;
}

int mesh_netmap_registry_export_json(mesh_netmap_registry_t *reg, char *out,
                                     size_t cap, size_t *out_len) {
  size_t len;
  if (!reg || !out || cap < 64u) return MESH_NETMAP_INVALID_ARG;
  sync_mutex_lock(&reg->lock);
  len = nm_serialize_netmap_locked(reg, 0, out, cap);
  sync_mutex_unlock(&reg->lock);
  if (out_len) *out_len = len;
  return (len + 1u < cap) ? MESH_NETMAP_OK : MESH_NETMAP_EXHAUSTED;
}

/* =========================================================================
 * Offline Snapshot Parsing, Persistence & YAML Generator
 * ========================================================================= */

int mesh_netmap_snapshot_parse_json(const char *json, size_t len,
                                    mesh_netmap_snapshot_v1_t *out_snap) {
  json_value_t *doc;
  json_value_t *arr;
  const char *s;

  if (!json || len == 0u || !out_snap) return MESH_NETMAP_INVALID_ARG;
  memset(out_snap, 0, sizeof(*out_snap));
  doc = json_parse(json, len);
  if (!doc || json_type(doc) != JSON_OBJECT) {
    if (doc) json_free(doc);
    return MESH_NETMAP_INVALID_ARG;
  }
  out_snap->generation = (uint64_t)json_get_int(doc, "generation", 0);
  s = json_get_string(doc, "domain");
  if (s) snprintf(out_snap->domain, sizeof(out_snap->domain), "%s", s);
  s = json_get_string(doc, "network_id");
  if (s) snprintf(out_snap->network_id, sizeof(out_snap->network_id), "%s", s);
  s = json_get_string(doc, "subnet");
  if (s) {
    const char *sl = strchr(s, '/');
    if (sl) {
      size_t n = (size_t)(sl - s);
      if (n >= sizeof(out_snap->subnet_ip)) n = sizeof(out_snap->subnet_ip) - 1u;
      memcpy(out_snap->subnet_ip, s, n);
      out_snap->subnet_ip[n] = '\0';
      out_snap->subnet_prefix = (uint8_t)strtoul(sl + 1u, NULL, 10);
    } else {
      snprintf(out_snap->subnet_ip, sizeof(out_snap->subnet_ip), "%s", s);
      out_snap->subnet_prefix = 24u;
    }
  }
  out_snap->ca_enabled = json_get_bool(doc, "ca_enabled", false) ? 1 : 0;

  arr = json_object_get(doc, "nodes");
  if (arr && json_type(arr) == JSON_ARRAY) {
    size_t n = json_array_size(arr);
    for (size_t i = 0u; i < n && out_snap->node_count < MESH_NETMAP_MAX_NODES;
         i++) {
      json_value_t *it = json_array_get(arr, i);
      mesh_netmap_node_v1_t *dst;
      json_value_t *eps;
      if (!it || json_type(it) != JSON_OBJECT) continue;
      dst = &out_snap->nodes[out_snap->node_count];
      memset(dst, 0, sizeof(*dst));
      s = json_get_string(it, "node_name");
      if (!s || !s[0]) continue;
      snprintf(dst->node_name, sizeof(dst->node_name), "%s", s);
      s = json_get_string(it, "fqdn");
      if (s) snprintf(dst->fqdn, sizeof(dst->fqdn), "%s", s);
      s = json_get_string(it, "virtual_ip");
      if (!s || !s[0]) continue;
      snprintf(dst->virtual_ip, sizeof(dst->virtual_ip), "%s", s);
      s = json_get_string(it, "ed25519_pubkey");
      if (s && nm_is_hex64(s))
        snprintf(dst->ed25519_pubkey_hex, sizeof(dst->ed25519_pubkey_hex), "%s",
                 s);
      s = json_get_string(it, "x25519_pubkey");
      if (s && nm_is_hex64(s))
        snprintf(dst->x25519_pubkey_hex, sizeof(dst->x25519_pubkey_hex), "%s",
                 s);
      dst->is_relay = json_get_bool(it, "is_relay", false) ? 1 : 0;
      dst->approved = json_get_bool(it, "approved", true) ? 1 : 0;
      dst->revoked = json_get_bool(it, "revoked", false) ? 1 : 0;
      eps = json_object_get(it, "endpoints");
      if (eps && json_type(eps) == JSON_ARRAY) {
        size_t en = json_array_size(eps);
        for (size_t e = 0u; e < en && dst->endpoint_count < MESH_NETMAP_MAX_ENDPOINTS; e++) {
          json_value_t *ev = json_array_get(eps, e);
          const char *es =
              (ev && json_type(ev) == JSON_STRING) ? json_string(ev) : NULL;
          if (es && es[0])
            snprintf(dst->endpoints[dst->endpoint_count++], 96u, "%s", es);
        }
      }
      dst->in_use = 1;
      out_snap->node_count++;
    }
  }
  json_free(doc);
  return MESH_NETMAP_OK;
}

int mesh_netmap_snapshot_save_file(const char *path, const char *json,
                                   size_t len) {
  return nm_write_atomic(path, json, len);
}

int mesh_netmap_snapshot_load_file(const char *path,
                                   mesh_netmap_snapshot_v1_t *out_snap) {
  FILE *fp;
  long fsize;
  char *buf;
  int rc;
  if (!path || !out_snap) return MESH_NETMAP_INVALID_ARG;
  fp = fopen(path, "rb");
  if (!fp) return MESH_NETMAP_IO;
  if (fseek(fp, 0, SEEK_END) != 0 || (fsize = ftell(fp)) <= 0 ||
      fsize > 131072L) {
    fclose(fp);
    return MESH_NETMAP_IO;
  }
  rewind(fp);
  buf = (char *)calloc(1u, (size_t)fsize + 1u);
  if (!buf) {
    fclose(fp);
    return MESH_NETMAP_UNAVAILABLE;
  }
  if (fread(buf, 1u, (size_t)fsize, fp) != (size_t)fsize) {
    fclose(fp);
    free(buf);
    return MESH_NETMAP_IO;
  }
  fclose(fp);
  rc = mesh_netmap_snapshot_parse_json(buf, (size_t)fsize, out_snap);
  free(buf);
  return rc;
}

int mesh_netmap_generate_node_yaml(const mesh_netmap_snapshot_v1_t *snap,
                                   const char *self_ed25519_hex,
                                   const char *key_file_path,
                                   uint16_t listen_port,
                                   const char *advertise_ip,
                                   const char *magic_dns_listen,
                                   const char *dns_zone_cache_path,
                                   char *out_yaml, size_t cap,
                                   size_t *out_len) {
  const mesh_netmap_node_v1_t *self = NULL;
  size_t pos = 0u;
  char line[320];
  int has_bootstrap = 0;
  int has_allow = 0;

  if (!snap || !nm_is_hex64(self_ed25519_hex) || !key_file_path || !out_yaml ||
      cap < 256u)
    return MESH_NETMAP_INVALID_ARG;

  for (size_t i = 0u; i < snap->node_count; i++) {
    if (snap->nodes[i].in_use &&
        nm_streq_ci(snap->nodes[i].ed25519_pubkey_hex, self_ed25519_hex)) {
      self = &snap->nodes[i];
      break;
    }
  }
  if (!self) return MESH_NETMAP_NOT_FOUND;

  if (listen_port == 0u) listen_port = 8084u;
  snprintf(line, sizeof(line),
           "# Auto-generated from Network Map (generation=%llu)\n"
           "node_name: %s\n"
           "virtual_ip: %s\n"
           "virtual_prefix: %u\n"
           "listen_port: %u\n"
           "network_id: %s\n"
           "identity_private_key_file: %s\n"
           "ice_enabled: true\n",
           (unsigned long long)snap->generation, self->node_name,
           self->virtual_ip,
           (unsigned)(snap->subnet_prefix ? snap->subnet_prefix : 24u),
           (unsigned)listen_port,
           snap->network_id[0] ? snap->network_id : "turbo-mesh",
           key_file_path);
  nm_buf_raw(out_yaml, cap, &pos, line);

  if (advertise_ip && advertise_ip[0]) {
    snprintf(line, sizeof(line), "advertise_ip: %s\n", advertise_ip);
    nm_buf_raw(out_yaml, cap, &pos, line);
  }
  if (snap->domain[0]) {
    snprintf(line, sizeof(line), "magic_dns_domain: %s\n", snap->domain);
    nm_buf_raw(out_yaml, cap, &pos, line);
  }
  if (magic_dns_listen && magic_dns_listen[0]) {
    snprintf(line, sizeof(line), "magic_dns_listen: %s\n", magic_dns_listen);
    nm_buf_raw(out_yaml, cap, &pos, line);
  }
  if (dns_zone_cache_path && dns_zone_cache_path[0]) {
    snprintf(line, sizeof(line), "magic_dns_file: %s\n", dns_zone_cache_path);
    nm_buf_raw(out_yaml, cap, &pos, line);
  }

  /* Multi-peer direct bootstrap list: ALL OTHER nodes' direct endpoints!
   * Even if the control plane goes offline, surviving peers directly reconnect. */
  for (size_t i = 0u; i < snap->node_count; i++) {
    const mesh_netmap_node_v1_t *p = &snap->nodes[i];
    if (p == self || !p->in_use || !p->approved || p->revoked) continue;
    for (size_t e = 0u; e < p->endpoint_count; e++) {
      if (!p->endpoints[e][0]) continue;
      if (!has_bootstrap) {
        nm_buf_raw(out_yaml, cap, &pos, "bootstrap_peers:\n");
        has_bootstrap = 1;
      }
      snprintf(line, sizeof(line), "  - %s\n", p->endpoints[e]);
      nm_buf_raw(out_yaml, cap, &pos, line);
    }
  }

  /* Peer transport identity allowlist (X25519 node_ids from netmap). */
  for (size_t i = 0u; i < snap->node_count; i++) {
    const mesh_netmap_node_v1_t *p = &snap->nodes[i];
    if (p == self || !p->in_use || !p->approved || p->revoked ||
        !nm_is_hex64(p->x25519_pubkey_hex))
      continue;
    if (!has_allow) {
      nm_buf_raw(out_yaml, cap, &pos, "peer_allow_node_ids:\n");
      has_allow = 1;
    }
    snprintf(line, sizeof(line), "  - %s\n", p->x25519_pubkey_hex);
    nm_buf_raw(out_yaml, cap, &pos, line);
  }

  /* Static MagicDNS fallback names from cached netmap (survives control outage). */
  if (snap->node_count > 0u) {
    nm_buf_raw(out_yaml, cap, &pos, "magic_dns_names:\n");
    for (size_t i = 0u; i < snap->node_count; i++) {
      const mesh_netmap_node_v1_t *p = &snap->nodes[i];
      if (!p->in_use || !p->approved || p->revoked) continue;
      snprintf(line, sizeof(line), "  - %s=%s\n", p->node_name, p->virtual_ip);
      nm_buf_raw(out_yaml, cap, &pos, line);
    }
  }

  if (out_len) *out_len = pos;
  return (pos + 1u < cap) ? MESH_NETMAP_OK : MESH_NETMAP_EXHAUSTED;
}

/* =========================================================================
 * HTTP Client Helpers (Control Plane Enrollment, Netmap, Self-Service DNS/CA)
 * ========================================================================= */

#ifdef _WIN32
typedef SOCKET nm_sock_t;
#define NM_INVALID_SOCK INVALID_SOCKET
static void nm_close_sock(nm_sock_t s) { closesocket(s); }
#else
typedef int nm_sock_t;
#define NM_INVALID_SOCK (-1)
static void nm_close_sock(nm_sock_t s) { close(s); }
#endif

static int nm_send_all_raw(nm_sock_t sock, const uint8_t *buf, size_t len) {
  size_t off = 0u;
  while (off < len) {
    int n = (int)send(sock, (const char *)(buf + off), (int)(len - off), 0);
    if (n <= 0) return -1;
    off += (size_t)n;
  }
  return 0;
}

static int nm_tls_flush_cipher(nm_sock_t sock, crypto_tls_stream *tls) {
  uint8_t out[4096];
  for (;;) {
    size_t got = 0u;
    int rc = crypto_tls_stream_take_cipher(tls, out, sizeof(out), &got);
    if (rc != CRYPTO_TLS_STREAM_OK || got == 0u) break;
    if (nm_send_all_raw(sock, out, got) != 0) return -1;
  }
  return 0;
}

static int nm_tls_handshake(nm_sock_t sock, crypto_tls_stream *tls) {
  uint8_t rx[4096];
  for (int iter = 0; iter < 128; iter++) {
    bool done = false;
    int rc = crypto_tls_stream_handshake(tls, &done);
    if (nm_tls_flush_cipher(sock, tls) != 0) return -1;
    if (rc != CRYPTO_TLS_STREAM_OK) return -1;
    if (done) return crypto_tls_stream_handshake_complete(tls) ? 0 : -1;
    {
      int n = (int)recv(sock, (char *)rx, (int)sizeof(rx), 0);
      if (n <= 0) return -1;
      if (crypto_tls_stream_feed_cipher(tls, rx, (size_t)n) !=
          CRYPTO_TLS_STREAM_OK)
        return -1;
    }
  }
  return -1;
}

static int nm_tls_send_all(nm_sock_t sock, crypto_tls_stream *tls,
                           const uint8_t *buf, size_t len) {
  size_t off = 0u;
  while (off < len) {
    size_t chunk = len - off;
    bool done = false;
    if (chunk > 8192u) chunk = 8192u;
    while (!done) {
      int rc = crypto_tls_stream_write(tls, buf + off, chunk, &done);
      if (nm_tls_flush_cipher(sock, tls) != 0) return -1;
      if (rc != CRYPTO_TLS_STREAM_OK) return -1;
    }
    off += chunk;
  }
  return 0;
}

static size_t nm_decode_chunked_body(const char *src, size_t src_len,
                                     char *dst, size_t dst_cap) {
  size_t pos = 0u;
  size_t out = 0u;
  while (pos < src_len) {
    size_t line_end = pos;
    unsigned long chunk_len = 0ul;
    char *endp = NULL;
    char hex_buf[32];
    size_t hlen;
    while (line_end + 1u < src_len &&
           !(src[line_end] == '\r' && src[line_end + 1u] == '\n'))
      line_end++;
    if (line_end + 1u >= src_len) break;
    hlen = line_end - pos;
    if (hlen == 0u || hlen >= sizeof(hex_buf)) return (size_t)-1;
    memcpy(hex_buf, src + pos, hlen);
    hex_buf[hlen] = '\0';
    chunk_len = strtoul(hex_buf, &endp, 16);
    if (endp == hex_buf) return (size_t)-1;
    pos = line_end + 2u;
    if (chunk_len == 0ul) break;
    if (pos + (size_t)chunk_len > src_len) return (size_t)-1;
    if (out + (size_t)chunk_len >= dst_cap) return (size_t)-1;
    memcpy(dst + out, src + pos, (size_t)chunk_len);
    out += (size_t)chunk_len;
    pos += (size_t)chunk_len;
    if (pos + 2u <= src_len && src[pos] == '\r' && src[pos + 1u] == '\n')
      pos += 2u;
  }
  if (out < dst_cap) dst[out] = '\0';
  return out;
}

static int nm_parse_http_endpoint(const char *api_endpoint, int *out_use_tls,
                                  char *out_host, size_t host_cap,
                                  int *out_port) {
  const char *p = api_endpoint;
  const char *slash = NULL;
  const char *colon = NULL;
  size_t len = 0u;
  int use_tls = 0;
  int default_port = 80;
  if (!api_endpoint || !out_use_tls || !out_host || !out_port) return 0;
  if (strncmp(p, "https://", 8u) == 0) {
    use_tls = 1;
    default_port = 443;
    p += 8u;
  } else if (strncmp(p, "http://", 7u) == 0) {
    use_tls = 0;
    default_port = 80;
    p += 7u;
  } else {
    *out_use_tls = 0;
    return mesh_node_parse_bootstrap_endpoint(api_endpoint, out_host, host_cap,
                                              out_port);
  }
  slash = strchr(p, '/');
  len = slash ? (size_t)(slash - p) : strlen(p);
  if (len == 0u || len >= host_cap) return 0;
  colon = memchr(p, ':', len);
  if (colon) {
    size_t hlen = (size_t)(colon - p);
    int port = atoi(colon + 1);
    if (hlen == 0u || hlen >= host_cap || port <= 0 || port > 65535) return 0;
    memcpy(out_host, p, hlen);
    out_host[hlen] = '\0';
    *out_port = port;
  } else {
    memcpy(out_host, p, len);
    out_host[len] = '\0';
    *out_port = default_port;
  }
  *out_use_tls = use_tls;
  return 1;
}

static int nm_http_call(const char *method, const char *api_endpoint,
                        const char *path, const char *admin_token,
                        const char *node_ed25519_token, const char *body,
                        size_t body_len, uint32_t timeout_ms, int *out_status,
                        char *out_body, size_t out_cap, size_t *out_len) {
  char host[128] = {0};
  int port = 0;
  int use_tls = 0;
  struct addrinfo hints;
  struct addrinfo *res = NULL;
  nm_sock_t sock = NM_INVALID_SOCK;
  crypto_tls_stream_context *tls_ctx = NULL;
  crypto_tls_stream *tls = NULL;
  char host_hdr[160];
  char hdr[2048];
  int hlen;
  char *raw = NULL;
  size_t raw_cap = 65536u;
  size_t raw_len = 0u;
  const char *body_start = NULL;
  int status = 0;
  int rc = MESH_NETMAP_UNAVAILABLE;

  if (!method || !api_endpoint || !path || !out_status || !out_body ||
      out_cap == 0u)
    return MESH_NETMAP_INVALID_ARG;
  if (!nm_parse_http_endpoint(api_endpoint, &use_tls, host, sizeof(host),
                              &port))
    return MESH_NETMAP_INVALID_ARG;
  if (timeout_ms == 0u) timeout_ms = 5000u;

  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  {
    char port_s[16];
    snprintf(port_s, sizeof(port_s), "%d", port);
    if (getaddrinfo(host, port_s, &hints, &res) != 0 || !res)
      return MESH_NETMAP_UNAVAILABLE;
  }
  sock = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
  if (sock == NM_INVALID_SOCK) {
    freeaddrinfo(res);
    return MESH_NETMAP_UNAVAILABLE;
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
    nm_close_sock(sock);
    return MESH_NETMAP_UNAVAILABLE;
  }
  freeaddrinfo(res);

  if (use_tls) {
    static const char *const alpn_list[1] = {"http/1.1"};
    crypto_tls_stream_client_config tcfg;
    memset(&tcfg, 0, sizeof(tcfg));
    tcfg.size = sizeof(tcfg);
    tcfg.server_name = host;
    tcfg.alpn_protocols = alpn_list;
    tcfg.alpn_protocol_count = 1u;
    if (crypto_tls_stream_client_context_create(&tcfg, &tls_ctx) !=
            CRYPTO_TLS_STREAM_OK ||
        !tls_ctx ||
        crypto_tls_stream_create(tls_ctx, false, host,
                                 CRYPTO_TLS_STREAM_MIN_IO_BUFFER_BYTES, &tls) !=
            CRYPTO_TLS_STREAM_OK ||
        !tls || nm_tls_handshake(sock, tls) != 0) {
      if (tls) crypto_tls_stream_destroy(tls);
      if (tls_ctx) crypto_tls_stream_context_release(tls_ctx);
      nm_close_sock(sock);
      return MESH_NETMAP_UNAVAILABLE;
    }
  }

  if ((use_tls && port == 443) || (!use_tls && port == 80)) {
    snprintf(host_hdr, sizeof(host_hdr), "%s", host);
  } else {
    snprintf(host_hdr, sizeof(host_hdr), "%s:%d", host, port);
  }

  hlen = snprintf(
      hdr, sizeof(hdr),
      "%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n"
      "%s%s%s"
      "%s%s%s"
      "%s",
      method, path, host_hdr,
      (admin_token && admin_token[0]) ? "X-Meshd-Token: " : "",
      (admin_token && admin_token[0]) ? admin_token : "",
      (admin_token && admin_token[0]) ? "\r\n" : "",
      (node_ed25519_token && node_ed25519_token[0])
          ? "Authorization: Mesh-Ed25519 "
          : "",
      (node_ed25519_token && node_ed25519_token[0]) ? node_ed25519_token : "",
      (node_ed25519_token && node_ed25519_token[0]) ? "\r\n" : "",
      (body && body_len > 0u) ? "Content-Type: application/json\r\n" : "");
  if (hlen <= 0 || (size_t)hlen >= sizeof(hdr) - 64u) {
    if (tls) crypto_tls_stream_destroy(tls);
    if (tls_ctx) crypto_tls_stream_context_release(tls_ctx);
    nm_close_sock(sock);
    return MESH_NETMAP_INVALID_ARG;
  }
  if (body && body_len > 0u) {
    hlen += snprintf(hdr + hlen, sizeof(hdr) - (size_t)hlen,
                     "Content-Length: %zu\r\n\r\n", body_len);
  } else {
    hlen += snprintf(hdr + hlen, sizeof(hdr) - (size_t)hlen, "\r\n");
  }
  if (use_tls) {
    if (nm_tls_send_all(sock, tls, (const uint8_t *)hdr, (size_t)hlen) != 0 ||
        (body && body_len > 0u &&
         nm_tls_send_all(sock, tls, (const uint8_t *)body, body_len) != 0)) {
      crypto_tls_stream_destroy(tls);
      crypto_tls_stream_context_release(tls_ctx);
      nm_close_sock(sock);
      return MESH_NETMAP_UNAVAILABLE;
    }
  } else {
    if (nm_send_all_raw(sock, (const uint8_t *)hdr, (size_t)hlen) != 0 ||
        (body && body_len > 0u &&
         nm_send_all_raw(sock, (const uint8_t *)body, body_len) != 0)) {
      nm_close_sock(sock);
      return MESH_NETMAP_UNAVAILABLE;
    }
  }

  raw = (char *)malloc(raw_cap);
  if (!raw) {
    if (tls) crypto_tls_stream_destroy(tls);
    if (tls_ctx) crypto_tls_stream_context_release(tls_ctx);
    nm_close_sock(sock);
    return MESH_NETMAP_UNAVAILABLE;
  }
  if (use_tls) {
    uint8_t cipher_rx[4096];
    int done = 0;
    while (!done && raw_len + 1u < raw_cap) {
      size_t got = 0u;
      bool peer_closed = false;
      int trc = crypto_tls_stream_read(tls, (uint8_t *)(raw + raw_len),
                                       raw_cap - 1u - raw_len, &got,
                                       &peer_closed);
      (void)nm_tls_flush_cipher(sock, tls);
      if (trc == CRYPTO_TLS_STREAM_OK && got > 0u) {
        raw_len += got;
        continue;
      }
      if (peer_closed || trc == CRYPTO_TLS_STREAM_EOF) break;
      if (trc == CRYPTO_TLS_STREAM_EBUSY || trc == CRYPTO_TLS_STREAM_OK) {
        int n = (int)recv(sock, (char *)cipher_rx, (int)sizeof(cipher_rx), 0);
        if (n <= 0) {
          done = 1;
          break;
        }
        if (crypto_tls_stream_feed_cipher(tls, cipher_rx, (size_t)n) !=
            CRYPTO_TLS_STREAM_OK)
          break;
      } else {
        break;
      }
    }
  } else {
    while (raw_len + 1u < raw_cap) {
      int n = (int)recv(sock, raw + raw_len, (int)(raw_cap - 1u - raw_len), 0);
      if (n <= 0) break;
      raw_len += (size_t)n;
    }
  }
  raw[raw_len] = '\0';
  if (sscanf(raw, "HTTP/%*d.%*d %d", &status) == 1 &&
      (body_start = strstr(raw, "\r\n\r\n")) != NULL) {
    size_t hdr_len = (size_t)(body_start - raw);
    size_t blen = raw_len - (size_t)((body_start + 4u) - raw);
    int is_chunked = 0;
    for (size_t i = 0u; i + 7u <= hdr_len; i++) {
      if ((raw[i] == 'c' || raw[i] == 'C') &&
          (raw[i + 1u] == 'h' || raw[i + 1u] == 'H') &&
          (raw[i + 2u] == 'u' || raw[i + 2u] == 'U') &&
          (raw[i + 3u] == 'n' || raw[i + 3u] == 'N') &&
          (raw[i + 4u] == 'k' || raw[i + 4u] == 'K') &&
          (raw[i + 5u] == 'e' || raw[i + 5u] == 'E') &&
          (raw[i + 6u] == 'd' || raw[i + 6u] == 'D')) {
        is_chunked = 1;
        break;
      }
    }
    if (is_chunked) {
      size_t dlen = nm_decode_chunked_body(body_start + 4u, blen, out_body,
                                           out_cap);
      if (dlen != (size_t)-1) {
        *out_status = status;
        if (out_len) *out_len = dlen;
        rc = MESH_NETMAP_OK;
      }
    } else if (blen < out_cap) {
      memcpy(out_body, body_start + 4u, blen);
      out_body[blen] = '\0';
      *out_status = status;
      if (out_len) *out_len = blen;
      rc = MESH_NETMAP_OK;
    }
  }
  free(raw);
  if (tls) crypto_tls_stream_destroy(tls);
  if (tls_ctx) crypto_tls_stream_context_release(tls_ctx);
  nm_close_sock(sock);
  return rc;
}

static int nm_sign_node_token(const uint8_t seed32[32], const char *node_name,
                              const char *virtual_ip, const char *audience,
                              char out_tok[MESH_AUTH_TOKEN_MAX_BYTES]) {
  mesh_auth_token_issue_v1_t req;
  memset(&req, 0, sizeof(req));
  req.private_key_32 = seed32;
  req.node_name = (node_name && node_name[0]) ? node_name : "node";
  req.virtual_ip = (virtual_ip && virtual_ip[0]) ? virtual_ip : "";
  req.audience = audience;
  req.ttl_seconds = 60u;
  return mesh_auth_issue_token(&req, out_tok, MESH_AUTH_TOKEN_MAX_BYTES) ==
                 MESH_AUTH_OK
             ? MESH_NETMAP_OK
             : MESH_NETMAP_INVALID_ARG;
}

int mesh_netmap_client_create_authkey(const char *control_api,
                                      const char *admin_token, int reusable,
                                      uint32_t max_uses, uint32_t ttl_seconds,
                                      const char *allowed_dns_suffixes,
                                      uint32_t timeout_ms, char *out_id,
                                      size_t id_cap, char *out_secret,
                                      size_t secret_cap) {
  char body[512];
  size_t pos = 0u;
  char resp[2048];
  size_t rlen = 0u;
  int status = 0;
  json_value_t *doc;
  const char *id;
  const char *sec;

  if (!control_api || !out_id || !out_secret) return MESH_NETMAP_INVALID_ARG;
  {
    char num[128];
    snprintf(num, sizeof(num),
             "{\"reusable\":%s,\"max_uses\":%u,\"ttl_seconds\":%u",
             reusable ? "true" : "false", (unsigned)max_uses,
             (unsigned)ttl_seconds);
    nm_buf_raw(body, sizeof(body), &pos, num);
    if (allowed_dns_suffixes && allowed_dns_suffixes[0]) {
      nm_buf_raw(body, sizeof(body), &pos, ",\"allowed_dns_suffixes\":");
      nm_buf_json_str(body, sizeof(body), &pos, allowed_dns_suffixes);
    }
    nm_buf_raw(body, sizeof(body), &pos, "}");
  }
  if (nm_http_call("POST", control_api, "/v1/auth-keys", admin_token, NULL,
                   body, pos, timeout_ms, &status, resp, sizeof(resp),
                   &rlen) != MESH_NETMAP_OK)
    return MESH_NETMAP_UNAVAILABLE;
  if (status == 401) return MESH_NETMAP_UNAUTHORIZED;
  if (status == 403) return MESH_NETMAP_FORBIDDEN;
  if (status != 200) return MESH_NETMAP_UNAVAILABLE;

  doc = json_parse(resp, rlen);
  if (!doc || json_type(doc) != JSON_OBJECT) {
    if (doc) json_free(doc);
    return MESH_NETMAP_UNAVAILABLE;
  }
  id = json_get_string(doc, "id");
  sec = json_get_string(doc, "auth_key");
  if (!id || !sec) {
    json_free(doc);
    return MESH_NETMAP_UNAVAILABLE;
  }
  snprintf(out_id, id_cap, "%s", id);
  snprintf(out_secret, secret_cap, "%s", sec);
  json_free(doc);
  return MESH_NETMAP_OK;
}

int mesh_netmap_client_enroll(const char *control_api, const char *auth_key,
                              const uint8_t seed32[32], const char *node_name,
                              const char *endpoint, int is_relay,
                              uint32_t timeout_ms,
                              mesh_netmap_node_v1_t *out_node) {
  char ed_hex[65];
  char x_hex[65];
  char proof[MESH_AUTH_TOKEN_MAX_BYTES];
  char body[2048];
  size_t pos = 0u;
  char resp[4096];
  size_t rlen = 0u;
  int status = 0;
  json_value_t *doc;
  const char *s;

  if (!control_api || !seed32 || !node_name || !node_name[0])
    return MESH_NETMAP_INVALID_ARG;
  if (mesh_netmap_derive_keypair_hex(seed32, ed_hex, x_hex) != MESH_NETMAP_OK)
    return MESH_NETMAP_INVALID_ARG;
  if (nm_sign_node_token(seed32, node_name, "", "mesh-enroll", proof) !=
      MESH_NETMAP_OK)
    return MESH_NETMAP_INVALID_ARG;

  nm_buf_raw(body, sizeof(body), &pos, "{\"node_name\":");
  nm_buf_json_str(body, sizeof(body), &pos, node_name);
  nm_buf_raw(body, sizeof(body), &pos, ",\"proof_token\":");
  nm_buf_json_str(body, sizeof(body), &pos, proof);
  nm_buf_raw(body, sizeof(body), &pos, ",\"x25519_pubkey\":");
  nm_buf_json_str(body, sizeof(body), &pos, x_hex);
  if (auth_key && auth_key[0]) {
    nm_buf_raw(body, sizeof(body), &pos, ",\"auth_key\":");
    nm_buf_json_str(body, sizeof(body), &pos, auth_key);
  }
  nm_buf_raw(body, sizeof(body), &pos, ",\"is_relay\":");
  nm_buf_raw(body, sizeof(body), &pos, is_relay ? "true" : "false");
  if (endpoint && endpoint[0]) {
    nm_buf_raw(body, sizeof(body), &pos, ",\"endpoints\":[");
    nm_buf_json_str(body, sizeof(body), &pos, endpoint);
    nm_buf_raw(body, sizeof(body), &pos, "]");
  }
  nm_buf_raw(body, sizeof(body), &pos, "}");

  if (nm_http_call("POST", control_api, "/v1/enroll", NULL, NULL, body, pos,
                   timeout_ms, &status, resp, sizeof(resp),
                   &rlen) != MESH_NETMAP_OK)
    return MESH_NETMAP_UNAVAILABLE;
  if (status == 401) return MESH_NETMAP_UNAUTHORIZED;
  if (status == 403) return MESH_NETMAP_FORBIDDEN;
  if (status == 409) return MESH_NETMAP_CONFLICT;
  if (status != 200) return MESH_NETMAP_UNAVAILABLE;

  if (out_node) {
    memset(out_node, 0, sizeof(*out_node));
    doc = json_parse(resp, rlen);
    if (!doc || json_type(doc) != JSON_OBJECT) {
      if (doc) json_free(doc);
      return MESH_NETMAP_UNAVAILABLE;
    }
    out_node->in_use = 1;
    out_node->approved = 1;
    s = json_get_string(doc, "node_name");
    if (s) snprintf(out_node->node_name, sizeof(out_node->node_name), "%s", s);
    s = json_get_string(doc, "fqdn");
    if (s) snprintf(out_node->fqdn, sizeof(out_node->fqdn), "%s", s);
    s = json_get_string(doc, "virtual_ip");
    if (s)
      snprintf(out_node->virtual_ip, sizeof(out_node->virtual_ip), "%s", s);
    snprintf(out_node->ed25519_pubkey_hex,
             sizeof(out_node->ed25519_pubkey_hex), "%s", ed_hex);
    snprintf(out_node->x25519_pubkey_hex, sizeof(out_node->x25519_pubkey_hex),
             "%s", x_hex);
    json_free(doc);
  }
  return MESH_NETMAP_OK;
}

int mesh_netmap_client_fetch_netmap(const char *control_api,
                                    const uint8_t *seed32_opt,
                                    const char *node_name_opt,
                                    const char *virtual_ip_opt,
                                    const char *admin_token_opt,
                                    uint32_t timeout_ms, char *out_json,
                                    size_t json_cap, size_t *out_len) {
  char tok[MESH_AUTH_TOKEN_MAX_BYTES] = {0};
  int status = 0;
  if (!control_api || !out_json || json_cap < 64u)
    return MESH_NETMAP_INVALID_ARG;
  if (seed32_opt) {
    if (nm_sign_node_token(seed32_opt, node_name_opt, virtual_ip_opt,
                           "mesh-control", tok) != MESH_NETMAP_OK)
      return MESH_NETMAP_INVALID_ARG;
  }
  if (nm_http_call("GET", control_api, "/v1/netmap", admin_token_opt,
                   tok[0] ? tok : NULL, NULL, 0u, timeout_ms, &status, out_json,
                   json_cap, out_len) != MESH_NETMAP_OK)
    return MESH_NETMAP_UNAVAILABLE;
  if (status == 401) return MESH_NETMAP_UNAUTHORIZED;
  if (status == 403) return MESH_NETMAP_FORBIDDEN;
  if (status != 200) return MESH_NETMAP_UNAVAILABLE;
  return MESH_NETMAP_OK;
}

int mesh_netmap_client_self_dns_set(const char *control_api,
                                    const uint8_t seed32[32],
                                    const char *node_name,
                                    const char *virtual_ip,
                                    const char *record_name,
                                    uint32_t timeout_ms) {
  char tok[MESH_AUTH_TOKEN_MAX_BYTES];
  char body[512];
  size_t pos = 0u;
  char resp[2048];
  int status = 0;

  if (!control_api || !seed32 || !record_name || !record_name[0])
    return MESH_NETMAP_INVALID_ARG;
  if (nm_sign_node_token(seed32, node_name, virtual_ip, "mesh-control", tok) !=
      MESH_NETMAP_OK)
    return MESH_NETMAP_INVALID_ARG;
  nm_buf_raw(body, sizeof(body), &pos, "{\"name\":");
  nm_buf_json_str(body, sizeof(body), &pos, record_name);
  if (virtual_ip && virtual_ip[0]) {
    nm_buf_raw(body, sizeof(body), &pos, ",\"virtual_ip\":");
    nm_buf_json_str(body, sizeof(body), &pos, virtual_ip);
  }
  nm_buf_raw(body, sizeof(body), &pos, "}");

  if (nm_http_call("POST", control_api, "/v1/dns/self", NULL, tok, body, pos,
                   timeout_ms, &status, resp, sizeof(resp),
                   NULL) != MESH_NETMAP_OK)
    return MESH_NETMAP_UNAVAILABLE;
  if (status == 401) return MESH_NETMAP_UNAUTHORIZED;
  if (status == 403) return MESH_NETMAP_FORBIDDEN;
  if (status != 200) return MESH_NETMAP_UNAVAILABLE;
  return MESH_NETMAP_OK;
}

int mesh_netmap_client_self_ca_issue(const char *control_api,
                                     const uint8_t seed32[32],
                                     const char *node_name,
                                     const char *virtual_ip,
                                     const char *common_name,
                                     const char *const *dns_sans,
                                     size_t dns_count,
                                     const char *const *ip_sans,
                                     size_t ip_count, uint32_t ttl_seconds,
                                     uint32_t timeout_ms,
                                     mesh_pki_bundle_v1_t *out_leaf,
                                     char *out_ca_pem, size_t ca_pem_cap) {
  char tok[MESH_AUTH_TOKEN_MAX_BYTES];
  char body[2048];
  size_t pos = 0u;
  char *resp = NULL;
  size_t rlen = 0u;
  int status = 0;
  json_value_t *doc = NULL;
  const char *cert_pem;
  const char *key_pem;
  const char *ca_pem;
  const char *sha;
  int rc = MESH_NETMAP_UNAVAILABLE;

  if (!control_api || !seed32 || !common_name || !common_name[0] || !out_leaf)
    return MESH_NETMAP_INVALID_ARG;
  memset(out_leaf, 0, sizeof(*out_leaf));
  if (nm_sign_node_token(seed32, node_name, virtual_ip, "mesh-control", tok) !=
      MESH_NETMAP_OK)
    return MESH_NETMAP_INVALID_ARG;

  nm_buf_raw(body, sizeof(body), &pos, "{\"common_name\":");
  nm_buf_json_str(body, sizeof(body), &pos, common_name);
  if (ttl_seconds > 0u) {
    char num[64];
    snprintf(num, sizeof(num), ",\"ttl_seconds\":%u", (unsigned)ttl_seconds);
    nm_buf_raw(body, sizeof(body), &pos, num);
  }
  if (dns_sans && dns_count > 0u) {
    nm_buf_raw(body, sizeof(body), &pos, ",\"dns_names\":[");
    for (size_t i = 0u; i < dns_count; i++) {
      if (i > 0u) nm_buf_raw(body, sizeof(body), &pos, ",");
      nm_buf_json_str(body, sizeof(body), &pos, dns_sans[i]);
    }
    nm_buf_raw(body, sizeof(body), &pos, "]");
  }
  if (ip_sans && ip_count > 0u) {
    nm_buf_raw(body, sizeof(body), &pos, ",\"ip_addresses\":[");
    for (size_t i = 0u; i < ip_count; i++) {
      if (i > 0u) nm_buf_raw(body, sizeof(body), &pos, ",");
      nm_buf_json_str(body, sizeof(body), &pos, ip_sans[i]);
    }
    nm_buf_raw(body, sizeof(body), &pos, "]");
  }
  nm_buf_raw(body, sizeof(body), &pos, "}");

  resp = (char *)calloc(1u, 32768u);
  if (!resp) return MESH_NETMAP_UNAVAILABLE;
  if (nm_http_call("POST", control_api, "/v1/ca/issue", NULL, tok, body, pos,
                   timeout_ms, &status, resp, 32768u, &rlen) != MESH_NETMAP_OK) {
    free(resp);
    return MESH_NETMAP_UNAVAILABLE;
  }
  if (status == 401) {
    free(resp);
    return MESH_NETMAP_UNAUTHORIZED;
  }
  if (status == 403) {
    free(resp);
    return MESH_NETMAP_FORBIDDEN;
  }
  if (status != 200) {
    free(resp);
    return MESH_NETMAP_UNAVAILABLE;
  }

  doc = json_parse(resp, rlen);
  free(resp);
  if (!doc || json_type(doc) != JSON_OBJECT) {
    if (doc) json_free(doc);
    return MESH_NETMAP_UNAVAILABLE;
  }
  cert_pem = json_get_string(doc, "certificate_pem");
  key_pem = json_get_string(doc, "private_key_pem");
  ca_pem = json_get_string(doc, "ca_certificate_pem");
  sha = json_get_string(doc, "sha256");
  if (cert_pem && key_pem && strlen(cert_pem) < sizeof(out_leaf->cert_pem) &&
      strlen(key_pem) < sizeof(out_leaf->key_pem)) {
    snprintf(out_leaf->cert_pem, sizeof(out_leaf->cert_pem), "%s", cert_pem);
    out_leaf->cert_pem_len = strlen(out_leaf->cert_pem);
    snprintf(out_leaf->key_pem, sizeof(out_leaf->key_pem), "%s", key_pem);
    out_leaf->key_pem_len = strlen(out_leaf->key_pem);
    if (sha) snprintf(out_leaf->sha256_hex, sizeof(out_leaf->sha256_hex), "%s", sha);
    {
      json_value_t *sv = json_object_get(doc, "serial");
      if (sv && json_type(sv) == JSON_NUMBER)
        out_leaf->serial = (uint64_t)json_number(sv);
      sv = json_object_get(doc, "not_before_ms");
      if (sv && json_type(sv) == JSON_NUMBER)
        out_leaf->not_before_ms = (uint64_t)json_number(sv);
      sv = json_object_get(doc, "expires_at_ms");
      if (sv && json_type(sv) == JSON_NUMBER)
        out_leaf->expires_at_ms = (uint64_t)json_number(sv);
    }
    if (out_ca_pem && ca_pem_cap > 0u && ca_pem)
      snprintf(out_ca_pem, ca_pem_cap, "%s", ca_pem);
    rc = MESH_NETMAP_OK;
  }
  json_free(doc);
  return rc;
}
