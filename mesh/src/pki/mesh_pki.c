#include "mesh_pki.h"

#include "mesh_config.h"
#include "mesh_mgmt_crypto.h"

#include <asn1.h>
#include <crypto/asn1_crypto.h>
#include <crypto/ecdsa.h>
#include <crypto/key.h>
#include <crypto/sha256.h>
#include <crypto/symmetric.h>
#include <crypto/x509_der.h>
#include <file/fs.h>
#include <json_parser.h>
#include <threads/threads.h>

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET pki_sock_t;
#define PKI_INVALID_SOCK INVALID_SOCKET
#define pki_close_sock closesocket
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
typedef int pki_sock_t;
#define PKI_INVALID_SOCK (-1)
#define pki_close_sock close
#endif

/* DER OID contents (without tag/length). */
static const uint8_t PKI_OID_ECDSA_SHA256[] = {0x2au, 0x86u, 0x48u, 0xceu,
                                               0x3du, 0x04u, 0x03u, 0x02u};
static const uint8_t PKI_OID_ORG_NAME[] = {0x55u, 0x04u, 0x0au};
static const uint8_t PKI_OID_COMMON_NAME[] = {0x55u, 0x04u, 0x03u};
static const uint8_t PKI_OID_EXT_SKI[] = {0x55u, 0x1du, 0x0eu};
static const uint8_t PKI_OID_EXT_KEY_USAGE[] = {0x55u, 0x1du, 0x0fu};
static const uint8_t PKI_OID_EXT_SAN[] = {0x55u, 0x1du, 0x11u};
static const uint8_t PKI_OID_EXT_BASIC_CONSTRAINTS[] = {0x55u, 0x1du, 0x13u};
static const uint8_t PKI_OID_EXT_EKU[] = {0x55u, 0x1du, 0x25u};
static const uint8_t PKI_OID_EKU_SERVER_AUTH[] = {0x2bu, 0x06u, 0x01u, 0x05u,
                                                  0x05u, 0x07u, 0x03u, 0x01u};
static const uint8_t PKI_OID_EKU_CLIENT_AUTH[] = {0x2bu, 0x06u, 0x01u, 0x05u,
                                                  0x05u, 0x07u, 0x03u, 0x02u};

#define PKI_DER_BUF_CAP 4096u
#define PKI_HTTP_MAX_RESP (64u * 1024u)

typedef struct {
  uint8_t data[PKI_DER_BUF_CAP];
  size_t len;
} pki_der_buf_t;

uint64_t mesh_pki_wall_clock_ms(void) {
  time_t now = time(NULL);
  if (now <= 0) return 0u;
  return (uint64_t)now * 1000u;
}

void mesh_pki_bundle_wipe(mesh_pki_bundle_v1_t *bundle) {
  if (!bundle) return;
  mesh_mgmt_crypto_wipe(bundle->key_pem, sizeof(bundle->key_pem));
  memset(bundle, 0, sizeof(*bundle));
}

static int der_append_raw(pki_der_buf_t *buf, const void *src, size_t len) {
  if (!buf || (len > 0u && !src)) return -1;
  if (len > sizeof(buf->data) - buf->len) return -1;
  if (len > 0u) memcpy(buf->data + buf->len, src, len);
  buf->len += len;
  return 0;
}

static int der_append_tlv(pki_der_buf_t *buf, uint8_t tag_class,
                          uint8_t constructed, uint32_t tag_number,
                          const void *content, size_t content_size) {
  size_t written = 0u;
  if (!buf) return -1;
  if (asn1_encode_tlv(tag_class, constructed, tag_number, content, content_size,
                      SALTS_ASN1_DER, 0u, buf->data + buf->len,
                      sizeof(buf->data) - buf->len,
                      &written) != SALTS_ASN1_OK)
    return -1;
  buf->len += written;
  return 0;
}

static int der_encode_uint_bytes(const uint8_t *be, size_t len,
                                 pki_der_buf_t *out) {
  uint8_t tmp[64];
  size_t off = 0u;
  size_t out_len = 0u;
  if (!be || len == 0u || !out) return -1;
  while (off + 1u < len && be[off] == 0u) off++;
  len -= off;
  be += off;
  if (len + 1u > sizeof(tmp)) return -1;
  if (be[0] & 0x80u) {
    tmp[0] = 0x00u;
    memcpy(tmp + 1u, be, len);
    out_len = len + 1u;
  } else {
    memcpy(tmp, be, len);
    out_len = len;
  }
  return der_append_tlv(out, 0u, 0u, 2u, tmp, out_len);
}

static int der_append_u64_integer(pki_der_buf_t *buf, uint64_t val) {
  uint8_t be[8];
  for (int i = 7; i >= 0; i--) {
    be[i] = (uint8_t)(val & 0xffu);
    val >>= 8u;
  }
  return der_encode_uint_bytes(be, sizeof(be), buf);
}

static int der_append_alg_ecdsa_sha256(pki_der_buf_t *buf) {
  pki_der_buf_t inner;
  inner.len = 0u;
  if (der_append_tlv(&inner, 0u, 0u, 6u, PKI_OID_ECDSA_SHA256,
                     sizeof(PKI_OID_ECDSA_SHA256)) != 0)
    return -1;
  return der_append_tlv(buf, 0u, 1u, 16u, inner.data, inner.len);
}

static int der_append_rdn_utf8(pki_der_buf_t *name_seq, const uint8_t *oid,
                               size_t oid_len, const char *text) {
  pki_der_buf_t atv_content;
  pki_der_buf_t atv_seq;
  size_t text_len = strlen(text);
  if (text_len == 0u || text_len > 128u) return -1;
  atv_content.len = 0u;
  atv_seq.len = 0u;
  if (der_append_tlv(&atv_content, 0u, 0u, 6u, oid, oid_len) != 0) return -1;
  if (der_append_tlv(&atv_content, 0u, 0u, 12u, text, text_len) != 0) return -1;
  if (der_append_tlv(&atv_seq, 0u, 1u, 16u, atv_content.data,
                     atv_content.len) != 0)
    return -1;
  return der_append_tlv(name_seq, 0u, 1u, 17u, atv_seq.data, atv_seq.len);
}

static int der_build_name(const char *org, const char *cn, pki_der_buf_t *out) {
  pki_der_buf_t body;
  body.len = 0u;
  out->len = 0u;
  if (org && org[0]) {
    if (der_append_rdn_utf8(&body, PKI_OID_ORG_NAME, sizeof(PKI_OID_ORG_NAME),
                            org) != 0)
      return -1;
  }
  if (!cn || !cn[0]) return -1;
  if (der_append_rdn_utf8(&body, PKI_OID_COMMON_NAME,
                          sizeof(PKI_OID_COMMON_NAME), cn) != 0)
    return -1;
  return der_append_tlv(out, 0u, 1u, 16u, body.data, body.len);
}

/* Howard Hinnant's civil_from_days: exact UTC date from Unix epoch days. */
static void civil_from_days(int64_t z, int *out_y, int *out_m, int *out_d) {
  int64_t era;
  uint64_t doe;
  uint64_t yoe;
  int64_t y;
  uint64_t doy;
  uint64_t mp;
  uint64_t d;
  uint64_t m;

  z += 719468;
  era = (z >= 0 ? z : z - 146096) / 146097;
  doe = (uint64_t)(z - era * 146097);
  yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
  y = (int64_t)yoe + era * 400;
  doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
  mp = (5u * doy + 2u) / 153u;
  d = doy - (153u * mp + 2u) / 5u + 1u;
  m = mp + (mp < 10u ? 3u : (uint64_t)-9);
  y += (m <= 2u ? 1 : 0);
  *out_y = (int)y;
  *out_m = (int)m;
  *out_d = (int)d;
}

static int der_append_x509_time(pki_der_buf_t *buf, uint64_t epoch_sec) {
  int64_t days = (int64_t)(epoch_sec / 86400u);
  uint64_t rem = epoch_sec % 86400u;
  int hour = (int)(rem / 3600u);
  int min = (int)((rem % 3600u) / 60u);
  int sec = (int)(rem % 60u);
  int year = 0, month = 0, day = 0;
  char text[24];
  int n;

  civil_from_days(days, &year, &month, &day);
  if (year >= 1950 && year <= 2049) {
    n = snprintf(text, sizeof(text), "%02d%02d%02d%02d%02d%02dZ", year % 100,
                 month, day, hour, min, sec);
    if (n != 13) return -1;
    return der_append_tlv(buf, 0u, 0u, 23u, text, 13u);
  }
  n = snprintf(text, sizeof(text), "%04d%02d%02d%02d%02d%02dZ", year, month,
               day, hour, min, sec);
  if (n != 15) return -1;
  return der_append_tlv(buf, 0u, 0u, 24u, text, 15u);
}

static int der_append_extension(pki_der_buf_t *ext_list, const uint8_t *oid,
                                size_t oid_len, int critical,
                                const uint8_t *ext_value,
                                size_t ext_value_len) {
  pki_der_buf_t item;
  item.len = 0u;
  if (der_append_tlv(&item, 0u, 0u, 6u, oid, oid_len) != 0) return -1;
  if (critical) {
    static const uint8_t der_true = 0xffu;
    if (der_append_tlv(&item, 0u, 0u, 1u, &der_true, 1u) != 0) return -1;
  }
  if (der_append_tlv(&item, 0u, 0u, 4u, ext_value, ext_value_len) != 0)
    return -1;
  return der_append_tlv(ext_list, 0u, 1u, 16u, item.data, item.len);
}

static int pem_encode(const char *label, const uint8_t *der, size_t der_len,
                      char *out_pem, size_t cap, size_t *out_len) {
  static const char b64[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t pos = 0u;
  size_t col = 0u;
  int n;

  if (!label || !der || der_len == 0u || !out_pem || !out_len) return -1;
  n = snprintf(out_pem, cap, "-----BEGIN %s-----\n", label);
  if (n < 0 || (size_t)n >= cap) return -1;
  pos = (size_t)n;

  for (size_t i = 0u; i < der_len; i += 3u) {
    uint32_t v = ((uint32_t)der[i]) << 16u;
    char quad[4];
    if (i + 1u < der_len) v |= ((uint32_t)der[i + 1u]) << 8u;
    if (i + 2u < der_len) v |= (uint32_t)der[i + 2u];
    quad[0] = b64[(v >> 18u) & 0x3fu];
    quad[1] = b64[(v >> 12u) & 0x3fu];
    quad[2] = (i + 1u < der_len) ? b64[(v >> 6u) & 0x3fu] : '=';
    quad[3] = (i + 2u < der_len) ? b64[v & 0x3fu] : '=';
    for (int j = 0; j < 4; j++) {
      if (pos + 2u >= cap) return -1;
      out_pem[pos++] = quad[j];
      col++;
      if (col == 64u) {
        out_pem[pos++] = '\n';
        col = 0u;
      }
    }
  }
  if (col != 0u) {
    if (pos + 2u >= cap) return -1;
    out_pem[pos++] = '\n';
  }
  n = snprintf(out_pem + pos, cap - pos, "-----END %s-----\n", label);
  if (n < 0 || pos + (size_t)n >= cap) return -1;
  pos += (size_t)n;
  *out_len = pos;
  return 0;
}

static int b64_val(unsigned char ch) {
  if (ch >= 'A' && ch <= 'Z') return (int)(ch - 'A');
  if (ch >= 'a' && ch <= 'z') return (int)(ch - 'a') + 26;
  if (ch >= '0' && ch <= '9') return (int)(ch - '0') + 52;
  if (ch == '+') return 62;
  if (ch == '/') return 63;
  return -1;
}

static int pem_decode_first_cert(const char *pem, size_t pem_len,
                                 uint8_t *out_der, size_t cap,
                                 size_t *out_len) {
  static const char begin_marker[] = "-----BEGIN CERTIFICATE-----";
  static const char end_marker[] = "-----END CERTIFICATE-----";
  const char *start = NULL;
  const char *end = NULL;
  size_t written = 0u;
  int group[4];
  int g_len = 0;
  int pad = 0;

  if (!pem || pem_len == 0u || !out_der || !out_len) return -1;
  start = strstr(pem, begin_marker);
  if (!start) return -1;
  start += sizeof(begin_marker) - 1u;
  end = strstr(start, end_marker);
  if (!end) return -1;

  for (const char *p = start; p < end; p++) {
    unsigned char ch = (unsigned char)*p;
    if (ch == '\r' || ch == '\n' || ch == ' ' || ch == '\t') continue;
    if (ch == '=') {
      group[g_len++] = 0;
      pad++;
    } else {
      int v = b64_val(ch);
      if (v < 0 || pad > 0) return -1;
      group[g_len++] = v;
    }
    if (g_len == 4) {
      size_t emit = (pad == 0) ? 3u : (pad == 1 ? 2u : 1u);
      if (pad > 2 || written + emit > cap) return -1;
      out_der[written++] = (uint8_t)((group[0] << 2) | (group[1] >> 4));
      if (emit >= 2u)
        out_der[written++] =
            (uint8_t)(((group[1] & 0x0f) << 4) | (group[2] >> 2));
      if (emit >= 3u)
        out_der[written++] = (uint8_t)(((group[2] & 0x03) << 6) | group[3]);
      g_len = 0;
      if (pad > 0) break;
    }
  }
  if (g_len != 0 || written == 0u) return -1;
  *out_len = written;
  return 0;
}

static void sha256_to_hex(const uint8_t digest[32], char hex[65]) {
  static const char lut[] = "0123456789abcdef";
  for (size_t i = 0u; i < 32u; i++) {
    hex[i * 2u] = lut[digest[i] >> 4u];
    hex[i * 2u + 1u] = lut[digest[i] & 0x0fu];
  }
  hex[64] = '\0';
}

static int generate_p256_key(salts_crypto_key **out_key,
                             uint8_t out_pub65[65]) {
  uint8_t priv[32];
  uint8_t pub64[64];
  uint8_t pub65[65];

  if (!out_key) return -1;
  *out_key = NULL;
  for (int attempt = 0; attempt < 16; attempt++) {
    salts_crypto_bytes pub_b;
    salts_crypto_bytes priv_b;
    if (salts_crypto_random(priv, sizeof(priv)) != SALTS_CRYPTO_OK) {
      mesh_mgmt_crypto_wipe(priv, sizeof(priv));
      return -1;
    }
    if (salts_crypto_ecdsa_public_key(SALTS_CRYPTO_EC_P256, priv, sizeof(priv),
                                      pub64, sizeof(pub64)) != SALTS_CRYPTO_OK) {
      continue;
    }
    pub65[0] = 0x04u;
    memcpy(pub65 + 1u, pub64, 64u);
    pub_b.data = pub65;
    pub_b.size = sizeof(pub65);
    priv_b.data = priv;
    priv_b.size = sizeof(priv);
    if (salts_crypto_key_from_ec(SALTS_CRYPTO_EC_P256, pub_b, priv_b,
                                 out_key) == SALTS_CRYPTO_OK &&
        *out_key != NULL) {
      if (out_pub65) memcpy(out_pub65, pub65, sizeof(pub65));
      mesh_mgmt_crypto_wipe(priv, sizeof(priv));
      return 0;
    }
  }
  mesh_mgmt_crypto_wipe(priv, sizeof(priv));
  return -1;
}

static int sign_tbs_ecdsa_sha256_der(const salts_crypto_key *signer_key,
                                     const uint8_t *tbs, size_t tbs_len,
                                     pki_der_buf_t *out_sig_der) {
  uint8_t sig_raw[128];
  size_t sig_len = 0u;
  const uint8_t *r_ptr = NULL;
  const uint8_t *s_ptr = NULL;
  size_t r_len = 0u;
  size_t s_len = 0u;

  if (!signer_key || !tbs || tbs_len == 0u || !out_sig_der) return -1;
  out_sig_der->len = 0u;
  if (salts_crypto_key_sign(signer_key, SALTS_CRYPTO_ECDSA, SALTS_CRYPTO_SHA256,
                            tbs, tbs_len, sig_raw, sizeof(sig_raw),
                            &sig_len) != SALTS_CRYPTO_OK ||
      sig_len == 0u)
    return -1;

  /* If backend already returned canonical ASN.1 DER Ecdsa-Sig-Value, use it. */
  if (crypto_asn1_ecdsa_signature_decode(sig_raw, sig_len, &r_ptr, &r_len,
                                         &s_ptr, &s_len) == SALTS_ASN1_OK) {
    return der_append_raw(out_sig_der, sig_raw, sig_len);
  }
  /* Otherwise backend returned fixed-width raw R || S (64 bytes for P-256). */
  if (sig_len == 64u) {
    pki_der_buf_t rs_seq;
    rs_seq.len = 0u;
    if (der_encode_uint_bytes(sig_raw, 32u, &rs_seq) != 0 ||
        der_encode_uint_bytes(sig_raw + 32u, 32u, &rs_seq) != 0)
      return -1;
    return der_append_tlv(out_sig_der, 0u, 1u, 16u, rs_seq.data, rs_seq.len);
  }
  return -1;
}

static int assemble_and_sign_cert(const pki_der_buf_t *tbs_content,
                                  const salts_crypto_key *signer_key,
                                  uint8_t *out_cert_der, size_t cap,
                                  size_t *out_cert_der_len) {
  pki_der_buf_t tbs_tlv;
  pki_der_buf_t sig_der;
  pki_der_buf_t bit_str_content;
  pki_der_buf_t cert_body;
  pki_der_buf_t cert_tlv;
  crypto_x509_der_view check_view;

  tbs_tlv.len = 0u;
  sig_der.len = 0u;
  bit_str_content.len = 0u;
  cert_body.len = 0u;
  cert_tlv.len = 0u;

  if (der_append_tlv(&tbs_tlv, 0u, 1u, 16u, tbs_content->data,
                     tbs_content->len) != 0)
    return -1;
  if (sign_tbs_ecdsa_sha256_der(signer_key, tbs_tlv.data, tbs_tlv.len,
                                &sig_der) != 0)
    return -1;
  {
    uint8_t unused_bits = 0x00u;
    if (der_append_raw(&bit_str_content, &unused_bits, 1u) != 0 ||
        der_append_raw(&bit_str_content, sig_der.data, sig_der.len) != 0)
      return -1;
  }
  if (der_append_raw(&cert_body, tbs_tlv.data, tbs_tlv.len) != 0 ||
      der_append_alg_ecdsa_sha256(&cert_body) != 0 ||
      der_append_tlv(&cert_body, 0u, 0u, 3u, bit_str_content.data,
                     bit_str_content.len) != 0)
    return -1;
  if (der_append_tlv(&cert_tlv, 0u, 1u, 16u, cert_body.data, cert_body.len) !=
      0)
    return -1;
  if (cert_tlv.len > cap) return -1;

  memset(&check_view, 0, sizeof(check_view));
  if (crypto_x509_der_inspect(cert_tlv.data, cert_tlv.len, &check_view) !=
      SALTS_ASN1_OK)
    return -1;

  memcpy(out_cert_der, cert_tlv.data, cert_tlv.len);
  *out_cert_der_len = cert_tlv.len;
  return 0;
}

static int write_file_atomic(const char *path, const void *data, size_t len,
                             int private_mode) {
  char tmp_path[SALTS_FS_MAX_PATH];
  FILE *fp = NULL;
  int n;
  if (!path || !path[0] || !data || len == 0u) return -1;
  n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", path);
  if (n < 0 || (size_t)n >= sizeof(tmp_path)) return -1;
  fp = fopen(tmp_path, "wb");
  if (!fp) return -1;
  if (fwrite(data, 1u, len, fp) != len || fflush(fp) != 0) {
    fclose(fp);
    (void)remove(tmp_path);
    return -1;
  }
  fclose(fp);
#ifndef _WIN32
  if (private_mode) (void)chmod(tmp_path, 0600);
#else
  (void)private_mode;
#endif
  (void)remove(path);
  if (rename(tmp_path, path) != 0) {
    (void)remove(tmp_path);
    return -1;
  }
  return 0;
}

static int read_file_bounded(const char *path, char *out, size_t cap,
                             size_t *out_len) {
  fs_buf_t buf;
  if (!path || !path[0] || !out || cap < 2u || !out_len) return -1;
  memset(&buf, 0, sizeof(buf));
  if (fs_read_file(path, &buf) != 0 || !buf.base || buf.len == 0u ||
      buf.len >= cap) {
    fs_buf_free(&buf);
    return -1;
  }
  memcpy(out, buf.base, buf.len);
  out[buf.len] = '\0';
  *out_len = buf.len;
  mesh_mgmt_crypto_wipe(buf.base, buf.len);
  fs_buf_free(&buf);
  return 0;
}

static int is_ipv4_literal(const char *text, uint8_t out_ip[4]) {
  struct in_addr addr;
  if (!text || !text[0]) return 0;
  if (inet_pton(AF_INET, text, &addr) != 1) return 0;
  if (out_ip) memcpy(out_ip, &addr.s_addr, 4u);
  return 1;
}

int mesh_pki_init_ca(const mesh_pki_ca_init_config_v1_t *config,
                     mesh_pki_bundle_v1_t *out_bundle) {
  salts_crypto_key *ca_key = NULL;
  uint8_t pub65[65];
  uint8_t spki[256];
  size_t spki_len = 0u;
  pki_der_buf_t name_der;
  pki_der_buf_t validity_seq;
  pki_der_buf_t exts_body;
  pki_der_buf_t exts_seq;
  pki_der_buf_t tbs;
  uint8_t cert_der[CRYPTO_X509_DER_MAX_CERT_BYTES];
  size_t cert_der_len = 0u;
  uint8_t sha256_raw[32];
  uint64_t now_ms;
  uint64_t not_before_sec;
  uint64_t not_after_sec;
  uint32_t validity_days;
  const char *cn;
  const char *org;
  int rc = MESH_PKI_CRYPTO;

  if (!config || !out_bundle) return MESH_PKI_INVALID_ARG;
  memset(out_bundle, 0, sizeof(*out_bundle));
  cn = (config->common_name && config->common_name[0])
           ? config->common_name
           : "TurboP2P Mesh Root CA";
  org = (config->organization && config->organization[0])
            ? config->organization
            : "TurboP2P Mesh CA";
  validity_days = config->validity_days ? config->validity_days
                                        : MESH_PKI_DEFAULT_CA_VALIDITY_DAYS;
  now_ms = config->now_ms ? config->now_ms : mesh_pki_wall_clock_ms();
  if (now_ms < 60000u) return MESH_PKI_INVALID_ARG;
  not_before_sec = (now_ms / 1000u) - 60u;
  not_after_sec = (now_ms / 1000u) + (uint64_t)validity_days * 86400u;

  if (generate_p256_key(&ca_key, pub65) != 0) goto cleanup;
  if (salts_crypto_key_to_der(ca_key, 0, spki, sizeof(spki), &spki_len) !=
          SALTS_CRYPTO_OK ||
      spki_len == 0u)
    goto cleanup;
  if (salts_crypto_key_to_pem(ca_key, 1, out_bundle->key_pem,
                              sizeof(out_bundle->key_pem) - 1u,
                              &out_bundle->key_pem_len) != SALTS_CRYPTO_OK)
    goto cleanup;
  out_bundle->key_pem[out_bundle->key_pem_len] = '\0';

  if (der_build_name(org, cn, &name_der) != 0) goto cleanup;

  validity_seq.len = 0u;
  if (der_append_x509_time(&validity_seq, not_before_sec) != 0 ||
      der_append_x509_time(&validity_seq, not_after_sec) != 0)
    goto cleanup;

  /* Extensions: BasicConstraints(CA=TRUE), KeyUsage(keyCertSign|cRLSign), SKI */
  exts_body.len = 0u;
  {
    static const uint8_t bc_val[] = {0x30u, 0x03u, 0x01u, 0x01u, 0xffu};
    static const uint8_t ku_val[] = {0x03u, 0x02u, 0x01u, 0x06u};
    uint8_t ski_hash[32];
    pki_der_buf_t ski_oct;
    ski_oct.len = 0u;
    salts_crypto_sha256(pub65, sizeof(pub65), ski_hash);
    if (der_append_tlv(&ski_oct, 0u, 0u, 4u, ski_hash, 20u) != 0) goto cleanup;
    if (der_append_extension(&exts_body, PKI_OID_EXT_BASIC_CONSTRAINTS,
                             sizeof(PKI_OID_EXT_BASIC_CONSTRAINTS), 1, bc_val,
                             sizeof(bc_val)) != 0 ||
        der_append_extension(&exts_body, PKI_OID_EXT_KEY_USAGE,
                             sizeof(PKI_OID_EXT_KEY_USAGE), 1, ku_val,
                             sizeof(ku_val)) != 0 ||
        der_append_extension(&exts_body, PKI_OID_EXT_SKI,
                             sizeof(PKI_OID_EXT_SKI), 0, ski_oct.data,
                             ski_oct.len) != 0)
      goto cleanup;
  }
  exts_seq.len = 0u;
  if (der_append_tlv(&exts_seq, 0u, 1u, 16u, exts_body.data, exts_body.len) !=
      0)
    goto cleanup;

  /* TBSCertificate */
  tbs.len = 0u;
  {
    static const uint8_t ver_v3[] = {0x02u, 0x01u, 0x02u};
    if (der_append_tlv(&tbs, 2u, 1u, 0u, ver_v3, sizeof(ver_v3)) != 0 ||
        der_append_u64_integer(&tbs, 1u) != 0 ||
        der_append_alg_ecdsa_sha256(&tbs) != 0 ||
        der_append_raw(&tbs, name_der.data, name_der.len) != 0 ||
        der_append_tlv(&tbs, 0u, 1u, 16u, validity_seq.data,
                       validity_seq.len) != 0 ||
        der_append_raw(&tbs, name_der.data, name_der.len) != 0 ||
        der_append_raw(&tbs, spki, spki_len) != 0 ||
        der_append_tlv(&tbs, 2u, 1u, 3u, exts_seq.data, exts_seq.len) != 0)
      goto cleanup;
  }

  if (assemble_and_sign_cert(&tbs, ca_key, cert_der, sizeof(cert_der),
                             &cert_der_len) != 0)
    goto cleanup;
  if (pem_encode("CERTIFICATE", cert_der, cert_der_len, out_bundle->cert_pem,
                 sizeof(out_bundle->cert_pem), &out_bundle->cert_pem_len) != 0)
    goto cleanup;

  salts_crypto_sha256(cert_der, cert_der_len, sha256_raw);
  sha256_to_hex(sha256_raw, out_bundle->sha256_hex);
  out_bundle->serial = 1u;
  out_bundle->not_before_ms = not_before_sec * 1000u;
  out_bundle->expires_at_ms = not_after_sec * 1000u;

  if (config->ca_cert_file && config->ca_cert_file[0]) {
    if (write_file_atomic(config->ca_cert_file, out_bundle->cert_pem,
                          out_bundle->cert_pem_len, 0) != 0) {
      rc = MESH_PKI_IO;
      goto cleanup;
    }
  }
  if (config->ca_key_file && config->ca_key_file[0]) {
    if (write_file_atomic(config->ca_key_file, out_bundle->key_pem,
                          out_bundle->key_pem_len, 1) != 0) {
      rc = MESH_PKI_IO;
      goto cleanup;
    }
  }
  rc = MESH_PKI_OK;

cleanup:
  if (ca_key) salts_crypto_key_destroy(ca_key);
  if (rc != MESH_PKI_OK) mesh_pki_bundle_wipe(out_bundle);
  return rc;
}

int mesh_pki_issue_leaf(const mesh_pki_leaf_issue_config_v1_t *config,
                        mesh_pki_bundle_v1_t *out_bundle) {
  char ca_cert_buf[MESH_PKI_PEM_MAX_BYTES];
  char ca_key_buf[MESH_PKI_PEM_MAX_BYTES];
  const char *ca_cert_pem = NULL;
  size_t ca_cert_pem_len = 0u;
  const char *ca_key_pem = NULL;
  size_t ca_key_pem_len = 0u;
  uint8_t ca_der[CRYPTO_X509_DER_MAX_CERT_BYTES];
  size_t ca_der_len = 0u;
  crypto_x509_der_view ca_view;
  salts_crypto_key *ca_key = NULL;
  salts_crypto_key *leaf_key = NULL;
  uint8_t leaf_pub65[65];
  uint8_t leaf_spki[256];
  size_t leaf_spki_len = 0u;
  pki_der_buf_t subject_der;
  pki_der_buf_t validity_seq;
  pki_der_buf_t exts_body;
  pki_der_buf_t exts_seq;
  pki_der_buf_t tbs;
  uint8_t cert_der[CRYPTO_X509_DER_MAX_CERT_BYTES];
  size_t cert_der_len = 0u;
  uint8_t sha256_raw[32];
  uint64_t now_ms;
  uint64_t not_before_sec;
  uint64_t not_after_sec;
  uint32_t ttl_sec;
  const char *org;
  int rc = MESH_PKI_CRYPTO;

  if (!config || !out_bundle || !config->common_name ||
      !config->common_name[0] || config->serial == 0u ||
      config->dns_san_count > MESH_PKI_MAX_DNS_SANS ||
      config->ip_san_count > MESH_PKI_MAX_IP_SANS)
    return MESH_PKI_INVALID_ARG;

  memset(out_bundle, 0, sizeof(*out_bundle));
  memset(ca_cert_buf, 0, sizeof(ca_cert_buf));
  memset(ca_key_buf, 0, sizeof(ca_key_buf));

  if (config->ca_cert_pem && config->ca_cert_pem_len > 0u) {
    ca_cert_pem = config->ca_cert_pem;
    ca_cert_pem_len = config->ca_cert_pem_len;
  } else if (config->ca_cert_file && config->ca_cert_file[0]) {
    if (read_file_bounded(config->ca_cert_file, ca_cert_buf,
                          sizeof(ca_cert_buf), &ca_cert_pem_len) != 0) {
      rc = MESH_PKI_IO;
      goto cleanup;
    }
    ca_cert_pem = ca_cert_buf;
  } else {
    return MESH_PKI_INVALID_ARG;
  }

  if (config->ca_key_pem && config->ca_key_pem_len > 0u) {
    ca_key_pem = config->ca_key_pem;
    ca_key_pem_len = config->ca_key_pem_len;
  } else if (config->ca_key_file && config->ca_key_file[0]) {
    if (read_file_bounded(config->ca_key_file, ca_key_buf, sizeof(ca_key_buf),
                          &ca_key_pem_len) != 0) {
      rc = MESH_PKI_IO;
      goto cleanup;
    }
    ca_key_pem = ca_key_buf;
  } else {
    return MESH_PKI_INVALID_ARG;
  }

  if (pem_decode_first_cert(ca_cert_pem, ca_cert_pem_len, ca_der,
                            sizeof(ca_der), &ca_der_len) != 0)
    goto cleanup;
  memset(&ca_view, 0, sizeof(ca_view));
  if (crypto_x509_der_inspect(ca_der, ca_der_len, &ca_view) != SALTS_ASN1_OK)
    goto cleanup;
  if (salts_crypto_key_from_pem(ca_key_pem, ca_key_pem_len, 1, &ca_key) !=
          SALTS_CRYPTO_OK ||
      !ca_key)
    goto cleanup;

  ttl_sec = config->ttl_seconds ? config->ttl_seconds
                                : MESH_PKI_DEFAULT_LEAF_TTL_SECONDS;
  if (ttl_sec < MESH_PKI_MIN_LEAF_TTL_SECONDS)
    ttl_sec = MESH_PKI_MIN_LEAF_TTL_SECONDS;
  if (ttl_sec > MESH_PKI_MAX_LEAF_TTL_SECONDS)
    ttl_sec = MESH_PKI_MAX_LEAF_TTL_SECONDS;

  now_ms = config->now_ms ? config->now_ms : mesh_pki_wall_clock_ms();
  if (now_ms < 60000u) {
    rc = MESH_PKI_INVALID_ARG;
    goto cleanup;
  }
  not_before_sec = (now_ms / 1000u) - 60u;
  not_after_sec = (now_ms / 1000u) + (uint64_t)ttl_sec;
  org = (config->organization && config->organization[0])
            ? config->organization
            : "TurboP2P Mesh";

  if (generate_p256_key(&leaf_key, leaf_pub65) != 0) goto cleanup;
  if (salts_crypto_key_to_der(leaf_key, 0, leaf_spki, sizeof(leaf_spki),
                              &leaf_spki_len) != SALTS_CRYPTO_OK ||
      leaf_spki_len == 0u)
    goto cleanup;
  if (salts_crypto_key_to_pem(leaf_key, 1, out_bundle->key_pem,
                              sizeof(out_bundle->key_pem) - 1u,
                              &out_bundle->key_pem_len) != SALTS_CRYPTO_OK)
    goto cleanup;
  out_bundle->key_pem[out_bundle->key_pem_len] = '\0';

  if (der_build_name(org, config->common_name, &subject_der) != 0) goto cleanup;

  validity_seq.len = 0u;
  if (der_append_x509_time(&validity_seq, not_before_sec) != 0 ||
      der_append_x509_time(&validity_seq, not_after_sec) != 0)
    goto cleanup;

  /* Leaf extensions: BasicConstraints(CA=FALSE), KeyUsage(digitalSignature),
   * EKU(serverAuth [+ clientAuth]), SAN(dNSName + iPAddress). */
  exts_body.len = 0u;
  {
    static const uint8_t bc_leaf[] = {0x30u, 0x00u};
    static const uint8_t ku_leaf[] = {0x03u, 0x02u, 0x07u, 0x80u};
    pki_der_buf_t eku_items;
    pki_der_buf_t eku_seq;
    pki_der_buf_t san_items;
    pki_der_buf_t san_seq;
    const char *seen_dns[MESH_PKI_MAX_DNS_SANS + 1u];
    size_t seen_dns_count = 0u;
    uint8_t seen_ips[MESH_PKI_MAX_IP_SANS + 1u][4];
    size_t seen_ip_count = 0u;
    uint8_t cn_ip[4];

    eku_items.len = 0u;
    eku_seq.len = 0u;
    if (der_append_tlv(&eku_items, 0u, 0u, 6u, PKI_OID_EKU_SERVER_AUTH,
                       sizeof(PKI_OID_EKU_SERVER_AUTH)) != 0)
      goto cleanup;
    if (config->include_client_auth) {
      if (der_append_tlv(&eku_items, 0u, 0u, 6u, PKI_OID_EKU_CLIENT_AUTH,
                         sizeof(PKI_OID_EKU_CLIENT_AUTH)) != 0)
        goto cleanup;
    }
    if (der_append_tlv(&eku_seq, 0u, 1u, 16u, eku_items.data, eku_items.len) !=
        0)
      goto cleanup;

    san_items.len = 0u;
    san_seq.len = 0u;
    if (is_ipv4_literal(config->common_name, cn_ip)) {
      memcpy(seen_ips[seen_ip_count++], cn_ip, 4u);
      if (der_append_tlv(&san_items, 2u, 0u, 7u, cn_ip, 4u) != 0) goto cleanup;
    } else {
      seen_dns[seen_dns_count++] = config->common_name;
      if (der_append_tlv(&san_items, 2u, 0u, 2u, config->common_name,
                         strlen(config->common_name)) != 0)
        goto cleanup;
    }
    for (size_t i = 0u; i < config->dns_san_count; i++) {
      const char *name = config->dns_sans ? config->dns_sans[i] : NULL;
      int dup = 0;
      if (!name || !name[0]) continue;
      for (size_t j = 0u; j < seen_dns_count; j++) {
        if (strcmp(seen_dns[j], name) == 0) {
          dup = 1;
          break;
        }
      }
      if (dup) continue;
      seen_dns[seen_dns_count++] = name;
      if (der_append_tlv(&san_items, 2u, 0u, 2u, name, strlen(name)) != 0)
        goto cleanup;
    }
    for (size_t i = 0u; i < config->ip_san_count; i++) {
      const char *ip_str = config->ip_sans ? config->ip_sans[i] : NULL;
      uint8_t ip4[4];
      int dup = 0;
      if (!is_ipv4_literal(ip_str, ip4)) continue;
      for (size_t j = 0u; j < seen_ip_count; j++) {
        if (memcmp(seen_ips[j], ip4, 4u) == 0) {
          dup = 1;
          break;
        }
      }
      if (dup) continue;
      memcpy(seen_ips[seen_ip_count++], ip4, 4u);
      if (der_append_tlv(&san_items, 2u, 0u, 7u, ip4, 4u) != 0) goto cleanup;
    }
    if (der_append_tlv(&san_seq, 0u, 1u, 16u, san_items.data, san_items.len) !=
        0)
      goto cleanup;

    if (der_append_extension(&exts_body, PKI_OID_EXT_BASIC_CONSTRAINTS,
                             sizeof(PKI_OID_EXT_BASIC_CONSTRAINTS), 1, bc_leaf,
                             sizeof(bc_leaf)) != 0 ||
        der_append_extension(&exts_body, PKI_OID_EXT_KEY_USAGE,
                             sizeof(PKI_OID_EXT_KEY_USAGE), 1, ku_leaf,
                             sizeof(ku_leaf)) != 0 ||
        der_append_extension(&exts_body, PKI_OID_EXT_EKU,
                             sizeof(PKI_OID_EXT_EKU), 0, eku_seq.data,
                             eku_seq.len) != 0 ||
        der_append_extension(&exts_body, PKI_OID_EXT_SAN,
                             sizeof(PKI_OID_EXT_SAN), 0, san_seq.data,
                             san_seq.len) != 0)
      goto cleanup;
  }
  exts_seq.len = 0u;
  if (der_append_tlv(&exts_seq, 0u, 1u, 16u, exts_body.data, exts_body.len) !=
      0)
    goto cleanup;

  /* TBSCertificate: issuer is verbatim CA subject_der! */
  tbs.len = 0u;
  {
    static const uint8_t ver_v3[] = {0x02u, 0x01u, 0x02u};
    if (der_append_tlv(&tbs, 2u, 1u, 0u, ver_v3, sizeof(ver_v3)) != 0 ||
        der_append_u64_integer(&tbs, config->serial) != 0 ||
        der_append_alg_ecdsa_sha256(&tbs) != 0 ||
        der_append_raw(&tbs, ca_view.subject_der, ca_view.subject_size) != 0 ||
        der_append_tlv(&tbs, 0u, 1u, 16u, validity_seq.data,
                       validity_seq.len) != 0 ||
        der_append_raw(&tbs, subject_der.data, subject_der.len) != 0 ||
        der_append_raw(&tbs, leaf_spki, leaf_spki_len) != 0 ||
        der_append_tlv(&tbs, 2u, 1u, 3u, exts_seq.data, exts_seq.len) != 0)
      goto cleanup;
  }

  if (assemble_and_sign_cert(&tbs, ca_key, cert_der, sizeof(cert_der),
                             &cert_der_len) != 0)
    goto cleanup;
  if (pem_encode("CERTIFICATE", cert_der, cert_der_len, out_bundle->cert_pem,
                 sizeof(out_bundle->cert_pem), &out_bundle->cert_pem_len) != 0)
    goto cleanup;

  salts_crypto_sha256(cert_der, cert_der_len, sha256_raw);
  sha256_to_hex(sha256_raw, out_bundle->sha256_hex);
  out_bundle->serial = config->serial;
  out_bundle->not_before_ms = not_before_sec * 1000u;
  out_bundle->expires_at_ms = not_after_sec * 1000u;

  if (config->out_cert_file && config->out_cert_file[0]) {
    if (write_file_atomic(config->out_cert_file, out_bundle->cert_pem,
                          out_bundle->cert_pem_len, 0) != 0) {
      rc = MESH_PKI_IO;
      goto cleanup;
    }
  }
  if (config->out_key_file && config->out_key_file[0]) {
    if (write_file_atomic(config->out_key_file, out_bundle->key_pem,
                          out_bundle->key_pem_len, 1) != 0) {
      rc = MESH_PKI_IO;
      goto cleanup;
    }
  }
  rc = MESH_PKI_OK;

cleanup:
  mesh_mgmt_crypto_wipe(ca_key_buf, sizeof(ca_key_buf));
  if (leaf_key) salts_crypto_key_destroy(leaf_key);
  if (ca_key) salts_crypto_key_destroy(ca_key);
  if (rc != MESH_PKI_OK) mesh_pki_bundle_wipe(out_bundle);
  return rc;
}

/* =========================================================================
 * Stateful CA Authority (owned by meshd)
 * ========================================================================= */

struct mesh_pki_authority {
  sync_mutex_t lock;
  char ca_dir[SALTS_FS_MAX_PATH];
  char ca_cert_path[SALTS_FS_MAX_PATH];
  char ca_key_path[SALTS_FS_MAX_PATH];
  char state_path[SALTS_FS_MAX_PATH];
  char common_name[128];
  char ca_cert_pem[MESH_PKI_PEM_MAX_BYTES];
  size_t ca_cert_pem_len;
  char ca_key_pem[MESH_PKI_PEM_MAX_BYTES];
  size_t ca_key_pem_len;
  char ca_sha256_hex[65];
  uint64_t ca_not_before_ms;
  uint64_t ca_expires_at_ms;
  uint64_t next_serial;
  uint64_t issued_count;
  uint32_t default_ttl_seconds;
  uint64_t revoked_serials[MESH_CERTIFICATE_MAX_REVOKED_SERIALS_V1];
  size_t revoked_serial_count;
};

static int authority_save_state_locked(const mesh_pki_authority_t *auth) {
  char buf[8192];
  size_t pos = 0u;
  int n;
  n = snprintf(buf, sizeof(buf), "next_serial=%llu\nissued_count=%llu\n",
               (unsigned long long)auth->next_serial,
               (unsigned long long)auth->issued_count);
  if (n < 0 || (size_t)n >= sizeof(buf)) return -1;
  pos = (size_t)n;
  for (size_t i = 0u; i < auth->revoked_serial_count; i++) {
    n = snprintf(buf + pos, sizeof(buf) - pos, "revoked=%llu\n",
                 (unsigned long long)auth->revoked_serials[i]);
    if (n < 0 || pos + (size_t)n >= sizeof(buf)) return -1;
    pos += (size_t)n;
  }
  return write_file_atomic(auth->state_path, buf, pos, 0);
}

static void authority_load_state_locked(mesh_pki_authority_t *auth) {
  char buf[8192];
  size_t len = 0u;
  char *line;
  char *saveptr = NULL;
  if (read_file_bounded(auth->state_path, buf, sizeof(buf), &len) != 0) return;
  for (line = buf; line && *line; ) {
    char *nl = strchr(line, '\n');
    if (nl) {
      *nl = '\0';
      saveptr = nl + 1;
    } else {
      saveptr = NULL;
    }
    if (strncmp(line, "next_serial=", 12u) == 0) {
      uint64_t v = strtoull(line + 12u, NULL, 10);
      if (v >= 2u) auth->next_serial = v;
    } else if (strncmp(line, "issued_count=", 13u) == 0) {
      auth->issued_count = strtoull(line + 13u, NULL, 10);
    } else if (strncmp(line, "revoked=", 8u) == 0 &&
               auth->revoked_serial_count <
                   MESH_CERTIFICATE_MAX_REVOKED_SERIALS_V1) {
      uint64_t v = strtoull(line + 8u, NULL, 10);
      if (v > 0u) {
        auth->revoked_serials[auth->revoked_serial_count++] = v;
      }
    }
    line = saveptr;
  }
}

static void pki_mkdir_p(const char *path) {
  char tmp[SALTS_FS_MAX_PATH];
  size_t len;
  if (!path || !path[0]) return;
  len = strlen(path);
  if (len >= sizeof(tmp)) return;
  memcpy(tmp, path, len + 1u);
  for (size_t i = 1u; i < len; i++) {
    if (tmp[i] == '/' || tmp[i] == '\\') {
      char saved = tmp[i];
      if (i == 2u && tmp[1] == ':') continue;
      tmp[i] = '\0';
      (void)fs_mkdir(tmp, 0755);
      tmp[i] = saved;
    }
  }
  (void)fs_mkdir(tmp, 0755);
}

int mesh_pki_authority_create(const mesh_pki_authority_config_v1_t *config,
                              mesh_pki_authority_t **out_auth) {
  mesh_pki_authority_t *auth = NULL;
  fs_stat_t st;
  int have_existing = 0;

  if (!config || !out_auth || !config->ca_dir || !config->ca_dir[0])
    return MESH_PKI_INVALID_ARG;
  *out_auth = NULL;

  pki_mkdir_p(config->ca_dir);
  auth = (mesh_pki_authority_t *)calloc(1u, sizeof(*auth));
  if (!auth) return MESH_PKI_RESOURCE;
  sync_mutex_init(&auth->lock);
  snprintf(auth->ca_dir, sizeof(auth->ca_dir), "%s", config->ca_dir);
  snprintf(auth->ca_cert_path, sizeof(auth->ca_cert_path), "%s/root-ca.pem",
           config->ca_dir);
  snprintf(auth->ca_key_path, sizeof(auth->ca_key_path), "%s/root-ca.key",
           config->ca_dir);
  snprintf(auth->state_path, sizeof(auth->state_path), "%s/ca-state.txt",
           config->ca_dir);
  snprintf(auth->common_name, sizeof(auth->common_name), "%s",
           (config->common_name && config->common_name[0])
               ? config->common_name
               : "TurboP2P Mesh Root CA");
  auth->default_ttl_seconds = config->default_ttl_seconds
                                  ? config->default_ttl_seconds
                                  : MESH_PKI_DEFAULT_LEAF_TTL_SECONDS;
  auth->next_serial = 2u;

  if (fs_stat(auth->ca_cert_path, &st) == 0 && st.is_file &&
      fs_stat(auth->ca_key_path, &st) == 0 && st.is_file) {
    have_existing = 1;
  }

  if (have_existing) {
    uint8_t der[CRYPTO_X509_DER_MAX_CERT_BYTES];
    size_t der_len = 0u;
    uint8_t digest[32];
    crypto_x509_der_view view;
    const uint8_t *cn_ptr = NULL;
    size_t cn_len = 0u;
    if (read_file_bounded(auth->ca_cert_path, auth->ca_cert_pem,
                          sizeof(auth->ca_cert_pem),
                          &auth->ca_cert_pem_len) != 0 ||
        read_file_bounded(auth->ca_key_path, auth->ca_key_pem,
                          sizeof(auth->ca_key_pem),
                          &auth->ca_key_pem_len) != 0 ||
        pem_decode_first_cert(auth->ca_cert_pem, auth->ca_cert_pem_len, der,
                              sizeof(der), &der_len) != 0 ||
        crypto_x509_der_inspect(der, der_len, &view) != SALTS_ASN1_OK) {
      mesh_pki_authority_destroy(auth);
      return MESH_PKI_IO;
    }
    salts_crypto_sha256(der, der_len, digest);
    sha256_to_hex(digest, auth->ca_sha256_hex);
    if (crypto_x509_der_common_name(&view, 0u, &cn_ptr, &cn_len) ==
            SALTS_ASN1_OK &&
        cn_ptr && cn_len > 0u && cn_len < sizeof(auth->common_name)) {
      memcpy(auth->common_name, cn_ptr, cn_len);
      auth->common_name[cn_len] = '\0';
    }
    authority_load_state_locked(auth);
  } else {
    mesh_pki_ca_init_config_v1_t init_cfg;
    mesh_pki_bundle_v1_t bundle;
    memset(&init_cfg, 0, sizeof(init_cfg));
    init_cfg.common_name = auth->common_name;
    init_cfg.validity_days = config->ca_validity_days;
    init_cfg.ca_cert_file = auth->ca_cert_path;
    init_cfg.ca_key_file = auth->ca_key_path;
    if (mesh_pki_init_ca(&init_cfg, &bundle) != MESH_PKI_OK) {
      mesh_pki_authority_destroy(auth);
      return MESH_PKI_CRYPTO;
    }
    memcpy(auth->ca_cert_pem, bundle.cert_pem, bundle.cert_pem_len + 1u);
    auth->ca_cert_pem_len = bundle.cert_pem_len;
    memcpy(auth->ca_key_pem, bundle.key_pem, bundle.key_pem_len + 1u);
    auth->ca_key_pem_len = bundle.key_pem_len;
    memcpy(auth->ca_sha256_hex, bundle.sha256_hex, sizeof(auth->ca_sha256_hex));
    auth->ca_not_before_ms = bundle.not_before_ms;
    auth->ca_expires_at_ms = bundle.expires_at_ms;
    mesh_pki_bundle_wipe(&bundle);
    (void)authority_save_state_locked(auth);
  }

  *out_auth = auth;
  return MESH_PKI_OK;
}

void mesh_pki_authority_destroy(mesh_pki_authority_t *auth) {
  if (!auth) return;
  mesh_mgmt_crypto_wipe(auth->ca_key_pem, sizeof(auth->ca_key_pem));
  sync_mutex_destroy(&auth->lock);
  free(auth);
}

int mesh_pki_authority_root_pem(mesh_pki_authority_t *auth, char *out_pem,
                                size_t cap, size_t *out_len) {
  if (!auth || !out_pem || cap == 0u) return MESH_PKI_INVALID_ARG;
  sync_mutex_lock(&auth->lock);
  if (auth->ca_cert_pem_len + 1u > cap) {
    sync_mutex_unlock(&auth->lock);
    return MESH_PKI_RESOURCE;
  }
  memcpy(out_pem, auth->ca_cert_pem, auth->ca_cert_pem_len + 1u);
  if (out_len) *out_len = auth->ca_cert_pem_len;
  sync_mutex_unlock(&auth->lock);
  return MESH_PKI_OK;
}

int mesh_pki_authority_status(mesh_pki_authority_t *auth,
                              mesh_pki_authority_status_v1_t *out_status) {
  if (!auth || !out_status) return MESH_PKI_INVALID_ARG;
  memset(out_status, 0, sizeof(*out_status));
  sync_mutex_lock(&auth->lock);
  out_status->initialized = 1;
  snprintf(out_status->common_name, sizeof(out_status->common_name), "%s",
           auth->common_name);
  memcpy(out_status->ca_sha256_hex, auth->ca_sha256_hex,
         sizeof(out_status->ca_sha256_hex));
  out_status->ca_not_before_ms = auth->ca_not_before_ms;
  out_status->ca_expires_at_ms = auth->ca_expires_at_ms;
  out_status->next_serial = auth->next_serial;
  out_status->issued_count = auth->issued_count;
  out_status->default_ttl_seconds = auth->default_ttl_seconds;
  out_status->revoked_serial_count = auth->revoked_serial_count;
  if (auth->revoked_serial_count > 0u) {
    memcpy(out_status->revoked_serials, auth->revoked_serials,
           auth->revoked_serial_count * sizeof(uint64_t));
  }
  sync_mutex_unlock(&auth->lock);
  return MESH_PKI_OK;
}

int mesh_pki_authority_issue(mesh_pki_authority_t *auth,
                             const char *common_name,
                             const char *const *dns_sans, size_t dns_san_count,
                             const char *const *ip_sans, size_t ip_san_count,
                             int include_client_auth, uint32_t ttl_seconds,
                             mesh_pki_bundle_v1_t *out_bundle) {
  mesh_pki_leaf_issue_config_v1_t cfg;
  int rc;

  if (!auth || !common_name || !common_name[0] || !out_bundle)
    return MESH_PKI_INVALID_ARG;

  sync_mutex_lock(&auth->lock);
  memset(&cfg, 0, sizeof(cfg));
  cfg.ca_cert_pem = auth->ca_cert_pem;
  cfg.ca_cert_pem_len = auth->ca_cert_pem_len;
  cfg.ca_key_pem = auth->ca_key_pem;
  cfg.ca_key_pem_len = auth->ca_key_pem_len;
  cfg.common_name = common_name;
  cfg.dns_sans = dns_sans;
  cfg.dns_san_count = dns_san_count;
  cfg.ip_sans = ip_sans;
  cfg.ip_san_count = ip_san_count;
  cfg.include_client_auth = include_client_auth;
  cfg.serial = auth->next_serial;
  cfg.ttl_seconds = ttl_seconds ? ttl_seconds : auth->default_ttl_seconds;

  rc = mesh_pki_issue_leaf(&cfg, out_bundle);
  if (rc == MESH_PKI_OK) {
    auth->next_serial++;
    auth->issued_count++;
    (void)authority_save_state_locked(auth);
  }
  sync_mutex_unlock(&auth->lock);
  return rc;
}

int mesh_pki_authority_revoke(mesh_pki_authority_t *auth, uint64_t serial) {
  if (!auth || serial == 0u) return MESH_PKI_INVALID_ARG;
  sync_mutex_lock(&auth->lock);
  for (size_t i = 0u; i < auth->revoked_serial_count; i++) {
    if (auth->revoked_serials[i] == serial) {
      sync_mutex_unlock(&auth->lock);
      return MESH_PKI_OK;
    }
  }
  if (auth->revoked_serial_count >= MESH_CERTIFICATE_MAX_REVOKED_SERIALS_V1) {
    sync_mutex_unlock(&auth->lock);
    return MESH_PKI_RESOURCE;
  }
  auth->revoked_serials[auth->revoked_serial_count++] = serial;
  (void)authority_save_state_locked(auth);
  sync_mutex_unlock(&auth->lock);
  return MESH_PKI_OK;
}

/* =========================================================================
 * Lightweight HTTP Client for /v1/ca/root and /v1/ca/issue
 * ========================================================================= */

static int pki_http_exchange(const char *api_endpoint, const char *method,
                             const char *path, const char *token,
                             const char *body, size_t body_len,
                             uint32_t timeout_ms, int *out_status,
                             char *out_body, size_t out_cap,
                             size_t *out_body_len) {
  char host[128] = {0};
  int port = 0;
  struct addrinfo hints;
  struct addrinfo *res = NULL;
  pki_sock_t sock = PKI_INVALID_SOCK;
  char req_hdr[1024];
  int hdr_len;
  char *raw = NULL;
  size_t raw_len = 0u;
  const char *body_start = NULL;
  int status_code = 0;
  int rc = MESH_PKI_UNAVAILABLE;

  if (!api_endpoint || !method || !path || !out_status || !out_body ||
      out_cap == 0u)
    return MESH_PKI_INVALID_ARG;
  if (strncmp(api_endpoint, "http://", 7u) == 0) api_endpoint += 7u;
  if (!mesh_node_parse_bootstrap_endpoint(api_endpoint, host, sizeof(host),
                                          &port))
    return MESH_PKI_INVALID_ARG;
  if (timeout_ms == 0u) timeout_ms = 5000u;

  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  {
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", port);
    if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res)
      return MESH_PKI_UNAVAILABLE;
  }

  sock = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
  if (sock == PKI_INVALID_SOCK) {
    freeaddrinfo(res);
    return MESH_PKI_UNAVAILABLE;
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
    pki_close_sock(sock);
    return MESH_PKI_UNAVAILABLE;
  }
  freeaddrinfo(res);

  hdr_len = snprintf(
      req_hdr, sizeof(req_hdr),
      "%s %s HTTP/1.1\r\n"
      "Host: %s:%d\r\n"
      "Connection: close\r\n"
      "%s%s%s"
      "Content-Type: application/json\r\n"
      "Content-Length: %zu\r\n\r\n",
      method, path, host, port,
      (token && token[0]) ? "X-Meshd-Token: " : "",
      (token && token[0]) ? token : "",
      (token && token[0]) ? "\r\n" : "",
      body_len);
  if (hdr_len <= 0 || (size_t)hdr_len >= sizeof(req_hdr)) {
    pki_close_sock(sock);
    return MESH_PKI_INVALID_ARG;
  }

  {
    size_t sent = 0u;
    while (sent < (size_t)hdr_len) {
      int n = (int)send(sock, req_hdr + sent, (int)((size_t)hdr_len - sent), 0);
      if (n <= 0) goto done;
      sent += (size_t)n;
    }
    sent = 0u;
    while (body && sent < body_len) {
      int n = (int)send(sock, body + sent, (int)(body_len - sent), 0);
      if (n <= 0) goto done;
      sent += (size_t)n;
    }
  }

  raw = (char *)malloc(PKI_HTTP_MAX_RESP);
  if (!raw) {
    rc = MESH_PKI_RESOURCE;
    goto done;
  }
  while (raw_len + 1u < PKI_HTTP_MAX_RESP) {
    int n = (int)recv(sock, raw + raw_len,
                      (int)(PKI_HTTP_MAX_RESP - 1u - raw_len), 0);
    if (n <= 0) break;
    raw_len += (size_t)n;
  }
  raw[raw_len] = '\0';

  if (sscanf(raw, "HTTP/%*d.%*d %d", &status_code) != 1) goto done;
  body_start = strstr(raw, "\r\n\r\n");
  if (!body_start) goto done;
  body_start += 4u;
  {
    size_t resp_len = raw_len - (size_t)(body_start - raw);
    if (resp_len >= out_cap) {
      rc = MESH_PKI_RESOURCE;
      goto done;
    }
    memcpy(out_body, body_start, resp_len);
    out_body[resp_len] = '\0';
    *out_status = status_code;
    if (out_body_len) *out_body_len = resp_len;
    rc = MESH_PKI_OK;
  }

done:
  if (raw) {
    mesh_mgmt_crypto_wipe(raw, raw_len);
    free(raw);
  }
  pki_close_sock(sock);
  return rc;
}

int mesh_pki_client_fetch_root(const char *api_endpoint, uint32_t timeout_ms,
                               char *out_ca_pem, size_t cap, size_t *out_len) {
  int status = 0;
  size_t body_len = 0u;
  int rc;
  if (!api_endpoint || !out_ca_pem || cap < 64u) return MESH_PKI_INVALID_ARG;
  rc = pki_http_exchange(api_endpoint, "GET", "/v1/ca/root", NULL, NULL, 0u,
                         timeout_ms, &status, out_ca_pem, cap, &body_len);
  if (rc != MESH_PKI_OK) return rc;
  if (status != 200 || strstr(out_ca_pem, "-----BEGIN CERTIFICATE-----") == NULL)
    return MESH_PKI_UNAVAILABLE;
  if (out_len) *out_len = body_len;
  return MESH_PKI_OK;
}

static int json_append_escaped(char *buf, size_t cap, size_t *pos,
                               const char *str) {
  if (*pos + 2u >= cap) return -1;
  buf[(*pos)++] = '"';
  for (const char *p = str; *p; p++) {
    if (*p == '"' || *p == '\\') {
      if (*pos + 2u >= cap) return -1;
      buf[(*pos)++] = '\\';
      buf[(*pos)++] = *p;
    } else if ((unsigned char)*p >= 0x20u) {
      if (*pos + 1u >= cap) return -1;
      buf[(*pos)++] = *p;
    }
  }
  if (*pos + 2u >= cap) return -1;
  buf[(*pos)++] = '"';
  buf[*pos] = '\0';
  return 0;
}

static uint64_t json_read_u64(const json_value_t *obj, const char *key) {
  json_value_t *v = json_object_get(obj, key);
  const char *txt;
  size_t len = 0u;
  if (!v || json_type(v) != JSON_NUMBER) return 0u;
  txt = json_number_text(v, &len);
  if (txt && len > 0u) return strtoull(txt, NULL, 10);
  return (uint64_t)json_number(v);
}

int mesh_pki_client_issue(const char *api_endpoint, const char *token,
                          const char *common_name,
                          const char *const *dns_sans, size_t dns_san_count,
                          const char *const *ip_sans, size_t ip_san_count,
                          uint32_t ttl_seconds, uint32_t timeout_ms,
                          mesh_pki_bundle_v1_t *out_leaf, char *out_ca_pem,
                          size_t ca_pem_cap, size_t *out_ca_pem_len) {
  char req_body[4096];
  size_t pos = 0u;
  char *resp_body = NULL;
  size_t resp_len = 0u;
  int status = 0;
  json_value_t *doc = NULL;
  const char *cert_pem = NULL;
  const char *key_pem = NULL;
  const char *ca_pem = NULL;
  const char *sha_hex = NULL;
  int rc = MESH_PKI_UNAVAILABLE;

  if (!api_endpoint || !common_name || !common_name[0] || !out_leaf)
    return MESH_PKI_INVALID_ARG;
  memset(out_leaf, 0, sizeof(*out_leaf));

  pos += (size_t)snprintf(req_body + pos, sizeof(req_body) - pos,
                          "{\"common_name\":");
  if (json_append_escaped(req_body, sizeof(req_body), &pos, common_name) != 0)
    return MESH_PKI_INVALID_ARG;
  if (ttl_seconds > 0u) {
    pos += (size_t)snprintf(req_body + pos, sizeof(req_body) - pos,
                            ",\"ttl_seconds\":%u", (unsigned)ttl_seconds);
  }
  if (dns_sans && dns_san_count > 0u) {
    pos += (size_t)snprintf(req_body + pos, sizeof(req_body) - pos,
                            ",\"dns_names\":[");
    for (size_t i = 0u; i < dns_san_count; i++) {
      if (i > 0u && pos + 2u < sizeof(req_body)) req_body[pos++] = ',';
      if (json_append_escaped(req_body, sizeof(req_body), &pos, dns_sans[i]) !=
          0)
        return MESH_PKI_INVALID_ARG;
    }
    if (pos + 2u < sizeof(req_body)) req_body[pos++] = ']';
  }
  if (ip_sans && ip_san_count > 0u) {
    pos += (size_t)snprintf(req_body + pos, sizeof(req_body) - pos,
                            ",\"ip_addresses\":[");
    for (size_t i = 0u; i < ip_san_count; i++) {
      if (i > 0u && pos + 2u < sizeof(req_body)) req_body[pos++] = ',';
      if (json_append_escaped(req_body, sizeof(req_body), &pos, ip_sans[i]) !=
          0)
        return MESH_PKI_INVALID_ARG;
    }
    if (pos + 2u < sizeof(req_body)) req_body[pos++] = ']';
  }
  if (pos + 2u >= sizeof(req_body)) return MESH_PKI_INVALID_ARG;
  req_body[pos++] = '}';
  req_body[pos] = '\0';

  resp_body = (char *)malloc(PKI_HTTP_MAX_RESP);
  if (!resp_body) return MESH_PKI_RESOURCE;
  rc = pki_http_exchange(api_endpoint, "POST", "/v1/ca/issue", token, req_body,
                         pos, timeout_ms, &status, resp_body, PKI_HTTP_MAX_RESP,
                         &resp_len);
  if (rc != MESH_PKI_OK) goto cleanup;
  if (status == 401 || status == 403) {
    rc = MESH_PKI_AUTH;
    goto cleanup;
  }
  if (status != 200) {
    rc = MESH_PKI_UNAVAILABLE;
    goto cleanup;
  }

  doc = json_parse(resp_body, resp_len);
  if (!doc || json_type(doc) != JSON_OBJECT) {
    rc = MESH_PKI_CRYPTO;
    goto cleanup;
  }
  cert_pem = json_get_string(doc, "certificate_pem");
  key_pem = json_get_string(doc, "private_key_pem");
  ca_pem = json_get_string(doc, "ca_certificate_pem");
  sha_hex = json_get_string(doc, "sha256");
  if (!cert_pem || !key_pem || strlen(cert_pem) >= sizeof(out_leaf->cert_pem) ||
      strlen(key_pem) >= sizeof(out_leaf->key_pem)) {
    rc = MESH_PKI_CRYPTO;
    goto cleanup;
  }
  out_leaf->cert_pem_len = strlen(cert_pem);
  memcpy(out_leaf->cert_pem, cert_pem, out_leaf->cert_pem_len + 1u);
  out_leaf->key_pem_len = strlen(key_pem);
  memcpy(out_leaf->key_pem, key_pem, out_leaf->key_pem_len + 1u);
  if (sha_hex && strlen(sha_hex) < sizeof(out_leaf->sha256_hex)) {
    snprintf(out_leaf->sha256_hex, sizeof(out_leaf->sha256_hex), "%s", sha_hex);
  }
  out_leaf->serial = json_read_u64(doc, "serial");
  out_leaf->not_before_ms = json_read_u64(doc, "not_before_ms");
  out_leaf->expires_at_ms = json_read_u64(doc, "expires_at_ms");

  if (out_ca_pem && ca_pem_cap > 0u) {
    if (!ca_pem || strlen(ca_pem) >= ca_pem_cap) {
      rc = MESH_PKI_RESOURCE;
      goto cleanup;
    }
    size_t clen = strlen(ca_pem);
    memcpy(out_ca_pem, ca_pem, clen + 1u);
    if (out_ca_pem_len) *out_ca_pem_len = clen;
  }
  rc = MESH_PKI_OK;

cleanup:
  if (doc) json_free(doc);
  if (resp_body) {
    mesh_mgmt_crypto_wipe(resp_body, resp_len);
    free(resp_body);
  }
  if (rc != MESH_PKI_OK) mesh_pki_bundle_wipe(out_leaf);
  return rc;
}
