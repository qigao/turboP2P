#include "mesh_certificate_lifecycle.h"

#include "mesh_mgmt_crypto.h"
#include "mesh_secure_file.h"

#include <asn1.h>
#include <crypto/asn1_crypto.h>
#include <crypto/key.h>
#include <crypto/sha256.h>
#include <crypto/x509_der.h>

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

enum {
  MESH_CERT_MAX_PEM_FILE_BYTES = 64u * 1024u,
  MESH_CERT_MAX_DER_BYTES = CRYPTO_X509_DER_MAX_CERT_BYTES,
  MESH_CERT_MAX_CA_CERTS = 32u
};

static const uint8_t OID_EXT_BASIC_CONSTRAINTS[] = {0x55u, 0x1du, 0x13u};
static const uint8_t OID_EXT_KEY_USAGE[] = {0x55u, 0x1du, 0x25u};
static const uint8_t OID_EKU_SERVER_AUTH[] = {0x2bu, 0x06u, 0x01u, 0x05u,
                                              0x05u, 0x07u, 0x03u, 0x01u};
static const uint8_t OID_EKU_CLIENT_AUTH[] = {0x2bu, 0x06u, 0x01u, 0x05u,
                                              0x05u, 0x07u, 0x03u, 0x02u};

static const uint8_t OID_SIG_RSA_SHA256[] = {0x2au, 0x86u, 0x48u, 0x86u, 0xf7u,
                                             0x0du, 0x01u, 0x01u, 0x0bu};
static const uint8_t OID_SIG_RSA_SHA384[] = {0x2au, 0x86u, 0x48u, 0x86u, 0xf7u,
                                             0x0du, 0x01u, 0x01u, 0x0cu};
static const uint8_t OID_SIG_RSA_SHA512[] = {0x2au, 0x86u, 0x48u, 0x86u, 0xf7u,
                                             0x0du, 0x01u, 0x01u, 0x0du};
static const uint8_t OID_SIG_ECDSA_SHA256[] = {0x2au, 0x86u, 0x48u, 0xceu,
                                               0x3du, 0x04u, 0x03u, 0x02u};
static const uint8_t OID_SIG_ECDSA_SHA384[] = {0x2au, 0x86u, 0x48u, 0xceu,
                                               0x3du, 0x04u, 0x03u, 0x03u};
static const uint8_t OID_SIG_ECDSA_SHA512[] = {0x2au, 0x86u, 0x48u, 0xceu,
                                               0x3du, 0x04u, 0x03u, 0x04u};
static const uint8_t OID_SIG_ED25519[] = {0x2bu, 0x65u, 0x70u};
static const uint8_t OID_SIG_ED448[] = {0x2bu, 0x65u, 0x71u};

static int oid_equals(const uint8_t *oid, size_t oid_size,
                      const uint8_t *expected, size_t expected_size) {
  return oid && oid_size == expected_size &&
         memcmp(oid, expected, expected_size) == 0;
}

static int path_valid(const char *path) {
  size_t size;
  if (!path) return 0;
  size = strlen(path);
  if (size == 0u || size >= SALTS_FS_MAX_PATH) return 0;
  if (path[0] == '/') return 1;
  return size >= 3u && path[1] == ':' && (path[2] == '/' || path[2] == '\\');
}

static int serial_revoked(const mesh_certificate_lifecycle_config_v1_t *config,
                          uint64_t serial) {
  size_t index;
  for (index = 0u; index < config->revoked_serial_count; ++index)
    if (config->revoked_serials[index] == serial) return 1;
  return 0;
}

static int read_bounded_file(const char *path, uint8_t **out_data,
                             size_t *out_size) {
  fs_stat_t stat_info;
  fs_buf_t buf;
  if (!path || !out_data || !out_size) return 0;
  *out_data = NULL;
  *out_size = 0u;
  if (fs_stat(path, &stat_info) != 0 || !stat_info.is_file ||
      stat_info.size == 0u || stat_info.size > MESH_CERT_MAX_PEM_FILE_BYTES)
    return 0;
  memset(&buf, 0, sizeof(buf));
  if (fs_read_file(path, &buf) != 0 || !buf.base || buf.len == 0u ||
      buf.len > MESH_CERT_MAX_PEM_FILE_BYTES) {
    fs_buf_free(&buf);
    return 0;
  }
  *out_data = (uint8_t *)malloc(buf.len + 1u);
  if (!*out_data) {
    mesh_mgmt_crypto_wipe(buf.base, buf.len);
    fs_buf_free(&buf);
    return 0;
  }
  memcpy(*out_data, buf.base, buf.len);
  (*out_data)[buf.len] = '\0';
  *out_size = buf.len;
  mesh_mgmt_crypto_wipe(buf.base, buf.len);
  fs_buf_free(&buf);
  return 1;
}

static int base64_value(unsigned char ch) {
  if (ch >= 'A' && ch <= 'Z') return (int)(ch - 'A');
  if (ch >= 'a' && ch <= 'z') return (int)(ch - 'a') + 26;
  if (ch >= '0' && ch <= '9') return (int)(ch - '0') + 52;
  if (ch == '+') return 62;
  if (ch == '/') return 63;
  return -1;
}

static int base64_decode_strict(const char *input, size_t input_size,
                                uint8_t *output, size_t output_capacity,
                                size_t *out_size) {
  size_t index = 0u;
  size_t written = 0u;
  int group[4];
  int group_len = 0;
  int pad_count = 0;
  int seen_pad = 0;

  if (!input || !output || !out_size) return 0;
  *out_size = 0u;
  for (index = 0u; index < input_size; ++index) {
    unsigned char ch = (unsigned char)input[index];
    if (ch == '\r' || ch == '\n' || ch == ' ' || ch == '\t') continue;
    if (ch == '=') {
      if (group_len < 2 || pad_count >= 2) return 0;
      seen_pad = 1;
      pad_count++;
      group[group_len++] = 0;
    } else {
      int val;
      if (seen_pad) return 0;
      val = base64_value(ch);
      if (val < 0) return 0;
      group[group_len++] = val;
    }
    if (group_len == 4) {
      uint32_t triple = ((uint32_t)group[0] << 18u) |
                        ((uint32_t)group[1] << 12u) |
                        ((uint32_t)group[2] << 6u) | (uint32_t)group[3];
      size_t emit = (size_t)(3 - pad_count);
      if (pad_count == 1 && (group[2] & 0x03) != 0) return 0;
      if (pad_count == 2 && (group[1] & 0x0f) != 0) return 0;
      if (written + emit > output_capacity) return 0;
      output[written++] = (uint8_t)((triple >> 16u) & 0xffu);
      if (emit >= 2u) output[written++] = (uint8_t)((triple >> 8u) & 0xffu);
      if (emit >= 3u) output[written++] = (uint8_t)(triple & 0xffu);
      group_len = 0;
      if (seen_pad) {
        for (++index; index < input_size; ++index) {
          unsigned char tail = (unsigned char)input[index];
          if (tail != '\r' && tail != '\n' && tail != ' ' && tail != '\t')
            return 0;
        }
        break;
      }
    }
  }
  if (group_len != 0 || written == 0u) return 0;
  *out_size = written;
  return 1;
}

static int pem_next_certificate_der(const char *pem, size_t pem_size,
                                    size_t *cursor, uint8_t *out_der,
                                    size_t out_capacity, size_t *out_size) {
  static const char begin_marker[] = "-----BEGIN CERTIFICATE-----";
  static const char end_marker[] = "-----END CERTIFICATE-----";
  const char *start;
  const char *body_start;
  const char *end;
  size_t begin_len = sizeof(begin_marker) - 1u;
  size_t end_len = sizeof(end_marker) - 1u;

  if (!pem || !cursor || *cursor >= pem_size || !out_der || !out_size) return 0;
  *out_size = 0u;
  start = strstr(pem + *cursor, begin_marker);
  if (!start || (size_t)(start - pem) >= pem_size) return 0;
  body_start = start + begin_len;
  if ((size_t)(body_start - pem) >= pem_size) return 0;
  if (*body_start == '\r') ++body_start;
  if (*body_start == '\n') ++body_start;
  end = strstr(body_start, end_marker);
  if (!end || (size_t)(end - pem) >= pem_size) return 0;
  if (!base64_decode_strict(body_start, (size_t)(end - body_start), out_der,
                            out_capacity, out_size))
    return -1;
  *cursor = (size_t)((end + end_len) - pem);
  return 1;
}

static int serial_value(const crypto_x509_der_view *view,
                        uint64_t *out_serial) {
  const uint8_t *bytes;
  size_t size;
  size_t index;
  uint64_t value = 0u;
  if (!view || !view->serial_number || view->serial_number_size == 0u ||
      !out_serial)
    return 0;
  bytes = view->serial_number;
  size = view->serial_number_size;
  if ((bytes[0] & 0x80u) != 0u) return 0;
  if (size > 1u && bytes[0] == 0x00u) {
    bytes++;
    size--;
  }
  if (size == 0u || size > 8u) return 0;
  for (index = 0u; index < size; ++index)
    value = (value << 8u) | (uint64_t)bytes[index];
  if (value == 0u) return 0;
  *out_serial = value;
  return 1;
}

static int parse_digits(const uint8_t *data, size_t count, int *out_value) {
  int value = 0;
  size_t index;
  for (index = 0u; index < count; ++index) {
    if (data[index] < '0' || data[index] > '9') return 0;
    value = value * 10 + (int)(data[index] - '0');
  }
  *out_value = value;
  return 1;
}

static int is_leap_year(int year) {
  return (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
}

static int days_in_month(int year, int month) {
  static const int days[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
  if (month < 1 || month > 12) return 0;
  if (month == 2 && is_leap_year(year)) return 29;
  return days[month - 1];
}

/* Howard Hinnant civil-to-days since 1970-01-01. */
static int64_t days_from_civil(int year, int month, int day) {
  int y = year - (month <= 2 ? 1 : 0);
  int era = (y >= 0 ? y : y - 399) / 400;
  unsigned yoe = (unsigned)(y - era * 400);
  unsigned doy =
      (153u * (unsigned)(month + (month > 2 ? -3 : 9)) + 2u) / 5u +
      (unsigned)day - 1u;
  unsigned doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
  return (int64_t)era * 146097 + (int64_t)doe - 719468;
}

static int parse_asn1_time_ms(const asn1_tlv *tlv, uint64_t *out_ms) {
  int year = 0;
  int month = 0;
  int day = 0;
  int hour = 0;
  int minute = 0;
  int second = 0;
  size_t pos = 0u;
  int64_t days;
  uint64_t total_seconds;

  if (!tlv || !out_ms || tlv->tag_class != 0u || tlv->constructed != 0u)
    return 0;
  if (tlv->tag_number == 23u) {
    /* UTCTime: YYMMDDHHMMSSZ */
    int yy = 0;
    if (tlv->content_size != 13u || tlv->content[12] != 'Z') return 0;
    if (!parse_digits(tlv->content, 2u, &yy)) return 0;
    year = yy >= 50 ? 1900 + yy : 2000 + yy;
    pos = 2u;
  } else if (tlv->tag_number == 24u) {
    /* GeneralizedTime: YYYYMMDDHHMMSSZ */
    if (tlv->content_size != 15u || tlv->content[14] != 'Z') return 0;
    if (!parse_digits(tlv->content, 4u, &year)) return 0;
    pos = 4u;
  } else {
    return 0;
  }
  if (!parse_digits(tlv->content + pos, 2u, &month) ||
      !parse_digits(tlv->content + pos + 2u, 2u, &day) ||
      !parse_digits(tlv->content + pos + 4u, 2u, &hour) ||
      !parse_digits(tlv->content + pos + 6u, 2u, &minute) ||
      !parse_digits(tlv->content + pos + 8u, 2u, &second))
    return 0;
  if (month < 1 || month > 12 || day < 1 || day > days_in_month(year, month) ||
      hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 ||
      second > 59)
    return 0;
  days = days_from_civil(year, month, day);
  if (days < 0) return 0;
  if ((uint64_t)days > (UINT64_MAX / 1000u) / UINT64_C(86400)) return 0;
  total_seconds = (uint64_t)days * UINT64_C(86400) +
                  (uint64_t)hour * UINT64_C(3600) +
                  (uint64_t)minute * UINT64_C(60) + (uint64_t)second;
  if (total_seconds > UINT64_MAX / 1000u) return 0;
  *out_ms = total_seconds * 1000u;
  return 1;
}

static int parse_validity(const crypto_x509_der_view *view,
                          uint64_t *out_not_before_ms,
                          uint64_t *out_expires_at_ms) {
  asn1_reader outer;
  asn1_reader inner;
  asn1_tlv seq;
  asn1_tlv nb;
  asn1_tlv na;
  asn1_tlv trailing;
  if (!view || !view->validity_der || view->validity_size == 0u) return 0;
  if (asn1_reader_init(&outer, view->validity_der, view->validity_size,
                       SALTS_ASN1_DER) != SALTS_ASN1_OK ||
      asn1_reader_next(&outer, &seq) != SALTS_ASN1_OK || seq.tag_class != 0u ||
      seq.constructed != 1u || seq.tag_number != 16u ||
      asn1_reader_next(&outer, &trailing) != SALTS_ASN1_DONE ||
      asn1_reader_open_children(&outer, &seq, &inner) != SALTS_ASN1_OK ||
      asn1_reader_next(&inner, &nb) != SALTS_ASN1_OK ||
      asn1_reader_next(&inner, &na) != SALTS_ASN1_OK ||
      asn1_reader_next(&inner, &trailing) != SALTS_ASN1_DONE)
    return 0;
  return parse_asn1_time_ms(&nb, out_not_before_ms) &&
         parse_asn1_time_ms(&na, out_expires_at_ms);
}

static int find_extension(const crypto_x509_der_view *view,
                          const uint8_t *target_oid, size_t target_oid_size,
                          const uint8_t **out_value, size_t *out_value_size) {
  asn1_reader root;
  asn1_reader list;
  asn1_tlv seq;
  asn1_tlv ext;
  asn1_tlv trailing;

  if (!view || !view->extensions_der || view->extensions_size == 0u) return 0;
  if (asn1_reader_init(&root, view->extensions_der, view->extensions_size,
                       SALTS_ASN1_DER) != SALTS_ASN1_OK ||
      asn1_reader_next(&root, &seq) != SALTS_ASN1_OK ||
      asn1_reader_next(&root, &trailing) != SALTS_ASN1_DONE)
    return 0;
  if (seq.tag_class == 2u && seq.constructed == 1u && seq.tag_number == 3u) {
    asn1_reader explicit_wrap;
    if (asn1_reader_open_children(&root, &seq, &explicit_wrap) !=
            SALTS_ASN1_OK ||
        asn1_reader_next(&explicit_wrap, &seq) != SALTS_ASN1_OK ||
        asn1_reader_next(&explicit_wrap, &trailing) != SALTS_ASN1_DONE)
      return 0;
    root = explicit_wrap;
  }
  if (seq.tag_class != 0u || seq.constructed != 1u || seq.tag_number != 16u ||
      asn1_reader_open_children(&root, &seq, &list) != SALTS_ASN1_OK)
    return 0;
  for (;;) {
    asn1_status st = asn1_reader_next(&list, &ext);
    asn1_reader fields;
    asn1_tlv oid_tlv;
    asn1_tlv next_tlv;
    if (st == SALTS_ASN1_DONE) return 0;
    if (st != SALTS_ASN1_OK || ext.tag_class != 0u || ext.constructed != 1u ||
        ext.tag_number != 16u ||
        asn1_reader_open_children(&list, &ext, &fields) != SALTS_ASN1_OK ||
        asn1_reader_next(&fields, &oid_tlv) != SALTS_ASN1_OK ||
        oid_tlv.tag_class != 0u || oid_tlv.constructed != 0u ||
        oid_tlv.tag_number != 6u ||
        asn1_reader_next(&fields, &next_tlv) != SALTS_ASN1_OK)
      return 0;
    if (next_tlv.tag_class == 0u && next_tlv.constructed == 0u &&
        next_tlv.tag_number == 1u) {
      if (asn1_reader_next(&fields, &next_tlv) != SALTS_ASN1_OK) return 0;
    }
    if (next_tlv.tag_class != 0u || next_tlv.constructed != 0u ||
        next_tlv.tag_number != 4u ||
        asn1_reader_next(&fields, &trailing) != SALTS_ASN1_DONE)
      return 0;
    if (oid_equals(oid_tlv.content, oid_tlv.content_size, target_oid,
                   target_oid_size)) {
      *out_value = next_tlv.content;
      *out_value_size = next_tlv.content_size;
      return 1;
    }
  }
}

static int eku_valid(const crypto_x509_der_view *view,
                     mesh_certificate_role_v1_t role) {
  const uint8_t *ext_value = NULL;
  size_t ext_value_size = 0u;
  const uint8_t *required_oid = role == MESH_CERTIFICATE_ROLE_CLIENT_V1
                                    ? OID_EKU_CLIENT_AUTH
                                    : OID_EKU_SERVER_AUTH;
  size_t required_size = role == MESH_CERTIFICATE_ROLE_CLIENT_V1
                             ? sizeof(OID_EKU_CLIENT_AUTH)
                             : sizeof(OID_EKU_SERVER_AUTH);
  asn1_reader outer;
  asn1_reader items;
  asn1_tlv seq;
  asn1_tlv item;
  asn1_tlv trailing;

  if (!find_extension(view, OID_EXT_KEY_USAGE, sizeof(OID_EXT_KEY_USAGE),
                      &ext_value, &ext_value_size))
    return 0;
  if (asn1_reader_init(&outer, ext_value, ext_value_size, SALTS_ASN1_DER) !=
          SALTS_ASN1_OK ||
      asn1_reader_next(&outer, &seq) != SALTS_ASN1_OK || seq.tag_class != 0u ||
      seq.constructed != 1u || seq.tag_number != 16u ||
      asn1_reader_next(&outer, &trailing) != SALTS_ASN1_DONE ||
      asn1_reader_open_children(&outer, &seq, &items) != SALTS_ASN1_OK)
    return 0;
  for (;;) {
    asn1_status st = asn1_reader_next(&items, &item);
    if (st == SALTS_ASN1_DONE) return 0;
    if (st != SALTS_ASN1_OK || item.tag_class != 0u || item.constructed != 0u ||
        item.tag_number != 6u)
      return 0;
    if (oid_equals(item.content, item.content_size, required_oid,
                   required_size))
      return 1;
  }
}

static int ca_basic_constraints_valid(const crypto_x509_der_view *ca_view) {
  const uint8_t *ext_value = NULL;
  size_t ext_value_size = 0u;
  asn1_reader outer;
  asn1_reader items;
  asn1_tlv seq;
  asn1_tlv flag;
  asn1_tlv trailing;

  if (!ca_view->extensions_der) return 1;
  if (!find_extension(ca_view, OID_EXT_BASIC_CONSTRAINTS,
                      sizeof(OID_EXT_BASIC_CONSTRAINTS), &ext_value,
                      &ext_value_size))
    return 0;
  if (asn1_reader_init(&outer, ext_value, ext_value_size, SALTS_ASN1_DER) !=
          SALTS_ASN1_OK ||
      asn1_reader_next(&outer, &seq) != SALTS_ASN1_OK || seq.tag_class != 0u ||
      seq.constructed != 1u || seq.tag_number != 16u ||
      asn1_reader_next(&outer, &trailing) != SALTS_ASN1_DONE ||
      asn1_reader_open_children(&outer, &seq, &items) != SALTS_ASN1_OK)
    return 0;
  if (asn1_reader_next(&items, &flag) != SALTS_ASN1_OK) return 0;
  return flag.tag_class == 0u && flag.constructed == 0u &&
         flag.tag_number == 1u && flag.content_size == 1u &&
         flag.content[0] == 0xffu;
}

static int signature_algorithm_map(const crypto_x509_der_view *view,
                                   salts_crypto_signature *out_scheme,
                                   salts_crypto_hash *out_hash) {
  const uint8_t *oid = view->signature_algorithm_oid;
  size_t len = view->signature_algorithm_oid_size;
  if (oid_equals(oid, len, OID_SIG_RSA_SHA256, sizeof(OID_SIG_RSA_SHA256))) {
    *out_scheme = SALTS_CRYPTO_RSA_PKCS1;
    *out_hash = SALTS_CRYPTO_SHA256;
    return 1;
  }
  if (oid_equals(oid, len, OID_SIG_RSA_SHA384, sizeof(OID_SIG_RSA_SHA384))) {
    *out_scheme = SALTS_CRYPTO_RSA_PKCS1;
    *out_hash = SALTS_CRYPTO_SHA384;
    return 1;
  }
  if (oid_equals(oid, len, OID_SIG_RSA_SHA512, sizeof(OID_SIG_RSA_SHA512))) {
    *out_scheme = SALTS_CRYPTO_RSA_PKCS1;
    *out_hash = SALTS_CRYPTO_SHA512;
    return 1;
  }
  if (oid_equals(oid, len, OID_SIG_ECDSA_SHA256,
                 sizeof(OID_SIG_ECDSA_SHA256))) {
    *out_scheme = SALTS_CRYPTO_ECDSA;
    *out_hash = SALTS_CRYPTO_SHA256;
    return 1;
  }
  if (oid_equals(oid, len, OID_SIG_ECDSA_SHA384,
                 sizeof(OID_SIG_ECDSA_SHA384))) {
    *out_scheme = SALTS_CRYPTO_ECDSA;
    *out_hash = SALTS_CRYPTO_SHA384;
    return 1;
  }
  if (oid_equals(oid, len, OID_SIG_ECDSA_SHA512,
                 sizeof(OID_SIG_ECDSA_SHA512))) {
    *out_scheme = SALTS_CRYPTO_ECDSA;
    *out_hash = SALTS_CRYPTO_SHA512;
    return 1;
  }
  if (oid_equals(oid, len, OID_SIG_ED25519, sizeof(OID_SIG_ED25519)) ||
      oid_equals(oid, len, OID_SIG_ED448, sizeof(OID_SIG_ED448))) {
    *out_scheme = SALTS_CRYPTO_EDDSA;
    *out_hash = SALTS_CRYPTO_SHA256;
    return 1;
  }
  return 0;
}

static int verify_cert_signed_by_ca(const crypto_x509_der_view *leaf,
                                    const crypto_x509_der_view *ca,
                                    uint64_t now_ms) {
  salts_crypto_key *ca_key = NULL;
  salts_crypto_signature scheme;
  salts_crypto_hash hash;
  uint64_t ca_not_before = 0u;
  uint64_t ca_expires_at = 0u;
  int ok = 0;

  if (ca->subject_size != leaf->issuer_size ||
      memcmp(ca->subject_der, leaf->issuer_der, leaf->issuer_size) != 0)
    return 0;
  if (!ca_basic_constraints_valid(ca)) return 0;
  if (!parse_validity(ca, &ca_not_before, &ca_expires_at) ||
      ca_expires_at <= ca_not_before || now_ms < ca_not_before ||
      now_ms >= ca_expires_at)
    return 0;
  if (!signature_algorithm_map(leaf, &scheme, &hash)) return 0;
  if (salts_crypto_key_from_der(ca->spki_der, ca->spki_size, 0, &ca_key) !=
          SALTS_CRYPTO_OK ||
      !ca_key)
    return 0;

  if (salts_crypto_key_verify(ca_key, scheme, hash, leaf->tbs_der,
                              leaf->tbs_size, leaf->signature,
                              leaf->signature_size) == SALTS_CRYPTO_OK) {
    ok = 1;
  } else if (scheme == SALTS_CRYPTO_ECDSA) {
    const uint8_t *r = NULL;
    const uint8_t *s = NULL;
    size_t r_size = 0u;
    size_t s_size = 0u;
    size_t sig_size = salts_crypto_key_signature_size(ca_key);
    size_t coord = sig_size / 2u;
    if (sig_size > 0u && (sig_size % 2u) == 0u &&
        coord <= CRYPTO_ASN1_ECDSA_COMPONENT_MAX_BYTES &&
        crypto_asn1_ecdsa_signature_decode(leaf->signature,
                                           leaf->signature_size, &r, &r_size,
                                           &s, &s_size) == SALTS_ASN1_OK &&
        r_size <= coord && s_size <= coord) {
      uint8_t raw_sig[CRYPTO_ASN1_ECDSA_COMPONENT_MAX_BYTES * 2u];
      memset(raw_sig, 0, sizeof(raw_sig));
      memcpy(raw_sig + (coord - r_size), r, r_size);
      memcpy(raw_sig + coord + (coord - s_size), s, s_size);
      if (salts_crypto_key_verify(ca_key, scheme, hash, leaf->tbs_der,
                                  leaf->tbs_size, raw_sig,
                                  sig_size) == SALTS_CRYPTO_OK)
        ok = 1;
    }
  }
  salts_crypto_key_destroy(ca_key);
  return ok;
}

static int chain_valid(const crypto_x509_der_view *leaf, const char *ca_file,
                       uint64_t now_ms) {
  uint8_t *ca_pem = NULL;
  size_t ca_pem_size = 0u;
  uint8_t ca_der[MESH_CERT_MAX_DER_BYTES];
  size_t cursor = 0u;
  size_t count = 0u;
  int valid = 0;

  if (!read_bounded_file(ca_file, &ca_pem, &ca_pem_size)) return 0;
  while (count < MESH_CERT_MAX_CA_CERTS) {
    size_t ca_der_size = 0u;
    crypto_x509_der_view ca_view;
    int next = pem_next_certificate_der((const char *)ca_pem, ca_pem_size,
                                        &cursor, ca_der, sizeof(ca_der),
                                        &ca_der_size);
    if (next <= 0) break;
    count++;
    memset(&ca_view, 0, sizeof(ca_view));
    if (crypto_x509_der_inspect(ca_der, ca_der_size, &ca_view) ==
            SALTS_ASN1_OK &&
        verify_cert_signed_by_ca(leaf, &ca_view, now_ms)) {
      valid = 1;
      break;
    }
  }
  free(ca_pem);
  return valid;
}

static int private_key_matches_leaf(const char *private_key_file,
                                    const crypto_x509_der_view *leaf) {
  uint8_t *key_pem = NULL;
  size_t key_pem_size = 0u;
  salts_crypto_key *key = NULL;
  uint8_t spki[SALTS_CRYPTO_KEY_DER_MAX_SIZE];
  size_t spki_size = 0u;
  int matches = 0;

  if (!read_bounded_file(private_key_file, &key_pem, &key_pem_size)) return 0;
  if (salts_crypto_key_from_pem(key_pem, key_pem_size, 1, &key) ==
          SALTS_CRYPTO_OK &&
      key &&
      salts_crypto_key_to_der(key, 0, spki, sizeof(spki), &spki_size) ==
          SALTS_CRYPTO_OK &&
      spki_size == leaf->spki_size &&
      memcmp(spki, leaf->spki_der, spki_size) == 0) {
    matches = 1;
  }
  if (key) salts_crypto_key_destroy(key);
  mesh_mgmt_crypto_wipe(key_pem, key_pem_size);
  free(key_pem);
  return matches;
}

static mesh_control_result_t load_leaf(
    const mesh_certificate_lifecycle_config_v1_t *config,
    const mesh_certificate_leaf_config_v1_t *source,
    mesh_certificate_leaf_v1_t *out_leaf) {
  uint8_t *cert_pem = NULL;
  size_t cert_pem_size = 0u;
  uint8_t cert_der[MESH_CERT_MAX_DER_BYTES];
  size_t cert_der_size = 0u;
  size_t cursor = 0u;
  crypto_x509_der_view view;
  mesh_control_result_t result = MESH_CONTROL_INVALID_ARG;

  if (!source || !path_valid(source->certificate_file) || !out_leaf ||
      (config->certificate_only ? source->private_key_file != NULL
                                : !path_valid(source->private_key_file)))
    return MESH_CONTROL_INVALID_ARG;
  if (!config->certificate_only && config->require_private_key_file_security &&
      mesh_secure_file_validate_private_v1(source->private_key_file) !=
          MESH_SECURE_FILE_OK_V1)
    return MESH_CONTROL_UNAUTHORIZED;
  memset(out_leaf, 0, sizeof(*out_leaf));
  if (!read_bounded_file(source->certificate_file, &cert_pem, &cert_pem_size))
    goto cleanup;
  if (pem_next_certificate_der((const char *)cert_pem, cert_pem_size, &cursor,
                               cert_der, sizeof(cert_der),
                               &cert_der_size) != 1)
    goto cleanup;
  memset(&view, 0, sizeof(view));
  if (crypto_x509_der_inspect(cert_der, cert_der_size, &view) != SALTS_ASN1_OK)
    goto cleanup;
  if ((!config->certificate_only &&
       !private_key_matches_leaf(source->private_key_file, &view)) ||
      !chain_valid(&view, config->ca_file, config->now_ms) ||
      !eku_valid(&view, config->role) || !serial_value(&view, &out_leaf->serial) ||
      !parse_validity(&view, &out_leaf->not_before_ms,
                      &out_leaf->expires_at_ms) ||
      out_leaf->expires_at_ms <= out_leaf->not_before_ms ||
      serial_revoked(config, out_leaf->serial))
    goto cleanup;
  salts_crypto_sha256(cert_der, cert_der_size, out_leaf->certificate_sha256);
  memcpy(out_leaf->certificate_file, source->certificate_file,
         strlen(source->certificate_file) + 1u);
  if (!config->certificate_only)
    memcpy(out_leaf->private_key_file, source->private_key_file,
           strlen(source->private_key_file) + 1u);
  out_leaf->configured = 1u;
  out_leaf->valid_now = config->now_ms >= out_leaf->not_before_ms &&
                        config->now_ms < out_leaf->expires_at_ms;
  result = MESH_CONTROL_OK;

cleanup:
  free(cert_pem);
  if (result != MESH_CONTROL_OK) memset(out_leaf, 0, sizeof(*out_leaf));
  return result;
}

static mesh_control_result_t build_snapshot(
    mesh_certificate_lifecycle_v1_t *snapshot,
    const mesh_certificate_lifecycle_config_v1_t *config) {
  size_t index;
  int has_next;
  if (!snapshot || !config || !path_valid(config->ca_file) ||
      (config->role != MESH_CERTIFICATE_ROLE_CLIENT_V1 &&
       config->role != MESH_CERTIFICATE_ROLE_SERVER_V1) ||
      config->policy_generation == 0u || config->now_ms == 0u ||
      config->revoked_serial_count > MESH_CERTIFICATE_MAX_REVOKED_SERIALS_V1 ||
      (config->revoked_serial_count != 0u && !config->revoked_serials))
    return MESH_CONTROL_INVALID_ARG;
  for (index = 0u; index < config->revoked_serial_count; ++index) {
    size_t prior;
    if (config->revoked_serials[index] == 0u) return MESH_CONTROL_INVALID_ARG;
    for (prior = 0u; prior < index; ++prior)
      if (config->revoked_serials[prior] == config->revoked_serials[index])
        return MESH_CONTROL_INVALID_ARG;
  }
  has_next = config->next.certificate_file || config->next.private_key_file;
  if (has_next &&
      (config->certificate_only ? (!config->next.certificate_file ||
                                   config->next.private_key_file != NULL)
                                : (!config->next.certificate_file ||
                                   !config->next.private_key_file)))
    return MESH_CONTROL_INVALID_ARG;
  memset(snapshot, 0, sizeof(*snapshot));
  memcpy(snapshot->ca_file, config->ca_file, strlen(config->ca_file) + 1u);
  snapshot->role = config->role;
  snapshot->policy_generation = config->policy_generation;
  snapshot->revoked_serial_count = config->revoked_serial_count;
  if (config->revoked_serial_count)
    memcpy(snapshot->revoked_serials, config->revoked_serials,
           config->revoked_serial_count * sizeof(uint64_t));
  if (load_leaf(config, &config->current, &snapshot->current) !=
          MESH_CONTROL_OK ||
      !snapshot->current.valid_now)
    return MESH_CONTROL_UNAUTHORIZED;
  if (has_next) {
    if (load_leaf(config, &config->next, &snapshot->next) != MESH_CONTROL_OK ||
        snapshot->next.serial == snapshot->current.serial ||
        mesh_mgmt_crypto_equal_32(snapshot->next.certificate_sha256,
                                  snapshot->current.certificate_sha256))
      return MESH_CONTROL_CONFLICT;
  }
  snapshot->initialized = 1u;
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_certificate_lifecycle_init_v1(
    mesh_certificate_lifecycle_v1_t *lifecycle,
    const mesh_certificate_lifecycle_config_v1_t *config) {
  if (!lifecycle || lifecycle->initialized) return MESH_CONTROL_INVALID_ARG;
  return build_snapshot(lifecycle, config);
}

mesh_control_result_t mesh_certificate_lifecycle_reload_v1(
    mesh_certificate_lifecycle_v1_t *lifecycle,
    const mesh_certificate_lifecycle_config_v1_t *config) {
  mesh_certificate_lifecycle_v1_t candidate;
  mesh_control_result_t result;
  if (!lifecycle || !lifecycle->initialized || !config ||
      config->policy_generation <= lifecycle->policy_generation)
    return MESH_CONTROL_INVALID_ARG;
  memset(&candidate, 0, sizeof(candidate));
  result = build_snapshot(&candidate, config);
  if (result != MESH_CONTROL_OK) return result;
  *lifecycle = candidate;
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_certificate_lifecycle_authorize_v1(
    const mesh_certificate_lifecycle_v1_t *lifecycle,
    const uint8_t digest[MESH_CONTROL_DIGEST_SIZE], uint64_t serial,
    uint64_t now_ms, uint64_t *out_policy_generation) {
  const mesh_certificate_leaf_v1_t *leaf = NULL;
  size_t index;
  if (!lifecycle || !lifecycle->initialized || !digest || serial == 0u ||
      now_ms == 0u || !out_policy_generation)
    return MESH_CONTROL_INVALID_ARG;
  *out_policy_generation = 0u;
  for (index = 0u; index < lifecycle->revoked_serial_count; ++index)
    if (lifecycle->revoked_serials[index] == serial)
      return MESH_CONTROL_UNAUTHORIZED;
  if (lifecycle->current.serial == serial &&
      mesh_mgmt_crypto_equal_32(lifecycle->current.certificate_sha256, digest))
    leaf = &lifecycle->current;
  else if (lifecycle->next.configured && lifecycle->next.serial == serial &&
           mesh_mgmt_crypto_equal_32(lifecycle->next.certificate_sha256,
                                     digest))
    leaf = &lifecycle->next;
  if (!leaf || now_ms < leaf->not_before_ms || now_ms >= leaf->expires_at_ms)
    return MESH_CONTROL_UNAUTHORIZED;
  *out_policy_generation = lifecycle->policy_generation;
  return MESH_CONTROL_OK;
}

void mesh_certificate_lifecycle_destroy_v1(
    mesh_certificate_lifecycle_v1_t *lifecycle) {
  if (lifecycle) memset(lifecycle, 0, sizeof(*lifecycle));
}
