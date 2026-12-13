#include "mesh_share.h"

#include "mesh_config.h"
#include "mesh_dns_service.h"

#include <chttp_app/app.h>
#include <cmeta/component.h>
#include <cmeta/configurator.h>
#include <cmeta/data_reflect.h>
#include <core/clock.h>
#include <core/error_codes.h>
#include <crypto/sha256.h>
#include <http_client/http.h>
#include <native_io.h>
#include <threads/threads.h>

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <direct.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <dirent.h>
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#define MESH_SHARE_TOKEN_HEADER "X-Meshd-Token"
#define MESH_SHARE_DIGEST_HEADER "X-Mesh-Release-Digest"
#define MESH_SHARE_TOKEN_MAX 128u
#define MESH_SHARE_DEFAULT_TIMEOUT_MS 5000u
#define MESH_SHARE_RELEASE_BYTES_MAX (64u * 1024u)

typedef struct {
  char rel_path[MESH_RELEASE_PATH_MAX];
  char full_path[SALTS_FS_MAX_PATH];
  uint64_t size;
  m3_chunk_cid_v1_t object_cid;
  uint8_t *manifest_bytes;
  size_t manifest_size;
} share_file_entry_t;

typedef struct {
  char cid_hex[65];
  size_t file_index;
  uint64_t offset;
  size_t size;
  uint8_t digest[M3_CHUNK_CID_DIGEST_SIZE];
} share_chunk_loc_t;

typedef struct {
  mesh_release_v1_t release;
  uint8_t *release_bytes;
  size_t release_size;
  char release_digest_hex[65];
  share_file_entry_t files[MESH_RELEASE_MAX_ENTRIES];
  size_t file_count;
  share_chunk_loc_t *chunks;
  size_t chunk_count;
  size_t chunk_cap;
  uint64_t total_bytes;
} share_catalog_t;

struct mesh_share_server {
  uint8_t initialized;
  sync_mutex_t lock;
  char root_path[SALTS_FS_MAX_PATH];
  char release_name[MESH_RELEASE_NAME_MAX];
  size_t chunk_bytes;
  char token[MESH_SHARE_TOKEN_MAX + 1u];
  size_t token_len;
  char listen_host[64];
  uint16_t port;

  char dns_api[128];
  char dns_token[MESH_SHARE_TOKEN_MAX + 1u];
  char dns_name[128];
  char dns_ip[32];
  int keep_dns;
  int dns_registered;

  share_catalog_t catalog;
  uint64_t chunks_served;

  chttp_application app;
  int app_started;
  salts_configurator_provider_binding provider;
  salts_configurator_deployment deployment;
  chttp_controller controller;
};

cmeta_reflect_data(mesh_share_server_t, "turbop2p.mesh.share.server.v1",
                   cmeta_data_field(uint8_t, initialized, &cmeta_data_uint8,
                                    &cmeta_type_uint8));

static const cmeta_data_desc *mesh_share_server_data_desc(void) {
  return cmeta_reflected_data(mesh_share_server_t);
}

cmeta_component_empty(mesh_share_server_component);

static cmeta_status SALTS_CONFIGURATOR_CALL
mesh_share_server_bean_create(void *provider_context,
                              const cmeta_data_desc *config_data,
                              const void *config_value,
                              const salts_configurator_dependency *dependencies,
                              size_t dependency_count,
                              cmeta_object_ref *out_instance) {
  (void)config_data;
  (void)config_value;
  (void)dependencies;
  (void)dependency_count;
  if (!provider_context || !out_instance) return CMETA_INVALID_ARGUMENT;
  return cmeta_object_borrow(out_instance, provider_context,
                             mesh_share_server_data_desc(), NULL);
}

/* ---- helpers ------------------------------------------------------------ */

static native_io_backend_kind share_io_backend(void) {
#if defined(_WIN32)
  return NATIVE_IO_BACKEND_IOCP;
#elif defined(__APPLE__)
  return NATIVE_IO_BACKEND_KQUEUE;
#else
  return NATIVE_IO_BACKEND_EPOLL;
#endif
}

static void bytes_to_hex(const uint8_t *in, size_t len, char *out) {
  static const char hex[] = "0123456789abcdef";
  for (size_t i = 0u; i < len; i++) {
    out[i * 2u] = hex[in[i] >> 4u];
    out[i * 2u + 1u] = hex[in[i] & 0x0fu];
  }
  out[len * 2u] = '\0';
}

static int resolve_host_ipv4(const char *host, char *out, size_t cap) {
  struct in_addr v4;
  struct addrinfo hints;
  struct addrinfo *res = NULL;

  if (!host || !host[0] || !out || cap < 16u) return -1;
  if (inet_pton(AF_INET, host, &v4) == 1) {
    snprintf(out, cap, "%s", host);
    return 0;
  }
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res) return -1;
  {
    const struct sockaddr_in *sin = (const struct sockaddr_in *)res->ai_addr;
    if (!inet_ntop(AF_INET, &sin->sin_addr, out, (socklen_t)cap)) {
      freeaddrinfo(res);
      return -1;
    }
  }
  freeaddrinfo(res);
  return 0;
}

static int mkdir_one(const char *path) {
  if (!path || !path[0]) return -1;
#ifdef _WIN32
  if (_mkdir(path) == 0 || errno == EEXIST) return 0;
#else
  if (mkdir(path, 0755) == 0 || errno == EEXIST) return 0;
#endif
  return -1;
}

static int make_dirs_recursive(const char *dir) {
  char buf[SALTS_FS_MAX_PATH];
  size_t len;

  if (!dir || !dir[0] || strlen(dir) >= sizeof(buf)) return -1;
  snprintf(buf, sizeof(buf), "%s", dir);
  len = strlen(buf);
  while (len > 1u && (buf[len - 1u] == '/' || buf[len - 1u] == '\\')) {
    buf[--len] = '\0';
  }
  for (size_t i = 1u; i < len; i++) {
    if (buf[i] == '/' || buf[i] == '\\') {
#ifdef _WIN32
      if (i == 2u && buf[1] == ':') continue;
#endif
      char saved = buf[i];
      buf[i] = '\0';
      (void)mkdir_one(buf);
      buf[i] = saved;
    }
  }
  return mkdir_one(buf);
}

static int is_safe_rel_path(const char *rel) {
  const char *p = rel;
  if (!rel || !rel[0] || rel[0] == '/' || rel[0] == '\\') return 0;
  if (strchr(rel, '\\') != NULL) return 0;
  while (*p) {
    const char *slash = strchr(p, '/');
    size_t seg_len = slash ? (size_t)(slash - p) : strlen(p);
    if (seg_len == 0u ||
        (seg_len == 1u && p[0] == '.') ||
        (seg_len == 2u && p[0] == '.' && p[1] == '.')) {
      return 0;
    }
    if (!slash) break;
    p = slash + 1;
  }
  return 1;
}

/* ---- catalog indexing --------------------------------------------------- */

static void catalog_destroy(share_catalog_t *cat) {
  if (!cat) return;
  free(cat->release_bytes);
  for (size_t i = 0u; i < cat->file_count; i++) {
    m3_object_manifest_bytes_free_v2(cat->files[i].manifest_bytes);
  }
  free(cat->chunks);
  memset(cat, 0, sizeof(*cat));
}

static int catalog_add_chunk(share_catalog_t *cat, const m3_chunk_cid_v1_t *cid,
                             size_t file_index, uint64_t offset) {
  if (cat->chunk_count == cat->chunk_cap) {
    size_t next_cap = cat->chunk_cap ? cat->chunk_cap * 2u : 64u;
    share_chunk_loc_t *grown = (share_chunk_loc_t *)realloc(
        cat->chunks, next_cap * sizeof(*grown));
    if (!grown) return -1;
    cat->chunks = grown;
    cat->chunk_cap = next_cap;
  }
  {
    share_chunk_loc_t *loc = &cat->chunks[cat->chunk_count++];
    memset(loc, 0, sizeof(*loc));
    bytes_to_hex(cid->digest, sizeof(cid->digest), loc->cid_hex);
    loc->file_index = file_index;
    loc->offset = offset;
    loc->size = (size_t)cid->size;
    memcpy(loc->digest, cid->digest, sizeof(loc->digest));
  }
  return 0;
}

static int chunk_loc_compare(const void *a, const void *b) {
  const share_chunk_loc_t *la = (const share_chunk_loc_t *)a;
  const share_chunk_loc_t *lb = (const share_chunk_loc_t *)b;
  return strcmp(la->cid_hex, lb->cid_hex);
}

static const share_chunk_loc_t *catalog_find_chunk(const share_catalog_t *cat,
                                                   const char *cid_hex) {
  size_t lo = 0u;
  size_t hi = cat->chunk_count;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2u;
    int cmp = strcmp(cat->chunks[mid].cid_hex, cid_hex);
    if (cmp == 0) return &cat->chunks[mid];
    if (cmp < 0) lo = mid + 1u;
    else hi = mid;
  }
  return NULL;
}

static int index_one_file(share_catalog_t *cat, const char *rel_path,
                          const char *full_path, size_t chunk_bytes) {
  FILE *fp = NULL;
  uint8_t *buf = NULL;
  m3_chunk_cid_v1_t *chunks = NULL;
  size_t chunk_count = 0u;
  size_t chunk_cap = 0u;
  salts_crypto_sha256_ctx_t obj_hash;
  uint64_t offset = 0u;
  share_file_entry_t *fe;
  m3_object_manifest_v2_t manifest;
  int rc = MESH_SHARE_IO;

  if (cat->file_count >= MESH_RELEASE_MAX_ENTRIES ||
      !is_safe_rel_path(rel_path) ||
      strlen(rel_path) >= MESH_RELEASE_PATH_MAX ||
      strlen(full_path) >= SALTS_FS_MAX_PATH) {
    return MESH_SHARE_RESOURCE;
  }
  fp = fopen(full_path, "rb");
  if (!fp) return MESH_SHARE_IO;
  buf = (uint8_t *)malloc(chunk_bytes);
  if (!buf) {
    fclose(fp);
    return MESH_SHARE_RESOURCE;
  }
  if (salts_crypto_sha256_init(&obj_hash) != SALTS_CRYPTO_OK) {
    free(buf);
    fclose(fp);
    return MESH_SHARE_INTEGRITY;
  }

  for (;;) {
    size_t n = fread(buf, 1u, chunk_bytes, fp);
    if (n == 0u) {
      if (ferror(fp)) goto done;
      break;
    }
    if (offset > MESH_SHARE_MAX_OBJECT_BYTES - n ||
        chunk_count >= MESH_SHARE_MAX_CHUNKS) {
      rc = MESH_SHARE_RESOURCE;
      goto done;
    }
    if (salts_crypto_sha256_update(&obj_hash, buf, n) != SALTS_CRYPTO_OK) {
      rc = MESH_SHARE_INTEGRITY;
      goto done;
    }
    if (chunk_count == chunk_cap) {
      size_t next_cap = chunk_cap ? chunk_cap * 2u : 16u;
      m3_chunk_cid_v1_t *grown = (m3_chunk_cid_v1_t *)realloc(
          chunks, next_cap * sizeof(*grown));
      if (!grown) {
        rc = MESH_SHARE_RESOURCE;
        goto done;
      }
      chunks = grown;
      chunk_cap = next_cap;
    }
    if (m3_chunk_cid_calculate_v1(buf, n, &chunks[chunk_count]) != M3_CHUNK_STORE_OK) {
      rc = MESH_SHARE_INTEGRITY;
      goto done;
    }
    if (catalog_add_chunk(cat, &chunks[chunk_count], cat->file_count, offset) != 0) {
      rc = MESH_SHARE_RESOURCE;
      goto done;
    }
    chunk_count++;
    offset += n;
  }

  fe = &cat->files[cat->file_count];
  memset(fe, 0, sizeof(*fe));
  snprintf(fe->rel_path, sizeof(fe->rel_path), "%s", rel_path);
  snprintf(fe->full_path, sizeof(fe->full_path), "%s", full_path);
  fe->size = offset;
  fe->object_cid.hash_algorithm = M3_CHUNK_STORE_HASH_ALGORITHM_SHA256;
  fe->object_cid.size = offset;
  if (salts_crypto_sha256_final(&obj_hash, fe->object_cid.digest) != SALTS_CRYPTO_OK) {
    rc = MESH_SHARE_INTEGRITY;
    goto done;
  }

  memset(&manifest, 0, sizeof(manifest));
  manifest.version = M3_OBJECT_MANIFEST_VERSION_2;
  manifest.object_cid = fe->object_cid;
  manifest.chunks = chunks;
  manifest.chunk_count = chunk_count;
  manifest.placements = NULL;
  manifest.placement_count = 0u;
  if (m3_object_manifest_encode_v2(&manifest, MESH_SHARE_MAX_OBJECT_BYTES,
                                   MESH_SHARE_MAX_CHUNKS, 1u,
                                   &fe->manifest_bytes,
                                   &fe->manifest_size) != M3_OBJECT_MANIFEST_OK) {
    rc = MESH_SHARE_INTEGRITY;
    goto done;
  }
  cat->file_count++;
  cat->total_bytes += offset;
  rc = MESH_SHARE_OK;

done:
  free(chunks);
  free(buf);
  fclose(fp);
  return rc;
}

static int scan_directory(share_catalog_t *cat, const char *base_dir,
                          const char *rel_prefix, size_t chunk_bytes) {
#ifdef _WIN32
  char pattern[SALTS_FS_MAX_PATH];
  WIN32_FIND_DATAA ffd;
  HANDLE h;
  int n = snprintf(pattern, sizeof(pattern), "%s\\*", base_dir);
  if (n < 0 || (size_t)n >= sizeof(pattern)) return MESH_SHARE_RESOURCE;
  h = FindFirstFileA(pattern, &ffd);
  if (h == INVALID_HANDLE_VALUE) return MESH_SHARE_IO;
  do {
    char child_full[SALTS_FS_MAX_PATH];
    char child_rel[MESH_RELEASE_PATH_MAX];
    if (strcmp(ffd.cFileName, ".") == 0 || strcmp(ffd.cFileName, "..") == 0) continue;
    if (ffd.cFileName[0] == '.') continue; /* skip hidden/state dirs */
    if (ffd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
    n = snprintf(child_full, sizeof(child_full), "%s/%s", base_dir, ffd.cFileName);
    if (n < 0 || (size_t)n >= sizeof(child_full)) continue;
    if (rel_prefix && rel_prefix[0]) {
      n = snprintf(child_rel, sizeof(child_rel), "%s/%s", rel_prefix, ffd.cFileName);
    } else {
      n = snprintf(child_rel, sizeof(child_rel), "%s", ffd.cFileName);
    }
    if (n < 0 || (size_t)n >= sizeof(child_rel)) continue;
    if (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
      int sub = scan_directory(cat, child_full, child_rel, chunk_bytes);
      if (sub != MESH_SHARE_OK) {
        FindClose(h);
        return sub;
      }
    } else {
      int rc = index_one_file(cat, child_rel, child_full, chunk_bytes);
      if (rc != MESH_SHARE_OK) {
        FindClose(h);
        return rc;
      }
    }
  } while (FindNextFileA(h, &ffd));
  FindClose(h);
  return MESH_SHARE_OK;
#else
  DIR *dp = opendir(base_dir);
  struct dirent *de;
  if (!dp) return MESH_SHARE_IO;
  while ((de = readdir(dp)) != NULL) {
    char child_full[SALTS_FS_MAX_PATH];
    char child_rel[MESH_RELEASE_PATH_MAX];
    struct stat st;
    int n;
    if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
    if (de->d_name[0] == '.') continue;
    n = snprintf(child_full, sizeof(child_full), "%s/%s", base_dir, de->d_name);
    if (n < 0 || (size_t)n >= sizeof(child_full)) continue;
    if (lstat(child_full, &st) != 0) continue;
    if (S_ISLNK(st.st_mode)) continue;
    if (rel_prefix && rel_prefix[0]) {
      n = snprintf(child_rel, sizeof(child_rel), "%s/%s", rel_prefix, de->d_name);
    } else {
      n = snprintf(child_rel, sizeof(child_rel), "%s", de->d_name);
    }
    if (n < 0 || (size_t)n >= sizeof(child_rel)) continue;
    if (S_ISDIR(st.st_mode)) {
      int sub = scan_directory(cat, child_full, child_rel, chunk_bytes);
      if (sub != MESH_SHARE_OK) {
        closedir(dp);
        return sub;
      }
    } else if (S_ISREG(st.st_mode)) {
      int rc = index_one_file(cat, child_rel, child_full, chunk_bytes);
      if (rc != MESH_SHARE_OK) {
        closedir(dp);
        return rc;
      }
    }
  }
  closedir(dp);
  return MESH_SHARE_OK;
#endif
}

static int file_entry_compare(const void *a, const void *b) {
  const share_file_entry_t *fa = (const share_file_entry_t *)a;
  const share_file_entry_t *fb = (const share_file_entry_t *)b;
  return strcmp(fa->rel_path, fb->rel_path);
}

static int catalog_build(share_catalog_t *out, const char *root_path,
                         const char *release_name, uint64_t version,
                         size_t chunk_bytes) {
  struct stat st;
  uint8_t digest[32];
  uint8_t *rel_buf = NULL;
  size_t rel_len = 0u;
  int rc;

  memset(out, 0, sizeof(*out));
  if (stat(root_path, &st) != 0) return MESH_SHARE_IO;

  if (S_ISDIR(st.st_mode)) {
    rc = scan_directory(out, root_path, "", chunk_bytes);
  } else if (S_ISREG(st.st_mode)) {
    const char *base = strrchr(root_path, '/');
    const char *bs = strrchr(root_path, '\\');
    if (bs && (!base || bs > base)) base = bs;
    base = base ? base + 1 : root_path;
    rc = index_one_file(out, base, root_path, chunk_bytes);
  } else {
    rc = MESH_SHARE_INVALID_ARG;
  }
  if (rc != MESH_SHARE_OK) {
    catalog_destroy(out);
    return rc;
  }

  /* Sort files by canonical path and remap chunk file_index pointers cleanly:
   * rebuild chunk indices after sorting files if file_count > 1. */
  if (out->file_count > 1u) {
    /* Store original rel_path on each chunk via a small remap table. */
    size_t order[MESH_RELEASE_MAX_ENTRIES];
    share_file_entry_t sorted[MESH_RELEASE_MAX_ENTRIES];
    for (size_t i = 0u; i < out->file_count; i++) sorted[i] = out->files[i];
    qsort(sorted, out->file_count, sizeof(sorted[0]), file_entry_compare);
    for (size_t old_i = 0u; old_i < out->file_count; old_i++) {
      for (size_t new_i = 0u; new_i < out->file_count; new_i++) {
        if (strcmp(out->files[old_i].rel_path, sorted[new_i].rel_path) == 0) {
          order[old_i] = new_i;
          break;
        }
      }
    }
    memcpy(out->files, sorted, out->file_count * sizeof(sorted[0]));
    for (size_t i = 0u; i < out->chunk_count; i++) {
      out->chunks[i].file_index = order[out->chunks[i].file_index];
    }
  }
  if (out->chunk_count > 1u) {
    qsort(out->chunks, out->chunk_count, sizeof(out->chunks[0]), chunk_loc_compare);
  }

  if (mesh_release_init_v1(&out->release, release_name, version) != MESH_RELEASE_OK) {
    catalog_destroy(out);
    return MESH_SHARE_INVALID_ARG;
  }
  for (size_t i = 0u; i < out->file_count; i++) {
    mesh_release_entry_v1_t entry;
    memset(&entry, 0, sizeof(entry));
    snprintf(entry.path, sizeof(entry.path), "%s", out->files[i].rel_path);
    snprintf(entry.object_key, sizeof(entry.object_key), "/v1/share/manifests/%zu", i);
    entry.size = out->files[i].size;
    memcpy(entry.object_cid, out->files[i].object_cid.digest, sizeof(entry.object_cid));
    if (mesh_release_add_v1(&out->release, &entry) != MESH_RELEASE_OK) {
      catalog_destroy(out);
      return MESH_SHARE_INTEGRITY;
    }
  }

  rel_buf = (uint8_t *)malloc(MESH_SHARE_RELEASE_BYTES_MAX);
  if (!rel_buf) {
    catalog_destroy(out);
    return MESH_SHARE_RESOURCE;
  }
  if (mesh_release_encode_v1(&out->release, rel_buf, MESH_SHARE_RELEASE_BYTES_MAX,
                             &rel_len) != MESH_RELEASE_OK ||
      mesh_release_digest_v1(&out->release, digest) != MESH_RELEASE_OK) {
    free(rel_buf);
    catalog_destroy(out);
    return MESH_SHARE_INTEGRITY;
  }
  out->release_bytes = rel_buf;
  out->release_size = rel_len;
  bytes_to_hex(digest, sizeof(digest), out->release_digest_hex);
  return MESH_SHARE_OK;
}

/* ---- HTTP Server (CHttp::App) ------------------------------------------- */

static const char *req_header(const chttp_server_request_view *request,
                              const char *name) {
  for (size_t i = 0u; request && i < request->header_count; i++) {
    const char *a = request->headers[i].name;
    const char *b = name;
    if (!a) continue;
    while (*a && *b && tolower((unsigned char)*a) == tolower((unsigned char)*b)) {
      a++;
      b++;
    }
    if (*a == '\0' && *b == '\0') return request->headers[i].value;
  }
  return NULL;
}

static const char *req_param(const chttp_server_request_view *request,
                             const char *name) {
  for (size_t i = 0u; request && i < request->param_count; i++) {
    if (request->params[i].name && strcmp(request->params[i].name, name) == 0)
      return request->params[i].value;
  }
  return NULL;
}

static int check_auth(mesh_share_server_t *srv,
                      const chttp_invocation *invocation,
                      const chttp_server_request_view *request,
                      int *out_status) {
  const char *presented;
  size_t len;
  unsigned char diff = 0u;

  if (srv->token_len == 0u) return 0;
  presented = req_header(request, MESH_SHARE_TOKEN_HEADER);
  if (!presented) {
    const char *body = "{\"ok\":false,\"error\":\"auth.unauthorized\"}";
    *out_status = chttp_invocation_respond(invocation, 401u, "application/json",
                                           body, strlen(body));
    return -1;
  }
  len = strlen(presented);
  diff = (unsigned char)(len != srv->token_len);
  for (size_t i = 0u; i < srv->token_len; i++) {
    unsigned char p = i < len ? (unsigned char)presented[i] : 0u;
    diff |= (unsigned char)(p ^ (unsigned char)srv->token[i]);
  }
  if (diff != 0u) {
    const char *body = "{\"ok\":false,\"error\":\"auth.unauthorized\"}";
    *out_status = chttp_invocation_respond(invocation, 401u, "application/json",
                                           body, strlen(body));
    return -1;
  }
  return 0;
}

CHTTP_ACTION(share_handle_status);
int share_handle_status(void *self, const chttp_invocation *invocation) {
  mesh_share_server_t *srv = (mesh_share_server_t *)self;
  const chttp_server_request_view *request = chttp_invocation_request(invocation);
  char body[512];
  int auth_rc = 0;

  if (!srv || !request) {
    const char *err = "{\"ok\":false,\"error\":\"share.unavailable\"}";
    return chttp_invocation_respond(invocation, 500u, "application/json", err,
                                    strlen(err));
  }
  if (check_auth(srv, invocation, request, &auth_rc) != 0) return auth_rc;
  sync_mutex_lock(&srv->lock);
  snprintf(body, sizeof(body),
           "{\"ok\":true,\"name\":\"%s\",\"version\":%llu,\"digest\":\"%s\","
           "\"files\":%zu,\"chunks\":%zu,\"total_bytes\":%llu,\"chunks_served\":%llu}",
           srv->catalog.release.name,
           (unsigned long long)srv->catalog.release.version,
           srv->catalog.release_digest_hex, srv->catalog.file_count,
           srv->catalog.chunk_count,
           (unsigned long long)srv->catalog.total_bytes,
           (unsigned long long)srv->chunks_served);
  sync_mutex_unlock(&srv->lock);
  return chttp_invocation_respond(invocation, 200u, "application/json", body,
                                  strlen(body));
}

CHTTP_ACTION(share_handle_release);
int share_handle_release(void *self, const chttp_invocation *invocation) {
  mesh_share_server_t *srv = (mesh_share_server_t *)self;
  const chttp_server_request_view *request = chttp_invocation_request(invocation);
  int auth_rc = 0;
  uint8_t *copy = NULL;
  size_t len = 0u;
  char digest_hex[65];
  int rc;

  if (!srv || !request) {
    const char *err = "{\"ok\":false,\"error\":\"share.unavailable\"}";
    return chttp_invocation_respond(invocation, 500u, "application/json", err,
                                    strlen(err));
  }
  if (check_auth(srv, invocation, request, &auth_rc) != 0) return auth_rc;
  sync_mutex_lock(&srv->lock);
  len = srv->catalog.release_size;
  snprintf(digest_hex, sizeof(digest_hex), "%s", srv->catalog.release_digest_hex);
  if (len > 0u) {
    copy = (uint8_t *)malloc(len);
    if (copy) memcpy(copy, srv->catalog.release_bytes, len);
  }
  sync_mutex_unlock(&srv->lock);
  if (!copy) {
    const char *err = "{\"ok\":false,\"error\":\"share.unavailable\"}";
    return chttp_invocation_respond(invocation, 500u, "application/json", err,
                                    strlen(err));
  }
  (void)chttp_invocation_set_header(invocation, MESH_SHARE_DIGEST_HEADER,
                                    digest_hex);
  rc = chttp_invocation_respond(invocation, 200u, "application/octet-stream",
                                copy, len);
  free(copy);
  return rc;
}

CHTTP_ACTION(share_handle_manifest);
int share_handle_manifest(void *self, const chttp_invocation *invocation) {
  mesh_share_server_t *srv = (mesh_share_server_t *)self;
  const chttp_server_request_view *request = chttp_invocation_request(invocation);
  const char *idx_str;
  char *end = NULL;
  unsigned long idx;
  int auth_rc = 0;
  uint8_t *copy = NULL;
  size_t len = 0u;
  int rc;

  if (!srv || !request) {
    const char *err = "{\"ok\":false,\"error\":\"share.unavailable\"}";
    return chttp_invocation_respond(invocation, 500u, "application/json", err,
                                    strlen(err));
  }
  if (check_auth(srv, invocation, request, &auth_rc) != 0) return auth_rc;
  idx_str = req_param(request, "idx");
  if (!idx_str || !idx_str[0]) {
    const char *err = "{\"ok\":false,\"error\":\"share.invalid_index\"}";
    return chttp_invocation_respond(invocation, 400u, "application/json", err,
                                    strlen(err));
  }
  idx = strtoul(idx_str, &end, 10);
  if (!end || *end != '\0') {
    const char *err = "{\"ok\":false,\"error\":\"share.invalid_index\"}";
    return chttp_invocation_respond(invocation, 400u, "application/json", err,
                                    strlen(err));
  }
  sync_mutex_lock(&srv->lock);
  if (idx < srv->catalog.file_count) {
    len = srv->catalog.files[idx].manifest_size;
    copy = (uint8_t *)malloc(len);
    if (copy) memcpy(copy, srv->catalog.files[idx].manifest_bytes, len);
  }
  sync_mutex_unlock(&srv->lock);
  if (!copy) {
    const char *err = "{\"ok\":false,\"error\":\"share.not_found\"}";
    return chttp_invocation_respond(invocation, 404u, "application/json", err,
                                    strlen(err));
  }
  rc = chttp_invocation_respond(invocation, 200u, "application/octet-stream",
                                copy, len);
  free(copy);
  return rc;
}

CHTTP_ACTION(share_handle_chunk);
int share_handle_chunk(void *self, const chttp_invocation *invocation) {
  mesh_share_server_t *srv = (mesh_share_server_t *)self;
  const chttp_server_request_view *request = chttp_invocation_request(invocation);
  const char *cid_hex;
  int auth_rc = 0;
  char full_path[SALTS_FS_MAX_PATH];
  uint64_t offset = 0u;
  size_t size = 0u;
  uint8_t expected[M3_CHUNK_CID_DIGEST_SIZE];
  int found = 0;
  uint8_t *buf = NULL;
  FILE *fp = NULL;
  m3_chunk_cid_v1_t actual;
  int rc;

  if (!srv || !request) {
    const char *err = "{\"ok\":false,\"error\":\"share.unavailable\"}";
    return chttp_invocation_respond(invocation, 500u, "application/json", err,
                                    strlen(err));
  }
  if (check_auth(srv, invocation, request, &auth_rc) != 0) return auth_rc;
  cid_hex = req_param(request, "cid");
  if (!cid_hex || strlen(cid_hex) != 64u) {
    const char *err = "{\"ok\":false,\"error\":\"share.invalid_cid\"}";
    return chttp_invocation_respond(invocation, 400u, "application/json", err,
                                    strlen(err));
  }
  sync_mutex_lock(&srv->lock);
  {
    const share_chunk_loc_t *loc = catalog_find_chunk(&srv->catalog, cid_hex);
    if (loc && loc->file_index < srv->catalog.file_count) {
      snprintf(full_path, sizeof(full_path), "%s",
               srv->catalog.files[loc->file_index].full_path);
      offset = loc->offset;
      size = loc->size;
      memcpy(expected, loc->digest, sizeof(expected));
      found = 1;
    }
  }
  sync_mutex_unlock(&srv->lock);
  if (!found) {
    const char *err = "{\"ok\":false,\"error\":\"share.chunk_not_found\"}";
    return chttp_invocation_respond(invocation, 404u, "application/json", err,
                                    strlen(err));
  }
  buf = (uint8_t *)malloc(size ? size : 1u);
  if (!buf) {
    const char *err = "{\"ok\":false,\"error\":\"share.oom\"}";
    return chttp_invocation_respond(invocation, 500u, "application/json", err,
                                    strlen(err));
  }
  fp = fopen(full_path, "rb");
  if (!fp ||
#ifdef _WIN32
      _fseeki64(fp, (long long)offset, SEEK_SET) != 0 ||
#else
      fseeko(fp, (off_t)offset, SEEK_SET) != 0 ||
#endif
      fread(buf, 1u, size, fp) != size) {
    if (fp) fclose(fp);
    free(buf);
    const char *err = "{\"ok\":false,\"error\":\"share.io_error\"}";
    return chttp_invocation_respond(invocation, 500u, "application/json", err,
                                    strlen(err));
  }
  fclose(fp);
  if (m3_chunk_cid_calculate_v1(buf, size, &actual) != M3_CHUNK_STORE_OK ||
      memcmp(actual.digest, expected, sizeof(expected)) != 0) {
    free(buf);
    const char *err = "{\"ok\":false,\"error\":\"share.chunk_changed\"}";
    return chttp_invocation_respond(invocation, 409u, "application/json", err,
                                    strlen(err));
  }
  sync_mutex_lock(&srv->lock);
  srv->chunks_served++;
  sync_mutex_unlock(&srv->lock);
  rc = chttp_invocation_respond(invocation, 200u, "application/octet-stream",
                                buf, size);
  free(buf);
  return rc;
}

static const chttp_action MESH_SHARE_ACTIONS[] = {
    CHTTP_GET("/v1/share/status", share_handle_status),
    CHTTP_GET("/v1/share/release", share_handle_release),
    CHTTP_GET("/v1/share/manifests/:idx", share_handle_manifest),
    CHTTP_GET("/v1/share/chunks/:cid", share_handle_chunk),
};

static int share_start_app(mesh_share_server_t *srv, uint16_t port) {
  chttp_application_config app_cfg;
  size_t min_resp = srv->chunk_bytes + 16384u;
  if (min_resp < MESH_SHARE_RELEASE_BYTES_MAX + 4096u) {
    min_resp = MESH_SHARE_RELEASE_BYTES_MAX + 4096u;
  }

  memset(&srv->provider, 0, sizeof(srv->provider));
  srv->provider.struct_size = sizeof(srv->provider);
  srv->provider.abi_version = SALTS_CONFIGURATOR_PROVIDER_BINDING_ABI_VERSION;
  srv->provider.component = cmeta_component_meta(mesh_share_server_component);
  srv->provider.provider_context = srv;
  srv->provider.create = mesh_share_server_bean_create;

  memset(&srv->deployment, 0, sizeof(srv->deployment));
  srv->deployment.provider = &srv->provider;

  memset(&srv->controller, 0, sizeof(srv->controller));
  srv->controller.component_id = "mesh_share_server_component";
  srv->controller.receiver = mesh_share_server_data_desc();
  srv->controller.actions = MESH_SHARE_ACTIONS;
  srv->controller.action_count =
      sizeof(MESH_SHARE_ACTIONS) / sizeof(MESH_SHARE_ACTIONS[0]);

  app_cfg = chttp_application_config_default();
  app_cfg.http.host = srv->listen_host;
  app_cfg.http.port = port;
  app_cfg.http.backlog = 32;
  if (app_cfg.http.network.connection_capacity < 32u) {
    app_cfg.http.network.connection_capacity = 32u;
  }
  if (app_cfg.http.route_capacity < 16u) app_cfg.http.route_capacity = 16u;
  app_cfg.http.max_request_body_bytes = 4096u;
  if (app_cfg.http.max_response_body_bytes < min_resp) {
    app_cfg.http.max_response_body_bytes = min_resp;
  }
  if (app_cfg.http.network.max_send_bytes < min_resp + 8192u) {
    app_cfg.http.network.max_send_bytes = min_resp + 8192u;
  }
  if (app_cfg.workers.reply_bytes < min_resp) {
    app_cfg.workers.reply_bytes = min_resp;
  }
  if (app_cfg.workers.retained_bytes < min_resp * 4u) {
    app_cfg.workers.retained_bytes = min_resp * 4u;
  }
  app_cfg.components = &srv->deployment;
  app_cfg.component_count = 1u;
  app_cfg.controllers = &srv->controller;
  app_cfg.controller_count = 1u;
  if (chttp_application_init(&srv->app, &app_cfg) != SALTS_OK) return -1;
  if (chttp_application_start(&srv->app) != SALTS_OK ||
      chttp_application_port(&srv->app, &srv->port) != SALTS_OK) {
    (void)chttp_application_close(&srv->app, 2000u);
    return -1;
  }
  srv->app_started = 1;
  return 0;
}

int mesh_share_server_create(const mesh_share_server_config_v1_t *config,
                             mesh_share_server_t **out_server) {
  mesh_share_server_t *srv;
  size_t chunk_bytes;
  uint64_t version;
  int rc;

  if (!out_server) return MESH_SHARE_INVALID_ARG;
  *out_server = NULL;
  if (!config || !config->root_path || !config->root_path[0] ||
      !config->listen_host || !config->listen_host[0] ||
      strlen(config->root_path) >= SALTS_FS_MAX_PATH ||
      (config->token && strlen(config->token) > MESH_SHARE_TOKEN_MAX)) {
    return MESH_SHARE_INVALID_ARG;
  }
  chunk_bytes = config->chunk_bytes ? config->chunk_bytes : MESH_SHARE_DEFAULT_CHUNK_BYTES;
  if (chunk_bytes < 1024u || chunk_bytes > MESH_SHARE_MAX_CHUNK_BYTES) {
    return MESH_SHARE_INVALID_ARG;
  }
  version = config->version ? config->version : 1u;

  srv = (mesh_share_server_t *)calloc(1u, sizeof(*srv));
  if (!srv) return MESH_SHARE_RESOURCE;
  sync_mutex_init(&srv->lock);
  snprintf(srv->root_path, sizeof(srv->root_path), "%s", config->root_path);
  snprintf(srv->release_name, sizeof(srv->release_name), "%s",
           (config->release_name && config->release_name[0]) ? config->release_name
                                                             : "share");
  srv->chunk_bytes = chunk_bytes;
  if (config->token && config->token[0]) {
    snprintf(srv->token, sizeof(srv->token), "%s", config->token);
    srv->token_len = strlen(srv->token);
  }
  if (resolve_host_ipv4(config->listen_host, srv->listen_host,
                        sizeof(srv->listen_host)) != 0) {
    mesh_share_server_destroy(srv);
    return MESH_SHARE_INVALID_ARG;
  }

  rc = catalog_build(&srv->catalog, srv->root_path, srv->release_name, version,
                     srv->chunk_bytes);
  if (rc != MESH_SHARE_OK) {
    mesh_share_server_destroy(srv);
    return rc;
  }
  if (share_start_app(srv, config->listen_port) != 0) {
    mesh_share_server_destroy(srv);
    return MESH_SHARE_UNAVAILABLE;
  }

  if (config->dns_api && config->dns_api[0] && config->dns_token &&
      config->dns_token[0] && config->dns_name && config->dns_name[0] &&
      config->dns_ip && config->dns_ip[0]) {
    snprintf(srv->dns_api, sizeof(srv->dns_api), "%s", config->dns_api);
    snprintf(srv->dns_token, sizeof(srv->dns_token), "%s", config->dns_token);
    snprintf(srv->dns_name, sizeof(srv->dns_name), "%s", config->dns_name);
    snprintf(srv->dns_ip, sizeof(srv->dns_ip), "%s", config->dns_ip);
    srv->keep_dns = config->keep_dns;
    if (mesh_dns_client_set_record(srv->dns_api, srv->dns_token, srv->dns_name,
                                   srv->dns_ip, MESH_SHARE_DEFAULT_TIMEOUT_MS) !=
        MESH_DNS_SERVICE_OK) {
      mesh_share_server_destroy(srv);
      return MESH_SHARE_UNAVAILABLE;
    }
    srv->dns_registered = 1;
  }

  srv->initialized = 1u;
  *out_server = srv;
  return MESH_SHARE_OK;
}

void mesh_share_server_destroy(mesh_share_server_t *srv) {
  if (!srv) return;
  if (srv->dns_registered && !srv->keep_dns) {
    (void)mesh_dns_client_delete_record(srv->dns_api, srv->dns_token,
                                        srv->dns_name, 3000u);
    srv->dns_registered = 0;
  }
  if (srv->app_started) {
    (void)chttp_application_close(&srv->app, 5000u);
    srv->app_started = 0;
  }
  sync_mutex_lock(&srv->lock);
  catalog_destroy(&srv->catalog);
  sync_mutex_unlock(&srv->lock);
  sync_mutex_destroy(&srv->lock);
  memset(srv->token, 0, sizeof(srv->token));
  memset(srv->dns_token, 0, sizeof(srv->dns_token));
  free(srv);
}

int mesh_share_server_port(const mesh_share_server_t *srv, uint16_t *out_port) {
  if (!srv || !out_port || !srv->app_started) return MESH_SHARE_UNAVAILABLE;
  *out_port = srv->port;
  return MESH_SHARE_OK;
}

int mesh_share_server_rescan(mesh_share_server_t *srv, int *out_changed) {
  share_catalog_t next;
  uint64_t next_version;
  int rc;

  if (out_changed) *out_changed = 0;
  if (!srv) return MESH_SHARE_INVALID_ARG;
  sync_mutex_lock(&srv->lock);
  next_version = srv->catalog.release.version;
  sync_mutex_unlock(&srv->lock);

  /* Build using current version first to compare content digest cleanly. */
  rc = catalog_build(&next, srv->root_path, srv->release_name, next_version,
                     srv->chunk_bytes);
  if (rc != MESH_SHARE_OK) return rc;

  sync_mutex_lock(&srv->lock);
  if (strcmp(next.release_digest_hex, srv->catalog.release_digest_hex) == 0) {
    sync_mutex_unlock(&srv->lock);
    catalog_destroy(&next);
    return MESH_SHARE_OK;
  }
  next_version = srv->catalog.release.version + 1u;
  sync_mutex_unlock(&srv->lock);
  catalog_destroy(&next);

  rc = catalog_build(&next, srv->root_path, srv->release_name, next_version,
                     srv->chunk_bytes);
  if (rc != MESH_SHARE_OK) return rc;

  sync_mutex_lock(&srv->lock);
  catalog_destroy(&srv->catalog);
  srv->catalog = next;
  sync_mutex_unlock(&srv->lock);
  if (out_changed) *out_changed = 1;
  return MESH_SHARE_OK;
}

int mesh_share_server_snapshot_release(mesh_share_server_t *srv,
                                       mesh_release_v1_t *out_release) {
  if (!srv || !out_release) return MESH_SHARE_INVALID_ARG;
  sync_mutex_lock(&srv->lock);
  *out_release = srv->catalog.release;
  sync_mutex_unlock(&srv->lock);
  return MESH_SHARE_OK;
}

/* ---- HTTP Client + Multi-Source Sync Engine ----------------------------- */

static int share_client_init(chttp_client *client, uint32_t timeout_ms) {
  chttp_client_config cfg;
  memset(client, 0, sizeof(*client));
  memset(&cfg, 0, sizeof(cfg));
  cfg.network.backend = share_io_backend();
  cfg.network.connection_capacity = MESH_SHARE_MAX_PEERS;
  cfg.network.command_capacity = 32u;
  cfg.network.request_capacity = 32u;
  cfg.network.completion_batch_capacity = 32u;
  cfg.network.event_capacity = 64u;
  cfg.network.receive_buffer_bytes = 64u * 1024u;
  cfg.network.max_send_bytes = 16u * 1024u;
  cfg.network.connect_timeout_ms = timeout_ms;
  cfg.network.read_timeout_ms = timeout_ms;
  cfg.network.write_timeout_ms = timeout_ms;
  cfg.request_capacity = 4u;
  cfg.max_start_line_bytes = 2048u;
  cfg.max_header_count = 32u;
  cfg.max_header_bytes = 8192u;
  cfg.max_request_body_bytes = 4096u;
  cfg.max_response_body_bytes = MESH_SHARE_MAX_CHUNK_BYTES + 65536u;
  cfg.max_informational_responses = 2u;
  return chttp_client_init(client, &cfg) == SALTS_OK ? 0 : -1;
}

static int share_http_get(chttp_client *client, const char *peer,
                          const char *target, const char *token,
                          uint32_t timeout_ms, chttp_response *out_resp) {
  char host[128] = {0};
  int port = 0;
  char uri[192];
  chttp_header headers[1];
  chttp_options opts;
  chttp_error err;

  if (!mesh_node_parse_bootstrap_endpoint(peer, host, sizeof(host), &port)) {
    return -1;
  }
  snprintf(uri, sizeof(uri), "tcp://%s:%d", host, port);
  memset(&opts, 0, sizeof(opts));
  memset(out_resp, 0, sizeof(*out_resp));
  memset(&err, 0, sizeof(err));
  opts.connection_uri = uri;
  opts.authority = peer;
  opts.target = target;
  if (token && token[0]) {
    headers[0].name = MESH_SHARE_TOKEN_HEADER;
    headers[0].value = token;
    opts.headers = headers;
    opts.header_count = 1u;
  }
  opts.timeout_ms = timeout_ms;
  opts.protocol = CHTTP_HTTP_1_1;
  return chttp_get(client, &opts, out_resp, &err) == SALTS_OK ? 0 : -1;
}

int mesh_share_fetch_release(const char *const *peers, size_t peer_count,
                             const char *token, uint32_t timeout_ms,
                             mesh_release_v1_t *out_release,
                             size_t *out_peer_index) {
  chttp_client client;
  uint32_t tmo = timeout_ms ? timeout_ms : MESH_SHARE_DEFAULT_TIMEOUT_MS;
  int last_auth_fail = 0;

  if (!peers || peer_count == 0u || peer_count > MESH_SHARE_MAX_PEERS ||
      !out_release) {
    return MESH_SHARE_INVALID_ARG;
  }
  if (share_client_init(&client, tmo) != 0) return MESH_SHARE_UNAVAILABLE;

  for (size_t i = 0u; i < peer_count; i++) {
    chttp_response resp;
    if (share_http_get(&client, peers[i], "/v1/share/release", token, tmo, &resp) == 0) {
      if (resp.status_code == 200u && resp.body &&
          mesh_release_decode_v1((const uint8_t *)resp.body, resp.body_size,
                                 out_release) == MESH_RELEASE_OK) {
        chttp_response_destroy(&resp);
        (void)chttp_client_destroy(&client, 1000u);
        if (out_peer_index) *out_peer_index = i;
        return MESH_SHARE_OK;
      }
      if (resp.status_code == 401u || resp.status_code == 403u) last_auth_fail = 1;
      chttp_response_destroy(&resp);
    }
  }
  (void)chttp_client_destroy(&client, 1000u);
  return last_auth_fail ? MESH_SHARE_AUTH : MESH_SHARE_UNAVAILABLE;
}

typedef struct {
  uint8_t *data;
  size_t len;
  size_t chunk_index;
  int ok;
  size_t peer_used;
  size_t failovers;
} share_prefetch_slot_t;

typedef struct {
  const char *const *peers;
  size_t peer_count;
  const char *token;
  uint32_t timeout_ms;
  const m3_object_manifest_v2_t *manifest;
  share_prefetch_slot_t *slot;
  size_t start_peer;
} share_prefetch_worker_arg_t;

static int fetch_chunk_single(chttp_client *client, const char *const *peers,
                              size_t peer_count, const char *token,
                              uint32_t timeout_ms,
                              const m3_object_manifest_v2_t *manifest,
                              size_t chunk_index, size_t start_peer,
                              uint8_t *out, size_t cap, size_t *out_len,
                              size_t *out_peer_idx, size_t *out_failovers) {
  const m3_chunk_cid_v1_t *cid;
  char cid_hex[65];
  char target[96];

  if (!client || !peers || peer_count == 0u || !manifest || !out || !out_len ||
      chunk_index >= manifest->chunk_count) {
    return -1;
  }
  cid = &manifest->chunks[chunk_index];
  if (cid->size > cap) return -1;
  bytes_to_hex(cid->digest, sizeof(cid->digest), cid_hex);
  snprintf(target, sizeof(target), "/v1/share/chunks/%s", cid_hex);

  for (size_t attempt = 0u; attempt < peer_count; attempt++) {
    size_t idx = (start_peer + attempt) % peer_count;
    chttp_response resp;
    if (attempt > 0u && out_failovers) (*out_failovers)++;
    if (share_http_get(client, peers[idx], target, token, timeout_ms, &resp) == 0) {
      if (resp.status_code == 200u && resp.body_size == (size_t)cid->size) {
        m3_chunk_cid_v1_t actual;
        if (resp.body_size > 0u) memcpy(out, resp.body, resp.body_size);
        chttp_response_destroy(&resp);
        if (m3_chunk_cid_calculate_v1(out, (size_t)cid->size, &actual) ==
                M3_CHUNK_STORE_OK &&
            memcmp(actual.digest, cid->digest, sizeof(cid->digest)) == 0) {
          *out_len = (size_t)cid->size;
          if (out_peer_idx) *out_peer_idx = idx;
          return 0;
        }
        continue;
      }
      chttp_response_destroy(&resp);
    }
  }
  return -1;
}

static void share_prefetch_worker_main(void *arg) {
  share_prefetch_worker_arg_t *w = (share_prefetch_worker_arg_t *)arg;
  chttp_client client;
  size_t csz;

  w->slot->ok = 0;
  w->slot->len = 0u;
  w->slot->failovers = 0u;
  if (w->slot->chunk_index >= w->manifest->chunk_count) return;
  csz = (size_t)w->manifest->chunks[w->slot->chunk_index].size;
  w->slot->data = (uint8_t *)malloc(csz ? csz : 1u);
  if (!w->slot->data) return;
  if (share_client_init(&client, w->timeout_ms) != 0) {
    free(w->slot->data);
    w->slot->data = NULL;
    return;
  }
  if (fetch_chunk_single(&client, w->peers, w->peer_count, w->token,
                         w->timeout_ms, w->manifest, w->slot->chunk_index,
                         w->start_peer, w->slot->data, csz ? csz : 1u,
                         &w->slot->len, &w->slot->peer_used,
                         &w->slot->failovers) == 0) {
    w->slot->ok = 1;
  } else {
    free(w->slot->data);
    w->slot->data = NULL;
    w->slot->len = 0u;
  }
  (void)chttp_client_destroy(&client, 1000u);
}

typedef struct {
  chttp_client *client;
  const char *const *peers;
  size_t peer_count;
  const char *token;
  uint32_t timeout_ms;
  uint32_t concurrency;
  const m3_object_manifest_v2_t *manifest;
  size_t rr_cursor;
  mesh_share_sync_stats_v1_t *stats;
  size_t fetched_this_file;
  /* Bounded parallel prefetch window */
  share_prefetch_slot_t prefetch[MESH_SHARE_MAX_CONCURRENCY];
  size_t prefetch_count;
} multisource_fetch_ctx_t;

static void prefetch_clear(multisource_fetch_ctx_t *ctx) {
  for (size_t i = 0u; i < ctx->prefetch_count; i++) {
    free(ctx->prefetch[i].data);
    ctx->prefetch[i].data = NULL;
  }
  memset(ctx->prefetch, 0, sizeof(ctx->prefetch));
  ctx->prefetch_count = 0u;
}

static void prefetch_fill_window(multisource_fetch_ctx_t *ctx,
                                 size_t start_chunk) {
  size_t batch = ctx->concurrency;
  sync_thread_t threads[MESH_SHARE_MAX_CONCURRENCY];
  share_prefetch_worker_arg_t args[MESH_SHARE_MAX_CONCURRENCY];
  int started[MESH_SHARE_MAX_CONCURRENCY];

  prefetch_clear(ctx);
  if (batch > MESH_SHARE_MAX_CONCURRENCY) batch = MESH_SHARE_MAX_CONCURRENCY;
  if (start_chunk >= ctx->manifest->chunk_count) return;
  if (start_chunk + batch > ctx->manifest->chunk_count) {
    batch = ctx->manifest->chunk_count - start_chunk;
  }
  ctx->prefetch_count = batch;
  memset(started, 0, sizeof(started));

  for (size_t i = 0u; i < batch; i++) {
    ctx->prefetch[i].chunk_index = start_chunk + i;
    args[i].peers = ctx->peers;
    args[i].peer_count = ctx->peer_count;
    args[i].token = ctx->token;
    args[i].timeout_ms = ctx->timeout_ms;
    args[i].manifest = ctx->manifest;
    args[i].slot = &ctx->prefetch[i];
    args[i].start_peer = (ctx->rr_cursor++) % ctx->peer_count;
    if (sync_thread_create(&threads[i], share_prefetch_worker_main,
                           &args[i]) == 0) {
      started[i] = 1;
    } else {
      share_prefetch_worker_main(&args[i]);
    }
  }
  for (size_t i = 0u; i < batch; i++) {
    if (started[i]) {
      (void)sync_thread_join(&threads[i]);
      sync_thread_destroy(&threads[i]);
    }
  }
}

static int multisource_fetch_chunk(void *context, size_t chunk_index,
                                   uint8_t *out, size_t cap, size_t *out_len) {
  multisource_fetch_ctx_t *ctx = (multisource_fetch_ctx_t *)context;
  size_t peer_used = 0u;
  size_t failovers = 0u;

  if (!ctx || !out || !out_len || chunk_index >= ctx->manifest->chunk_count) {
    return -1;
  }

  /* Parallel prefetch path when concurrency > 1 */
  if (ctx->concurrency > 1u) {
    int found = -1;
    for (size_t i = 0u; i < ctx->prefetch_count; i++) {
      if (ctx->prefetch[i].chunk_index == chunk_index) {
        found = (int)i;
        break;
      }
    }
    if (found < 0) {
      prefetch_fill_window(ctx, chunk_index);
      for (size_t i = 0u; i < ctx->prefetch_count; i++) {
        if (ctx->prefetch[i].chunk_index == chunk_index) {
          found = (int)i;
          break;
        }
      }
    }
    if (found >= 0 && ctx->prefetch[found].ok &&
        ctx->prefetch[found].len <= cap) {
      share_prefetch_slot_t *s = &ctx->prefetch[found];
      if (s->len > 0u) memcpy(out, s->data, s->len);
      *out_len = s->len;
      free(s->data);
      s->data = NULL;
      s->ok = 0;
      ctx->fetched_this_file++;
      if (ctx->stats) {
        ctx->stats->chunks_fetched++;
        ctx->stats->bytes_fetched += s->len;
        ctx->stats->peer_failovers += s->failovers;
        if (s->peer_used < MESH_SHARE_MAX_PEERS) {
          ctx->stats->peer_hits[s->peer_used]++;
        }
      }
      return 0;
    }
  }

  /* Sequential / fallback single-chunk fetch */
  if (fetch_chunk_single(ctx->client, ctx->peers, ctx->peer_count, ctx->token,
                         ctx->timeout_ms, ctx->manifest, chunk_index,
                         (ctx->rr_cursor++) % ctx->peer_count, out, cap,
                         out_len, &peer_used, &failovers) == 0) {
    ctx->fetched_this_file++;
    if (ctx->stats) {
      ctx->stats->chunks_fetched++;
      ctx->stats->bytes_fetched += *out_len;
      ctx->stats->peer_failovers += failovers;
      if (peer_used < MESH_SHARE_MAX_PEERS) ctx->stats->peer_hits[peer_used]++;
    }
    return 0;
  }
  return -1;
}

static int ensure_parent_dirs(const char *file_path) {
  char buf[SALTS_FS_MAX_PATH];
  char *slash;
  if (strlen(file_path) >= sizeof(buf)) return -1;
  snprintf(buf, sizeof(buf), "%s", file_path);
  slash = strrchr(buf, '/');
  if (!slash) return 0;
  *slash = '\0';
  return make_dirs_recursive(buf);
}

static int sync_one_release_entry(chttp_client *client,
                                  const char *const *peers, size_t peer_count,
                                  const char *token, uint32_t timeout_ms,
                                  uint32_t concurrency,
                                  mesh_sync_conflict_policy_v1_t conflict_policy,
                                  const char *output_dir, const char *state_dir,
                                  const mesh_release_entry_v1_t *entry,
                                  size_t rr_seed,
                                  mesh_share_sync_stats_v1_t *stats) {
  uint8_t *manifest_bytes = NULL;
  size_t manifest_size = 0u;
  m3_object_manifest_owned_v2_t decoded;
  mesh_sync_config_v1_t scfg;
  mesh_sync_engine_v1_t engine;
  multisource_fetch_ctx_t fctx;
  uint8_t path_hash[32];
  char path_hash_hex[65];
  mesh_sync_result_t sres;
  int rc = MESH_SHARE_OK;

  if (!is_safe_rel_path(entry->path)) return MESH_SHARE_INTEGRITY;

  /* Fetch canonical object manifest with failover across peers. */
  for (size_t p = 0u; p < peer_count; p++) {
    chttp_response resp;
    size_t idx = (rr_seed + p) % peer_count;
    if (share_http_get(client, peers[idx], entry->object_key, token, timeout_ms,
                       &resp) == 0) {
      if (resp.status_code == 200u && resp.body && resp.body_size > 0u) {
        manifest_bytes = (uint8_t *)malloc(resp.body_size);
        if (manifest_bytes) {
          memcpy(manifest_bytes, resp.body, resp.body_size);
          manifest_size = resp.body_size;
        }
        chttp_response_destroy(&resp);
        break;
      }
      chttp_response_destroy(&resp);
    }
    if (stats) stats->peer_failovers++;
  }
  if (!manifest_bytes) return MESH_SHARE_UNAVAILABLE;

  memset(&decoded, 0, sizeof(decoded));
  if (m3_object_manifest_decode_v2(manifest_bytes, manifest_size,
                                   MESH_SHARE_MAX_OBJECT_BYTES,
                                   MESH_SHARE_MAX_CHUNKS, 64u,
                                   &decoded) != M3_OBJECT_MANIFEST_OK ||
      decoded.manifest.object_cid.size != entry->size ||
      memcmp(decoded.manifest.object_cid.digest, entry->object_cid,
             sizeof(entry->object_cid)) != 0) {
    m3_object_manifest_owned_destroy_v2(&decoded);
    free(manifest_bytes);
    return MESH_SHARE_INTEGRITY;
  }

  if (salts_crypto_sha256((const uint8_t *)entry->path, strlen(entry->path),
                          path_hash) != SALTS_CRYPTO_OK) {
    m3_object_manifest_owned_destroy_v2(&decoded);
    free(manifest_bytes);
    return MESH_SHARE_INTEGRITY;
  }
  bytes_to_hex(path_hash, sizeof(path_hash), path_hash_hex);

  memset(&scfg, 0, sizeof(scfg));
  memset(&engine, 0, sizeof(engine));
  memset(&fctx, 0, sizeof(fctx));
  fctx.client = client;
  fctx.peers = peers;
  fctx.peer_count = peer_count;
  fctx.token = token;
  fctx.timeout_ms = timeout_ms;
  fctx.concurrency = concurrency > MESH_SHARE_MAX_CONCURRENCY
                         ? MESH_SHARE_MAX_CONCURRENCY
                         : concurrency;
  fctx.manifest = &decoded.manifest;
  fctx.rr_cursor = rr_seed;
  fctx.stats = stats;

  scfg.io.fetch_chunk = multisource_fetch_chunk;
  scfg.io.context = &fctx;
  scfg.conflict_policy = conflict_policy ? conflict_policy
                                         : MESH_SYNC_CONFLICT_LAST_WRITER_WINS;
  snprintf(scfg.state_path, sizeof(scfg.state_path), "%s/%s.state", state_dir,
           path_hash_hex);
  snprintf(scfg.output_path, sizeof(scfg.output_path), "%s/%s", output_dir,
           entry->path);
  scfg.max_object_bytes = MESH_SHARE_MAX_OBJECT_BYTES;
  scfg.max_chunks = MESH_SHARE_MAX_CHUNKS;
  scfg.max_chunk_bytes = MESH_SHARE_MAX_CHUNK_BYTES;

  if (ensure_parent_dirs(scfg.output_path) != 0) {
    m3_object_manifest_owned_destroy_v2(&decoded);
    free(manifest_bytes);
    return MESH_SHARE_IO;
  }

  sres = mesh_sync_engine_init_v1(&engine, &scfg, manifest_bytes, manifest_size);
  if (sres != MESH_SYNC_OK) {
    m3_object_manifest_owned_destroy_v2(&decoded);
    free(manifest_bytes);
    return MESH_SHARE_IO;
  }
  do {
    sres = mesh_sync_engine_pump_v1(&engine);
  } while (sres == MESH_SYNC_OK || sres == MESH_SYNC_AGAIN);

  prefetch_clear(&fctx);
  if (sres != MESH_SYNC_END || !mesh_sync_engine_complete(&engine)) {
    rc = (sres == MESH_SYNC_INTEGRITY) ? MESH_SHARE_INTEGRITY
                                       : MESH_SHARE_UNAVAILABLE;
  } else if (stats) {
    stats->chunks_total += decoded.manifest.chunk_count;
    if (decoded.manifest.chunk_count > fctx.fetched_this_file) {
      stats->chunks_reused +=
          (decoded.manifest.chunk_count - fctx.fetched_this_file);
    }
    if (mesh_sync_engine_conflict(&engine)) stats->conflicts++;
    stats->files_synced++;
  }

  mesh_sync_engine_destroy_v1(&engine);
  m3_object_manifest_owned_destroy_v2(&decoded);
  free(manifest_bytes);
  return rc;
}

int mesh_share_sync(const mesh_share_sync_config_v1_t *config,
                    mesh_share_sync_stats_v1_t *out_stats) {
  mesh_release_v1_t release;
  mesh_share_sync_stats_v1_t stats;
  char state_dir[SALTS_FS_MAX_PATH];
  chttp_client client;
  uint32_t tmo;
  uint8_t digest[32];
  uint64_t started_ms = monotonic_ms();
  int rc;

  memset(&stats, 0, sizeof(stats));
  if (out_stats) memset(out_stats, 0, sizeof(*out_stats));
  if (!config || !config->peers || config->peer_count == 0u ||
      config->peer_count > MESH_SHARE_MAX_PEERS || !config->output_dir ||
      !config->output_dir[0]) {
    return MESH_SHARE_INVALID_ARG;
  }
  tmo = config->http_timeout_ms ? config->http_timeout_ms : MESH_SHARE_DEFAULT_TIMEOUT_MS;
  if (config->state_dir && config->state_dir[0]) {
    if (strlen(config->state_dir) >= sizeof(state_dir)) return MESH_SHARE_INVALID_ARG;
    snprintf(state_dir, sizeof(state_dir), "%s", config->state_dir);
  } else {
    int n = snprintf(state_dir, sizeof(state_dir), "%s/.mesh-share-state",
                     config->output_dir);
    if (n < 0 || (size_t)n >= sizeof(state_dir)) return MESH_SHARE_INVALID_ARG;
  }
  if (make_dirs_recursive(config->output_dir) != 0 ||
      make_dirs_recursive(state_dir) != 0) {
    return MESH_SHARE_IO;
  }

  rc = mesh_share_fetch_release(config->peers, config->peer_count, config->token,
                                tmo, &release, NULL);
  if (rc != MESH_SHARE_OK) return rc;
  (void)mesh_release_digest_v1(&release, digest);
  stats.version = release.version;
  snprintf(stats.release_name, sizeof(stats.release_name), "%s", release.name);
  bytes_to_hex(digest, sizeof(digest), stats.release_digest_hex);
  stats.files_total = release.count;

  if (share_client_init(&client, tmo) != 0) return MESH_SHARE_UNAVAILABLE;

  for (size_t i = 0u; i < release.count; i++) {
    rc = sync_one_release_entry(&client, config->peers, config->peer_count,
                                config->token, tmo, config->concurrency,
                                config->conflict_policy, config->output_dir,
                                state_dir, &release.entries[i], i, &stats);
    if (rc != MESH_SHARE_OK) goto fail;
  }

  (void)chttp_client_destroy(&client, 1000u);
  stats.elapsed_ms = monotonic_ms() - started_ms;
  if (out_stats) *out_stats = stats;
  return MESH_SHARE_OK;

fail:
  (void)chttp_client_destroy(&client, 1000u);
  stats.elapsed_ms = monotonic_ms() - started_ms;
  if (out_stats) *out_stats = stats;
  return rc;
}

/* ---- Bidirectional 3-way real-time directory sync ----------------------- */

typedef struct {
  char path[MESH_RELEASE_PATH_MAX];
  char digest_hex[65];
} bidir_entry_t;

typedef struct {
  bidir_entry_t items[MESH_RELEASE_MAX_ENTRIES];
  size_t count;
} bidir_table_t;

static const char *bidir_find(const bidir_table_t *tbl, const char *path) {
  for (size_t i = 0u; i < tbl->count; i++) {
    if (strcmp(tbl->items[i].path, path) == 0) return tbl->items[i].digest_hex;
  }
  return NULL;
}

static void bidir_set(bidir_table_t *tbl, const char *path,
                      const char *digest_hex) {
  for (size_t i = 0u; i < tbl->count; i++) {
    if (strcmp(tbl->items[i].path, path) == 0) {
      snprintf(tbl->items[i].digest_hex, sizeof(tbl->items[i].digest_hex),
               "%s", digest_hex);
      return;
    }
  }
  if (tbl->count < MESH_RELEASE_MAX_ENTRIES) {
    snprintf(tbl->items[tbl->count].path, sizeof(tbl->items[tbl->count].path),
             "%s", path);
    snprintf(tbl->items[tbl->count].digest_hex,
             sizeof(tbl->items[tbl->count].digest_hex), "%s", digest_hex);
    tbl->count++;
  }
}

static void bidir_remove(bidir_table_t *tbl, const char *path) {
  for (size_t i = 0u; i < tbl->count; i++) {
    if (strcmp(tbl->items[i].path, path) == 0) {
      if (i + 1u < tbl->count) {
        memmove(&tbl->items[i], &tbl->items[i + 1u],
                (tbl->count - 1u - i) * sizeof(tbl->items[0]));
      }
      tbl->count--;
      return;
    }
  }
}

static void bidir_load_baseline(const char *path, bidir_table_t *out) {
  FILE *fp = fopen(path, "rb");
  char line[MESH_RELEASE_PATH_MAX + 96];
  memset(out, 0, sizeof(*out));
  if (!fp) return;
  while (fgets(line, (int)sizeof(line), fp)) {
    char *tab = strchr(line, '\t');
    char *nl;
    if (!tab) continue;
    *tab = '\0';
    tab++;
    nl = strpbrk(tab, "\r\n");
    if (nl) *nl = '\0';
    if (line[0] && strlen(tab) == 64u) bidir_set(out, line, tab);
  }
  fclose(fp);
}

static void bidir_save_baseline(const char *path, const bidir_table_t *tbl) {
  char tmp[SALTS_FS_MAX_PATH];
  FILE *fp;
  if (snprintf(tmp, sizeof(tmp), "%s.tmp", path) >= (int)sizeof(tmp)) return;
  fp = fopen(tmp, "wb");
  if (!fp) return;
  for (size_t i = 0u; i < tbl->count; i++) {
    fprintf(fp, "%s\t%s\n", tbl->items[i].path, tbl->items[i].digest_hex);
  }
  fclose(fp);
  (void)remove(path);
  (void)rename(tmp, path);
}

static int copy_file_backup(const char *src_path, const char *dst_path) {
  FILE *in = fopen(src_path, "rb");
  FILE *out = NULL;
  uint8_t buf[16384];
  size_t n;
  if (!in) return -1;
  out = fopen(dst_path, "wb");
  if (!out) {
    fclose(in);
    return -1;
  }
  while ((n = fread(buf, 1u, sizeof(buf), in)) > 0u) {
    if (fwrite(buf, 1u, n, out) != n) {
      fclose(in);
      fclose(out);
      (void)remove(dst_path);
      return -1;
    }
  }
  fclose(in);
  fclose(out);
  return 0;
}

int mesh_share_bidir_step(const mesh_share_bidir_config_v1_t *config,
                          mesh_share_bidir_stats_v1_t *out_stats) {
  char state_dir[SALTS_FS_MAX_PATH];
  char baseline_path[SALTS_FS_MAX_PATH];
  bidir_table_t baseline;
  bidir_table_t local_tbl;
  mesh_release_v1_t local_rel;
  mesh_share_bidir_stats_v1_t stats;
  uint32_t tmo;
  chttp_client client;
  int disk_mutated = 0;

  memset(&stats, 0, sizeof(stats));
  if (out_stats) memset(out_stats, 0, sizeof(*out_stats));
  if (!config || !config->root_dir || !config->root_dir[0] || !config->peers ||
      config->peer_count == 0u || config->peer_count > MESH_SHARE_MAX_PEERS) {
    return MESH_SHARE_INVALID_ARG;
  }
  tmo = config->http_timeout_ms ? config->http_timeout_ms
                                : MESH_SHARE_DEFAULT_TIMEOUT_MS;
  if (config->state_dir && config->state_dir[0]) {
    snprintf(state_dir, sizeof(state_dir), "%s", config->state_dir);
  } else {
    snprintf(state_dir, sizeof(state_dir), "%s/.mesh-share-state",
             config->root_dir);
  }
  if (make_dirs_recursive(config->root_dir) != 0 ||
      make_dirs_recursive(state_dir) != 0) {
    return MESH_SHARE_IO;
  }
  snprintf(baseline_path, sizeof(baseline_path), "%s/bidir-baseline.txt",
           state_dir);
  bidir_load_baseline(baseline_path, &baseline);

  /* 1. Snapshot local files (rescan local server if attached). */
  memset(&local_rel, 0, sizeof(local_rel));
  memset(&local_tbl, 0, sizeof(local_tbl));
  if (config->local_server) {
    int changed = 0;
    if (mesh_share_server_rescan(config->local_server, &changed) ==
        MESH_SHARE_OK) {
      stats.local_changed = changed;
    }
    (void)mesh_share_server_snapshot_release(config->local_server, &local_rel);
  } else {
    share_catalog_t tmp_cat;
    memset(&tmp_cat, 0, sizeof(tmp_cat));
    if (catalog_build(&tmp_cat, config->root_dir, "local", 1u,
                      MESH_SHARE_DEFAULT_CHUNK_BYTES) == MESH_SHARE_OK) {
      local_rel = tmp_cat.release;
    }
    catalog_destroy(&tmp_cat);
  }
  for (size_t i = 0u; i < local_rel.count; i++) {
    char hex[65];
    bytes_to_hex(local_rel.entries[i].object_cid,
                 sizeof(local_rel.entries[i].object_cid), hex);
    bidir_set(&local_tbl, local_rel.entries[i].path, hex);
  }

  if (share_client_init(&client, tmo) != 0) return MESH_SHARE_UNAVAILABLE;

  /* 2. Reconcile against each reachable peer. */
  for (size_t p = 0u; p < config->peer_count; p++) {
    const char *single_peer[1];
    mesh_release_v1_t peer_rel;
    bidir_table_t peer_seen;

    single_peer[0] = config->peers[p];
    memset(&peer_rel, 0, sizeof(peer_rel));
    if (mesh_share_fetch_release(single_peer, 1u, config->token, tmo, &peer_rel,
                                 NULL) != MESH_SHARE_OK) {
      continue;
    }
    stats.peers_polled++;
    memset(&peer_seen, 0, sizeof(peer_seen));

    for (size_t i = 0u; i < peer_rel.count; i++) {
      const mesh_release_entry_v1_t *re = &peer_rel.entries[i];
      char remote_hex[65];
      const char *local_hex;
      const char *base_hex;
      int should_pull = 0;

      if (!is_safe_rel_path(re->path)) continue;
      bytes_to_hex(re->object_cid, sizeof(re->object_cid), remote_hex);
      bidir_set(&peer_seen, re->path, remote_hex);

      local_hex = bidir_find(&local_tbl, re->path);
      base_hex = bidir_find(&baseline, re->path);

      if (local_hex && strcmp(local_hex, remote_hex) == 0) {
        bidir_set(&baseline, re->path, remote_hex);
        continue;
      }
      if (!local_hex) {
        if (base_hex && strcmp(base_hex, remote_hex) == 0 &&
            config->propagate_deletes) {
          /* Deleted locally since last sync; let peer remove it. */
          continue;
        }
        should_pull = 1;
      } else if (base_hex && strcmp(local_hex, base_hex) == 0) {
        /* Local unchanged, remote updated -> fast-forward pull! */
        should_pull = 1;
      } else if (base_hex && strcmp(remote_hex, base_hex) == 0) {
        /* Remote unchanged, local updated -> keep local for peer to pull! */
        should_pull = 0;
      } else {
        /* Concurrent conflicting modifications on both nodes! */
        stats.conflicts++;
        if (config->conflict_policy == MESH_SYNC_CONFLICT_KEEP_BOTH) {
          char src_full[SALTS_FS_MAX_PATH];
          char bak_full[SALTS_FS_MAX_PATH];
          snprintf(src_full, sizeof(src_full), "%s/%s", config->root_dir,
                   re->path);
          snprintf(bak_full, sizeof(bak_full), "%s/%s.conflict-%llu",
                   config->root_dir, re->path,
                   (unsigned long long)monotonic_ms());
          (void)copy_file_backup(src_full, bak_full);
          should_pull = 1;
        } else {
          /* Deterministic convergence without clock skew: higher digest wins. */
          should_pull = (strcmp(remote_hex, local_hex) > 0) ? 1 : 0;
        }
      }

      if (should_pull) {
        mesh_share_sync_stats_v1_t fstats;
        memset(&fstats, 0, sizeof(fstats));
        /* Use all peers for chunk fetching (multi-source swarm acceleration) with
         * current peer prioritized first! */
        if (sync_one_release_entry(&client, single_peer, 1u, config->token, tmo,
                                   config->concurrency,
                                   MESH_SYNC_CONFLICT_LAST_WRITER_WINS,
                                   config->root_dir, state_dir, re, 0u,
                                   &fstats) == MESH_SHARE_OK) {
          stats.files_pulled++;
          stats.chunks_fetched += fstats.chunks_fetched;
          stats.chunks_reused += fstats.chunks_reused;
          stats.bytes_fetched += fstats.bytes_fetched;
          if (p < MESH_SHARE_MAX_PEERS) {
            stats.peer_hits[p] += fstats.chunks_fetched;
          }
          bidir_set(&local_tbl, re->path, remote_hex);
          bidir_set(&baseline, re->path, remote_hex);
          disk_mutated = 1;
        }
      }
    }

    /* Optional delete propagation for files unchanged locally and removed on peer. */
    if (config->propagate_deletes) {
      size_t idx = 0u;
      while (idx < baseline.count) {
        const char *bpath = baseline.items[idx].path;
        const char *bhex = baseline.items[idx].digest_hex;
        const char *lhex = bidir_find(&local_tbl, bpath);
        const char *phex = bidir_find(&peer_seen, bpath);
        if (!phex && lhex && strcmp(lhex, bhex) == 0) {
          char full[SALTS_FS_MAX_PATH];
          snprintf(full, sizeof(full), "%s/%s", config->root_dir, bpath);
          if (remove(full) == 0) {
            stats.files_deleted++;
            bidir_remove(&local_tbl, bpath);
            bidir_remove(&baseline, bpath);
            disk_mutated = 1;
            continue;
          }
        }
        idx++;
      }
    }
  }

  (void)chttp_client_destroy(&client, 1000u);

  if (disk_mutated && config->local_server) {
    int changed = 0;
    if (mesh_share_server_rescan(config->local_server, &changed) ==
            MESH_SHARE_OK &&
        changed) {
      stats.local_changed = 1;
    }
  }
  bidir_save_baseline(baseline_path, &baseline);
  if (out_stats) *out_stats = stats;
  return MESH_SHARE_OK;
}
