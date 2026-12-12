#include "mesh_product_inventory.h"

#include <core/clock.h>
#include <crypto/sha256.h>
#include <threads/threads.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
  char *key;
  char *value;
} inventory_tag_v1_t;

typedef struct {
  uint8_t node_id[MESH_CONTROL_NODE_ID_SIZE];
  char node_id_hex[MESH_CONTROL_NODE_ID_SIZE * 2u + 1u];
  char *node_name;
  char *region;
  char *role;
  char *platform;
  char *arch;
  size_t tag_offset;
  size_t tag_count;
  size_t capability_offset;
  size_t capability_count;
  uint64_t identity_policy_generation;
} inventory_node_v1_t;

typedef struct {
  char *output;
  size_t capacity;
  size_t used;
  uint8_t failed;
} inventory_writer_v1_t;

typedef struct {
  const struct mesh_product_inventory_impl_v1 *inventory;
  const inventory_node_v1_t *node;
} inventory_eval_v1_t;

struct mesh_product_inventory_impl_v1 {
  inventory_node_v1_t *nodes;
  inventory_tag_v1_t *tags;
  char **capabilities;
  char *strings;
  uint8_t *online;
  sync_mutex_t mutex;
  char mesh[MESH_PRODUCT_INVENTORY_ID_CAPACITY_V1];
  size_t node_count;
  size_t tag_count;
  size_t capability_count;
  size_t string_bytes;
  size_t string_used;
  size_t max_plan_targets;
  uint64_t inventory_generation;
  uint64_t session_generation;
  uint8_t mutex_initialized;
};

static int bytes_nonzero(const uint8_t *bytes, size_t size) {
  size_t index;
  uint8_t combined = 0u;
  if (!bytes)
    return 0;
  for (index = 0u; index < size; ++index)
    combined |= bytes[index];
  return combined != 0u;
}

static int checked_add(size_t *value, size_t add) {
  if (!value || *value > SIZE_MAX - add)
    return 0;
  *value += add;
  return 1;
}

static int identifier_valid(const char *value, size_t capacity) {
  size_t index;
  size_t size;
  if (!value)
    return 0;
  size = strlen(value);
  if (size == 0u || size >= capacity)
    return 0;
  for (index = 0u; index < size; ++index) {
    unsigned char ch = (unsigned char)value[index];
    if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
          ch == '-' || ch == '_' || ch == '.'))
      return 0;
  }
  return 1;
}

static int tag_key_valid(const char *value) {
  size_t index;
  size_t size;
  if (!value)
    return 0;
  size = strlen(value);
  if (size == 0u || size > SALTS_SELECTOR_MAX_STRING_BYTES_V1)
    return 0;
  if (!((value[0] >= 'a' && value[0] <= 'z') || (value[0] >= 'A' && value[0] <= 'Z') ||
        value[0] == '_'))
    return 0;
  for (index = 1u; index < size; ++index) {
    unsigned char ch = (unsigned char)value[index];
    if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
          ch == '-' || ch == '_'))
      return 0;
  }
  return 1;
}

static int field_value_valid(const char *value, int required) {
  size_t index;
  size_t size;
  if (!value)
    return !required;
  size = strlen(value);
  if (size == 0u)
    return !required;
  if (size > SALTS_SELECTOR_MAX_STRING_BYTES_V1)
    return 0;
  for (index = 0u; index < size; ++index) {
    unsigned char ch = (unsigned char)value[index];
    if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
          ch == '-' || ch == '_' || ch == '.' || ch == ':' || ch == '/' || ch == '@'))
      return 0;
  }
  return 1;
}

static void encode_hex(const uint8_t *input, size_t input_size, char *output) {
  static const char digits[] = "0123456789abcdef";
  size_t index;
  for (index = 0u; index < input_size; ++index) {
    output[index * 2u] = digits[input[index] >> 4u];
    output[index * 2u + 1u] = digits[input[index] & 0x0fu];
  }
  output[input_size * 2u] = '\0';
}

static int node_compare(const void *left, const void *right) {
  const inventory_node_v1_t *lhs = (const inventory_node_v1_t *)left;
  const inventory_node_v1_t *rhs = (const inventory_node_v1_t *)right;
  return memcmp(lhs->node_id, rhs->node_id, sizeof(lhs->node_id));
}

static int tag_compare(const void *left, const void *right) {
  const inventory_tag_v1_t *lhs = (const inventory_tag_v1_t *)left;
  const inventory_tag_v1_t *rhs = (const inventory_tag_v1_t *)right;
  return strcmp(lhs->key, rhs->key);
}

static int capability_compare(const void *left, const void *right) {
  const char *const *lhs = (const char *const *)left;
  const char *const *rhs = (const char *const *)right;
  return strcmp(*lhs, *rhs);
}

static char *copy_string(struct mesh_product_inventory_impl_v1 *impl, const char *value) {
  size_t size;
  char *result;
  if (!value || value[0] == '\0')
    return NULL;
  size = strlen(value) + 1u;
  if (size > impl->string_bytes || impl->string_used > impl->string_bytes - size)
    return NULL;
  result = impl->strings + impl->string_used;
  memcpy(result, value, size);
  impl->string_used += size;
  return result;
}

static int count_config(const mesh_product_inventory_config_v1_t *config, size_t *out_tags,
                        size_t *out_capabilities, size_t *out_string_bytes) {
  size_t node_index;
  size_t tags = 0u;
  size_t capabilities = 0u;
  size_t string_bytes = 0u;
  if (!config || !out_tags || !out_capabilities || !out_string_bytes)
    return 0;
  for (node_index = 0u; node_index < config->node_count; ++node_index) {
    const mesh_product_inventory_node_config_v1_t *node = &config->nodes[node_index];
    const char *fields[] = {node->node_name, node->region, node->role, node->platform, node->arch};
    size_t field_index;
    size_t item_index;
    if (!bytes_nonzero(node->node_id, sizeof(node->node_id)) ||
        !field_value_valid(node->node_name, 1) || !field_value_valid(node->region, 0) ||
        !field_value_valid(node->role, 0) || !field_value_valid(node->platform, 1) ||
        !field_value_valid(node->arch, 1) || node->identity_policy_generation == 0u ||
        (node->tag_count > 0u && !node->tags) ||
        (node->capability_count > 0u && !node->capabilities) ||
        !checked_add(&tags, node->tag_count) || !checked_add(&capabilities, node->capability_count))
      return 0;
    for (field_index = 0u; field_index < sizeof(fields) / sizeof(fields[0]); ++field_index) {
      if (fields[field_index] && fields[field_index][0] != '\0' &&
          !checked_add(&string_bytes, strlen(fields[field_index]) + 1u))
        return 0;
    }
    for (item_index = 0u; item_index < node->tag_count; ++item_index) {
      if (!tag_key_valid(node->tags[item_index].key) ||
          !field_value_valid(node->tags[item_index].value, 1) ||
          !checked_add(&string_bytes, strlen(node->tags[item_index].key) + 1u) ||
          !checked_add(&string_bytes, strlen(node->tags[item_index].value) + 1u))
        return 0;
    }
    for (item_index = 0u; item_index < node->capability_count; ++item_index) {
      if (!field_value_valid(node->capabilities[item_index], 1) ||
          !checked_add(&string_bytes, strlen(node->capabilities[item_index]) + 1u))
        return 0;
    }
  }
  *out_tags = tags;
  *out_capabilities = capabilities;
  *out_string_bytes = string_bytes;
  return 1;
}

static int config_valid(const mesh_product_inventory_config_v1_t *config, size_t *out_tags,
                        size_t *out_capabilities, size_t *out_string_bytes) {
  size_t tags = 0u;
  size_t capabilities = 0u;
  size_t strings = 0u;
  if (!config || !identifier_valid(config->mesh, MESH_PRODUCT_INVENTORY_ID_CAPACITY_V1) ||
      config->inventory_generation == 0u || !config->nodes || config->node_count == 0u ||
      config->node_count > config->node_capacity ||
      config->node_capacity > MESH_PRODUCT_INVENTORY_MAX_NODES_V1 ||
      config->tag_capacity > MESH_PRODUCT_INVENTORY_MAX_TAGS_V1 ||
      config->capability_capacity > MESH_PRODUCT_INVENTORY_MAX_CAPABILITIES_V1 ||
      config->string_byte_capacity == 0u ||
      config->string_byte_capacity > MESH_PRODUCT_INVENTORY_MAX_STRING_BYTES_V1 ||
      config->max_plan_targets == 0u || config->max_plan_targets > config->node_capacity ||
      !count_config(config, &tags, &capabilities, &strings) || tags > config->tag_capacity ||
      capabilities > config->capability_capacity || strings > config->string_byte_capacity)
    return 0;
  *out_tags = tags;
  *out_capabilities = capabilities;
  *out_string_bytes = strings;
  return 1;
}

static const inventory_node_v1_t *find_node(const struct mesh_product_inventory_impl_v1 *impl,
                                            const uint8_t node_id[MESH_CONTROL_NODE_ID_SIZE],
                                            size_t *out_index) {
  size_t low = 0u;
  size_t high = impl->node_count;
  while (low < high) {
    size_t middle = low + (high - low) / 2u;
    int comparison = memcmp(impl->nodes[middle].node_id, node_id, MESH_CONTROL_NODE_ID_SIZE);
    if (comparison < 0)
      low = middle + 1u;
    else
      high = middle;
  }
  if (low >= impl->node_count ||
      memcmp(impl->nodes[low].node_id, node_id, MESH_CONTROL_NODE_ID_SIZE) != 0)
    return NULL;
  if (out_index)
    *out_index = low;
  return &impl->nodes[low];
}

static const inventory_node_v1_t *find_node_hex(const struct mesh_product_inventory_impl_v1 *impl,
                                                const char *node_id, size_t *out_index) {
  size_t low = 0u;
  size_t high = impl->node_count;
  if (!node_id || strlen(node_id) != MESH_CONTROL_NODE_ID_SIZE * 2u)
    return NULL;
  while (low < high) {
    size_t middle = low + (high - low) / 2u;
    int comparison = strcmp(impl->nodes[middle].node_id_hex, node_id);
    if (comparison < 0)
      low = middle + 1u;
    else
      high = middle;
  }
  if (low >= impl->node_count || strcmp(impl->nodes[low].node_id_hex, node_id) != 0)
    return NULL;
  if (out_index)
    *out_index = low;
  return &impl->nodes[low];
}

static void writer_printf(inventory_writer_v1_t *writer, const char *format, ...) {
  va_list arguments;
  va_list copy;
  int required;
  if (!writer || writer->failed)
    return;
  va_start(arguments, format);
  va_copy(copy, arguments);
  required = vsnprintf(NULL, 0, format, copy);
  va_end(copy);
  if (required < 0 || writer->used > SIZE_MAX - (size_t)required) {
    writer->failed = 1u;
    va_end(arguments);
    return;
  }
  if (writer->output) {
    if (writer->used >= writer->capacity) {
      writer->failed = 1u;
      va_end(arguments);
      return;
    }
    size_t available = writer->capacity - writer->used;
    int written = vsnprintf(writer->output + writer->used, available, format, arguments);
    if (written != required || (size_t)written >= available) {
      writer->failed = 1u;
      va_end(arguments);
      return;
    }
  }
  writer->used += (size_t)required;
  va_end(arguments);
}

static void render_node(inventory_writer_v1_t *writer,
                        const struct mesh_product_inventory_impl_v1 *impl,
                        const inventory_node_v1_t *node, uint8_t online) {
  size_t index;
  writer_printf(writer, "{\"arch\":\"%s\",\"capabilities\":[", node->arch);
  for (index = 0u; index < node->capability_count; ++index) {
    const char *capability = impl->capabilities[node->capability_offset + index];
    writer_printf(writer, "%s\"%s\"", index ? "," : "", capability);
  }
  writer_printf(writer,
                "],\"identity_policy_generation\":%llu,\"node_id\":\"%s\","
                "\"node_name\":\"%s\",\"online\":%s,\"platform\":\"%s\","
                "\"region\":",
                (unsigned long long)node->identity_policy_generation, node->node_id_hex,
                node->node_name, online ? "true" : "false", node->platform);
  if (node->region)
    writer_printf(writer, "\"%s\"", node->region);
  else
    writer_printf(writer, "null");
  writer_printf(writer, ",\"role\":");
  if (node->role)
    writer_printf(writer, "\"%s\"", node->role);
  else
    writer_printf(writer, "null");
  writer_printf(writer, ",\"tags\":{");
  for (index = 0u; index < node->tag_count; ++index) {
    const inventory_tag_v1_t *tag = &impl->tags[node->tag_offset + index];
    writer_printf(writer, "%s\"%s\":\"%s\"", index ? "," : "", tag->key, tag->value);
  }
  writer_printf(writer, "}}");
}

static uint8_t *snapshot_online(struct mesh_product_inventory_impl_v1 *impl,
                                uint64_t *out_generation) {
  uint8_t *snapshot = (uint8_t *)malloc(impl->node_count);
  if (!snapshot)
    return NULL;
  sync_mutex_lock(&impl->mutex);
  memcpy(snapshot, impl->online, impl->node_count);
  *out_generation = impl->session_generation;
  sync_mutex_unlock(&impl->mutex);
  return snapshot;
}

static int field_equal(const char *field, size_t field_size, const char *expected) {
  size_t expected_size = strlen(expected);
  return field_size == expected_size && memcmp(field, expected, field_size) == 0;
}

static int compare_cstr_slice(const char *cstr, const char *slice, size_t slice_size) {
  size_t index = 0u;
  while (index < slice_size && cstr[index] != '\0') {
    unsigned char lhs = (unsigned char)cstr[index];
    unsigned char rhs = (unsigned char)slice[index];
    if (lhs != rhs)
      return lhs < rhs ? -1 : 1;
    ++index;
  }
  if (index < slice_size)
    return -1;
  return cstr[index] == '\0' ? 0 : 1;
}

static int resolve_field(void *context, const char *field, size_t field_size,
                         const char **out_value, size_t *out_value_size) {
  inventory_eval_v1_t *evaluation = (inventory_eval_v1_t *)context;
  const inventory_node_v1_t *node = evaluation->node;
  const char *value = NULL;
  if (field_equal(field, field_size, "region"))
    value = node->region;
  else if (field_equal(field, field_size, "role"))
    value = node->role;
  else if (field_equal(field, field_size, "node.id"))
    value = node->node_id_hex;
  else if (field_equal(field, field_size, "node.name"))
    value = node->node_name;
  else if (field_equal(field, field_size, "platform"))
    value = node->platform;
  else if (field_equal(field, field_size, "arch"))
    value = node->arch;
  else if (field_size > 4u && memcmp(field, "tag.", 4u) == 0) {
    const char *key = field + 4u;
    size_t key_size = field_size - 4u;
    size_t low = 0u;
    size_t high = node->tag_count;
    while (low < high) {
      size_t mid = low + (high - low) / 2u;
      const inventory_tag_v1_t *tag = &evaluation->inventory->tags[node->tag_offset + mid];
      int cmp = compare_cstr_slice(tag->key, key, key_size);
      if (cmp == 0) {
        value = tag->value;
        break;
      }
      if (cmp < 0)
        low = mid + 1u;
      else
        high = mid;
    }
  } else {
    return -1;
  }
  if (!value)
    return 0;
  *out_value = value;
  *out_value_size = strlen(value);
  return 1;
}

static int has_capability(void *context, const char *capability, size_t capability_size) {
  inventory_eval_v1_t *evaluation = (inventory_eval_v1_t *)context;
  size_t low = 0u;
  size_t high = evaluation->node->capability_count;
  while (low < high) {
    size_t mid = low + (high - low) / 2u;
    const char *candidate =
        evaluation->inventory->capabilities[evaluation->node->capability_offset + mid];
    int cmp = compare_cstr_slice(candidate, capability, capability_size);
    if (cmp == 0)
      return 1;
    if (cmp < 0)
      low = mid + 1u;
    else
      high = mid;
  }
  return 0;
}

static int digest_update_u32(salts_crypto_sha256_ctx_t *context, uint32_t value) {
  uint8_t encoded[4];
  encoded[0] = (uint8_t)(value >> 24u);
  encoded[1] = (uint8_t)(value >> 16u);
  encoded[2] = (uint8_t)(value >> 8u);
  encoded[3] = (uint8_t)value;
  return salts_crypto_sha256_update(context, encoded, sizeof(encoded)) == SALTS_CRYPTO_OK;
}

static int digest_update_u64(salts_crypto_sha256_ctx_t *context, uint64_t value) {
  uint8_t encoded[8];
  size_t index;
  for (index = 0u; index < sizeof(encoded); ++index)
    encoded[index] = (uint8_t)(value >> ((sizeof(encoded) - 1u - index) * 8u));
  return salts_crypto_sha256_update(context, encoded, sizeof(encoded)) == SALTS_CRYPTO_OK;
}

static int digest_update_text(salts_crypto_sha256_ctx_t *context, const char *value) {
  size_t size = strlen(value);
  return size <= UINT32_MAX && digest_update_u32(context, (uint32_t)size) &&
         salts_crypto_sha256_update(context, value, size) == SALTS_CRYPTO_OK;
}

static int calculate_plan_digests(const struct mesh_product_inventory_impl_v1 *impl,
                                  const mesh_product_placement_plan_v1_t *request,
                                  const size_t *selected, size_t selected_count,
                                  uint8_t target_digest[MESH_CONTROL_DIGEST_SIZE],
                                  uint8_t selection_digest[MESH_CONTROL_DIGEST_SIZE]) {
  static const char domain[] = "TurboP2PPlacementSelectionV1";
  salts_crypto_sha256_ctx_t target_context;
  salts_crypto_sha256_ctx_t selection_context;
  size_t index;
  if (salts_crypto_sha256_init(&target_context) != SALTS_CRYPTO_OK)
    return 0;
  for (index = 0u; index < selected_count; ++index)
    if (salts_crypto_sha256_update(&target_context, impl->nodes[selected[index]].node_id,
                                   MESH_CONTROL_NODE_ID_SIZE) != SALTS_CRYPTO_OK)
      return 0;
  if (salts_crypto_sha256_final(&target_context, target_digest) != SALTS_CRYPTO_OK ||
      salts_crypto_sha256_init(&selection_context) != SALTS_CRYPTO_OK ||
      salts_crypto_sha256_update(&selection_context, domain, sizeof(domain) - 1u) !=
          SALTS_CRYPTO_OK ||
      !digest_update_text(&selection_context, impl->mesh) ||
      !digest_update_text(&selection_context, request->subject) ||
      !digest_update_u32(&selection_context, request->selector_language_version) ||
      !digest_update_u64(&selection_context, impl->inventory_generation) ||
      !digest_update_u32(&selection_context, (uint32_t)selected_count) ||
      salts_crypto_sha256_update(&selection_context, request->selector_digest,
                                 sizeof(request->selector_digest)) != SALTS_CRYPTO_OK ||
      salts_crypto_sha256_update(&selection_context, target_digest, MESH_CONTROL_DIGEST_SIZE) !=
          SALTS_CRYPTO_OK ||
      salts_crypto_sha256_final(&selection_context, selection_digest) != SALTS_CRYPTO_OK)
    return 0;
  return 1;
}

mesh_control_result_t
mesh_product_inventory_init_v1(mesh_product_inventory_v1_t *inventory,
                               const mesh_product_inventory_config_v1_t *config) {
  struct mesh_product_inventory_impl_v1 *impl = NULL;
  size_t tag_count;
  size_t capability_count;
  size_t string_bytes;
  size_t tag_cursor = 0u;
  size_t capability_cursor = 0u;
  size_t node_index;
  if (!inventory || inventory->impl ||
      !config_valid(config, &tag_count, &capability_count, &string_bytes))
    return MESH_CONTROL_INVALID_ARG;
  impl = (struct mesh_product_inventory_impl_v1 *)calloc(1u, sizeof(*impl));
  if (!impl)
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  inventory->impl = impl;
  impl->nodes = (inventory_node_v1_t *)calloc(config->node_count, sizeof(*impl->nodes));
  impl->tags = tag_count ? (inventory_tag_v1_t *)calloc(tag_count, sizeof(*impl->tags)) : NULL;
  impl->capabilities =
      capability_count ? (char **)calloc(capability_count, sizeof(*impl->capabilities)) : NULL;
  impl->strings = (char *)calloc(1u, string_bytes);
  impl->online = (uint8_t *)calloc(config->node_count, 1u);
  if (!impl->nodes || (tag_count && !impl->tags) || (capability_count && !impl->capabilities) ||
      !impl->strings || !impl->online) {
    mesh_product_inventory_destroy_v1(inventory);
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  }
  impl->node_count = config->node_count;
  impl->tag_count = tag_count;
  impl->capability_count = capability_count;
  impl->string_bytes = string_bytes;
  impl->max_plan_targets = config->max_plan_targets;
  impl->inventory_generation = config->inventory_generation;
  impl->session_generation = 1u;
  memcpy(impl->mesh, config->mesh, strlen(config->mesh) + 1u);
  sync_mutex_init(&impl->mutex);
  impl->mutex_initialized = 1u;
  for (node_index = 0u; node_index < config->node_count; ++node_index) {
    const mesh_product_inventory_node_config_v1_t *source = &config->nodes[node_index];
    inventory_node_v1_t *target = &impl->nodes[node_index];
    size_t index;
    memcpy(target->node_id, source->node_id, sizeof(target->node_id));
    encode_hex(target->node_id, sizeof(target->node_id), target->node_id_hex);
    target->node_name = copy_string(impl, source->node_name);
    target->region = copy_string(impl, source->region);
    target->role = copy_string(impl, source->role);
    target->platform = copy_string(impl, source->platform);
    target->arch = copy_string(impl, source->arch);
    target->identity_policy_generation = source->identity_policy_generation;
    target->tag_offset = tag_cursor;
    target->tag_count = source->tag_count;
    for (index = 0u; index < source->tag_count; ++index) {
      impl->tags[tag_cursor].key = copy_string(impl, source->tags[index].key);
      impl->tags[tag_cursor].value = copy_string(impl, source->tags[index].value);
      tag_cursor++;
    }
    if (target->tag_count > 1u)
      qsort(impl->tags + target->tag_offset, target->tag_count, sizeof(*impl->tags), tag_compare);
    for (index = 1u; index < target->tag_count; ++index)
      if (strcmp(impl->tags[target->tag_offset + index - 1u].key,
                 impl->tags[target->tag_offset + index].key) == 0) {
        mesh_product_inventory_destroy_v1(inventory);
        return MESH_CONTROL_CONFLICT;
      }
    target->capability_offset = capability_cursor;
    target->capability_count = source->capability_count;
    for (index = 0u; index < source->capability_count; ++index)
      impl->capabilities[capability_cursor++] = copy_string(impl, source->capabilities[index]);
    if (target->capability_count > 1u)
      qsort(impl->capabilities + target->capability_offset, target->capability_count,
            sizeof(*impl->capabilities), capability_compare);
    for (index = 1u; index < target->capability_count; ++index)
      if (strcmp(impl->capabilities[target->capability_offset + index - 1u],
                 impl->capabilities[target->capability_offset + index]) == 0) {
        mesh_product_inventory_destroy_v1(inventory);
        return MESH_CONTROL_CONFLICT;
      }
  }
  if (impl->string_used != string_bytes || tag_cursor != tag_count ||
      capability_cursor != capability_count) {
    mesh_product_inventory_destroy_v1(inventory);
    return MESH_CONTROL_INVALID_STATE;
  }
  qsort(impl->nodes, impl->node_count, sizeof(*impl->nodes), node_compare);
  for (node_index = 1u; node_index < impl->node_count; ++node_index)
    if (memcmp(impl->nodes[node_index - 1u].node_id, impl->nodes[node_index].node_id,
               MESH_CONTROL_NODE_ID_SIZE) == 0) {
      mesh_product_inventory_destroy_v1(inventory);
      return MESH_CONTROL_CONFLICT;
    }
  return MESH_CONTROL_OK;
}

mesh_control_result_t
mesh_product_inventory_set_online_v1(mesh_product_inventory_v1_t *inventory,
                                     const uint8_t node_id[MESH_CONTROL_NODE_ID_SIZE],
                                     uint8_t online) {
  struct mesh_product_inventory_impl_v1 *impl;
  size_t index;
  if (!inventory || !inventory->impl || !node_id || online > 1u)
    return MESH_CONTROL_INVALID_ARG;
  impl = inventory->impl;
  if (!find_node(impl, node_id, &index))
    return MESH_CONTROL_EMPTY;
  sync_mutex_lock(&impl->mutex);
  if (impl->online[index] != online) {
    if (impl->session_generation == UINT64_MAX) {
      sync_mutex_unlock(&impl->mutex);
      return MESH_CONTROL_INVALID_STATE;
    }
    impl->online[index] = online;
    impl->session_generation++;
  }
  sync_mutex_unlock(&impl->mutex);
  return MESH_CONTROL_OK;
}

mesh_control_result_t mesh_product_inventory_query_v1(void *context,
                                                      mesh_product_query_kind_v1_t query_kind,
                                                      const char *mesh, const char *resource_id,
                                                      uint32_t page_limit, char *output,
                                                      size_t output_capacity, size_t *out_size) {
  mesh_product_inventory_v1_t *inventory = (mesh_product_inventory_v1_t *)context;
  struct mesh_product_inventory_impl_v1 *impl;
  const inventory_node_v1_t *single = NULL;
  uint8_t *online = NULL;
  uint64_t session_generation = 0u;
  size_t single_index = 0u;
  size_t count;
  size_t index;
  inventory_writer_v1_t measure = {0};
  inventory_writer_v1_t writer = {0};
  if (out_size)
    *out_size = 0u;
  if (!inventory || !inventory->impl || !mesh || !output || output_capacity == 0u || !out_size)
    return MESH_CONTROL_INVALID_ARG;
  impl = inventory->impl;
  if (strcmp(mesh, impl->mesh) != 0)
    return MESH_CONTROL_EMPTY;
  if (query_kind == MESH_PRODUCT_QUERY_NODE_GET) {
    single = find_node_hex(impl, resource_id, &single_index);
    if (!single)
      return MESH_CONTROL_EMPTY;
    count = 1u;
  } else if (query_kind == MESH_PRODUCT_QUERY_NODES_LIST) {
    if (page_limit == 0u)
      return MESH_CONTROL_INVALID_ARG;
    count = page_limit < impl->node_count ? page_limit : impl->node_count;
  } else {
    return MESH_CONTROL_UNSUPPORTED;
  }
  online = snapshot_online(impl, &session_generation);
  if (!online)
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  if (single) {
    writer_printf(&measure,
                  "{\"generation\":%llu,\"node\":", (unsigned long long)impl->inventory_generation);
    render_node(&measure, impl, single, online[single_index]);
    writer_printf(&measure, ",\"session_generation\":%llu}",
                  (unsigned long long)session_generation);
  } else {
    writer_printf(&measure, "{\"generation\":%llu,\"items\":[",
                  (unsigned long long)impl->inventory_generation);
    for (index = 0u; index < count; ++index) {
      writer_printf(&measure, "%s", index ? "," : "");
      render_node(&measure, impl, &impl->nodes[index], online[index]);
    }
    if (count < impl->node_count)
      writer_printf(&measure, "],\"next_cursor\":\"%s\",", impl->nodes[count - 1u].node_id_hex);
    else
      writer_printf(&measure, "],\"next_cursor\":null,");
    writer_printf(&measure, "\"session_generation\":%llu}", (unsigned long long)session_generation);
  }
  if (measure.failed) {
    free(online);
    return MESH_CONTROL_INVALID_STATE;
  }
  *out_size = measure.used;
  if (measure.used >= output_capacity) {
    free(online);
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  }
  writer.output = output;
  writer.capacity = output_capacity;
  if (single) {
    writer_printf(&writer,
                  "{\"generation\":%llu,\"node\":", (unsigned long long)impl->inventory_generation);
    render_node(&writer, impl, single, online[single_index]);
    writer_printf(&writer, ",\"session_generation\":%llu}", (unsigned long long)session_generation);
  } else {
    writer_printf(&writer, "{\"generation\":%llu,\"items\":[",
                  (unsigned long long)impl->inventory_generation);
    for (index = 0u; index < count; ++index) {
      writer_printf(&writer, "%s", index ? "," : "");
      render_node(&writer, impl, &impl->nodes[index], online[index]);
    }
    if (count < impl->node_count)
      writer_printf(&writer, "],\"next_cursor\":\"%s\",", impl->nodes[count - 1u].node_id_hex);
    else
      writer_printf(&writer, "],\"next_cursor\":null,");
    writer_printf(&writer, "\"session_generation\":%llu}", (unsigned long long)session_generation);
  }
  free(online);
  if (writer.failed || writer.used != measure.used) {
    memset(output, 0, output_capacity);
    *out_size = 0u;
    return MESH_CONTROL_INVALID_STATE;
  }
  return MESH_CONTROL_OK;
}

mesh_control_result_t
mesh_product_inventory_plan_v1(void *context, const char *mesh,
                               const mesh_product_placement_plan_v1_t *request, char *output,
                               size_t output_capacity, size_t *out_size) {
  mesh_product_inventory_v1_t *inventory = (mesh_product_inventory_v1_t *)context;
  struct mesh_product_inventory_impl_v1 *impl;
  selector_eval_ops_v1_t operations;
  selector_diagnostic_v1_t diagnostic;
  size_t *selected = NULL;
  uint8_t *online = NULL;
  size_t selected_count = 0u;
  size_t index;
  uint64_t session_generation = 0u;
  uint8_t target_digest[MESH_CONTROL_DIGEST_SIZE];
  uint8_t selection_digest[MESH_CONTROL_DIGEST_SIZE];
  char selector_hex[MESH_CONTROL_DIGEST_SIZE * 2u + 1u];
  char target_hex[MESH_CONTROL_DIGEST_SIZE * 2u + 1u];
  char selection_hex[MESH_CONTROL_DIGEST_SIZE * 2u + 1u];
  inventory_writer_v1_t measure = {0};
  inventory_writer_v1_t writer = {0};
  mesh_control_result_t result = MESH_CONTROL_INVALID_STATE;
  if (out_size)
    *out_size = 0u;
  if (!inventory || !inventory->impl || !mesh || !request || !request->subject ||
      !field_value_valid(request->subject, 1) || !request->selector_program ||
      !bytes_nonzero(request->selector_digest, sizeof(request->selector_digest)) ||
      request->selector_language_version != SALTS_SELECTOR_LANGUAGE_VERSION_V1 ||
      request->deadline_ms == 0u || !output || output_capacity == 0u || !out_size)
    return MESH_CONTROL_INVALID_ARG;
  impl = inventory->impl;
  if (strcmp(mesh, impl->mesh) != 0)
    return MESH_CONTROL_EMPTY;
  if (monotonic_ms() >= request->deadline_ms)
    return MESH_CONTROL_TIMEOUT;
  selected = (size_t *)calloc(impl->max_plan_targets, sizeof(*selected));
  if (!selected)
    return MESH_CONTROL_RESOURCE_EXHAUSTED;
  memset(&operations, 0, sizeof(operations));
  operations.size = SALTS_SELECTOR_EVAL_OPS_V1_SIZE;
  operations.resolve_field = resolve_field;
  operations.has_capability = has_capability;
  memset(&diagnostic, 0, sizeof(diagnostic));
  diagnostic.size = SALTS_SELECTOR_DIAGNOSTIC_V1_SIZE;
  for (index = 0u; index < impl->node_count; ++index) {
    inventory_eval_v1_t evaluation;
    int match = 0;
    int selector_result;
    if (monotonic_ms() >= request->deadline_ms) {
      result = MESH_CONTROL_TIMEOUT;
      goto cleanup;
    }
    evaluation.inventory = impl;
    evaluation.node = &impl->nodes[index];
    selector_result = selector_program_evaluate_v1(request->selector_program, &operations,
                                                         &evaluation, &match, &diagnostic);
    if (selector_result != SALTS_SELECTOR_OK) {
      result = MESH_CONTROL_INVALID_STATE;
      goto cleanup;
    }
    if (match) {
      if (selected_count >= impl->max_plan_targets) {
        result = MESH_CONTROL_RESOURCE_EXHAUSTED;
        goto cleanup;
      }
      selected[selected_count++] = index;
    }
  }
  if (!calculate_plan_digests(impl, request, selected, selected_count, target_digest,
                              selection_digest))
    goto cleanup;
  online = snapshot_online(impl, &session_generation);
  if (!online) {
    result = MESH_CONTROL_RESOURCE_EXHAUSTED;
    goto cleanup;
  }
  encode_hex(request->selector_digest, sizeof(request->selector_digest), selector_hex);
  encode_hex(target_digest, sizeof(target_digest), target_hex);
  encode_hex(selection_digest, sizeof(selection_digest), selection_hex);
  writer_printf(&measure,
                "{\"inventory_generation\":%llu,\"selection_digest\":\"sha256:%s\","
                "\"selector_digest\":\"sha256:%s\",\"session_generation\":%llu,"
                "\"subject\":\"%s\",\"target_count\":%zu,\"target_digest\":\"sha256:%s\","
                "\"targets\":[",
                (unsigned long long)impl->inventory_generation, selection_hex, selector_hex,
                (unsigned long long)session_generation, request->subject, selected_count,
                target_hex);
  for (index = 0u; index < selected_count; ++index) {
    size_t node_index = selected[index];
    writer_printf(&measure, "%s{\"node_id\":\"%s\",\"online\":%s}", index ? "," : "",
                  impl->nodes[node_index].node_id_hex, online[node_index] ? "true" : "false");
  }
  writer_printf(&measure, "]}");
  if (measure.failed)
    goto cleanup;
  *out_size = measure.used;
  if (measure.used >= output_capacity) {
    result = MESH_CONTROL_RESOURCE_EXHAUSTED;
    goto cleanup;
  }
  writer.output = output;
  writer.capacity = output_capacity;
  writer_printf(&writer,
                "{\"inventory_generation\":%llu,\"selection_digest\":\"sha256:%s\","
                "\"selector_digest\":\"sha256:%s\",\"session_generation\":%llu,"
                "\"subject\":\"%s\",\"target_count\":%zu,\"target_digest\":\"sha256:%s\","
                "\"targets\":[",
                (unsigned long long)impl->inventory_generation, selection_hex, selector_hex,
                (unsigned long long)session_generation, request->subject, selected_count,
                target_hex);
  for (index = 0u; index < selected_count; ++index) {
    size_t node_index = selected[index];
    writer_printf(&writer, "%s{\"node_id\":\"%s\",\"online\":%s}", index ? "," : "",
                  impl->nodes[node_index].node_id_hex, online[node_index] ? "true" : "false");
  }
  writer_printf(&writer, "]}");
  if (writer.failed || writer.used != measure.used) {
    memset(output, 0, output_capacity);
    *out_size = 0u;
    goto cleanup;
  }
  result = MESH_CONTROL_OK;

cleanup:
  free(online);
  free(selected);
  return result;
}

mesh_control_result_t
mesh_product_inventory_get_stats_v1(mesh_product_inventory_v1_t *inventory,
                                    mesh_product_inventory_stats_v1_t *out_stats) {
  struct mesh_product_inventory_impl_v1 *impl;
  size_t index;
  if (!inventory || !inventory->impl || !out_stats)
    return MESH_CONTROL_INVALID_ARG;
  impl = inventory->impl;
  memset(out_stats, 0, sizeof(*out_stats));
  out_stats->inventory_generation = impl->inventory_generation;
  out_stats->nodes = impl->node_count;
  out_stats->tags = impl->tag_count;
  out_stats->capabilities = impl->capability_count;
  out_stats->string_bytes = impl->string_bytes;
  sync_mutex_lock(&impl->mutex);
  out_stats->session_generation = impl->session_generation;
  for (index = 0u; index < impl->node_count; ++index)
    out_stats->online_nodes += impl->online[index] ? 1u : 0u;
  sync_mutex_unlock(&impl->mutex);
  return MESH_CONTROL_OK;
}

void mesh_product_inventory_destroy_v1(mesh_product_inventory_v1_t *inventory) {
  struct mesh_product_inventory_impl_v1 *impl;
  if (!inventory || !inventory->impl)
    return;
  impl = inventory->impl;
  if (impl->mutex_initialized)
    sync_mutex_destroy(&impl->mutex);
  free(impl->online);
  free(impl->strings);
  free(impl->capabilities);
  free(impl->tags);
  free(impl->nodes);
  memset(impl, 0, sizeof(*impl));
  free(impl);
  inventory->impl = NULL;
}
