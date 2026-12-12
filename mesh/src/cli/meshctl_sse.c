#include "meshctl_sse.h"

#include <json_parser.h>

#include <limits.h>
#include <string.h>

static int parse_cursor(const char *value, size_t value_size,
                        uint64_t *out_cursor) {
  uint64_t parsed = 0u;
  size_t index;
  if (!value || value_size == 0u || !out_cursor) return -1;
  for (index = 0u; index < value_size; ++index) {
    uint64_t digit;
    if (value[index] < '0' || value[index] > '9') return -1;
    digit = (uint64_t)(value[index] - '0');
    if (parsed > (UINT64_MAX - digit) / 10u) return -1;
    parsed = parsed * 10u + digit;
  }
  *out_cursor = parsed;
  return 0;
}

static void reset_event(meshctl_sse_decoder_v1_t *decoder) {
  decoder->data_size = 0u;
  decoder->event_name[0] = '\0';
  decoder->event_cursor = 0u;
  decoder->has_data = 0u;
  decoder->has_event = 0u;
  decoder->has_cursor = 0u;
}

static int dispatch_event(meshctl_sse_decoder_v1_t *decoder) {
  json_value_t *json = NULL;
  if (!decoder->has_data && !decoder->has_event && !decoder->has_cursor)
    return 0;
  if (!decoder->has_event || !decoder->has_data) return -1;
  decoder->data[decoder->data_size] = '\0';
  if (strcmp(decoder->event_name, "end") == 0) {
    if (decoder->has_cursor || decoder->clean_end) goto invalid;
    json = json_parse(decoder->data, decoder->data_size);
    if (!json || json_type(json) != JSON_OBJECT) goto invalid;
    json_free(json);
    json = NULL;
    decoder->clean_end = 1u;
    reset_event(decoder);
    return 0;
  }
  if (strcmp(decoder->event_name, "operation") != 0 ||
      !decoder->has_cursor || decoder->clean_end ||
      decoder->event_cursor <= decoder->last_cursor)
    goto invalid;
  json = json_parse(decoder->data, decoder->data_size);
  if (!json) goto invalid;
  json_free(json);
  json = NULL;
  if (decoder->event(decoder->context, decoder->event_cursor, decoder->data,
                     decoder->data_size) != 0)
    return -1;
  decoder->last_cursor = decoder->event_cursor;
  reset_event(decoder);
  return 0;

invalid:
  json_free(json);
  return -1;
}

static int process_line(meshctl_sse_decoder_v1_t *decoder) {
  char *colon;
  const char *value;
  size_t field_size;
  size_t value_size;
  if (decoder->line_size > 0u &&
      decoder->line[decoder->line_size - 1u] == '\r')
    --decoder->line_size;
  if (decoder->line_size > 0u &&
      memchr(decoder->line, '\0', decoder->line_size) != NULL)
    return -1;
  decoder->line[decoder->line_size] = '\0';
  if (decoder->line_size == 0u) return dispatch_event(decoder);
  if (decoder->clean_end || decoder->line[0] == '\0') return -1;
  if (decoder->line[0] == ':') return 0;
  colon = memchr(decoder->line, ':', decoder->line_size);
  if (!colon) return -1;
  field_size = (size_t)(colon - decoder->line);
  value = colon + 1;
  value_size = decoder->line_size - field_size - 1u;
  if (value_size > 0u && value[0] == ' ') {
    ++value;
    --value_size;
  }
  if (field_size == 2u && memcmp(decoder->line, "id", 2u) == 0) {
    if (decoder->has_cursor ||
        parse_cursor(value, value_size, &decoder->event_cursor) != 0)
      return -1;
    decoder->has_cursor = 1u;
    return 0;
  }
  if (field_size == 5u && memcmp(decoder->line, "event", 5u) == 0) {
    if (decoder->has_event || value_size == 0u ||
        value_size > MESHCTL_SSE_MAX_EVENT_NAME_BYTES_V1)
      return -1;
    memcpy(decoder->event_name, value, value_size);
    decoder->event_name[value_size] = '\0';
    decoder->has_event = 1u;
    return 0;
  }
  if (field_size == 4u && memcmp(decoder->line, "data", 4u) == 0) {
    size_t separator = decoder->has_data ? 1u : 0u;
    if (decoder->data_size > MESHCTL_SSE_MAX_EVENT_BYTES_V1 - separator ||
        value_size > MESHCTL_SSE_MAX_EVENT_BYTES_V1 -
                         decoder->data_size - separator)
      return -1;
    if (separator != 0u) decoder->data[decoder->data_size++] = '\n';
    if (value_size > 0u) {
      memcpy(decoder->data + decoder->data_size, value, value_size);
      decoder->data_size += value_size;
    }
    decoder->has_data = 1u;
    return 0;
  }
  return -1;
}

int meshctl_sse_decoder_init_v1(meshctl_sse_decoder_v1_t *decoder,
                                uint64_t after_cursor,
                                meshctl_sse_event_fn event,
                                void *context) {
  if (!decoder || !event) return -1;
  memset(decoder, 0, sizeof(*decoder));
  decoder->event = event;
  decoder->context = context;
  decoder->last_cursor = after_cursor;
  return 0;
}

int meshctl_sse_decoder_feed_v1(meshctl_sse_decoder_v1_t *decoder,
                                const uint8_t *data, size_t data_size) {
  size_t index;
  if (!decoder || !decoder->event || decoder->failed ||
      (data_size > 0u && !data))
    return -1;
  for (index = 0u; index < data_size; ++index) {
    if (data[index] == '\n') {
      if (process_line(decoder) != 0) {
        decoder->failed = 1u;
        return -1;
      }
      decoder->line_size = 0u;
      continue;
    }
    if (decoder->line_size >= MESHCTL_SSE_MAX_LINE_BYTES_V1) {
      decoder->failed = 1u;
      return -1;
    }
    decoder->line[decoder->line_size++] = (char)data[index];
  }
  return 0;
}

int meshctl_sse_decoder_finish_v1(const meshctl_sse_decoder_v1_t *decoder,
                                  uint64_t *out_last_cursor) {
  if (!decoder || !decoder->event || !out_last_cursor || decoder->failed ||
      !decoder->clean_end || decoder->line_size != 0u || decoder->has_data ||
      decoder->has_event || decoder->has_cursor)
    return -1;
  *out_last_cursor = decoder->last_cursor;
  return 0;
}
