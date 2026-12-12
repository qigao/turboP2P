#ifndef MESHCTL_SSE_H
#define MESHCTL_SSE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
  MESHCTL_SSE_MAX_EVENT_BYTES_V1 = 64 * 1024,
  MESHCTL_SSE_MAX_EVENT_NAME_BYTES_V1 = 31,
  MESHCTL_SSE_MAX_LINE_BYTES_V1 = MESHCTL_SSE_MAX_EVENT_BYTES_V1 + 128
};

/**
 * Consume one complete operation event. json is borrowed only for the call.
 * Return zero to continue or nonzero to cancel the H2 stream.
 */
typedef int (*meshctl_sse_event_fn)(void *context, uint64_t cursor,
                                    const char *json, size_t json_size);

typedef struct {
  meshctl_sse_event_fn event;
  void *context;
  uint64_t last_cursor;
  char line[MESHCTL_SSE_MAX_LINE_BYTES_V1 + 1u];
  size_t line_size;
  char data[MESHCTL_SSE_MAX_EVENT_BYTES_V1 + 1u];
  size_t data_size;
  char event_name[MESHCTL_SSE_MAX_EVENT_NAME_BYTES_V1 + 1u];
  uint64_t event_cursor;
  uint8_t has_data;
  uint8_t has_event;
  uint8_t has_cursor;
  uint8_t clean_end;
  uint8_t failed;
} meshctl_sse_decoder_v1_t;

int meshctl_sse_decoder_init_v1(meshctl_sse_decoder_v1_t *decoder,
                                uint64_t after_cursor,
                                meshctl_sse_event_fn event,
                                void *context);

/** Feed a borrowed, arbitrarily fragmented HTTP response body view. */
int meshctl_sse_decoder_feed_v1(meshctl_sse_decoder_v1_t *decoder,
                                const uint8_t *data, size_t data_size);

/** Succeeds only after an explicit protocol end event and no partial frame. */
int meshctl_sse_decoder_finish_v1(const meshctl_sse_decoder_v1_t *decoder,
                                  uint64_t *out_last_cursor);

#ifdef __cplusplus
}
#endif

#endif
