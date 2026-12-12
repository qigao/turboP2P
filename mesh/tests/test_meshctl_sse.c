#include "meshctl_sse.h"
#include "tinytest.h"

#include <string.h>

typedef struct {
  uint64_t cursors[4];
  char json[4][128];
  size_t count;
  int reject;
} event_sink_t;

static int collect_event(void *context, uint64_t cursor, const char *json,
                         size_t json_size) {
  event_sink_t *sink = (event_sink_t *)context;
  if (sink->reject || sink->count >= 4u || json_size >= sizeof(sink->json[0]))
    return -1;
  sink->cursors[sink->count] = cursor;
  memcpy(sink->json[sink->count], json, json_size);
  sink->json[sink->count][json_size] = '\0';
  ++sink->count;
  return 0;
}

spec("meshctl bounded SSE decoder") {
  it("decodes fragmented operation events and an explicit end") {
    static const char stream[] =
        "id: 8\r\nevent: operation\r\ndata: {\"state\":\"running\"}\r\n\r\n"
        "id: 9\nevent: operation\ndata: {\"state\":\"succeeded\"}\n\n"
        "event: end\ndata: {\"reason\":\"terminal\"}\n\n";
    meshctl_sse_decoder_v1_t decoder;
    event_sink_t sink = {0};
    uint64_t last_cursor = 0u;
    size_t index;

    check_equal(meshctl_sse_decoder_init_v1(&decoder, 7u, collect_event,
                                             &sink),
                 0);
    for (index = 0u; index < sizeof(stream) - 1u; index += 3u) {
      size_t remaining = sizeof(stream) - 1u - index;
      size_t chunk = remaining < 3u ? remaining : 3u;
      check_equal(meshctl_sse_decoder_feed_v1(
                       &decoder, (const uint8_t *)stream + index, chunk),
                   0);
    }
    check_equal(meshctl_sse_decoder_finish_v1(&decoder, &last_cursor), 0);
    check_equal(sink.count, 2u);
    check_equal(sink.cursors[0], 8u);
    check_equal(sink.cursors[1], 9u);
    check_equal(sink.json[0], "{\"state\":\"running\"}");
    check_equal(sink.json[1], "{\"state\":\"succeeded\"}");
    check_equal(last_cursor, 9u);
  }

  it("rejects replayed cursors and malformed event JSON") {
    static const char replay[] =
        "id: 7\nevent: operation\ndata: {}\n\n";
    static const char invalid_json[] =
        "id: 8\nevent: operation\ndata: not-json\n\n";
    meshctl_sse_decoder_v1_t decoder;
    event_sink_t sink = {0};

    check_equal(meshctl_sse_decoder_init_v1(&decoder, 7u, collect_event,
                                             &sink),
                 0);
    check_equal(meshctl_sse_decoder_feed_v1(
                     &decoder, (const uint8_t *)replay, sizeof(replay) - 1u),
                 -1);
    check_equal(sink.count, 0u);

    check_equal(meshctl_sse_decoder_init_v1(&decoder, 7u, collect_event,
                                             &sink),
                 0);
    check_equal(meshctl_sse_decoder_feed_v1(
                     &decoder, (const uint8_t *)invalid_json,
                     sizeof(invalid_json) - 1u),
                 -1);
    check_equal(sink.count, 0u);
  }

  it("rejects truncation, oversized lines and sink cancellation") {
    static const char truncated[] =
        "id: 8\nevent: operation\ndata: {}\n\n";
    static const char complete[] =
        "id: 8\nevent: operation\ndata: {}\n\n"
        "event: end\ndata: {}\n\n";
    meshctl_sse_decoder_v1_t decoder;
    event_sink_t sink = {0};
    uint64_t last_cursor = 0u;
    uint8_t oversized[MESHCTL_SSE_MAX_LINE_BYTES_V1 + 1u];

    check_equal(meshctl_sse_decoder_init_v1(&decoder, 0u, collect_event,
                                             &sink),
                 0);
    check_equal(meshctl_sse_decoder_feed_v1(
                     &decoder, (const uint8_t *)truncated,
                     sizeof(truncated) - 1u),
                 0);
    check_equal(meshctl_sse_decoder_finish_v1(&decoder, &last_cursor), -1);

    memset(oversized, 'x', sizeof(oversized));
    check_equal(meshctl_sse_decoder_init_v1(&decoder, 0u, collect_event,
                                             &sink),
                 0);
    check_equal(meshctl_sse_decoder_feed_v1(&decoder, oversized,
                                             sizeof(oversized)),
                 -1);

    sink.reject = 1;
    check_equal(meshctl_sse_decoder_init_v1(&decoder, 0u, collect_event,
                                             &sink),
                 0);
    check_equal(meshctl_sse_decoder_feed_v1(
                     &decoder, (const uint8_t *)complete,
                     sizeof(complete) - 1u),
                 -1);
  }

  it("rejects embedded NUL bytes and non-object end payloads") {
    meshctl_sse_decoder_v1_t decoder;
    event_sink_t sink = {0};
    static const uint8_t nul_event[] = "event: op\0eration\ndata: {\"ok\":true}\n\n";
    static const char array_end[] = "event: end\ndata: []\n\n";

    check_equal(meshctl_sse_decoder_init_v1(&decoder, 0u, collect_event,
                                             &sink),
                 0);
    check_equal(meshctl_sse_decoder_feed_v1(&decoder, nul_event,
                                             sizeof(nul_event) - 1u),
                 -1);

    memset(&sink, 0, sizeof(sink));
    check_equal(meshctl_sse_decoder_init_v1(&decoder, 0u, collect_event,
                                             &sink),
                 0);
    check_equal(meshctl_sse_decoder_feed_v1(
                     &decoder, (const uint8_t *)array_end,
                     sizeof(array_end) - 1u),
                 -1);
  }
}
