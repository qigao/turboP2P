cmake_minimum_required(VERSION 3.27)
project(TurboP2PSaltsFoundationTests LANGUAGES C CXX)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 17)
include(CTest)
get_filename_component(TURBOP2P_SOURCE_DIR "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
list(APPEND CMAKE_MODULE_PATH "${TURBOP2P_SOURCE_DIR}/cmake")
include(SaltsDependencies)
find_package(OpenSSL REQUIRED)

# Compile real production sources against installed SDKs without admitting a
# second network runtime. The complete migrated tunnel target is also built below.
set(mesh_src "${TURBOP2P_SOURCE_DIR}/mesh/src")
set(mesh_tests "${TURBOP2P_SOURCE_DIR}/mesh/tests")
add_subdirectory("${TURBOP2P_SOURCE_DIR}/vendor/monocypher" monocypher)
add_library(foundation STATIC
  "${mesh_src}/mesh_mgmt_codec.c"
  "${mesh_src}/mesh_mgmt_envelope.c"
  "${mesh_src}/mesh_mgmt_identity.c"
  "${mesh_src}/mesh_mgmt_session.c"
  "${mesh_src}/mesh_mgmt_replay.c"
  "${mesh_src}/mesh_mgmt_execution_wire.c"
  "${mesh_src}/mesh_mgmt_execution_ack.c"
  "${mesh_src}/mesh_mgmt_execution_artifact.c"
  "${mesh_src}/mesh_mgmt_execution.c"
  "${mesh_src}/mesh_mgmt_execution_result.c"
  "${mesh_src}/mesh_mgmt_dispatch.c"
  "${mesh_src}/mesh_mgmt_execution_consumer.c"
  "${mesh_src}/mesh_mgmt_execution_response_consumer.c"
  "${mesh_src}/mesh_mgmt_execution_rpc_registry.c"
  "${mesh_src}/mesh_mgmt_execution_rpc_control.c"
  "${mesh_src}/mesh_mgmt_transport.c"
  "${mesh_src}/mesh_mgmt_connection.c"
  "${mesh_src}/mesh_mgmt_peer.c"
  "${mesh_src}/mesh_mgmt_peer_signer.c"
  "${mesh_src}/mesh_mgmt_cnet_peer.c"
  "${mesh_src}/mesh_mgmt_crypto.c"
  "${mesh_src}/mesh_stream_bind.c"
  "${mesh_src}/mesh_stream_cnet_adapter.c"
  "${mesh_src}/mesh_control_primitives.c"
  "${mesh_src}/mesh_control_outbox.c"
  "${mesh_src}/mesh_stream_codec.c"
  "${mesh_src}/mesh_stream_session.c"
  "${mesh_src}/mesh_stream_transport.c"
  "${mesh_src}/mesh_stream_channel.c"
  "${mesh_src}/mesh_stream_registry.c"
  "${mesh_src}/mesh_stream_data.c"
  "${mesh_src}/mesh_stream_multisource.c"
  "${mesh_src}/mesh_stream_source_selector.c"
  "${mesh_src}/m3_object_manifest.c"
  "${mesh_src}/m3_chunk_store.c"
  "${mesh_src}/m3_object_snapshot.c"
  "${mesh_src}/mesh_media_index.c"
  "${mesh_src}/mesh_media_playlist.c"
  "${mesh_src}/mesh_release.c"
  "${mesh_src}/mesh_stream_media_pull.c"
  "${mesh_src}/mesh_stream_media_pull_multisource.c")
target_include_directories(foundation PUBLIC "${mesh_src}")
target_link_libraries(foundation PUBLIC
  CMeta::CSTL Salts::Core Salts::Crypto Salts::CNet OpenSSL::Crypto monocypher)

foreach(test_name IN ITEMS
  test_mesh_mgmt_session
  test_mesh_mgmt_execution_rpc_registry
  test_mesh_mgmt_execution_rpc_control
  test_mesh_mgmt_transport
  test_mesh_mgmt_peer_signer
  test_mesh_mgmt_crypto
  test_mesh_stream_bind
  test_mesh_stream_channel
  test_mesh_stream_registry
  test_mesh_control_outbox
  test_mesh_stream_transport
  test_mesh_stream_data
  test_mesh_stream_source_selector
  test_m3_object_snapshot
  test_mesh_media_index
  test_mesh_media_playlist
  test_mesh_release
  test_mesh_stream_media_pull
  test_mesh_stream_media_pull_multisource)
  add_executable(${test_name} "${mesh_tests}/${test_name}.c")
  set_property(TARGET ${test_name} PROPERTY LINKER_LANGUAGE CXX)
  target_link_libraries(${test_name} PRIVATE foundation Salts::TinyTest)
  add_test(NAME ${test_name} COMMAND ${test_name})
endforeach()

add_executable(test_salts_sha256 test_salts_sha256.c)
set_property(TARGET test_salts_sha256 PROPERTY LINKER_LANGUAGE CXX)
target_link_libraries(test_salts_sha256 PRIVATE Salts::Crypto Salts::TinyTest)
add_test(NAME test_salts_sha256 COMMAND test_salts_sha256)

foreach(test_name IN ITEMS test_mesh_mgmt_cnet_tls_policy test_mesh_mgmt_cnet_peer test_mesh_stream_cnet test_mesh_stream_cnet_bind test_mesh_stream_cnet_channel test_mesh_stream_cnet_registry)
  add_executable(${test_name} "${mesh_tests}/${test_name}.c")
  set_property(TARGET ${test_name} PROPERTY LINKER_LANGUAGE CXX)
  target_link_libraries(${test_name} PRIVATE foundation Salts::TinyTest Salts::CNet)
  if(NOT test_name STREQUAL "test_mesh_stream_cnet")
    target_link_libraries(${test_name} PRIVATE OpenSSL::SSL)
  endif()
  target_compile_definitions(${test_name} PRIVATE
    MESH_TEST_TLS_CERT_FILE="${mesh_tests}/data/cnet-server-cert.pem"
    MESH_TEST_TLS_CA_FILE="${mesh_tests}/data/cnet-ca-cert.pem"
    MESH_TEST_TLS_KEY_FILE="${mesh_tests}/data/cnet-server-key.pem")
  add_test(NAME ${test_name} COMMAND ${test_name})
  set_tests_properties(${test_name} PROPERTIES TIMEOUT 60)
endforeach()

# Compile the complete tunnel product path, including platform TUN sources.
set(BUILD_TESTS ON)
set(BUILD_EXAMPLES OFF)
add_subdirectory("${TURBOP2P_SOURCE_DIR}/tunnel" tunnel)

# Compile the P2P security production closure before migrating its network owner.
include(NoiseC)
turbo_p2p_configure_noise_c()
target_link_libraries(test_salts_sha256 PRIVATE TurboP2P::NoiseProtocol)
add_library(p2p_security STATIC
  "${TURBOP2P_SOURCE_DIR}/p2p/src/crypto/p2p_crypto.c"
  "${TURBOP2P_SOURCE_DIR}/p2p/src/security/p2p_cookie.c"
  "${TURBOP2P_SOURCE_DIR}/p2p/src/security/p2p_key_worker.c"
  "${TURBOP2P_SOURCE_DIR}/p2p/src/security/p2p_noise_backend.c")
target_include_directories(p2p_security PUBLIC
  "${TURBOP2P_SOURCE_DIR}/p2p/src"
  "${TURBOP2P_SOURCE_DIR}/p2p/include")
target_link_libraries(p2p_security PUBLIC Salts::Core
  OpenSSL::Crypto monocypher TurboP2P::NoiseProtocol)
if(WIN32)
  target_link_libraries(p2p_security PUBLIC ws2_32)
endif()
add_executable(test_p2p_security
  "${TURBOP2P_SOURCE_DIR}/p2p/tests/test_p2p_security.c")
set_property(TARGET test_p2p_security PROPERTY LINKER_LANGUAGE CXX)
target_link_libraries(test_p2p_security PRIVATE p2p_security Salts::TinyTest)
add_test(NAME test_p2p_security COMMAND test_p2p_security)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  target_compile_definitions(test_p2p_security PRIVATE P2P_TEST_WRAP_RANDOM)
  target_link_options(test_p2p_security PRIVATE
    "-Wl,--wrap=secure_random")
endif()

add_library(p2p_cnet_transport STATIC
  "${TURBOP2P_SOURCE_DIR}/p2p/src/core/connection.c"
  "${TURBOP2P_SOURCE_DIR}/p2p/src/core/cnet_transport.c"
  "${TURBOP2P_SOURCE_DIR}/p2p/src/core/cnet_sg_ace.c"
  "${TURBOP2P_SOURCE_DIR}/p2p/src/security/p2p_cnet_admission.c")
target_include_directories(p2p_cnet_transport PUBLIC
  "${TURBOP2P_SOURCE_DIR}/p2p/src" "${TURBOP2P_SOURCE_DIR}/p2p/include")
target_link_libraries(p2p_cnet_transport PUBLIC Salts::CNet CMeta::CMeta Salts::Core p2p_security)
# Installed-SDK C11/C++17 conformance for typed CMeta ACE SG admission hints.
add_executable(test_p2p_cnet_ace_placement
  "${TURBOP2P_SOURCE_DIR}/p2p/tests/test_p2p_cnet_ace_placement.c")
set_property(TARGET test_p2p_cnet_ace_placement PROPERTY LINKER_LANGUAGE CXX)
target_link_libraries(test_p2p_cnet_ace_placement PRIVATE
  p2p_cnet_transport Salts::TinyTest)
add_test(NAME test_p2p_cnet_ace_placement COMMAND test_p2p_cnet_ace_placement)
add_executable(test_p2p_cnet_ace_placement_cpp
  "${TURBOP2P_SOURCE_DIR}/p2p/tests/test_p2p_cnet_ace_placement_cpp.cpp")
set_property(TARGET test_p2p_cnet_ace_placement_cpp PROPERTY LINKER_LANGUAGE CXX)
target_include_directories(test_p2p_cnet_ace_placement_cpp PRIVATE
  "${TURBOP2P_SOURCE_DIR}/p2p/src")
target_link_libraries(test_p2p_cnet_ace_placement_cpp PRIVATE
  p2p_cnet_transport)
add_test(NAME test_p2p_cnet_ace_placement_cpp COMMAND test_p2p_cnet_ace_placement_cpp)

add_executable(test_p2p_cnet_transport
  "${TURBOP2P_SOURCE_DIR}/p2p/tests/test_p2p_cnet_transport.c")
set_property(TARGET test_p2p_cnet_transport PROPERTY LINKER_LANGUAGE CXX)
target_link_libraries(test_p2p_cnet_transport PRIVATE
  p2p_cnet_transport p2p_security Salts::TinyTest Salts::Core)
add_test(NAME test_p2p_cnet_transport COMMAND test_p2p_cnet_transport)
set_tests_properties(test_p2p_cnet_transport PROPERTIES TIMEOUT 60)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  target_compile_definitions(test_p2p_cnet_transport PRIVATE P2P_CNET_TEST_WRAP)
  target_link_options(test_p2p_cnet_transport PRIVATE
    "-Wl,--wrap=cnet_connect_peer" "-Wl,--wrap=cnet_close"
    "-Wl,--wrap=cnet_send_buffer" "-Wl,--wrap=cnet_client_stop")
endif()

add_executable(test_p2p_cnet_admission
  "${TURBOP2P_SOURCE_DIR}/p2p/tests/test_p2p_cnet_admission.c")
set_property(TARGET test_p2p_cnet_admission PROPERTY LINKER_LANGUAGE CXX)
target_link_libraries(test_p2p_cnet_admission PRIVATE
  p2p_cnet_transport Salts::TinyTest Salts::Core)
add_test(NAME test_p2p_cnet_admission COMMAND test_p2p_cnet_admission)
set_tests_properties(test_p2p_cnet_admission PROPERTIES TIMEOUT 60)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  target_compile_definitions(test_p2p_cnet_admission PRIVATE P2P_ADMISSION_TEST_WRAP)
  target_link_options(test_p2p_cnet_admission PRIVATE
    "-Wl,--wrap=cnet_manager_reserve" "-Wl,--wrap=cnet_send_buffer")
endif()

add_executable(test_p2p_key_worker
  "${TURBOP2P_SOURCE_DIR}/p2p/tests/test_p2p_key_worker.c")
set_property(TARGET test_p2p_key_worker PROPERTY LINKER_LANGUAGE CXX)
target_link_libraries(test_p2p_key_worker PRIVATE p2p_security Salts::TinyTest)
add_test(NAME test_p2p_key_worker COMMAND test_p2p_key_worker)
set_tests_properties(test_p2p_key_worker PROPERTIES TIMEOUT 60)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  target_compile_definitions(test_p2p_key_worker PRIVATE P2P_KEY_WORKER_TEST_WRAP)
  target_link_options(test_p2p_key_worker PRIVATE
    "-Wl,--wrap=threadpool_try_submit_task")
endif()

# Compile the actual peer, codec and node-bound executor with CNet. Test doubles
# provide only node policy/events; no peer, crypto or transport implementation.
add_library(p2p_peer_core STATIC
  "${TURBOP2P_SOURCE_DIR}/p2p/src/core/peer.c"
  "${TURBOP2P_SOURCE_DIR}/p2p/src/core/peer_cnet.c"
  "${TURBOP2P_SOURCE_DIR}/p2p/src/protocol/message.c"
  "${TURBOP2P_SOURCE_DIR}/p2p/src/security/p2p_private_key_executor.c")
target_include_directories(p2p_peer_core PUBLIC "${TURBOP2P_SOURCE_DIR}/vendor/uthash/src")
target_link_libraries(p2p_peer_core PUBLIC p2p_cnet_transport Salts::Core)
add_executable(test_p2p_cnet_peer "${TURBOP2P_SOURCE_DIR}/p2p/tests/test_p2p_cnet_peer.c")
set_property(TARGET test_p2p_cnet_peer PROPERTY LINKER_LANGUAGE CXX)
target_link_libraries(test_p2p_cnet_peer PRIVATE p2p_peer_core Salts::TinyTest)
add_test(NAME test_p2p_cnet_peer COMMAND test_p2p_cnet_peer)
set_tests_properties(test_p2p_cnet_peer PROPERTIES TIMEOUT 60)

# Production node network policy, routing handlers and explicit CNet owner.
# Shared node/configuration, public polling and file handlers are real;
# public construction and blocking start still require the legacy runtime.
add_subdirectory("${TURBOP2P_SOURCE_DIR}/vendor/croar" croar)
add_library(p2p_node_core STATIC
  "${TURBOP2P_SOURCE_DIR}/p2p/src/core/node_state.c"
  "${TURBOP2P_SOURCE_DIR}/p2p/src/core/file.c"
  "${TURBOP2P_SOURCE_DIR}/p2p/src/api/p2p_file_api.c"
  "${TURBOP2P_SOURCE_DIR}/p2p/src/api/p2p_dht_api.c"
  "${TURBOP2P_SOURCE_DIR}/p2p/src/api/p2p_loop_api.c"
  "${TURBOP2P_SOURCE_DIR}/p2p/src/api/p2p_lifecycle_api.c"
  "${TURBOP2P_SOURCE_DIR}/p2p/src/api/p2p_security_api.c"
  "${TURBOP2P_SOURCE_DIR}/p2p/src/api/p2p_peer_api.c"
  "${TURBOP2P_SOURCE_DIR}/p2p/src/protocol/handlers_transfer.c"
  "${TURBOP2P_SOURCE_DIR}/p2p/src/transfer/transfer.c"
  "${TURBOP2P_SOURCE_DIR}/p2p/src/transfer/sender.c"
  "${TURBOP2P_SOURCE_DIR}/p2p/src/transfer/receiver.c"
  "${TURBOP2P_SOURCE_DIR}/p2p/src/transfer/bitmap.c"
  "${TURBOP2P_SOURCE_DIR}/p2p/src/transfer/sha256.c"
  "${TURBOP2P_SOURCE_DIR}/p2p/src/core/node_network.c"
  "${TURBOP2P_SOURCE_DIR}/p2p/src/core/node_cnet.c"
  "${TURBOP2P_SOURCE_DIR}/p2p/src/core/peer_table.c"
  "${TURBOP2P_SOURCE_DIR}/p2p/src/protocol/handlers.c"
  "${TURBOP2P_SOURCE_DIR}/p2p/src/dht/kademlia.c"
  "${TURBOP2P_SOURCE_DIR}/p2p/src/dht/kademlia_rpc.c"
  "${TURBOP2P_SOURCE_DIR}/p2p/src/core/vivaldi.c")
target_link_libraries(p2p_node_core PUBLIC p2p_peer_core roaring PRIVATE Salts::Crypto)
if(NOT WIN32)
  target_link_libraries(p2p_node_core PUBLIC m)
endif()
add_executable(test_p2p_cnet_node "${TURBOP2P_SOURCE_DIR}/p2p/tests/test_p2p_cnet_node.c")
set_property(TARGET test_p2p_cnet_node PROPERTY LINKER_LANGUAGE CXX)
target_link_libraries(test_p2p_cnet_node PRIVATE p2p_node_core Salts::TinyTest)
add_test(NAME test_p2p_cnet_node COMMAND test_p2p_cnet_node)
set_tests_properties(test_p2p_cnet_node PROPERTIES TIMEOUT 60)
add_executable(test_p2p_cnet_files "${TURBOP2P_SOURCE_DIR}/p2p/tests/test_p2p_cnet_files.c")
set_property(TARGET test_p2p_cnet_files PROPERTY LINKER_LANGUAGE CXX)
target_link_libraries(test_p2p_cnet_files PRIVATE p2p_node_core Salts::TinyTest)
add_test(NAME test_p2p_cnet_files COMMAND test_p2p_cnet_files)
set_tests_properties(test_p2p_cnet_files PROPERTIES TIMEOUT 60)
add_executable(test_p2p_cnet_security_config "${TURBOP2P_SOURCE_DIR}/p2p/tests/test_p2p_cnet_security_config.c")
set_property(TARGET test_p2p_cnet_security_config PROPERTY LINKER_LANGUAGE CXX)
target_link_libraries(test_p2p_cnet_security_config PRIVATE p2p_node_core Salts::TinyTest)
add_test(NAME test_p2p_cnet_security_config COMMAND test_p2p_cnet_security_config)
set_tests_properties(test_p2p_cnet_security_config PROPERTIES TIMEOUT 60)
add_executable(test_p2p_cnet_dht "${TURBOP2P_SOURCE_DIR}/p2p/tests/test_p2p_cnet_dht.c")
set_property(TARGET test_p2p_cnet_dht PROPERTY LINKER_LANGUAGE CXX)
target_link_libraries(test_p2p_cnet_dht PRIVATE p2p_node_core Salts::TinyTest)
add_test(NAME test_p2p_cnet_dht COMMAND test_p2p_cnet_dht)
set_tests_properties(test_p2p_cnet_dht PROPERTIES TIMEOUT 60)
# Cross-Owner accepted TCP handoff through real CNet queues; the final
# Owner runs actual node cookie + Noise authentication, not just policy ABI.
add_executable(test_p2p_cnet_sg_handoff
  "${TURBOP2P_SOURCE_DIR}/p2p/tests/test_p2p_cnet_sg_handoff.c")
set_property(TARGET test_p2p_cnet_sg_handoff PROPERTY LINKER_LANGUAGE CXX)
target_link_libraries(test_p2p_cnet_sg_handoff PRIVATE
  p2p_node_core Salts::CNet Salts::TinyTest)
add_test(NAME test_p2p_cnet_sg_handoff COMMAND test_p2p_cnet_sg_handoff)
set_tests_properties(test_p2p_cnet_sg_handoff PROPERTIES TIMEOUT 60)

# Real NativeIO SG Host with authoritative completion observe/routing and
# final P2P CNet Owner cookie/Noise, not a second NativeIO backend.
add_executable(test_p2p_cnet_sg_host
  "${TURBOP2P_SOURCE_DIR}/p2p/tests/test_p2p_cnet_sg_host.c")
set_property(TARGET test_p2p_cnet_sg_host PROPERTY LINKER_LANGUAGE CXX)
target_link_libraries(test_p2p_cnet_sg_host PRIVATE
  p2p_node_core Salts::CNet Salts::TinyTest)
add_test(NAME test_p2p_cnet_sg_host COMMAND test_p2p_cnet_sg_host)
set_tests_properties(test_p2p_cnet_sg_host PROPERTIES TIMEOUT 90)

# Four *actual* SG NativeIO workers, three distinct final P2P Owners,
# credited cross-shard TCP, and real Noise identity/data callback affinity.
add_executable(test_p2p_cnet_sg_host_four
  "${TURBOP2P_SOURCE_DIR}/p2p/tests/test_p2p_cnet_sg_host_four.c")
set_property(TARGET test_p2p_cnet_sg_host_four PROPERTY LINKER_LANGUAGE CXX)
target_link_libraries(test_p2p_cnet_sg_host_four PRIVATE
  p2p_node_core Salts::CNet Salts::TinyTest)
add_test(NAME test_p2p_cnet_sg_host_four COMMAND test_p2p_cnet_sg_host_four)
set_tests_properties(test_p2p_cnet_sg_host_four PROPERTIES TIMEOUT 90)

# One native SG Host observes/composes a P2P CNet client + a SECOND real
# independently configured external CNet client on the SAME shard backend.
add_executable(test_p2p_cnet_sg_cohost
  "${TURBOP2P_SOURCE_DIR}/p2p/tests/test_p2p_cnet_sg_cohost.c")
set_property(TARGET test_p2p_cnet_sg_cohost PROPERTY LINKER_LANGUAGE CXX)
target_link_libraries(test_p2p_cnet_sg_cohost PRIVATE
  p2p_node_core Salts::CNet Salts::TinyTest)
add_test(NAME test_p2p_cnet_sg_cohost COMMAND test_p2p_cnet_sg_cohost)
set_tests_properties(test_p2p_cnet_sg_cohost PROPERTIES TIMEOUT 90)


# Benchmark-only installed SDK profile, isolated from Release and ASan CTest.
# Topologies 1/2/4 have respectively 1/1/3 authenticated connections; use
# the session column rather than claiming equal-load CPU scaling.
option(P2P_SG_BUILD_BENCHMARKS "Build opt-in SG NativeIO/Noise benchmarks" OFF)
if(P2P_SG_BUILD_BENCHMARKS)
  if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    message(FATAL_ERROR "P2P SG benchmark requires Linux process CPU clock")
  endif()
  foreach(_shards IN ITEMS 1 2 4)
    add_executable(bench_p2p_sg_${_shards}
      "${TURBOP2P_SOURCE_DIR}/p2p/bench/bench_p2p_sg_owner.c")
    set_property(TARGET bench_p2p_sg_${_shards} PROPERTY LINKER_LANGUAGE CXX)
    target_compile_definitions(bench_p2p_sg_${_shards} PRIVATE BENCH_SG_SHARDS=${_shards})
    target_include_directories(bench_p2p_sg_${_shards} PRIVATE
      "${TURBOP2P_SOURCE_DIR}/p2p/tests")
    target_link_libraries(bench_p2p_sg_${_shards}
      PRIVATE p2p_node_core Salts::CNet Salts::TinyTest)
  endforeach()
  # Same one authenticated session as the 1- and 2-shard rows, but with
  # three installed final Owners, two deliberately idle during measurement.
  add_executable(bench_p2p_sg_4_1
    "${TURBOP2P_SOURCE_DIR}/p2p/bench/bench_p2p_sg_owner.c")
  set_property(TARGET bench_p2p_sg_4_1 PROPERTY LINKER_LANGUAGE CXX)
  target_compile_definitions(bench_p2p_sg_4_1
    PRIVATE BENCH_SG_SHARDS=4 BENCH_ACTIVE_SESSIONS=1)
  target_include_directories(bench_p2p_sg_4_1 PRIVATE
    "${TURBOP2P_SOURCE_DIR}/p2p/tests")
  target_link_libraries(bench_p2p_sg_4_1
    PRIVATE p2p_node_core Salts::CNet Salts::TinyTest)
  # Paired hot-path comparison: independent bounded SG tasks, no global wait
  # during measured rounds. The setup/teardown retains safe drain barriers.
  foreach(_profile IN ITEMS 1 2 4 4_1)
    add_executable(bench_p2p_sg_${_profile}_async
      "${TURBOP2P_SOURCE_DIR}/p2p/bench/bench_p2p_sg_owner.c")
    set_property(TARGET bench_p2p_sg_${_profile}_async PROPERTY LINKER_LANGUAGE CXX)
    if(_profile STREQUAL "4_1")
      target_compile_definitions(bench_p2p_sg_${_profile}_async PRIVATE
        BENCH_SG_SHARDS=4 BENCH_ACTIVE_SESSIONS=1 BENCH_ASYNC_PROGRESS=1)
    else()
      target_compile_definitions(bench_p2p_sg_${_profile}_async PRIVATE
        BENCH_SG_SHARDS=${_profile} BENCH_ASYNC_PROGRESS=1)
    endif()
    target_include_directories(bench_p2p_sg_${_profile}_async PRIVATE
      "${TURBOP2P_SOURCE_DIR}/p2p/tests")
    target_link_libraries(bench_p2p_sg_${_profile}_async
      PRIVATE p2p_node_core Salts::CNet Salts::TinyTest)
  endforeach()
endif()

add_executable(test_p2p_cnet_lifecycle "${TURBOP2P_SOURCE_DIR}/p2p/tests/test_p2p_cnet_lifecycle.c")
set_property(TARGET test_p2p_cnet_lifecycle PROPERTY LINKER_LANGUAGE CXX)
target_link_libraries(test_p2p_cnet_lifecycle PRIVATE p2p_node_core Salts::TinyTest)
add_test(NAME test_p2p_cnet_lifecycle COMMAND test_p2p_cnet_lifecycle)
set_tests_properties(test_p2p_cnet_lifecycle PROPERTIES TIMEOUT 60)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  target_compile_definitions(test_p2p_cnet_lifecycle PRIVATE P2P_LIFECYCLE_TEST_WRAP)
  target_link_options(test_p2p_cnet_lifecycle PRIVATE
    "-Wl,--wrap=cnet_client_stop" "-Wl,--wrap=p2p_crypto_generate_identity" "-Wl,--wrap=calloc")
  target_compile_definitions(test_p2p_cnet_dht PRIVATE P2P_DHT_TEST_WRAP)
  target_link_options(test_p2p_cnet_dht PRIVATE "-Wl,--wrap=malloc")
  target_compile_definitions(test_p2p_cnet_node PRIVATE P2P_NODE_TEST_WRAP)
  target_link_options(test_p2p_cnet_node PRIVATE
    "-Wl,--wrap=cnet_client_stop" "-Wl,--wrap=cnet_client_poll")
  target_compile_definitions(test_p2p_cnet_files PRIVATE P2P_FILES_TEST_WRAP)
  target_link_options(test_p2p_cnet_files PRIVATE "-Wl,--wrap=p2p_peer_send")
endif()

# Real dedicated management composition: no legacy mesh or fake bridge symbols.
add_library(mgmt_agent_runtime STATIC
  "${mesh_src}/mesh_mgmt_agent_runtime.c"
  "${mesh_src}/mesh_mgmt_agent_router.c"
  "${mesh_src}/mesh_mgmt_endpoint_pool.c"
  "${mesh_src}/mesh_mgmt_endpoint_record.c"
  "${mesh_src}/mesh_mgmt_endpoint_publisher.c"
  "${mesh_src}/mesh_mgmt_service_record.c"
  "${mesh_src}/mesh_mgmt_service_publisher.c"
  "${mesh_src}/mesh_mgmt_p2p_adapter.c"
  "${mesh_src}/mesh_mgmt_p2p_peer.c"
  "${mesh_src}/mesh_mgmt_p2p_security.c"
  "${mesh_src}/mesh_mgmt_execution_disabled_responder.c")
target_link_libraries(mgmt_agent_runtime PUBLIC foundation p2p_node_core Salts::CNet)

# Strict DataBind Configurator compiles to a fully owned CNet policy before
# any network Owner callback; no JSON runtime in the P2P data path.
add_library(mesh_mgmt_client_config STATIC
  "${mesh_src}/mesh_mgmt_client_config.c")
target_include_directories(mesh_mgmt_client_config PUBLIC "${mesh_src}")
target_link_libraries(mesh_mgmt_client_config PUBLIC mgmt_agent_runtime
  PRIVATE Salts::DataBind)
add_executable(test_mesh_mgmt_client_config
  "${mesh_tests}/test_mesh_mgmt_client_config.c")
set_property(TARGET test_mesh_mgmt_client_config PROPERTY LINKER_LANGUAGE CXX)
target_link_libraries(test_mesh_mgmt_client_config PRIVATE
  mesh_mgmt_client_config Salts::TinyTest)
add_test(NAME test_mesh_mgmt_client_config COMMAND test_mesh_mgmt_client_config)
set_tests_properties(test_mesh_mgmt_client_config PROPERTIES TIMEOUT 60)

# Host ACE typed RPC service Configurator validates against production
# MMP service encoder. Dynamic DataBind ownership never enters P2P receive/send.
add_library(mesh_mgmt_service_config STATIC
  "${mesh_src}/mesh_mgmt_service_config.c")
target_include_directories(mesh_mgmt_service_config PUBLIC "${mesh_src}")
target_link_libraries(mesh_mgmt_service_config PUBLIC mgmt_agent_runtime
  PRIVATE Salts::DataBind)
add_executable(test_mesh_mgmt_service_config
  "${mesh_tests}/test_mesh_mgmt_service_config.c")
set_property(TARGET test_mesh_mgmt_service_config PROPERTY LINKER_LANGUAGE CXX)
target_link_libraries(test_mesh_mgmt_service_config PRIVATE
  mesh_mgmt_service_config Salts::TinyTest)
add_test(NAME test_mesh_mgmt_service_config COMMAND test_mesh_mgmt_service_config)
add_executable(test_mesh_mgmt_service_config_cpp
  "${mesh_tests}/test_mesh_mgmt_service_config_cpp.cpp")
set_property(TARGET test_mesh_mgmt_service_config_cpp PROPERTY LINKER_LANGUAGE CXX)
target_link_libraries(test_mesh_mgmt_service_config_cpp PRIVATE mesh_mgmt_service_config)
add_test(NAME test_mesh_mgmt_service_config_cpp COMMAND test_mesh_mgmt_service_config_cpp)
set_tests_properties(test_mesh_mgmt_service_config_cpp PROPERTIES TIMEOUT 60)

set_tests_properties(test_mesh_mgmt_service_config PROPERTIES TIMEOUT 60)

add_executable(test_mesh_mgmt_destination_policy
  "${mesh_tests}/test_mesh_mgmt_destination_policy.c")
set_property(TARGET test_mesh_mgmt_destination_policy PROPERTY LINKER_LANGUAGE CXX)
target_link_libraries(test_mesh_mgmt_destination_policy PRIVATE
  mgmt_agent_runtime Salts::TinyTest)
add_test(NAME test_mesh_mgmt_destination_policy COMMAND test_mesh_mgmt_destination_policy)
set_tests_properties(test_mesh_mgmt_destination_policy PROPERTIES TIMEOUT 60)
# Exact native SG Host final-owner with a production signed Noise/MMP
# Router + ClientPool Runtime, not a standalone raw P2P Owner or fake READY.
add_executable(test_mesh_mgmt_sg_runtime
  "${mesh_tests}/test_mesh_mgmt_sg_runtime.c")
set_property(TARGET test_mesh_mgmt_sg_runtime PROPERTY LINKER_LANGUAGE CXX)
target_link_libraries(test_mesh_mgmt_sg_runtime PRIVATE
  mgmt_agent_runtime p2p_node_core Salts::CNet Salts::TinyTest)
add_test(NAME test_mesh_mgmt_sg_runtime COMMAND test_mesh_mgmt_sg_runtime)
set_tests_properties(test_mesh_mgmt_sg_runtime PROPERTIES TIMEOUT 90)

# 2 and 4 independent SG final signed MMP ClientPools on 3/5 native
# workers (including one acceptor): exact physical Manager, per-final
# exclusive Lease, wrong-owner denial and checked Stop/Destroy.
add_executable(test_mesh_mgmt_sg_multi_runtime
  "${mesh_tests}/test_mesh_mgmt_sg_multi_runtime.c")
set_property(TARGET test_mesh_mgmt_sg_multi_runtime PROPERTY LINKER_LANGUAGE CXX)
target_link_libraries(test_mesh_mgmt_sg_multi_runtime PRIVATE
  mgmt_agent_runtime p2p_node_core Salts::CNet Salts::TinyTest)
add_test(NAME test_mesh_mgmt_sg_multi_runtime
  COMMAND test_mesh_mgmt_sg_multi_runtime)
set_tests_properties(test_mesh_mgmt_sg_multi_runtime PROPERTIES TIMEOUT 120)

# The compatibility entry point must compile too; linking/running shared mesh
# still requires the complete root build.
add_library(mgmt_mesh_bridge_compile OBJECT "${mesh_src}/mesh_mgmt_agent_runtime_mesh.c")
target_include_directories(mgmt_mesh_bridge_compile PRIVATE "${TURBOP2P_SOURCE_DIR}/mesh/include")
target_link_libraries(mgmt_mesh_bridge_compile PRIVATE mgmt_agent_runtime)
add_executable(test_mesh_mgmt_cnet_runtime "${mesh_tests}/test_mesh_mgmt_cnet_runtime.c")
set_property(TARGET test_mesh_mgmt_cnet_runtime PROPERTY LINKER_LANGUAGE CXX)
target_link_libraries(test_mesh_mgmt_cnet_runtime PRIVATE mgmt_agent_runtime mesh_mgmt_client_config mesh_mgmt_service_config Salts::TinyTest)
add_test(NAME test_mesh_mgmt_cnet_runtime COMMAND test_mesh_mgmt_cnet_runtime)
set_tests_properties(test_mesh_mgmt_cnet_runtime PROPERTIES TIMEOUT 60)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  target_compile_definitions(test_mesh_mgmt_cnet_runtime PRIVATE MESH_MGMT_RUNTIME_TEST_WRAP)
  target_link_options(test_mesh_mgmt_cnet_runtime PRIVATE
    "-Wl,--wrap=cnet_client_stop" "-Wl,--wrap=p2p_destroy_v2")
endif()

# Opt-in REAL released TurboWasm SDK gate. Unlike the ordinary native
# Salts/CNet foundation closure, this builds an import-free wasm32 guest,
# executes its actual instructions, and asserts the precise call budget.
# Missing packages, compiler or guest tooling are fatal, never skipped.
option(P2P_TURBOWASM_SDK_GATE
  "Compile and execute the real TurboWasm prestaged guest against installed SDK" OFF)
if(P2P_TURBOWASM_SDK_GATE)
  if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    message(FATAL_ERROR "P2P_TURBOWASM_SDK_GATE requires the Linux restricted execution backend")
  endif()
  if(NOT DEFINED ENV{TURBOWASM_ROOT} OR
     NOT IS_DIRECTORY "$ENV{TURBOWASM_ROOT}")
    message(FATAL_ERROR
      "P2P_TURBOWASM_SDK_GATE requires TURBOWASM_ROOT from released TurboWasm.Native")
  endif()
  find_package(TurboWasm CONFIG REQUIRED
    PATHS "$ENV{TURBOWASM_ROOT}"
    NO_DEFAULT_PATH)
  if(NOT TARGET TurboWasm::Runtime)
    message(FATAL_ERROR
      "TurboWasm.Native must export TurboWasm::Runtime")
  endif()
  include(MeshPrestagedWasmGuest)
  set(_guest_failure
    "${CMAKE_CURRENT_BINARY_DIR}/mesh_execution_failure.wasm")
  set(_guest_success
    "${CMAKE_CURRENT_BINARY_DIR}/mesh_execution_success.wasm")
  turbop2p_add_raw_wasm_guest(
    mesh_wasm_failure_guest
    SOURCE "${mesh_tests}/data/execution_guest.c"
    OUTPUT "${_guest_failure}")
  turbop2p_add_raw_wasm_guest(
    mesh_wasm_success_guest
    SOURCE "${mesh_tests}/data/execution_success_guest.c"
    OUTPUT "${_guest_success}")
  foreach(kind IN ITEMS input input_oob input_unknown io output output_failed output_oob)
    set(_guest_${kind} "${CMAKE_CURRENT_BINARY_DIR}/mesh_execution_${kind}.wasm")
    turbop2p_add_raw_wasm_guest(mesh_wasm_${kind}_guest
      SOURCE "${mesh_tests}/data/execution_${kind}_guest.c"
      OUTPUT "${_guest_${kind}}")
  endforeach()
  add_executable(test_mesh_mgmt_execution_runner_sdk
    "${mesh_tests}/test_mesh_mgmt_execution_runner.c"
    "${mesh_src}/mesh_mgmt_execution_runner.c")
  set_property(TARGET test_mesh_mgmt_execution_runner_sdk
    PROPERTY LINKER_LANGUAGE CXX)
  add_dependencies(test_mesh_mgmt_execution_runner_sdk
    mesh_wasm_failure_guest mesh_wasm_success_guest
    mesh_wasm_input_guest mesh_wasm_input_oob_guest mesh_wasm_input_unknown_guest
    mesh_wasm_io_guest mesh_wasm_output_guest mesh_wasm_output_failed_guest mesh_wasm_output_oob_guest)
  target_compile_definitions(test_mesh_mgmt_execution_runner_sdk PRIVATE
    MESH_TEST_EXECUTION_WASM="${_guest_failure}"
    MESH_TEST_EXECUTION_SUCCESS_WASM="${_guest_success}"
    MESH_TEST_EXECUTION_INPUT_WASM="${_guest_input}"
    MESH_TEST_EXECUTION_INPUT_OOB_WASM="${_guest_input_oob}"
    MESH_TEST_EXECUTION_INPUT_UNKNOWN_WASM="${_guest_input_unknown}"
    MESH_TEST_EXECUTION_IO_WASM="${_guest_io}"
    MESH_TEST_EXECUTION_OUTPUT_WASM="${_guest_output}"
    MESH_TEST_EXECUTION_OUTPUT_FAILED_WASM="${_guest_output_failed}"
    MESH_TEST_EXECUTION_OUTPUT_OOB_WASM="${_guest_output_oob}")
  target_include_directories(test_mesh_mgmt_execution_runner_sdk PRIVATE
    "${mesh_src}")
  target_link_libraries(test_mesh_mgmt_execution_runner_sdk PRIVATE
    foundation Salts::TinyTest OpenSSL::Crypto Salts::Core
    TurboWasm::Runtime)
  add_test(NAME test_mesh_mgmt_execution_runner_sdk
    COMMAND test_mesh_mgmt_execution_runner_sdk)
  set_tests_properties(test_mesh_mgmt_execution_runner_sdk
    PROPERTIES TIMEOUT 30)

  # True production composition, not a duplicated test-only implementation.
  # Caller submits signed COMMAND_REQUEST on its normal owner; CMeta's
  # single worker performs synchronous durable Store + TurboWasm guest work,
  # and SPSC Egress alone communicates back to the original owner.
  add_executable(mesh-execution-worker-sdk
    "${TURBOP2P_SOURCE_DIR}/mesh/examples/mesh_execution_worker_main.c"
    "${mesh_src}/mesh_mgmt_execution_process.c"
    "${mesh_src}/mesh_mgmt_execution_linux_sandbox.c"
    "${mesh_src}/mesh_mgmt_execution_runner.c")
  target_include_directories(mesh-execution-worker-sdk PRIVATE "${mesh_src}")
  target_link_libraries(mesh-execution-worker-sdk PRIVATE
    foundation Salts::Core OpenSSL::Crypto TurboWasm::Runtime)
  set_property(TARGET mesh-execution-worker-sdk PROPERTY LINKER_LANGUAGE CXX)
  add_executable(mesh-execution-wrong-worker-sdk "${mesh_tests}/data/execution_wrong_worker.c")
  add_library(mesh_execution_node_sdk STATIC
    "${mesh_src}/mesh_mgmt_execution_process.c"
    "${mesh_src}/mesh_mgmt_execution_linux_sandbox.c"
    "${mesh_src}/mesh_mgmt_execution_runner.c"
    "${mesh_src}/mesh_mgmt_execution_store.c"
    "${mesh_src}/mesh_mgmt_execution_inbox.c"
    "${mesh_src}/mesh_mgmt_execution_ack_delivery.c"
    "${mesh_src}/mesh_control_durable_outbox.c"
    "${mesh_src}/mesh_mgmt_execution_orchestrator.c"
    "${mesh_src}/mesh_mgmt_execution_object_broker.c"
    "${mesh_src}/mesh_mgmt_execution_service.c"
    "${mesh_src}/mesh_mgmt_execution_worker.c"
    "${mesh_src}/mesh_mgmt_execution_egress.c"
    "${mesh_src}/mesh_mgmt_execution_sender.c"
    "${mesh_src}/mesh_mgmt_execution_node.c")
  target_compile_definitions(mesh_execution_node_sdk PRIVATE MESH_EXECUTION_LINUX_PROCESS=1)
  target_include_directories(mesh_execution_node_sdk PUBLIC "${mesh_src}")
  target_link_libraries(mesh_execution_node_sdk PUBLIC
    mgmt_agent_runtime foundation Salts::Core
    Salts::Core OpenSSL::Crypto TurboWasm::Runtime)
  add_executable(test_mesh_mgmt_execution_node_sdk
    "${mesh_tests}/test_mesh_mgmt_execution_node.c")
  set_property(TARGET test_mesh_mgmt_execution_node_sdk
    PROPERTY LINKER_LANGUAGE CXX)
  add_dependencies(test_mesh_mgmt_execution_node_sdk
    mesh_wasm_failure_guest mesh_wasm_success_guest
    mesh-execution-worker-sdk mesh-execution-wrong-worker-sdk)
  target_compile_definitions(test_mesh_mgmt_execution_node_sdk PRIVATE
    MESH_TEST_EXECUTION_WASM="${_guest_failure}"
    MESH_TEST_EXECUTION_SUCCESS_WASM="${_guest_success}"
    MESH_TEST_EXECUTION_WORKER="$<TARGET_FILE:mesh-execution-worker-sdk>"
    MESH_TEST_EXECUTION_WRONG_WORKER="$<TARGET_FILE:mesh-execution-wrong-worker-sdk>")
  target_link_libraries(test_mesh_mgmt_execution_node_sdk PRIVATE
    mesh_execution_node_sdk Salts::TinyTest)
  add_test(NAME test_mesh_mgmt_execution_node_sdk
    COMMAND test_mesh_mgmt_execution_node_sdk)
  set_tests_properties(test_mesh_mgmt_execution_node_sdk PROPERTIES TIMEOUT 45)

  # Deterministic fault injection at the production RESULT sender's native
  # terminal boundary. A single TEST transport stub controls only the async
  # completion; the actual Sender, SPSC Egress, canonical MMP wire codec and
  # immutable command identities are linked unchanged. No fake Worker or SDK.
  add_executable(test_mesh_mgmt_execution_sender_terminal_sdk
    "${mesh_tests}/test_mesh_mgmt_execution_sender_terminal.c"
    "${mesh_src}/mesh_mgmt_execution_sender.c"
    "${mesh_src}/mesh_mgmt_execution_egress.c")
  set_property(TARGET test_mesh_mgmt_execution_sender_terminal_sdk
    PROPERTY LINKER_LANGUAGE CXX)
  target_include_directories(test_mesh_mgmt_execution_sender_terminal_sdk
    PRIVATE "${mesh_src}"
            "${TURBOP2P_SOURCE_DIR}/p2p/include"
            "${TURBOP2P_SOURCE_DIR}/p2p/src")
  target_link_libraries(test_mesh_mgmt_execution_sender_terminal_sdk PRIVATE
    foundation Salts::TinyTest Salts::Core OpenSSL::Crypto)
  add_test(NAME test_mesh_mgmt_execution_sender_terminal_sdk
    COMMAND test_mesh_mgmt_execution_sender_terminal_sdk)
  set_tests_properties(test_mesh_mgmt_execution_sender_terminal_sdk
    PROPERTIES TIMEOUT 30)

  # Genuine 3/5 NativeIO SG worker Host with 2/4 independent Final Owner
  # MMP signed ClientPools plus remote Production Execution Node/Worker,
  # prestaged TurboWasm guest and durable Store (NOT a forged RESULT).
  add_executable(test_mesh_mgmt_sg_multi_execution_runtime_sdk
    "${mesh_tests}/test_mesh_mgmt_sg_multi_runtime.c")
  set_property(TARGET test_mesh_mgmt_sg_multi_execution_runtime_sdk
    PROPERTY LINKER_LANGUAGE CXX)
  add_dependencies(test_mesh_mgmt_sg_multi_execution_runtime_sdk
    mesh_wasm_success_guest mesh-execution-worker-sdk)
  target_compile_definitions(test_mesh_mgmt_sg_multi_execution_runtime_sdk PRIVATE
    MESH_SG_REAL_EXECUTION=1
    MESH_TEST_EXECUTION_SUCCESS_WASM="${_guest_success}"
    MESH_TEST_EXECUTION_WORKER="$<TARGET_FILE:mesh-execution-worker-sdk>")
  target_link_libraries(test_mesh_mgmt_sg_multi_execution_runtime_sdk PRIVATE
    mesh_execution_node_sdk mgmt_agent_runtime p2p_node_core
    Salts::CNet Salts::TinyTest)
  add_test(NAME test_mesh_mgmt_sg_multi_execution_runtime_sdk
    COMMAND test_mesh_mgmt_sg_multi_execution_runtime_sdk)
  set_tests_properties(test_mesh_mgmt_sg_multi_execution_runtime_sdk
    PROPERTIES TIMEOUT 180)
endif()
