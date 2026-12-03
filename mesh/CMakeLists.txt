# Base Mesh is a production shared library, not an application facade.
# Shared crypto, certificate verification and canonical TLV primitives are
# independent of MMP frame/session/router/agent, HTTP and Wasm runtime.
add_library(mesh SHARED
  src/mesh.c
  src/mesh_multi_network.c
  src/mesh_flow_ruleset.c
  src/mesh_flow_runtime.c
  src/mesh_mgmt_crypto.c
  src/mesh_wire_tlv.c
  src/mesh_mgmt_identity.c
  src/mesh_service_scope.c
  src/mesh_service_authority.c
)
add_library(TurboP2P::Mesh ALIAS mesh)
target_compile_definitions(mesh PRIVATE MESH_BUILDING_LIBRARY)
target_include_directories(mesh
  PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
         $<INSTALL_INTERFACE:include>
  PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(mesh PUBLIC TurboP2P::P2P
  PRIVATE Salts::Core Salts::Crypto OpenSSL::Crypto monocypher)
if(WIN32)
  target_link_libraries(mesh PRIVATE ws2_32)
  set_target_properties(mesh PROPERTIES WINDOWS_EXPORT_ALL_SYMBOLS ON)
endif()
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  target_link_options(mesh PRIVATE "LINKER:--no-undefined")
endif()
set_target_properties(mesh PROPERTIES
  LINKER_LANGUAGE CXX FOLDER mesh VERSION 1.0.0 SOVERSION 1 EXPORT_NAME Mesh)
install(TARGETS mesh EXPORT TurboP2PTargets
  LIBRARY DESTINATION lib ARCHIVE DESTINATION lib RUNTIME DESTINATION bin)
install(DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/include/" DESTINATION include
  FILES_MATCHING PATTERN "*.h")

if(BUILD_TESTS)
  function(turbop2p_add_mesh_native_test test_name library)
    add_executable(${test_name} tests/${test_name}.c)
    target_include_directories(${test_name} PRIVATE src tests)
    target_link_libraries(${test_name} PRIVATE
      ${library} Salts::Core Salts::Crypto Salts::TinyTest)
    set_target_properties(${test_name} PROPERTIES LINKER_LANGUAGE CXX FOLDER mesh/tests)
    add_test(NAME ${test_name} COMMAND ${test_name})
    set_tests_properties(${test_name} PROPERTIES TIMEOUT 300)
  endfunction()
  turbop2p_add_mesh_native_test(test_mesh_paths TurboP2P::Mesh)
endif()

# Independent data-path modules. Their dependencies describe actual source
# ownership, not a bundle of every upper-layer application. Media needs both
# stream and object data; the execution broker needs object storage.
function(turbop2p_add_mesh_data_library target export_name)
  add_library(${target} SHARED ${ARGN})
  add_library(TurboP2P::${export_name} ALIAS ${target})
  target_include_directories(${target} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
  if(WIN32)
    set_target_properties(${target} PROPERTIES WINDOWS_EXPORT_ALL_SYMBOLS ON)
  endif()
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_link_options(${target} PRIVATE "LINKER:--no-undefined")
  endif()
  set_target_properties(${target} PROPERTIES
    LINKER_LANGUAGE CXX FOLDER mesh VERSION 1.0.0 SOVERSION 1
    EXPORT_NAME ${export_name})
  install(TARGETS ${target} EXPORT TurboP2PTargets
    LIBRARY DESTINATION lib ARCHIVE DESTINATION lib RUNTIME DESTINATION bin)
endfunction()

if(TURBOP2P_BUILD_MESH_ROUTING)
  turbop2p_add_mesh_data_library(mesh_routing MeshRouting src/mesh_routing.c)
  target_compile_definitions(mesh_routing PRIVATE MESH_ROUTING_BUILDING_LIBRARY)
  target_link_libraries(mesh_routing PUBLIC TurboP2P::Mesh PRIVATE Salts::Core)
  if(BUILD_TESTS)
    target_link_libraries(test_mesh_paths PRIVATE TurboP2P::MeshRouting)
    target_compile_definitions(test_mesh_paths PRIVATE MESH_TEST_ROUTING=1)
  endif()
endif()

# The current TCN2 VPN-aware management document composes this profile.
# Base Mesh itself has no dependency on MeshVpn.
if(TURBOP2P_BUILD_MESH_VPN OR TURBOP2P_BUILD_MESH_MANAGEMENT OR TURBOP2P_BUILD_MESH_COMPUTE)
  turbop2p_add_mesh_data_library(mesh_vpn MeshVpn src/mesh_vpn_profile.c)
  target_compile_definitions(mesh_vpn PRIVATE MESH_VPN_BUILDING_LIBRARY)
  target_link_libraries(mesh_vpn PUBLIC TurboP2P::Mesh)
  if(BUILD_TESTS)
    turbop2p_add_mesh_native_test(test_mesh_multi_network TurboP2P::MeshVpn)
  endif()
endif()

if(TURBOP2P_BUILD_MESH_STREAM OR TURBOP2P_BUILD_MESH_MEDIA OR
   TURBOP2P_BUILD_MESH_MANAGEMENT OR TURBOP2P_BUILD_MESH_COMPUTE)
  # Shared reliable Record owner; no Stream or Management dependency.
  turbop2p_add_mesh_data_library(mesh_record MeshRecord src/mesh_record_carrier.c)
  target_link_libraries(mesh_record PUBLIC TurboP2P::Mesh PRIVATE Salts::Core)
endif()

if(TURBOP2P_BUILD_MESH_STREAM OR TURBOP2P_BUILD_MESH_MEDIA)
  turbop2p_add_mesh_data_library(mesh_stream MeshStream
    src/mesh_stream_bind.c
    src/mesh_transport_secure.c
    src/mesh_transport_endpoint_registry.c
    src/mesh_stream_cnet_adapter.c
    src/mesh_stream_codec.c
    src/mesh_stream_session.c
    src/mesh_stream_transport.c
    src/mesh_stream_channel.c
    src/mesh_stream_registry.c
    src/mesh_stream_data.c
    src/mesh_stream_multisource.c
    src/mesh_stream_source_selector.c)
  target_link_libraries(mesh_stream PUBLIC TurboP2P::Mesh
    PRIVATE TurboP2P::MeshRecord Salts::Core Salts::CNet Salts::Crypto)
  if(BUILD_TESTS)
    if(TARGET mesh_routing)
      target_link_libraries(test_mesh_paths PRIVATE TurboP2P::MeshStream)
      target_compile_definitions(test_mesh_paths PRIVATE MESH_TEST_ROUTED_STREAM=1)
    endif()
    foreach(test_name IN ITEMS
        test_mesh_stream_bind
        test_mesh_stream_channel
        test_mesh_stream_registry
        test_mesh_stream_transport
        test_mesh_stream_data
        test_mesh_stream_source_selector)
      turbop2p_add_mesh_native_test(${test_name} TurboP2P::MeshStream)
    endforeach()
    # Move existing native CNet/TLS stream fixtures from the source-only
    # foundation to the actual stream shared library. No new test executable
    # semantics and no parallel duplicate run.
    foreach(test_name IN ITEMS
        test_mesh_stream_cnet
        test_mesh_stream_cnet_bind
        test_mesh_stream_cnet_channel
        test_mesh_stream_cnet_registry)
      turbop2p_add_mesh_native_test(${test_name} TurboP2P::MeshStream)
      target_link_libraries(${test_name} PRIVATE Salts::CNet)
      if(NOT test_name STREQUAL "test_mesh_stream_cnet")
        target_link_libraries(${test_name} PRIVATE OpenSSL::SSL)
      endif()
      target_compile_definitions(${test_name} PRIVATE
        MESH_TEST_TLS_CERT_FILE="${CMAKE_CURRENT_SOURCE_DIR}/tests/data/cnet-server-cert.pem"
        MESH_TEST_TLS_CA_FILE="${CMAKE_CURRENT_SOURCE_DIR}/tests/data/cnet-ca-cert.pem"
        MESH_TEST_TLS_KEY_FILE="${CMAKE_CURRENT_SOURCE_DIR}/tests/data/cnet-server-key.pem")
      set_tests_properties(${test_name} PROPERTIES TIMEOUT 60)
    endforeach()
  endif()
endif()

if(TURBOP2P_BUILD_MESH_OBJECT OR TURBOP2P_BUILD_MESH_MEDIA OR TURBOP2P_BUILD_MESH_COMPUTE)
  turbop2p_add_mesh_data_library(mesh_object MeshObject
    src/m3_object_manifest.c
    src/m3_repair_plan.c
    src/m3_chunk_store.c
    src/m3_namespace_local_store.c
    src/m3_namespace_raft_command.c
    src/m3_namespace_read_index.c
    src/m3_object_snapshot.c
    src/m3_object_transfer.c
    src/mesh_release.c)
  target_link_libraries(mesh_object PRIVATE Salts::Core Salts::Crypto OpenSSL::Crypto)
  if(TARGET mesh_stream)
    target_sources(mesh_object PRIVATE src/m3_chunk_stream.c src/m3_chunk_receipt.c)
    target_link_libraries(mesh_object PRIVATE TurboP2P::MeshStream)
  endif()
  if(BUILD_TESTS)
    foreach(test_name IN ITEMS test_m3_namespace_local_store test_m3_object_snapshot test_m3_repair_plan test_mesh_release)
      turbop2p_add_mesh_native_test(${test_name} TurboP2P::MeshObject)
    endforeach()
  endif()
endif()

if(TURBOP2P_BUILD_TURBORAFT_M3 AND TARGET mesh_object)
  find_package(xxHash CONFIG REQUIRED)
  find_package(TurboRaft 0.3.2 EXACT CONFIG REQUIRED
    PATHS "$ENV{TURBORAFT_ROOT}" NO_DEFAULT_PATH NO_CMAKE_FIND_ROOT_PATH)
  add_library(mesh_namespace_raft STATIC src/m3_namespace_raft_adapter.c)
  target_include_directories(mesh_namespace_raft PRIVATE src)
  target_link_libraries(mesh_namespace_raft
    PUBLIC TurboP2P::MeshObject TurboRaft::Service TurboRaft::WalStorage
    PRIVATE Salts::Core Salts::Crypto)
  set_target_properties(mesh_namespace_raft PROPERTIES FOLDER "mesh/internal")
  if(BUILD_TESTS)
    turbop2p_add_mesh_native_test(test_m3_namespace_raft_wal mesh_namespace_raft)
    turbop2p_add_mesh_native_test(test_m3_raft_cluster mesh_namespace_raft)
    target_link_libraries(test_m3_raft_cluster PRIVATE
      TurboRaft::SnapshotSender TurboRaft::SnapshotReceiver TurboRaft::CNet)
    target_compile_definitions(test_m3_raft_cluster PRIVATE
      M3_RAFT_TLS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/data/flowmq_tls")
  endif()
endif()

if(TURBOP2P_BUILD_MESH_MEDIA)
  turbop2p_add_mesh_data_library(mesh_media MeshMedia
    src/mesh_media_index.c
    src/mesh_media_playlist.c
    src/mesh_stream_media_pull.c
    src/mesh_stream_media_pull_multisource.c)
  target_link_libraries(mesh_media PUBLIC TurboP2P::MeshStream TurboP2P::MeshObject
    PRIVATE Salts::Core Salts::Crypto)
  if(BUILD_TESTS)
    foreach(test_name IN ITEMS
        test_mesh_media_index
        test_mesh_media_playlist
        test_mesh_stream_media_pull
        test_mesh_stream_media_pull_multisource)
      turbop2p_add_mesh_native_test(${test_name} TurboP2P::MeshMedia)
    endforeach()
  endif()
endif()

if(NOT TURBOP2P_BUILD_MESH_MANAGEMENT AND NOT TURBOP2P_BUILD_MESH_COMPUTE)
  return()
endif()

# Management owns authenticated MMP, policy, discovery and the administrative
# wire contract, including execution grants/results/explicit unsupported replies.
# It does not own a guest engine, object store or compute worker.
find_package(Chttp 0.1.8 EXACT CONFIG REQUIRED
  PATHS "$ENV{CHTTP_ROOT}" NO_DEFAULT_PATH NO_CMAKE_FIND_ROOT_PATH)

if(TARGET mesh_object)
  add_library(mesh_gateway_chttp STATIC
    src/m3_gateway_chttp.c src/m3_gateway_mesh_read.c src/m3_gateway_sigv4.c)
  target_link_libraries(mesh_gateway_chttp PRIVATE TurboP2P::MeshObject
    CHttp::App CHttp::Server CMeta::CMeta Salts::Core Salts::Crypto OpenSSL::Crypto)
  set_target_properties(mesh_gateway_chttp PROPERTIES FOLDER mesh)
  if(TARGET mesh_namespace_raft)
    target_sources(mesh_gateway_chttp PRIVATE src/m3_gateway_chttp_raft_put.c)
    target_link_libraries(mesh_gateway_chttp PRIVATE mesh_namespace_raft)
    target_compile_definitions(mesh_gateway_chttp PUBLIC M3_GATEWAY_HAS_RAFT=1)
  endif()
  if(BUILD_TESTS)
    turbop2p_add_mesh_native_test(test_m3_gateway_sigv4 mesh_gateway_chttp)
    target_link_libraries(test_m3_gateway_sigv4 PRIVATE OpenSSL::Crypto)
    turbop2p_add_mesh_native_test(test_m3_gateway_chttp mesh_gateway_chttp)
    target_link_libraries(test_m3_gateway_chttp PRIVATE
      TurboP2P::MeshObject CHttp::App CHttp::Client OpenSSL::Crypto)
    target_compile_definitions(test_m3_gateway_chttp PRIVATE
      M3_GATEWAY_TEST_TLS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/data/flowmq_tls")
    set_tests_properties(test_m3_gateway_chttp PROPERTIES TIMEOUT 60)
    if(TARGET test_m3_raft_cluster)
      target_link_libraries(test_m3_raft_cluster PRIVATE mesh_gateway_chttp CHttp::App CHttp::Client OpenSSL::Crypto)
      target_compile_definitions(test_m3_raft_cluster PRIVATE
        M3_GATEWAY_TEST_TLS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/data/flowmq_tls")
    endif()
  endif()
endif()

turbop2p_add_mesh_data_library(mesh_management MeshManagement
  src/mesh_mgmt_codec.c
  src/mesh_mgmt_envelope.c
  src/mesh_mgmt_session.c
  src/mesh_mgmt_replay.c
  src/mesh_mgmt_execution_wire.c
  src/mesh_mgmt_execution.c
  src/mesh_mgmt_execution_ack.c
  src/mesh_mgmt_execution_artifact.c
  src/mesh_mgmt_execution_result.c
  src/mesh_mgmt_dispatch.c
  src/mesh_mgmt_execution_consumer.c
  src/mesh_mgmt_execution_response_consumer.c
  src/mesh_mgmt_execution_rpc_registry.c
  src/mesh_mgmt_execution_rpc_control.c
  src/mesh_mgmt_transport.c
  src/mesh_mgmt_connection.c
  src/mesh_mgmt_peer.c
  src/mesh_mgmt_peer_signer.c
  src/mesh_mgmt_association.c
  src/mesh_mgmt_cnet_peer.c
  src/mesh_control_primitives.c
  src/mesh_control_agent_sync.c
  src/mesh_control_agent.c
  src/mesh_control_agent_service.c
  src/mesh_control_agent_runtime.c
  src/mesh_network_reconciler.c
  src/mesh_control_channel.c
  src/mesh_control_document.c
  src/mesh_control_state.c
  src/mesh_control_policy.c
  src/mesh_control_reconciler.c
  src/mesh_control_owner.c
  src/mesh_control_checkpoint.c
  src/mesh_control_checkpoint_store.c
  src/mesh_control_wal.c
  src/mesh_control_wal_worker.c
  src/mesh_control_durable_outbox.c
  src/mesh_control_durable_outbox_worker.c
  src/mesh_control_controller_session.c
  src/mesh_control_agent_http_client.c
  src/mesh_control_controller_chttp.c
  src/mesh_control_status.c
  src/mesh_control_mmp.c
  src/mesh_control_outbox.c
  src/mesh_mgmt_agent_runtime.c
  src/mesh_mgmt_agent_router.c
  src/mesh_mgmt_endpoint_pool.c
  src/mesh_mgmt_endpoint_record.c
  src/mesh_mgmt_endpoint_publisher.c
  src/mesh_mgmt_service_record.c
  src/mesh_mgmt_service_catalog.c
  src/mesh_mgmt_service_publisher.c
  src/mesh_mgmt_p2p_adapter.c
  src/mesh_mgmt_p2p_peer.c
  src/mesh_mgmt_p2p_security.c
  src/mesh_mgmt_execution_disabled_responder.c
  src/mesh_mgmt_agent_runtime_mesh.c)
target_include_directories(mesh_management PRIVATE
  ${PROJECT_SOURCE_DIR}/p2p/src
  ${PROJECT_SOURCE_DIR}/vendor/uthash/src
  ${PROJECT_SOURCE_DIR}/vendor/croar)
target_link_libraries(mesh_management PUBLIC TurboP2P::Mesh
  PRIVATE TurboP2P::MeshVpn TurboP2P::MeshRecord Salts::Core Salts::CNet Salts::Crypto CMeta::CMeta CMeta::CSTL
          OpenSSL::Crypto monocypher CHttp::Client CHttp::App)
if(WIN32)
  target_link_libraries(mesh_management PRIVATE ws2_32)
endif()

# Service ticket control metadata composes two independent modules. Stream
# remains usable without Management, and Management never links Stream.
if(TARGET mesh_stream)
  turbop2p_add_mesh_data_library(mesh_service_control MeshServiceControl
    src/mesh_stream_mgmt_ticket.c
    src/mesh_service_control_runtime.c
    src/mesh_service_stream_control.c
    src/mesh_service_access.c)
  target_link_libraries(mesh_service_control PUBLIC
    TurboP2P::MeshManagement TurboP2P::MeshStream
    PRIVATE Salts::Core Salts::CNet CMeta::CSTL)
  if(TARGET mesh_object)
    # Optional application composition; base CAS/Stream/Management owners
    # remain independently usable. No dependency from ServiceControl to Object.
    target_sources(mesh_object PRIVATE
      src/m3_chunk_stream_sender.c src/m3_repair_batch.c src/m3_repair_remote.c src/m3_repair_control.c src/m3_object_pull_client.c src/m3_object_named_read.c)
    target_link_libraries(mesh_object PRIVATE TurboP2P::MeshServiceControl Salts::CNet CMeta::CSTL)
    target_sources(mesh_gateway_chttp PRIVATE src/m3_gateway_chttp_pull.c)
    target_link_libraries(mesh_gateway_chttp PRIVATE TurboP2P::MeshServiceControl)
  endif()
endif()

if(BUILD_TESTS)
  set(mesh_native_tests
      test_mesh_control_agent_sync test_mesh_control_durable_outbox
      test_mesh_control_durable_outbox_worker test_mesh_control_controller_session
      test_mesh_control_primitives
      test_mesh_control_mmp
      test_mesh_control_channel
      test_mesh_control_document
      test_mesh_control_policy
      test_mesh_control_state
      test_mesh_control_reconciler
      test_mesh_control_owner
      test_mesh_control_checkpoint
      test_mesh_control_status
      test_mesh_control_wal
      test_mesh_control_wal_worker
      test_mesh_control_checkpoint_store test_mesh_control_agent_service)
  foreach(test_name IN LISTS mesh_native_tests)
    turbop2p_add_mesh_native_test(${test_name} TurboP2P::MeshManagement)
  endforeach()
  # This existing integration test combines a real Management CNet peer
  # with the Stream TLS fixture. Link both actual production libraries;
  # neither production library acquires a dependency on the other.
  if(TARGET mesh_stream)
    if(TARGET mesh_routing)
      # The composed fixture directly includes ServiceControl's internal
      # Runtime/Router headers (CNet and CSTL), just like the ticket fixture.
      target_link_libraries(test_mesh_paths PRIVATE
        TurboP2P::MeshServiceControl Salts::CNet CMeta::CSTL)
      target_compile_definitions(test_mesh_paths PRIVATE MESH_TEST_ROUTED_MANAGEMENT=1)
      if(TARGET mesh_object)
        target_link_libraries(test_mesh_paths PRIVATE TurboP2P::MeshObject
          mesh_gateway_chttp CHttp::App CHttp::Client)
        if(TARGET mesh_namespace_raft)
          target_link_libraries(test_mesh_paths PRIVATE mesh_namespace_raft)
        endif()
        target_compile_definitions(test_mesh_paths PRIVATE MESH_TEST_ROUTED_OBJECT=1
          M3_GATEWAY_TEST_TLS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/data/flowmq_tls")
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
          # Export only the test executable's narrowly scoped fsync fault
          # injector to the real shared SDK / MeshObject calls.
          target_link_options(test_mesh_paths PRIVATE "LINKER:--export-dynamic-symbol=fsync")
        endif()
      endif()
    endif()
    turbop2p_add_mesh_native_test(test_mesh_stream_mgmt_ticket TurboP2P::MeshServiceControl)
    target_link_libraries(test_mesh_stream_mgmt_ticket PRIVATE Salts::CNet CMeta::CSTL)
    turbop2p_add_mesh_native_test(test_mesh_mgmt_cnet_tls_policy TurboP2P::MeshManagement)
    target_link_libraries(test_mesh_mgmt_cnet_tls_policy PRIVATE
      TurboP2P::MeshStream Salts::CNet OpenSSL::SSL)
    target_compile_definitions(test_mesh_mgmt_cnet_tls_policy PRIVATE
      MESH_TEST_TLS_CERT_FILE="${CMAKE_CURRENT_SOURCE_DIR}/tests/data/cnet-server-cert.pem"
      MESH_TEST_TLS_CA_FILE="${CMAKE_CURRENT_SOURCE_DIR}/tests/data/cnet-ca-cert.pem"
      MESH_TEST_TLS_KEY_FILE="${CMAKE_CURRENT_SOURCE_DIR}/tests/data/cnet-server-key.pem")
    set_tests_properties(test_mesh_mgmt_cnet_tls_policy PROPERTIES TIMEOUT 60)
  endif()
  target_link_libraries(test_mesh_control_agent_service PRIVATE CHttp::Client)
  target_link_libraries(test_mesh_control_controller_session PRIVATE CHttp::Client CHttp::App OpenSSL::Crypto)
  target_compile_definitions(test_mesh_control_controller_session PRIVATE
    MESH_TEST_CERTIFICATE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/data/flowmq_tls")
endif()

if(NOT TURBOP2P_BUILD_MESH_COMPUTE)
  return()
endif()

# Compute consumes the management protocol and object primitives. Only this
# optional runtime and its isolated worker resolve TurboWasm.
set(ENV{SALTSCORE_ROOT} "$ENV{SALTS_CNET_ROOT}")
find_package(TurboWasm CONFIG REQUIRED
  PATHS "$ENV{TURBOWASM_ROOT}" NO_DEFAULT_PATH NO_CMAKE_FIND_ROOT_PATH)
turbop2p_add_mesh_data_library(mesh_compute MeshCompute
  src/mesh_mgmt_execution_runner.c
  src/mesh_mgmt_execution_store.c
  src/mesh_mgmt_execution_artifact_checkpoint.c
  src/mesh_mgmt_execution_inbox.c
  src/mesh_mgmt_execution_ack_delivery.c
  src/mesh_mgmt_execution_orchestrator.c
  src/mesh_mgmt_execution_service.c
  src/mesh_mgmt_execution_worker.c
  src/mesh_mgmt_execution_egress.c
  src/mesh_mgmt_execution_sender.c
  src/mesh_mgmt_execution_node.c
  src/mesh_mgmt_execution_object_broker.c)
target_link_libraries(mesh_compute PUBLIC TurboP2P::MeshManagement TurboP2P::MeshObject
  PRIVATE Salts::Core Salts::CNet Salts::Crypto CMeta::CMeta CMeta::CSTL
          OpenSSL::Crypto TurboWasm::Runtime)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  target_compile_definitions(mesh_compute PRIVATE MESH_EXECUTION_LINUX_PROCESS=1)
  target_sources(mesh_compute PRIVATE src/mesh_mgmt_execution_process.c
                                      src/mesh_mgmt_execution_linux_sandbox.c)
  # Standalone trusted helper does not load the P2P/Mesh shared library,
  # nor retain its keys, journal, sockets or event-loop state.
  add_executable(mesh-execution-worker examples/mesh_execution_worker_main.c
    src/mesh_mgmt_execution_process.c src/mesh_mgmt_execution_linux_sandbox.c
    src/mesh_mgmt_execution_runner.c src/mesh_mgmt_execution.c
    src/mesh_mgmt_execution_result.c src/mesh_mgmt_execution_wire.c
    src/mesh_mgmt_codec.c src/mesh_wire_tlv.c src/mesh_mgmt_crypto.c)
  target_include_directories(mesh-execution-worker PRIVATE src)
  target_link_libraries(mesh-execution-worker PRIVATE
    Salts::Core OpenSSL::Crypto monocypher TurboWasm::Runtime)
  set_target_properties(mesh-execution-worker PROPERTIES LINKER_LANGUAGE CXX)
  install(TARGETS mesh-execution-worker RUNTIME DESTINATION bin)
endif()

if(BUILD_TESTS)
  set(mesh_compute_tests test_mesh_mgmt_execution_runner
      test_mesh_mgmt_execution_store test_mesh_mgmt_execution_orchestrator
      test_mesh_mgmt_sg_multi_runtime)
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    list(APPEND mesh_compute_tests test_mesh_mgmt_execution_node
      test_mesh_mgmt_execution_ack_reconnect)
  else()
    list(APPEND mesh_compute_tests test_mesh_mgmt_execution_node_unsupported)
  endif()
  foreach(test_name IN LISTS mesh_compute_tests)
    turbop2p_add_mesh_native_test(${test_name} TurboP2P::MeshCompute)
  endforeach()
  include(MeshPrestagedWasmGuest)
  set(mesh_execution_guest "${CMAKE_CURRENT_BINARY_DIR}/execution_guest.wasm")
  set(mesh_execution_success_guest "${CMAKE_CURRENT_BINARY_DIR}/execution_success_guest.wasm")
  turbop2p_add_raw_wasm_guest(mesh_execution_guest
    SOURCE "${CMAKE_CURRENT_SOURCE_DIR}/tests/data/execution_guest.c"
    OUTPUT "${mesh_execution_guest}")
  turbop2p_add_raw_wasm_guest(mesh_execution_success_guest
    SOURCE "${CMAKE_CURRENT_SOURCE_DIR}/tests/data/execution_success_guest.c"
    OUTPUT "${mesh_execution_success_guest}")
  foreach(kind IN ITEMS input input_oob input_unknown io output output_failed output_oob object object_artifact)
    set(mesh_execution_${kind}_guest "${CMAKE_CURRENT_BINARY_DIR}/execution_${kind}_guest.wasm")
    turbop2p_add_raw_wasm_guest(mesh_execution_${kind}_guest
      SOURCE "${CMAKE_CURRENT_SOURCE_DIR}/tests/data/execution_${kind}_guest.c"
      OUTPUT "${mesh_execution_${kind}_guest}")
  endforeach()
  add_dependencies(test_mesh_mgmt_execution_runner mesh_execution_guest mesh_execution_success_guest
    mesh_execution_input_guest mesh_execution_input_oob_guest mesh_execution_input_unknown_guest
    mesh_execution_io_guest mesh_execution_output_guest mesh_execution_output_failed_guest mesh_execution_output_oob_guest)
  target_link_libraries(test_mesh_mgmt_execution_runner PRIVATE TurboWasm::Runtime)
  target_compile_definitions(test_mesh_mgmt_execution_runner PRIVATE
    MESH_TEST_EXECUTION_WASM="${mesh_execution_guest}"
    MESH_TEST_EXECUTION_SUCCESS_WASM="${mesh_execution_success_guest}"
    MESH_TEST_EXECUTION_INPUT_WASM="${mesh_execution_input_guest}"
    MESH_TEST_EXECUTION_INPUT_OOB_WASM="${mesh_execution_input_oob_guest}"
    MESH_TEST_EXECUTION_INPUT_UNKNOWN_WASM="${mesh_execution_input_unknown_guest}"
    MESH_TEST_EXECUTION_IO_WASM="${mesh_execution_io_guest}"
    MESH_TEST_EXECUTION_OUTPUT_WASM="${mesh_execution_output_guest}"
    MESH_TEST_EXECUTION_OUTPUT_FAILED_WASM="${mesh_execution_output_failed_guest}"
    MESH_TEST_EXECUTION_OUTPUT_OOB_WASM="${mesh_execution_output_oob_guest}")
  target_link_libraries(test_mesh_mgmt_execution_runner PRIVATE OpenSSL::Crypto)
  add_dependencies(test_mesh_mgmt_execution_orchestrator mesh_execution_success_guest)
  target_link_libraries(test_mesh_mgmt_execution_orchestrator PRIVATE CMeta::CSTL CMeta::CMeta)
  target_compile_definitions(test_mesh_mgmt_execution_orchestrator PRIVATE
    MESH_TEST_EXECUTION_SUCCESS_WASM="${mesh_execution_success_guest}")
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  add_dependencies(test_mesh_mgmt_execution_node mesh_execution_guest mesh_execution_success_guest)
  target_compile_definitions(test_mesh_mgmt_execution_node PRIVATE
    MESH_TEST_EXECUTION_WASM="${mesh_execution_guest}"
    MESH_TEST_EXECUTION_SUCCESS_WASM="${mesh_execution_success_guest}")
  target_link_libraries(test_mesh_mgmt_execution_node PRIVATE CMeta::CSTL CMeta::CMeta)
  add_dependencies(test_mesh_mgmt_execution_ack_reconnect mesh_execution_object_artifact_guest)
  target_compile_definitions(test_mesh_mgmt_execution_ack_reconnect PRIVATE
    MESH_TEST_EXECUTION_OBJECT_WASM="${mesh_execution_object_artifact_guest}")
  target_link_libraries(test_mesh_mgmt_execution_ack_reconnect PRIVATE
    CMeta::CSTL CMeta::CMeta Salts::CNet TurboP2P::P2P OpenSSL::Crypto)
    add_executable(test_mesh_mgmt_execution_process tests/test_mesh_mgmt_execution_process.c)
    target_include_directories(test_mesh_mgmt_execution_process PRIVATE src tests)
    target_link_libraries(test_mesh_mgmt_execution_process PRIVATE TurboP2P::MeshCompute Salts::Core Salts::TinyTest OpenSSL::Crypto)
    set_target_properties(test_mesh_mgmt_execution_process PROPERTIES LINKER_LANGUAGE CXX)
    add_executable(mesh-execution-sandbox-probe tests/data/execution_sandbox_probe.c
      src/mesh_mgmt_execution_linux_sandbox.c)
    target_include_directories(mesh-execution-sandbox-probe PRIVATE src)
    foreach(mode IN ITEMS 1 2 3)
      add_executable(mesh-execution-fault-${mode} tests/data/execution_process_fault.c)
      target_compile_definitions(mesh-execution-fault-${mode} PRIVATE MESH_PROCESS_FAULT_MODE=${mode})
    endforeach()
    add_dependencies(test_mesh_mgmt_execution_process mesh-execution-worker
      mesh-execution-sandbox-probe mesh-execution-fault-1 mesh-execution-fault-2
      mesh-execution-fault-3 mesh_execution_guest mesh_execution_success_guest mesh_execution_input_guest mesh_execution_io_guest mesh_execution_object_guest)
    target_compile_definitions(test_mesh_mgmt_execution_process PRIVATE
      MESH_TEST_EXECUTION_WORKER="$<TARGET_FILE:mesh-execution-worker>"
      MESH_TEST_EXECUTION_SANDBOX_PROBE="$<TARGET_FILE:mesh-execution-sandbox-probe>"
      MESH_TEST_EXECUTION_HANG_WORKER="$<TARGET_FILE:mesh-execution-fault-1>"
      MESH_TEST_EXECUTION_CRASH_WORKER="$<TARGET_FILE:mesh-execution-fault-2>"
      MESH_TEST_EXECUTION_OUTPUT_WORKER="$<TARGET_FILE:mesh-execution-fault-3>"
      MESH_TEST_EXECUTION_WASM="${mesh_execution_guest}"
      MESH_TEST_EXECUTION_SUCCESS_WASM="${mesh_execution_success_guest}"
      MESH_TEST_EXECUTION_INPUT_WASM="${mesh_execution_input_guest}"
      MESH_TEST_EXECUTION_IO_WASM="${mesh_execution_io_guest}"
      MESH_TEST_EXECUTION_OBJECT_WASM="${mesh_execution_object_guest}")
    add_test(NAME test_mesh_mgmt_execution_process COMMAND test_mesh_mgmt_execution_process)
    set_tests_properties(test_mesh_mgmt_execution_process PROPERTIES TIMEOUT 60)
    add_executable(mesh-execution-wrong-worker tests/data/execution_wrong_worker.c)
    add_dependencies(test_mesh_mgmt_execution_node mesh-execution-worker mesh-execution-wrong-worker)
    target_compile_definitions(test_mesh_mgmt_execution_node PRIVATE
      MESH_TEST_EXECUTION_WORKER="$<TARGET_FILE:mesh-execution-worker>"
      MESH_TEST_EXECUTION_WRONG_WORKER="$<TARGET_FILE:mesh-execution-wrong-worker>")
    add_dependencies(test_mesh_mgmt_execution_ack_reconnect mesh-execution-worker)
    target_compile_definitions(test_mesh_mgmt_execution_ack_reconnect PRIVATE
      MESH_TEST_EXECUTION_WORKER="$<TARGET_FILE:mesh-execution-worker>")
    add_dependencies(test_mesh_mgmt_sg_multi_runtime mesh_execution_success_guest mesh-execution-worker)
    target_compile_definitions(test_mesh_mgmt_sg_multi_runtime PRIVATE
      MESH_SG_REAL_EXECUTION=1
      MESH_TEST_EXECUTION_SUCCESS_WASM="${mesh_execution_success_guest}"
      MESH_TEST_EXECUTION_WORKER="$<TARGET_FILE:mesh-execution-worker>")
  else()
    target_link_libraries(test_mesh_mgmt_execution_node_unsupported PRIVATE CMeta::CSTL)
  endif()
  target_include_directories(test_mesh_mgmt_sg_multi_runtime PRIVATE
    ${PROJECT_SOURCE_DIR}/p2p/src ${PROJECT_SOURCE_DIR}/vendor/uthash/src
    ${PROJECT_SOURCE_DIR}/vendor/croar)
  target_link_libraries(test_mesh_mgmt_sg_multi_runtime PRIVATE
    CMeta::CSTL CMeta::CMeta Salts::CNet TurboP2P::P2P)
endif()
