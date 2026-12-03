include(NoiseC)
turbo_p2p_configure_noise_c()

# One production CNet source closure; no legacy transport or discovery owner.
add_library(p2p SHARED
  src/api/p2p_api.c
  src/api/p2p_dht_api.c
  src/api/p2p_file_api.c
  src/api/p2p_lifecycle_api.c
  src/api/p2p_loop_api.c
  src/api/p2p_peer_api.c
  src/api/p2p_security_api.c
  src/cache/p2p_cache.c
  src/core/cnet_sg_ace.c
  src/core/cnet_transport.c
  src/core/connection.c
  src/core/file.c
  src/core/node_cnet.c
  src/core/node_network.c
  src/core/node_state.c
  src/core/peer.c
  src/core/peer_cnet.c
  src/core/peer_table.c
  src/core/vivaldi.c
  src/crypto/p2p_crypto.c
  src/dht/kademlia.c
  src/dht/kademlia_rpc.c
  src/protocol/handlers.c
  src/protocol/handlers_transfer.c
  src/protocol/message.c
  src/security/p2p_cnet_admission.c
  src/security/p2p_cookie.c
  src/security/p2p_key_worker.c
  src/security/p2p_noise_backend.c
  src/security/p2p_private_key_executor.c
  src/transfer/bitmap.c
  src/transfer/dirscan.c
  src/transfer/receiver.c
  src/transfer/sender.c
  src/transfer/sha256.c
  src/transfer/transfer.c
)
add_library(TurboP2P::P2P ALIAS p2p)
target_compile_definitions(p2p PRIVATE SHARED_CXX)
target_include_directories(p2p
  PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
         $<INSTALL_INTERFACE:include/p2p>
  PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(p2p
  PRIVATE Salts::Core Salts::CNet Salts::Crypto CMeta::CMeta
          OpenSSL::Crypto monocypher TurboP2P::NoiseProtocol roaring uthash)
if(WIN32)
  target_link_libraries(p2p PRIVATE ws2_32)
  set_target_properties(p2p PROPERTIES WINDOWS_EXPORT_ALL_SYMBOLS ON)
else()
  target_link_libraries(p2p PRIVATE m)
endif()
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  target_link_options(p2p PRIVATE "LINKER:--no-undefined")
endif()
set_target_properties(p2p PROPERTIES
  LINKER_LANGUAGE CXX FOLDER p2p VERSION 1.0.0 SOVERSION 1 EXPORT_NAME P2P)

install(TARGETS p2p EXPORT TurboP2PTargets
        LIBRARY DESTINATION lib ARCHIVE DESTINATION lib RUNTIME DESTINATION bin)
install(DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/include/" DESTINATION include/p2p
        FILES_MATCHING PATTERN "*.h")
install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/THIRD_PARTY_NOTICES.md"
        DESTINATION share/turbo-p2p)
if(BUILD_TESTS)
  add_subdirectory(tests)
endif()
if(TURBOP2P_BUILD_FUZZERS)
  target_compile_options(noise_protocol PRIVATE -fsanitize=fuzzer-no-link,address)
  add_subdirectory(fuzz)
endif()
