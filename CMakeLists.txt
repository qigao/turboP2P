cmake_minimum_required(VERSION 3.27)
project(TurboP2P VERSION 1.0.0 LANGUAGES C CXX)

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")
list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
include(CMakeOptions.cmake)
include(Sanitizers)
include(SaltsDependencies)
find_package(OpenSSL REQUIRED)

# Explicit product boundary during the split-SDK migration. The legacy Mesh
# target cannot be linked to the new P2P lifecycle. Never resolve old SDKs.
if(TURBOP2P_BUILD_MESH OR TURBOP2P_BUILD_TURBORAFT_M3 OR TURBOP2P_ENABLE_FLOWMQ_IPC)
  message(FATAL_ERROR "Mesh/CHttp and optional Mesh providers require their split-SDK migration; this checkpoint builds P2P and Tunnel")
endif()

if(BUILD_TESTS)
  enable_testing()
endif()
add_subdirectory(vendor/monocypher)
add_subdirectory(vendor/croar)
add_subdirectory(vendor/uthash)
add_subdirectory(p2p)
add_subdirectory(tunnel)

include(CMakePackageConfigHelpers)
configure_package_config_file(
  "${CMAKE_CURRENT_SOURCE_DIR}/cmake/TurboP2PConfig.cmake.in"
  "${CMAKE_CURRENT_BINARY_DIR}/TurboP2PConfig.cmake"
  INSTALL_DESTINATION lib/cmake/TurboP2P)
write_basic_package_version_file(
  "${CMAKE_CURRENT_BINARY_DIR}/TurboP2PConfigVersion.cmake"
  VERSION ${PROJECT_VERSION} COMPATIBILITY SameMajorVersion)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/TurboP2PConfig.cmake"
              "${CMAKE_CURRENT_BINARY_DIR}/TurboP2PConfigVersion.cmake"
        DESTINATION lib/cmake/TurboP2P)
install(EXPORT TurboP2PTargets FILE TurboP2PTargets.cmake
        NAMESPACE TurboP2P:: DESTINATION lib/cmake/TurboP2P)
