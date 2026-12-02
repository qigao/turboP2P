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

if(TURBOP2P_ENABLE_FLOWMQ_IPC)
  message(FATAL_ERROR "The Mesh FlowMQ provider requires its split-SDK migration")
endif()

if(BUILD_TESTS)
  enable_testing()
endif()
# CMake implements WINDOWS_EXPORT_ALL_SYMBOLS for MS-compatible toolchains.
# Mesh DLLs also share internal functions when linked with the MinGW driver.
if(MINGW)
  add_link_options("$<$<BOOL:$<TARGET_PROPERTY:WINDOWS_EXPORT_ALL_SYMBOLS>>:LINKER:--export-all-symbols>")
endif()
add_subdirectory(vendor/monocypher)
add_subdirectory(vendor/croar)
add_subdirectory(vendor/uthash)
add_subdirectory(p2p)
add_subdirectory(tunnel)
if(TURBOP2P_BUILD_MESH)
  add_subdirectory(mesh)
endif()
if(TURBOP2P_BUILD_TURBORAFT_M3 AND NOT TARGET mesh_namespace_raft)
  message(FATAL_ERROR "TURBOP2P_BUILD_TURBORAFT_M3 requires Mesh and MeshObject")
endif()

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
