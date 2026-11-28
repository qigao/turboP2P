# Real library lifecycle regression, linked to the production shared target.
# The foundation suite retains the lower-level and link-wrap fault cases.
add_executable(test_p2p_cnet_lifecycle test_p2p_cnet_lifecycle.c)
target_include_directories(test_p2p_cnet_lifecycle PRIVATE
  ../src
  "${CMAKE_CURRENT_SOURCE_DIR}/../../vendor/uthash/src"
  "${CMAKE_CURRENT_SOURCE_DIR}/../../vendor/croar")
target_link_libraries(test_p2p_cnet_lifecycle PRIVATE
  TurboP2P::P2P Salts::Core Salts::CNet CMeta::CMeta Salts::TinyTest)
set_target_properties(test_p2p_cnet_lifecycle PROPERTIES
  LINKER_LANGUAGE CXX FOLDER p2p/tests)
add_test(NAME test_p2p_cnet_lifecycle COMMAND test_p2p_cnet_lifecycle)
set_tests_properties(test_p2p_cnet_lifecycle PROPERTIES TIMEOUT 60)
