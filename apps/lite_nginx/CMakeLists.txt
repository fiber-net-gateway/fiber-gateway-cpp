add_library(lite_nginx_config STATIC
    "${CMAKE_CURRENT_LIST_DIR}/src/config/ConfigLoader.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/src/config/Lexer.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/src/config/Parser.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/src/config/PathResolve.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/src/config/Semantic.cpp")
target_include_directories(lite_nginx_config PUBLIC "${CMAKE_CURRENT_LIST_DIR}/src")
target_link_libraries(lite_nginx_config PUBLIC fiber_lib)
set_target_properties(lite_nginx_config PROPERTIES FOLDER "apps/lite_nginx")
if (FIBER_ENABLE_LTO AND FIBER_IPO_SUPPORTED)
    set_property(TARGET lite_nginx_config PROPERTY INTERPROCEDURAL_OPTIMIZATION TRUE)
endif()

add_library(lite_nginx_core STATIC
    "${CMAKE_CURRENT_LIST_DIR}/src/app/App.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/src/logging/AccessLogger.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/src/logging/AccessLogScriptExtension.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/src/logging/LoggingBuilder.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/src/proxy/ProxyHandler.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/src/runtime/DnsService.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/src/runtime/HttpScriptServices.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/src/runtime/RequestBodyLimiter.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/src/runtime/RuntimeBuilder.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/src/runtime/ServerLauncher.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/src/static_file/FileThreadPool.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/src/static_file/MimeTypes.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/src/static_file/StaticFileHandler.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/src/static_file/TpFile.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/src/upstream/ConnectionPool.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/src/upstream/UpstreamConnection.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/src/upstream/UpstreamRegistry.cpp")
target_include_directories(lite_nginx_core PUBLIC "${CMAKE_CURRENT_LIST_DIR}/src")
target_link_libraries(lite_nginx_core
    PUBLIC fiber_lib lite_nginx_config fiber::http_compression)
target_compile_definitions(lite_nginx_core PRIVATE
    FIBER_LITE_NGINX_SOURCE_DIR="${CMAKE_CURRENT_LIST_DIR}")
set_target_properties(lite_nginx_core PROPERTIES FOLDER "apps/lite_nginx")
if (FIBER_ENABLE_LTO AND FIBER_IPO_SUPPORTED)
    set_property(TARGET lite_nginx_core PROPERTY INTERPROCEDURAL_OPTIMIZATION TRUE)
endif()

fiber_add_app(lite_nginx
    SOURCES
        "${CMAKE_CURRENT_LIST_DIR}/src/main.cpp"
    LIBRARIES
        lite_nginx_core)

if (FIBER_BUILD_TESTS AND (GTest_FOUND OR TARGET GTest::gtest_main))
    include(GoogleTest)

    # Test-only zlib 1.3.2 reference objects backing support/ZlibReference.h.
    include("${CMAKE_CURRENT_LIST_DIR}/../../cmake/FiberZlibReference.cmake")
    fiber_add_zlib_reference()

    add_executable(lite_nginx_tests
        "${CMAKE_CURRENT_LIST_DIR}/tests/LiteNginxConfigTest.cpp"
        "${CMAKE_CURRENT_LIST_DIR}/tests/LiteNginxRuntimeTest.cpp"
        "${CMAKE_CURRENT_LIST_DIR}/tests/StaticFileTest.cpp")
    target_link_libraries(lite_nginx_tests PRIVATE lite_nginx_core fiber_zlib_reference_objects GTest::gtest_main)
    target_include_directories(lite_nginx_tests PRIVATE "${CMAKE_CURRENT_LIST_DIR}/src")
    target_compile_definitions(lite_nginx_tests PRIVATE
        FIBER_LITE_NGINX_SOURCE_DIR="${CMAKE_CURRENT_LIST_DIR}")
    set_target_properties(lite_nginx_tests PROPERTIES FOLDER "apps/lite_nginx")
    fiber_link_runtime_allocator(lite_nginx_tests)
    if (FIBER_ENABLE_LTO AND FIBER_IPO_SUPPORTED)
        set_property(TARGET lite_nginx_tests PROPERTY INTERPROCEDURAL_OPTIMIZATION TRUE)
    endif()
    gtest_discover_tests(lite_nginx_tests)
endif()
