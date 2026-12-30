cmake_minimum_required(VERSION 4.1)

include(cmake/SelectToolchain.cmake)

project(fiber)

# Export compile_commands.json in every build tree (clang-tidy via ./run_tidy.sh).
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

set(FIBER_DEPS_DIR "${CMAKE_CURRENT_LIST_DIR}/temp/_deps" CACHE PATH "Shared deps source cache directory")
set(FETCHCONTENT_BASE_DIR "${CMAKE_BINARY_DIR}/_deps" CACHE PATH "FetchContent per-build directory")
option(FIBER_FETCH_DEPS "Allow CMake to download third-party dependencies" ON)
option(FIBER_USE_JEMALLOC "Link final executables against jemalloc" OFF)
option(FIBER_ENABLE_UDP_GSO "Compile Linux UDP GSO support when available" ON)
option(FIBER_ENABLE_UDP_GRO "Compile Linux UDP GRO support when available" ON)
option(FIBER_FORCE_TIMERFD_POLLER "Force the Linux Poller to use timerfd timeouts" OFF)
option(FIBER_ENABLE_BENCHMARK_TRACE "Enable benchmark-only hot-path trace counters" OFF)
option(FIBER_ENABLE_QLOG "Enable QUIC/HTTP3 QLog event tracing" OFF)
option(FIBER_BUILD_APPS "Build multi-file applications under apps/" ON)
option(FIBER_BUILD_NACOS "Build the reusable fiber::nacos component" ${FIBER_BUILD_APPS})
option(FIBER_BUILD_CAT "Build the reusable fiber::cat component" ${FIBER_BUILD_APPS})
option(FIBER_BUILD_PROMETHEUS "Build the reusable fiber::prometheus component" ${FIBER_BUILD_APPS})
option(FIBER_BUILD_HTTP_COMPRESSION "Build the reusable HTTP gzip response writer" ${FIBER_BUILD_APPS})
option(FIBER_BUILD_CAT_DEMO "Build the CAT client demo" OFF)
option(FIBER_BUILD_PROMETHEUS_BENCHMARK "Build the Prometheus record-path benchmark" OFF)
option(FIBER_BUILD_QUIC_INTEROP
    "Build the quic-interop-runner endpoint binaries under tests/interop/" OFF)

include(cmake/Deps.cmake)
include(cmake/CompilerChecks.cmake)
include(cmake/FiberProtobuf.cmake)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
fiber_validate_cxx_toolchain()
fiber_detect_epoll_pwait2_syscall()
fiber_detect_udp_gso()
fiber_detect_udp_gro()

# libFuzzer harnesses under fuzz/ (fuzz/README.md). A fuzz build is its own
# build tree: every fiber target (not the third-party deps above, so coverage
# feedback stays on our code) gets ASan + UBSan and libFuzzer coverage
# instrumentation, and LTO is forced off.
option(FIBER_BUILD_FUZZERS "Build libFuzzer harnesses under fuzz/ (Clang; instruments fiber targets)" OFF)
if (FIBER_BUILD_FUZZERS)
    if (NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "FIBER_BUILD_FUZZERS requires Clang (libFuzzer)")
    endif()
    set(FIBER_ENABLE_LTO OFF CACHE BOOL "Enable LTO/IPO for fiber targets" FORCE)
    if (FIBER_USE_LIBCXX)
        message(WARNING "FIBER_BUILD_FUZZERS with FIBER_USE_LIBCXX: distribution libFuzzer runtimes are "
                        "usually built against libstdc++ and fail to link; configure with FIBER_USE_LIBCXX=OFF")
    endif()
    add_compile_options(-fsanitize=address,undefined,fuzzer-no-link -fno-sanitize-recover=undefined
                        -fno-omit-frame-pointer -g)
    add_link_options(-fsanitize=address,undefined)
endif()

set(FIBER_GENERATED_INCLUDE_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated")
configure_file(cmake/FiberPlatformConfig.h.in
    "${FIBER_GENERATED_INCLUDE_DIR}/fiber/FiberPlatformConfig.h")

file(GLOB_RECURSE CPP_SRC_LIST CONFIGURE_DEPENDS ${CMAKE_CURRENT_LIST_DIR}/src/*.cpp)

# HTTP compression is optional. Keep it out of fiber_lib so applications can
# exclude it entirely via FIBER_BUILD_HTTP_COMPRESSION=OFF.
list(REMOVE_ITEM CPP_SRC_LIST
    "${CMAKE_CURRENT_LIST_DIR}/src/http/GzipResponseWriter.cpp")
if (NOT FIBER_ENABLE_QLOG)
    # QLog tracing is optional. Exclude its sources when FIBER_ENABLE_QLOG=OFF.
    list(REMOVE_ITEM CPP_SRC_LIST
        "${CMAKE_CURRENT_LIST_DIR}/src/quic/QuicQlog.cpp"
        "${CMAKE_CURRENT_LIST_DIR}/src/quic/QuicQlogFileSink.cpp")
endif()

add_library(fiber_lib STATIC ${CPP_SRC_LIST})
add_library(fiber_allocator INTERFACE)
add_library(fiber_stdlib INTERFACE)
target_include_directories(fiber_lib
    PUBLIC
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_LIST_DIR}/include>"
        "$<INSTALL_INTERFACE:include>"
    PRIVATE
        ${CMAKE_CURRENT_LIST_DIR}/src
        ${FIBER_GENERATED_INCLUDE_DIR})
# 10 §10: fiber_lib links crypto only; the ssl library is test-side (the
# BoringSSL differential peers in tests/ link it below).
target_link_libraries(fiber_lib PUBLIC boringssl::crypto)
target_compile_definitions(fiber_lib
    PUBLIC
        FIBER_ENABLE_BENCHMARK_TRACE=$<BOOL:${FIBER_ENABLE_BENCHMARK_TRACE}>
        FIBER_ENABLE_QLOG=$<BOOL:${FIBER_ENABLE_QLOG}>
    PRIVATE
        _GNU_SOURCE
        FIBER_HAVE_UDP_SEGMENT=$<BOOL:${FIBER_HAVE_UDP_SEGMENT}>
        FIBER_HAVE_UDP_GRO=$<BOOL:${FIBER_HAVE_UDP_GRO}>)
set(FIBER_CLANG_CONSTEXPR_STEPS "16777216" CACHE STRING
    "Clang constexpr evaluator step limit for compile-time generated tables")
target_compile_options(fiber_lib PRIVATE
    "$<$<COMPILE_LANG_AND_ID:CXX,Clang,AppleClang>:-fconstexpr-steps=${FIBER_CLANG_CONSTEXPR_STEPS}>")
if (FIBER_USE_LIBCXX)
    if (FIBER_STDLIB_LINK_OPTIONS)
        target_link_options(fiber_stdlib INTERFACE ${FIBER_STDLIB_LINK_OPTIONS})
    endif()
    if (FIBER_STDLIB_LINK_LIBRARIES)
        target_link_libraries(fiber_stdlib INTERFACE ${FIBER_STDLIB_LINK_LIBRARIES})
    endif()
    target_link_libraries(fiber_lib PUBLIC fiber_stdlib)
endif()

if (FIBER_USE_JEMALLOC)
    set(FIBER_JEMALLOC_TARGET "")
    find_package(jemalloc CONFIG QUIET)
    if (TARGET jemalloc::jemalloc)
        set(FIBER_JEMALLOC_TARGET jemalloc::jemalloc)
    elseif (TARGET jemalloc)
        set(FIBER_JEMALLOC_TARGET jemalloc)
    endif()

    if (NOT FIBER_JEMALLOC_TARGET)
        find_package(PkgConfig QUIET)
        if (PkgConfig_FOUND)
            pkg_check_modules(JEMALLOC QUIET IMPORTED_TARGET jemalloc)
            if (TARGET PkgConfig::JEMALLOC)
                set(FIBER_JEMALLOC_TARGET PkgConfig::JEMALLOC)
            endif()
        endif()
    endif()

    if (NOT FIBER_JEMALLOC_TARGET)
        find_library(FIBER_JEMALLOC_LIBRARY NAMES jemalloc)
        if (FIBER_JEMALLOC_LIBRARY)
            add_library(fiber_jemalloc UNKNOWN IMPORTED)
            set_target_properties(fiber_jemalloc PROPERTIES
                IMPORTED_LOCATION "${FIBER_JEMALLOC_LIBRARY}")
            set(FIBER_JEMALLOC_TARGET fiber_jemalloc)
        endif()
    endif()

    if (NOT FIBER_JEMALLOC_TARGET AND FIBER_FETCH_DEPS)
        fiber_prepare_jemalloc_target()
        if (TARGET fiber_jemalloc)
            set(FIBER_JEMALLOC_TARGET fiber_jemalloc)
        endif()
    endif()

    if (NOT FIBER_JEMALLOC_TARGET)
        message(FATAL_ERROR
            "FIBER_USE_JEMALLOC=ON but jemalloc was not found. "
            "Install jemalloc or enable FIBER_FETCH_DEPS=ON to download it automatically.")
    endif()

    target_link_libraries(fiber_allocator INTERFACE ${FIBER_JEMALLOC_TARGET})
    if (UNIX AND NOT APPLE)
        target_link_options(fiber_allocator INTERFACE -Wl,--no-as-needed)
    endif()
endif()

function(fiber_link_runtime_allocator target_name)
    target_link_libraries(${target_name} PRIVATE fiber_allocator)
    if (TARGET fiber_jemalloc_ep)
        add_dependencies(${target_name} fiber_jemalloc_ep)
    endif()
endfunction()

include(cmake/FiberExecutable.cmake)

option(FIBER_ENABLE_LTO "Enable LTO/IPO for fiber targets" ON)
option(FIBER_ALLOW_GCC_LTO "Allow LTO/IPO when building with GCC" OFF)
set(FIBER_IPO_SUPPORTED FALSE)
if (FIBER_ENABLE_LTO)
    if (CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND NOT FIBER_ALLOW_GCC_LTO)
        message(STATUS
            "Disabling IPO/LTO for GCC builds by default to avoid unstable "
            "lto-wrapper failures when linking fiber_lib. "
            "Set FIBER_ALLOW_GCC_LTO=ON to override.")
    else()
        include(CheckIPOSupported)
        check_ipo_supported(RESULT FIBER_IPO_SUPPORTED OUTPUT FIBER_IPO_ERROR)
        if (FIBER_IPO_SUPPORTED)
            set_property(TARGET fiber_lib PROPERTY INTERPROCEDURAL_OPTIMIZATION TRUE)
        else()
            message(STATUS "IPO/LTO not supported: ${FIBER_IPO_ERROR}")
        endif()
    endif()
endif()

if (FIBER_BUILD_HTTP_COMPRESSION)
    add_library(fiber_http_compression STATIC
        "${CMAKE_CURRENT_LIST_DIR}/src/http/GzipResponseWriter.cpp")
    target_include_directories(fiber_http_compression
        PUBLIC
            "$<BUILD_INTERFACE:${CMAKE_CURRENT_LIST_DIR}/include>"
            "$<INSTALL_INTERFACE:include>")
    target_link_libraries(fiber_http_compression PUBLIC fiber_lib)
    set_target_properties(fiber_http_compression PROPERTIES FOLDER "fiber/http")
    if (FIBER_ENABLE_LTO AND FIBER_IPO_SUPPORTED)
        set_property(TARGET fiber_http_compression PROPERTY INTERPROCEDURAL_OPTIMIZATION TRUE)
    endif()
    add_library(fiber::http_compression ALIAS fiber_http_compression)
endif()

option(FIBER_BUILD_EXAMPLES "Build simple demo examples" ON)

option(FIBER_BUILD_TESTS "Build tests" ON)
if(FIBER_BUILD_TESTS)
    find_package(GTest QUIET)
    if (NOT GTest_FOUND)
        if (FIBER_FETCH_DEPS)
            include(FetchContent)
            set(FETCHCONTENT_UPDATES_DISCONNECTED ON)
            fiber_use_cached_content(googletest)
            FetchContent_Declare(
                googletest
                URL "${FIBER_GOOGLETEST_URL}"
                URL_HASH "SHA256=${FIBER_GOOGLETEST_SHA256}"
                SOURCE_DIR "${FIBER_DEPS_DIR}/googletest-src"
            )
            set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
            FetchContent_MakeAvailable(googletest)
        else()
            message(STATUS "GoogleTest not found. Set FIBER_FETCH_DEPS=ON or install GTest to build tests.")
        endif()
    endif()
    if (GTest_FOUND OR TARGET GTest::gtest_main)
        if (CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
            if (TARGET gtest)
                target_compile_options(gtest PRIVATE -Wno-character-conversion)
            endif()
            if (TARGET gtest_main)
                target_compile_options(gtest_main PRIVATE -Wno-character-conversion)
            endif()
        endif()

        enable_testing()
        find_package(Python3 QUIET COMPONENTS Interpreter)
        if (Python3_Interpreter_FOUND)
            add_test(NAME fiber_run_tidy_check COMMAND "${Python3_EXECUTABLE}"
                "${CMAKE_CURRENT_LIST_DIR}/tests/RunTidyTest.py")
        endif()
        file(GLOB FIBER_TEST_SOURCES CONFIGURE_DEPENDS
            "${CMAKE_CURRENT_LIST_DIR}/tests/*Test.cpp")
        list(SORT FIBER_TEST_SOURCES)
        if (NOT FIBER_BUILD_HTTP_COMPRESSION)
            # The gzip writer tests require the optional writer target.
            list(REMOVE_ITEM FIBER_TEST_SOURCES
                "${CMAKE_CURRENT_LIST_DIR}/tests/GzipResponseWriterTest.cpp")
        endif()
        if (NOT FIBER_ENABLE_QLOG)
            list(REMOVE_ITEM FIBER_TEST_SOURCES
                "${CMAKE_CURRENT_LIST_DIR}/tests/QuicQlogTest.cpp")
        endif()
        if (FIBER_TEST_SOURCES)
            add_executable(fiber_tests ${FIBER_TEST_SOURCES}
                "${CMAKE_CURRENT_LIST_DIR}/tests/interop/InteropCommon.cpp")
            target_include_directories(fiber_tests PRIVATE ${CMAKE_CURRENT_LIST_DIR}/src)
            # boringssl::ssl is deliberately NOT in fiber_lib (10 §10): the
            # differential peers driven from these tests are its only consumer.
            target_link_libraries(fiber_tests PRIVATE fiber_lib GTest::gtest_main boringssl::ssl)
            if (FIBER_BUILD_HTTP_COMPRESSION)
                target_link_libraries(fiber_tests PRIVATE fiber_http_compression)
            endif()
            # Differential oracle: version-controlled zlib 1.3.2 sources
            # compiled with a fiber_test_zlib_ symbol prefix.
            include(cmake/FiberZlibReference.cmake)
            fiber_add_zlib_reference()
            target_link_libraries(fiber_tests PRIVATE fiber_zlib_reference_objects)
            fiber_link_runtime_allocator(fiber_tests)
            if (FIBER_ENABLE_LTO AND FIBER_IPO_SUPPORTED)
                set_property(TARGET fiber_tests PROPERTY INTERPROCEDURAL_OPTIMIZATION TRUE)
            endif()
            include(GoogleTest)
            gtest_discover_tests(fiber_tests)
            # Anti-regression (10 §10): no <openssl/ssl.h> under src/ or
            # include/ — keeps fiber_lib's link surface crypto-only.
            add_test(NAME fiber_ssl_free_check COMMAND bash
                    "${CMAKE_CURRENT_LIST_DIR}/scripts/check_ssl_free.sh")
        else()
            message(STATUS "No tests found under tests/*. Tests may be archived under temp/.")
        endif()

        if (EXISTS "${CMAKE_CURRENT_LIST_DIR}/tests/http2_hpack_probe.cpp")
            add_executable(http2_hpack_probe
                "${CMAKE_CURRENT_LIST_DIR}/tests/http2_hpack_probe.cpp")
            target_include_directories(http2_hpack_probe PRIVATE ${CMAKE_CURRENT_LIST_DIR}/src)
            target_link_libraries(http2_hpack_probe PRIVATE fiber_lib)
            fiber_link_runtime_allocator(http2_hpack_probe)
            if (FIBER_ENABLE_LTO AND FIBER_IPO_SUPPORTED)
                set_property(TARGET http2_hpack_probe PROPERTY INTERPROCEDURAL_OPTIMIZATION TRUE)
            endif()
        endif()
    endif()
endif()

# quic-interop-runner endpoints: independent of FIBER_BUILD_TESTS (the
# interop image builds with tests off). Registers plain executables.
if (FIBER_BUILD_QUIC_INTEROP)
    add_subdirectory(tests/interop "${CMAKE_BINARY_DIR}/interop")
endif()

if (FIBER_BUILD_NACOS)
    add_subdirectory(apps/nacos "${CMAKE_BINARY_DIR}/components/nacos")
endif()
if (FIBER_BUILD_CAT)
    add_subdirectory(apps/cat "${CMAKE_BINARY_DIR}/components/cat")
endif()
if (FIBER_BUILD_PROMETHEUS)
    add_subdirectory(apps/prometheus "${CMAKE_BINARY_DIR}/components/prometheus")
endif()

if (FIBER_BUILD_APPS AND EXISTS "${CMAKE_CURRENT_LIST_DIR}/apps/CMakeLists.txt")
    add_subdirectory(apps)
endif()

# Examples are added after components and apps so that examples such as
# nacos_demo can resolve their reusable library targets.
if (FIBER_BUILD_EXAMPLES)
    add_subdirectory(example)
endif()

if (FIBER_BUILD_FUZZERS)
    enable_testing() # the corpus-replay tests, also with FIBER_BUILD_TESTS=OFF
    add_subdirectory(fuzz)
endif()
