cmake_minimum_required(VERSION 3.25)

project(httpccache
    VERSION 3.0.2
    DESCRIPTION "Zero-dependency C++23 HTTP/1.1 caching reverse proxy with opt-in TLS 1.3 and HTTP/2"
    LANGUAGES CXX
)

if(NOT DEFINED CMAKE_INTERPROCEDURAL_OPTIMIZATION_RELEASE)
    set(CMAKE_INTERPROCEDURAL_OPTIMIZATION_RELEASE ON)
endif()

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

option(HTTPCCACHE_BUILD_TESTS "Build unit and integration tests" ON)
option(HTTPCCACHE_BUILD_TOOLS "Build zero-dep benchmark origin and loadgen tools" ON)
option(HTTPCCACHE_NATIVE_ARCH "Optimize for host CPU (-march=native)" OFF)
option(HTTPCCACHE_HARDENING "Enable compiler and linker security hardening flags" ON)
option(HTTPCCACHE_ENABLE_TLS "Enable opt-in OpenSSL TLS 1.3 ingress and upstream HTTPS/mTLS" OFF)
option(HTTPCCACHE_ENABLE_H2 "Enable opt-in HTTP/2 ingress via libnghttp2 (requires HTTPCCACHE_ENABLE_TLS=ON)" OFF)
option(HTTPCCACHE_ENABLE_FUZZER "Build standalone libFuzzer binaries (Clang)" OFF)

if(HTTPCCACHE_ENABLE_H2 AND NOT HTTPCCACHE_ENABLE_TLS)
    message(FATAL_ERROR "HTTPCCACHE_ENABLE_H2=ON requires HTTPCCACHE_ENABLE_TLS=ON")
endif()

if(HTTPCCACHE_ENABLE_FUZZER AND NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "HTTPCCACHE_ENABLE_FUZZER=ON requires Clang (libFuzzer)")
endif()

if(HTTPCCACHE_ENABLE_TLS)
    find_package(OpenSSL 3.0 REQUIRED)
endif()

if(HTTPCCACHE_ENABLE_H2)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(NGHTTP2 REQUIRED IMPORTED_TARGET libnghttp2)
endif()

# Strict warning flags shared across all targets
add_library(httpccache_warnings INTERFACE)
target_compile_options(httpccache_warnings INTERFACE
    -Wall
    -Wextra
    -Wpedantic
    -Werror
    -Wconversion
    -Wsign-conversion
    -Wshadow
    -Wnon-virtual-dtor
    -Wold-style-cast
    -Woverloaded-virtual
    -Wnull-dereference
    -Wdouble-promotion
    -Wformat=2
    -Wimplicit-fallthrough
    -Wswitch-enum
    -Wundef
    $<$<CXX_COMPILER_ID:GNU>:-Wno-error=maybe-uninitialized>
)

if(HTTPCCACHE_NATIVE_ARCH)
    target_compile_options(httpccache_warnings INTERFACE -march=native)
endif()

if(HTTPCCACHE_ENABLE_FUZZER)
    target_compile_options(httpccache_warnings INTERFACE
        -fno-omit-frame-pointer
        -fsanitize=fuzzer-no-link,address,undefined
        -fno-sanitize-recover=all
    )
    target_link_options(httpccache_warnings INTERFACE
        -fsanitize=address,undefined
    )
endif()

if(HTTPCCACHE_HARDENING)
    target_compile_options(httpccache_warnings INTERFACE
        -fstack-protector-strong
        -fstack-clash-protection
    )
    if(NOT CMAKE_CXX_FLAGS MATCHES "-fsanitize=" AND NOT HTTPCCACHE_ENABLE_FUZZER)
        target_compile_options(httpccache_warnings INTERFACE
            -D_GLIBCXX_ASSERTIONS
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-U_FORTIFY_SOURCE>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-D_FORTIFY_SOURCE=3>
        )
        if(NOT CMAKE_CXX_FLAGS MATCHES "--coverage|-fprofile-arcs")
            include(CheckCXXCompilerFlag)
            check_cxx_compiler_flag("-ftrivial-auto-var-init=zero" HTTPCCACHE_HAS_TRIVIAL_AUTO_VAR_INIT)
            if(HTTPCCACHE_HAS_TRIVIAL_AUTO_VAR_INIT)
                target_compile_options(httpccache_warnings INTERFACE -ftrivial-auto-var-init=zero)
            endif()
            if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
                check_cxx_compiler_flag("-fcf-protection=full" HTTPCCACHE_HAS_CF_PROTECTION)
                if(HTTPCCACHE_HAS_CF_PROTECTION)
                    target_compile_options(httpccache_warnings INTERFACE -fcf-protection=full)
                endif()
            elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$")
                check_cxx_compiler_flag("-mbranch-protection=standard" HTTPCCACHE_HAS_BRANCH_PROTECTION)
                if(HTTPCCACHE_HAS_BRANCH_PROTECTION)
                    target_compile_options(httpccache_warnings INTERFACE -mbranch-protection=standard)
                endif()
            endif()
        endif()
    endif()
    target_link_options(httpccache_warnings INTERFACE
        -Wl,-z,relro,-z,now
        -Wl,-z,noexecstack
    )
    include(CheckPIESupported)
    check_pie_supported(OUTPUT_VARIABLE _pie_err LANGUAGES CXX)
    if(CMAKE_CXX_LINK_PIE_SUPPORTED)
        set(CMAKE_POSITION_INDEPENDENT_CODE ON)
        target_link_options(httpccache_warnings INTERFACE -pie)
    endif()
endif()

# Layer 0: Core zero-dependency utilities
add_library(httpccache_util STATIC
    src/util/hash.cpp
    src/util/logger.cpp
)
target_include_directories(httpccache_util PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(httpccache_util PRIVATE httpccache_warnings)

# Layer 1: Hand-rolled TOML parser, typed units, immutable Config & SIGHUP reloader
add_library(httpccache_config STATIC
    src/config/toml_parser.cpp
    src/config/units.cpp
    src/config/config.cpp
    src/config/reloader.cpp
)
target_link_libraries(httpccache_config
    PUBLIC httpccache_util
    PRIVATE httpccache_warnings
)
if(HTTPCCACHE_ENABLE_TLS)
    target_compile_definitions(httpccache_config PUBLIC HTTPCCACHE_ENABLE_TLS=1)
endif()
if(HTTPCCACHE_ENABLE_H2)
    target_compile_definitions(httpccache_config PUBLIC HTTPCCACHE_ENABLE_H2=1)
endif()

# Layer 1: Pure-logic HTTP/1.1 RFC 9110/9111/9112/9211 parser, serializer & headers
add_library(httpccache_http STATIC
    src/http/parser.cpp
    src/http/serializer.cpp
    src/http/date.cpp
    src/http/cache_control.cpp
    src/http/range.cpp
)
target_link_libraries(httpccache_http
    PUBLIC httpccache_util
    PRIVATE httpccache_warnings
)

# Layer 2: Caching engine (no sockets; injectable IClock)
add_library(httpccache_cache STATIC
    src/cache/key.cpp
    src/cache/policy.cpp
    src/cache/l1_s3fifo.cpp
    src/cache/l0_hot_cache.cpp
    src/cache/coalesce.cpp
    src/cache/l2_disk.cpp
    src/cache/manager.cpp
)
target_link_libraries(httpccache_cache
    PUBLIC httpccache_util httpccache_http httpccache_config
    PRIVATE httpccache_warnings
)

# Layer 2: Linux epoll network runtime & signal watcher
add_library(httpccache_net STATIC
    src/net/transport.cpp
    src/net/socket.cpp
    src/net/timer_heap.cpp
    src/net/reactor.cpp
    src/net/signal_watcher.cpp
)
target_link_libraries(httpccache_net
    PUBLIC httpccache_util httpccache_config
    PRIVATE httpccache_warnings
)
if(HTTPCCACHE_ENABLE_TLS)
    target_sources(httpccache_net PRIVATE
        src/net/tls_context.cpp
        src/net/tls_transport.cpp
    )
    target_compile_definitions(httpccache_net PUBLIC HTTPCCACHE_ENABLE_TLS=1)
    target_link_libraries(httpccache_net PUBLIC OpenSSL::SSL OpenSSL::Crypto)
endif()

# Layer 2: Native zero-dependency O(1) L7 shield (IP ACL, rate limiting, declarative rules)
add_library(httpccache_shield STATIC
    src/shield/shield.cpp
)
target_link_libraries(httpccache_shield
    PUBLIC httpccache_util httpccache_config httpccache_http
    PRIVATE httpccache_warnings
)

# Layer 3: Multi-upstream routing, keep-alive pools, active/passive health, DNS refresh & P2C balancer
add_library(httpccache_upstream STATIC
    src/upstream/router.cpp
    src/upstream/health.cpp
    src/upstream/pool.cpp
    src/upstream/dns_refresher.cpp
)
target_link_libraries(httpccache_upstream
    PUBLIC httpccache_util httpccache_config httpccache_http httpccache_net
    PRIVATE httpccache_warnings
)
if(HTTPCCACHE_ENABLE_H2)
    target_sources(httpccache_upstream PRIVATE
        src/upstream/h2_upstream.cpp
    )
    target_compile_definitions(httpccache_upstream PUBLIC HTTPCCACHE_ENABLE_H2=1)
    target_link_libraries(httpccache_upstream PUBLIC PkgConfig::NGHTTP2)
endif()

# Layer 3: Admin HTTP server (/healthz, /readyz, /metrics, /purge)
add_library(httpccache_admin STATIC
    src/admin/admin_server.cpp
)
target_link_libraries(httpccache_admin
    PUBLIC httpccache_util httpccache_config httpccache_http httpccache_net
    PRIVATE httpccache_warnings
)

# Layer 4: Reverse proxy worker engine, transaction FSM & daemon server
add_library(httpccache_proxy STATIC
    src/proxy/runtime_snapshot.cpp
    src/proxy/worker.cpp
    src/proxy/client_conn.cpp
    src/proxy/response_delivery.cpp
    src/proxy/cache_handler.cpp
    src/proxy/upstream_exchange.cpp
    src/proxy/upstream_response.cpp
    src/proxy/background_reval.cpp
    src/proxy/server.cpp
)
target_link_libraries(httpccache_proxy
    PUBLIC httpccache_cache httpccache_shield httpccache_upstream httpccache_admin
    PRIVATE httpccache_warnings
)
if(HTTPCCACHE_ENABLE_H2)
    target_sources(httpccache_proxy PRIVATE
        src/proxy/h2_session.cpp
    )
    target_compile_definitions(httpccache_proxy PUBLIC HTTPCCACHE_ENABLE_H2=1)
    target_link_libraries(httpccache_proxy PUBLIC PkgConfig::NGHTTP2)
endif()

# Main executable
add_executable(httpccache src/main.cpp)
target_link_libraries(httpccache PRIVATE httpccache_proxy httpccache_warnings)

# Zero-dependency benchmark tools
if(HTTPCCACHE_BUILD_TOOLS)
    add_executable(bench_origin tools/bench_origin.cpp)
    target_link_libraries(bench_origin PRIVATE httpccache_net httpccache_warnings)

    add_executable(loadgen tools/loadgen.cpp)
    target_link_libraries(loadgen PRIVATE httpccache_net httpccache_warnings)
endif()

# Tests (zero external dependencies)
if(HTTPCCACHE_BUILD_TESTS AND PROJECT_IS_TOP_LEVEL)
    enable_testing()

    add_library(httpccache_test_main STATIC
        tests/test_main.cpp
    )
    target_include_directories(httpccache_test_main PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/tests
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )
    target_link_libraries(httpccache_test_main PRIVATE httpccache_warnings)

    function(httpccache_add_test)
        cmake_parse_arguments(ARG "" "NAME;TIMEOUT" "SOURCES;LIBS;LABELS" ${ARGN})
        if(NOT ARG_TIMEOUT)
            set(ARG_TIMEOUT 30)
        endif()

        add_executable(${ARG_NAME} ${ARG_SOURCES})
        target_link_libraries(${ARG_NAME} PRIVATE
            httpccache_test_main
            httpccache_warnings
            ${ARG_LIBS}
        )
        add_test(NAME ${ARG_NAME} COMMAND ${ARG_NAME})
        set_tests_properties(${ARG_NAME} PROPERTIES
            TIMEOUT ${ARG_TIMEOUT}
            LABELS "${ARG_LABELS}"
        )
    endfunction()

    httpccache_add_test(
        NAME test_util
        SOURCES tests/unit/test_util.cpp
        LIBS httpccache_util
        LABELS unit
    )

    httpccache_add_test(
        NAME test_config
        SOURCES tests/unit/test_config.cpp
        LIBS httpccache_config
        LABELS unit
    )
    target_compile_definitions(test_config PRIVATE
        HTTPCCACHE_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}"
    )

    httpccache_add_test(
        NAME test_shield
        SOURCES tests/unit/test_shield.cpp
        LIBS httpccache_shield
        LABELS unit
    )

    httpccache_add_test(
        NAME test_http_parser
        SOURCES tests/unit/test_http_parser.cpp
        LIBS httpccache_http
        LABELS unit
    )

    httpccache_add_test(
        NAME test_http_smuggling
        SOURCES tests/unit/test_http_smuggling.cpp
        LIBS httpccache_http
        LABELS unit
    )

    httpccache_add_test(
        NAME test_cache_policy
        SOURCES tests/unit/test_cache_policy.cpp
        LIBS httpccache_cache
        LABELS unit
    )

    httpccache_add_test(
        NAME test_cache_l1_l2
        SOURCES tests/unit/test_cache_l1_l2.cpp
        LIBS httpccache_cache
        LABELS unit
    )

    httpccache_add_test(
        NAME test_cache_properties
        SOURCES tests/unit/test_cache_properties.cpp
        LIBS httpccache_cache
        LABELS unit property
        TIMEOUT 60
    )

    httpccache_add_test(
        NAME test_singleflight
        SOURCES tests/unit/test_singleflight.cpp
        LIBS httpccache_cache
        LABELS unit
    )

    httpccache_add_test(
        NAME test_proxy_loopback
        SOURCES tests/integration/test_proxy_loopback.cpp
        LIBS httpccache_proxy
        LABELS integration
        TIMEOUT 60
    )

    httpccache_add_test(
        NAME test_net_upstream
        SOURCES tests/unit/test_net_upstream.cpp
        LIBS httpccache_upstream
        LABELS unit
        TIMEOUT 30
    )

    httpccache_add_test(
        NAME test_admin
        SOURCES tests/unit/test_admin.cpp
        LIBS httpccache_admin
        LABELS unit
        TIMEOUT 30
    )

    httpccache_add_test(
        NAME test_fuzz_smoke
        SOURCES
            tests/fuzz/test_fuzz_smoke.cpp
            tests/fuzz/fuzz_http_parser.cpp
            tests/fuzz/fuzz_toml_config.cpp
            tests/fuzz/fuzz_cache_policy_key.cpp
            tests/fuzz/fuzz_l2_recovery.cpp
            tests/fuzz/fuzz_admin_h2.cpp
        LIBS httpccache_cache httpccache_config httpccache_http httpccache_admin
        LABELS unit fuzz
        TIMEOUT 60
    )
    if(HTTPCCACHE_ENABLE_H2)
        target_compile_definitions(test_fuzz_smoke PRIVATE HTTPCCACHE_ENABLE_H2=1)
        target_link_libraries(test_fuzz_smoke PRIVATE httpccache_proxy PkgConfig::NGHTTP2)
    endif()

    # VER-01: Test-only fault-injecting build of net/upstream/proxy (production httpccache binary
    # links httpccache_proxy without HTTPCCACHE_FAULT_INJECTION -> 0 bytes / 0 cycles prod overhead).
    add_library(httpccache_net_fault STATIC
        src/net/transport.cpp
        src/net/socket.cpp
        src/net/timer_heap.cpp
        src/net/reactor.cpp
        src/net/signal_watcher.cpp
    )
    target_compile_definitions(httpccache_net_fault PUBLIC HTTPCCACHE_FAULT_INJECTION)
    target_link_libraries(httpccache_net_fault
        PUBLIC httpccache_util httpccache_config
        PRIVATE httpccache_warnings
    )
    if(HTTPCCACHE_ENABLE_TLS)
        target_sources(httpccache_net_fault PRIVATE
            src/net/tls_context.cpp
            src/net/tls_transport.cpp
        )
        target_compile_definitions(httpccache_net_fault PUBLIC HTTPCCACHE_ENABLE_TLS=1)
        target_link_libraries(httpccache_net_fault PUBLIC OpenSSL::SSL OpenSSL::Crypto)
    endif()

    add_library(httpccache_upstream_fault STATIC
        src/upstream/router.cpp
        src/upstream/health.cpp
        src/upstream/pool.cpp
        src/upstream/dns_refresher.cpp
    )
    target_compile_definitions(httpccache_upstream_fault PUBLIC HTTPCCACHE_FAULT_INJECTION)
    target_link_libraries(httpccache_upstream_fault
        PUBLIC httpccache_util httpccache_config httpccache_http httpccache_net_fault
        PRIVATE httpccache_warnings
    )
    if(HTTPCCACHE_ENABLE_H2)
        target_sources(httpccache_upstream_fault PRIVATE
            src/upstream/h2_upstream.cpp
        )
        target_compile_definitions(httpccache_upstream_fault PUBLIC HTTPCCACHE_ENABLE_H2=1)
        target_link_libraries(httpccache_upstream_fault PUBLIC PkgConfig::NGHTTP2)
    endif()

    add_library(httpccache_admin_fault STATIC
        src/admin/admin_server.cpp
    )
    target_compile_definitions(httpccache_admin_fault PUBLIC HTTPCCACHE_FAULT_INJECTION)
    target_link_libraries(httpccache_admin_fault
        PUBLIC httpccache_util httpccache_config httpccache_http httpccache_net_fault
        PRIVATE httpccache_warnings
    )

    add_library(httpccache_proxy_fault STATIC
        src/proxy/runtime_snapshot.cpp
        src/proxy/worker.cpp
        src/proxy/client_conn.cpp
        src/proxy/response_delivery.cpp
        src/proxy/cache_handler.cpp
        src/proxy/upstream_exchange.cpp
        src/proxy/upstream_response.cpp
        src/proxy/background_reval.cpp
        src/proxy/server.cpp
    )
    target_compile_definitions(httpccache_proxy_fault PUBLIC HTTPCCACHE_FAULT_INJECTION)
    target_link_libraries(httpccache_proxy_fault
        PUBLIC httpccache_cache httpccache_shield httpccache_upstream_fault httpccache_admin_fault
        PRIVATE httpccache_warnings
    )
    if(HTTPCCACHE_ENABLE_H2)
        target_sources(httpccache_proxy_fault PRIVATE
            src/proxy/h2_session.cpp
        )
        target_compile_definitions(httpccache_proxy_fault PUBLIC HTTPCCACHE_ENABLE_H2=1)
        target_link_libraries(httpccache_proxy_fault PUBLIC PkgConfig::NGHTTP2)
    endif()

    httpccache_add_test(
        NAME test_client_conn_fsm
        SOURCES tests/unit/test_client_conn_fsm.cpp
        LIBS httpccache_proxy_fault
        LABELS integration fsm
        TIMEOUT 60
    )

    if(HTTPCCACHE_ENABLE_TLS)
        httpccache_add_test(
            NAME test_tls
            SOURCES tests/unit/test_tls.cpp
            LIBS httpccache_proxy OpenSSL::SSL OpenSSL::Crypto
            LABELS unit integration tls
            TIMEOUT 60
        )
    endif()

    if(HTTPCCACHE_ENABLE_H2)
        httpccache_add_test(
            NAME test_h2
            SOURCES tests/unit/test_h2.cpp
            LIBS httpccache_proxy OpenSSL::SSL OpenSSL::Crypto PkgConfig::NGHTTP2
            LABELS unit integration tls h2
            TIMEOUT 60
        )

        httpccache_add_test(
            NAME test_h2_upstream
            SOURCES tests/unit/test_h2_upstream.cpp
            LIBS httpccache_upstream OpenSSL::SSL OpenSSL::Crypto PkgConfig::NGHTTP2
            LABELS unit integration tls h2
            TIMEOUT 60
        )
    endif()
endif()

# Standalone Clang libFuzzer targets (-DHTTPCCACHE_ENABLE_FUZZER=ON)
if(HTTPCCACHE_ENABLE_FUZZER AND PROJECT_IS_TOP_LEVEL)
    function(httpccache_add_fuzzer)
        cmake_parse_arguments(ARG "" "NAME" "SOURCES;LIBS" ${ARGN})
        add_executable(${ARG_NAME} ${ARG_SOURCES})
        target_include_directories(${ARG_NAME} PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/fuzz
            ${CMAKE_CURRENT_SOURCE_DIR}/src
        )
        target_compile_definitions(${ARG_NAME} PRIVATE HTTPCCACHE_LIBFUZZER=1)
        target_compile_options(${ARG_NAME} PRIVATE
            -fno-omit-frame-pointer
            -fsanitize=fuzzer,address,undefined
            -fno-sanitize-recover=all
        )
        target_link_options(${ARG_NAME} PRIVATE
            -fsanitize=fuzzer,address,undefined
        )
        target_link_libraries(${ARG_NAME} PRIVATE
            httpccache_warnings
            ${ARG_LIBS}
        )
    endfunction()

    httpccache_add_fuzzer(
        NAME fuzz_http_parser
        SOURCES tests/fuzz/fuzz_http_parser.cpp
        LIBS httpccache_http
    )

    httpccache_add_fuzzer(
        NAME fuzz_toml_config
        SOURCES tests/fuzz/fuzz_toml_config.cpp
        LIBS httpccache_config
    )

    httpccache_add_fuzzer(
        NAME fuzz_cache_policy_key
        SOURCES tests/fuzz/fuzz_cache_policy_key.cpp
        LIBS httpccache_cache
    )

    httpccache_add_fuzzer(
        NAME fuzz_l2_recovery
        SOURCES tests/fuzz/fuzz_l2_recovery.cpp
        LIBS httpccache_cache
    )

    httpccache_add_fuzzer(
        NAME fuzz_admin
        SOURCES tests/fuzz/fuzz_admin_h2.cpp
        LIBS httpccache_admin httpccache_cache
    )
    target_compile_definitions(fuzz_admin PRIVATE HTTPCCACHE_LIBFUZZER_ADMIN=1)
    if(HTTPCCACHE_ENABLE_H2)
        target_compile_definitions(fuzz_admin PRIVATE HTTPCCACHE_ENABLE_H2=1)
        target_link_libraries(fuzz_admin PRIVATE httpccache_proxy PkgConfig::NGHTTP2)

        httpccache_add_fuzzer(
            NAME fuzz_h2
            SOURCES tests/fuzz/fuzz_admin_h2.cpp
            LIBS httpccache_admin httpccache_cache httpccache_proxy PkgConfig::NGHTTP2
        )
        target_compile_definitions(fuzz_h2 PRIVATE
            HTTPCCACHE_ENABLE_H2=1
            HTTPCCACHE_LIBFUZZER_H2=1
        )
    endif()
endif()

# Install & CPack packaging rules
include(GNUInstallDirs)
install(TARGETS httpccache
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)
install(FILES config/httpccache.example.toml
    DESTINATION ${CMAKE_INSTALL_SYSCONFDIR}/httpccache
)

set(CPACK_PACKAGE_NAME "httpccache")
set(CPACK_PACKAGE_VENDOR "httpccache")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "${PROJECT_DESCRIPTION}")
set(CPACK_PACKAGE_VERSION_MAJOR "${PROJECT_VERSION_MAJOR}")
set(CPACK_PACKAGE_VERSION_MINOR "${PROJECT_VERSION_MINOR}")
set(CPACK_PACKAGE_VERSION_PATCH "${PROJECT_VERSION_PATCH}")
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE")
    set(CPACK_RESOURCE_FILE_LICENSE "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE")
endif()
set(CPACK_GENERATOR "TGZ")
set(CPACK_DEBIAN_PACKAGE_MAINTAINER "httpccache maintainers")
set(CPACK_DEBIAN_PACKAGE_SECTION "net")
set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
set(CPACK_RPM_PACKAGE_LICENSE "Apache-2.0")
set(CPACK_RPM_PACKAGE_GROUP "System Environment/Daemons")
set(CPACK_RPM_FILE_NAME RPM-DEFAULT)
include(CPack)
