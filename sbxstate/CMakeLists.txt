cmake_minimum_required(VERSION 3.20)
project(sbxstate LANGUAGES CXX)

option(SBXSTATE_BUILD_TESTS "Build sbxstate unit tests" ON)
option(SBXSTATE_BUILD_CLI "Build the sbxstate command-line utility" ON)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(WIN32)
    include(FetchContent)
    set(ZSTD_BUILD_PROGRAMS OFF CACHE BOOL "" FORCE)
    set(ZSTD_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(ZSTD_BUILD_SHARED OFF CACHE BOOL "" FORCE)
    set(ZSTD_BUILD_STATIC ON CACHE BOOL "" FORCE)
    FetchContent_Declare(
        zstd
        GIT_REPOSITORY https://github.com/facebook/zstd.git
        GIT_TAG v1.5.7
        GIT_SHALLOW TRUE
        SOURCE_SUBDIR build/cmake
    )
    FetchContent_MakeAvailable(zstd)
    if(TARGET libzstd_static)
        set(SBXSTATE_ZSTD_TARGET libzstd_static)
    elseif(TARGET zstd::libzstd_static)
        set(SBXSTATE_ZSTD_TARGET zstd::libzstd_static)
    else()
        message(FATAL_ERROR "Could not find the Zstandard static library target")
    endif()
    set(SBXSTATE_CRYPTO_LIBS bcrypt advapi32)
else()
    find_path(ZSTD_INCLUDE_DIR zstd.h REQUIRED)
    find_library(ZSTD_LIBRARY NAMES zstd REQUIRED)
    add_library(sbxstate_zstd UNKNOWN IMPORTED)
    set_target_properties(sbxstate_zstd PROPERTIES
        IMPORTED_LOCATION "${ZSTD_LIBRARY}"
        INTERFACE_INCLUDE_DIRECTORIES "${ZSTD_INCLUDE_DIR}"
    )
    set(SBXSTATE_ZSTD_TARGET sbxstate_zstd)
    find_package(OpenSSL REQUIRED COMPONENTS Crypto)
    set(SBXSTATE_CRYPTO_LIBS OpenSSL::Crypto)
endif()

add_library(libsbxstate STATIC src/archive.cpp)
add_library(sbxstate::archive ALIAS libsbxstate)
target_include_directories(libsbxstate PUBLIC include)
target_link_libraries(libsbxstate PRIVATE ${SBXSTATE_ZSTD_TARGET} ${SBXSTATE_CRYPTO_LIBS})
target_compile_features(libsbxstate PUBLIC cxx_std_17)
if(WIN32)
    target_sources(libsbxstate PRIVATE src/memory_snapshot_win.cpp src/handle_snapshot_win.cpp)
    target_compile_definitions(libsbxstate PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
endif()
if(MSVC)
    target_compile_options(libsbxstate PRIVATE /W4 /permissive- /EHsc)
else()
    target_compile_options(libsbxstate PRIVATE -Wall -Wextra -Wpedantic -Wconversion)
endif()

if(SBXSTATE_BUILD_CLI)
    add_executable(sbxstate_cli tools/sbxstate.cpp)
    target_link_libraries(sbxstate_cli PRIVATE sbxstate::archive)
    set_target_properties(sbxstate_cli PROPERTIES OUTPUT_NAME "SbxState")
endif()

if(SBXSTATE_BUILD_TESTS)
    enable_testing()
    # SBXSTATE: Keep restore failure injection isolated from the production library and CLI.
    add_library(libsbxstate_test STATIC src/archive.cpp)
    target_include_directories(libsbxstate_test PUBLIC include)
    target_link_libraries(libsbxstate_test PRIVATE ${SBXSTATE_ZSTD_TARGET} ${SBXSTATE_CRYPTO_LIBS})
    target_compile_features(libsbxstate_test PUBLIC cxx_std_17)
    target_compile_definitions(libsbxstate_test PRIVATE SBXSTATE_ENABLE_TEST_HOOKS)
    if(WIN32)
        target_compile_definitions(libsbxstate_test PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
    endif()
    if(MSVC)
        target_compile_options(libsbxstate_test PRIVATE /W4 /permissive- /EHsc)
    else()
        target_compile_options(libsbxstate_test PRIVATE -Wall -Wextra -Wpedantic -Wconversion)
    endif()

    add_executable(sbxstate_tests tests/archive_tests.cpp)
    target_compile_definitions(sbxstate_tests PRIVATE SBXSTATE_ENABLE_TEST_HOOKS)
    target_link_libraries(sbxstate_tests PRIVATE libsbxstate_test ${SBXSTATE_ZSTD_TARGET})
    add_test(NAME sbxstate_archive_tests COMMAND sbxstate_tests)

    # SBXSTATE: Windows-only test targets for the ASLR layout measurement spike.
    if(WIN32)
        add_executable(sbxstate_aslr_spike tools/aslr_spike/aslr_spike.cpp)
        add_executable(sbxstate_test_t1 tests/targets/console_target.cpp)
        add_executable(sbxstate_test_t2 tests/targets/console_target.cpp)
        target_compile_definitions(sbxstate_test_t2 PRIVATE SBXSTATE_TEST_T2=1)
        add_executable(sbxstate_test_t1_noaslr tests/targets/console_target.cpp)
        add_executable(sbxstate_test_t3 WIN32 tests/targets/gui_target.cpp)
        target_link_libraries(sbxstate_test_t3 PRIVATE user32)
        add_executable(sbxstate_memory_tests tests/memory_snapshot_tests.cpp)
        target_link_libraries(sbxstate_memory_tests PRIVATE sbxstate::archive)

        set_target_properties(sbxstate_aslr_spike PROPERTIES OUTPUT_NAME "SbxStateAslrSpike")
        set_target_properties(sbxstate_test_t1 PROPERTIES OUTPUT_NAME "SbxStateTestT1")
        set_target_properties(sbxstate_test_t2 PROPERTIES OUTPUT_NAME "SbxStateTestT2")
        set_target_properties(sbxstate_test_t1_noaslr PROPERTIES OUTPUT_NAME "SbxStateTestT1NoAslr")
        set_target_properties(sbxstate_test_t3 PROPERTIES OUTPUT_NAME "SbxStateTestT3")

        if(MSVC)
            target_link_options(sbxstate_test_t1_noaslr PRIVATE /DYNAMICBASE:NO)
        endif()

        add_test(NAME sbxstate_aslr_spike_smoke
            COMMAND $<TARGET_FILE:sbxstate_aslr_spike>
                    $<TARGET_FILE:sbxstate_test_t1>
                    ${CMAKE_CURRENT_BINARY_DIR}/sbxstate-aslr-spike-smoke.json
                    --runs 3 --retry-limit 2
                    --fixed-target $<TARGET_FILE:sbxstate_test_t1_noaslr>)
        set_tests_properties(sbxstate_aslr_spike_smoke PROPERTIES TIMEOUT 180)

        if(CMAKE_SIZEOF_VOID_P EQUAL 8)
            set(SBXSTATE_PROCESS_ARCH x64)
        else()
            set(SBXSTATE_PROCESS_ARCH x86)
        endif()
        add_test(NAME sbxstate_aslr_spike_json
            COMMAND ${CMAKE_COMMAND}
                    "-DREPORT=${CMAKE_CURRENT_BINARY_DIR}/sbxstate-aslr-spike-smoke.json"
                    "-DEXPECTED_ARCH=${SBXSTATE_PROCESS_ARCH}"
                    -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/verify_spike_report.cmake")
        set_tests_properties(sbxstate_aslr_spike_json PROPERTIES DEPENDS sbxstate_aslr_spike_smoke)

        add_test(NAME sbxstate_memory_snapshot
            COMMAND $<TARGET_FILE:sbxstate_memory_tests> $<TARGET_FILE:sbxstate_test_t1>)
        set_tests_properties(sbxstate_memory_snapshot PROPERTIES TIMEOUT 45)
    endif()
endif()

if(WIN32)
    # SBXSTATE: Keep the manual same-box access probe available when unit tests are disabled.
    add_executable(sbxstate_probe probe/sbxstate_probe.cpp)
    set_target_properties(sbxstate_probe PROPERTIES OUTPUT_NAME "SbxStateProbe")
endif()
