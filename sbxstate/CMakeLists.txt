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
    add_executable(sbxstate_tests tests/archive_tests.cpp)
    target_link_libraries(sbxstate_tests PRIVATE sbxstate::archive ${SBXSTATE_ZSTD_TARGET})
    add_test(NAME sbxstate_archive_tests COMMAND sbxstate_tests)
endif()
