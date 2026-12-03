# SPDX-FileCopyrightText: 2026 LUME Inc.
# SPDX-License-Identifier: AGPL-3.0-only

if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "LUME_BUILD_FUZZERS needs Clang and libFuzzer")
endif()

find_package(unofficial-sqlite3 CONFIG REQUIRED)

function(lume_add_fuzzer name source)
    add_executable(${name} ${source})
    target_link_libraries(${name} PRIVATE lume::core)
    target_compile_options(${name} PRIVATE -fsanitize=fuzzer)
    target_link_options(${name} PRIVATE -fsanitize=fuzzer)
    lume_configure_target(${name})
endfunction()

lume_add_fuzzer(lume_padding_fuzzer padding_fuzzer.cpp)
target_include_directories(lume_padding_fuzzer PRIVATE ../src)
lume_add_fuzzer(lume_phrase_fuzzer phrase_fuzzer.cpp)
lume_add_fuzzer(lume_seal_fuzzer seal_fuzzer.cpp)
target_include_directories(lume_seal_fuzzer PRIVATE ../src)
lume_add_fuzzer(lume_wire_fuzzer wire_fuzzer.cpp)

function(lume_add_vault_fuzzer name source)
    lume_add_fuzzer(${name} ${source})
    target_sources(${name} PRIVATE
        ../tests/support/fake_hardware.cpp
        ../tests/support/memory_vfs.cpp
        ../tests/support/vault_fuzz.cpp
    )
    target_include_directories(${name} PRIVATE ../tests ../src)
    target_link_libraries(${name} PRIVATE unofficial::sqlite3::sqlite3)
endfunction()

lume_add_vault_fuzzer(lume_vault_open_fuzzer vault_open_fuzzer.cpp)
lume_add_vault_fuzzer(lume_vault_scan_fuzzer vault_scan_fuzzer.cpp)
