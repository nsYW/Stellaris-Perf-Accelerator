cmake_minimum_required(VERSION 3.22)
project(StellarisPerfAccelerator LANGUAGES C CXX)

# Enforce static CRT (/MT) across every target and third-party subproject
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded")
if(POLICY CMP0091)
    cmake_policy(SET CMP0091 NEW)
endif()

set(OUT_DIR "${CMAKE_SOURCE_DIR}/src/build")
set(PDX_PGO_MODE "OFF" CACHE STRING "Optional MSVC PGO mode: OFF|GEN|USE")

# Shared baseline x86-64 C++20 compiler flags (NEVER add /arch:AVX2 or /fp:fast here!)
add_library(perf_baseline_opts INTERFACE)
target_compile_features(perf_baseline_opts INTERFACE cxx_std_20)
target_compile_options(perf_baseline_opts INTERFACE
    /nologo /O2 /Zi /W4 /wd4324 /utf-8 /EHsc /fp:precise
)

# ==============================================================================
# Core SDK Submodules (GPL-3.0): algo_core, sig_engine, engine_core, clausewitz_kit
# Uses local sdk/ if present, otherwise reuses shared sibling SDK checkouts.
# ==============================================================================
if(EXISTS "${CMAKE_SOURCE_DIR}/sdk/algo_core/CMakeLists.txt")
    set(ALGO_CORE_DIR      "${CMAKE_SOURCE_DIR}/sdk/algo_core"      CACHE PATH "" FORCE)
    set(SIG_ENGINE_DIR     "${CMAKE_SOURCE_DIR}/sdk/sig_engine"     CACHE PATH "" FORCE)
    set(ENGINE_CORE_DIR    "${CMAKE_SOURCE_DIR}/sdk/engine_core"    CACHE PATH "" FORCE)
    set(CLAUSEWITZ_KIT_DIR "${CMAKE_SOURCE_DIR}/sdk/clausewitz_kit" CACHE PATH "" FORCE)
elseif(EXISTS "${CMAKE_SOURCE_DIR}/../algo_core/CMakeLists.txt")
    set(ALGO_CORE_DIR      "${CMAKE_SOURCE_DIR}/../algo_core"       CACHE PATH "" FORCE)
    set(SIG_ENGINE_DIR     "${CMAKE_SOURCE_DIR}/../sig_engine"      CACHE PATH "" FORCE)
    set(ENGINE_CORE_DIR    "${CMAKE_SOURCE_DIR}/../engine_core"     CACHE PATH "" FORCE)
    set(CLAUSEWITZ_KIT_DIR "${CMAKE_SOURCE_DIR}/../clausewitz_kit"  CACHE PATH "" FORCE)
else()
    set(ALGO_CORE_DIR      "${CMAKE_SOURCE_DIR}/../HOI4-Perf-Accelerator/sdk/algo_core"      CACHE PATH "" FORCE)
    set(SIG_ENGINE_DIR     "${CMAKE_SOURCE_DIR}/../HOI4-Perf-Accelerator/sdk/sig_engine"     CACHE PATH "" FORCE)
    set(ENGINE_CORE_DIR    "${CMAKE_SOURCE_DIR}/../HOI4-Perf-Accelerator/sdk/engine_core"    CACHE PATH "" FORCE)
    set(CLAUSEWITZ_KIT_DIR "${CMAKE_SOURCE_DIR}/../HOI4-Perf-Accelerator/sdk/clausewitz_kit" CACHE PATH "" FORCE)
endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/src/third_party/mimalloc/src/static.c")
    set(THIRD_PARTY_DIR "${CMAKE_SOURCE_DIR}/src/third_party" CACHE PATH "" FORCE)
else()
    set(THIRD_PARTY_DIR "${CMAKE_SOURCE_DIR}/../HOI4-Perf-Accelerator/src/third_party" CACHE PATH "" FORCE)
endif()

add_subdirectory("${ALGO_CORE_DIR}"      "${CMAKE_BINARY_DIR}/algo_core")
add_subdirectory("${SIG_ENGINE_DIR}"     "${CMAKE_BINARY_DIR}/sig_engine")
add_subdirectory("${ENGINE_CORE_DIR}"    "${CMAKE_BINARY_DIR}/engine_core")
add_subdirectory("${CLAUSEWITZ_KIT_DIR}" "${CMAKE_BINARY_DIR}/clausewitz_kit")

# ==============================================================================
# Stellaris Thin Game Plugin -> src/build/stellaris_perf_accel.dll
# ==============================================================================
add_library(stellaris_perf_accel SHARED
    src/games/stellaris/plugin_main.cpp
    src/games/stellaris/stellaris_sigs.cpp
    src/games/stellaris/stellaris_startup.cpp
    src/games/stellaris/stellaris_save_accel.cpp
    src/games/stellaris/stellaris_mp_accel.cpp
    src/games/stellaris/stellaris_threadpool.cpp
    src/games/stellaris/stellaris_frame_gov.cpp
    src/games/stellaris/stellaris_sim_accel.cpp
    src/games/stellaris/stellaris_lategame_accel.cpp
    src/games/stellaris/stellaris_deep_accel.cpp
    src/games/stellaris/stellaris_engine_accel.cpp
    src/games/stellaris/stellaris_sim_deep_accel.cpp
    src/games/stellaris/stellaris_io_accel.cpp
    src/games/stellaris/stellaris_2322_main_accel.cpp
    src/games/stellaris/stellaris_2322_worker_accel.cpp
    src/games/stellaris/stellaris_lategame_ext_accel.cpp
    src/games/stellaris/stellaris_ultra_accel.cpp
    src/games/stellaris/stellaris_bench.cpp
    src/games/stellaris/stellaris_perf_accel.rc
)
target_include_directories(stellaris_perf_accel PRIVATE
    "${CMAKE_SOURCE_DIR}/src/games/stellaris"
)
target_link_libraries(stellaris_perf_accel PRIVATE
    perf_baseline_opts
    clausewitz_kit algo_core engine_core sig_engine
    mimalloc_static zlibstatic libdeflate_static
    advapi32 psapi user32
)
target_link_options(stellaris_perf_accel PRIVATE /NOIMPLIB /NOEXP /CETCOMPAT /DEBUG /OPT:REF /OPT:ICF)
if(MSVC)
    string(TOUPPER "${PDX_PGO_MODE}" PDX_PGO_MODE_UPPER)
    if(PDX_PGO_MODE_UPPER STREQUAL "GEN")
        target_compile_options(stellaris_perf_accel PRIVATE /GL)
        target_link_options(stellaris_perf_accel PRIVATE /LTCG:PGI "/PGD:${CMAKE_CURRENT_BINARY_DIR}/stellaris_perf_accel.pgd")
    elseif(PDX_PGO_MODE_UPPER STREQUAL "USE")
        target_compile_options(stellaris_perf_accel PRIVATE /GL)
        target_link_options(stellaris_perf_accel PRIVATE /LTCG:PGO "/PGD:${CMAKE_CURRENT_BINARY_DIR}/stellaris_perf_accel.pgd")
    endif()
endif()
set_target_properties(stellaris_perf_accel PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${OUT_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_RELEASE "${OUT_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_RELWITHDEBINFO "${OUT_DIR}"
)

# ==============================================================================
# Offline Verification Suite -> src/build/test_stellaris_offline.exe
# ==============================================================================
add_executable(test_stellaris_offline
    src/tests/test_stellaris_offline.cpp
    src/games/stellaris/stellaris_sigs.cpp
    src/games/stellaris/stellaris_startup.cpp
    src/games/stellaris/stellaris_save_accel.cpp
    src/games/stellaris/stellaris_mp_accel.cpp
    src/games/stellaris/stellaris_threadpool.cpp
    src/games/stellaris/stellaris_frame_gov.cpp
    src/games/stellaris/stellaris_sim_accel.cpp
    src/games/stellaris/stellaris_lategame_accel.cpp
    src/games/stellaris/stellaris_deep_accel.cpp
    src/games/stellaris/stellaris_engine_accel.cpp
    src/games/stellaris/stellaris_sim_deep_accel.cpp
    src/games/stellaris/stellaris_io_accel.cpp
    src/games/stellaris/stellaris_2322_main_accel.cpp
    src/games/stellaris/stellaris_2322_worker_accel.cpp
    src/games/stellaris/stellaris_lategame_ext_accel.cpp
    src/games/stellaris/stellaris_ultra_accel.cpp
)
target_include_directories(test_stellaris_offline PRIVATE
    "${CMAKE_SOURCE_DIR}/src/games/stellaris"
)
target_link_libraries(test_stellaris_offline PRIVATE
    perf_baseline_opts
    clausewitz_kit algo_core engine_core sig_engine
    mimalloc_static zlibstatic libdeflate_static
    advapi32 psapi user32
)
set_target_properties(test_stellaris_offline PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${OUT_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_RELEASE "${OUT_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_RELWITHDEBINFO "${OUT_DIR}"
)

# Open-Source Transparent Plugin Loader -> src/build/version.dll (kernel32 ONLY)
set(VERSION_THUNKS_OBJ "${CMAKE_BINARY_DIR}/version_thunks.obj")
file(RELATIVE_PATH VERSION_THUNKS_REL "${CMAKE_SOURCE_DIR}" "${VERSION_THUNKS_OBJ}")
add_custom_command(
    OUTPUT  "${VERSION_THUNKS_OBJ}"
    COMMAND ml64 /nologo /c /Fo"${VERSION_THUNKS_REL}" "sdk/engine_core/src/loader/version_thunks.asm"
    WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    DEPENDS "${CMAKE_SOURCE_DIR}/sdk/engine_core/src/loader/version_thunks.asm"
    COMMENT "Assembling version_thunks.asm (ml64)"
)
add_library(version_proxy SHARED
    sdk/engine_core/src/loader/version_proxy.cpp
    sdk/engine_core/src/loader/version_proxy.rc
    "${VERSION_THUNKS_OBJ}"
)
target_include_directories(version_proxy PRIVATE "${CMAKE_SOURCE_DIR}/sdk/engine_core/src/loader")
target_compile_definitions(version_proxy PRIVATE ENG_PROXY_TARGET_EXE=L"stellaris.exe")
target_compile_options(version_proxy PRIVATE /nologo /O2 /W4 /utf-8)
target_link_options(version_proxy PRIVATE /NOIMPLIB /NOEXP "/DEF:${CMAKE_SOURCE_DIR}/sdk/engine_core/src/loader/version_proxy.def")
target_link_libraries(version_proxy PRIVATE kernel32)
set_target_properties(version_proxy PROPERTIES
    OUTPUT_NAME "version"
    RUNTIME_OUTPUT_DIRECTORY "${OUT_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_RELEASE "${OUT_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_RELWITHDEBINFO "${OUT_DIR}"
)
