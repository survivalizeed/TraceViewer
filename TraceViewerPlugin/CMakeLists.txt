cmake_minimum_required(VERSION 3.20)
project(TraceViewerPlugin LANGUAGES C CXX ASM_MASM)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Static MSVC runtime so TraceViewerPlugin.dp64 & TraceAgent64.dll have zero external VC++ CRT dependencies
if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

# Intel libipt (static BSD-licensed PT decoder)
include(FetchContent)
set(CMAKE_POLICY_VERSION_MINIMUM 3.5)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
set(PTUNIT OFF CACHE BOOL "" FORCE)
set(PTDUMP OFF CACHE BOOL "" FORCE)
set(PTXED OFF CACHE BOOL "" FORCE)
set(PTSEG OFF CACHE BOOL "" FORCE)
set(PTTEST OFF CACHE BOOL "" FORCE)
set(DEVBUILD OFF CACHE BOOL "" FORCE)
set(MAN OFF CACHE BOOL "" FORCE)
set(FEATURE_ELF OFF CACHE BOOL "" FORCE)
FetchContent_Declare(
    libipt
    GIT_REPOSITORY https://github.com/intel/libipt.git
    GIT_TAG v2.1.1
    GIT_SHALLOW TRUE
)
FetchContent_MakeAvailable(libipt)

set(X64DBG_SDK_DIR "" CACHE PATH "Path to x64dbg pluginsdk directory")
set(X64DBG_PLUGIN_DEPLOY_DIR "" CACHE PATH "Optional target x64dbg plugins folder")

# ---------------------------------------------------------------------------
# 1. TraceViewerPlugin.dp64 (x64dbg host plugin)
# ---------------------------------------------------------------------------
add_library(TraceViewerPlugin SHARED
    src/AgentShared.h
    src/BridgeProtocol.h
    src/CodePageCache.h
    src/X64Decoder.h
    src/ModuleCache.h
    src/ModuleCache.cpp
    src/PipeClient.h
    src/PipeClient.cpp
    src/FastTracer.h
    src/FastTracer.cpp
    src/IptHelpers.h
    src/IptTracer.h
    src/IptTracer.cpp
    src/PtSetRecorder.h
    src/PtSetRecorder.cpp
    src/AgentHost.h
    src/AgentHost.cpp
    src/pluginmain.cpp
)

set_target_properties(TraceViewerPlugin PROPERTIES
    PREFIX ""
    SUFFIX ".dp64"
    OUTPUT_NAME "TraceViewerPlugin"
)

target_include_directories(TraceViewerPlugin PRIVATE
    "${X64DBG_SDK_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
    "${libipt_BINARY_DIR}/libipt/include"
)

target_link_directories(TraceViewerPlugin PRIVATE
    "${X64DBG_SDK_DIR}"
)

target_link_libraries(TraceViewerPlugin PRIVATE
    libipt
    x64dbg
    x64bridge
    kernel32
    user32
    advapi32
    comdlg32
)

target_compile_definitions(TraceViewerPlugin PRIVATE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    _CRT_SECURE_NO_WARNINGS
    pt_export=
)

if(MSVC)
    target_compile_options(TraceViewerPlugin PRIVATE /W3 /MP)
endif()

# ---------------------------------------------------------------------------
# 2. TraceAgent64.dll (In-Process JIT Tracer injected into debuggee)
# ---------------------------------------------------------------------------
add_library(TraceAgent64 SHARED
    src/AgentShared.h
    src/X64Decoder.h
    agent/AgentStubs.asm
    agent/AgentMain.cpp
    agent/TraceAgent64.def
)

set_target_properties(TraceAgent64 PROPERTIES
    PREFIX ""
    SUFFIX ".dll"
    OUTPUT_NAME "TraceAgent64"
)

target_include_directories(TraceAgent64 PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
)

target_link_libraries(TraceAgent64 PRIVATE
    kernel32
)

target_compile_definitions(TraceAgent64 PRIVATE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    _CRT_SECURE_NO_WARNINGS
)

if(MSVC)
    target_compile_options(TraceAgent64 PRIVATE $<$<COMPILE_LANGUAGE:CXX>:/W3 /O2 /Oi>)
endif()

# ---------------------------------------------------------------------------
# 3. AgentSelfTest.exe (Decoder verification on real traces + JIT benchmark)
# ---------------------------------------------------------------------------
add_executable(AgentSelfTest
    test/AgentSelfTest.cpp
    src/AgentShared.h
    src/IptHelpers.h
    src/X64Decoder.h
)

target_include_directories(AgentSelfTest PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
    "${X64DBG_SDK_DIR}"
)

target_link_libraries(AgentSelfTest PRIVATE
    kernel32
)
add_dependencies(AgentSelfTest TraceAgent64)

target_compile_definitions(AgentSelfTest PRIVATE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    _CRT_SECURE_NO_WARNINGS
)

if(NOT "${X64DBG_PLUGIN_DEPLOY_DIR}" STREQUAL "" AND EXISTS "${X64DBG_PLUGIN_DEPLOY_DIR}")
    add_custom_command(TARGET TraceViewerPlugin POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "$<TARGET_FILE:TraceViewerPlugin>"
            "${X64DBG_PLUGIN_DEPLOY_DIR}/TraceViewerPlugin.dp64"
        COMMENT "Deploying TraceViewerPlugin.dp64 to ${X64DBG_PLUGIN_DEPLOY_DIR}"
    )
    add_custom_command(TARGET TraceAgent64 POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "$<TARGET_FILE:TraceAgent64>"
            "${X64DBG_PLUGIN_DEPLOY_DIR}/TraceAgent64.dll"
        COMMENT "Deploying TraceAgent64.dll to ${X64DBG_PLUGIN_DEPLOY_DIR}"
    )
endif()
