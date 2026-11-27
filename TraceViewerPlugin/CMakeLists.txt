cmake_minimum_required(VERSION 3.20)
project(TraceViewerPlugin LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Static MSVC runtime so TraceViewerPlugin.dp64 has zero external VC++ CRT DLL dependencies
if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

set(X64DBG_SDK_DIR "F:/Tools/Reversing/x64dbg/pluginsdk" CACHE PATH "Path to x64dbg pluginsdk directory")
set(X64DBG_PLUGIN_DEPLOY_DIR "F:/Tools/Reversing/x64dbg/release/x64/plugins" CACHE PATH "Target x64dbg plugins folder")

add_library(TraceViewerPlugin SHARED
    src/BridgeProtocol.h
    src/CodePageCache.h
    src/ModuleCache.h
    src/ModuleCache.cpp
    src/PipeClient.h
    src/PipeClient.cpp
    src/FastTracer.h
    src/FastTracer.cpp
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
)

target_link_directories(TraceViewerPlugin PRIVATE
    "${X64DBG_SDK_DIR}"
)

target_link_libraries(TraceViewerPlugin PRIVATE
    x64dbg
    x64bridge
    kernel32
    user32
)

target_compile_definitions(TraceViewerPlugin PRIVATE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    _CRT_SECURE_NO_WARNINGS
)

if(MSVC)
    target_compile_options(TraceViewerPlugin PRIVATE /W3 /MP)
endif()

if(EXISTS "${X64DBG_PLUGIN_DEPLOY_DIR}")
    add_custom_command(TARGET TraceViewerPlugin POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "$<TARGET_FILE:TraceViewerPlugin>"
            "${X64DBG_PLUGIN_DEPLOY_DIR}/TraceViewerPlugin.dp64"
        COMMENT "Deploying TraceViewerPlugin.dp64 to ${X64DBG_PLUGIN_DEPLOY_DIR}"
    )
endif()
