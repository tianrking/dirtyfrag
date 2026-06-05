cmake_minimum_required(VERSION 3.20)

project(
  dirtyfrag
  VERSION 0.1.0
  DESCRIPTION "CVE-2026-43284 and CVE-2026-43500 research PoC and support tools"
  LANGUAGES C
)

include(CTest)
include(GNUInstallDirs)

option(DIRTYFRAG_BUILD_POC "Build the main Dirty Frag PoC binary" ON)
option(DIRTYFRAG_BUILD_TOOLS "Build support/self-test tools" ON)
option(DIRTYFRAG_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
  message(WARNING
    "dirtyfrag uses Linux-specific kernel APIs and headers. "
    "This build system is portable across generators/architectures, "
    "but the PoC targets Linux only.")
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)

set(DIRTYFRAG_COMMON_WARNINGS
  -Wall
  -Wextra
  -Wformat=2
  -Wno-unused-parameter
)

function(dirtyfrag_apply_target_defaults target_name)
  target_include_directories(${target_name} PRIVATE ${PROJECT_SOURCE_DIR})
  target_compile_options(${target_name} PRIVATE ${DIRTYFRAG_COMMON_WARNINGS})
  if(DIRTYFRAG_WARNINGS_AS_ERRORS)
    target_compile_options(${target_name} PRIVATE -Werror)
  endif()
endfunction()

find_library(UTIL_LIBRARY util)

set(DIRTYFRAG_POC_SOURCES
  dirtyfrag.c
  esp_xfrm_branch.c
  rxrpc_branch.c
  rxrpc_trigger.c
  fcrypt_user.c
)

if(DIRTYFRAG_BUILD_POC)
  add_executable(dirtyfrag ${DIRTYFRAG_POC_SOURCES})
  dirtyfrag_apply_target_defaults(dirtyfrag)
  if(UTIL_LIBRARY)
    target_link_libraries(dirtyfrag PRIVATE ${UTIL_LIBRARY})
  endif()
  install(TARGETS dirtyfrag RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()

if(DIRTYFRAG_BUILD_TOOLS)
  add_executable(fcrypt-selftest
    tools/fcrypt_selftest.c
    fcrypt_user.c
  )
  dirtyfrag_apply_target_defaults(fcrypt-selftest)
  add_test(NAME fcrypt-selftest COMMAND fcrypt-selftest)
  install(TARGETS fcrypt-selftest RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()

add_custom_target(project-docs
  COMMAND ${CMAKE_COMMAND} -E echo "docs/PROJECT_GUIDE.en.md"
  COMMAND ${CMAKE_COMMAND} -E echo "docs/PROJECT_GUIDE.zh-TW.md"
  VERBATIM
)
