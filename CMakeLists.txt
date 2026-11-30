cmake_minimum_required(VERSION 3.22)
project(crosslayer_contract LANGUAGES C CXX)

include(FetchContent)

set(LEVELDB_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(LEVELDB_BUILD_BENCHMARKS OFF CACHE BOOL "" FORCE)
set(LEVELDB_INSTALL OFF CACHE BOOL "" FORCE)
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/leveldb/CMakeLists.txt")
  set(FETCHCONTENT_SOURCE_DIR_LEVELDB "${CMAKE_CURRENT_SOURCE_DIR}/third_party/leveldb" CACHE PATH "Pinned LevelDB source used by bindings and native build" FORCE)
endif()
FetchContent_Declare(
  leveldb
  GIT_REPOSITORY https://github.com/google/leveldb.git
  GIT_TAG 29465588d3dfdc80fba5e198037582b8fdb5dd60
  GIT_SHALLOW TRUE
)
FetchContent_MakeAvailable(leveldb)

add_executable(leveldb_worker native/leveldb_worker.cpp)
target_link_libraries(leveldb_worker PRIVATE leveldb)
target_compile_features(leveldb_worker PRIVATE cxx_std_17)
if(NOT MSVC)
  target_compile_options(leveldb_worker PRIVATE -fno-rtti)
endif()

if(UNIX AND NOT APPLE)
  add_executable(leveldb_worker_static native/leveldb_worker.cpp)
  target_link_libraries(leveldb_worker_static PRIVATE leveldb)
  target_compile_features(leveldb_worker_static PRIVATE cxx_std_17)
  target_compile_options(leveldb_worker_static PRIVATE -fno-rtti)
  target_link_options(leveldb_worker_static PRIVATE -static)

  add_executable(qwen-new-namespace_worker native/qwen-new-namespace_worker.cpp)
  target_compile_features(qwen-new-namespace_worker PRIVATE cxx_std_17)
  target_compile_options(qwen-new-namespace_worker PRIVATE -Wall -Wextra -Werror)

  add_executable(qwen-new-namespace_worker_static native/qwen-new-namespace_worker.cpp)
  target_compile_features(qwen-new-namespace_worker_static PRIVATE cxx_std_17)
  target_compile_options(qwen-new-namespace_worker_static PRIVATE -Wall -Wextra -Werror)
  target_link_options(qwen-new-namespace_worker_static PRIVATE -static)

  add_library(crosslayer_syscall SHARED native/syscall_shim.c)
  target_compile_options(crosslayer_syscall PRIVATE -Wall -Wextra -Werror)
  target_link_libraries(crosslayer_syscall PRIVATE dl pthread)

  enable_testing()
  add_executable(test_syscall_shim native/test_syscall_shim.c)
  target_compile_options(test_syscall_shim PRIVATE -Wall -Wextra -Werror)
  target_link_libraries(test_syscall_shim PRIVATE dl pthread)
  add_test(NAME syscall_shim_base64 COMMAND test_syscall_shim)
endif()
