cmake_minimum_required(VERSION 3.20)
project(jwt_interop_cpp CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(JWT_CPP_VERSION "unknown" CACHE STRING "The jwt-cpp release being tested")

find_package(OpenSSL 3 REQUIRED)

add_executable(jwt-interop main.cpp)
target_include_directories(jwt-interop PRIVATE deps/jwt-cpp/include)
target_compile_definitions(jwt-interop PRIVATE JWT_CPP_VERSION="${JWT_CPP_VERSION}")
target_link_libraries(jwt-interop PRIVATE OpenSSL::SSL OpenSSL::Crypto)
