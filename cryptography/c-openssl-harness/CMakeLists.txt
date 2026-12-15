cmake_minimum_required(VERSION 3.16)
project(gcex_c_openssl_harness LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

find_package(OpenSSL REQUIRED)

add_executable(test_openssl_differential
    src/openssl_differential.c
)

target_compile_options(test_openssl_differential PRIVATE
    -Wall
    -Wextra
    -Werror
    -fsanitize=address,undefined
    -fno-omit-frame-pointer
)

target_link_options(test_openssl_differential PRIVATE
    -fsanitize=address,undefined
)

target_link_libraries(test_openssl_differential PRIVATE
    OpenSSL::Crypto
)

enable_testing()
add_test(NAME test_openssl_differential COMMAND test_openssl_differential)
