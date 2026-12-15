cmake_minimum_required(VERSION 3.16)
project(gcex_cpp_matching_engine LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(GCEX_COMPILE_OPTIONS
    -Wall
    -Wextra
    -Werror
    -fsanitize=address,undefined
    -fno-omit-frame-pointer
)
set(GCEX_LINK_OPTIONS
    -fsanitize=address,undefined
)

add_library(gcex_matching_engine
    src/order_book.cpp
)
target_include_directories(gcex_matching_engine PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_compile_options(gcex_matching_engine PRIVATE ${GCEX_COMPILE_OPTIONS})
target_link_options(gcex_matching_engine PRIVATE ${GCEX_LINK_OPTIONS})

enable_testing()

add_executable(test_order_book
    tests/test_order_book.cpp
)
target_link_libraries(test_order_book PRIVATE gcex_matching_engine)
target_compile_options(test_order_book PRIVATE ${GCEX_COMPILE_OPTIONS})
target_link_options(test_order_book PRIVATE ${GCEX_LINK_OPTIONS})

add_test(NAME test_order_book COMMAND test_order_book)

add_executable(cpp_diff_runner
    src/diff_runner.cpp
)
target_link_libraries(cpp_diff_runner PRIVATE gcex_matching_engine)
target_compile_options(cpp_diff_runner PRIVATE ${GCEX_COMPILE_OPTIONS})
target_link_options(cpp_diff_runner PRIVATE ${GCEX_LINK_OPTIONS})
