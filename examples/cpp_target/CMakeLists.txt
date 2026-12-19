cmake_minimum_required(VERSION 3.16)
project(structlens_demo_target LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(demo_game demo_game.cpp)
if(MSVC)
    target_compile_options(demo_game PRIVATE /O2 /GR)
else()
    target_compile_options(demo_game PRIVATE -O2 -frtti)
endif()
