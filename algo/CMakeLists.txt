cmake_minimum_required(VERSION 3.10)

project(oam C)

# Set C standard
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Include headers
include_directories(include)

# Source files
set(SOURCES
    src/srv6_oam.c
    src/utils.c
    src/ipv6.c
    src/main.c
)

# Create executable
add_executable(oam ${SOURCES})