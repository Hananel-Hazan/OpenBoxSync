cmake_minimum_required(VERSION 3.16)
project(openboxsync-dolphin-badges VERSION 0.4.9.2 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_AUTOMOC ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(BUILD_SHARED_LIBS ON CACHE BOOL "Build shared Qt/KF6 plugin module" FORCE)

if(NOT CMAKE_LIBRARY_OUTPUT_DIRECTORY)
    set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
endif()

if(NOT DEFINED KDE_INSTALL_PLUGINDIR)
    set(KDE_INSTALL_PLUGINDIR "lib/qt6/plugins")
endif()

find_package(Qt6 REQUIRED COMPONENTS Core)
find_package(KF6CoreAddons REQUIRED)
find_package(KF6KIO REQUIRED)

kcoreaddons_add_plugin(openboxsync-dolphin-badges
    SOURCES
        openboxsync_dolphin_badges.cpp
        openboxsync_dolphin_badges.h
    INSTALL_NAMESPACE "kf6/overlayicon"
)

set_target_properties(openboxsync-dolphin-badges PROPERTIES
    PREFIX ""
    OUTPUT_NAME "openboxsync-dolphin-badges"
)

target_link_libraries(openboxsync-dolphin-badges
    PRIVATE
        Qt6::Core
        KF6::CoreAddons
        KF6::KIOCore
)

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(openboxsync-dolphin-badges PRIVATE -Wall -Wextra -Werror)
endif()
