cmake_minimum_required(VERSION 3.20)
project(handshake VERSION 1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)

find_package(Qt6 6.4 REQUIRED COMPONENTS Widgets Network)
find_package(PkgConfig REQUIRED)
pkg_check_modules(LibNM REQUIRED IMPORTED_TARGET libnm>=1.44)

add_executable(handshake
    src/main.cpp
    src/window.cpp
    src/editor.cpp
    src/network.cpp
    src/visuals.cpp
)
target_compile_definitions(handshake PRIVATE QT_NO_KEYWORDS)
target_link_libraries(handshake PRIVATE Qt6::Widgets Qt6::Network PkgConfig::LibNM)
target_compile_options(handshake PRIVATE -Wall -Wextra -Wpedantic)

include(GNUInstallDirs)
install(TARGETS handshake RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES data/io.github.handshake.desktop DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)

include(CTest)
if(BUILD_TESTING)
    add_test(NAME handshake-version COMMAND handshake --version)
    set_tests_properties(handshake-version PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
        PASS_REGULAR_EXPRESSION "handshake [0-9]"
        TIMEOUT 15
    )
endif()
