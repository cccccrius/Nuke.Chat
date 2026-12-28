cmake_minimum_required(VERSION 3.16)
project(nuke_chat_server LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(PkgConfig REQUIRED)
pkg_check_modules(GTK4 REQUIRED IMPORTED_TARGET gtk4)
pkg_check_modules(JSON_GLIB REQUIRED IMPORTED_TARGET json-glib-1.0)
find_package(Qt6 REQUIRED COMPONENTS Widgets)
find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)

# --- Cible 1 : Binaire GTK4 (nuke_chat_gtk) ---
find_program(GLIB_COMPILE_RESOURCES glib-compile-resources REQUIRED)
set(GRESOURCE_C "${CMAKE_CURRENT_BINARY_DIR}/resources_gtk.c")

add_custom_command(
    OUTPUT "${GRESOURCE_C}"
    COMMAND "${GLIB_COMPILE_RESOURCES}"
            --target=resources_gtk.c.tmp
            --sourcedir=.
            --generate-source
            resources.gresource.xml
    COMMAND "${CMAKE_COMMAND}" -E copy_if_different
            "${CMAKE_CURRENT_SOURCE_DIR}/resources_gtk.c.tmp"
            "${GRESOURCE_C}"
    COMMAND "${CMAKE_COMMAND}" -E rm -f
            "${CMAKE_CURRENT_SOURCE_DIR}/resources_gtk.c.tmp"
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
    DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/resources.gresource.xml"
            "${CMAKE_CURRENT_SOURCE_DIR}/icon.png"
            "${CMAKE_CURRENT_SOURCE_DIR}/icon_128.png"
            "${CMAKE_CURRENT_SOURCE_DIR}/icon_64.png"
            "${CMAKE_CURRENT_SOURCE_DIR}/nuke.chat/index.html"
            "${CMAKE_CURRENT_SOURCE_DIR}/nuke.chat/style.css"
            "${CMAKE_CURRENT_SOURCE_DIR}/nuke.chat/app.js"
    VERBATIM
)

add_executable(nuke_chat_gtk
    main_gtk.cpp
    "${GRESOURCE_C}"
)

target_include_directories(nuke_chat_gtk PRIVATE ${OPENSSL_INCLUDE_DIR})
target_link_libraries(nuke_chat_gtk PRIVATE
    PkgConfig::GTK4
    PkgConfig::JSON_GLIB
    ${CMAKE_DL_LIBS}
    Threads::Threads
)

# --- Cible 2 : Binaire Qt6 (nuke_chat_qt) ---
set(CMAKE_AUTORCC ON)
add_executable(nuke_chat_qt
    main_qt.cpp
    resources.qrc
)

target_include_directories(nuke_chat_qt PRIVATE ${OPENSSL_INCLUDE_DIR})
target_link_libraries(nuke_chat_qt PRIVATE
    Qt6::Widgets
    PkgConfig::JSON_GLIB
    ${CMAKE_DL_LIBS}
    Threads::Threads
)
