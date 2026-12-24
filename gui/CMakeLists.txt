cmake_minimum_required(VERSION 3.20)
project(ent8_gui VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
set(CMAKE_AUTOUIC ON)

find_package(Qt6 REQUIRED COMPONENTS Widgets)

set(GUI_SOURCES
    src/main.cpp
    src/MainWindow.hpp
    src/MainWindow.cpp
    src/MainWindowInfo.hpp
    src/MainWindowInfo.cpp
    src/PeInspector.hpp
    src/PeInspector.cpp
    src/SplashScreen.hpp
    src/SplashScreen.cpp
    resources/ent8.qrc
)
if(WIN32)
    list(APPEND GUI_SOURCES resources/ent8.rc)
endif()

add_executable(ent8_gui ${GUI_SOURCES})

target_link_libraries(ent8_gui PRIVATE Qt6::Widgets)

if(MSVC)
    target_compile_options(ent8_gui PRIVATE /W3 /utf-8)
    set_target_properties(ent8_gui PROPERTIES WIN32_EXECUTABLE ON)
endif()
