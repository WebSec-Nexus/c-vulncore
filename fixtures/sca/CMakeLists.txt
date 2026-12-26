cmake_minimum_required(VERSION 3.20)
project(TestCMakeProject C)

include(FetchContent)
FetchContent_Declare(
    expat
    GIT_REPOSITORY https://github.com/libexpat/libexpat.git
    GIT_TAG v2.4.1
)

find_package(libpng 1.6.30 REQUIRED)
