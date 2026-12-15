cmake_minimum_required(VERSION 3.16)
project(sealtext-fcitx5-return LANGUAGES CXX)

find_package(Fcitx5Core 5.1.12 REQUIRED)
add_library(sealtextreturn MODULE sealtextreturn.cpp)
target_compile_features(sealtextreturn PRIVATE cxx_std_20)
target_compile_options(sealtextreturn PRIVATE -Wall -Wextra -Wpedantic -Werror)
target_link_libraries(sealtextreturn PRIVATE Fcitx5::Core)

install(TARGETS sealtextreturn LIBRARY DESTINATION "${FCITX_INSTALL_ADDONDIR}")
install(FILES sealtextreturn.conf DESTINATION "${FCITX_INSTALL_PKGDATADIR}/addon")
