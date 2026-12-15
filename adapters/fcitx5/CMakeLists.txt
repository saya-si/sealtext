cmake_minimum_required(VERSION 3.16)
project(sealtext-fcitx5 LANGUAGES CXX)

find_package(Fcitx5Core 5.1.11 REQUIRED)
add_library(sealtext MODULE sealtext.cpp)
target_compile_features(sealtext PRIVATE cxx_std_20)
target_link_libraries(sealtext PRIVATE Fcitx5::Core)
set(HELPER_DIR "${FCITX_INSTALL_LIBEXECDIR}/sealtext")
target_compile_definitions(sealtext PRIVATE HELPER_DIR="${HELPER_DIR}")

install(TARGETS sealtext LIBRARY DESTINATION "${FCITX_INSTALL_ADDONDIR}")
install(FILES sealtext.conf DESTINATION "${FCITX_INSTALL_PKGDATADIR}/addon")
install(PROGRAMS worker.py disclose.py DESTINATION "${HELPER_DIR}")
install(FILES selection.py DESTINATION "${HELPER_DIR}")
