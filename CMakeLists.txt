# mu2e-certbot is a Python tool; CMake installs it, its man pages and config,
# and runs the test suite through CTest. There is no compiled code.
#   cmake -S . -B build && cmake --build build && ctest --test-dir build --output-on-failure
#   cmake --install build --prefix /usr/local
cmake_minimum_required(VERSION 3.16)
project(mu2e-certbot VERSION 0.1.0 LANGUAGES NONE)

# No compiled language, so GNUInstallDirs cannot infer lib vs lib64: state it.
set(CMAKE_INSTALL_LIBDIR lib CACHE PATH "object code libraries (lib)")
include(GNUInstallDirs)
# Prefer the project venv (./bootstrap.sh), which has pytest; override with -DPython3_EXECUTABLE=...
if(NOT Python3_EXECUTABLE AND EXISTS ${CMAKE_SOURCE_DIR}/venv/bin/python)
  set(Python3_EXECUTABLE ${CMAKE_SOURCE_DIR}/venv/bin/python)
endif()
find_package(Python3 3.9 COMPONENTS Interpreter REQUIRED)

install(DIRECTORY src/mu2e_certbot DESTINATION ${CMAKE_INSTALL_LIBDIR}/mu2e-certbot
        PATTERN "__pycache__" EXCLUDE)
install(FILES man/man1/mu2e-certbot.1 man/man1/mu2e-certbot-deploy.1
        DESTINATION ${CMAKE_INSTALL_MANDIR}/man1)
install(FILES man/man5/mu2e-certbot.yaml.5 DESTINATION ${CMAKE_INSTALL_MANDIR}/man5)
install(FILES config/mu2e-certbot.yaml config/mu2evault-ca.pem
        DESTINATION ${CMAKE_INSTALL_DATADIR}/mu2e-certbot/config)
install(PROGRAMS tools/mu2e-certbot-deploy DESTINATION ${CMAKE_INSTALL_BINDIR})
# Wrapper that runs the installed package; finds it relative to itself, so
# `cmake --install --prefix` works. Uses the system python3 (needs PyYAML).
file(WRITE ${CMAKE_BINARY_DIR}/mu2e-certbot
"#!/bin/sh\nd=$(cd \"$(dirname \"$0\")/..\" && pwd)/${CMAKE_INSTALL_LIBDIR}/mu2e-certbot\nexec python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); from mu2e_certbot.cli import main; sys.exit(main(sys.argv[2:]))' \"$d\" \"$@\"\n")
install(PROGRAMS ${CMAKE_BINARY_DIR}/mu2e-certbot DESTINATION ${CMAKE_INSTALL_SBINDIR})

enable_testing()
add_test(NAME pytest COMMAND ${Python3_EXECUTABLE} -m pytest -q
         WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
