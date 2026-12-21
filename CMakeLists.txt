cmake_minimum_required(VERSION 3.17)
project(RANWeave)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_C_STANDARD 11)

include_directories(src)

#################### BUILD OPTIONS ####################

# Build options use the canonical RANWEAVE_* names.

option(RANWEAVE_BUILD_LTE "Build LTE protocol libraries and executables" ON)
option(RANWEAVE_BUILD_NR "Build 5G NR protocol libraries and executables" ON)
if (NOT RANWEAVE_BUILD_LTE AND NOT RANWEAVE_BUILD_NR)
    message(FATAL_ERROR "At least one of RANWEAVE_BUILD_LTE or RANWEAVE_BUILD_NR must be ON")
endif ()

# Builds every target with the given sanitizers, e.g. -DRANWEAVE_SANITIZE=address,undefined. UBSan findings abort
# instead of only being printed, so that they fail the test that triggered them.
set(RANWEAVE_SANITIZE "" CACHE STRING "Comma separated sanitizers to build with, e.g. address,undefined")
if (RANWEAVE_SANITIZE)
    add_compile_options(-fsanitize=${RANWEAVE_SANITIZE} -fno-sanitize-recover=all -fno-omit-frame-pointer)
    add_link_options(-fsanitize=${RANWEAVE_SANITIZE})
    # Bounds checks in the standard containers as well: ASan cannot see an index past the size of a vector as long as
    # it is still within its capacity.
    add_compile_definitions(_GLIBCXX_ASSERTIONS)
endif ()

# Instruments the first-party libraries for gcov; meant for a Debug build. Applied once the targets exist, below.
option(RANWEAVE_COVERAGE "Instrument the first-party code for coverage reports" OFF)

# Test-only, read-only witness sink for the NGAP UE Context Release acceptance point. Default OFF: release builds carry
# no witness code. When ON, the gNB appends structured JSON lines to $RANWEAVE_NGAP_WITNESS_FILE at the real
# release-acceptance / RRC-ack / GTP-ack / Release-Complete points. It never changes a protocol decision.
option(RANWEAVE_NGAP_RELEASE_WITNESS "Enable the read-only NGAP release witness sink for isolated tests" OFF)

# Test-only, default-OFF GTP scheduling seam for isolated D06 (GTP configuration transaction) tests. When ON, the gNB GTP
# task can be paused at a legal boundary (D06A before consuming a DATA_TRANSACTION; D06B right before enqueueing its
# ordinary result) via an env-file gate. It never reorders the FIFO, drops/duplicates or changes default scheduling.
option(RANWEAVE_D06_SEAM "Enable the default-OFF GTP scheduling seam for isolated D06 tests" OFF)

#################### SUB DIRECTORIES ####################

add_subdirectory(src/ext)
add_subdirectory(src/utils)
add_subdirectory(src/asn/asn1c)
if (RANWEAVE_BUILD_NR)
    add_subdirectory(src/asn/rrc)
    add_subdirectory(src/asn/ngap)
endif ()
if (RANWEAVE_BUILD_LTE)
    add_subdirectory(src/asn/lte-rrc)
endif ()
add_subdirectory(src/lib)
add_subdirectory(src/platform/ip)
add_subdirectory(src/platform/qos)
add_subdirectory(src/platform/tun)
if (RANWEAVE_BUILD_NR)
    add_subdirectory(src/nr/common)
    add_subdirectory(src/nr/gnb)
    add_subdirectory(src/nr/ue)
endif ()
if (RANWEAVE_BUILD_LTE)
    add_subdirectory(src/lte)
endif ()

include(cmake/ArchitectureGate.cmake)

#################### GNB & UE EXECUTABLES ####################

if (RANWEAVE_BUILD_NR)
    add_executable(nr-gnb src/apps/nr-gnb/main.cpp)
    target_compile_options(nr-gnb PRIVATE -Wall -Wextra -pedantic)
    target_link_libraries(nr-gnb PRIVATE pthread gnb common-app nr-app)

    add_executable(nr-ue src/apps/nr-ue/main.cpp)
    target_compile_options(nr-ue PRIVATE -Wall -Wextra -pedantic)
    target_link_libraries(nr-ue PRIVATE pthread ue common-app nr-app)
endif ()

###################### IF BINDER ######################
add_library(devbnd SHARED src/integrations/devbnd/binder.cpp)
target_compile_options(devbnd PRIVATE -D_GNU_SOURCE -Wall -Wextra)
target_link_options(devbnd PRIVATE -nostartfiles)
target_link_libraries(devbnd dl)
if (RANWEAVE_SANITIZE)
    # devbnd is LD_PRELOADed into arbitrary programs, which cannot pull in a sanitizer runtime that way.
    target_compile_options(devbnd PRIVATE -fno-sanitize=all)
    target_link_options(devbnd PRIVATE -fno-sanitize=all)
endif ()

#################### CLI EXECUTABLE ####################
if (RANWEAVE_BUILD_NR)
    add_executable(nr-cli src/apps/nr-cli/main.cpp)
    target_compile_options(nr-cli PRIVATE -Wall -Wextra -pedantic)
    target_link_libraries(nr-cli PRIVATE pthread common-app utils)
endif ()

#################### LTE ENB & UE EXECUTABLES ####################
if (RANWEAVE_BUILD_LTE)
    add_executable(lte-enb src/apps/lte-enb/main.cpp)
    target_compile_options(lte-enb PRIVATE -Wall -Wextra -pedantic)
    target_link_libraries(lte-enb PRIVATE pthread lte-enb-lib)

    add_executable(lte-ue src/apps/lte-ue/main.cpp)
    target_compile_options(lte-ue PRIVATE -Wall -Wextra -pedantic)
    target_link_libraries(lte-ue PRIVATE pthread lte-ue-lib)
endif ()


#################### ARCHITECTURE REGRESSION GATE ####################
if (TARGET common-lib)
    message(FATAL_ERROR "Architecture violation: monolithic 'common-lib' must not exist")
endif ()

set(_ranweave_shared_targets
    utils
    tun-platform
    ip-platform
    qos-platform
    common-crypto
    common-udp
    common-sctp
    common-asn-utils
    common-app
)
set(_ranweave_nr_targets
    gnb
    ue
    nr-gnb
    nr-ue
    nr-cli
    asn-ngap
    asn-rrc
    nr-ngap
    nr-rrc
    nr-nas
    nr-rls
    nr-rlc
    nr-security
    nr-pdcp
    nr-bearer
    nr-sdap
    nr-app
)
set(_ranweave_lte_targets
    lte-enb
    lte-ue
    lte-enb-lib
    lte-ue-lib
    lte-identity
    lte-security
    lte-rrc-runtime
    lte-rrc
    lte-radio-link
    lte-tft
    lte-user-plane-common
    asn-lte-rrc
)

# Shared infrastructure must not depend on either RAT's node or protocol targets.
foreach (_shared IN LISTS _ranweave_shared_targets)
    foreach (_rat_target IN LISTS _ranweave_nr_targets _ranweave_lte_targets)
        ranweave_require_no_target_dependency(${_shared} ${_rat_target})
    endforeach ()
endforeach ()

# LTE targets must not depend on NR node or NR protocol/codec targets.
foreach (_lte_target IN LISTS _ranweave_lte_targets)
    foreach (_nr_target IN LISTS _ranweave_nr_targets)
        ranweave_require_no_target_dependency(${_lte_target} ${_nr_target})
    endforeach ()
endforeach ()

# NR targets must not depend on LTE node or LTE protocol/codec targets.
foreach (_nr_target IN LISTS _ranweave_nr_targets)
    foreach (_lte_target IN LISTS _ranweave_lte_targets)
        ranweave_require_no_target_dependency(${_nr_target} ${_lte_target})
    endforeach ()
endforeach ()

# CLI must not pull in NR node implementations or protocol codecs.
foreach (_cli_forbidden IN ITEMS gnb ue asn-ngap asn-rrc nr-ngap nr-rrc nr-nas nr-rls nr-rlc nr-security nr-pdcp nr-bearer nr-sdap)
    ranweave_require_no_target_dependency(nr-cli ${_cli_forbidden})
endforeach ()

# NR protocol and bearer libraries are independent of either complete node.
foreach (_engine IN ITEMS nr-rlc nr-security nr-pdcp nr-bearer nr-sdap)
    foreach (_node IN ITEMS nr-gnb nr-ue gnb ue)
        ranweave_require_no_target_dependency(${_engine} ${_node})
    endforeach ()
endforeach ()
ranweave_require_no_target_dependency(nr-pdcp nr-rlc)
ranweave_require_no_target_dependency(nr-security nr-rlc)
ranweave_require_no_target_dependency(nr-security nr-pdcp)

# Intra-LTE node and identity boundaries.
ranweave_require_no_target_dependency(lte-ue lte-enb-lib)
ranweave_require_no_target_dependency(lte-ue-lib lte-enb-lib)
ranweave_require_no_target_dependency(lte-enb lte-ue-lib)
ranweave_require_no_target_dependency(lte-enb-lib lte-ue-lib)
ranweave_require_no_target_dependency(lte-identity lte-ue-lib)
ranweave_require_no_target_dependency(lte-identity lte-enb-lib)
ranweave_require_no_target_dependency(lte-identity asn-lte-rrc)

#################### TEST EXECUTABLE ####################
# Built by default so the tests cannot rot, but it is not part of what `make build` installs.
option(BUILD_TESTS "Build the nr-tests executable" ON)

if (BUILD_TESTS AND RANWEAVE_BUILD_LTE AND RANWEAVE_BUILD_NR)
    # CONFIGURE_DEPENDS so that adding a test file re-runs cmake instead of silently skipping it.
    file(GLOB_RECURSE TEST_SRC_FILES CONFIGURE_DEPENDS test/*.cpp)
    add_executable(nr-tests ${TEST_SRC_FILES})
    target_include_directories(nr-tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    # Fixture files (shipped example configurations) are addressed through this
    # absolute path: ctest runs the binary from the build directory, so a path
    # relative to the source tree would not resolve.
    target_compile_definitions(nr-tests PRIVATE RANWEAVE_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
    target_compile_options(nr-tests PRIVATE -Wall -Wextra -pedantic)
    target_include_directories(nr-tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/asn/lte-rrc
                                                ${CMAKE_CURRENT_SOURCE_DIR}/src/asn/asn1c)
    target_link_libraries(nr-tests PRIVATE
        pthread
        utils
        ext
        common-crypto
        common-udp
        common-sctp
        common-asn-utils
        common-app
        nr-app
        nr-nas
        nr-rrc
        nr-rls
        nr-rlc
        nr-security
        nr-pdcp
        ue
        gnb
        lte-enb-lib
        lte-rrc
        lte-ue-lib
    )

    # The deterministic EPC peer for the two-process Attach acceptance. It is a
    # test artifact, never installed, and it links the production eNB bridge and
    # NAS code rather than reimplementing them.
    add_executable(lte-uu-attach-peer tools/lte-uu-attach-peer.cpp)
    target_compile_options(lte-uu-attach-peer PRIVATE -Wall -Wextra -pedantic)
    target_include_directories(lte-uu-attach-peer PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/asn/lte-rrc
                                                        ${CMAKE_CURRENT_SOURCE_DIR}/src/asn/asn1c)
    target_link_libraries(lte-uu-attach-peer PRIVATE pthread common-crypto utils ext lte-enb-lib lte-rrc lte-ue-lib)
    add_dependencies(nr-tests lte-uu-attach-peer)

    # The deterministic SGW-U/PGW-U user-plane endpoint terminates the real
    # GTP-U tunnel and owns a real Core-side Linux TUN.
    add_executable(lte-uu-sgw-peer tools/lte-uu-sgw-peer.cpp)
    target_compile_options(lte-uu-sgw-peer PRIVATE -Wall -Wextra -pedantic)
    target_include_directories(lte-uu-sgw-peer PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/asn/lte-rrc
                                                      ${CMAKE_CURRENT_SOURCE_DIR}/src/asn/asn1c)
    target_link_libraries(lte-uu-sgw-peer PRIVATE pthread common-udp utils ext lte-enb-lib lte-ue-lib
                          lte-user-plane-common)
    add_dependencies(nr-tests lte-uu-sgw-peer)

    # The production eNB + deterministic MME user-plane peer.
    add_executable(lte-uu-user-plane-peer tools/lte-uu-user-plane-peer.cpp)
    target_compile_options(lte-uu-user-plane-peer PRIVATE -Wall -Wextra -pedantic)
    target_include_directories(lte-uu-user-plane-peer PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/asn/lte-rrc
                                                             ${CMAKE_CURRENT_SOURCE_DIR}/src/asn/asn1c)
    target_link_libraries(lte-uu-user-plane-peer PRIVATE pthread common-crypto utils ext lte-enb-lib lte-rrc lte-ue-lib)
    add_dependencies(nr-tests lte-uu-user-plane-peer)

    # Real UDP/TCP traffic probe used inside the acceptance network namespaces.
    # It is a test tool, not part of the production stack.
    add_executable(lte-uu-traffic-probe tools/lte-uu-traffic-probe.cpp)
    target_compile_options(lte-uu-traffic-probe PRIVATE -Wall -Wextra -pedantic)
    target_link_libraries(lte-uu-traffic-probe PRIVATE pthread utils)
    add_dependencies(nr-tests lte-uu-traffic-probe)

    add_executable(nr-integration-peer tools/nr-integration-peer.cpp)
    target_compile_options(nr-integration-peer PRIVATE -Wall -Wextra -pedantic)
    target_link_libraries(nr-integration-peer PRIVATE gnb ue common-crypto)

    enable_testing()
    # Registers each doctest test case as its own ctest test, as listed by the built binary, so a failure or a crash
    # is reported against the test case that caused it instead of the whole suite. A test that hangs fails after a
    # minute rather than holding the run up for ctest's default of 25.
    include(src/ext/doctest/doctest.cmake)
    doctest_discover_tests(nr-tests PROPERTIES TIMEOUT 60)
elseif (BUILD_TESTS)
    message(STATUS "Combined nr-tests requires both RANWEAVE_BUILD_LTE=ON and RANWEAVE_BUILD_NR=ON; skipping test executables in standalone single-RAT build.")
endif ()

#################### OFFLINE EXPERIMENTS ####################
# Measurement tools that must never run inside the CI matrix. They are off by
# default so a normal build and every CI job stay exactly as they were; a
# measurement run configures with -DBUILD_EXPERIMENTS=ON.
option(BUILD_EXPERIMENTS "Build the offline measurement tools in tools/" OFF)

if (BUILD_EXPERIMENTS AND RANWEAVE_BUILD_LTE)
    add_executable(lte-downlink-experiment tools/lte-downlink-receive-experiment.cpp)
    target_compile_options(lte-downlink-experiment PRIVATE -Wall -Wextra -pedantic)
    target_link_libraries(lte-downlink-experiment PRIVATE pthread common-udp lte-ue-lib lte-enb-lib)

    add_executable(lte-socket-buffer-experiment tools/lte-socket-buffer-experiment.cpp)
    target_compile_options(lte-socket-buffer-experiment PRIVATE -Wall -Wextra -pedantic)
    target_link_libraries(lte-socket-buffer-experiment PRIVATE pthread common-udp lte-enb-lib)
endif ()

#################### COVERAGE ####################
# Only the first-party libraries are instrumented. The generated ASN.1 code and the vendored libraries would dominate
# the report and slow the build down, and they are not what the tests are written for.
if (RANWEAVE_COVERAGE)
    foreach (target
             utils
             tun-platform
             ip-platform
             qos-platform
             common-crypto
             common-udp
             common-sctp
             common-asn-utils
             common-app
             nr-app
             nr-ngap
             nr-rrc
             nr-nas
             nr-rls
             nr-rlc
             nr-security
             nr-pdcp
             nr-bearer
             nr-sdap
             gnb
             ue
             lte-identity
             lte-user-plane-common
             lte-tft
             lte-radio-link
             lte-security
             lte-rrc-runtime
             lte-enb-lib
             lte-ue-lib)
        if (TARGET ${target})
            target_compile_options(${target} PRIVATE --coverage)
            target_link_options(${target} INTERFACE --coverage)
        endif ()
    endforeach ()
    if (TARGET nr-tests)
        if (TARGET nr-ngap)
            add_dependencies(nr-tests nr-ngap)
        endif ()
    endif ()
endif ()
