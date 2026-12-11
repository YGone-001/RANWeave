file(GLOB_RECURSE LTE_ENB_HDR_FILES enb/*.hpp)
file(GLOB_RECURSE LTE_ENB_SRC_FILES enb/*.cpp)
file(GLOB_RECURSE LTE_UE_HDR_FILES ue/*.hpp)
file(GLOB_RECURSE LTE_UE_SRC_FILES ue/*.cpp)
add_library(lte-user-plane-common common/user-plane/ip_packet.cpp common/user-plane/ip_packet.hpp)
target_compile_options(lte-user-plane-common PRIVATE -Wall -Wextra -pedantic)
target_link_libraries(lte-user-plane-common PUBLIC ip-platform qos-platform)

# PLMN identity representation and TBCD codec shared by LTE UE and eNB.
add_library(lte-identity common/identity/plmn.cpp common/identity/plmn.hpp)
target_compile_options(lte-identity PRIVATE -Wall -Wextra -pedantic)

# Traffic Flow Template decoding and IPv4 classification. Shared by the eNB and
# the UE because both sides must agree on what a filter means.
add_library(lte-tft common/tft/tft.cpp common/tft/tft.hpp)
target_compile_options(lte-tft PRIVATE -Wall -Wextra -pedantic)
target_link_libraries(lte-tft PUBLIC lte-user-plane-common)

add_library(lte-radio-link common/radio-link/radio_link.cpp common/radio-link/radio_link.hpp)
target_compile_options(lte-radio-link PRIVATE -Wall -Wextra -pedantic)

# LTE RRC (TS 36.331) UPER codec for the handover transparent containers.
# It is deliberately its own library: the RRC layer sits inside the S1AP
# container and must not be linked into the S1AP codec's translation units.
file(GLOB_RECURSE LTE_RRC_HDR_FILES common/rrc/*.hpp)
file(GLOB_RECURSE LTE_RRC_SRC_FILES common/rrc/*.cpp)
add_library(lte-rrc ${LTE_RRC_HDR_FILES} ${LTE_RRC_SRC_FILES})
target_compile_options(lte-rrc PRIVATE -Wall -Wextra -pedantic)
target_include_directories(lte-rrc PRIVATE ${PROJECT_SOURCE_DIR}/src/asn/lte-rrc)
target_link_libraries(lte-rrc PUBLIC asn-lte-rrc asn-asn1c)

# Phase 18-F-B4: the LTE Access Stratum key hierarchy. It is its own library
# because both the UE and the target eNB consume it and neither may depend on
# the other.
file(GLOB_RECURSE LTE_SECURITY_HDR_FILES common/security/*.hpp)
file(GLOB_RECURSE LTE_SECURITY_SRC_FILES common/security/*.cpp)
add_library(lte-security ${LTE_SECURITY_HDR_FILES} ${LTE_SECURITY_SRC_FILES})
target_compile_options(lte-security PRIVATE -Wall -Wextra -pedantic)
target_link_libraries(lte-security PUBLIC common-crypto utils asn-lte-rrc)
target_include_directories(lte-security PRIVATE ${PROJECT_SOURCE_DIR}/src/asn/lte-rrc)

# Phase 18-F-B6-A: the simulated Uu bearer transport, RLC TM and the SRB0
# initial RRC access path.
file(GLOB_RECURSE LTE_RRC_RUNTIME_HDR_FILES common/rrc-runtime/*.hpp)
file(GLOB_RECURSE LTE_RRC_RUNTIME_SRC_FILES common/rrc-runtime/*.cpp)
add_library(lte-rrc-runtime ${LTE_RRC_RUNTIME_HDR_FILES} ${LTE_RRC_RUNTIME_SRC_FILES})
target_compile_options(lte-rrc-runtime PRIVATE -Wall -Wextra -pedantic)
target_include_directories(lte-rrc-runtime PRIVATE ${PROJECT_SOURCE_DIR}/src/asn/lte-rrc)
target_link_libraries(lte-rrc-runtime PUBLIC asn-lte-rrc lte-security)

add_library(lte-enb-lib ${LTE_ENB_HDR_FILES} ${LTE_ENB_SRC_FILES})
target_compile_options(lte-enb-lib PRIVATE -Wall -Wextra -pedantic)
target_link_libraries(lte-enb-lib PUBLIC utils common-sctp common-udp lte-identity lte-security lte-rrc-runtime lte-radio-link lte-user-plane-common lte-tft)

add_library(lte-ue-lib ${LTE_UE_HDR_FILES} ${LTE_UE_SRC_FILES})
target_compile_options(lte-ue-lib PRIVATE -Wall -Wextra -pedantic)
target_link_libraries(lte-ue-lib PUBLIC utils common-crypto common-udp lte-identity lte-security lte-rrc-runtime lte-radio-link lte-user-plane-common tun-platform lte-tft)
