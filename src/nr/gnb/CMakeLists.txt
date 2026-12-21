file(GLOB_RECURSE HDR_FILES *.hpp)
file(GLOB_RECURSE SRC_FILES *.cpp)

add_library(gnb ${HDR_FILES} ${SRC_FILES})

target_compile_options(gnb PRIVATE -Wall -Wextra -pedantic -Wno-unused-parameter)

target_link_libraries(gnb PUBLIC
    nr-bearer
    ip-platform
    qos-platform
    utils
    common-app
    common-asn-utils
    common-sctp
    common-udp
    nr-app
    nr-nas
    nr-ngap
    nr-rrc
    nr-rls
    asn-ngap
    asn-rrc
)

if(RANWEAVE_NGAP_RELEASE_WITNESS)
    target_compile_definitions(gnb PRIVATE RANWEAVE_NGAP_RELEASE_WITNESS=1)
endif()

if(RANWEAVE_D06_SEAM)
    target_compile_definitions(gnb PRIVATE RANWEAVE_D06_SEAM=1)
endif()
