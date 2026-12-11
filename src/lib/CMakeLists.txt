# RAT-neutral shared infrastructure and NR-exclusive protocol/control libraries.
# Monolithic common-lib was retired so LTE targets no longer inherit NR ASN.1 or
# 5G protocol libraries.

add_library(common-crypto
    crypt/crypt.cpp
    crypt/crypt.hpp
    crypt/eea2.cpp
    crypt/eea2.hpp
    crypt/eea3.cpp
    crypt/eea3.hpp
    crypt/eia2.cpp
    crypt/eia2.hpp
    crypt/mac.cpp
    crypt/mac.hpp
    crypt/milenage.cpp
    crypt/milenage.hpp
    crypt/snow3g.cpp
    crypt/snow3g.hpp
    crypt/uea2.cpp
    crypt/uea2.hpp
    crypt/zuc.cpp
    crypt/zuc.hpp
)
target_compile_options(common-crypto PRIVATE -Wall -Wextra -pedantic -Wno-unused-parameter)
target_link_libraries(common-crypto PUBLIC utils PRIVATE ext)

add_library(common-udp
    udp/server.cpp
    udp/server.hpp
    udp/server_task.cpp
    udp/server_task.hpp
)
target_compile_options(common-udp PRIVATE -Wall -Wextra -pedantic -Wno-unused-parameter)
target_link_libraries(common-udp PUBLIC utils)

add_library(common-sctp
    sctp/client.cpp
    sctp/client.hpp
    sctp/internal.cpp
    sctp/internal.hpp
    sctp/sctp.cpp
    sctp/sctp.hpp
    sctp/server.cpp
    sctp/server.hpp
    sctp/types.cpp
    sctp/types.hpp
)
target_compile_options(common-sctp PRIVATE -Wall -Wextra -pedantic -Wno-unused-parameter)
target_link_libraries(common-sctp PUBLIC utils PRIVATE sctp)

add_library(common-asn-utils
    asn/utils.cpp
    asn/utils.hpp
)
target_compile_options(common-asn-utils PRIVATE -Wall -Wextra -pedantic -Wno-unused-parameter)
target_link_libraries(common-asn-utils PUBLIC utils asn-asn1c)

add_library(common-app
    app/base_app.cpp
    app/base_app.hpp
    app/cli_base.cpp
    app/cli_base.hpp
    app/proc_table.cpp
    app/proc_table.hpp
)
target_compile_options(common-app PRIVATE -Wall -Wextra -pedantic -Wno-unused-parameter)
target_link_libraries(common-app PUBLIC utils common-udp)

# NR-exclusive application control and protocol components.
if (RANWEAVE_BUILD_NR)

add_library(nr-app
    app/cli_cmd.cpp
    app/cli_cmd.hpp
    app/monitor.cpp
    app/monitor.hpp
    app/ue_ctl.cpp
    app/ue_ctl.hpp
)
target_compile_options(nr-app PRIVATE -Wall -Wextra -pedantic -Wno-unused-parameter)
target_link_libraries(nr-app PUBLIC utils)

add_library(nr-ngap
    asn/ngap.cpp
    asn/ngap.hpp
    asn/ngap_msg.hpp
)
target_compile_options(nr-ngap PRIVATE -Wall -Wextra -pedantic -Wno-unused-parameter)
target_link_libraries(nr-ngap PUBLIC common-asn-utils asn-ngap utils)

add_library(nr-rrc
    asn/rrc.cpp
    asn/rrc.hpp
    rrc/encode.cpp
    rrc/encode.hpp
    rrc/rrc.cpp
    rrc/rrc.hpp
)
target_compile_options(nr-rrc PRIVATE -Wall -Wextra -pedantic -Wno-unused-parameter)
target_link_libraries(nr-rrc PUBLIC common-asn-utils asn-rrc utils)

add_library(nr-nas
    nas/base.cpp
    nas/base.hpp
    nas/eap.cpp
    nas/eap.hpp
    nas/encode.cpp
    nas/encode.hpp
    nas/enums.cpp
    nas/enums.hpp
    nas/ie1.cpp
    nas/ie1.hpp
    nas/ie2.cpp
    nas/ie2.hpp
    nas/ie3.cpp
    nas/ie3.hpp
    nas/ie4.cpp
    nas/ie4.hpp
    nas/ie6.cpp
    nas/ie6.hpp
    nas/msg.cpp
    nas/msg.hpp
    nas/nas.cpp
    nas/nas.hpp
    nas/proto_conf.cpp
    nas/proto_conf.hpp
    nas/storage.cpp
    nas/storage.hpp
    nas/utils.cpp
    nas/utils.hpp
    nas/values.cpp
    nas/values.hpp
)
target_compile_options(nr-nas PRIVATE -Wall -Wextra -pedantic -Wno-unused-parameter)
target_link_libraries(nr-nas PUBLIC utils)

add_library(nr-rls
    rls/rls_base.cpp
    rls/rls_base.hpp
    rls/rls_pdu.cpp
    rls/bearer_frame.cpp
    rls/rls_pdu.hpp
)
target_compile_options(nr-rls PRIVATE -Wall -Wextra -pedantic -Wno-unused-parameter)
target_link_libraries(nr-rls PUBLIC nr-rrc utils)

add_library(nr-rlc
    rlc/encoder.cpp
    rlc/encoder.hpp
    rlc/entity_am.cpp
    rlc/entity_am.hpp
    rlc/entity_tm.cpp
    rlc/entity_tm.hpp
    rlc/entity_um.cpp
    rlc/entity_um.hpp
    rlc/func.cpp
    rlc/func.hpp
    rlc/rlc.cpp
    rlc/rlc.hpp
    rlc/test.cpp
    rlc/test.hpp
    rlc/utils.cpp
    rlc/utils.hpp
)
target_compile_options(nr-rlc PRIVATE -Wall -Wextra -pedantic -Wno-unused-parameter)
target_link_libraries(nr-rlc PUBLIC utils)

endif ()
