add_library(nr-security STATIC security/key_derivation.cpp security/security_context.cpp)
target_link_libraries(nr-security PRIVATE common-crypto)
target_compile_options(nr-security PRIVATE -Wall -Wextra -pedantic)

add_library(nr-pdcp STATIC pdcp/codec.cpp pdcp/tx.cpp pdcp/rx.cpp)
target_link_libraries(nr-pdcp PUBLIC nr-security)
target_compile_options(nr-pdcp PRIVATE -Wall -Wextra -pedantic)

add_library(nr-bearer STATIC bearer/srb.cpp bearer/drb.cpp bearer/drb_config.cpp bearer/rrc_config.cpp bearer/rrc_security.cpp)
target_link_libraries(nr-bearer PUBLIC nr-pdcp nr-rlc nr-rls nr-rrc PRIVATE common-crypto ip-platform)
target_compile_options(nr-bearer PRIVATE -Wall -Wextra -pedantic)

add_library(nr-sdap STATIC sdap/entity.cpp sdap/qos_rules.cpp)
target_link_libraries(nr-sdap PUBLIC utils ip-platform)
target_compile_options(nr-sdap PRIVATE -Wall -Wextra -pedantic)
target_link_libraries(nr-bearer PUBLIC nr-sdap)
