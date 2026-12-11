file(GLOB_RECURSE HDR_FILES *.hpp)
file(GLOB_RECURSE SRC_FILES *.cpp)

add_library(tun-platform ${HDR_FILES} ${SRC_FILES})

target_compile_options(tun-platform PRIVATE -Wall -Wextra -pedantic)
target_link_libraries(tun-platform PUBLIC ip-platform PRIVATE utils pthread)
