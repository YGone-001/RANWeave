#pragma once

#include <cstdint>

struct cons
{
    // Version information
    static constexpr const uint8_t Major = 3;
    static constexpr const uint8_t Minor = 3;
    static constexpr const uint8_t Patch = 0;
    static constexpr const char *Project = "RANWeave";
    static constexpr const char *Tag = "v3.3.0";
    static constexpr const char *Name = "RANWeave v3.3.0";
    static constexpr const char *Owner = "ALİ GÜNGÖR";

    // Some port values
    static constexpr const uint16_t GtpPort = 2152;
    static constexpr const uint16_t RadioLinkPort = 4997;

    // TUN interface
    static constexpr const char *TunNamePrefix = "uesimtun";
    static constexpr const char *TunNetmask = "255.255.0.0";
    static constexpr const int TunMtu = 1400;

    // Constraints
    static constexpr const int MinNodeName = 3;
    static constexpr const int MaxNodeName = 1024;

    // Others
    static constexpr const char *CMD_SERVER_IP = "127.0.0.1";
    // Legacy runtime path, kept so nr-cli sees nodes started by older builds.
    static constexpr const char *PROC_TABLE_DIR = "/tmp/RANWEAVE.proc-table/";
    static constexpr const char *PROCESS_DIR = "/proc/";
    static constexpr const char DIR_SEPARATOR = '/';
};
