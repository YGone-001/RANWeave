#pragma once

#include "nr-fixture-ngap.hpp"

#include <ifaddrs.h>
#include <net/if.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <functional>
#include <thread>

namespace nr_fixture
{
inline std::string tunFor(const sockaddr_in &address)
{
    ifaddrs *entries{};
    require(getifaddrs(&entries) == 0, "unable to enumerate UE interfaces");
    std::unique_ptr<ifaddrs, decltype(&freeifaddrs)> guard(entries, freeifaddrs);
    for (auto *entry = entries; entry; entry = entry->ifa_next)
    {
        if (entry->ifa_addr && entry->ifa_addr->sa_family == AF_INET &&
            reinterpret_cast<sockaddr_in *>(entry->ifa_addr)->sin_addr.s_addr == address.sin_addr.s_addr &&
            std::string(entry->ifa_name).rfind("nrtest", 0) == 0 && (entry->ifa_flags & IFF_UP))
            return entry->ifa_name;
    }
    return {};
}

inline std::string waitForTun(const sockaddr_in &address, bool active)
{
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    for (;;)
    {
        auto name = tunFor(address);
        if (name.empty() != active)
            return name;
        require(std::chrono::steady_clock::now() < deadline, "UE TUN did not reach expected state");
        std::this_thread::sleep_for(10ms);
    }
}

inline void sendDatagram(int fd, const sockaddr_in &to, const void *data, size_t size)
{
    require(sendto(fd, data, size, 0, reinterpret_cast<const sockaddr *>(&to), sizeof(to)) ==
                static_cast<ssize_t>(size), "datagram send failed");
}

inline uint16_t read16(const uint8_t *data)
{
    return (static_cast<uint16_t>(data[0]) << 8) | data[1];
}

inline void put16(uint8_t *bytes, uint16_t value)
{
    bytes[0] = value >> 8;
    bytes[1] = value & 0xff;
}

inline uint16_t ipChecksum(const uint8_t *bytes)
{
    uint32_t sum{};
    for (int i = 0; i < 20; i += 2)
        sum += read16(bytes + i);
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return static_cast<uint16_t>(~sum);
}

class Traffic
{
    const int upf;
    const uint32_t dlTeid;
    const uint32_t ulTeid;
    const int psi;
    const uint8_t qfi;
    const sockaddr_in ue;
    const sockaddr_in remote;
    const sockaddr_in n3 = endpoint("127.0.0.2", 2152);
    const std::string tun;
    const int timeoutMs;
    Socket app{socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0)};

  public:
    // Optional ownership guard (used by the gNB-initiated reset modes): invoked before any application packet is
    // emitted, so traffic is only produced over a session mapping still active in the synthetic AMF resource table.
    std::function<void()> guard;

    Traffic(int upf, uint32_t dlTeid, uint32_t ulTeid, int psi, const char *ueIp, const char *remoteIp, int qfi,
            int timeoutMs = 3000)
        : upf(upf), dlTeid(dlTeid), ulTeid(ulTeid), psi(psi), qfi(qfi), ue(endpoint(ueIp, 41000 + psi)),
          remote(endpoint(remoteIp, 42000 + psi)), tun(waitForTun(ue, true)), timeoutMs(timeoutMs)
    {
        require(setsockopt(app, SOL_SOCKET, SO_BINDTODEVICE, tun.c_str(), tun.size() + 1) == 0,
                "unable to constrain application socket to the session TUN");
        bindSocket(app, ue);
        std::cout << "NR-TUN-CONFIGURED psi=" << psi << " tun=" << tun << " ip=" << ueIp << std::endl;
    }

    void triggerUplink(const std::string &payload) const
    {
        if (guard)
            guard();
        sendDatagram(app, remote, payload.data(), payload.size());
    }

    void uplink(const std::string &payload, bool expected = true) const
    {
        if (guard)
            guard();
        sendDatagram(app, remote, payload.data(), payload.size());
        require(readable(upf, expected ? timeoutMs : 200) == expected, "unexpected N3 uplink result");
        if (!expected)
            return;

        uint8_t wire[2048];
        sockaddr_in from{};
        socklen_t fromSize = sizeof(from);
        const auto n = recvfrom(upf, wire, sizeof(wire), 0, reinterpret_cast<sockaddr *>(&from), &fromSize);
        const size_t innerSize = 28 + payload.size();
        require(n == static_cast<ssize_t>(16 + innerSize) && from.sin_addr.s_addr == n3.sin_addr.s_addr &&
                    from.sin_port == n3.sin_port, "unexpected N3 datagram length or origin");
        const std::array<uint8_t, 16> header{
            0x34, 0xff, static_cast<uint8_t>((8 + innerSize) >> 8), static_cast<uint8_t>(8 + innerSize),
            static_cast<uint8_t>(ulTeid >> 24), static_cast<uint8_t>(ulTeid >> 16),
            static_cast<uint8_t>(ulTeid >> 8), static_cast<uint8_t>(ulTeid),
            0, 0, 0, 0x85, 1, 0x10, qfi, 0};
        require(std::equal(header.begin(), header.end(), wire), "UL TEID or PDU Session Container bytes differ");
        const auto *ip = wire + header.size();
        require(ip[0] == 0x45 && ip[9] == IPPROTO_UDP && read16(ip + 2) == innerSize && ipChecksum(ip) == 0 &&
                    std::memcmp(ip + 12, &ue.sin_addr, 4) == 0 && std::memcmp(ip + 16, &remote.sin_addr, 4) == 0 &&
                    read16(ip + 20) == ntohs(ue.sin_port) && read16(ip + 22) == ntohs(remote.sin_port) &&
                    read16(ip + 24) == 8 + payload.size() && std::memcmp(ip + 28, payload.data(), payload.size()) == 0,
                "N3 uplink inner IPv4/UDP did not match the TUN application");
        require(!readable(upf, 60), "duplicate N3 uplink");
        std::cout << "NR-N3-UPLINK psi=" << psi << " payload=" << payload << " wire="
                  << OctetString::FromArray(wire, n).toHexString() << std::endl;
    }

    void downlink(const std::string &payload, bool expected = true, uint32_t otherTeid = 0, uint8_t otherQfi = 0) const
    {
        if (guard)
            guard();
        const auto teid = otherTeid ? otherTeid : dlTeid;
        const auto innerSize = 28 + payload.size();
        std::vector<uint8_t> wire(16 + innerSize);
        wire[0] = 0x34;
        wire[1] = 0xff;
        put16(wire.data() + 2, 8 + innerSize);
        put16(wire.data() + 4, teid >> 16);
        put16(wire.data() + 6, teid & 0xffff);
        wire[11] = 0x85;
        wire[12] = 1;
        wire[14] = otherQfi ? otherQfi : qfi;

        auto *ip = wire.data() + 16;
        ip[0] = 0x45;
        put16(ip + 2, innerSize);
        ip[8] = 64;
        ip[9] = IPPROTO_UDP;
        std::memcpy(ip + 12, &remote.sin_addr, 4);
        std::memcpy(ip + 16, &ue.sin_addr, 4);
        put16(ip + 10, ipChecksum(ip));
        put16(ip + 20, ntohs(remote.sin_port));
        put16(ip + 22, ntohs(ue.sin_port));
        put16(ip + 24, 8 + payload.size());
        std::memcpy(ip + 28, payload.data(), payload.size());
        sendDatagram(upf, n3, wire.data(), wire.size());
        require(readable(app, expected ? timeoutMs : 200) == expected, "unexpected TUN downlink result");
        if (!expected)
            return;

        std::array<char, 2048> bytes{};
        sockaddr_in from{};
        socklen_t fromSize = sizeof(from);
        auto n = recvfrom(app, bytes.data(), bytes.size(), 0, reinterpret_cast<sockaddr *>(&from), &fromSize);
        require(n == static_cast<ssize_t>(payload.size()) && from.sin_addr.s_addr == remote.sin_addr.s_addr &&
                    from.sin_port == remote.sin_port && std::memcmp(bytes.data(), payload.data(), payload.size()) == 0,
                "TUN downlink application packet did not match N3");
        require(!readable(app, 60), "duplicate TUN downlink");
        std::cout << "NR-N3-DOWNLINK psi=" << psi << " payload=" << payload << " wire="
                  << OctetString::FromArray(wire.data(), wire.size()).toHexString() << std::endl;
    }

    // Low-burden "during-reset" probe variants: a bounded wait that returns false (and prints only the caller's
    // NOT-ESTABLISHED marker) when no actual receive happens, instead of failing. A received packet is still held to
    // the same strict N3/TUN payload validation as the normal probes and prints the normal NR-N3 line.
    bool uplinkTry(const std::string &payload, int waitMs = 400) const
    {
        if (guard)
            guard();
        sendDatagram(app, remote, payload.data(), payload.size());
        if (!readable(upf, waitMs))
            return false;
        uint8_t wire[2048];
        sockaddr_in from{};
        socklen_t fromSize = sizeof(from);
        const auto n = recvfrom(upf, wire, sizeof(wire), 0, reinterpret_cast<sockaddr *>(&from), &fromSize);
        const size_t innerSize = 28 + payload.size();
        require(n == static_cast<ssize_t>(16 + innerSize) && from.sin_addr.s_addr == n3.sin_addr.s_addr &&
                    from.sin_port == n3.sin_port, "unexpected N3 datagram length or origin");
        const std::array<uint8_t, 16> header{
            0x34, 0xff, static_cast<uint8_t>((8 + innerSize) >> 8), static_cast<uint8_t>(8 + innerSize),
            static_cast<uint8_t>(ulTeid >> 24), static_cast<uint8_t>(ulTeid >> 16),
            static_cast<uint8_t>(ulTeid >> 8), static_cast<uint8_t>(ulTeid),
            0, 0, 0, 0x85, 1, 0x10, qfi, 0};
        require(std::equal(header.begin(), header.end(), wire), "UL TEID or PDU Session Container bytes differ");
        const auto *ip = wire + header.size();
        require(ip[0] == 0x45 && ip[9] == IPPROTO_UDP && read16(ip + 2) == innerSize && ipChecksum(ip) == 0 &&
                    std::memcmp(ip + 12, &ue.sin_addr, 4) == 0 && std::memcmp(ip + 16, &remote.sin_addr, 4) == 0 &&
                    read16(ip + 20) == ntohs(ue.sin_port) && read16(ip + 22) == ntohs(remote.sin_port) &&
                    read16(ip + 24) == 8 + payload.size() && std::memcmp(ip + 28, payload.data(), payload.size()) == 0,
                "N3 uplink inner IPv4/UDP did not match the TUN application");
        std::cout << "NR-N3-UPLINK psi=" << psi << " payload=" << payload << " wire="
                  << OctetString::FromArray(wire, n).toHexString() << std::endl;
        return true;
    }

    bool downlinkTry(const std::string &payload, int waitMs = 400) const
    {
        if (guard)
            guard();
        const auto innerSize = 28 + payload.size();
        std::vector<uint8_t> wire(16 + innerSize);
        wire[0] = 0x34;
        wire[1] = 0xff;
        put16(wire.data() + 2, 8 + innerSize);
        put16(wire.data() + 4, dlTeid >> 16);
        put16(wire.data() + 6, dlTeid & 0xffff);
        wire[11] = 0x85;
        wire[12] = 1;
        wire[14] = qfi;
        auto *ip = wire.data() + 16;
        ip[0] = 0x45;
        put16(ip + 2, innerSize);
        ip[8] = 64;
        ip[9] = IPPROTO_UDP;
        std::memcpy(ip + 12, &remote.sin_addr, 4);
        std::memcpy(ip + 16, &ue.sin_addr, 4);
        put16(ip + 10, ipChecksum(ip));
        put16(ip + 20, ntohs(remote.sin_port));
        put16(ip + 22, ntohs(ue.sin_port));
        put16(ip + 24, 8 + payload.size());
        std::memcpy(ip + 28, payload.data(), payload.size());
        sendDatagram(upf, n3, wire.data(), wire.size());
        if (!readable(app, waitMs))
            return false;
        std::array<char, 2048> bytes{};
        sockaddr_in from{};
        socklen_t fromSize = sizeof(from);
        auto n = recvfrom(app, bytes.data(), bytes.size(), 0, reinterpret_cast<sockaddr *>(&from), &fromSize);
        require(n == static_cast<ssize_t>(payload.size()) && from.sin_addr.s_addr == remote.sin_addr.s_addr &&
                    from.sin_port == remote.sin_port && std::memcmp(bytes.data(), payload.data(), payload.size()) == 0,
                "TUN downlink application packet did not match N3");
        std::cout << "NR-N3-DOWNLINK psi=" << psi << " payload=" << payload << " wire="
                  << OctetString::FromArray(wire.data(), wire.size()).toHexString() << std::endl;
        return true;
    }

    void admissionBurst() const
    {
        // This burst is bounded above the 24 KiB AM admission budget.
        // Each IP packet exceeds the fixture session's 128-byte UL AMBR bucket.
        const std::string payload(1372, 'p');
        for (int packet = 0; packet < 32; ++packet)
            sendDatagram(app, remote, payload.data(), payload.size());
    }

    void expectQuiet() const
    {
        require(!readable(app, 60), "unexpected traffic on the other session TUN");
    }

    void released() const
    {
        waitForTun(ue, false);
        std::cout << "NR-TUN-REMOVED psi=" << psi << " tun=" << tun << std::endl;
    }
};
} // namespace nr_fixture
