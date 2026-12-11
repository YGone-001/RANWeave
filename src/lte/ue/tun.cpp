#include "tun.hpp"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <stdexcept>
#include <sys/wait.h>
#include <unistd.h>

#include <lte/common/user-plane/ip_packet.hpp>
#include <platform/tun/config.hpp>

namespace lte::ue
{
namespace
{
bool RunIpRoute(const char *operation, const std::string &route, const std::string &interfaceName)
{
    const pid_t child = fork();
    if (child < 0)
        throw std::runtime_error("Unable to fork ip route command: " + std::string(std::strerror(errno)));
    if (child == 0)
    {
        execlp("ip", "ip", "route", operation, route.c_str(), "dev", interfaceName.c_str(), "proto", "static",
               static_cast<char *>(nullptr));
        _exit(127);
    }
    int status = 0;
    while (waitpid(child, &status, 0) < 0)
    {
        if (errno != EINTR)
            throw std::runtime_error("Unable to wait for ip route command");
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}
} // namespace

std::string Ipv4ToString(const std::array<uint8_t, 4> &address)
{
    return std::to_string(address[0]) + "." + std::to_string(address[1]) + "." +
           std::to_string(address[2]) + "." + std::to_string(address[3]);
}

TunDevice::TunDevice(const TunConfig &config, const std::array<uint8_t, 4> &ipv4Address)
    : TunDevice(config, platform::ip::SessionAddress{ipv4Address, std::nullopt})
{
}

TunDevice::TunDevice(const TunConfig &config, const platform::ip::SessionAddress &addresses)
{
    if ((!addresses.ipv4 || *addresses.ipv4 == platform::ip::Ipv4{}) && !addresses.iid)
        throw std::runtime_error("Cannot create LTE TUN without a PDN address");

    try
    {
        m_fd = platform::tun::AllocateTun(config.namePrefix.c_str(), m_name, {}, false);
    }
    catch (const std::exception &e)
    {
        throw std::runtime_error("LTE TUN allocation failed: " + std::string(e.what()));
    }

    try
    {
        try
        {
            if (addresses.iid)
                platform::tun::ConfigureIpv6(m_name, *addresses.iid, config.mtu, {}, false, false);
            if (addresses.ipv4)
                platform::tun::ConfigureTun(m_name, Ipv4ToString(*addresses.ipv4), "255.255.255.255",
                                            config.mtu, {}, false, false);
        }
        catch (const std::exception &e)
        {
            throw std::runtime_error("LTE TUN configuration failed: " + std::string(e.what()));
        }
        const int flags = fcntl(m_fd, F_GETFL, 0);
        if (flags < 0 || fcntl(m_fd, F_SETFL, flags | O_NONBLOCK) < 0)
            throw std::runtime_error("Unable to make LTE TUN non-blocking");

        for (const auto &route : config.routes)
        {
            const bool ipv6 = route.find(':') != std::string::npos;
            if ((ipv6 && !addresses.iid) || (!ipv6 && !addresses.ipv4))
                continue;
            if (!RunIpRoute("add", route, m_name))
                throw std::runtime_error("Unable to install requested LTE test route " + route);
            m_installedRoutes.push_back(route);
        }
    }
    catch (...)
    {
        for (auto it = m_installedRoutes.rbegin(); it != m_installedRoutes.rend(); ++it)
        {
            try { (void)RunIpRoute("del", *it, m_name); }
            catch (...) { }
        }
        close(m_fd);
        m_fd = -1;
        throw;
    }
}

TunDevice::~TunDevice()
{
    for (auto it = m_installedRoutes.rbegin(); it != m_installedRoutes.rend(); ++it)
    {
        try { (void)RunIpRoute("del", *it, m_name); }
        catch (...) { }
    }
    if (m_fd >= 0)
        close(m_fd);
}

bool TunDevice::ReadFromFd(int fd, std::vector<uint8_t> &packet)
{
    uint8_t buffer[ip::MaximumPacketSize];
    const ssize_t count = read(fd, buffer, sizeof(buffer));
    if (count < 0)
    {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
            return false;
        throw std::runtime_error("LTE TUN read failed: " + std::string(std::strerror(errno)));
    }
    if (count == 0)
        return false;
    packet.assign(buffer, buffer + count);
    return true;
}

bool TunDevice::WriteToFd(int fd, const uint8_t *packet, size_t size)
{
    if (packet == nullptr || size == 0)
        throw std::runtime_error("Cannot write an empty packet to LTE TUN");
    const ssize_t count = write(fd, packet, size);
    if (count < 0)
    {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
            return false;
        throw std::runtime_error("LTE TUN write failed: " + std::string(std::strerror(errno)));
    }
    if (static_cast<size_t>(count) != size)
        throw std::runtime_error("LTE TUN completed a partial packet write");
    return true;
}

bool TunDevice::readPacket(std::vector<uint8_t> &packet)
{
    return ReadFromFd(m_fd, packet);
}

bool TunDevice::writePacket(const uint8_t *packet, size_t size)
{
    return WriteToFd(m_fd, packet, size);
}

} // namespace lte::ue
