#include "tun.hpp"

#include <lib/app/base_app.hpp>
#include <mutex>
#include <platform/tun/config.hpp>
#include <platform/tun/ownership.hpp>
#include <utils/libc_error.hpp>

namespace nr::ue::tun
{
namespace
{

// The platform library owns namespace cleanup but not the application lifecycle. The NR UE
// adapter registers the shutdown hook on the first namespaced allocation, so a process that
// only uses the platform without namespaces (for example the LTE UE) never installs it.
void RegisterNamespaceCleanup()
{
    static std::once_flag once;
    std::call_once(once, [] { app::RunAtExit(platform::tun::CleanupAllOwnedNamespaces); });
}

} // namespace

int TunAllocate(const char *namePrefix, std::string &allocatedName, const std::string &nsName, bool useNamespace,
                std::string &error)
{
    try
    {
        if (useNamespace)
            RegisterNamespaceCleanup();

        // The name is returned by value, so there is no heap allocation to release on the
        // success path or on any of the throwing ones.
        return platform::tun::AllocateTun(namePrefix != nullptr ? namePrefix : "", allocatedName, nsName,
                                          useNamespace);
    }
    catch (const LibError &e)
    {
        error = e.what();
        allocatedName.clear();
        return -1;
    }
}

bool TunConfigure(const std::string &tunName, const std::string &ipAddress, const std::string &netmask, int mtu,
                  const std::string &nsName, bool useNamespace, bool configureRouting, std::string &error)
{
    try
    {
        platform::tun::ConfigureTun(tunName, ipAddress, netmask, mtu, nsName, useNamespace, configureRouting);
    }
    catch (const LibError &e)
    {
        error = e.what();
        return false;
    }

    return true;
}

bool TunConfigureIpv6(const std::string &name, const platform::ip::Iid &iid, int mtu, const std::string &nsName,
                      bool useNamespace, bool acceptDefaultRoute, std::string &error)
{
    try
    {
        platform::tun::ConfigureIpv6(name, iid, mtu, nsName, useNamespace, acceptDefaultRoute);
        return true;
    }
    catch (const LibError &e)
    {
        error = e.what();
        return false;
    }
}

bool TunCleanup(const std::string &tunName, const std::string &nsName, bool useNamespace, std::string &error)
{
    try
    {
        platform::tun::CleanupTun(tunName, nsName, useNamespace);
    }
    catch (const LibError &e)
    {
        error = e.what();
        return false;
    }

    return true;
}

} // namespace nr::ue::tun
