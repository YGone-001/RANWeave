#pragma once

#include <platform/ip/packet.hpp>
#include <string>

namespace platform::tun
{

// The platform owns namespace cleanup but installs no application-lifecycle hook. A caller
// that creates namespaces must arrange CleanupAllOwnedNamespaces() on shutdown; the NR UE
// adapter registers it through app::RunAtExit. The LTE caller uses no namespace.

// Creates a TUN device named <ifPrefix><index>, or throws with the reason it could not. When
// useNamespace is set, the device is placed in a network namespace created by this very call;
// a namespace that already exists is refused and left untouched.
int AllocateTun(const std::string &ifPrefix, std::string &allocatedName, const std::string &nsName, bool useNamespace);

// Gives the device its address, MTU and, when asked, its route. Refuses a name it cannot
// verify rather than configuring whatever currently answers to it.
void ConfigureTun(const std::string &tunName, const std::string &ipAddr, const std::string &netmask, int mtu,
                  const std::string &nsName, bool useNamespace, bool configureRoute);

// Enables Router Discovery on this point-to-point device and installs the NAS link-local IID.
// The kernel owns SLAAC addresses and RA route lifetimes on the device.
void ConfigureIpv6(const std::string &tunName, const ip::Iid &iid, int mtu, const std::string &nsName,
                   bool useNamespace, bool acceptDefaultRoute);

// Releases the namespace this invocation created for this device. A namespace somebody else
// owns is left alone, and calling this twice is harmless.
void CleanupTun(const std::string &tunName, const std::string &nsName, bool useNamespace);

} // namespace platform::tun
