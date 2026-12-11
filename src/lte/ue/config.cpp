#include "config.hpp"
#include <arpa/inet.h>

#include <lib/udp/server.hpp>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <stdexcept>

#include <platform/tun/naming.hpp>
#include <utils/yaml_utils.hpp>
#include <utils/octet_string.hpp>
#include <yaml-cpp/yaml.h>

namespace lte::ue
{
namespace
{
std::string Digits(const YAML::Node &node, const std::string &field, size_t minimum, size_t maximum)
{
    auto value = yaml::GetString(node, field, minimum, maximum);
    if (!std::all_of(value.begin(), value.end(), [](unsigned char c) { return std::isdigit(c) != 0; }))
        throw std::runtime_error("Field '" + field + "' must contain decimal digits only");
    return value;
}

// `field` is the prefix of the field names in the diagnostics, empty at the
// root of the configuration. Both the configured PLMN and a reselection target
// PLMN are checked here, so a target cannot smuggle in an identity the serving
// configuration would have refused.
lte::identity::Plmn ParsePlmn(const YAML::Node &node, const std::string &field)
{
    lte::identity::Plmn plmn;
    plmn.mcc = Digits(node, "mcc", 3, 3);
    plmn.mnc = Digits(node, "mnc", 2, 3);
    const int mcc = std::stoi(plmn.mcc);
    const int mnc = std::stoi(plmn.mnc);
    if (mcc < 1 || mcc > 999)
        throw std::runtime_error("Field '" + field + "mcc' must be in range 001..999");
    if (mnc < 0 || mnc > (plmn.mnc.size() == 2 ? 99 : 999))
        throw std::runtime_error("Field '" + field + "mnc' is out of range");
    return plmn;
}

void ValidateApn(const std::string &apn)
{
    size_t start{};
    while (start < apn.size())
    {
        const size_t end = apn.find('.', start);
        const size_t labelEnd = end == std::string::npos ? apn.size() : end;
        const size_t length = labelEnd - start;
        if (length == 0 || length > 63)
            throw std::runtime_error("Field 'apn' must contain labels of 1..63 characters");
        start = labelEnd + 1;
    }
    if (apn.back() == '.')
        throw std::runtime_error("Field 'apn' must not end with an empty label");
}

void ValidateTunNamePrefix(const std::string &name)
{
    // The shared allocator appends an index to this and measures the result against IFNAMSIZ,
    // so the prefix is held to the same rules here rather than only at allocation time.
    const std::string reason = platform::tun::InterfacePrefixError(name);
    if (!reason.empty())
        throw std::runtime_error("Field 'tun.namePrefix' is not usable: " + reason);
}

void ValidateRoute(const std::string &route)
{
    unsigned a = 0, b = 0, c = 0, d = 0, prefix = 0;
    char extra = 0;
    const auto separator = route.find('/');
    if (route.find(':') != std::string::npos && separator != std::string::npos)
    {
        in6_addr address{};
        if (inet_pton(AF_INET6, route.substr(0, separator).c_str(), &address) == 1 &&
            std::sscanf(route.c_str() + separator + 1, "%u%c", &prefix, &extra) == 1 &&
            prefix > 0 && prefix <= 128)
            return;
    }
    if (std::sscanf(route.c_str(), "%u.%u.%u.%u/%u%c", &a, &b, &c, &d, &prefix, &extra) != 5 ||
        a > 255 || b > 255 || c > 255 || d > 255 || prefix == 0 || prefix > 32)
        throw std::runtime_error("Field 'tun.routes' must contain IPv4 or IPv6 CIDRs with a nonzero prefix");
}

template <size_t N> std::array<uint8_t, N> Hex(const YAML::Node &node, const std::string &field)
{
    auto text = yaml::GetString(node, field, N * 2, N * 2);
    try
    {
        auto bytes = OctetString::FromHex(text);
        if (bytes.length() != static_cast<int>(N)) throw std::runtime_error("bad length");
        std::array<uint8_t, N> value{};
        std::copy(bytes.data(), bytes.data() + N, value.begin());
        return value;
    }
    catch (const std::exception &)
    {
        throw std::runtime_error("Field '" + field + "' must be exactly " + std::to_string(N * 2) + " hexadecimal digits");
    }
}

Config ParseNode(const YAML::Node &root)
{
    Config config{};
    config.imsi = Digits(root, "imsi", 5, 15);
    config.plmn = ParsePlmn(root, "");
    if (config.imsi.rfind(config.plmn.mcc + config.plmn.mnc, 0) != 0)
        throw std::runtime_error("Field 'imsi' must begin with the configured MCC and MNC");
    if (yaml::HasField(root, "ueId"))
        config.ueId = static_cast<uint32_t>(yaml::GetInt64(root, "ueId", 1, 0xFFFFFFFF));
    config.key = Hex<16>(root, "k");
    if (yaml::HasField(root, "op")) config.op = Hex<16>(root, "op");
    if (yaml::HasField(root, "opc")) config.opc = Hex<16>(root, "opc");
    if (config.op.has_value() == config.opc.has_value())
        throw std::runtime_error("Specify exactly one of 'op' or 'opc'");
    config.amf = Hex<2>(root, "amf");
    config.initialSqn = Hex<6>(root, "initialSqn");
    if (yaml::HasField(root, "pdnType")) config.pdnType = yaml::GetString(root, "pdnType", 3, 6);
    if (config.pdnType != "IPv4" && config.pdnType != "IPv6" && config.pdnType != "IPv4v6")
        throw std::runtime_error("Field 'pdnType' must be IPv4, IPv6 or IPv4v6");
    if (yaml::HasField(root, "apn"))
    {
        config.apn = yaml::GetString(root, "apn", 1, 100);
        ValidateApn(*config.apn);
    }
    if (yaml::HasField(root, "networkCapability")) config.networkCapability = Hex<2>(root, "networkCapability");

    if (yaml::HasField(root, "lifecycle"))
    {
        const auto lifecycle = root["lifecycle"];
        if (!lifecycle.IsMap()) throw std::runtime_error("Field 'lifecycle' must be a mapping");
        if (yaml::HasField(lifecycle, "scenario"))
        {
            const auto scenario = yaml::GetString(lifecycle, "scenario", 3, 32);
            if (scenario == "attach-only") config.lifecycle.scenario = LifecycleScenario::ATTACH_ONLY;
            // The detach scenario always attaches first and then detaches the same
            // session, so its full lifecycle name is accepted as an alias rather
            // than duplicated as a second mode with identical behaviour.
            else if (scenario == "detach" || scenario == "attach-detach")
                config.lifecycle.scenario = LifecycleScenario::DETACH;
            // The Uu lifecycle name for a UE-initiated restoration is explicit
            // about what the scenario does; it is the same state machine as the
            // legacy service-request scenario.
            else if (scenario == "service-request" || scenario == "attach-idle-service-request")
                config.lifecycle.scenario = LifecycleScenario::SERVICE_REQUEST;
            else if (scenario == "tau-normal") config.lifecycle.scenario = LifecycleScenario::TAU_NORMAL;
            else if (scenario == "tau-periodic") config.lifecycle.scenario = LifecycleScenario::TAU_PERIODIC;
            else if (scenario == "paging") config.lifecycle.scenario = LifecycleScenario::PAGING;
            else if (scenario == "idle-reselection")
                config.lifecycle.scenario = LifecycleScenario::IDLE_RESELECTION;
            else if (scenario == "user-plane" || scenario == "attach-user-plane")
                config.lifecycle.scenario = LifecycleScenario::USER_PLANE;
            else throw std::runtime_error("Field 'lifecycle.scenario' is not supported");
        }
        if (yaml::HasField(lifecycle, "triggerAfterMs"))
            config.lifecycle.triggerAfterMs = yaml::GetInt32(lifecycle, "triggerAfterMs", 100, 3600000);
        if (yaml::HasField(lifecycle, "procedureTimeoutMs"))
            config.lifecycle.procedureTimeoutMs = yaml::GetInt32(lifecycle, "procedureTimeoutMs", 100, 60000);
        if (yaml::HasField(lifecycle, "maxRetries"))
            config.lifecycle.maxRetries = yaml::GetInt32(lifecycle, "maxRetries", 0, 10);
        if (yaml::HasField(lifecycle, "pagingWaitMs"))
            config.lifecycle.pagingWaitMs = yaml::GetInt32(lifecycle, "pagingWaitMs", 100, 600000);
        if (yaml::HasField(lifecycle, "idleRounds"))
            config.lifecycle.idleRounds = yaml::GetInt32(lifecycle, "idleRounds", 1, 8);
        // A repeated round only means something where a round ends in a
        // network-triggered restoration. Asking for rounds of an attach, a
        // detach or a self-started update would describe behaviour the
        // scenarios do not have, so it is refused rather than silently run once.
        if (config.lifecycle.idleRounds > 1 && config.lifecycle.scenario != LifecycleScenario::PAGING &&
            config.lifecycle.scenario != LifecycleScenario::IDLE_RESELECTION)
            throw std::runtime_error("Field 'lifecycle.idleRounds' is valid only for the paging and "
                                     "idle-reselection scenarios");
        // Zero recoveryDelayMs disables the UE-initiated recovery path, which
        // leaves network-initiated Paging as the only restoration trigger.
        if (yaml::HasField(lifecycle, "recoveryDelayMs"))
            config.lifecycle.recoveryDelayMs = yaml::GetInt32(lifecycle, "recoveryDelayMs", 0, 3600000);
        if (yaml::HasField(lifecycle, "recoveryRetryMs"))
            config.lifecycle.recoveryRetryMs = yaml::GetInt32(lifecycle, "recoveryRetryMs", 100, 600000);
        if (yaml::HasField(lifecycle, "recoveryMaxAttempts"))
            config.lifecycle.recoveryMaxAttempts = yaml::GetInt32(lifecycle, "recoveryMaxAttempts", 0, 10);
        if (yaml::HasField(lifecycle, "switchOff")) config.lifecycle.switchOff = lifecycle["switchOff"].as<bool>();
        if (config.lifecycle.switchOff && config.lifecycle.scenario != LifecycleScenario::DETACH)
            throw std::runtime_error("Field 'lifecycle.switchOff' is valid only for the detach scenario");
    }

    if (yaml::HasField(root, "tun"))
    {
        const auto tun = root["tun"];
        if (!tun.IsMap()) throw std::runtime_error("Field 'tun' must be a mapping");
        if (yaml::HasField(tun, "required")) config.tun.required = tun["required"].as<bool>();
        if (yaml::HasField(tun, "namePrefix"))
            config.tun.namePrefix = yaml::GetString(tun, "namePrefix", 1, 14);
        ValidateTunNamePrefix(config.tun.namePrefix);
        if (yaml::HasField(tun, "mtu")) config.tun.mtu = yaml::GetInt32(tun, "mtu", 576, 2000);
        if (yaml::HasField(tun, "routes"))
        {
            const auto routes = tun["routes"];
            if (!routes.IsSequence()) throw std::runtime_error("Field 'tun.routes' must be a sequence");
            if (routes.size() > 32) throw std::runtime_error("Field 'tun.routes' has too many entries");
            for (const auto &routeNode : routes)
            {
                const std::string route = routeNode.as<std::string>();
                ValidateRoute(route);
                config.tun.routes.push_back(route);
            }
        }
    }

    const auto link = root["enbLink"];
    if (!link || !link.IsMap()) throw std::runtime_error("Field 'enbLink' must be a mapping");
    config.link.localAddress = yaml::GetIpAddress(link, "localAddress");
    config.link.localPort = static_cast<uint16_t>(yaml::GetInt32(link, "localPort", 1, 65535));
    config.link.enbAddress = yaml::GetIpAddress(link, "address");
    config.link.enbPort = static_cast<uint16_t>(yaml::GetInt32(link, "port", 1, 65535));
    // Optional simulated Uu endpoint. Presence enables it; nothing is inferred
    // from the legacy link, and the two must not share a local endpoint.
    if (yaml::HasField(root, "uu"))
    {
        const YAML::Node uu = root["uu"];
        if (!uu || !uu.IsMap())
            throw std::runtime_error("Field 'uu' must be a mapping");
        config.uu.enabled = true;
        config.uu.localAddress = yaml::GetIpAddress(uu, "localAddress");
        config.uu.localPort = static_cast<uint16_t>(yaml::GetInt32(uu, "localPort", 1, 65535));
        config.uu.enbAddress = yaml::GetIpAddress(uu, "address");
        config.uu.enbPort = static_cast<uint16_t>(yaml::GetInt32(uu, "port", 1, 65535));
        if (config.uu.localAddress == config.link.localAddress && config.uu.localPort == config.link.localPort)
            throw std::runtime_error("Field 'uu' must not reuse the 'enbLink' local endpoint");
        if (config.uu.enbAddress == config.uu.localAddress && config.uu.enbPort == config.uu.localPort)
            throw std::runtime_error("Field 'uu' must not send to its own endpoint");
    }
    // Optional. Absent means "this configuration states no identifier for the
    // serving cell", which is the ordinary case for everything that does not
    // execute a connected-mode handover. A handover command naming a cell whose
    // identifier was never stated here is refused rather than accepted.
    if (yaml::HasField(link, "enbId"))
        config.link.enbId = static_cast<uint32_t>(yaml::GetInt32(link, "enbId", 1, 0x7FFFFFFF));
    // The serving tracking area is only ever consulted to decide whether
    // arriving at a target cell calls for a Normal TAU, so a configuration that
    // cannot reselect has no use for it and must keep loading without it.
    if (yaml::HasField(link, "tac"))
        config.link.servingTac = static_cast<uint16_t>(yaml::GetInt32(link, "tac", 1, 0xFFFF));
    if (yaml::HasField(link, "targetCell"))
    {
        if (!yaml::HasField(link, "tac"))
            throw std::runtime_error("Field 'enbLink.tac' is required when 'enbLink.targetCell' is configured");
        const auto target = link["targetCell"];
        if (!target || !target.IsMap())
            throw std::runtime_error("Field 'enbLink.targetCell' must be a mapping");
        RemoteCell cell;
        cell.plmn = ParsePlmn(target, "enbLink.targetCell.");
        cell.tac = static_cast<uint16_t>(yaml::GetInt32(target, "tac", 1, 0xFFFF));
        cell.radioAddress = yaml::GetIpAddress(target, "address");
        cell.radioPort = static_cast<uint16_t>(yaml::GetInt32(target, "port", 1, 65535));
        // Optional for the same reason the serving cell's is: a reselection has
        // no use for it. A connected-mode handover command naming this cell is
        // refused unless the identifier is stated here, because a matching
        // address and port is not proof of an authorized identity.
        if (yaml::HasField(target, "enbId"))
            cell.enbId = static_cast<uint32_t>(yaml::GetInt32(target, "enbId", 1, 0x7FFFFFFF));
        config.link.targetCell = cell;
    }
    if (yaml::HasField(link, "timeoutMs")) config.link.timeoutMs = yaml::GetInt32(link, "timeoutMs", 100, 60000);
    // Opt-in only. Absent means the historical behaviour: no setsockopt at all.
    if (yaml::HasField(link, "receiveBufferBytes"))
        config.link.receiveBufferBytes =
            yaml::GetInt32(link, "receiveBufferBytes", 1, udp::MaxConfiguredReceiveBufferBytes);
    return config;
}
} // namespace

Config ParseConfig(const std::string &yamlText)
{
    try { return ParseNode(YAML::Load(yamlText)); }
    catch (const YAML::Exception &e) { throw std::runtime_error(std::string("Invalid LTE UE YAML: ") + e.what()); }
}

Config LoadConfig(const std::string &path)
{
    try { return ParseNode(YAML::LoadFile(path)); }
    catch (const YAML::Exception &e) { throw std::runtime_error(std::string("Unable to load LTE UE configuration: ") + e.what()); }
}
} // namespace lte::ue
