#include "config.hpp"

#include <lib/udp/server.hpp>

#include <algorithm>
#include <cctype>
#include <stdexcept>

#include <utils/yaml_utils.hpp>
#include <yaml-cpp/yaml.h>

namespace lte::enb
{

namespace
{

std::string ReadDigits(const YAML::Node &node, const std::string &field, size_t minimum, size_t maximum)
{
    std::string value = yaml::GetString(node, field, minimum, maximum);
    if (!std::all_of(value.begin(), value.end(), [](unsigned char c) { return std::isdigit(c) != 0; }))
        throw std::runtime_error("Field '" + field + "' must contain decimal digits only");
    return value;
}

EnbConfig ParseNode(const YAML::Node &root)
{
    EnbConfig result{};
    result.plmn.mcc = ReadDigits(root, "mcc", 3, 3);
    result.plmn.mnc = ReadDigits(root, "mnc", 2, 3);

    int mcc = std::stoi(result.plmn.mcc);
    int mnc = std::stoi(result.plmn.mnc);
    if (mcc < 1 || mcc > 999)
        throw std::runtime_error("Field 'mcc' must be in range 001..999");
    if (mnc < 0 || mnc > (result.plmn.mnc.size() == 2 ? 99 : 999))
        throw std::runtime_error("Field 'mnc' is out of range");

    result.enbId = static_cast<uint32_t>(yaml::GetInt64(root, "enbId", 0, 0xFFFFF));
    result.tac = static_cast<uint16_t>(yaml::GetInt32(root, "tac", 0, 0xFFFF));
    if (yaml::HasField(root, "enbName"))
        result.enbName = yaml::GetString(root, "enbName", 1, 150);

    result.localAddress = yaml::GetIpAddress(root, "s1apIp");
    // A concrete S1AP address is a safer default than loopback for the
    // separately advertised S1-U endpoint. Deployments may override it.
    result.s1uAddress = result.localAddress;

    const YAML::Node mme = root["mme"];
    if (!mme || !mme.IsMap())
        throw std::runtime_error("Field 'mme' must be a mapping");
    result.mmeAddress = yaml::GetIpAddress(mme, "address");
    result.mmePort = static_cast<uint16_t>(yaml::GetInt32(mme, "port", 1, 65535));

    result.pagingDrx = yaml::GetInt32(root, "pagingDrx", 32, 256);
    if (result.pagingDrx != 32 && result.pagingDrx != 64 && result.pagingDrx != 128 && result.pagingDrx != 256)
        throw std::runtime_error("Field 'pagingDrx' must be one of 32, 64, 128 or 256");

    if (yaml::HasField(root, "ueLink"))
    {
        const YAML::Node link = root["ueLink"];
        if (!link.IsMap())
            throw std::runtime_error("Field 'ueLink' must be a mapping");
        result.ueLinkAddress = yaml::GetIpAddress(link, "address");
        result.ueLinkPort = static_cast<uint16_t>(yaml::GetInt32(link, "port", 1, 65535));
    }

    if (yaml::HasField(root, "uu"))
    {
        const YAML::Node uu = root["uu"];
        if (!uu.IsMap())
            throw std::runtime_error("Field 'uu' must be a mapping");
        result.uuAddress = yaml::GetIpAddress(uu, "address");
        result.uuPort = static_cast<uint16_t>(yaml::GetInt32(uu, "port", 1, 65535));
        if (result.uuAddress == "0.0.0.0")
            throw std::runtime_error("Field 'uu.address' must be a concrete IPv4 address");
        // One UDP endpoint per address and port: the simulated Uu must not
        // silently share the port of the legacy radio link or of S1-U.
        if (result.uuAddress == result.ueLinkAddress && result.uuPort == result.ueLinkPort)
            throw std::runtime_error("Field 'uu' must not reuse the 'ueLink' endpoint");
    }

    if (yaml::HasField(root, "s1u"))
    {
        const YAML::Node s1u = root["s1u"];
        if (!s1u.IsMap())
            throw std::runtime_error("Field 's1u' must be a mapping");
        result.s1uAddress = yaml::GetIpAddress(s1u, "address");
        result.s1uPort = static_cast<uint16_t>(yaml::GetInt32(s1u, "port", 1, 65535));
        if (yaml::HasField(s1u, "allowLoopback"))
            result.allowLoopbackS1u = s1u["allowLoopback"].as<bool>();
        // Opt-in only. Absent means the historical behaviour: no setsockopt at
        // all, so the socket keeps whatever the kernel gave it.
        if (yaml::HasField(s1u, "receiveBufferBytes"))
            result.s1uReceiveBufferBytes =
                yaml::GetInt32(s1u, "receiveBufferBytes", 1, udp::MaxConfiguredReceiveBufferBytes);
    }
    if (result.s1uAddress == "0.0.0.0")
        throw std::runtime_error("Field 's1u.address' must be a concrete advertised IPv4 address");
    if (!result.uuAddress.empty() && result.uuAddress == result.s1uAddress && result.uuPort == result.s1uPort)
        throw std::runtime_error("Field 'uu' must not reuse the 's1u' endpoint");

    if (yaml::HasField(root, "maxUes"))
        // Phase 19-B: the production bound is now 512, the target capacity of
        // PERF-P2. It is not unbounded, and it is not a scalability claim: the
        // isolated 512-context runtime evidence is what establishes that this
        // many contexts can be held safely, not this line of code.
        result.maxUes = yaml::GetInt32(root, "maxUes", 1, 512);

    if (yaml::HasField(root, "sctp"))
    {
        const YAML::Node sctp = root["sctp"];
        if (!sctp.IsMap())
            throw std::runtime_error("Field 'sctp' must be a mapping");
        if (yaml::HasField(sctp, "maxAttempts"))
            result.retry.maxAttempts = yaml::GetInt32(sctp, "maxAttempts", 1, 100);
        if (yaml::HasField(sctp, "retryDelayMs"))
            result.retry.delayMs = yaml::GetInt32(sctp, "retryDelayMs", 0, 60000);
        if (yaml::HasField(sctp, "responseTimeoutMs"))
            result.retry.responseTimeoutMs = yaml::GetInt32(sctp, "responseTimeoutMs", 100, 60000);
        if (yaml::HasField(sctp, "connectMaxAttempts"))
            result.retry.connectMaxAttempts = yaml::GetInt32(sctp, "connectMaxAttempts", 1, 10);
        if (yaml::HasField(sctp, "connectTimeoutMs"))
            result.retry.connectTimeoutMs = yaml::GetInt32(sctp, "connectTimeoutMs", 100, 60000);
    }

    if (yaml::HasField(root, "recovery"))
    {
        const YAML::Node recovery = root["recovery"];
        if (!recovery.IsMap())
            throw std::runtime_error("Field 'recovery' must be a mapping");
        // Zero means "retry until shutdown"; a positive value bounds recovery.
        if (yaml::HasField(recovery, "maxAttempts"))
            result.recovery.maxAttempts = yaml::GetInt32(recovery, "maxAttempts", 0, 10000);
        if (yaml::HasField(recovery, "delayMs"))
            result.recovery.delayMs = yaml::GetInt32(recovery, "delayMs", 100, 600000);
        if (yaml::HasField(recovery, "delayMaxMs"))
            result.recovery.delayMaxMs = yaml::GetInt32(recovery, "delayMaxMs", 100, 600000);
        if (result.recovery.delayMaxMs < result.recovery.delayMs)
            throw std::runtime_error("Field 'recovery.delayMaxMs' must not be smaller than 'recovery.delayMs'");
    }

    // Absent or empty by default: no control file is opened and the injection
    // mechanism does not exist in an ordinary deployment.
    if (yaml::HasField(root, "failureInjection"))
    {
        const YAML::Node injection = root["failureInjection"];
        if (!injection.IsMap())
            throw std::runtime_error("Field 'failureInjection' must be a mapping");
        if (yaml::HasField(injection, "controlFile"))
            result.failureInjection.controlFile = yaml::GetString(injection, "controlFile", 1, 4096);
        if (yaml::HasField(injection, "pollIntervalMs"))
            result.failureInjection.pollIntervalMs = yaml::GetInt32(injection, "pollIntervalMs", 10, 60000);
    }

    return result;
}

} // namespace

EnbConfig ParseConfig(const std::string &yamlText)
{
    try
    {
        return ParseNode(YAML::Load(yamlText));
    }
    catch (const YAML::Exception &e)
    {
        throw std::runtime_error(std::string("Invalid LTE eNB YAML: ") + e.what());
    }
}

EnbConfig LoadConfig(const std::string &path)
{
    try
    {
        return ParseNode(YAML::LoadFile(path));
    }
    catch (const YAML::Exception &e)
    {
        throw std::runtime_error(std::string("Unable to load LTE eNB configuration: ") + e.what());
    }
}

} // namespace lte::enb
