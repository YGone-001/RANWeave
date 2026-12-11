#pragma once

#include <optional>
#include <utils/octet_string.hpp>

namespace nr::bearer
{

struct SecurityCommand
{
    int transaction;
    bool supported;
};

enum class SecurityResponseKind { Complete, Failure };

struct SecurityResponse
{
    int transaction;
    SecurityResponseKind kind;
};

OctetString EncodeSecurityCommand(int transaction);
OctetString EncodeSecurityResponse(int transaction, SecurityResponseKind kind);
std::optional<SecurityCommand> PeekSecurityCommand(const OctetString &srbPdu);
std::optional<SecurityResponse> PeekSecurityResponse(const OctetString &srbPdu);
bool HasBootstrapTrailer(const OctetString &srbPdu);

} // namespace nr::bearer
