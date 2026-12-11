#pragma once

#include <utils/octet_string.hpp>

namespace crypto::eia2
{

uint32_t Compute(uint32_t count, int bearer, int direction, const OctetString &message, const OctetString &key);

} // namespace crypt::eia2