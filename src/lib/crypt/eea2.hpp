#pragma once

#include <utils/octet_string.hpp>

namespace crypto::eea2
{

void Encrypt(uint32_t count, int bearer, int direction, OctetString &message, const OctetString &key);
void Decrypt(uint32_t count, int bearer, int direction, OctetString &message, const OctetString &key);

} // namespace crypt::eea2