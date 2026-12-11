#pragma once

#include <asn/rrc/ASN_RRC_RRCSetup-IEs.h>

namespace nr::bearer
{

// A single default-configured SRB1 on MCG LCID 1.
bool WriteInitialSrb1(ASN_RRC_RRCSetup_IEs &setup);
bool HasInitialSrb1(const ASN_RRC_RRCSetup_IEs &setup);

} // namespace nr::bearer
