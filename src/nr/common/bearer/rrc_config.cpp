#include "rrc_config.hpp"

#include <asn/rrc/ASN_RRC_CellGroupConfig.h>
#include <asn/rrc/ASN_RRC_RLC-BearerConfig.h>
#include <asn/rrc/ASN_RRC_SRB-ToAddMod.h>
#include <asn/rrc/ASN_RRC_SRB-ToAddModList.h>
#include <lib/rrc/encode.hpp>

namespace nr::bearer
{

bool WriteInitialSrb1(ASN_RRC_RRCSetup_IEs &setup)
{
    auto &radios = setup.radioBearerConfig.srb_ToAddModList;
    radios = asn::NewFor(radios);
    auto *srb = asn::New<ASN_RRC_SRB_ToAddMod>();
    srb->srb_Identity = 1;
    asn::SequenceAdd(*radios, srb);

    asn::Unique<ASN_RRC_CellGroupConfig> group(asn::New<ASN_RRC_CellGroupConfig>(),
                                               asn::Deleter<ASN_RRC_CellGroupConfig>(asn_DEF_ASN_RRC_CellGroupConfig));
    auto &rlcs = group->rlc_BearerToAddModList;
    rlcs = asn::NewFor(rlcs);
    auto *rlc = asn::New<ASN_RRC_RLC_BearerConfig>();
    rlc->logicalChannelIdentity = 1;
    rlc->servedRadioBearer = asn::NewFor(rlc->servedRadioBearer);
    rlc->servedRadioBearer->present = ASN_RRC_RLC_BearerConfig__servedRadioBearer_PR_srb_Identity;
    rlc->servedRadioBearer->choice.srb_Identity = 1;
    asn::SequenceAdd(*rlcs, rlc);

    const auto encoded = rrc::encode::EncodeS(asn_DEF_ASN_RRC_CellGroupConfig, group.get());
    if (!encoded.length())
        return false;
    asn::SetOctetString(setup.masterCellGroup, encoded);
    return true;
}

bool HasInitialSrb1(const ASN_RRC_RRCSetup_IEs &setup)
{
    const auto &radio = setup.radioBearerConfig;
    const auto *srbs = radio.srb_ToAddModList;
    if (!srbs || srbs->list.count != 1 || radio.drb_ToAddModList || radio.drb_ToReleaseList ||
        radio.srb3_ToRelease || radio.securityConfig)
        return false;
    const auto *srb = srbs->list.array[0];
    if (!srb || srb->srb_Identity != 1 || srb->pdcp_Config || srb->reestablishPDCP || srb->discardOnPDCP)
        return false;

    asn::Unique<ASN_RRC_CellGroupConfig> group(
        rrc::encode::Decode<ASN_RRC_CellGroupConfig>(asn_DEF_ASN_RRC_CellGroupConfig, setup.masterCellGroup),
        asn::Deleter<ASN_RRC_CellGroupConfig>(asn_DEF_ASN_RRC_CellGroupConfig));
    if (!group || group->cellGroupId || !group->rlc_BearerToAddModList ||
        group->rlc_BearerToAddModList->list.count != 1 || group->rlc_BearerToReleaseList ||
        group->mac_CellGroupConfig || group->physicalCellGroupConfig || group->spCellConfig ||
        group->sCellToAddModList || group->sCellToReleaseList)
        return false;
    const auto *rlc = group->rlc_BearerToAddModList->list.array[0];
    return rlc && rlc->logicalChannelIdentity == 1 && rlc->servedRadioBearer &&
           rlc->servedRadioBearer->present == ASN_RRC_RLC_BearerConfig__servedRadioBearer_PR_srb_Identity &&
           rlc->servedRadioBearer->choice.srb_Identity == 1 && !rlc->rlc_Config && !rlc->mac_LogicalChannelConfig &&
           !rlc->reestablishRLC;
}

} // namespace nr::bearer
