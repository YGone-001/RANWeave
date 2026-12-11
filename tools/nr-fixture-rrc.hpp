#pragma once

#include <asn/rrc/ASN_RRC_CellGroupConfig.h>
#include <asn/rrc/ASN_RRC_DRB-ToAddMod.h>
#include <asn/rrc/ASN_RRC_DRB-ToAddModList.h>
#include <asn/rrc/ASN_RRC_PDCP-Config.h>
#include <asn/rrc/ASN_RRC_RLC-BearerConfig.h>
#include <asn/rrc/ASN_RRC_RLC-Config.h>
#include <asn/rrc/ASN_RRC_RRCReconfiguration.h>
#include <asn/rrc/ASN_RRC_RRCReconfiguration-IEs.h>
#include <asn/rrc/ASN_RRC_RRCReconfiguration-v1530-IEs.h>
#include <asn/rrc/ASN_RRC_RadioBearerConfig.h>
#include <lib/rrc/encode.hpp>

namespace nr_fixture
{

inline OctetString changeDataConfig(const OctetString &wire, const std::string &fault)
{
    auto pdu = asn::WrapUnique(rrc::encode::Decode<ASN_RRC_DL_DCCH_Message>(asn_DEF_ASN_RRC_DL_DCCH_Message, wire),
                               asn_DEF_ASN_RRC_DL_DCCH_Message);
    require(pdu && pdu->message.present == ASN_RRC_DL_DCCH_MessageType_PR_c1 && pdu->message.choice.c1 &&
                pdu->message.choice.c1->present == ASN_RRC_DL_DCCH_MessageType__c1_PR_rrcReconfiguration,
            "expected a captured RRCReconfiguration");
    const auto *message = pdu->message.choice.c1->choice.rrcReconfiguration;
    require(message && message->criticalExtensions.present == ASN_RRC_RRCReconfiguration__criticalExtensions_PR_rrcReconfiguration,
            "unexpected RRCReconfiguration extension");
    auto *ies = message->criticalExtensions.choice.rrcReconfiguration;
    require(ies && ies->radioBearerConfig && ies->radioBearerConfig->drb_ToAddModList &&
                ies->radioBearerConfig->drb_ToAddModList->list.count == 1,
            "expected one configured DRB");
    auto &drb = *ies->radioBearerConfig->drb_ToAddModList->list.array[0];
    if (fault == "drb-unsupported-pdcp")
    {
        require(drb.pdcp_Config && drb.pdcp_Config->drb && drb.pdcp_Config->drb->pdcp_SN_SizeUL,
                "expected explicit DRB PDCP UL SN width");
        *drb.pdcp_Config->drb->pdcp_SN_SizeUL = ASN_RRC_PDCP_Config__drb__pdcp_SN_SizeUL_len18bits;
    }
    else
    {
        require(ies->nonCriticalExtension && ies->nonCriticalExtension->masterCellGroup,
                "expected master CellGroupConfig");
        auto &cell = *ies->nonCriticalExtension->masterCellGroup;
        auto group = asn::WrapUnique(rrc::encode::Decode<ASN_RRC_CellGroupConfig>(asn_DEF_ASN_RRC_CellGroupConfig, cell),
                                    asn_DEF_ASN_RRC_CellGroupConfig);
        require(group && group->rlc_BearerToAddModList && group->rlc_BearerToAddModList->list.count == 1,
                "expected one RLC bearer");
        auto &channel = *group->rlc_BearerToAddModList->list.array[0];
        if (fault == "drb-invalid-lcid")
            channel.logicalChannelIdentity = 3;
        else
        {
            require(fault == "drb-unsupported-rlc" && channel.rlc_Config &&
                        channel.rlc_Config->present == ASN_RRC_RLC_Config_PR_am &&
                        channel.rlc_Config->choice.am && channel.rlc_Config->choice.am->ul_AM_RLC.sn_FieldLength,
                    "expected AM and explicit UL SN width");
            *channel.rlc_Config->choice.am->ul_AM_RLC.sn_FieldLength = ASN_RRC_SN_FieldLengthAM_size18;
        }
        asn::SetOctetString(cell, rrc::encode::EncodeS(asn_DEF_ASN_RRC_CellGroupConfig, group.get()));
    }
    auto encoded = rrc::encode::EncodeS(asn_DEF_ASN_RRC_DL_DCCH_Message, pdu.get());
    require(encoded.length() == wire.length() && encoded.toHexString() != wire.toHexString(),
            "RRC mutation must preserve exact extents and change the wire");
    return encoded;
}

} // namespace nr_fixture
