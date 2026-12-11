#include "rrc_security.hpp"

#include <asn/rrc/ASN_RRC_SecurityModeCommand.h>
#include <asn/rrc/ASN_RRC_SecurityModeCommand-IEs.h>
#include <asn/rrc/ASN_RRC_SecurityModeComplete.h>
#include <asn/rrc/ASN_RRC_SecurityModeComplete-IEs.h>
#include <asn/rrc/ASN_RRC_SecurityModeFailure.h>
#include <asn/rrc/ASN_RRC_SecurityModeFailure-IEs.h>
#include <lib/rrc/encode.hpp>
#include <nr/common/pdcp/codec.hpp>

namespace nr::bearer
{
namespace
{

OctetString ClearMessage(const OctetString &pdu)
{
    pdcp::PduLayout layout;
    if (pdcp::DecodeLayout(pdcp::Profile::Srb12, true, pdu.data(), pdu.length(), layout) != pdcp::WireResult::Data)
        return {};
    return pdu.subCopy(layout.headerSize, layout.payloadSize);
}

} // namespace

OctetString EncodeSecurityCommand(int transaction)
{
    if (transaction < 0 || transaction > 3)
        return {};
    asn::Unique<ASN_RRC_DL_DCCH_Message> pdu(asn::New<ASN_RRC_DL_DCCH_Message>(),
                                             asn::Deleter<ASN_RRC_DL_DCCH_Message>(asn_DEF_ASN_RRC_DL_DCCH_Message));
    pdu->message.present = ASN_RRC_DL_DCCH_MessageType_PR_c1;
    auto &c1 = pdu->message.choice.c1;
    c1 = asn::NewFor(c1);
    c1->present = ASN_RRC_DL_DCCH_MessageType__c1_PR_securityModeCommand;
    auto &cmd = c1->choice.securityModeCommand;
    cmd = asn::NewFor(cmd);
    cmd->rrc_TransactionIdentifier = transaction;
    cmd->criticalExtensions.present = ASN_RRC_SecurityModeCommand__criticalExtensions_PR_securityModeCommand;
    auto &ies = cmd->criticalExtensions.choice.securityModeCommand;
    ies = asn::NewFor(ies);
    auto &algorithms = ies->securityConfigSMC.securityAlgorithmConfig;
    algorithms.cipheringAlgorithm = ASN_RRC_CipheringAlgorithm_nea2;
    algorithms.integrityProtAlgorithm = asn::NewFor(algorithms.integrityProtAlgorithm);
    *algorithms.integrityProtAlgorithm = ASN_RRC_IntegrityProtAlgorithm_nia2;
    return rrc::encode::EncodeS(asn_DEF_ASN_RRC_DL_DCCH_Message, pdu.get());
}

OctetString EncodeSecurityResponse(int transaction, SecurityResponseKind kind)
{
    if (transaction < 0 || transaction > 3)
        return {};
    asn::Unique<ASN_RRC_UL_DCCH_Message> pdu(asn::New<ASN_RRC_UL_DCCH_Message>(),
                                             asn::Deleter<ASN_RRC_UL_DCCH_Message>(asn_DEF_ASN_RRC_UL_DCCH_Message));
    pdu->message.present = ASN_RRC_UL_DCCH_MessageType_PR_c1;
    auto &c1 = pdu->message.choice.c1;
    c1 = asn::NewFor(c1);
    if (kind == SecurityResponseKind::Complete)
    {
        c1->present = ASN_RRC_UL_DCCH_MessageType__c1_PR_securityModeComplete;
        auto &response = c1->choice.securityModeComplete;
        response = asn::NewFor(response);
        response->rrc_TransactionIdentifier = transaction;
        response->criticalExtensions.present = ASN_RRC_SecurityModeComplete__criticalExtensions_PR_securityModeComplete;
        auto &ies = response->criticalExtensions.choice.securityModeComplete;
        ies = asn::NewFor(ies);
    }
    else
    {
        c1->present = ASN_RRC_UL_DCCH_MessageType__c1_PR_securityModeFailure;
        auto &response = c1->choice.securityModeFailure;
        response = asn::NewFor(response);
        response->rrc_TransactionIdentifier = transaction;
        response->criticalExtensions.present = ASN_RRC_SecurityModeFailure__criticalExtensions_PR_securityModeFailure;
        auto &ies = response->criticalExtensions.choice.securityModeFailure;
        ies = asn::NewFor(ies);
    }
    return rrc::encode::EncodeS(asn_DEF_ASN_RRC_UL_DCCH_Message, pdu.get());
}

std::optional<SecurityCommand> PeekSecurityCommand(const OctetString &srbPdu)
{
    const auto message = ClearMessage(srbPdu);
    if (!message.length())
        return std::nullopt;
    asn::Unique<ASN_RRC_DL_DCCH_Message> pdu(
        rrc::encode::Decode<ASN_RRC_DL_DCCH_Message>(asn_DEF_ASN_RRC_DL_DCCH_Message, message),
        asn::Deleter<ASN_RRC_DL_DCCH_Message>(asn_DEF_ASN_RRC_DL_DCCH_Message));
    if (!pdu || pdu->message.present != ASN_RRC_DL_DCCH_MessageType_PR_c1 || !pdu->message.choice.c1 ||
        pdu->message.choice.c1->present != ASN_RRC_DL_DCCH_MessageType__c1_PR_securityModeCommand)
        return std::nullopt;
    const auto &cmd = *pdu->message.choice.c1->choice.securityModeCommand;
    if (cmd.criticalExtensions.present != ASN_RRC_SecurityModeCommand__criticalExtensions_PR_securityModeCommand)
        return std::nullopt;
    const auto &algorithms = cmd.criticalExtensions.choice.securityModeCommand->securityConfigSMC.securityAlgorithmConfig;
    const bool supported = algorithms.cipheringAlgorithm == ASN_RRC_CipheringAlgorithm_nea2 &&
                           algorithms.integrityProtAlgorithm &&
                           *algorithms.integrityProtAlgorithm == ASN_RRC_IntegrityProtAlgorithm_nia2;
    return SecurityCommand{static_cast<int>(cmd.rrc_TransactionIdentifier), supported};
}

std::optional<SecurityResponse> PeekSecurityResponse(const OctetString &srbPdu)
{
    const auto message = ClearMessage(srbPdu);
    if (!message.length())
        return std::nullopt;
    asn::Unique<ASN_RRC_UL_DCCH_Message> pdu(
        rrc::encode::Decode<ASN_RRC_UL_DCCH_Message>(asn_DEF_ASN_RRC_UL_DCCH_Message, message),
        asn::Deleter<ASN_RRC_UL_DCCH_Message>(asn_DEF_ASN_RRC_UL_DCCH_Message));
    if (!pdu || pdu->message.present != ASN_RRC_UL_DCCH_MessageType_PR_c1 || !pdu->message.choice.c1)
        return std::nullopt;
    const auto &c1 = *pdu->message.choice.c1;
    if (c1.present == ASN_RRC_UL_DCCH_MessageType__c1_PR_securityModeComplete)
    {
        const auto &complete = *c1.choice.securityModeComplete;
        if (complete.criticalExtensions.present == ASN_RRC_SecurityModeComplete__criticalExtensions_PR_securityModeComplete)
            return SecurityResponse{static_cast<int>(complete.rrc_TransactionIdentifier), SecurityResponseKind::Complete};
    }
    else if (c1.present == ASN_RRC_UL_DCCH_MessageType__c1_PR_securityModeFailure)
    {
        const auto &failure = *c1.choice.securityModeFailure;
        if (failure.criticalExtensions.present == ASN_RRC_SecurityModeFailure__criticalExtensions_PR_securityModeFailure)
            return SecurityResponse{static_cast<int>(failure.rrc_TransactionIdentifier), SecurityResponseKind::Failure};
    }
    return std::nullopt;
}

bool HasBootstrapTrailer(const OctetString &pdu)
{
    return pdu.length() > static_cast<int>(pdcp::HeaderSize(pdcp::Profile::Srb12) + pdcp::MacSize) &&
           pdu.get4UI(pdu.length() - pdcp::MacSize) == 0;
}

} // namespace nr::bearer
