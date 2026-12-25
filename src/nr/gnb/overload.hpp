#pragma once

#include <cstdint>

#include <asn/rrc/ASN_RRC_EstablishmentCause.h>
#include <nr/gnb/types.hpp>

namespace nr::gnb
{

// Why the published admission snapshot is (not) enforcing. The NGAP task owns the policy; the RRC task only consumes
// this immutable, revisioned snapshot (no mutable cross-task reads).
enum class EOverloadPolicyReason : uint8_t
{
    NONE = 0,
    SINGLE_READY_SUPPORTED,
    SINGLE_READY_UNSUPPORTED,
    MULTIPLE_READY_AMFS,
};

struct OverloadAdmissionPolicy
{
    uint64_t revision{};
    bool enforce{};
    int ownerAmfId{};
    int generation{};
    EOverloadAction action{EOverloadAction::UNSPECIFIED_OVERLOAD};
    EOverloadPolicyReason reason{EOverloadPolicyReason::NONE};
};

enum class EOverloadAccessDecision : uint8_t
{
    ALLOW = 0,
    REJECT_RRC_ESTABLISHMENT,
};

// Short lawful TS 38.331 RejectWaitTime (1..16 seconds) used for an overload RRCReject. This is deliberately a
// bounded, test-observed value, not a cell-barring setting.
constexpr int kOverloadRejectWaitTimeSeconds = 5;

inline bool IsRecognizedEstablishmentCause(int64_t cause)
{
    switch (cause)
    {
    case ASN_RRC_EstablishmentCause_emergency:
    case ASN_RRC_EstablishmentCause_highPriorityAccess:
    case ASN_RRC_EstablishmentCause_mt_Access:
    case ASN_RRC_EstablishmentCause_mo_Signalling:
    case ASN_RRC_EstablishmentCause_mo_Data:
    case ASN_RRC_EstablishmentCause_mo_VoiceCall:
    case ASN_RRC_EstablishmentCause_mo_VideoCall:
    case ASN_RRC_EstablishmentCause_mo_SMS:
    case ASN_RRC_EstablishmentCause_mps_PriorityAccess:
    case ASN_RRC_EstablishmentCause_mcs_PriorityAccess:
        return true;
    default:
        return false;
    }
}

// Pure cause-level eligibility for the four TS 38.413 §8.7.7.2 AMF-wide overload actions when no percentage or
// NSSAI list is present. Reserved/spare/out-of-range establishment causes are not recognized and are allowed through
// (no arbitrary privilege or rejection mapping); an absent/unsupported policy allows.
inline EOverloadAccessDecision EvaluateOverloadAdmission(const OverloadAdmissionPolicy &policy, int64_t cause)
{
    if (!policy.enforce)
        return EOverloadAccessDecision::ALLOW;
    if (!IsRecognizedEstablishmentCause(cause))
        return EOverloadAccessDecision::ALLOW;

    const bool emergency = cause == ASN_RRC_EstablishmentCause_emergency;
    const bool mt = cause == ASN_RRC_EstablishmentCause_mt_Access;
    const bool highPriority = cause == ASN_RRC_EstablishmentCause_highPriorityAccess ||
                              cause == ASN_RRC_EstablishmentCause_mps_PriorityAccess ||
                              cause == ASN_RRC_EstablishmentCause_mcs_PriorityAccess;
    const bool signalling = cause == ASN_RRC_EstablishmentCause_mo_Signalling;
    const bool moDataLike = cause == ASN_RRC_EstablishmentCause_mo_Data ||
                            cause == ASN_RRC_EstablishmentCause_mo_SMS ||
                            cause == ASN_RRC_EstablishmentCause_mo_VoiceCall ||
                            cause == ASN_RRC_EstablishmentCause_mo_VideoCall;

    bool reject = false;
    switch (policy.action)
    {
    case EOverloadAction::REJECT_NON_EMERGENCY_MO_DATA:
        reject = moDataLike;
        break;
    case EOverloadAction::REJECT_SIGNALLING:
        reject = signalling || moDataLike;
        break;
    case EOverloadAction::ONLY_EMERGENCY_AND_MT:
        reject = !(emergency || mt);
        break;
    case EOverloadAction::ONLY_HIGH_PRI_AND_MT:
        reject = !(highPriority || mt);
        break;
    case EOverloadAction::UNSPECIFIED_OVERLOAD:
    default:
        reject = false;
        break;
    }
    return reject ? EOverloadAccessDecision::REJECT_RRC_ESTABLISHMENT : EOverloadAccessDecision::ALLOW;
}

inline const char *OverloadActionName(EOverloadAction action)
{
    switch (action)
    {
    case EOverloadAction::REJECT_NON_EMERGENCY_MO_DATA:
        return "reject_non_emergency_mo_data";
    case EOverloadAction::REJECT_SIGNALLING:
        return "reject_rrc_cr_signalling";
    case EOverloadAction::ONLY_EMERGENCY_AND_MT:
        return "permit_emergency_sessions_and_mobile_terminated_services_only";
    case EOverloadAction::ONLY_HIGH_PRI_AND_MT:
        return "permit_high_priority_sessions_and_mobile_terminated_services_only";
    case EOverloadAction::UNSPECIFIED_OVERLOAD:
    default:
        return "unspecified";
    }
}

inline const char *OverloadPolicyReasonName(EOverloadPolicyReason reason)
{
    switch (reason)
    {
    case EOverloadPolicyReason::SINGLE_READY_SUPPORTED:
        return "single_ready_supported";
    case EOverloadPolicyReason::SINGLE_READY_UNSUPPORTED:
        return "single_ready_unsupported";
    case EOverloadPolicyReason::MULTIPLE_READY_AMFS:
        return "multiple_ready_amfs";
    case EOverloadPolicyReason::NONE:
    default:
        return "none";
    }
}

inline const char *OverloadPolicyKindName(EOverloadPolicyKind kind)
{
    switch (kind)
    {
    case EOverloadPolicyKind::SUPPORTED_AMF_WIDE:
        return "supported_amf_wide";
    case EOverloadPolicyKind::UNSUPPORTED:
        return "unsupported";
    case EOverloadPolicyKind::NONE:
    default:
        return "none";
    }
}

} // namespace nr::gnb