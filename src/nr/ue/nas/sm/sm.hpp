#pragma once

#include <array>
#include <bitset>
#include <set>
#include <lib/nas/nas.hpp>
#include <nr/common/sdap/qos_rules.hpp>
#include <nr/ue/nts.hpp>
#include <nr/ue/types.hpp>
#include <utils/nts.hpp>

class UeNasHarness;

namespace nr::ue
{

class NasMm;

class NasSm
{
  private:
    TaskBase *m_base;
    NasTimers *m_timers;
    std::unique_ptr<Logger> m_logger;
    NasMm *m_mm;

    std::array<PduSession *, 16> m_pduSessions{};
    std::array<ProcedureTransaction, 255> m_procedureTransactions{};
    std::map<int, bearer::Binding> m_drbBindings;
    std::map<int, bearer::Binding> m_drbProposals;
    std::map<int, std::unique_ptr<nas::NasMessage>> m_stagedAccepts;
    std::set<int> m_drbReleases;
    std::map<int, std::unique_ptr<nas::NasMessage>> m_stagedReleases;

    struct QosPolicy
    {
        sdap::QosRules rules;
        std::optional<uint8_t> additional5Qi;
    };

    struct PolicyChange
    {
        uint64_t token;
        bearer::Binding binding;
        QosPolicy policy;
    };
    std::map<int, QosPolicy> m_qosPolicies;
    std::optional<bearer::Binding> m_modificationProposal;
    std::optional<PolicyChange> m_stagedModification;
    uint64_t m_modificationToken{};
    void receiveModification(const nas::PduSessionModificationCommand &msg);
    void finishModification(const NmUeRrcToNas &message);
    void sendModificationComplete(int psi);
    static bool supportedSessionAmbr(const nas::IESessionAmbr &value);

    void finishEstablishment(const nas::PduSessionEstablishmentAccept &msg);
    void releaseAccess();

    friend class UeCmdHandler;
    friend class ::UeNasHarness;
    friend class NasMm;
    friend class NasTask;

  public:
    NasSm(TaskBase *base, NasTimers *timers);
    ~NasSm();

  public: /* Base */
    void onStart(NasMm *mm);
    void onQuit();

  private: /* Resource */
    void localReleaseSession(int psi);
    void localReleaseAllSessions();
    bool anyEmergencySession();
    void handleUplinkStatusChange(int psi, bool isPending);
    bool anyUplinkDataPending();
    bool anyEmergencyUplinkDataPending();
    std::bitset<16> getUplinkDataStatus();
    std::bitset<16> getPduSessionStatus();
    void establishRequiredSessions();
    bool anySessionMatches(const SessionConfig &config);

  private: /* Transport */
    void receiveSmMessage(const nas::SmMessage &msg);
    void receiveUndecodableMessage(const nas::NasDecodeError &error);
    void sendSmMessage(int psi, const nas::SmMessage &msg);
    void receiveSmStatus(const nas::FiveGSmStatus &msg);
    void sendSmCause(const nas::ESmCause &cause, int pti, int psi);
    void receiveForwardingFailure(const nas::SmMessage &msg, nas::EMmCause cause,
                                  const std::optional<nas::IEGprsTimer3> &backoffTimer);

  private: /* Allocation */
    int allocatePduSessionId();
    int allocateProcedureTransactionId();
    void freeProcedureTransactionId(int pti);
    void freePduSessionId(int psi);

  private: /* Session Establishment */
    void sendEstablishmentRequest(const SessionConfig &config);
    void receiveEstablishmentAccept(const nas::PduSessionEstablishmentAccept &msg);
    void receiveEstablishmentReject(const nas::PduSessionEstablishmentReject &msg);

  private: /* Session Release */
    void sendReleaseRequest(int psi, nas::ESmCause cause = nas::ESmCause::REGULAR_DEACTIVATION);
    void sendReleaseRequestForAll();
    void receiveReleaseReject(const nas::PduSessionReleaseReject &msg);
    int pendingReleasePti(int psi) const;
    void holdReleasePti(int pti, int completedPsi);
    void sendReleaseComplete(int psi, int pti);
    void receiveReleaseCommand(const nas::PduSessionReleaseCommand &msg);

  private: /* Timer */
    std::unique_ptr<UeTimer> newTransactionTimer(int code);
    void onTimerExpire(UeTimer &timer);
    void onTransactionTimerExpire(int pti);

  private: /* Procedure */
    bool checkPtiAndPsi(const nas::SmMessage &msg);
    bool isEstablishing(int pti, int psi);
    void abortProcedureByPti(int pti);
    void abortProcedureByPtiOrPsi(int pti, int psi);

  private: /* Service Access Point */
    void handleNasEvent(const NmUeNasToNas &msg);
    void onTimerTick();
    void handleUplinkDataRequest(int psi, OctetString &&data);
    void handleDownlinkDataRequest(int psi, OctetString &&data);
};

} // namespace nr::ue