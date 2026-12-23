#pragma once

#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include <nr/gnb/nts.hpp>
#include <lib/sctp/sctp.hpp>
#include <utils/logger.hpp>
#include <utils/nts.hpp>
#include <utils/scoped_thread.hpp>

namespace nr::gnb
{

// Test-only seam that lets a component test drive the connect progress deterministically (pending, completion, failure,
// cancellation) without a real peer. Production never sets these; when unset the task calls the real SCTP client.
struct SctpConnectProbe;

class SctpTask : public NtsTask
{
  private:
    struct ClientEntry
    {
        int id;
        sctp::SctpClient *client;
        ScopedThread *receiverThread;
        sctp::ISctpHandler *handler;
        NtsTask *associatedTask;
        int generation{};
    };

    // An in-flight, not-yet-installed connect attempt. It is owned by the task loop (no detached thread) and can be
    // cancelled by a same-generation CONNECTION_CLOSE or by task shutdown, which then frees its client/FD.
    struct PendingConnect
    {
        sctp::SctpClient *client{};
        std::string remoteAddress{};
        uint16_t remotePort{};
        NtsTask *associatedTask{};
        int generation{};
        int64_t deadline{}; // monotonic ms budget end (CurrentTimeMillis domain)
    };

  private:
    TaskBase *m_base;
    std::unique_ptr<Logger> m_logger;
    std::unordered_map<int, ClientEntry *> m_clients;
    std::unordered_map<int, PendingConnect *> m_pendingConnects;

    // Test-only overrides (empty in production). See SctpConnectProbe.
    std::function<int(sctp::SctpClient *, const std::string &, uint16_t)> m_connectStart;
    std::function<int(sctp::SctpClient *, int64_t)> m_connectPoll;

    friend class GnbCmdHandler;
    friend struct SctpConnectProbe;

  public:
    explicit SctpTask(TaskBase *base);
    ~SctpTask() override = default;

  protected:
    void onStart() override;
    void onLoop() override;
    void onQuit() override;

    // Connect budget (application-layer, monotonic). Preserves the previous 3 s nominal budget but is now driven from
    // the task loop instead of a blocking spin, so stop/close can cancel it and other events stay serviceable.
    static constexpr int64_t kConnectBudgetMs = 3000;
    static constexpr int64_t kConnectPollIntervalMs = 25;
    static constexpr int kConnectPollTimerId = 0x5C70; // task-local poll-timer id (only the SCTP task uses timers)

  private:
    static void DeleteClientEntry(ClientEntry *entry);
    static void DeletePendingConnect(PendingConnect *pending);

  private:
    void receiveSctpConnectionSetupRequest(int clientId, const std::string &localAddress, uint16_t localPort,
                                           const std::string &remoteAddress, uint16_t remotePort,
                                           sctp::PayloadProtocolId ppid, NtsTask *associatedTask, int generation);
    // Drive in-flight connects one non-blocking step per loop iteration; installs a completed attempt, fails it on
    // error or budget exhaustion, and re-arms the poll timer while any attempt is still pending.
    void onConnectPollTimer();
    // Install a fully-connected client as the endpoint's owned transport. Returns false (and frees the client) when an
    // entry is already installed for this client id, so a newer attempt never overwrites a live owner.
    bool installClient(int clientId, sctp::SctpClient *client, NtsTask *associatedTask, int generation);
    void notifyConnectionFailed(int clientId, NtsTask *associatedTask, int generation);
    int connectStart(sctp::SctpClient *client, const std::string &remoteAddress, uint16_t remotePort);
    int connectPoll(sctp::SctpClient *client, int64_t remainingMs);
    void receiveAssociationSetup(int clientId, int associationId, int inStreams, int outStreams, int generation);
    void receiveAssociationShutdown(int clientId, int generation);
    void receiveClientReceive(int clientId, uint16_t stream, UniqueBuffer &&buffer, int generation);
    void receiveUnhandledNotification(int clientId);
    void receiveConnectionClose(int clientId, int generation);
    void receiveSendMessage(int clientId, uint16_t stream, UniqueBuffer &&buffer, int generation);
};

} // namespace nr::gnb