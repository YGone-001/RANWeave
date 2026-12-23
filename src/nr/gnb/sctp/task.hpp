#pragma once

#include <memory>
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

  private:
    TaskBase *m_base;
    std::unique_ptr<Logger> m_logger;
    std::unordered_map<int, ClientEntry *> m_clients;

    friend class GnbCmdHandler;

  public:
    explicit SctpTask(TaskBase *base);
    ~SctpTask() override = default;

  protected:
    void onStart() override;
    void onLoop() override;
    void onQuit() override;

  private:
    static void DeleteClientEntry(ClientEntry *entry);

  private:
    void receiveSctpConnectionSetupRequest(int clientId, const std::string &localAddress, uint16_t localPort,
                                           const std::string &remoteAddress, uint16_t remotePort,
                                           sctp::PayloadProtocolId ppid, NtsTask *associatedTask, int generation);
    void receiveAssociationSetup(int clientId, int associationId, int inStreams, int outStreams, int generation);
    void receiveAssociationShutdown(int clientId, int generation);
    void receiveClientReceive(int clientId, uint16_t stream, UniqueBuffer &&buffer, int generation);
    void receiveUnhandledNotification(int clientId);
    void receiveConnectionClose(int clientId, int generation);
    void receiveSendMessage(int clientId, uint16_t stream, UniqueBuffer &&buffer, int generation);
};

} // namespace nr::gnb