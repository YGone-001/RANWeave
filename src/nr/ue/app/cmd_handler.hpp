#pragma once

#include <nr/ue/nts.hpp>
#include <nr/ue/types.hpp>

namespace nr::ue
{

class UeCmdHandler
{
  private:
    TaskBase *m_base;

  public:
    explicit UeCmdHandler(TaskBase *base) : m_base(base)
    {
    }

    void handleCmd(NmUeCliCommand &msg);

  private:
    void pauseTasks();
    void unpauseTasks();
    bool isAllPaused();

  private:
    void handleCmdImpl(NmUeCliCommand &msg);

  private:
    void sendResult(const InetAddress &address, const std::string &output);
    void sendError(const InetAddress &address, const std::string &output);
};

} // namespace nr::ue
