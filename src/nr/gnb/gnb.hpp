#pragma once

#include "types.hpp"

#include <lib/app/cli_cmd.hpp>
#include <lib/app/monitor.hpp>
#include <utils/logger.hpp>
#include <utils/network.hpp>
#include <utils/nts.hpp>

namespace nr::gnb
{

class GNodeB
{
  private:
    TaskBase *taskBase;

  public:
    GNodeB(GnbConfig *config, app::INodeListener *nodeListener, NtsTask *cliCallbackTask);
    virtual ~GNodeB();

  public:
    void start();
    void pushCommand(std::unique_ptr<app::GnbCliCommand> cmd, const InetAddress &address);
};

} // namespace nr::gnb