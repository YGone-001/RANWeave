#include <string>
#include <unistd.h>
#include <vector>

#include <ext/doctest/doctest.h>
#include <test/platform/tun/fake_environment.hpp>

#include <nr/ue/tun/tun.hpp>

using platform_tun_test::FakeHost;

TEST_CASE("platform/tun/nr-adapter: allocation without a namespace still uses the platform allocator")
{
    FakeHost host;
    host.interfaces = {"lo", "x12tun0"};

    std::string name;
    std::string error;
    const int fd = nr::ue::tun::TunAllocate("x12tun", name, {}, false, error);
    REQUIRE(fd >= 0);
    CHECK(name == "x12tun1");
    CHECK(error.empty());
    CHECK(host.createdDevices == std::vector<std::string>{"x12tun1"});
    CHECK(close(fd) == 0);
}

TEST_CASE("platform/tun/nr-adapter: a namespaced allocation creates and cleans the namespace through the platform")
{
    FakeHost host;
    host.onCommand = [&host](const platform::tun::CommandArgs &args, platform::tun::CommandResult &) {
        if (args.size() == 4 && args[0] == "ip" && args[1] == "netns" && args[2] == "add")
            host.AddNamespace(args[3], 9090);
        return false;
    };

    std::string name;
    std::string error;
    const int fd = nr::ue::tun::TunAllocate("x12tun", name, "x12ns", true, error);
    REQUIRE(fd >= 0);
    CHECK(name == "x12tun0");
    CHECK(error.empty());
    CHECK(host.DeleteCount() == 0);

    CHECK(nr::ue::tun::TunCleanup(name, "x12ns", true, error));
    CHECK(error.empty());
    CHECK(host.DeleteCount() == 1);
    CHECK(close(fd) == 0);
}

TEST_CASE("platform/tun/nr-adapter: a platform refusal is translated into the adapter error string")
{
    FakeHost host;

    std::string name = "unchanged";
    std::string error;
    const int fd = nr::ue::tun::TunAllocate("a b", name, {}, false, error);
    CHECK(fd < 0);
    CHECK(name.empty());
    CHECK(!error.empty());
    CHECK(host.createdDevices.empty());
}
