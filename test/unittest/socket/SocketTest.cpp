/*
 * Copyright (c) 2023-2025 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "netstack_log.h"
#include "gtest/gtest.h"
#include <atomic>
#include <cerrno>
#include <dirent.h>
#include <chrono>
#include <csignal>
#include <cstring>
#include <iostream>
#include <limits>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

#include "bind_context.h"
#include "local_socket_context.h"
#include "local_socket_exec.h"
#include "local_socket_server_context.h"
#include "multicast_get_loopback_context.h"
#include "multicast_get_ttl_context.h"
#include "multicast_membership_context.h"
#include "multicast_set_loopback_context.h"
#include "multicast_set_reuse_address_context.h"
#include "multicast_set_ttl_context.h"
#include "socket_exec.h"
#include "socket_exec_common.h"
#include "tcp_extra_context.h"

#include "socks5.h"
#include "socks5_instance.h"
#include "socks5_none_method.h"
#include "socks5_passwd_method.h"
#include "socks5_package.h"
#include "socks5_utils.h"
#include "connect_monitor.h"

class SocketTest : public testing::Test {
public:
    static void SetUpTestCase() {}

    static void TearDownTestCase() {}

    virtual void SetUp() {}

    virtual void TearDown() {}
};

namespace {
using namespace std;
using namespace testing::ext;
using namespace OHOS::NetStack;
using namespace OHOS::NetStack::Socket;
using namespace OHOS::NetStack::Socks5;

static constexpr const int SLEEP_TIME_TEN = 10;

static OHOS::sptr<ConnectWatchData> CreateConnectWatchData(int64_t deadlineMs = 200)
{
    auto data = OHOS::sptr<ConnectWatchData>(new ConnectWatchData());
    data->deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(deadlineMs);
    return data;
}

static void WaitMonitorStopped(ConnectMonitor &monitor, int32_t timeoutMs = 1000)
{
    for (int32_t waited = 0; waited < timeoutMs && monitor.running_.load(); waited += SLEEP_TIME_TEN) {
        std::this_thread::sleep_for(std::chrono::milliseconds(SLEEP_TIME_TEN));
    }
}

static void ResetConnectMonitorState(ConnectMonitor &monitor)
{
    {
        std::lock_guard<std::mutex> lifecycleLock(monitor.lifecycleMutex_);
        monitor.running_.store(false);
        monitor.WakeUp();
        if (monitor.thread_.joinable()) {
            monitor.thread_.join();
        }
    }
    std::lock_guard<std::mutex> lock(monitor.mutex_);
    monitor.pendings_.clear();
    monitor.deadlines_.clear();
    monitor.deadlineIters_.clear();
}

static void InitUdpBindContext(BindContext &context, uint16_t port)
{
    context.address_.SetAddress("127.0.0.1");
    context.address_.SetPort(port);
    context.address_.SetFamilyBySaFamily(AF_INET);
}

static int CreateManagedUdpSocket(const std::shared_ptr<EventManager> &eventManager)
{
    int sockFd = ExecCommonUtils::MakeUdpSocket(AF_INET);
    EXPECT_GE(sockFd, 0);
    if (sockFd >= 0) {
        eventManager->SetSocketFd(sockFd);
    }
    return sockFd;
}

static void CloseManagedSocket(const std::shared_ptr<EventManager> &eventManager)
{
    int sockFd = eventManager->GetSocketFd();
    if (sockFd >= 0) {
        close(sockFd);
    }
    eventManager->SetSocketFd(-1);
}

static int GetReuseAddressOption(int sockFd)
{
    int reuse = 0;
    socklen_t reuseLen = sizeof(reuse);
    EXPECT_EQ(getsockopt(sockFd, SOL_SOCKET, SO_REUSEADDR, &reuse, &reuseLen), 0);
    return reuse;
}

HWTEST_F(SocketTest, MulticastTest001, TestSize.Level1)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    MulticastMembershipContext context(env, eventManager);
    bool ret = SocketExec::ExecUdpAddMembership(&context);
    EXPECT_EQ(ret, false);
}

HWTEST_F(SocketTest, MulticastTest002, TestSize.Level1)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    MulticastMembershipContext context(env, eventManager);
    bool ret = SocketExec::ExecUdpDropMembership(&context);
    EXPECT_EQ(ret, false);
}

HWTEST_F(SocketTest, MulticastTest003, TestSize.Level1)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    MulticastSetTTLContext context(env, eventManager);
    bool ret = SocketExec::ExecSetMulticastTTL(&context);
    EXPECT_EQ(ret, false);
}

HWTEST_F(SocketTest, MulticastTest004, TestSize.Level1)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    MulticastGetTTLContext context(env, eventManager);
    bool ret = SocketExec::ExecGetMulticastTTL(&context);
    EXPECT_EQ(ret, false);
}

HWTEST_F(SocketTest, MulticastTest005, TestSize.Level1)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    MulticastSetLoopbackContext context(env, eventManager);
    bool ret = SocketExec::ExecSetLoopbackMode(&context);
    EXPECT_EQ(ret, false);
}

HWTEST_F(SocketTest, MulticastTest006, TestSize.Level1)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    MulticastGetLoopbackContext context(env, eventManager);
    bool ret = SocketExec::ExecGetLoopbackMode(&context);
    EXPECT_EQ(ret, false);
}

HWTEST_F(SocketTest, MulticastTest007, TestSize.Level1)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    MulticastSetReuseAddressContext reuseContext(env, eventManager);
    reuseContext.SetReuseAddress(true);

    EXPECT_TRUE(SocketExec::ExecSetReuseAddress(&reuseContext));
    EXPECT_TRUE(eventManager->GetReuseAddr());

    BindContext bindContext(env, eventManager);
    InitUdpBindContext(bindContext, 0);
    int sockFd = CreateManagedUdpSocket(eventManager);
    ASSERT_GE(sockFd, 0);

    EXPECT_TRUE(SocketExec::ExecUdpBind(&bindContext));
    EXPECT_EQ(GetReuseAddressOption(sockFd), 1);

    CloseManagedSocket(eventManager);
}

HWTEST_F(SocketTest, MulticastTest008, TestSize.Level1)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    BindContext bindContext(env, eventManager);
    InitUdpBindContext(bindContext, 0);
    int sockFd = CreateManagedUdpSocket(eventManager);
    ASSERT_GE(sockFd, 0);

    EXPECT_TRUE(SocketExec::ExecUdpBind(&bindContext));

    MulticastSetReuseAddressContext reuseContext(env, eventManager);
    reuseContext.SetReuseAddress(true);
    EXPECT_TRUE(SocketExec::ExecSetReuseAddress(&reuseContext));
    EXPECT_TRUE(eventManager->GetReuseAddr());
    EXPECT_EQ(GetReuseAddressOption(sockFd), 1);

    CloseManagedSocket(eventManager);
}

HWTEST_F(SocketTest, MulticastTest009, TestSize.Level1)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    MulticastSetReuseAddressContext context(env, eventManager);

    context.ParseParams(nullptr, 0);

    EXPECT_FALSE(context.IsParseOK());
    EXPECT_FALSE(context.GetReuseAddress());
    EXPECT_FALSE(context.IsNeedPromise());
    EXPECT_TRUE(context.IsNeedThrowException());
    EXPECT_EQ(context.GetErrorCode(), PARSE_ERROR_CODE);
    EXPECT_EQ(context.GetErrorMessage(), PARSE_ERROR_MSG);
}

HWTEST_F(SocketTest, MulticastTest010, TestSize.Level1)
{
    napi_env env = nullptr;
    std::shared_ptr<EventManager> eventManager = nullptr;
    MulticastSetReuseAddressContext context(env, eventManager);

    EXPECT_EQ(context.GetReleaseVersion(), 26);
    EXPECT_EQ(context.GetSharedManager(), nullptr);
}

HWTEST_F(SocketTest, LocalSocketTest001, TestSize.Level1)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    LocalSocketBindContext context(env, eventManager);
    bool ret = LocalSocketExec::ExecLocalSocketBind(&context);
    EXPECT_EQ(ret, false);
}

HWTEST_F(SocketTest, LocalSocketTest002, TestSize.Level1)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    LocalSocketConnectContext context(env, eventManager);
    bool ret = LocalSocketExec::ExecLocalSocketConnect(&context);
    EXPECT_EQ(ret, false);
}

HWTEST_F(SocketTest, LocalSocketTest003, TestSize.Level1)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    LocalSocketSendContext context(env, eventManager);
    bool ret = LocalSocketExec::ExecLocalSocketSend(&context);
    EXPECT_EQ(ret, false);
}

HWTEST_F(SocketTest, LocalSocketTest004, TestSize.Level1)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    LocalSocketCloseContext context(env, eventManager);
    bool ret = LocalSocketExec::ExecLocalSocketClose(&context);
    // closing a socket that was never created is treated as "already closed": success
    EXPECT_EQ(ret, true);
}

HWTEST_F(SocketTest, LocalSocketTest005, TestSize.Level1)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    LocalSocketGetStateContext context(env, eventManager);
    bool ret = LocalSocketExec::ExecLocalSocketGetState(&context);
    EXPECT_EQ(ret, true);
}

HWTEST_F(SocketTest, LocalSocketTest006, TestSize.Level1)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    LocalSocketGetSocketFdContext context(env, eventManager);
    bool ret = LocalSocketExec::ExecLocalSocketGetSocketFd(&context);
    EXPECT_EQ(ret, true);
}

HWTEST_F(SocketTest, LocalSocketTest007, TestSize.Level1)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    LocalSocketSetExtraOptionsContext context(env, eventManager);
    bool ret = LocalSocketExec::ExecLocalSocketSetExtraOptions(&context);
    // the socket was never created: GetSocketFd() < 0 fails the dup() validation with EBADF
    EXPECT_EQ(ret, false);
}

HWTEST_F(SocketTest, LocalSocketTest008, TestSize.Level1)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    LocalSocketGetExtraOptionsContext context(env, eventManager);
    bool ret = LocalSocketExec::ExecLocalSocketGetExtraOptions(&context);
    EXPECT_EQ(ret, false);
}

HWTEST_F(SocketTest, LocalSocketCloseWakesBlockedRecvWorker009, TestSize.Level1)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    int sv[2] = {-1, -1};
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
    timeval recvTimeout = {10, 0};
    ASSERT_EQ(setsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, &recvTimeout, sizeof(recvTimeout)), 0);
    eventManager->SetSocketFd(sv[0]);
    eventManager->SetData(new LocalSocketManager());

    int ioFd = dup(sv[0]);
    ASSERT_GE(ioFd, 0);
    std::atomic_bool workerDone = false;
    std::thread worker([ioFd, &workerDone]() {
        pollfd fds[1] = {{.fd = ioFd, .events = POLLIN}};
        while (true) {
            if (poll(fds, 1, 10000) <= 0) {
                continue;
            }
            if ((fds[0].revents & (POLLHUP | POLLERR | POLLNVAL)) != 0) {
                break;
            }
            char buf[16];
            if (recv(ioFd, buf, sizeof(buf), 0) <= 0) {
                break;
            }
        }
        close(ioFd);
        workerDone.store(true);
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(200));

    LocalSocketCloseContext context(env, eventManager);
    auto start = std::chrono::steady_clock::now();
    bool ret = LocalSocketExec::ExecLocalSocketClose(&context);
    auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start).count();
    worker.join();

    EXPECT_EQ(ret, true);
    EXPECT_EQ(eventManager->GetSocketFd(), -1);
    EXPECT_LT(elapsedMs, 5000);
    EXPECT_TRUE(workerDone.load());

    LocalSocketCloseContext secondClose(env, eventManager);
    EXPECT_EQ(LocalSocketExec::ExecLocalSocketClose(&secondClose), true);

    close(sv[1]);
    delete reinterpret_cast<LocalSocketManager *>(eventManager->GetData());
    eventManager->SetData(nullptr);
}

HWTEST_F(SocketTest, LocalSocketFdCasCloseTest010, TestSize.Level1)
{
    auto eventManager = std::make_shared<EventManager>();
    eventManager->SetSocketFd(7);
    EXPECT_EQ(eventManager->GetSocketFd(), 7);
    EXPECT_TRUE(eventManager->SetSocketFdIfEqual(7));
    EXPECT_EQ(eventManager->GetSocketFd(), -1);
    EXPECT_FALSE(eventManager->SetSocketFdIfEqual(7));
    eventManager->SetSocketFd(9);
    EXPECT_FALSE(eventManager->SetSocketFdIfEqual(7));
    EXPECT_EQ(eventManager->GetSocketFd(), 9);
}

HWTEST_F(SocketTest, LocalSocketSendAfterCloseTest011, TestSize.Level1)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    int sv[2] = {-1, -1};
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
    eventManager->SetSocketFd(sv[0]);
    LocalSocketCloseContext closeContext(env, eventManager);
    ASSERT_TRUE(LocalSocketExec::ExecLocalSocketClose(&closeContext));
    EXPECT_EQ(eventManager->GetSocketFd(), -1);
    LocalSocketSendContext sendContext(env, eventManager);
    EXPECT_EQ(LocalSocketExec::ExecLocalSocketSend(&sendContext), false);
    close(sv[1]);
}

HWTEST_F(SocketTest, LocalSocketServerTest001, TestSize.Level1)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    LocalSocketServerListenContext context(env, eventManager);
    bool ret = LocalSocketExec::ExecLocalSocketServerListen(&context);
    EXPECT_EQ(ret, false);
}

HWTEST_F(SocketTest, LocalSocketServerTest002, TestSize.Level1)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    LocalSocketServerGetStateContext context(env, eventManager);
    bool ret = LocalSocketExec::ExecLocalSocketServerGetState(&context);
    EXPECT_EQ(ret, true);
}

HWTEST_F(SocketTest, LocalSocketServerTest003, TestSize.Level1)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    LocalSocketServerSetExtraOptionsContext context(env, eventManager);
    bool ret = LocalSocketExec::ExecLocalSocketServerSetExtraOptions(&context);
    EXPECT_EQ(ret, false);
}

HWTEST_F(SocketTest, LocalSocketServerTest004, TestSize.Level1)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    LocalSocketServerGetExtraOptionsContext context(env, eventManager);
    bool ret = LocalSocketExec::ExecLocalSocketServerGetExtraOptions(&context);
    EXPECT_EQ(ret, false);
}

HWTEST_F(SocketTest, LocalSocketServerTest005, TestSize.Level1)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    LocalSocketServerSendContext context(env, eventManager);
    bool ret = LocalSocketExec::ExecLocalSocketConnectionSend(&context);
    EXPECT_EQ(ret, false);
}

HWTEST_F(SocketTest, LocalSocketServerTest006, TestSize.Level1)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    LocalSocketServerCloseContext context(env, eventManager);
    bool ret = LocalSocketExec::ExecLocalSocketConnectionClose(&context);
    EXPECT_EQ(ret, false);
}

HWTEST_F(SocketTest, LocalSocketServerTest007, TestSize.Level1)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    LocalSocketServerEndContext context(env, eventManager);
    bool ret = LocalSocketExec::ExecLocalSocketServerEnd(&context);
    EXPECT_EQ(ret, false);
}

HWTEST_F(SocketTest, LocalSocketFdZeroAndEverCreatedTest012, TestSize.Level1)
{
    auto eventManager = std::make_shared<EventManager>();
    EXPECT_EQ(eventManager->GetSocketFd(), -1);
    EXPECT_FALSE(eventManager->IsSocketEverCreated());
    eventManager->SetSocketFd(0);
    EXPECT_EQ(eventManager->GetSocketFd(), 0);
    EXPECT_TRUE(eventManager->IsSocketEverCreated());
    eventManager->SetSocketFd(-1);
    EXPECT_EQ(eventManager->GetSocketFd(), -1);
    EXPECT_TRUE(eventManager->IsSocketEverCreated());
}

HWTEST_F(SocketTest, LocalSocketServerManagerTest001, TestSize.Level1)
{
    LocalSocketServerManager mgr;
    ASSERT_GE(mgr.StartEpoll(), 0);
    ASSERT_GE(mgr.stopEventFd_, 0);
    // StartEpoll only creates the stop eventfd: it must be registered in epoll before EpollWait,
    // exactly like the production server loop does (local_socket_exec.cpp)
    ASSERT_EQ(mgr.RegisterEpollEvent(mgr.stopEventFd_, EPOLLIN), 0);

    int sv[2] = {-1, -1};
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
    ASSERT_EQ(mgr.RegisterEpollEvent(sv[0], EPOLLIN), 0);

    // data ready on a registered fd is reported by EpollWait
    ASSERT_EQ(write(sv[1], "x", 1), 1);
    bool reported = false;
    int n = mgr.EpollWait();
    ASSERT_GE(n, 0);
    for (int i = 0; i < n; ++i) {
        if (mgr.events_[i].data.fd == sv[0]) {
            reported = true;
        }
    }
    EXPECT_TRUE(reported);

    int clientId = mgr.AddAccept(sv[0]);
    EXPECT_GT(clientId, 0);
    EXPECT_EQ(mgr.GetClientCounts(), 1U);
    EXPECT_EQ(mgr.GetAcceptFd(clientId), sv[0]);
    int dupFd = mgr.DupAcceptFd(clientId);
    EXPECT_GE(dupFd, 0);
    close(dupFd);
    EXPECT_EQ(mgr.GetClientId(sv[0]), clientId);
    EXPECT_EQ(mgr.GetClientId(-1), -1);

    // RemoveAccept must DEL the fd from epoll before closing it: the closed fd is
    // never reported again even though data was pending on it
    mgr.RemoveAccept(clientId);
    EXPECT_EQ(mgr.GetClientCounts(), 0U);
    EXPECT_EQ(mgr.GetAcceptFd(clientId), -1);

    int sv2[2] = {-1, -1};
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv2), 0);
    // the fd number of the closed sv[0] may be recycled as sv2[0] (lowest free fd), in which case
    // the reported event belongs to sv2 and cannot be attributed to the stale fd
    int staleFd = sv[0];
    ASSERT_EQ(mgr.RegisterEpollEvent(sv2[0], EPOLLIN), 0);
    ASSERT_EQ(write(sv2[1], "z", 1), 1);
    bool staleReported = false;
    bool freshReported = false;
    n = mgr.EpollWait();
    ASSERT_GE(n, 0);
    for (int i = 0; i < n; ++i) {
        if (mgr.events_[i].data.fd == staleFd && staleFd != sv2[0]) {
            staleReported = true;
        }
        if (mgr.events_[i].data.fd == sv2[0]) {
            freshReported = true;
        }
    }
    EXPECT_TRUE(freshReported);
    EXPECT_FALSE(staleReported);

    int clientId2 = mgr.AddAccept(sv2[0]);
    EXPECT_GT(clientId2, 0);
    mgr.RemoveAllAccept();
    EXPECT_EQ(mgr.GetClientCounts(), 0U);
    // sv2[0] has been closed by RemoveAllAccept: writing the peer fails with EPIPE
    int sendRet = send(sv2[1], "z", 1, MSG_NOSIGNAL);
    int sendErr = errno;
    EXPECT_EQ(sendRet, -1);
    EXPECT_EQ(sendErr, EPIPE);

    // NotifyStopEvent wakes EpollWait through stopEventFd_
    mgr.NotifyStopEvent();
    bool stopReported = false;
    n = mgr.EpollWait();
    ASSERT_GE(n, 0);
    for (int i = 0; i < n; ++i) {
        if (mgr.events_[i].data.fd == mgr.stopEventFd_) {
            stopReported = true;
        }
    }
    EXPECT_TRUE(stopReported);

    close(mgr.stopEventFd_);
    mgr.stopEventFd_ = -1;
    mgr.NotifyStopEvent(); // stopEventFd_ < 0 branch
    close(mgr.epollFd_);
    mgr.epollFd_ = -1;
    close(sv[1]);
    close(sv2[1]);
}

HWTEST_F(SocketTest, LocalSocketServerManagerTest002, TestSize.Level1)
{
    LocalSocketServerManager mgr;
    auto eventManager = std::make_shared<EventManager>();
    auto eventManager2 = std::make_shared<EventManager>();

    mgr.AddEventManager(1, eventManager);
    EXPECT_EQ(mgr.GetSharedManager(1).get(), eventManager.get());
    EXPECT_EQ(mgr.GetSharedManager(2), nullptr);
    mgr.RemoveEventManager(1);
    EXPECT_EQ(mgr.GetSharedManager(1), nullptr);

    mgr.AddEventManager(2, eventManager2);
    mgr.RemoveAllEventManager();
    EXPECT_EQ(mgr.GetSharedManager(2), nullptr);

    mgr.NotifyRegisterEvent();
    EXPECT_FALSE(mgr.GetServerDestructStatus());
    mgr.SetServerDestructStatus(true);
    EXPECT_TRUE(mgr.GetServerDestructStatus());
    // WaitRegisteringEvent returns immediately once the destruct flag is set
    mgr.WaitRegisteringEvent(1);
}

HWTEST_F(SocketTest, LocalSocketServerExecFdTest001, TestSize.Level1)
{
    napi_env env = nullptr;
    int sv[2] = {-1, -1};
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
    auto eventManager = std::make_shared<EventManager>();
    eventManager->SetSocketFd(sv[0]);
    auto mgr = new LocalSocketServerManager();
    eventManager->SetData(mgr);

    // get state with a live fd: getsockname succeeds -> isBound, no client -> not connected
    LocalSocketServerGetStateContext stateCtx(env, eventManager);
    EXPECT_TRUE(LocalSocketExec::ExecLocalSocketServerGetState(&stateCtx));
    EXPECT_TRUE(stateCtx.GetStateRef().IsBound());
    EXPECT_FALSE(stateCtx.GetStateRef().IsConnected());

    int clientId = mgr->AddAccept(sv[1]);
    EXPECT_GT(clientId, 0);
    LocalSocketServerGetStateContext stateCtx2(env, eventManager);
    EXPECT_TRUE(LocalSocketExec::ExecLocalSocketServerGetState(&stateCtx2));
    EXPECT_TRUE(stateCtx2.GetStateRef().IsConnected());

    // get state with an invalid fd -> not bound
    eventManager->SetSocketFd(-1);
    LocalSocketServerGetStateContext stateCtx3(env, eventManager);
    EXPECT_TRUE(LocalSocketExec::ExecLocalSocketServerGetState(&stateCtx3));
    EXPECT_FALSE(stateCtx3.GetStateRef().IsBound());

    // get state without manager data -> connected state is skipped
    eventManager->SetSocketFd(sv[0]);
    eventManager->SetData(nullptr);
    LocalSocketServerGetStateContext stateCtx4(env, eventManager);
    EXPECT_TRUE(LocalSocketExec::ExecLocalSocketServerGetState(&stateCtx4));
    EXPECT_FALSE(stateCtx4.GetStateRef().IsConnected());
    eventManager->SetData(mgr);

    // get local address: live fd succeeds, invalid fd fails with EBADF
    LocalSocketServerGetLocalAddressContext addrCtx(env, eventManager);
    EXPECT_TRUE(LocalSocketExec::ExecLocalSocketServerGetLocalAddress(&addrCtx));
    eventManager->SetSocketFd(-1);
    LocalSocketServerGetLocalAddressContext addrCtx2(env, eventManager);
    EXPECT_FALSE(LocalSocketExec::ExecLocalSocketServerGetLocalAddress(&addrCtx2));

    mgr->RemoveAllAccept();
    eventManager->SetData(nullptr);
    delete mgr;
    close(sv[0]);
}

HWTEST_F(SocketTest, LocalSocketServerExecFdTest002, TestSize.Level1)
{
    napi_env env = nullptr;
    int sv[2] = {-1, -1};
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
    auto eventManager = std::make_shared<EventManager>();
    eventManager->SetSocketFd(sv[0]);
    auto mgr = new LocalSocketServerManager();
    eventManager->SetData(mgr);
    int clientId = mgr->AddAccept(sv[0]);
    ASSERT_GT(clientId, 0);

    // set extra options applies sockopts on every accepted fd
    LocalSocketServerSetExtraOptionsContext setCtx(env, eventManager);
    auto &options = setCtx.GetOptionsRef();
    options.SetRecvBufSizeFlag(true);
    options.SetReceiveBufferSize(4096);
    options.SetSendBufSizeFlag(true);
    options.SetSendBufferSize(4096);
    options.SetTimeoutFlag(true);
    options.SetSocketTimeout(1000);
    EXPECT_TRUE(LocalSocketExec::ExecLocalSocketServerSetExtraOptions(&setCtx));
    EXPECT_TRUE(mgr->alreadySetExtraOptions_);

    // get extra options returns the stored options once they have been set
    LocalSocketServerGetExtraOptionsContext getCtx(env, eventManager);
    EXPECT_TRUE(LocalSocketExec::ExecLocalSocketServerGetExtraOptions(&getCtx));
    EXPECT_EQ(getCtx.GetOptionsRef().GetReceiveBufferSize(), 4096U);

    // fresh manager without stored options falls back to getsockopt on the listen fd
    auto mgr2 = new LocalSocketServerManager();
    eventManager->SetData(mgr2);
    LocalSocketServerGetExtraOptionsContext getCtx2(env, eventManager);
    EXPECT_TRUE(LocalSocketExec::ExecLocalSocketServerGetExtraOptions(&getCtx2));

    // invalid fd -> EBADF
    eventManager->SetSocketFd(-1);
    LocalSocketServerGetExtraOptionsContext getCtx3(env, eventManager);
    EXPECT_FALSE(LocalSocketExec::ExecLocalSocketServerGetExtraOptions(&getCtx3));

    mgr->RemoveAllAccept();
    eventManager->SetData(nullptr);
    delete mgr;
    delete mgr2;
    close(sv[1]);
}

HWTEST_F(SocketTest, LocalSocketServerExecFdTest003, TestSize.Level1)
{
    napi_env env = nullptr;
    // server end closes the listen fd through the CAS fast path
    int sv[2] = {-1, -1};
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
    auto eventManager = std::make_shared<EventManager>();
    eventManager->SetSocketFd(sv[0]);
    auto mgr = new LocalSocketServerManager();
    eventManager->SetData(mgr);
    LocalSocketServerEndContext endCtx(env, eventManager);
    EXPECT_TRUE(LocalSocketExec::ExecLocalSocketServerEnd(&endCtx));
    EXPECT_EQ(eventManager->GetSocketFd(), -1);
    // second end hits the fd < 0 branch
    LocalSocketServerEndContext endCtx2(env, eventManager);
    EXPECT_TRUE(LocalSocketExec::ExecLocalSocketServerEnd(&endCtx2));
    eventManager->SetData(nullptr);
    delete mgr;
    close(sv[1]);

    // connection send / close / getLocalAddress / getSocketFd through a real accepted fd
    int sv2[2] = {-1, -1};
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv2), 0);
    auto eventManager2 = std::make_shared<EventManager>();
    auto mgr2 = new LocalSocketServerManager();
    auto connData = new LocalSocketExec::LocalSocketConnectionData(1, mgr2);
    eventManager2->SetData(connData);
    int clientId = mgr2->AddAccept(sv2[0]);
    ASSERT_GT(clientId, 0);

    LocalSocketServerSendContext sendCtx(env, eventManager2);
    sendCtx.SetClientId(clientId);
    sendCtx.GetOptionsRef().SetBuffer("hello");
    EXPECT_TRUE(LocalSocketExec::ExecLocalSocketConnectionSend(&sendCtx));
    char buf[16] = {0};
    EXPECT_EQ(read(sv2[1], buf, sizeof(buf)), 5);

    // unknown client id -> DupAcceptFd fails
    LocalSocketServerSendContext sendCtx2(env, eventManager2);
    sendCtx2.SetClientId(999);
    sendCtx2.GetOptionsRef().SetBuffer("x");
    EXPECT_FALSE(LocalSocketExec::ExecLocalSocketConnectionSend(&sendCtx2));

    // connection close shuts down and removes the accepted fd
    LocalSocketServerCloseContext closeCtx(env, eventManager2);
    closeCtx.SetClientId(clientId);
    EXPECT_TRUE(LocalSocketExec::ExecLocalSocketConnectionClose(&closeCtx));
    EXPECT_EQ(mgr2->GetClientCounts(), 0U);

    // unknown client id: idempotent close resolves success, there is nothing left to close
    LocalSocketServerCloseContext closeCtx2(env, eventManager2);
    closeCtx2.SetClientId(999);
    EXPECT_TRUE(LocalSocketExec::ExecLocalSocketConnectionClose(&closeCtx2));

    // removed client -> EBADF
    LocalSocketServerGetLocalAddressContext addrCtx(env, eventManager2);
    addrCtx.SetClientId(clientId);
    EXPECT_FALSE(LocalSocketExec::ExecLocalSocketConnectionGetLocalAddress(&addrCtx));

    // connection data without a server manager -> EBADF
    auto eventManager4 = std::make_shared<EventManager>();
    eventManager4->SetData(new LocalSocketExec::LocalSocketConnectionData(1, nullptr));
    LocalSocketServerGetLocalAddressContext addrCtx3(env, eventManager4);
    addrCtx3.SetClientId(1);
    EXPECT_FALSE(LocalSocketExec::ExecLocalSocketConnectionGetLocalAddress(&addrCtx3));
    delete reinterpret_cast<LocalSocketExec::LocalSocketConnectionData *>(eventManager4->GetData());
    eventManager4->SetData(nullptr);

    // live accepted fd -> getsockname succeeds; getSocketFd returns the stored fd
    int clientId2 = mgr2->AddAccept(sv2[1]);
    ASSERT_GT(clientId2, 0);
    LocalSocketServerGetLocalAddressContext addrCtx2(env, eventManager2);
    addrCtx2.SetClientId(clientId2);
    EXPECT_TRUE(LocalSocketExec::ExecLocalSocketConnectionGetLocalAddress(&addrCtx2));
    LocalSocketServerGetSocketFdContext fdCtx(env, eventManager2);
    fdCtx.SetClientId(clientId2);
    EXPECT_TRUE(LocalSocketExec::ExecLocalSocketConnectionGetSocketFd(&fdCtx));
    EXPECT_EQ(fdCtx.GetConnectionSocketFd(), sv2[1]);

    // manager without connection data -> socket fd stays invalid, exec still succeeds
    auto eventManager3 = std::make_shared<EventManager>();
    LocalSocketServerGetSocketFdContext fdCtx2(env, eventManager3);
    fdCtx2.SetClientId(1);
    EXPECT_TRUE(LocalSocketExec::ExecLocalSocketConnectionGetSocketFd(&fdCtx2));
    EXPECT_EQ(fdCtx2.GetConnectionSocketFd(), -1);

    // send on an accepted fd whose peer is gone fails through the send error branch
    // (SIGPIPE must be ignored: PollSendData sends without MSG_NOSIGNAL)
    signal(SIGPIPE, SIG_IGN);
    int sv3[2] = {-1, -1};
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv3), 0);
    close(sv3[1]);
    int clientId3 = mgr2->AddAccept(sv3[0]);
    ASSERT_GT(clientId3, 0);
    LocalSocketServerSendContext sendCtx3(env, eventManager2);
    sendCtx3.SetClientId(clientId3);
    sendCtx3.GetOptionsRef().SetBuffer("x");
    EXPECT_FALSE(LocalSocketExec::ExecLocalSocketConnectionSend(&sendCtx3));

    mgr2->RemoveAllAccept();
    eventManager2->SetData(nullptr);
    delete connData;
    delete mgr2;
}

HWTEST_F(SocketTest, LocalSocketServerManagerTakeAndDetachAcceptTest001, TestSize.Level1)
{
    LocalSocketServerManager mgr;
    int sv[2] = {-1, -1};
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
    int clientId = mgr.AddAccept(sv[0]);
    ASSERT_GT(clientId, 0);

    // take-and-detach transfers the ownership: only the first take can win, the map is
    // emptied afterwards
    EXPECT_EQ(mgr.TakeAndDetachAccept(clientId), sv[0]);
    EXPECT_EQ(mgr.TakeAndDetachAccept(clientId), -1);
    EXPECT_EQ(mgr.GetClientCounts(), 0U);

    // closing the taken fd really releases the connection: the peer write hits EPIPE
    ASSERT_EQ(close(sv[0]), 0);
    EXPECT_EQ(send(sv[1], "z", 1, MSG_NOSIGNAL), -1);
    EXPECT_EQ(errno, EPIPE);
    close(sv[1]);
}

HWTEST_F(SocketTest, LocalSocketConnectionDoubleCloseTest001, TestSize.Level1)
{
    napi_env env = nullptr;
    int sv[2] = {-1, -1};
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
    auto mgr = new LocalSocketServerManager();
    auto eventManager = std::make_shared<EventManager>();
    int clientId = mgr->AddAccept(sv[0]);
    ASSERT_GT(clientId, 0);
    auto connData = new LocalSocketExec::LocalSocketConnectionData(clientId, mgr);
    eventManager->SetData(connData);

    // first close takes the fd and shuts the connection down
    LocalSocketServerCloseContext closeCtx(env, eventManager);
    closeCtx.SetClientId(clientId);
    EXPECT_TRUE(LocalSocketExec::ExecLocalSocketConnectionClose(&closeCtx));
    EXPECT_EQ(mgr->GetClientCounts(), 0U);

    // repeated close on the same client resolves success (idempotent at the API level):
    // the first close already performed the teardown, the second one has nothing to do
    LocalSocketServerCloseContext closeCtx2(env, eventManager);
    closeCtx2.SetClientId(clientId);
    EXPECT_TRUE(LocalSocketExec::ExecLocalSocketConnectionClose(&closeCtx2));

    delete connData;
    eventManager->SetData(nullptr);
    delete mgr;
    close(sv[1]);
}

// create one churn connection; returns the client id, or -1 when the socketpair failed;
// sv[0] is closed here if AddAccept rejected it, the caller closes sv[1] either way
static int AddChurnConnection(LocalSocketServerManager &mgr, int sv[2])
{
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        return -1;
    }
    int clientId = mgr.AddAccept(sv[0]);
    if (clientId <= 0) {
        close(sv[0]);
    }
    return clientId;
}

// every closer goes through its own EventManager (as in production, where the worker
// thread, the epoll thread and the GC finalizer reach the manager from different paths):
// only TakeAndDetachAccept serializes them and hands the fd to exactly one winner, while
// every closer resolves success (close is idempotent at the API level)
static void ConcurrentCloseClient(napi_env env, LocalSocketServerManager *mgr, int clientId,
    std::atomic<int> *successCount, std::atomic<int> *failCount)
{
    auto eventManager = std::make_shared<EventManager>();
    auto connData = new LocalSocketExec::LocalSocketConnectionData(clientId, mgr);
    eventManager->SetData(connData);
    LocalSocketServerCloseContext closeCtx(env, eventManager);
    closeCtx.SetClientId(clientId);
    if (LocalSocketExec::ExecLocalSocketConnectionClose(&closeCtx)) {
        successCount->fetch_add(1);
    } else {
        failCount->fetch_add(1);
    }
    delete connData;
}

// every CHURN_REMOVE_INTERVAL-th churn connection is closed through RemoveAccept
static constexpr int CHURN_REMOVE_INTERVAL = 2;

// churn mixing RemoveAccept and TakeAndDetachAccept while accept-fd snapshots run
static void ChurnWithTakeAndRemove(LocalSocketServerManager *mgr, int rounds, std::atomic<bool> *stopped)
{
    for (int i = 0; i < rounds; ++i) {
        int sv[2] = {-1, -1};
        int clientId = AddChurnConnection(*mgr, sv);
        if (sv[0] < 0) {
            break;
        }
        if (clientId > 0 && i % CHURN_REMOVE_INTERVAL == 0) {
            mgr->RemoveAccept(clientId);
        } else if (clientId > 0) {
            int fd = mgr->TakeAndDetachAccept(clientId);
            if (fd >= 0) {
                close(fd);
            }
        }
        close(sv[1]);
    }
    stopped->store(true);
}

// churn thread keeps adding and removing accepted fds while SetExtraOptions runs, so the
// fds it operates on are constantly being closed by another thread
static void ChurnWithRemoveOnly(LocalSocketServerManager *mgr, int rounds, std::atomic<bool> *stopped)
{
    for (int i = 0; i < rounds; ++i) {
        int sv[2] = {-1, -1};
        int clientId = AddChurnConnection(*mgr, sv);
        if (sv[0] < 0) {
            break;
        }
        if (clientId > 0) {
            mgr->RemoveAccept(clientId);
        }
        close(sv[1]);
    }
    stopped->store(true);
}

// churn racing the server finalize path
static void ChurnRemoveEvenOnly(LocalSocketServerManager *mgr, int rounds, std::atomic<bool> *stopped)
{
    for (int i = 0; i < rounds && !stopped->load(); ++i) {
        int sv[2] = {-1, -1};
        int clientId = AddChurnConnection(*mgr, sv);
        if (sv[0] < 0) {
            break;
        }
        if (clientId > 0 && i % CHURN_REMOVE_INTERVAL == 0) {
            mgr->RemoveAccept(clientId);
        }
        close(sv[1]);
    }
}

static void SetExtraOptionsRepeatedly(napi_env env, const std::shared_ptr<EventManager> &eventManager,
    uint32_t bufSize, int rounds, std::atomic<bool> *stopped, std::atomic<int> *setOkCount)
{
    for (int i = 0; i < rounds && !stopped->load(); ++i) {
        LocalSocketServerSetExtraOptionsContext setCtx(env, eventManager);
        auto &options = setCtx.GetOptionsRef();
        options.SetRecvBufSizeFlag(true);
        options.SetReceiveBufferSize(bufSize);
        if (LocalSocketExec::ExecLocalSocketServerSetExtraOptions(&setCtx)) {
            setOkCount->fetch_add(1);
        }
    }
}

static void ApplyFinalExtraOptions(napi_env env, const std::shared_ptr<EventManager> &eventManager, uint32_t bufSize)
{
    LocalSocketServerSetExtraOptionsContext finalCtx(env, eventManager);
    auto &finalOptions = finalCtx.GetOptionsRef();
    finalOptions.SetRecvBufSizeFlag(true);
    finalOptions.SetReceiveBufferSize(bufSize);
    EXPECT_TRUE(LocalSocketExec::ExecLocalSocketServerSetExtraOptions(&finalCtx));
}

static void FinalizeAcceptRepeatedly(LocalSocketServerManager *mgr, int rounds, std::atomic<bool> *stopped)
{
    // pause between RemoveAllAccept sweeps so the churn thread gets execution slices
    constexpr int finalizeIntervalUs = 50;
    for (int i = 0; i < rounds; ++i) {
        mgr->RemoveAllAccept();
        std::this_thread::sleep_for(std::chrono::microseconds(finalizeIntervalUs));
    }
    stopped->store(true);
}

HWTEST_F(SocketTest, LocalSocketConnectionConcurrentCloseTest001, TestSize.Level1)
{
    napi_env env = nullptr;
    constexpr int threadCount = 8;
    constexpr int rounds = 100;
    for (int round = 0; round < rounds; ++round) {
        int sv[2] = {-1, -1};
        ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
        auto mgr = new LocalSocketServerManager();
        int clientId = mgr->AddAccept(sv[0]);
        ASSERT_GT(clientId, 0);

        std::atomic<int> successCount(0);
        std::atomic<int> failCount(0);
        std::vector<std::thread> threads;
        for (int i = 0; i < threadCount; ++i) {
            threads.emplace_back(ConcurrentCloseClient, env, mgr, clientId, &successCount, &failCount);
        }
        for (auto &worker : threads) {
            worker.join();
        }
        // close is idempotent at the API level: every concurrent closer resolves success,
        // while exactly one of them performed the actual teardown (verified by the single
        // release assertion below), no matter how the threads interleave
        EXPECT_EQ(successCount.load(), threadCount);
        EXPECT_EQ(failCount.load(), 0);
        EXPECT_EQ(mgr->GetClientCounts(), 0U);
        // the connection has been fully released exactly once
        EXPECT_EQ(send(sv[1], "z", 1, MSG_NOSIGNAL), -1);
        EXPECT_EQ(errno, EPIPE);
        delete mgr;
        close(sv[1]);
    }
}

// Test-local accept-fd snapshot helper: mirrors the sweep inside
// ExecLocalSocketServerSetExtraOptions (lock clientMutex_, dup each accepted fd under it), so the
// race-guard tests keep verifying that a snapshot taken under the lock never observes a stale or
// reused fd number. Each returned dupFd pins the file description and must be closed by the caller.
static std::vector<std::pair<int, int>> SnapshotAcceptFds(LocalSocketServerManager *mgr)
{
    std::lock_guard<std::mutex> lock(mgr->clientMutex_);
    std::vector<std::pair<int, int>> fds;
    fds.reserve(mgr->acceptFds_.size());
    for (const auto &[id, fd] : mgr->acceptFds_) {
        int dupFd = fd >= 0 ? dup(fd) : -1;
        if (dupFd < 0) {
            continue; // skip, e.g. on fd exhaustion: the caller just sees a smaller snapshot
        }
        fds.emplace_back(id, dupFd);
    }
    return fds;
}

HWTEST_F(SocketTest, LocalSocketServerManagerAcceptFdsSnapshotRaceTest001, TestSize.Level1)
{
    LocalSocketServerManager mgr;
    // connections are removed (RemoveAccept / TakeAndDetachAccept) while SnapshotAcceptFds runs: every
    // returned fd must be a live socket dup'ed under the lock, never a stale/reused fd number
    std::atomic<bool> stopped(false);
    std::thread churn(ChurnWithTakeAndRemove, &mgr, 500, &stopped);
    int checkedFds = 0;
    while (!stopped.load()) {
        auto fds = SnapshotAcceptFds(&mgr);
        for (const auto &item : fds) {
            int type = 0;
            socklen_t len = sizeof(type);
            EXPECT_EQ(getsockopt(item.second, SOL_SOCKET, SO_TYPE, &type, &len), 0);
            EXPECT_EQ(type, SOCK_STREAM);
            close(item.second);
            ++checkedFds;
        }
    }
    churn.join();
    EXPECT_GT(checkedFds, 0);
    mgr.RemoveAllAccept();
}

HWTEST_F(SocketTest, LocalSocketServerSetExtraOptionsChurnTest001, TestSize.Level1)
{
    napi_env env = nullptr;
    constexpr int churnRounds = 400;
    constexpr int setRounds = 400;
    constexpr uint32_t optionBufSize = 64 * 1024;
    auto eventManager = std::make_shared<EventManager>();
    auto mgr = new LocalSocketServerManager();
    eventManager->SetData(mgr);

    int steadySv[2] = {-1, -1};
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, steadySv), 0);
    int steadyClientId = mgr->AddAccept(steadySv[0]);
    ASSERT_GT(steadyClientId, 0);

    std::atomic<bool> stopped(false);
    std::atomic<int> setOkCount(0);
    std::thread churn(ChurnWithRemoveOnly, mgr, churnRounds, &stopped);
    std::thread setter(SetExtraOptionsRepeatedly, env, eventManager, optionBufSize, setRounds, &stopped, &setOkCount);
    churn.join();
    setter.join();
    EXPECT_GT(setOkCount.load(), 0);

    // after the storm a final set must succeed, and the steady connection, which was never
    // removed, must carry the configured receive buffer (kernel doubles the requested value)
    ApplyFinalExtraOptions(env, eventManager, optionBufSize);
    int rcvBuf = 0;
    socklen_t len = sizeof(rcvBuf);
    ASSERT_EQ(getsockopt(steadySv[0], SOL_SOCKET, SO_RCVBUF, &rcvBuf, &len), 0);
    EXPECT_GE(rcvBuf, static_cast<int>(2 * optionBufSize));

    mgr->RemoveAllAccept();
    eventManager->SetData(nullptr);
    delete mgr;
    close(steadySv[1]);
}

HWTEST_F(SocketTest, LocalSocketServerRemoveAllAcceptRaceTest001, TestSize.Level1)
{
    // RemoveAllAccept (server finalize path) racing AddAccept / RemoveAccept (connection churn):
    // the swap under the lock hands each fd to exactly one closer, so an fd number reused by a
    // new socketpair can never be closed twice
    LocalSocketServerManager mgr;
    std::atomic<bool> stopped(false);
    std::thread churn(ChurnRemoveEvenOnly, &mgr, 600, &stopped);
    std::thread finalizer(FinalizeAcceptRepeatedly, &mgr, 50, &stopped);
    churn.join();
    finalizer.join();
    // final sweep closes whatever the churn left behind
    mgr.RemoveAllAccept();
    EXPECT_EQ(mgr.GetClientCounts(), 0U);
}

// the close path must explicitly EPOLL_CTL_DEL before close: while a concurrent dup keeps
// the file description alive, close(original fd) alone does not drop the epitem. The probe
// uses EPOLL_CTL_MOD via the still-open dup, epoll keys registrations by file description,
// so MOD returning ENOENT proves the epitem was removed, returning 0 proves it survived
HWTEST_F(SocketTest, LocalSocketConnectionCloseUnregisterEpollTest001, TestSize.Level1)
{
    napi_env env = nullptr;
    int sv[2] = {-1, -1};
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
    auto mgr = new LocalSocketServerManager();
    ASSERT_GE(mgr->StartEpoll(), 0);
    auto eventManager = std::make_shared<EventManager>();
    int clientId = mgr->AddAccept(sv[0]);
    ASSERT_GT(clientId, 0);
    // replicate the AcceptHandler registration so the taken fd is epoll-registered
    ASSERT_EQ(mgr->RegisterEpollEvent(sv[0], EPOLLIN), 0);

    auto connData = new LocalSocketExec::LocalSocketConnectionData(clientId, mgr);
    eventManager->SetData(connData);
    LocalSocketServerCloseContext closeCtx(env, eventManager);
    closeCtx.SetClientId(clientId);

    // simulate a concurrent dup holder (SetExtraOptions / Send / RecvHandler style)
    int holder = dup(sv[0]);
    ASSERT_GE(holder, 0);
    EXPECT_TRUE(LocalSocketExec::ExecLocalSocketConnectionClose(&closeCtx));

    epoll_event ev = {};
    ev.events = EPOLLIN;
    ev.data.fd = holder;
    errno = 0;
    EXPECT_EQ(epoll_ctl(mgr->epollFd_, EPOLL_CTL_MOD, holder, &ev), -1);
    EXPECT_EQ(errno, ENOENT);

    close(holder);
    close(mgr->stopEventFd_);
    close(mgr->epollFd_);
    delete connData;
    eventManager->SetData(nullptr);
    delete mgr;
    close(sv[1]);
}

// mimic the AcceptHandler configure-on-accept behavior (lines with alreadySetExtraOptions_
// check under clientMutex_): register the client, then, under the same mutex, apply the
// published extraOptions_ when the flag is already set at accept time
static void AddClientWithAcceptPathOptions(LocalSocketServerManager *mgr, uint32_t bufSize)
{
    int sv[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        return;
    }
    if (mgr->AddAccept(sv[0]) <= 0) {
        close(sv[0]);
        close(sv[1]);
        return;
    }
    {
        std::lock_guard<std::mutex> lock(mgr->clientMutex_);
        if (mgr->alreadySetExtraOptions_ && mgr->extraOptions_.AlreadySetRecvBufSize()) {
            int size = static_cast<int>(bufSize);
            (void)setsockopt(sv[0], SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
        }
    }
    close(sv[1]); // the peer end is not needed; the accepted end stays live in the map
}

// connections accepted concurrently with a single setExtraOptions call must never fall
// into the gap between the dup sweep and the flag publish: a missed client keeps the
// default receive buffer forever (no later sweep exists to heal it), so after the churn
// every live client must carry the configured buffer (kernel doubles the requested value)
HWTEST_F(SocketTest, LocalSocketServerSetExtraOptionsRaceNoClientMissedTest001, TestSize.Level1)
{
    napi_env env = nullptr;
    constexpr int churnCount = 300;
    constexpr int rounds = 30;
    constexpr uint32_t optionBufSize = 64 * 1024;
    for (int round = 0; round < rounds; ++round) {
        auto eventManager = std::make_shared<EventManager>();
        auto mgr = new LocalSocketServerManager();
        eventManager->SetData(mgr);

        std::thread churn([&mgr, optionBufSize]() {
            for (int i = 0; i < churnCount; ++i) {
                AddClientWithAcceptPathOptions(mgr, optionBufSize);
            }
        });
        // exactly one set racing the churn: with the sweep and publish sharing one
        // critical section every client is either swept here or configured by the
        // mimic accept-path check above, covered by neither means the gap is back
        LocalSocketServerSetExtraOptionsContext setCtx(env, eventManager);
        setCtx.GetOptionsRef().SetRecvBufSizeFlag(true);
        setCtx.GetOptionsRef().SetReceiveBufferSize(optionBufSize);
        EXPECT_TRUE(LocalSocketExec::ExecLocalSocketServerSetExtraOptions(&setCtx));
        churn.join();

        auto fds = SnapshotAcceptFds(mgr);
        ASSERT_FALSE(fds.empty());
        for (const auto &item : fds) {
            int rcvBuf = 0;
            socklen_t len = sizeof(rcvBuf);
            ASSERT_EQ(getsockopt(item.second, SOL_SOCKET, SO_RCVBUF, &rcvBuf, &len), 0);
            EXPECT_GE(rcvBuf, static_cast<int>(2 * optionBufSize));
            close(item.second);
        }
        mgr->RemoveAllAccept();
        eventManager->SetData(nullptr);
        delete mgr;
    }
}

HWTEST_F(SocketTest, LocalSocketClientExecFdTest001, TestSize.Level1)
{
    napi_env env = nullptr;
    int sv[2] = {-1, -1};
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
    auto eventManager = std::make_shared<EventManager>();
    eventManager->SetSocketFd(sv[0]);
    auto socketManager = new LocalSocketManager();
    eventManager->SetData(socketManager);

    // get state with a live fd and manager data
    LocalSocketGetStateContext stateCtx(env, eventManager);
    EXPECT_TRUE(LocalSocketExec::ExecLocalSocketGetState(&stateCtx));

    // connect to an empty abstract path fails immediately (NonBlockConnect error path)
    LocalSocketConnectContext connCtx(env, eventManager);
    EXPECT_FALSE(LocalSocketExec::ExecLocalSocketConnect(&connCtx));

    // send success path writes through the dup'ed fd
    LocalSocketSendContext sendCtx(env, eventManager);
    sendCtx.GetOptionsRef().SetBuffer("hello");
    EXPECT_TRUE(LocalSocketExec::ExecLocalSocketSend(&sendCtx));
    char buf[16] = {0};
    EXPECT_EQ(read(sv[1], buf, sizeof(buf)), 5);
    EXPECT_STREQ(buf, "hello");

    // invalid fd and no manager data: state falls back to unbound and stays disconnected
    eventManager->SetSocketFd(-1);
    delete socketManager;
    eventManager->SetData(nullptr);
    LocalSocketGetStateContext stateCtx2(env, eventManager);
    EXPECT_TRUE(LocalSocketExec::ExecLocalSocketGetState(&stateCtx2));
    EXPECT_FALSE(stateCtx2.GetStateRef().IsBound());
    EXPECT_FALSE(stateCtx2.GetStateRef().IsConnected());

    // get local address: live fd succeeds, invalid fd fails with EBADF
    eventManager->SetSocketFd(sv[0]);
    eventManager->SetData(new LocalSocketManager());
    LocalSocketGetLocalAddressContext addrCtx(env, eventManager);
    EXPECT_TRUE(LocalSocketExec::ExecLocalSocketGetLocalAddress(&addrCtx));
    eventManager->SetSocketFd(-1);
    LocalSocketGetLocalAddressContext addrCtx2(env, eventManager);
    EXPECT_FALSE(LocalSocketExec::ExecLocalSocketGetLocalAddress(&addrCtx2));

    // set extra options: live fd succeeds, invalid fd fails
    eventManager->SetSocketFd(sv[0]);
    LocalSocketSetExtraOptionsContext setCtx(env, eventManager);
    auto &options = setCtx.GetOptionsRef();
    options.SetRecvBufSizeFlag(true);
    options.SetReceiveBufferSize(4096);
    options.SetSendBufSizeFlag(true);
    options.SetSendBufferSize(4096);
    EXPECT_TRUE(LocalSocketExec::ExecLocalSocketSetExtraOptions(&setCtx));
    eventManager->SetSocketFd(-1);
    LocalSocketSetExtraOptionsContext setCtx2(env, eventManager);
    EXPECT_FALSE(LocalSocketExec::ExecLocalSocketSetExtraOptions(&setCtx2));

    // get extra options: live fd succeeds, invalid fd fails
    eventManager->SetSocketFd(sv[0]);
    LocalSocketGetExtraOptionsContext getCtx(env, eventManager);
    EXPECT_TRUE(LocalSocketExec::ExecLocalSocketGetExtraOptions(&getCtx));
    eventManager->SetSocketFd(-1);
    LocalSocketGetExtraOptionsContext getCtx2(env, eventManager);
    EXPECT_FALSE(LocalSocketExec::ExecLocalSocketGetExtraOptions(&getCtx2));

    // close releases the fd and resets the manager state
    eventManager->SetSocketFd(sv[0]);
    LocalSocketCloseContext closeCtx(env, eventManager);
    EXPECT_TRUE(LocalSocketExec::ExecLocalSocketClose(&closeCtx));
    EXPECT_EQ(eventManager->GetSocketFd(), -1);
    EXPECT_FALSE(reinterpret_cast<LocalSocketManager *>(eventManager->GetData())->isConnected_);

    delete reinterpret_cast<LocalSocketManager *>(eventManager->GetData());
    eventManager->SetData(nullptr);
    close(sv[1]);
}

HWTEST_F(SocketTest, NetAddressNumericIpTest001, TestSize.Level1)
{
    // pure numeric IPv4 address is normalized to the dotted form through inet_ntop
    NetAddress v4;
    v4.SetFamilyBySaFamily(AF_INET);
    v4.SetIpAddress("2130706433");
    EXPECT_EQ(v4.GetAddress(), "127.0.0.1");

    // non numeric input leaves the stored address untouched
    NetAddress bad;
    bad.SetFamilyBySaFamily(AF_INET);
    bad.SetIpAddress("not_a_number");
    EXPECT_EQ(bad.GetAddress(), "");

    // scoped IPv6 address keeps only the address part before '%'
    NetAddress v6;
    v6.SetFamilyBySaFamily(AF_INET6);
    v6.SetIpAddress("::1%1");
    EXPECT_EQ(v6.GetAddress(), "::1");

    // IPv6 family without a scope part is not rewritten
    NetAddress v6b;
    v6b.SetFamilyBySaFamily(AF_INET6);
    v6b.SetIpAddress("not_an_ipv6");
    EXPECT_EQ(v6b.GetAddress(), "");
}

// socks5 proxy test start
HWTEST_F(SocketTest, Socks5SocketTest001, TestSize.Level1)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    ConnectContext context(env, eventManager);
    bool ret = SocketExec::ExecConnect(&context);
    EXPECT_EQ(ret, false);

    context.proxyOptions = make_shared<ProxyOptions>();
    context.proxyOptions->type_ = ProxyType::SOCKS5;
    ret = SocketExec::ExecConnect(&context);
    EXPECT_EQ(ret, false);
}

HWTEST_F(SocketTest, Socks5SocketTest002, TestSize.Level1)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    UdpSendContext context(env, eventManager);
    context.parseOK_ = false;
    EXPECT_FALSE(SocketExec::ExecUdpSend(&context));

    context.parseOK_ = true;
    EXPECT_FALSE(SocketExec::ExecUdpSend(&context));

    int data = 1;
    eventManager->data_ = &data;
    shared_ptr<Socks5Instance> socks5Udp = make_shared<Socks5UdpInstance>();
    socks5Udp->options_ = make_shared<Socks5Option>();
    socks5Udp->SetSocks5Instance(socks5Udp);
    eventManager->proxyData_ = socks5Udp;
    context.proxyOptions = make_shared<ProxyOptions>();
    context.proxyOptions->type_ = ProxyType::NONE;
    EXPECT_FALSE(SocketExec::ExecUdpSend(&context));

    context.proxyOptions->type_ = ProxyType::SOCKS5;
    EXPECT_FALSE(SocketExec::ExecUdpSend(&context));
    sleep(2);
}

HWTEST_F(SocketTest, SetSocks5OptionTest001, TestSize.Level1)
{
    int32_t socketId = 1;
    auto socks5Inst = make_shared<Socks5TcpInstance>(socketId);
    socks5Inst->SetSocks5Instance(socks5Inst);
    shared_ptr<Socks5Option> opt = make_shared<Socks5Option>();
    socks5Inst->SetSocks5Option(opt);
    EXPECT_FALSE(socks5Inst->options_ == nullptr);
}

HWTEST_F(SocketTest, DoConnectTest001, TestSize.Level1)
{
    int32_t socketId = 1;
    auto socks5Inst = make_shared<Socks5TcpInstance>(socketId);
    socks5Inst->options_ = make_shared<Socks5Option>();
    socks5Inst->SetSocks5Instance(socks5Inst);
    auto ret = socks5Inst->DoConnect(Socks5Command::TCP_CONNECTION);
    EXPECT_FALSE(ret);
    EXPECT_FALSE(socks5Inst->IsConnected());
}

HWTEST_F(SocketTest, RequestMethodTest001, TestSize.Level1)
{
    int32_t socketId = 1;
    vector<Socks5MethodType> methods = {Socks5MethodType::NO_AUTH, Socks5MethodType::PASSWORD};
    auto socks5Inst = make_shared<Socks5TcpInstance>(socketId);
    socks5Inst->options_ = make_shared<Socks5Option>();
    socks5Inst->SetSocks5Instance(socks5Inst);
    auto ret = socks5Inst->RequestMethod(methods);
    EXPECT_FALSE(ret);
}

HWTEST_F(SocketTest, CreateSocks5MethodByTypeTest001, TestSize.Level1)
{
    int32_t socketId = 1;
    auto socks5Inst = make_shared<Socks5TcpInstance>(socketId);
    socks5Inst->SetSocks5Instance(socks5Inst);
    auto ret = socks5Inst->CreateSocks5MethodByType(Socks5MethodType::NO_AUTH);
    EXPECT_FALSE(ret == nullptr);

    ret = socks5Inst->CreateSocks5MethodByType(Socks5MethodType::PASSWORD);
    EXPECT_FALSE(ret == nullptr);

    ret = socks5Inst->CreateSocks5MethodByType(Socks5MethodType::GSSAPI);
    EXPECT_TRUE(ret == nullptr);

    ret = socks5Inst->CreateSocks5MethodByType(Socks5MethodType::NO_METHODS);
    EXPECT_TRUE(ret == nullptr);
}

HWTEST_F(SocketTest, ConnectTest001, TestSize.Level1)
{
    int32_t socketId = 1;
    auto socks5TcpInst = make_shared<Socks5TcpInstance>(socketId);
    socks5TcpInst->SetSocks5Instance(socks5TcpInst);
    socks5TcpInst->options_ = make_shared<Socks5Option>();
    socks5TcpInst->state_ = Socks5AuthState::SUCCESS;
    EXPECT_TRUE(socks5TcpInst->Connect());
    socks5TcpInst->state_ = Socks5AuthState::INIT;
    EXPECT_FALSE(socks5TcpInst->Connect());
}

HWTEST_F(SocketTest, ConnectTest002, TestSize.Level1)
{
    auto socks5UdpInst = make_shared<Socks5UdpInstance>();
    socks5UdpInst->SetSocks5Instance(socks5UdpInst);
    socks5UdpInst->options_ = make_shared<Socks5Option>();
    socks5UdpInst->state_ = Socks5AuthState::SUCCESS;
    EXPECT_TRUE(socks5UdpInst->Connect());
    socks5UdpInst->state_ = Socks5AuthState::INIT;
    EXPECT_FALSE(socks5UdpInst->Connect());
}

HWTEST_F(SocketTest, ConnectProxyTest001, TestSize.Level1)
{
    auto socks5UdpInst = make_shared<Socks5UdpInstance>();
    socks5UdpInst->SetSocks5Instance(socks5UdpInst);
    socks5UdpInst->options_ = make_shared<Socks5Option>();
    EXPECT_FALSE(socks5UdpInst->ConnectProxy());
}

HWTEST_F(SocketTest, RemoveHeaderTest001, TestSize.Level1)
{
    auto socks5UdpInst = make_shared<Socks5UdpInstance>();
    socks5UdpInst->SetSocks5Instance(socks5UdpInst);
    void *data = nullptr;
    size_t len = 2;
    int af = AF_INET;
    EXPECT_FALSE(socks5UdpInst->RemoveHeader(data, len, af));
}

HWTEST_F(SocketTest, AddHeaderTest001, TestSize.Level1)
{
    auto socks5UdpInst = make_shared<Socks5UdpInstance>();
    socks5UdpInst->SetSocks5Instance(socks5UdpInst);
    NetAddress dest;
    dest.SetFamilyByJsValue(static_cast<uint32_t>(NetAddress::Family::IPv4));
    socks5UdpInst->dest_ = dest;
    socks5UdpInst->AddHeader();
    EXPECT_EQ(socks5UdpInst->dest_.GetFamily(), NetAddress::Family::IPv4);
}

HWTEST_F(SocketTest, AddHeaderTest002, TestSize.Level1)
{
    auto socks5UdpInst = make_shared<Socks5UdpInstance>();
    socks5UdpInst->SetSocks5Instance(socks5UdpInst);
    NetAddress dest;
    dest.SetFamilyByJsValue(static_cast<uint32_t>(NetAddress::Family::IPv6));
    socks5UdpInst->dest_ = dest;
    socks5UdpInst->AddHeader();
    EXPECT_EQ(socks5UdpInst->dest_.GetFamily(), NetAddress::Family::IPv6);
}

HWTEST_F(SocketTest, AddHeaderTest003, TestSize.Level1)
{
    auto socks5UdpInst = make_shared<Socks5UdpInstance>();
    socks5UdpInst->SetSocks5Instance(socks5UdpInst);
    NetAddress dest;
    dest.SetFamilyByJsValue(static_cast<uint32_t>(NetAddress::Family::DOMAIN_NAME));
    socks5UdpInst->dest_ = dest;
    socks5UdpInst->AddHeader();
    EXPECT_EQ(socks5UdpInst->dest_.GetFamily(), NetAddress::Family::DOMAIN_NAME);
}

HWTEST_F(SocketTest, NoAuthMethodTest001, TestSize.Level1)
{
    int32_t socketId = 1;
    auto socks5Inst = make_shared<Socks5TcpInstance>(socketId);
    socks5Inst->SetSocks5Instance(socks5Inst);
    auto noAuthMethod = socks5Inst->CreateSocks5MethodByType(Socks5MethodType::NO_AUTH);
    noAuthMethod->socks5Inst_ = socks5Inst;
    Socks5ProxyAddress proxyAddr;
    EXPECT_TRUE(noAuthMethod->RequestAuth(socketId, "", "", proxyAddr));

    NetAddress dest;
    EXPECT_FALSE(noAuthMethod->RequestProxy(socketId, Socks5Command::TCP_CONNECTION, dest, proxyAddr).first);

    dest.family_ = NetAddress::Family::IPv4;
    EXPECT_FALSE(noAuthMethod->RequestProxy(socketId, Socks5Command::TCP_CONNECTION, dest, proxyAddr).first);

    dest.family_ = NetAddress::Family::IPv6;
    EXPECT_FALSE(noAuthMethod->RequestProxy(socketId, Socks5Command::TCP_CONNECTION, dest, proxyAddr).first);

    dest.family_ = NetAddress::Family::DOMAIN_NAME;
    EXPECT_FALSE(noAuthMethod->RequestProxy(socketId, Socks5Command::TCP_CONNECTION, dest, proxyAddr).first);
}

HWTEST_F(SocketTest, passWdMethodTest001, TestSize.Level1)
{
    int32_t socketId = 1;
    auto socks5Inst = make_shared<Socks5TcpInstance>(socketId);
    socks5Inst->SetSocks5Instance(socks5Inst);
    auto passWdMethod = socks5Inst->CreateSocks5MethodByType(Socks5MethodType::PASSWORD);
    passWdMethod->socks5Inst_ = socks5Inst;
    Socks5ProxyAddress proxyAddr;
    EXPECT_FALSE(passWdMethod->RequestAuth(socketId, "", "pass", proxyAddr));
    EXPECT_FALSE(passWdMethod->RequestAuth(socketId, "user", "", proxyAddr));
    EXPECT_FALSE(passWdMethod->RequestAuth(socketId, "user", "pass", proxyAddr));
}

HWTEST_F(SocketTest, Socks5PkgTest001, TestSize.Level1)
{
    Socks5MethodRequest request;
    Socks5MethodResponse response;

    request.version_ = 1;
    string serialized = request.Serialize();
    EXPECT_NE(serialized, "");

    EXPECT_FALSE(response.Deserialize((uint8_t*) serialized.c_str(), 1));
    EXPECT_TRUE(response.Deserialize((uint8_t*) serialized.c_str(), serialized.size()));
}

HWTEST_F(SocketTest, Socks5PkgTest002, TestSize.Level1)
{
    Socks5AuthRequest request;
    Socks5AuthResponse response;
    EXPECT_EQ(request.Serialize(), "");
    
    request.version_ = 1;
    request.username_ = "user";
    request.password_ = "pass";
    string serialized = request.Serialize();
    EXPECT_NE(serialized, "");

    EXPECT_FALSE(response.Deserialize((uint8_t*) serialized.c_str(), 1));
    EXPECT_TRUE(response.Deserialize((uint8_t*) serialized.c_str(), serialized.size()));
}

HWTEST_F(SocketTest, Socks5PkgTest003, TestSize.Level1)
{
    Socks5ProxyRequest request;
    Socks5ProxyResponse response;
    EXPECT_EQ(request.Serialize(), "");

    request.version_ = 1;
    request.cmd_ = Socks5Command::TCP_CONNECTION;
    request.reserved_ = 1;
    request.destPort_ = 1;
    request.destAddr_ = "192.168.1.10";
    request.addrType_ = Socks5AddrType::IPV4;
    string serialized = request.Serialize();
    EXPECT_NE(serialized, "");
    EXPECT_FALSE(response.Deserialize((uint8_t*) serialized.c_str(), 1));
    EXPECT_TRUE(response.Deserialize((uint8_t*) serialized.c_str(), serialized.size()));

    request.destAddr_ = "www.xxx.com";
    request.addrType_ = Socks5AddrType::DOMAIN_NAME;
    string serialized2 = request.Serialize();
    EXPECT_NE(serialized2, "");
    EXPECT_TRUE(response.Deserialize((uint8_t*) serialized2.c_str(), serialized2.size()));

    request.destAddr_ = "fe80::100";
    request.addrType_ = Socks5AddrType::IPV6;
    string serialized3 = request.Serialize();
    EXPECT_NE(serialized3, "");
    EXPECT_TRUE(response.Deserialize((uint8_t*) serialized3.c_str(), serialized3.size()));
}

HWTEST_F(SocketTest, Socks5PkgTest004, TestSize.Level1)
{
    Socks5UdpHeader header;
    EXPECT_EQ(header.Serialize(), "");

    header.reserved_ = 0;
    header.frag_ = 0;
    header.dstPort_ = 1;

    header.destAddr_ = "192.168.1.10";
    header.addrType_ = Socks5AddrType::IPV4;
    string serialized = header.Serialize();
    EXPECT_NE(serialized, "");
    EXPECT_FALSE(header.Deserialize((uint8_t*) serialized.c_str(), 1));
    EXPECT_TRUE(header.Deserialize((uint8_t*) serialized.c_str(), serialized.size()));

    header.destAddr_ = "www.xxx.com";
    header.addrType_ = Socks5AddrType::DOMAIN_NAME;
    string serialized2 = header.Serialize();
    EXPECT_NE(serialized2, "");
    EXPECT_TRUE(header.Deserialize((uint8_t*) serialized2.c_str(), serialized2.size()));

    header.destAddr_ = "fe80::100";
    header.addrType_ = Socks5AddrType::IPV6;
    string serialized3 = header.Serialize();
    EXPECT_NE(serialized3, "");
    EXPECT_TRUE(header.Deserialize((uint8_t*) serialized3.c_str(), serialized3.size()));
}

HWTEST_F(SocketTest, ConnectMonitorCalcNearestTimeoutMsBranches, TestSize.Level2)
{
    auto &monitor = ConnectMonitor::GetInstance();
    ResetConnectMonitorState(monitor);

    EXPECT_EQ(monitor.CalcNearestTimeoutMs(), -1);

    monitor.deadlines_.emplace(std::chrono::steady_clock::now() - std::chrono::milliseconds(1), 1001);
    EXPECT_EQ(monitor.CalcNearestTimeoutMs(), 0);
    monitor.deadlines_.clear();

    auto maxTimeout = static_cast<int64_t>(std::numeric_limits<int>::max()) + 1000;
    monitor.deadlines_.emplace(std::chrono::steady_clock::now() + std::chrono::milliseconds(maxTimeout), 1002);
    EXPECT_EQ(monitor.CalcNearestTimeoutMs(), std::numeric_limits<int>::max());
    monitor.deadlines_.clear();

    monitor.deadlines_.emplace(std::chrono::steady_clock::now() + std::chrono::milliseconds(50), 1003);
    int timeoutMs = monitor.CalcNearestTimeoutMs();
    EXPECT_GE(timeoutMs, 0);
    EXPECT_LE(timeoutMs, 1000);

    ResetConnectMonitorState(monitor);
}

HWTEST_F(SocketTest, ConnectMonitorRegisterAndUnregisterSuccess, TestSize.Level2)
{
    auto &monitor = ConnectMonitor::GetInstance();
    ResetConnectMonitorState(monitor);

    int sockfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    ASSERT_GE(sockfd, 0);
    auto data = CreateConnectWatchData(500);
    ASSERT_NE(data, nullptr);

    EXPECT_TRUE(monitor.Register(sockfd, data));
    monitor.Unregister(sockfd);
    close(sockfd);

    ResetConnectMonitorState(monitor);
}

HWTEST_F(SocketTest, ConnectMonitorRegisterReuseDeadlineIter, TestSize.Level2)
{
    auto &monitor = ConnectMonitor::GetInstance();
    ResetConnectMonitorState(monitor);

    int sockfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    ASSERT_GE(sockfd, 0);
    auto oldDeadline = monitor.deadlines_.emplace(std::chrono::steady_clock::now() + std::chrono::seconds(2), sockfd);
    monitor.deadlineIters_[sockfd] = oldDeadline;

    auto data = CreateConnectWatchData(500);
    ASSERT_NE(data, nullptr);
    EXPECT_TRUE(monitor.Register(sockfd, data));
    monitor.Unregister(sockfd);
    close(sockfd);

    ResetConnectMonitorState(monitor);
}

HWTEST_F(SocketTest, ConnectMonitorCheckTimeoutsBranches, TestSize.Level2)
{
    auto &monitor = ConnectMonitor::GetInstance();
    ResetConnectMonitorState(monitor);

    int activeFd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    ASSERT_GE(activeFd, 0);
    int missingFd = activeFd + 10000;
    auto now = std::chrono::steady_clock::now() - std::chrono::milliseconds(1);

    auto data = CreateConnectWatchData(100);
    ASSERT_NE(data, nullptr);
    monitor.pendings_[activeFd] = data;
    monitor.deadlineIters_[activeFd] = monitor.deadlines_.emplace(now, activeFd);
    monitor.deadlineIters_[missingFd] = monitor.deadlines_.emplace(now, missingFd);

    monitor.CheckTimeouts();
    EXPECT_EQ(monitor.pendings_.find(activeFd), monitor.pendings_.end());
    EXPECT_TRUE(monitor.deadlineIters_.empty());
    EXPECT_TRUE(monitor.deadlines_.empty());

    close(activeFd);
    ResetConnectMonitorState(monitor);
}

HWTEST_F(SocketTest, ConnectMonitorHandleReadySuccessAndFailure, TestSize.Level2)
{
    auto &monitor = ConnectMonitor::GetInstance();
    ResetConnectMonitorState(monitor);

    int validFd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    ASSERT_GE(validFd, 0);
    auto validData = CreateConnectWatchData(1000);
    ASSERT_NE(validData, nullptr);
    monitor.pendings_[validFd] = validData;
    monitor.deadlineIters_[validFd] = monitor.deadlines_.emplace(validData->deadline, validFd);
    monitor.HandleReady(validFd, EPOLLOUT);
    EXPECT_EQ(monitor.pendings_.find(validFd), monitor.pendings_.end());

    int invalidFd = -1;
    auto invalidData = CreateConnectWatchData(1000);
    ASSERT_NE(invalidData, nullptr);
    monitor.pendings_[invalidFd] = invalidData;
    monitor.deadlineIters_[invalidFd] = monitor.deadlines_.emplace(invalidData->deadline, invalidFd);
    monitor.HandleReady(invalidFd, EPOLLERR);
    EXPECT_EQ(monitor.pendings_.find(invalidFd), monitor.pendings_.end());

    close(validFd);
    ResetConnectMonitorState(monitor);
}

HWTEST_F(SocketTest, ConnectMonitorCompleteConnectNotFound, TestSize.Level2)
{
    auto &monitor = ConnectMonitor::GetInstance();
    ResetConnectMonitorState(monitor);

    int fd = 34567;
    monitor.deadlineIters_[fd] = monitor.deadlines_.emplace(std::chrono::steady_clock::now(), fd);
    monitor.CompleteConnect(fd, 0);
    EXPECT_EQ(monitor.deadlineIters_.find(fd), monitor.deadlineIters_.end());
    EXPECT_TRUE(monitor.pendings_.empty());

    ResetConnectMonitorState(monitor);
}

HWTEST_F(SocketTest, ConnectMonitorEnsureThreadJoinableBranch, TestSize.Level2)
{
    auto &monitor = ConnectMonitor::GetInstance();
    ResetConnectMonitorState(monitor);

    int fd1 = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    ASSERT_GE(fd1, 0);
    auto data1 = CreateConnectWatchData(20);
    ASSERT_NE(data1, nullptr);
    ASSERT_TRUE(monitor.Register(fd1, data1));
    WaitMonitorStopped(monitor, 2000);
    ASSERT_FALSE(monitor.running_.load());
    ASSERT_TRUE(monitor.thread_.joinable());

    int fd2 = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    ASSERT_GE(fd2, 0);
    auto data2 = CreateConnectWatchData(300);
    ASSERT_NE(data2, nullptr);
    EXPECT_TRUE(monitor.Register(fd2, data2));
    monitor.Unregister(fd2);

    close(fd1);
    close(fd2);
    ResetConnectMonitorState(monitor);
}

HWTEST_F(SocketTest, ConnectMonitorEnsureThreadRunningConcurrentRestart, TestSize.Level2)
{
    auto &monitor = ConnectMonitor::GetInstance();
    ResetConnectMonitorState(monitor);

    std::atomic<bool> oldThreadRunning(false);
    std::atomic<bool> stopOldThread(false);
    monitor.thread_ = std::thread([&oldThreadRunning, &stopOldThread]() {
        oldThreadRunning.store(true);
        while (!stopOldThread.load()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    });
    for (int32_t waited = 0; waited < 1000 && !oldThreadRunning.load(); waited += SLEEP_TIME_TEN) {
        std::this_thread::sleep_for(std::chrono::milliseconds(SLEEP_TIME_TEN));
    }
    ASSERT_TRUE(oldThreadRunning.load());
    monitor.running_.store(false);
    auto pendingData = CreateConnectWatchData(5000);
    ASSERT_NE(pendingData, nullptr);
    std::unique_lock<std::mutex> lifecycleLock(monitor.lifecycleMutex_);
    {
        std::lock_guard<std::mutex> lock(monitor.mutex_);
        monitor.pendings_[54321] = pendingData;
        monitor.deadlineIters_[54321] = monitor.deadlines_.emplace(pendingData->deadline, 54321);
    }

    std::atomic<int32_t> callerReady(0);
    std::thread callerA([&monitor, &callerReady]() {
        callerReady.fetch_add(1);
        monitor.EnsureThreadRunning();
    });
    std::thread callerB([&monitor, &callerReady]() {
        callerReady.fetch_add(1);
        monitor.EnsureThreadRunning();
    });
    for (int32_t waited = 0; waited < 1000 && callerReady.load() < 2; waited += SLEEP_TIME_TEN) {
        std::this_thread::sleep_for(std::chrono::milliseconds(SLEEP_TIME_TEN));
    }
    stopOldThread.store(true);
    lifecycleLock.unlock();
    callerA.join();
    callerB.join();
    EXPECT_EQ(callerReady.load(), 2);
    EXPECT_TRUE(monitor.running_.load());
    EXPECT_TRUE(monitor.thread_.joinable());

    ResetConnectMonitorState(monitor);
}

HWTEST_F(SocketTest, ConnectMonitorMonitorLoopEpollErrorBranch, TestSize.Level2)
{
    auto &monitor = ConnectMonitor::GetInstance();
    ResetConnectMonitorState(monitor);

    int oldEpollFd = monitor.epollFd_;
    monitor.epollFd_ = -1;
    monitor.running_.store(true);
    monitor.MonitorLoop();
    EXPECT_FALSE(monitor.running_.load());
    monitor.epollFd_ = oldEpollFd;

    ResetConnectMonitorState(monitor);
}

static int CreateTcpServerSocket()
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    EXPECT_GE(fd, 0);
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    return fd;
}

static int ConnectToServer(const char *ip, uint16_t port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    EXPECT_GE(fd, 0);
    sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = inet_addr(ip);
    int ret = connect(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr));
    EXPECT_EQ(ret, 0);
    return fd;
}

static uint16_t GetBoundPort(int fd)
{
    sockaddr_in addr = {};
    socklen_t len = sizeof(addr);
    EXPECT_EQ(getsockname(fd, reinterpret_cast<sockaddr *>(&addr), &len), 0);
    return ntohs(addr.sin_port);
}

static void InitTcpServerListenContext(TcpServerListenContext &context, const char *ip, uint16_t port)
{
    context.address_.SetAddress(ip);
    context.address_.SetPort(port);
    context.address_.SetFamilyBySaFamily(AF_INET);
}

HWTEST_F(SocketTest, TcpServerDetachTest001, TestSize.Level2)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();

    int serverFd = CreateTcpServerSocket();
    ASSERT_GE(serverFd, 0);
    eventManager->SetSocketFd(serverFd);

    TcpServerListenContext listenContext(env, eventManager);
    InitTcpServerListenContext(listenContext, "127.0.0.1", 0);
    ASSERT_TRUE(SocketExec::ExecTcpServerListen(&listenContext));

    uint16_t port = GetBoundPort(serverFd);
    ASSERT_GT(port, 0);

    int clientFd = ConnectToServer("127.0.0.1", port);
    ASSERT_GE(clientFd, 0);
    std::this_thread::sleep_for(std::chrono::milliseconds(200));

    TcpServerCloseContext closeContext(env, eventManager);
    EXPECT_TRUE(SocketExec::ExecTcpServerClose(&closeContext));

    std::this_thread::sleep_for(std::chrono::milliseconds(200));

    close(clientFd);
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    SUCCEED();
}

HWTEST_F(SocketTest, TcpServerDetachTest002, TestSize.Level2)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();

    int serverFd = CreateTcpServerSocket();
    ASSERT_GE(serverFd, 0);
    eventManager->SetSocketFd(serverFd);

    TcpServerListenContext listenContext(env, eventManager);
    InitTcpServerListenContext(listenContext, "127.0.0.1", 0);
    ASSERT_TRUE(SocketExec::ExecTcpServerListen(&listenContext));

    uint16_t port = GetBoundPort(serverFd);
    ASSERT_GT(port, 0);

    constexpr int CLIENT_NUM = 5;
    std::vector<int> clientFds;
    for (int i = 0; i < CLIENT_NUM; ++i) {
        int fd = ConnectToServer("127.0.0.1", port);
        ASSERT_GE(fd, 0);
        clientFds.push_back(fd);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(300));

    TcpServerCloseContext closeContext(env, eventManager);
    EXPECT_TRUE(SocketExec::ExecTcpServerClose(&closeContext));

    std::this_thread::sleep_for(std::chrono::milliseconds(200));

    for (int fd : clientFds) {
        close(fd);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    SUCCEED();
}

HWTEST_F(SocketTest, TcpServerDetachTest003, TestSize.Level2)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();

    int serverFd = CreateTcpServerSocket();
    ASSERT_GE(serverFd, 0);
    eventManager->SetSocketFd(serverFd);

    TcpServerListenContext listenContext(env, eventManager);
    InitTcpServerListenContext(listenContext, "127.0.0.1", 0);
    ASSERT_TRUE(SocketExec::ExecTcpServerListen(&listenContext));

    uint16_t port = GetBoundPort(serverFd);
    ASSERT_GT(port, 0);

    int clientFd1 = ConnectToServer("127.0.0.1", port);
    ASSERT_GE(clientFd1, 0);
    std::this_thread::sleep_for(std::chrono::milliseconds(200));

    TcpServerCloseContext closeContext(env, eventManager);
    EXPECT_TRUE(SocketExec::ExecTcpServerClose(&closeContext));
    std::this_thread::sleep_for(std::chrono::milliseconds(200));

    int clientFd2 = socket(AF_INET, SOCK_STREAM, 0);
    EXPECT_GE(clientFd2, 0);
    sockaddr_in addr2 = {};
    addr2.sin_family = AF_INET;
    addr2.sin_port = htons(port);
    addr2.sin_addr.s_addr = inet_addr("127.0.0.1");
    int ret2 = connect(clientFd2, reinterpret_cast<sockaddr *>(&addr2), sizeof(addr2));
    EXPECT_LT(ret2, 0);
    if (clientFd2 >= 0) {
        close(clientFd2);
    }

    close(clientFd1);
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    SUCCEED();
}

HWTEST_F(SocketTest, TcpServerDetachTest004, TestSize.Level2)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();

    int serverFd = CreateTcpServerSocket();
    ASSERT_GE(serverFd, 0);
    eventManager->SetSocketFd(serverFd);

    TcpServerListenContext listenContext(env, eventManager);
    InitTcpServerListenContext(listenContext, "127.0.0.1", 0);
    ASSERT_TRUE(SocketExec::ExecTcpServerListen(&listenContext));

    uint16_t port = GetBoundPort(serverFd);
    ASSERT_GT(port, 0);

    int clientFd = ConnectToServer("127.0.0.1", port);
    ASSERT_GE(clientFd, 0);
    std::this_thread::sleep_for(std::chrono::milliseconds(200));

    EXPECT_EQ(shutdown(serverFd, SHUT_RDWR), 0);

    std::this_thread::sleep_for(std::chrono::milliseconds(200));

    const char *data = "hello";
    int sent = send(clientFd, data, strlen(data), 0);
    EXPECT_GT(sent, 0);

    close(clientFd);
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    SUCCEED();
}

HWTEST_F(SocketTest, TcpSocketFdZeroTest001, TestSize.Level1)
{
    /* Regression test for XTS testNetworkMgrSocketTCPSocketSetExtraOptions5200:
     * fd 0 is a valid socket fd and must not be treated as "not created/closed". */
    constexpr int FD_ZERO_RETRY_TIMES = 5;
    int savedStdin = dup(STDIN_FILENO);
    bool stdinWasOpen = savedStdin >= 0;
    if (stdinWasOpen) {
        ASSERT_EQ(close(STDIN_FILENO), 0);
    }

    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    EXPECT_EQ(eventManager->GetSocketFd(), -1);

    int sockFd = -1;
    for (int i = 0; i < FD_ZERO_RETRY_TIMES; ++i) {
        sockFd = ExecCommonUtils::MakeTcpSocket(AF_INET);
        if (sockFd == 0) {
            break;
        }
        if (sockFd > 0) {
            close(sockFd);
        }
        sockFd = -1;
    }
    ASSERT_EQ(sockFd, 0);

    eventManager->SetSocketFd(sockFd);
    EXPECT_EQ(eventManager->GetSocketFd(), 0);

    BindContext bindContext(env, eventManager);
    InitUdpBindContext(bindContext, 0);
    EXPECT_TRUE(SocketExec::ExecUdpBind(&bindContext)) << "bind with fd 0 should succeed";

    TcpSetExtraOptionsContext extraContext(env, eventManager);
    EXPECT_TRUE(SocketExec::ExecTcpSetExtraOptions(&extraContext)) << "fd 0 must not be treated as bad fd";

    close(sockFd);
    eventManager->SetSocketFd(-1);
    EXPECT_EQ(eventManager->GetSocketFd(), -1);
    EXPECT_FALSE(SocketExec::ExecTcpSetExtraOptions(&extraContext)) << "closed socket must be rejected";

    if (stdinWasOpen) {
        EXPECT_EQ(dup2(savedStdin, STDIN_FILENO), STDIN_FILENO);
        close(savedStdin);
    }
}

/* M1 regression: the stop eventfd must be drained after consumption, otherwise
 * a level-triggered epoll keeps reporting the stale stop event forever. */
HWTEST_F(SocketTest, LocalSocketServerManagerDrainStopEventTest001, TestSize.Level1)
{
    LocalSocketServerManager mgr;
    ASSERT_GE(mgr.StartEpoll(), 0);
    ASSERT_GE(mgr.stopEventFd_, 0);

    mgr.NotifyStopEvent();
    mgr.DrainStopEvent();

    /* counter is empty now: a non-blocking read must fail with EAGAIN */
    eventfd_t value = 0;
    EXPECT_EQ(read(mgr.stopEventFd_, &value, sizeof(value)), -1);
    EXPECT_EQ(errno, EAGAIN);

    close(mgr.stopEventFd_);
    mgr.stopEventFd_ = -1;
    close(mgr.epollFd_);
    mgr.epollFd_ = -1;
}

/* M1 regression: after draining the stop event, EpollWait must fall back to
 * its timeout instead of returning the stale stop event immediately. */
HWTEST_F(SocketTest, LocalSocketServerManagerEpollStopEventTest001, TestSize.Level1)
{
    LocalSocketServerManager mgr;
    ASSERT_GE(mgr.StartEpoll(), 0);
    ASSERT_EQ(mgr.RegisterEpollEvent(mgr.stopEventFd_, EPOLLIN), 0);

    mgr.NotifyStopEvent();
    int eventNum = mgr.EpollWait();
    ASSERT_GT(eventNum, 0);
    bool stopSeen = false;
    for (int i = 0; i < eventNum; ++i) {
        if (mgr.events_[i].data.fd == mgr.stopEventFd_) {
            stopSeen = true;
            mgr.DrainStopEvent();
        }
    }
    EXPECT_TRUE(stopSeen);

    auto start = std::chrono::steady_clock::now();
    EXPECT_EQ(mgr.EpollWait(), 0);
    auto elapsed = std::chrono::steady_clock::now() - start;
    EXPECT_GE(std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count(), 400);

    close(mgr.stopEventFd_);
    mgr.stopEventFd_ = -1;
    close(mgr.epollFd_);
    mgr.epollFd_ = -1;
}

HWTEST_F(SocketTest, Socks5UtilsRecvTest001, TestSize.Level1)
{
    int fds[2] = {0};
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);
    const char *data = "socks5 recv test data";
    ASSERT_EQ(write(fds[1], data, strlen(data)), static_cast<ssize_t>(strlen(data)));
    auto ret = Socks5Utils::Recv(fds[0], nullptr, 0);
    EXPECT_TRUE(ret.first);
    EXPECT_EQ(ret.second, std::string(data));
    close(fds[0]);
    close(fds[1]);
}

HWTEST_F(SocketTest, Socks5UtilsRecvTimeoutTest002, TestSize.Level1)
{
    int fds[2] = {0};
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);
    timeval timeout = {0, 100 * 1000}; // 100ms
    ASSERT_EQ(setsockopt(fds[0], SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)), 0);
    auto begin = std::chrono::steady_clock::now();
    auto ret = Socks5Utils::Recv(fds[0], nullptr, 0);
    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - begin).count();
    EXPECT_FALSE(ret.first);
    EXPECT_GE(elapsed, 90); // total timeout takes effect, recv does not block forever
    EXPECT_LT(elapsed, 2000);
    close(fds[0]);
    close(fds[1]);
}

HWTEST_F(SocketTest, Socks5UtilsRecvEofTest003, TestSize.Level1)
{
    int fds[2] = {0};
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);
    close(fds[1]); // peer closed
    auto ret = Socks5Utils::Recv(fds[0], nullptr, 0);
    EXPECT_FALSE(ret.first); // recvLen == 0, exit the loop explicitly
    close(fds[0]);
}

HWTEST_F(SocketTest, Socks5UtilsRecvInvalidFdTest004, TestSize.Level1)
{
    int fd = open("/dev/null", O_RDONLY);
    ASSERT_GE(fd, 0);
    auto ret = Socks5Utils::Recv(fd, nullptr, 0); // not a socket fd
    EXPECT_FALSE(ret.first);
    close(fd);
}

/* ==================== fdsan 双关修复：ExecClose 按属主销号 ==================== */

HWTEST_F(SocketTest, ExecCloseNormalPathTest012, TestSize.Level1)
{
    int fds[2] = {-1, -1};
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);
    auto eventManager = std::make_shared<EventManager>();
    eventManager->SetSocketFd(fds[0]);
    CloseContext context(nullptr, eventManager);
    EXPECT_TRUE(SocketExec::ExecClose(&context));
    /* 正常路径：属主销号成功后才 close，关闭后登记本必须为空 */
    EXPECT_EQ(fcntl(fds[0], F_GETFD), -1);
    EXPECT_EQ(eventManager->GetSocketFd(), -1);
    close(fds[1]);
}

HWTEST_F(SocketTest, ExecCloseStaleFdNoResetTest013, TestSize.Level1)
{
    int fds[2] = {-1, -1};
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);
    auto eventManager = std::make_shared<EventManager>();
    eventManager->SetSocketFd(fds[0]);
    /* 模拟：fd 已被其他路径关闭，但登记本还留着旧号（修复前的残留状态） */
    close(fds[0]);
    CloseContext context(nullptr, eventManager);
    EXPECT_FALSE(SocketExec::ExecClose(&context));
    /* 修复点：close 失败路径也必须完成销号，不能把作废的 fd 号留在登记本里被再次 close */
    EXPECT_EQ(eventManager->GetSocketFd(), -1);
    close(fds[1]);
}

/* listen 前失败场景使用的地址：TEST-NET-1，设备上不存在，bind 必然失败 */
static constexpr const char *LISTEN_FAIL_IP = "192.0.2.1";

static int CountOpenFds()
{
    DIR *dir = opendir("/proc/self/fd");
    if (dir == nullptr) {
        return -1;
    }
    int count = 0;
    struct dirent *entry = nullptr;
    while ((entry = readdir(dir)) != nullptr) {
        ++count;
    }
    closedir(dir);
    return count;
}

static bool IsFdClosed(int fd)
{
    errno = 0;
    int ret = fcntl(fd, F_GETFD);
    return ret < 0 && errno == EBADF;
}

/*
 * 造一个 listen 必然失败的 TCPServer 句柄：socket 建好、登记到 EventManager，
 * bind 到设备上不存在的地址，ExecTcpServerListen 返回 false，此时 SocketConfig 尚未创建。
 */
static int CreateFailingListenServer(napi_env env, const std::shared_ptr<EventManager> &eventManager)
{
    int serverFd = CreateTcpServerSocket();
    if (serverFd < 0) {
        return -1;
    }
    eventManager->SetSocketFd(serverFd);
    TcpServerListenContext listenContext(env, eventManager);
    InitTcpServerListenContext(listenContext, LISTEN_FAIL_IP, 0);
    if (SocketExec::ExecTcpServerListen(&listenContext)) {
        close(serverFd);
        return -2;
    }
    return serverFd;
}

/*
 * 原始问题角度：listen 失败后 fd 还挂在句柄上，应用调用 close 时必须把 fd 真正还回内核。
 * 修复前 close 直接返回 false，fd 一直泄漏到进程退出。
 */
HWTEST_F(SocketTest, TcpServerListenFailCloseTest001, TestSize.Level2)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    int serverFd = CreateFailingListenServer(env, eventManager);
    ASSERT_GE(serverFd, 0);

    /* listen 失败但还没 close，fd 仍有效，句柄上登记的仍是它 */
    EXPECT_EQ(eventManager->GetSocketFd(), serverFd);
    EXPECT_FALSE(IsFdClosed(serverFd));

    TcpServerCloseContext closeContext(env, eventManager);
    /* 兼容语义：listen 未成功的 close 依旧返回 false，不改变上层错误码 */
    EXPECT_FALSE(SocketExec::ExecTcpServerClose(&closeContext));

    /* 修复点：close 分支清掉登记并关闭 fd */
    EXPECT_EQ(eventManager->GetSocketFd(), -1);
    EXPECT_TRUE(IsFdClosed(serverFd));
}

/* 原始问题角度：反复 listen 失败再 close，进程打开的 fd 数量不应上涨 */
HWTEST_F(SocketTest, TcpServerListenFailCloseTest002, TestSize.Level2)
{
    napi_env env = nullptr;
    constexpr int ROUNDS = 100;

    auto warmUpManager = std::make_shared<EventManager>();
    int warmUpFd = CreateFailingListenServer(env, warmUpManager);
    ASSERT_GE(warmUpFd, 0);
    TcpServerCloseContext warmUpCloseContext(env, warmUpManager);
    EXPECT_FALSE(SocketExec::ExecTcpServerClose(&warmUpCloseContext));

    int fdCountBefore = CountOpenFds();
    ASSERT_GT(fdCountBefore, 0);

    for (int i = 0; i < ROUNDS; ++i) {
        auto manager = std::make_shared<EventManager>();
        int fd = CreateFailingListenServer(env, manager);
        ASSERT_GE(fd, 0);
        TcpServerCloseContext closeContext(env, manager);
        EXPECT_FALSE(SocketExec::ExecTcpServerClose(&closeContext));
    }

    int fdCountAfter = CountOpenFds();
    EXPECT_GT(fdCountAfter, 0);
    EXPECT_LE(fdCountAfter, fdCountBefore + 4);
}

/* 基础功能角度：listen 成功的路径不受影响，close 仍返回 true 并回收监听 fd */
HWTEST_F(SocketTest, TcpServerListenFailCloseTest003, TestSize.Level2)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    int serverFd = CreateTcpServerSocket();
    ASSERT_GE(serverFd, 0);
    eventManager->SetSocketFd(serverFd);

    TcpServerListenContext listenContext(env, eventManager);
    InitTcpServerListenContext(listenContext, "127.0.0.1", 0);
    ASSERT_TRUE(SocketExec::ExecTcpServerListen(&listenContext));
    EXPECT_GT(GetBoundPort(serverFd), 0);

    TcpServerCloseContext closeContext(env, eventManager);
    EXPECT_TRUE(SocketExec::ExecTcpServerClose(&closeContext));
    EXPECT_EQ(eventManager->GetSocketFd(), -1);
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
}

/*
 * 兼容性角度：getLocalAddress 在 listen 失败、尚未 close 时仍然可以取到本地地址，
 * 只有在应用调用 close 释放 fd 之后才失败并抛异常。
 */
HWTEST_F(SocketTest, TcpServerListenFailCloseTest004, TestSize.Level2)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    int serverFd = CreateFailingListenServer(env, eventManager);
    ASSERT_GE(serverFd, 0);

    TcpServerGetLocalAddressContext addressContext(env, eventManager);
    EXPECT_TRUE(SocketExec::ExecTcpServerGetLocalAddress(&addressContext));
    EXPECT_FALSE(addressContext.IsNeedThrowException());

    TcpServerCloseContext closeContext(env, eventManager);
    EXPECT_FALSE(SocketExec::ExecTcpServerClose(&closeContext));

    TcpServerGetLocalAddressContext closedAddressContext(env, eventManager);
    EXPECT_FALSE(SocketExec::ExecTcpServerGetLocalAddress(&closedAddressContext));
    EXPECT_TRUE(closedAddressContext.IsNeedThrowException());
}

/* 兼容性角度：close 已经释放过 fd 之后再 close 一次，返回 true 且不重复关闭 */
HWTEST_F(SocketTest, TcpServerListenFailCloseTest005, TestSize.Level2)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    int serverFd = CreateFailingListenServer(env, eventManager);
    ASSERT_GE(serverFd, 0);

    TcpServerCloseContext closeContext(env, eventManager);
    EXPECT_FALSE(SocketExec::ExecTcpServerClose(&closeContext));
    EXPECT_TRUE(IsFdClosed(serverFd));

    TcpServerCloseContext secondCloseContext(env, eventManager);
    EXPECT_TRUE(SocketExec::ExecTcpServerClose(&secondCloseContext));
    EXPECT_EQ(eventManager->GetSocketFd(), -1);
}

/* 基础功能角度：失败句柄 close 释放 fd 之后，同一个 EventManager 还能重新 listen 并收发连接 */
/*
 * 兼容性风险角度：fd 0 是合法 fd（守护进程 stdin 已关闭时 MakeTcpSocket 可能返回 0），
 * 销号判据必须是 fd >= 0，否则 stale 清理会跳过 fd 0，泄漏重新出现。
 * 这里直接在统一入口上验证 fd 0 的销号与关闭，以及负值不被关闭、重复关闭不会二次 close。
 */
HWTEST_F(SocketTest, TcpServerCloseFdZeroTest001, TestSize.Level2)
{
    auto eventManager = std::make_shared<EventManager>();

    int savedStdin = dup(STDIN_FILENO);
    ASSERT_GE(savedStdin, 0);
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_GE(sock, 0);
    ASSERT_GE(dup2(sock, STDIN_FILENO), 0);
    close(sock);

    eventManager->SetSocketFd(STDIN_FILENO);
    EXPECT_FALSE(IsFdClosed(STDIN_FILENO));
    EXPECT_TRUE(SocketExec::CloseSocketIfOwner(eventManager, STDIN_FILENO));
    EXPECT_TRUE(IsFdClosed(STDIN_FILENO));
    EXPECT_EQ(eventManager->GetSocketFd(), -1);

    /* 负值不关闭，直接返回 false */
    EXPECT_FALSE(SocketExec::CloseSocketIfOwner(eventManager, -1));
    /* 已销号后再关同一个号：CAS 失败，不得二次 close */
    EXPECT_FALSE(SocketExec::CloseSocketIfOwner(eventManager, STDIN_FILENO));

    ASSERT_GE(dup2(savedStdin, STDIN_FILENO), 0);
    close(savedStdin);
}

HWTEST_F(SocketTest, TcpServerListenFailCloseTest006, TestSize.Level2)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    int failedFd = CreateFailingListenServer(env, eventManager);
    ASSERT_GE(failedFd, 0);

    TcpServerCloseContext closeContext(env, eventManager);
    EXPECT_FALSE(SocketExec::ExecTcpServerClose(&closeContext));
    EXPECT_TRUE(IsFdClosed(failedFd));

    int serverFd = CreateTcpServerSocket();
    ASSERT_GE(serverFd, 0);
    eventManager->SetSocketFd(serverFd);

    TcpServerListenContext listenContext(env, eventManager);
    InitTcpServerListenContext(listenContext, "127.0.0.1", 0);
    ASSERT_TRUE(SocketExec::ExecTcpServerListen(&listenContext));
    uint16_t port = GetBoundPort(serverFd);
    ASSERT_GT(port, 0);

    int clientFd = ConnectToServer("127.0.0.1", port);
    ASSERT_GE(clientFd, 0);
    std::this_thread::sleep_for(std::chrono::milliseconds(200));

    TcpServerCloseContext closeAgainContext(env, eventManager);
    EXPECT_TRUE(SocketExec::ExecTcpServerClose(&closeAgainContext));
    std::this_thread::sleep_for(std::chrono::milliseconds(200));

    close(clientFd);
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
}

/*
 * 兼容性风险角度：应用在 listen 失败后往往会调 getSocketFd 自己处理句柄，
 * 修复前后的返回值不同。修复后 close 过就是 -1，未修复时仍然拿到那个没人关闭的旧 fd。
 */
HWTEST_F(SocketTest, TcpServerGetSocketFdAfterCloseTest001, TestSize.Level2)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    int serverFd = CreateFailingListenServer(env, eventManager);
    ASSERT_GE(serverFd, 0);

    /* listen 失败、还没 close：登记号就是刚创建的 fd */
    TcpServerGetSocketFdContext fdContext(env, eventManager);
    EXPECT_TRUE(SocketExec::ExecTcpServerGetSocketFd(&fdContext));
    EXPECT_EQ(fdContext.GetSocketFd(), serverFd);

    TcpServerCloseContext closeContext(env, eventManager);
    EXPECT_FALSE(SocketExec::ExecTcpServerClose(&closeContext));
    EXPECT_TRUE(IsFdClosed(serverFd));

    /* 修复点：close 之后 fd 已置 -1，应用拿到 -1 就知道句柄没了 */
    TcpServerGetSocketFdContext closedFdContext(env, eventManager);
    EXPECT_TRUE(SocketExec::ExecTcpServerGetSocketFd(&closedFdContext));
    EXPECT_EQ(closedFdContext.GetSocketFd(), -1);

    /* 再 close 一次不应复活登记号 */
    TcpServerCloseContext secondCloseContext(env, eventManager);
    EXPECT_TRUE(SocketExec::ExecTcpServerClose(&secondCloseContext));
    TcpServerGetSocketFdContext afterSecondFdContext(env, eventManager);
    EXPECT_TRUE(SocketExec::ExecTcpServerGetSocketFd(&afterSecondFdContext));
    EXPECT_EQ(afterSecondFdContext.GetSocketFd(), -1);
}

/*
 * 兼容性风险角度：close 之后 setExtraOptions 的错误码会变。
 * listen 失败时没有 SocketConfig，修复前先卡在配置为空、错误码停在基值 2303100；
 * 修复后 fd 已经是 -1，先卡在 EBADF，错误码变成 2303109，应用能区分句柄已释放。
 */
HWTEST_F(SocketTest, TcpServerSetExtraOptionsAfterCloseTest001, TestSize.Level2)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    int serverFd = CreateFailingListenServer(env, eventManager);
    ASSERT_GE(serverFd, 0);

    TcpServerSetExtraOptionsContext optionContext(env, eventManager);
    optionContext.options_.SetReceiveBufferSize(2048);
    EXPECT_FALSE(SocketExec::ExecTcpServerSetExtraOptions(&optionContext));
    /* 2303100 = 套接口错误码基值，配置为空时错误号仍是 0 */
    EXPECT_EQ(optionContext.GetErrorCode(), 2303100);
    EXPECT_EQ(eventManager->GetSocketFd(), serverFd);

    TcpServerCloseContext closeContext(env, eventManager);
    EXPECT_FALSE(SocketExec::ExecTcpServerClose(&closeContext));
    EXPECT_TRUE(IsFdClosed(serverFd));

    TcpServerSetExtraOptionsContext closedOptionContext(env, eventManager);
    closedOptionContext.options_.SetReceiveBufferSize(2048);
    EXPECT_FALSE(SocketExec::ExecTcpServerSetExtraOptions(&closedOptionContext));
    /* 2303109 = 2303100 + EBADF(9) */
    EXPECT_EQ(closedOptionContext.GetErrorCode(), 2303109);
}

/*
 * 兼容性风险角度：close 之后 getLocalAddress 的行为会变。
 * listen 失败但 socket 还在时，getsockname 返回未绑定地址 0.0.0.0:0；
 * 修复后 fd 已关闭，getsockname 返回 EBADF，应用侧收到 2301009 异常。
 */
HWTEST_F(SocketTest, TcpServerGetLocalAddressAfterCloseTest001, TestSize.Level2)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    int serverFd = CreateFailingListenServer(env, eventManager);
    ASSERT_GE(serverFd, 0);

    TcpServerGetLocalAddressContext addressContext(env, eventManager);
    ASSERT_TRUE(SocketExec::ExecTcpServerGetLocalAddress(&addressContext));
    EXPECT_FALSE(addressContext.IsNeedThrowException());
    EXPECT_EQ(addressContext.localAddress_.GetPort(), 0);
    EXPECT_EQ(addressContext.localAddress_.GetAddress(), std::string("0.0.0.0"));

    TcpServerCloseContext closeContext(env, eventManager);
    EXPECT_FALSE(SocketExec::ExecTcpServerClose(&closeContext));
    EXPECT_TRUE(IsFdClosed(serverFd));

    TcpServerGetLocalAddressContext closedAddressContext(env, eventManager);
    EXPECT_FALSE(SocketExec::ExecTcpServerGetLocalAddress(&closedAddressContext));
    EXPECT_TRUE(closedAddressContext.IsNeedThrowException());
    /* 2301009 = 2301000 + EBADF(9) */
    EXPECT_EQ(closedAddressContext.GetErrorCode(), 2301009);
}

/*
 * 正例对照：listen 成功的那条路径上，这三个接口在 close 前后的表现不变，
 * 避免把失败路径的关闭逻辑误扩到正常路径。
 */
HWTEST_F(SocketTest, TcpServerInterfacesOnListeningServerTest001, TestSize.Level2)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    int serverFd = CreateTcpServerSocket();
    ASSERT_GE(serverFd, 0);
    eventManager->SetSocketFd(serverFd);

    TcpServerListenContext listenContext(env, eventManager);
    InitTcpServerListenContext(listenContext, "127.0.0.1", 0);
    ASSERT_TRUE(SocketExec::ExecTcpServerListen(&listenContext));
    uint16_t port = GetBoundPort(serverFd);
    ASSERT_GT(port, 0);

    TcpServerGetLocalAddressContext addressContext(env, eventManager);
    EXPECT_TRUE(SocketExec::ExecTcpServerGetLocalAddress(&addressContext));
    EXPECT_EQ(addressContext.localAddress_.GetPort(), port);
    EXPECT_EQ(addressContext.localAddress_.GetAddress(), std::string("127.0.0.1"));

    TcpServerGetSocketFdContext fdContext(env, eventManager);
    EXPECT_TRUE(SocketExec::ExecTcpServerGetSocketFd(&fdContext));
    EXPECT_EQ(fdContext.GetSocketFd(), serverFd);

    TcpServerSetExtraOptionsContext optionContext(env, eventManager);
    optionContext.options_.SetReceiveBufferSize(2048);
    EXPECT_TRUE(SocketExec::ExecTcpServerSetExtraOptions(&optionContext));

    TcpServerCloseContext closeContext(env, eventManager);
    EXPECT_TRUE(SocketExec::ExecTcpServerClose(&closeContext));
    EXPECT_EQ(eventManager->GetSocketFd(), -1);
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
}

} // namespace
