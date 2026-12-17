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

#include "gtest/gtest.h"

#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <dirent.h>
#include <fcntl.h>
#include <functional>
#include <memory>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

#include "socket_constant.h"
#include "socket_exec.h"

class SocketTcpServerCloseTest : public testing::Test {};

namespace {
using namespace testing::ext;
using namespace OHOS::NetStack;
using namespace OHOS::NetStack::Socket;

static int CreateTcpServerSocket()
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    int opt = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int ConnectToServer(const char *ip, uint16_t port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = inet_addr(ip);
    if (connect(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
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

/* open 目录本身占用一个 fd，计数时减掉，避免把 /proc/self/fd 自己的句柄算进去 */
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
    return count - 1;
}

static bool IsFdClosed(int fd)
{
    errno = 0;
    int ret = fcntl(fd, F_GETFD);
    return ret < 0 && errno == EBADF;
}

/* accept 线程关闭监听 fd 是异步的，用有上限的轮询等它真正关掉，失败也算用例失败 */
static bool WaitUntil(const std::function<bool()> &condition, int timeoutMs)
{
    constexpr int pollIntervalMs = 10;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    while (std::chrono::steady_clock::now() < deadline) {
        if (condition()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(pollIntervalMs));
    }
    return condition();
}

static bool WaitFdClosed(int fd, int timeoutMs)
{
    return WaitUntil([fd]() { return IsFdClosed(fd); }, timeoutMs);
}

/*
 * 造一个 listen 必然失败的 TCPServer 句柄：socket 建好、登记到 EventManager，
 * bind 到无效地址，ExecTcpServerListen 返回 false，此时 SocketConfig 尚未创建。
 */
static int CreateFailingListenServer(napi_env env, const std::shared_ptr<EventManager> &eventManager)
{
    int serverFd = CreateTcpServerSocket();
    if (serverFd < 0) {
        return -1;
    }
    eventManager->SetSocketFd(serverFd);
    TcpServerListenContext listenContext(env, eventManager);
    InitTcpServerListenContext(listenContext, "127.0.0.1", 0);
    listenContext.address_.SetRawAddress("invalid");
    if (SocketExec::ExecTcpServerListen(&listenContext)) {
        /* 先销号再关闭，避免登记号指向已关闭的 fd */
        eventManager->SetSocketFd(-1);
        close(serverFd);
        return -1;
    }
    return serverFd;
}

/* 造一个 listen 成功的 TCPServer 句柄，监听 127.0.0.1 的随机端口 */
static bool CreateListenServer(napi_env env, const std::shared_ptr<EventManager> &eventManager, int &serverFd)
{
    serverFd = CreateTcpServerSocket();
    if (serverFd < 0) {
        return false;
    }
    eventManager->SetSocketFd(serverFd);
    TcpServerListenContext listenContext(env, eventManager);
    InitTcpServerListenContext(listenContext, "127.0.0.1", 0);
    return SocketExec::ExecTcpServerListen(&listenContext);
}

/*
 * 原始问题角度：listen 失败后 fd 还挂在句柄上，应用调用 close 时必须把 fd 真正还回内核。
 * 修复前 close 直接返回 false，fd 一直泄漏到进程退出。
 */
HWTEST_F(SocketTcpServerCloseTest, TcpServerListenFailCloseTest001, TestSize.Level2)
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
HWTEST_F(SocketTcpServerCloseTest, TcpServerListenFailCloseTest002, TestSize.Level2)
{
    napi_env env = nullptr;
    constexpr int rounds = 100;

    auto warmUpManager = std::make_shared<EventManager>();
    int warmUpFd = CreateFailingListenServer(env, warmUpManager);
    ASSERT_GE(warmUpFd, 0);
    TcpServerCloseContext warmUpCloseContext(env, warmUpManager);
    EXPECT_FALSE(SocketExec::ExecTcpServerClose(&warmUpCloseContext));

    int fdCountBefore = CountOpenFds();
    ASSERT_GT(fdCountBefore, 0);

    for (int i = 0; i < rounds; ++i) {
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
HWTEST_F(SocketTcpServerCloseTest, TcpServerListenFailCloseTest003, TestSize.Level2)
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
    /* 监听 fd 由 accept 线程关闭，等它真正关闭 */
    EXPECT_TRUE(WaitFdClosed(serverFd, 2000));
}

/*
 * 兼容性角度：getLocalAddress 在 listen 失败、尚未 close 时仍然可以取到本地地址，
 * 只有在应用调用 close 释放 fd 之后才失败并抛异常。
 */
HWTEST_F(SocketTcpServerCloseTest, TcpServerListenFailCloseTest004, TestSize.Level2)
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
HWTEST_F(SocketTcpServerCloseTest, TcpServerListenFailCloseTest005, TestSize.Level2)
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
HWTEST_F(SocketTcpServerCloseTest, TcpServerListenFailCloseTest006, TestSize.Level2)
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
    auto config = SocketExec::GetSharedConfig(eventManager);
    ASSERT_NE(config, nullptr);
    /* 等 accept 线程把连上的客户端登记进监听集合，取代固定 sleep */
    ASSERT_TRUE(WaitUntil([&config, serverFd]() { return !config->GetClients(serverFd).empty(); }, 2000));

    TcpServerCloseContext closeAgainContext(env, eventManager);
    EXPECT_TRUE(SocketExec::ExecTcpServerClose(&closeAgainContext));
    EXPECT_TRUE(WaitFdClosed(serverFd, 2000));

    close(clientFd);
}

/*
 * 严重缺陷补齐角度：句柄曾经 listen 成功过，SocketConfig 已经建好并且不会销毁，
 * 之后再 listen 失败留在句柄上的 fd 不在监听集合里，ShutdownAllSockets 关不到它。
 * close 时如果不按"是否在监听集合里"再做一次兜底释放，每轮都会泄漏一个 fd。
 */
HWTEST_F(SocketTcpServerCloseTest, TcpServerReListenFailCloseTest001, TestSize.Level2)
{
    napi_env env = nullptr;
    constexpr int rounds = 20;

    auto eventManager = std::make_shared<EventManager>();
    int fdCountBefore = -1;

    for (int i = 0; i < rounds; ++i) {
        int listenFd = -1;
        ASSERT_TRUE(CreateListenServer(env, eventManager, listenFd));
        TcpServerCloseContext closeContext(env, eventManager);
        EXPECT_TRUE(SocketExec::ExecTcpServerClose(&closeContext));
        EXPECT_EQ(eventManager->GetSocketFd(), -1);
        EXPECT_TRUE(WaitFdClosed(listenFd, 2000));

        int failedFd = CreateFailingListenServer(env, eventManager);
        ASSERT_GE(failedFd, 0);
        EXPECT_EQ(eventManager->GetSocketFd(), failedFd);
        /* 曾经 listen 成功过的句柄，失败分支 close 仍返回 true，对外返回值不变 */
        TcpServerCloseContext closeFailContext(env, eventManager);
        EXPECT_TRUE(SocketExec::ExecTcpServerClose(&closeFailContext));
        EXPECT_EQ(eventManager->GetSocketFd(), -1);
        EXPECT_TRUE(IsFdClosed(failedFd));

        if (i == 0) {
            fdCountBefore = CountOpenFds();
            ASSERT_GT(fdCountBefore, 0);
        }
    }

    int fdCountAfter = CountOpenFds();
    EXPECT_GT(fdCountAfter, 0);
    EXPECT_LE(fdCountAfter, fdCountBefore + 4);
}

/* 下一次 listen 入口的陈旧 fd 清理：listen 失败遗留的登记号被销号并关闭 */
HWTEST_F(SocketTcpServerCloseTest, CloseStaleListenSocketTest001, TestSize.Level2)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    int failedFd = CreateFailingListenServer(env, eventManager);
    ASSERT_GE(failedFd, 0);

    EXPECT_TRUE(SocketExec::CloseStaleListenSocket(eventManager));
    EXPECT_TRUE(IsFdClosed(failedFd));
    EXPECT_EQ(eventManager->GetSocketFd(), -1);

    /* 已经清过：登记号是 -1，再次进入不重复关闭 */
    EXPECT_FALSE(SocketExec::CloseStaleListenSocket(eventManager));
}

/* 正在监听的句柄不是陈旧 fd：清理入口不能关它，fd 由 accept 线程负责关闭 */
HWTEST_F(SocketTcpServerCloseTest, CloseStaleListenSocketTest002, TestSize.Level2)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    int serverFd = -1;
    ASSERT_TRUE(CreateListenServer(env, eventManager, serverFd));

    EXPECT_EQ(eventManager->GetSocketFd(), serverFd);
    EXPECT_FALSE(SocketExec::CloseStaleListenSocket(eventManager));
    EXPECT_FALSE(IsFdClosed(serverFd));

    TcpServerCloseContext closeContext(env, eventManager);
    EXPECT_TRUE(SocketExec::ExecTcpServerClose(&closeContext));
    EXPECT_TRUE(WaitFdClosed(serverFd, 2000));
}

/* 曾经 listen 成功过（SocketConfig 已存在）再 listen 失败，遗留 fd 同样要清掉 */
HWTEST_F(SocketTcpServerCloseTest, CloseStaleListenSocketTest003, TestSize.Level2)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    int firstFd = -1;
    ASSERT_TRUE(CreateListenServer(env, eventManager, firstFd));
    TcpServerCloseContext firstCloseContext(env, eventManager);
    EXPECT_TRUE(SocketExec::ExecTcpServerClose(&firstCloseContext));
    EXPECT_TRUE(WaitFdClosed(firstFd, 2000));

    int failedFd = CreateFailingListenServer(env, eventManager);
    ASSERT_GE(failedFd, 0);
    EXPECT_TRUE(SocketExec::CloseStaleListenSocket(eventManager));
    EXPECT_TRUE(IsFdClosed(failedFd));
    EXPECT_EQ(eventManager->GetSocketFd(), -1);
}

/* 句柄析构路径（listen 从未成功，没有 SocketConfig）：遗留 fd 销号并关闭 */
HWTEST_F(SocketTcpServerCloseTest, FinalizeTcpServerListenCloseTest001, TestSize.Level2)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    int failedFd = CreateFailingListenServer(env, eventManager);
    ASSERT_GE(failedFd, 0);

    SocketExec::CloseListenSocketsOnFinalize(eventManager);
    EXPECT_TRUE(IsFdClosed(failedFd));
    EXPECT_EQ(eventManager->GetSocketFd(), -1);
}

/* 句柄析构路径（listen 成功）：监听 fd 走 shutdown 交给 accept 线程关闭，登记号复位 */
HWTEST_F(SocketTcpServerCloseTest, FinalizeTcpServerListenCloseTest002, TestSize.Level2)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    int serverFd = -1;
    ASSERT_TRUE(CreateListenServer(env, eventManager, serverFd));

    SocketExec::CloseListenSocketsOnFinalize(eventManager);
    EXPECT_EQ(eventManager->GetSocketFd(), -1);
    EXPECT_TRUE(WaitFdClosed(serverFd, 2000));
}

/* 句柄析构路径（listen 成功过又失败）：陈旧登记号不能只靠 shutdown，必须直接关闭 */
HWTEST_F(SocketTcpServerCloseTest, FinalizeTcpServerListenCloseTest003, TestSize.Level2)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    int firstFd = -1;
    ASSERT_TRUE(CreateListenServer(env, eventManager, firstFd));
    TcpServerCloseContext firstCloseContext(env, eventManager);
    EXPECT_TRUE(SocketExec::ExecTcpServerClose(&firstCloseContext));
    EXPECT_TRUE(WaitFdClosed(firstFd, 2000));

    int failedFd = CreateFailingListenServer(env, eventManager);
    ASSERT_GE(failedFd, 0);
    SocketExec::CloseListenSocketsOnFinalize(eventManager);
    EXPECT_TRUE(IsFdClosed(failedFd));
    EXPECT_EQ(eventManager->GetSocketFd(), -1);
}

/*
 * 兼容性风险角度：fd 0 是合法 fd（守护进程 stdin 已关闭时 MakeTcpSocket 可能返回 0），
 * 销号判据必须是 fd >= 0，否则 stale 清理会跳过 fd 0，泄漏重新出现。
 * 这里直接在统一入口上验证 fd 0 的销号与关闭，以及负值不被关闭、重复关闭不会二次 close。
 */
HWTEST_F(SocketTcpServerCloseTest, TcpServerCloseFdZeroTest001, TestSize.Level2)
{
    auto eventManager = std::make_shared<EventManager>();

    /* CI 中 stdin 可能本来就是关闭的，dup 返回 -1 属于正常环境，恢复时按原状态处理 */
    int savedStdin = dup(STDIN_FILENO);
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        if (savedStdin >= 0) {
            close(savedStdin);
        }
        FAIL() << "create socket failed, errno " << errno;
    }
    if (dup2(sock, STDIN_FILENO) < 0) {
        int dupErrno = errno;
        close(sock);
        if (savedStdin >= 0) {
            close(savedStdin);
        }
        FAIL() << "dup2 to stdin failed, errno " << dupErrno;
    }
    if (sock != STDIN_FILENO) {
        /* stdin 原本关闭时 socket() 可能直接返回 0，此时 fd 0 就是要保留的 socket，不能关 */
        close(sock);
    }

    /* 后面全部用 EXPECT：即使断言失败也能走到恢复 stdin，不让测试进程丢掉标准输入 */
    eventManager->SetSocketFd(STDIN_FILENO);
    EXPECT_FALSE(IsFdClosed(STDIN_FILENO));
    EXPECT_TRUE(SocketExec::CloseSocketIfOwner(eventManager, STDIN_FILENO));
    EXPECT_TRUE(IsFdClosed(STDIN_FILENO));
    EXPECT_EQ(eventManager->GetSocketFd(), -1);

    /* 负值不关闭，直接返回 false */
    EXPECT_FALSE(SocketExec::CloseSocketIfOwner(eventManager, -1));
    /* 已销号后再关同一个号：CAS 失败，不得二次 close */
    EXPECT_FALSE(SocketExec::CloseSocketIfOwner(eventManager, STDIN_FILENO));

    if (savedStdin >= 0) {
        EXPECT_GE(dup2(savedStdin, STDIN_FILENO), 0);
        close(savedStdin);
    }
}

/*
 * 兼容性风险角度：应用在 listen 失败后往往会调 getSocketFd 自己处理句柄，
 * 修复前后的返回值不同。修复后 close 过就是 -1，未修复时仍然拿到那个没人关闭的旧 fd。
 */
HWTEST_F(SocketTcpServerCloseTest, TcpServerGetSocketFdAfterCloseTest001, TestSize.Level2)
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
HWTEST_F(SocketTcpServerCloseTest, TcpServerSetExtraOptionsAfterCloseTest001, TestSize.Level2)
{
    napi_env env = nullptr;
    auto eventManager = std::make_shared<EventManager>();
    int serverFd = CreateFailingListenServer(env, eventManager);
    ASSERT_GE(serverFd, 0);

    TcpServerSetExtraOptionsContext optionContext(env, eventManager);
    optionContext.options_.SetReceiveBufferSize(2048);
    EXPECT_FALSE(SocketExec::ExecTcpServerSetExtraOptions(&optionContext));
    /* 配置为空时错误号仍是 0，对外错误码停在基值 */
    EXPECT_EQ(optionContext.GetErrorCode(), SOCKET_SERVER_ERROR_CODE_BASE)
        << "actual errorCode " << optionContext.GetErrorCode()
        << ", expect " << SOCKET_SERVER_ERROR_CODE_BASE;
    EXPECT_EQ(eventManager->GetSocketFd(), serverFd);

    TcpServerCloseContext closeContext(env, eventManager);
    EXPECT_FALSE(SocketExec::ExecTcpServerClose(&closeContext));
    EXPECT_TRUE(IsFdClosed(serverFd));

    TcpServerSetExtraOptionsContext closedOptionContext(env, eventManager);
    closedOptionContext.options_.SetReceiveBufferSize(2048);
    EXPECT_FALSE(SocketExec::ExecTcpServerSetExtraOptions(&closedOptionContext));
    /* fd 已释放，错误码变成基值加上 EBADF */
    EXPECT_EQ(closedOptionContext.GetErrorCode(), SOCKET_SERVER_ERROR_CODE_BASE + EBADF)
        << "actual errorCode " << closedOptionContext.GetErrorCode()
        << ", expect " << SOCKET_SERVER_ERROR_CODE_BASE << " + EBADF(" << EBADF << ")";
}

/*
 * 兼容性风险角度：close 之后 getLocalAddress 的行为会变。
 * listen 失败但 socket 还在时，getsockname 返回未绑定地址 0.0.0.0:0；
 * 修复后 fd 已关闭，getsockname 返回 EBADF，应用侧收到 2301009 异常。
 */
HWTEST_F(SocketTcpServerCloseTest, TcpServerGetLocalAddressAfterCloseTest001, TestSize.Level2)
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
    /* fd 已释放，错误码变成基值加上 EBADF */
    EXPECT_EQ(closedAddressContext.GetErrorCode(), SOCKET_ERROR_CODE_BASE + EBADF)
        << "actual errorCode " << closedAddressContext.GetErrorCode()
        << ", expect " << SOCKET_ERROR_CODE_BASE << " + EBADF(" << EBADF << ")";
}

/*
 * 正例对照：listen 成功的那条路径上，这三个接口在 close 前后的表现不变，
 * 避免把失败路径的关闭逻辑误扩到正常路径。
 */
HWTEST_F(SocketTcpServerCloseTest, TcpServerInterfacesOnListeningServerTest001, TestSize.Level2)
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
    EXPECT_TRUE(WaitFdClosed(serverFd, 2000));
}

} // namespace
