/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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

#include <fstream>
#include <gtest/gtest.h>
#include <iostream>

#include <openssl/ssl.h>

#ifdef GTEST_API_
#define private public
#endif

#include "net_address.h"
#include "secure_data.h"
#include "socket_error.h"
#include "socket_state_base.h"
#include "tls.h"
#include "tls_certificate.h"
#include "tls_configuration.h"
#include "tls_key.h"
#include "tls_socket_server_innerapi.h"
#include "netstack_log.h"
#include "socket_native_test_utils.h"

namespace OHOS {
namespace NetStack {
namespace TlsSocketServer {

using testing::ext::TestSize;

namespace {
constexpr int FDSAN_CLOSED_FD = -1;

// Creates a connected socketpair whose accepted end carries NETSTACK_FDSAN_TAG, the same owner tag
// Connection::Close() uses (NETSTACK_FDSAN_CLOSE(socketFd_, NETSTACK_FDSAN_TAG)). socketFd is the
// accepted end handed to Connection::socketFd_, peerFd is the client end the test closes itself.
bool MakeTaggedConnectionPair(int &socketFd, int &peerFd)
{
    int sockets[2] = {FDSAN_CLOSED_FD, FDSAN_CLOSED_FD};
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) != 0) {
        return false;
    }
    NETSTACK_FDSAN_EXCHANGE(sockets[0], NETSTACK_FDSAN_TAG);
    socketFd = sockets[0];
    peerFd = sockets[1];
    return true;
}   

// Closes the client end of a pair returned by MakeTaggedConnectionPair. The accepted end is closed
// by Connection::Close() with NETSTACK_FDSAN_TAG; the client end is closed here with plain close(),
// which fdsan accepts because the test owns no fdsan tag on it.
void CloseTaggedConnectionPair(int peerFd)
{
    if (peerFd >= 0) {
        close(peerFd);
    }
}   

// Creates a Connection wired the way an accepted client is: clientId, socketFd_ and, optionally,
// an SSL handle. The caller keeps peerFd and closes it with CloseTaggedConnectionPair.
std::shared_ptr<TLSSocketServer::Connection> MakeTaggedConnection(int32_t clientId, int &peerFd, SSL *ssl = nullptr)
{
    peerFd = FDSAN_CLOSED_FD;
    int socketFd = FDSAN_CLOSED_FD;
    if (!MakeTaggedConnectionPair(socketFd, peerFd)) {
        ADD_FAILURE() << "socketpair failed";
        return nullptr;
    }
    auto connection = std::make_shared<TLSSocketServer::Connection>();
    connection->SetClientID(clientId);
    connection->socketFd_ = socketFd;
    connection->ssl_ = ssl;
    return connection;
}   
}    // namespace

class TlsSocketServerTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}

    virtual void SetUp() {}
    virtual void TearDown() {}
};

HWTEST_F(TlsSocketServerTest, BranchTest001, TestSize.Level2)
{
    auto tlsSocketServer = new TLSSocketServer();
    EXPECT_TRUE(tlsSocketServer != nullptr);

    TLSServerSendOptions data;
    TlsSocket::SendCallback sendCallback;
    bool ret = tlsSocketServer->Send(data, sendCallback);
    EXPECT_FALSE(ret);

    Socket::TCPExtraOptions tcpExtraOptions;
    TlsSocket::SetExtraOptionsCallback callback;
    ret = tlsSocketServer->SetExtraOptions(tcpExtraOptions, callback);
    EXPECT_FALSE(ret);

    tcpExtraOptions.SetKeepAlive(true);
    ret = tlsSocketServer->SetExtraOptions(tcpExtraOptions, callback);
    EXPECT_FALSE(ret);

    tcpExtraOptions.SetOOBInline(true);
    ret = tlsSocketServer->SetExtraOptions(tcpExtraOptions, callback);
    EXPECT_FALSE(ret);

    tcpExtraOptions.SetTCPNoDelay(true);
    ret = tlsSocketServer->SetExtraOptions(tcpExtraOptions, callback);
    EXPECT_FALSE(ret);
}

HWTEST_F(TlsSocketServerTest, BranchTest002, TestSize.Level2)
{
    auto tlsSocketServer = new TLSSocketServer();
    EXPECT_TRUE(tlsSocketServer != nullptr);

    TlsSocket::TLSConnectOptions config;
    tlsSocketServer->SetLocalTlsConfiguration(config);

    int socketFd = 0;
    tlsSocketServer->ProcessTcpAccept(config, socketFd);
    std::shared_ptr<TLSSocketServer::Connection> connection =
        std::make_shared<TLSSocketServer::Connection>();
    EXPECT_TRUE(connection != nullptr);
    tlsSocketServer->AddConnect(socketFd, connection);

    std::string data = "test";
    auto ret = connection->Send(data);
    EXPECT_FALSE(ret);

    char *buffer = nullptr;
    int maxBufferSize = 0;
    auto value = connection->Recv(buffer, maxBufferSize);
    EXPECT_EQ(value, 0);

    ret = connection->Close();
    EXPECT_FALSE(ret);

    std::vector<std::string> alpnProtocols;
    ret = connection->SetAlpnProtocols(alpnProtocols);
    EXPECT_FALSE(ret);

    auto stringVector = connection->GetCipherSuite();
    EXPECT_TRUE(stringVector.empty());

    auto protocol = connection->GetProtocol();
    EXPECT_EQ(protocol, "UNKNOW_PROTOCOL");

    ret = connection->SetSharedSigals();
    EXPECT_FALSE(ret);

    ret = connection->StartShakingHands(config);
    EXPECT_FALSE(ret);
}

HWTEST_F(TlsSocketServerTest, BranchTest003, TestSize.Level2)
{
    auto tlsSocketServer = new TLSSocketServer();
    EXPECT_TRUE(tlsSocketServer != nullptr);

    std::shared_ptr<TLSSocketServer::Connection> connection =
        std::make_shared<TLSSocketServer::Connection>();
    EXPECT_TRUE(connection != nullptr);
    OnMessageCallback onMessageCallback;
    connection->OnMessage(onMessageCallback);
    OnCloseCallback onCloseCallback;
    connection->OnClose(onCloseCallback);
    connection->OffMessage();

    TlsSocket::OnErrorCallback onErrorCallback;
    connection->OnError(onErrorCallback);
    connection->OffClose();
    connection->OffError();

    int32_t err = 0;
    std::string testString = "test";
    connection->CallOnErrorCallback(err, testString);

    OnConnectCallback onConnectCallback;
    tlsSocketServer->OnConnect(onConnectCallback);
    tlsSocketServer->OnError(onErrorCallback);
    tlsSocketServer->OffConnect();
    tlsSocketServer->OffError();

    sa_family_t family = 0;
    tlsSocketServer->MakeIpSocket(family);
    family = 2;
    tlsSocketServer->MakeIpSocket(family);
    tlsSocketServer->CallOnErrorCallback(err, testString);
    EXPECT_TRUE(tlsSocketServer->onErrorCallback_ == nullptr);
}

HWTEST_F(TlsSocketServerTest, BranchTest004, TestSize.Level2)
{
    auto tlsSocketServer = new TLSSocketServer();
    EXPECT_TRUE(tlsSocketServer != nullptr);

    int socketFd = 0;
    auto userCounter = tlsSocketServer->GetConnectionClientCount();
    EXPECT_EQ(userCounter, 0);

    Socket::SocketStateBase state;
    TlsSocket::GetStateCallback stateCallback;
    tlsSocketServer->CallGetStateCallback(socketFd, state, stateCallback);
    Socket::NetAddress address;
    sockaddr_in addr4 = { 0 };
    sockaddr_in6 addr6 = { 0 };
    sockaddr *addr = nullptr;
    socklen_t len;
    tlsSocketServer->GetAddr(address, &addr4, &addr6, &addr, &len);

    auto result = tlsSocketServer->GetConnectionByClientID(socketFd);
    EXPECT_TRUE(result == nullptr);

    int32_t err = 0;
    ListenCallback callback;
    tlsSocketServer->CallListenCallback(err, callback);

    std::shared_ptr<TLSSocketServer::Connection> connection =
        std::make_shared<TLSSocketServer::Connection>();
    EXPECT_TRUE(connection != nullptr);
    address.SetPort(0);
    connection->SetAddress(address);
    address = connection->GetAddress();
    EXPECT_EQ(address.GetPort(), 0);

    TlsSocket::TLSConnectOptions options;
    connection->SetTlsConfiguration(options);

    auto ret = connection->TlsAcceptToHost(socketFd, options);
    EXPECT_FALSE(ret);

    std::string data = "";
    ret = connection->Send(data);
    EXPECT_FALSE(ret);

    char *buffer = nullptr;
    int maxBufferSize = 0;
    auto value = connection->Recv(buffer, maxBufferSize);
    EXPECT_EQ(value, 0);
}

HWTEST_F(TlsSocketServerTest, BranchTest005, TestSize.Level2)
{
    std::shared_ptr<TLSSocketServer::Connection> connection =
        std::make_shared<TLSSocketServer::Connection>();
    EXPECT_TRUE(connection != nullptr);
    auto ret = connection->Close();
    EXPECT_FALSE(ret);

    std::vector<std::string> alpnProtocols;
    ret = connection->SetAlpnProtocols(alpnProtocols);
    EXPECT_FALSE(ret);

    Socket::SocketRemoteInfo remoteInfo;
    connection->MakeRemoteInfo(remoteInfo);

    TlsSocket::TLSConfiguration tLSConfiguration;
    tLSConfiguration = connection->GetTlsConfiguration();
    std::vector<std::string> certificate;
    tLSConfiguration.SetCaCertificate(certificate);
    EXPECT_TRUE(tLSConfiguration.GetCaCertificate().empty());

    auto cipherSuiteVec = connection->GetCipherSuite();
    EXPECT_TRUE(cipherSuiteVec.empty());

    auto remoteCert = connection->GetRemoteCertificate();
    EXPECT_TRUE(remoteCert.empty());

    auto signatureAlgorithms = connection->GetSignatureAlgorithms();
    EXPECT_TRUE(signatureAlgorithms.empty());

    ret = connection->SetSharedSigals();
    EXPECT_FALSE(ret);

    auto point = connection->GetSSL();
    EXPECT_TRUE(point == nullptr);
}

HWTEST_F(TlsSocketServerTest, BranchTest006, TestSize.Level2)
{
    auto tlsSocketServer = new TLSSocketServer();
    EXPECT_TRUE(tlsSocketServer != nullptr);
    std::shared_ptr<TLSSocketServer::Connection> connection =
        std::make_shared<TLSSocketServer::Connection>();
    EXPECT_TRUE(connection != nullptr);

    TLSServerSendOptions tlsServerSendOptions;
    tlsServerSendOptions.SetSocket(0);
    auto socketFd = connection->GetSocketFd();
    EXPECT_LE(socketFd, 0);
    socketFd = tlsServerSendOptions.GetSocket();
    EXPECT_EQ(socketFd, 0);

    std::string testString = "test";
    tlsServerSendOptions.SetSendData(testString);
    auto data = tlsServerSendOptions.GetSendData();
    EXPECT_EQ(data, testString);

    int32_t clientID = 0;
    connection->SetClientID(clientID);
    clientID = connection->GetClientID();
    EXPECT_EQ(clientID, 0);

    TlsSocket::TLSConnectOptions options;
    bool ret = connection->StartTlsAccept(options);
    EXPECT_FALSE(ret);

    ret = connection->CreatTlsContext();
    EXPECT_FALSE(ret);

    ret = connection->StartShakingHands(options);
    EXPECT_FALSE(ret);

    X509 *peerX509 = SSL_get_peer_certificate(connection->ssl_);
    ret = connection->SetRemoteCertRawData(peerX509);
    EXPECT_FALSE(ret);
    X509_free(peerX509);

    int index = 0;
    tlsSocketServer->InitPollList(index);
    tlsSocketServer->DropFdFromPollList(index);

    connection->CallOnCloseCallback(socketFd);
    tlsSocketServer->CallOnConnectCallback(socketFd);
    tlsSocketServer->RemoveConnect(socketFd);
    tlsSocketServer->RecvRemoteInfo(socketFd, index);

    Socket::SocketRemoteInfo remoteInfo;
    connection->CallOnMessageCallback(socketFd, testString, remoteInfo);

    auto result = tlsSocketServer->GetConnectionByClientID(0);
    EXPECT_TRUE(result == nullptr);
}

HWTEST_F(TlsSocketServerTest, BranchTest016, TestSize.Level2)
{
    auto tlsSocketServer = new TLSSocketServer();
    bool callbackCalled = false;
    tlsSocketServer->GetCertificate(
        [&callbackCalled](int32_t errorNumber, const TlsSocket::X509CertRawData &cert) {
        EXPECT_EQ(errorNumber, -1);
        callbackCalled = true;
    });
    EXPECT_TRUE(callbackCalled);
    delete tlsSocketServer;
}

HWTEST_F(TlsSocketServerTest, BranchTest017, TestSize.Level2)
{
    auto tlsSocketServer = new TLSSocketServer();
    int sockFd = 0;
    bool callbackCalled = false;
    tlsSocketServer->GetRemoteCertificate(
        sockFd, [&callbackCalled](int32_t errorNumber, const TlsSocket::X509CertRawData &cert) {
        EXPECT_EQ(errorNumber, TlsSocket::TLS_ERR_SYS_EINVAL);
        callbackCalled = true;
    });
    EXPECT_TRUE(callbackCalled);
    delete tlsSocketServer;
}

HWTEST_F(TlsSocketServerTest, BranchTest018, TestSize.Level2)
{
    constexpr int sockFd = 1;
    constexpr int testLen = 5;
    auto tlsSocketServer = new TLSSocketServer();
    auto connection = std::make_shared<TLSSocketServer::Connection>();
    connection->remoteRawData_.data.length_ = testLen;
    tlsSocketServer->clientIdConnections_.emplace(sockFd, connection);
    bool callbackCalled = false;
    tlsSocketServer->GetRemoteCertificate(
        sockFd, [&callbackCalled, testLen](int32_t errorNumber, const TlsSocket::X509CertRawData &cert) {
        EXPECT_EQ(errorNumber, TlsSocket::TLSSOCKET_SUCCESS);
        EXPECT_EQ(cert.data.Length(), testLen);
        callbackCalled = true;
    });
    EXPECT_TRUE(callbackCalled);
    delete tlsSocketServer;
}

HWTEST_F(TlsSocketServerTest, BranchTest019, TestSize.Level2)
{
    constexpr int sockFd = 1;
    constexpr int testLen = 0;
    auto tlsSocketServer = new TLSSocketServer();
    auto connection = std::make_shared<TLSSocketServer::Connection>();
    connection->remoteRawData_.data.length_ = testLen;
    tlsSocketServer->clientIdConnections_.emplace(sockFd, connection);
    bool callbackCalled = false;
    tlsSocketServer->GetRemoteCertificate(
        sockFd, [&callbackCalled, testLen](int32_t errorNumber, const TlsSocket::X509CertRawData &cert) {
        EXPECT_NE(errorNumber, TlsSocket::TLSSOCKET_SUCCESS);
        EXPECT_EQ(cert.data.Length(), testLen);
        callbackCalled = true;
    });
    EXPECT_TRUE(callbackCalled);
    delete tlsSocketServer;
}

HWTEST_F(TlsSocketServerTest, BranchTest020, TestSize.Level2)
{
    auto tlsSocketServer = new TLSSocketServer();
    tlsSocketServer->TLSServerConfiguration_.protocol_ = TlsSocket::TLS_V1_3;
    bool callbackCalled = false;
    tlsSocketServer->GetProtocol(
        [&callbackCalled](int32_t errorNumber, const std::string &protocol) {
        EXPECT_EQ(errorNumber, TlsSocket::TLSSOCKET_SUCCESS);
        EXPECT_EQ(protocol, TlsSocket::PROTOCOL_TLS_V13);
        callbackCalled = true;
    });
    EXPECT_TRUE(callbackCalled);
    delete tlsSocketServer;
}

HWTEST_F(TlsSocketServerTest, BranchTest021, TestSize.Level2)
{
    auto tlsSocketServer = new TLSSocketServer();
    tlsSocketServer->TLSServerConfiguration_.protocol_ = TlsSocket::TLS_V1_2;
    bool callbackCalled = false;
    tlsSocketServer->GetProtocol(
        [&callbackCalled](int32_t errorNumber, const std::string &protocol) {
        EXPECT_EQ(errorNumber, TlsSocket::TLSSOCKET_SUCCESS);
        EXPECT_EQ(protocol, TlsSocket::PROTOCOL_TLS_V12);
        callbackCalled = true;
    });
    EXPECT_TRUE(callbackCalled);
    delete tlsSocketServer;
}

HWTEST_F(TlsSocketServerTest, BranchTest022, TestSize.Level2)
{
    auto tlsSocketServer = new TLSSocketServer();
    constexpr int sockFd = 1;
    bool callbackCalled = false;
    tlsSocketServer->GetCipherSuite(
        sockFd, [&callbackCalled](int32_t errorNumber, const std::vector<std::string> &suite) {
        EXPECT_EQ(errorNumber, TlsSocket::TLS_ERR_SYS_EINVAL);
        callbackCalled = true;
    });
    EXPECT_TRUE(callbackCalled);
    delete tlsSocketServer;
}

HWTEST_F(TlsSocketServerTest, BranchTest023, TestSize.Level2)
{
    constexpr int sockFd = 1;
    auto tlsSocketServer = new TLSSocketServer();
    auto connection = std::make_shared<TLSSocketServer::Connection>();
    tlsSocketServer->clientIdConnections_.emplace(sockFd, connection);

    bool callbackCalled = false;
    tlsSocketServer->GetCipherSuite(
        sockFd, [&callbackCalled](int32_t errorNumber, const std::vector<std::string> &suite) {
        EXPECT_NE(errorNumber, TlsSocket::TLSSOCKET_SUCCESS);
        callbackCalled = true;
    });
    EXPECT_TRUE(callbackCalled);
    delete tlsSocketServer;
}

HWTEST_F(TlsSocketServerTest, BranchTest024, TestSize.Level2)
{
    constexpr int sockFd = 1;
    auto tlsSocketServer = new TLSSocketServer();

    bool callbackCalled = false;
    tlsSocketServer->GetSignatureAlgorithms(
        sockFd, [&callbackCalled](int32_t errorNumber, const std::vector<std::string> &algorithms) {
        EXPECT_EQ(errorNumber, TlsSocket::TLS_ERR_SYS_EINVAL);
        callbackCalled = true;
    });
    EXPECT_TRUE(callbackCalled);
    delete tlsSocketServer;
}

HWTEST_F(TlsSocketServerTest, BranchTest025, TestSize.Level2)
{
    constexpr int sockFd = 1;
    auto tlsSocketServer = new TLSSocketServer();
    auto connection = std::make_shared<TLSSocketServer::Connection>();
    tlsSocketServer->clientIdConnections_.emplace(sockFd, connection);

    bool callbackCalled = false;
    tlsSocketServer->GetSignatureAlgorithms(
        sockFd, [&callbackCalled](int32_t errorNumber, const std::vector<std::string> &suite) {
        EXPECT_NE(errorNumber, TlsSocket::TLSSOCKET_SUCCESS);
        callbackCalled = true;
    });
    EXPECT_TRUE(callbackCalled);
    delete tlsSocketServer;
}

HWTEST_F(TlsSocketServerTest, BranchTest026, TestSize.Level2)
{
    constexpr int sockFd = 1;
    auto tlsSocketServer = new TLSSocketServer();
    auto connection = std::make_shared<TLSSocketServer::Connection>();
    connection->signatureAlgorithms_ = {"TEST"};
    tlsSocketServer->clientIdConnections_.emplace(sockFd, connection);

    bool callbackCalled = false;
    tlsSocketServer->GetSignatureAlgorithms(
        sockFd, [&callbackCalled](int32_t errorNumber, const std::vector<std::string> &suite) {
        EXPECT_EQ(errorNumber, TlsSocket::TLSSOCKET_SUCCESS);
        callbackCalled = true;
    });
    EXPECT_TRUE(callbackCalled);
    delete tlsSocketServer;
}

HWTEST_F(TlsSocketServerTest, PollListDropClientFd001, TestSize.Level2)
{
    // g_userCounter is a translation-unit-internal atomic in tls_socket_server.cpp with no test
    // setter. This case is deliberately placed before BranchTest033 (the first case that
    // decrements it) so the value read through the public accessor is the live poll-list tail
    // index. Assertions are written relative to that tail index, never a hard-coded one.
    auto tlsSocketServer = std::make_shared<TLSSocketServer>();
    ASSERT_NE(tlsSocketServer, nullptr);
    const int tailIndex = tlsSocketServer->GetConnectionClientCount();
    ASSERT_GE(tailIndex, 0);
    ASSERT_LT(tailIndex, USER_LIMIT);

    int sockets[2] = {-1, -1};
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets), 0);
    // fds_ holds only the raw fd (no Connection owns it), so DropFdFromPollList never closes it:
    // the test closes sockets[0] itself after the drop.
    for (int i = 0; i <= USER_LIMIT; ++i) {
        tlsSocketServer->fds_[i].fd = -1;
    }
    int dropIndex = tailIndex + 1;    // a client slot, never the listen slot 0
    tlsSocketServer->fds_[tailIndex].fd = sockets[0];
    tlsSocketServer->fds_[dropIndex].fd = -777;

    // Last step of the POLLERR/POLLNVAL branch: move the tail entry into the dropped slot,
    // invalidate the tail slot and decrement the user counter.
    bool allDropped = tlsSocketServer->DropFdFromPollList(dropIndex);

    EXPECT_TRUE(allDropped);
    EXPECT_EQ(tlsSocketServer->fds_[dropIndex].fd, sockets[0]);
    EXPECT_EQ(tlsSocketServer->fds_[tailIndex].fd, -1);
    EXPECT_EQ(tlsSocketServer->GetConnectionClientCount(), tailIndex - 1);
    close(sockets[0]);
    close(sockets[1]);
}

HWTEST_F(TlsSocketServerTest, BranchTest033, TestSize.Level2)
{
    auto tlsSocketServer = new TLSSocketServer();
    EXPECT_TRUE(tlsSocketServer != nullptr);
    std::shared_ptr<TLSSocketServer::Connection> connection =
        std::make_shared<TLSSocketServer::Connection>();
    EXPECT_TRUE(connection != nullptr);

    int index = 1;
    tlsSocketServer->DropFdFromPollList(index);
    index = 2;
    bool res = tlsSocketServer->DropFdFromPollList(index);
    tlsSocketServer->NotifyRcvThdExit();
    tlsSocketServer->WaitForRcvThdExit();
    EXPECT_TRUE(res);
}

HWTEST_F(TlsSocketServerTest, ServerClose001, TestSize.Level2)
{
    auto tlsSocketServer = std::make_shared<TLSSocketServer>();
    ASSERT_NE(tlsSocketServer, nullptr);

    int32_t callbackCode = 0;
    bool callbackCalled = false;
    auto callback = [&callbackCode, &callbackCalled](int32_t errorNumber) {
        callbackCode = errorNumber;
        callbackCalled = true;
    };
    constexpr int32_t unknownClientId = 100;
    tlsSocketServer->Close(unknownClientId, callback);
    EXPECT_TRUE(callbackCalled);
    EXPECT_EQ(callbackCode, TlsSocket::TLS_ERR_SYS_EINVAL);

    // clientId 与底层 socketFd 明确不同：连接表 key 是 clientId（Connection::GetClientID()），不是 fd。
    constexpr int32_t clientIdNoSsl = 4242;
    int sockets[2] = {-1, -1};
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets), 0);
    ASSERT_NE(sockets[0], clientIdNoSsl);
    auto connection = std::make_shared<TLSSocketServer::Connection>();
    ASSERT_NE(connection, nullptr);
    connection->SetClientID(clientIdNoSsl);
    NETSTACK_FDSAN_EXCHANGE(sockets[0], NETSTACK_FDSAN_TAG);
    connection->socketFd_ = sockets[0];
    tlsSocketServer->AddConnect(sockets[0], connection);

    // 用 socketFd 作为参数查不到连接，证明 Close 按 clientId 而非 fd 查找，避免 fd 巧合掩盖回归。
    callbackCalled = false;
    tlsSocketServer->Close(sockets[0], callback);
    EXPECT_TRUE(callbackCalled);
    EXPECT_EQ(callbackCode, TlsSocket::TLS_ERR_SYS_EINVAL);
    EXPECT_EQ(tlsSocketServer->GetConnectionByClientID(clientIdNoSsl), connection);

    // 尚未完成 TLS 握手的连接 ssl_ 为空，Connection::Close() 返回 false，服务端回 TLS_ERR_SSL_NULL。
    callbackCalled = false;
    tlsSocketServer->Close(clientIdNoSsl, callback);
    EXPECT_TRUE(callbackCalled);
    EXPECT_EQ(callbackCode, TlsSocket::TLS_ERR_SSL_NULL);
    EXPECT_EQ(tlsSocketServer->GetConnectionByClientID(clientIdNoSsl), nullptr);
    EXPECT_TRUE(connection->IsRemovedFromServer());
    close(sockets[1]);

    // 带 SSL 句柄的连接走成功分支。
    constexpr int32_t clientIdWithSsl = 4343;
    int successSockets[2] = {-1, -1};
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, successSockets), 0);
    NETSTACK_FDSAN_EXCHANGE(successSockets[0], NETSTACK_FDSAN_TAG);
    SSL_CTX *ctx = SSL_CTX_new(TLS_method());
    ASSERT_NE(ctx, nullptr);
    SSL *ssl = SSL_new(ctx);
    ASSERT_NE(ssl, nullptr);
    auto successConnection = std::make_shared<TLSSocketServer::Connection>();
    ASSERT_NE(successConnection, nullptr);
    successConnection->SetClientID(clientIdWithSsl);
    successConnection->socketFd_ = successSockets[0];
    successConnection->ssl_ = ssl;
    tlsSocketServer->AddConnect(successSockets[0], successConnection);

    callbackCalled = false;
    tlsSocketServer->Close(clientIdWithSsl, callback);
    EXPECT_TRUE(callbackCalled);
    EXPECT_EQ(callbackCode, TlsSocket::TLSSOCKET_SUCCESS);
    EXPECT_EQ(successConnection->GetSSL(), nullptr);
    EXPECT_EQ(tlsSocketServer->GetConnectionByClientID(clientIdWithSsl), nullptr);
    EXPECT_TRUE(successConnection->IsRemovedFromServer());
    SSL_CTX_free(ctx);
    close(successSockets[1]);
}

HWTEST_F(TlsSocketServerTest, ConnectionCloseIdempotent001, TestSize.Level2)
{
    // ssl_ 为空：首次 Close 返回 false，但已置位 closing_，再次 Close 视为“已关闭”返回 true。
    auto noSslConnection = std::make_shared<TLSSocketServer::Connection>();
    ASSERT_NE(noSslConnection, nullptr);
    EXPECT_FALSE(noSslConnection->Close());
    EXPECT_TRUE(noSslConnection->Close());

    // 带 SSL 句柄：首次 Close 返回 true，二次 Close 幂等仍返回 true，且 ssl_ 已释放。
    SSL_CTX *ctx = SSL_CTX_new(TLS_method());
    ASSERT_NE(ctx, nullptr);
    SSL *ssl = SSL_new(ctx);
    ASSERT_NE(ssl, nullptr);
    auto sslConnection = std::make_shared<TLSSocketServer::Connection>();
    ASSERT_NE(sslConnection, nullptr);
    sslConnection->ssl_ = ssl;
    EXPECT_TRUE(sslConnection->Close());
    EXPECT_EQ(sslConnection->GetSSL(), nullptr);
    EXPECT_TRUE(sslConnection->Close());
    SSL_CTX_free(ctx);
}

HWTEST_F(TlsSocketServerTest, ConnectionCloseCallbackOnce001, TestSize.Level2)
{
    auto connection = std::make_shared<TLSSocketServer::Connection>();
    ASSERT_NE(connection, nullptr);
    connection->OffClose();

    int closeCount = 0;
    // 未注册关闭回调时不触发回调，也不消耗“已回调”状态：此时登记回调后首次通知仍会回调一次。
    connection->CallOnCloseCallback(1);
    EXPECT_EQ(closeCount, 0);

    // 注册后首次调用触发一次，重复调用不再触发（最多一次）。
    connection->OnClose([&closeCount](const int &) { closeCount++; });
    connection->CallOnCloseCallback(1);
    EXPECT_EQ(closeCount, 1);
    connection->CallOnCloseCallback(1);
    EXPECT_EQ(closeCount, 1);
}

HWTEST_F(TlsSocketServerTest, RemoveConnectByClientID001, TestSize.Level2)
{
    auto tlsSocketServer = std::make_shared<TLSSocketServer>();
    ASSERT_NE(tlsSocketServer, nullptr);
    constexpr int32_t clientId = 5151;
    auto connection = std::make_shared<TLSSocketServer::Connection>();
    ASSERT_NE(connection, nullptr);
    connection->SetClientID(clientId);
    tlsSocketServer->AddConnect(0, connection);
    EXPECT_EQ(tlsSocketServer->GetConnectionByClientID(clientId), connection);
    EXPECT_FALSE(connection->IsRemovedFromServer());

    tlsSocketServer->RemoveConnectByClientID(clientId);
    EXPECT_EQ(tlsSocketServer->GetConnectionByClientID(clientId), nullptr);
    EXPECT_TRUE(connection->IsRemovedFromServer());

    // 对不存在的 clientId 调用应安全返回。
    tlsSocketServer->RemoveConnectByClientID(clientId);
}

HWTEST_F(TlsSocketServerTest, ConnectionRecvClosing001, TestSize.Level2)
{
    char buffer[8] = {0};
    // ssl_ 为空：Recv 返回 0，并置 lastSslError_ 为 SSL_ERROR_ZERO_RETURN。
    auto connection = std::make_shared<TLSSocketServer::Connection>();
    ASSERT_NE(connection, nullptr);
    EXPECT_EQ(connection->Recv(buffer, sizeof(buffer)), 0);
    EXPECT_EQ(connection->GetLastSslError(), SSL_ERROR_ZERO_RETURN);

    // closing_ 置位后 Recv 返回 0，GetLastSslError 报告 SSL_ERROR_ZERO_RETURN。
    auto closingConnection = std::make_shared<TLSSocketServer::Connection>();
    ASSERT_NE(closingConnection, nullptr);
    closingConnection->closing_ = true;
    EXPECT_FALSE(closingConnection->Close());
    EXPECT_EQ(closingConnection->Recv(buffer, sizeof(buffer)), 0);
    EXPECT_EQ(closingConnection->GetLastSslError(), SSL_ERROR_ZERO_RETURN);
}

HWTEST_F(TlsSocketServerTest, DrainMessageCacheOrder001, TestSize.Level2)
{
    int sockets[2] = {-1, -1};
    int socketFd = -1;
    int peerFd = -1;
    ASSERT_TRUE(MakeTaggedConnectionPair(socketFd, peerFd));
     auto connection = std::make_shared<TLSSocketServer::Connection>();
     ASSERT_NE(connection, nullptr);
    connection->socketFd_ = socketFd;

    std::vector<std::string> received;
    connection->OnMessage([&received](const int &, const std::string &data,
                                      const Socket::SocketRemoteInfo &) {
        received.push_back(data);
    });

    Socket::SocketRemoteInfo remoteInfo;
    connection->CallOnMessageCallback(socketFd, "first", remoteInfo);
    connection->CallOnMessageCallback(socketFd, "second", remoteInfo);

    ASSERT_EQ(received.size(), 2U);
    EXPECT_EQ(received[0], "first");
    EXPECT_EQ(received[1], "second");

    // ~Connection() calls Close(), which closes socketFd with NETSTACK_FDSAN_TAG; reset the
    // shared_ptr here so that close happens before the test returns.
    connection.reset();
    CloseTaggedConnectionPair(peerFd);
}

HWTEST_F(TlsSocketServerTest, DrainMessageCacheInvalidFd001, TestSize.Level2)
{
    auto connection = std::make_shared<TLSSocketServer::Connection>();
    ASSERT_NE(connection, nullptr);
    connection->socketFd_ = -1;
    int messageCount = 0;
    connection->OnMessage([&messageCount](
        const int &, const std::string &, const Socket::SocketRemoteInfo &) { messageCount++; });

    // socketFd < 0 的已出队消息记录日志并丢弃，不回调。
    Socket::SocketRemoteInfo remoteInfo;
    connection->CallOnMessageCallback(-1, "dropped", remoteInfo);
    EXPECT_EQ(messageCount, 0);
    EXPECT_TRUE(connection->dataCache_->IsEmpty());
}

HWTEST_F(TlsSocketServerTest, ServerCloseReportsCloseCallbackOnceOnFailure001, TestSize.Level2)
{
    // Equivalent of JS ExecClose failure path: Connection::Close() returns false (no SSL) but the
    // server still removes the connection, marks it removed and fires the close callback once.
    auto tlsSocketServer = std::make_shared<TLSSocketServer>();
    ASSERT_NE(tlsSocketServer, nullptr);
    constexpr int32_t clientId = 6161;
    int peerFd = FDSAN_CLOSED_FD;
    auto connection = MakeTaggedConnection(clientId, peerFd);
     ASSERT_NE(connection, nullptr);
    const int socketFd = connection->GetSocketFd();
    ASSERT_NE(socketFd, clientId);    // clientId and socketFd are deliberately different
     int closeCallbackCount = 0;
     int32_t closeCallbackFd = -2;
     connection->OnClose([&closeCallbackCount, &closeCallbackFd](const int &fd) {
         closeCallbackCount++;
         closeCallbackFd = fd;
     });
    tlsSocketServer->AddConnect(socketFd, connection);
 
     int32_t callbackCode = 0;
     tlsSocketServer->Close(clientId, [&callbackCode](int32_t errorNumber) { callbackCode = errorNumber; });
@@ -748,14 +797,14 @@ HWTEST_F(TlsSocketServerTest, ServerCloseReportsCloseCallbackOnceOnFailure001, T
     EXPECT_EQ(tlsSocketServer->GetConnectionByClientID(clientId), nullptr);
     EXPECT_TRUE(connection->IsRemovedFromServer());
     EXPECT_EQ(closeCallbackCount, 1);
    EXPECT_EQ(closeCallbackFd, socketFd);
 
     // Closing the already-removed clientId reports EINVAL and does not fire the close callback again.
     callbackCode = 0;
     tlsSocketServer->Close(clientId, [&callbackCode](int32_t errorNumber) { callbackCode = errorNumber; });
     EXPECT_EQ(callbackCode, TlsSocket::TLS_ERR_SYS_EINVAL);
     EXPECT_EQ(closeCallbackCount, 1);
    CloseTaggedConnectionPair(peerFd);
}

HWTEST_F(TlsSocketServerTest, ServerCloseReportsCloseCallbackOnceOnSuccess001, TestSize.Level2)
{
    // Equivalent of JS ExecClose success path: a connection holding an SSL handle closes with
    // success, is reclaimed from the server and fires the close callback exactly once.
    auto tlsSocketServer = std::make_shared<TLSSocketServer>();
    ASSERT_NE(tlsSocketServer, nullptr);
    SSL_CTX *ctx = SSL_CTX_new(TLS_method());
    ASSERT_NE(ctx, nullptr);
    SSL *ssl = SSL_new(ctx);
    ASSERT_NE(ssl, nullptr);
    constexpr int32_t clientId = 6262;

    int peerFd = FDSAN_CLOSED_FD;
    auto connection = MakeTaggedConnection(clientId, peerFd, ssl);
    ASSERT_NE(connection, nullptr);
    const int socketFd = connection->GetSocketFd();
    ASSERT_NE(socketFd, clientId);
    int closeCallbackCount = 0;
    connection->OnClose([&closeCallbackCount](const int &) { closeCallbackCount++; });
    tlsSocketServer->AddConnect(socketFd, connection);

    int32_t callbackCode = 0;
    tlsSocketServer->Close(clientId, [&callbackCode](int32_t errorNumber) { callbackCode = errorNumber; });

    EXPECT_EQ(callbackCode, TlsSocket::TLSSOCKET_SUCCESS);
    EXPECT_EQ(connection->GetSSL(), nullptr);
    EXPECT_EQ(tlsSocketServer->GetConnectionByClientID(clientId), nullptr);
    EXPECT_TRUE(connection->IsRemovedFromServer());
    EXPECT_EQ(closeCallbackCount, 1);
    SSL_CTX_free(ctx);
    CloseTaggedConnectionPair(peerFd);
}

HWTEST_F(TlsSocketServerTest, ServerCloseByClientIdContract001, TestSize.Level2)
{
    // ANI layer (frameworks/ets/ani/socket/src/cxx/tls_socket_ani.cpp) is not part of this test
    // target; it calls server->Close(connect.clientId_, ...). This covers the server contract that
    // ANI relies on: a known clientId (different from socketFd) must resolve and never return
    // TLS_ERR_SYS_EINVAL, and the connection must be reclaimed.
    auto tlsSocketServer = std::make_shared<TLSSocketServer>();
    ASSERT_NE(tlsSocketServer, nullptr);
    constexpr int32_t clientId = 6363;
    int peerFd = FDSAN_CLOSED_FD;
    auto connection = MakeTaggedConnection(clientId, peerFd);
const int socketFd = connection->GetSocketFd();
    ASSERT_NE(socketFd, clientId);
    tlsSocketServer->AddConnect(socketFd, connection);

    int32_t callbackCode = TlsSocket::TLS_ERR_SYS_EINVAL;
    bool callbackCalled = false;
    tlsSocketServer->Close(clientId, [&callbackCode, &callbackCalled](int32_t errorNumber) {
        callbackCode = errorNumber;
        callbackCalled = true;
    });

    EXPECT_TRUE(callbackCalled);
    EXPECT_NE(callbackCode, TlsSocket::TLS_ERR_SYS_EINVAL);
    EXPECT_EQ(tlsSocketServer->GetConnectionByClientID(clientId), nullptr);
    EXPECT_TRUE(connection->IsRemovedFromServer());
    CloseTaggedConnectionPair(peerFd);
}

HWTEST_F(TlsSocketServerTest, PollErrorReclaimRemoveConnect001, TestSize.Level2)
{
    // Equivalent post-condition of the POLLERR/POLLNVAL branch: after the callbacks the branch
    // removes the connection by socketFd via RemoveConnect. The real poll events cannot be driven
    // here, so this asserts the reclaim helper effect that branch relies on.
    auto tlsSocketServer = std::make_shared<TLSSocketServer>();
    ASSERT_NE(tlsSocketServer, nullptr);
    constexpr int32_t clientId = 6464;
    int peerFd = FDSAN_CLOSED_FD;
    auto connection = MakeTaggedConnection(clientId, peerFd);
    ASSERT_NE(connection, nullptr);
    const int socketFd = connection->GetSocketFd();
    tlsSocketServer->AddConnect(socketFd, connection);
    ASSERT_EQ(tlsSocketServer->GetConnectionBySocketFd(socketFd), connection);

    tlsSocketServer->RemoveConnect(socketFd);
    EXPECT_EQ(tlsSocketServer->GetConnectionBySocketFd(socketFd), nullptr);
    EXPECT_TRUE(connection->IsRemovedFromServer());
    // The removed connection is only held by this test: resetting it runs ~Connection(), whose
    // Close() closes socketFd with NETSTACK_FDSAN_TAG (matching the tag applied at creation).
    connection.reset();
    CloseTaggedConnectionPair(peerFd);
}

// The native TLSSocketServer keeps its poll counter in the translation-unit-internal
// g_userCounter (no userCounter_ member, and socket_native_test/BUILD.gn does not define
// UNITTEST). The "drop middle slot then accept a new connection" scenario cannot be
// constructed reliably from this test target without touching production code, so the
// regression coverage lives in tlssocket/server/tls_socket_server_branch_test.cpp.

} // namespace TlsSocketServer
} // namespace NetStack
} // namespace OHOS
