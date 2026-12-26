/*
 * Copyright (c) 2025-2026 Huawei Device Co., Ltd.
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

#include "tls_socket_server_innerapi.h"

#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <limits>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <vector>
#include <netinet/tcp.h>
#include <numeric>
#include <openssl/err.h>
#include <openssl/ssl.h>

#include <securec.h>
#include <sys/ioctl.h>

#include "netstack_common_utils.h"
#include "netstack_log.h"
#if defined(IOS_PLATFORM)
#include "socket_constant.h"
#endif
#include "tls.h"
#include "tls_cert_alias.h"

namespace OHOS {
namespace NetStack {
namespace TlsSocketServer {
#if UNITTEST
#else
namespace {
#endif // UNITTEST
constexpr size_t MAX_ERR_LENGTH = 1024;

constexpr int POLL_WAIT_TIME = 2000;
constexpr int REMOTE_CERT_LEN = 8192;
constexpr int LISETEN_COUNT = 516;
constexpr const char *SIGN_NID_RSA = "RSA+";
constexpr const char *SIGN_NID_RSA_PSS = "RSA-PSS+";
constexpr const char *SIGN_NID_DSA = "DSA+";
constexpr const char *SIGN_NID_ECDSA = "ECDSA+";
constexpr const char *SIGN_NID_ED = "Ed25519+";
constexpr const char *SIGN_NID_ED_FOUR_FOUR_EIGHT = "Ed448+";
constexpr const char *SIGN_NID_UNDEF_ADD = "UNDEF+";
constexpr const char *PROTOCOL_UNKNOW = "UNKNOW_PROTOCOL";
constexpr const char *SIGN_NID_UNDEF = "UNDEF";
constexpr const char *OPERATOR_PLUS_SIGN = "+";
static constexpr const char *TLS_SOCKET_SERVER_READ = "OS_NET_TSAccRD";
std::atomic<int> g_userCounter(0);

static constexpr size_t PERMISSION_DENIED_CODE = 201;

int ConvertErrno()
{
#if defined(IOS_PLATFORM)
    return TlsSocket::TlsSocketError::TLS_ERR_SYS_BASE + Socket::ErrCodePlatformAdapter::GetOHOSErrCode(errno);
#else
    return TlsSocket::TlsSocketError::TLS_ERR_SYS_BASE + errno;
#endif
}

int MakeSslErrorCode(int sslError)
{
    return TlsSocket::TlsSocketError::TLS_ERR_SSL_BASE + sslError;
}

std::string MakeErrnoString()
{
    return strerror(errno);
}

std::string MakeSSLErrorString(int error)
{
    char err[MAX_ERR_LENGTH] = {0};
    ERR_error_string_n(error - TlsSocket::TlsSocketError::TLS_ERR_SSL_BASE, err, sizeof(err));
    return err;
}

std::mutex g_slotMutex;
std::unordered_map<const TLSSocketServer *, std::vector<int32_t>> g_slotClientIds;
std::unordered_map<const TLSSocketServer *, int32_t> g_nextClientIds;

int32_t AllocateClientId(const TLSSocketServer *server)
{
    std::lock_guard<std::mutex> lock(g_slotMutex);
    int32_t &next = g_nextClientIds[server];
    if (next < 1 || next == std::numeric_limits<int32_t>::max()) {
        next = 1;
    } else {
        next++;
    }
    // The poll list slot index is reused after a middle slot is dropped, so the client id must
    // never be derived from the slot counter. A wrapped value is skipped when it is still in use.
    auto &slots = g_slotClientIds[server];
    for (int32_t attempt = 0; attempt < USER_LIMIT + 1; ++attempt) {
        bool inUse = false;
        for (int32_t slotId : slots) {
            if (slotId == next) {
                inUse = true;
                break;
            }
        }
        if (!inUse) {
            break;
        }
        next = (next == std::numeric_limits<int32_t>::max()) ? 1 : next + 1;
    }
    return next;
}
#if UNITTEST
#else
} // namespace
#endif

struct TLSSocketServer::Connection::ConnectionState {
    std::atomic<bool> closing{false};
    std::atomic<int> lastSslError{0};
    std::atomic<bool> closeCallbackCalled{false};
    std::atomic<bool> isRemovedFromServer{false};
    std::mutex socketFdMutex;
    std::mutex messageMutex;
    std::mutex callbackMutex;
    std::shared_mutex sslMutex;
    bool drainingMessage = false;
    std::size_t cachedBytes = 0;
    std::size_t cachedCount = 0;
};

namespace {
std::mutex g_connectionStateMutex;
std::unordered_map<const TLSSocketServer::Connection *, void *> g_connectionStates;
} // namespace

TLSSocketServer::Connection::ConnectionState &TLSSocketServer::Connection::GetConnectionState() const
{
    std::lock_guard<std::mutex> lock(g_connectionStateMutex);
    auto it = g_connectionStates.find(this);
    if (it == g_connectionStates.end()) {
        auto *state = new ConnectionState();
        g_connectionStates.emplace(this, state);
        return *state;
    }
    return *static_cast<ConnectionState *>(it->second);
}

void TLSSocketServer::Connection::ReleaseConnectionState(const Connection *connection)
{
    std::lock_guard<std::mutex> lock(g_connectionStateMutex);
    auto it = g_connectionStates.find(connection);
    if (it != g_connectionStates.end()) {
        delete static_cast<ConnectionState *>(it->second);
        g_connectionStates.erase(it);
    }
}

void TLSSocketServer::Connection::SetSocketFd(int32_t socketFd)
{
    auto &state = GetConnectionState();
    std::lock_guard<std::mutex> lock(state.socketFdMutex);
    socketFd_ = socketFd;
}

void TLSServerSendOptions::SetSocket(const int &socketFd)
{
    socketFd_ = socketFd;
}

void TLSServerSendOptions::SetSendData(const std::string &data)
{
    data_ = data;
}

const int &TLSServerSendOptions::GetSocket() const
{
    return socketFd_;
}

const std::string &TLSServerSendOptions::GetSendData() const
{
    return data_;
}

TLSSocketServer::~TLSSocketServer()
{
    isRunning_ = false;

    if (listenSocketFd_ != -1) {
        shutdown(listenSocketFd_, SHUT_RDWR);
        NETSTACK_FDSAN_CLOSE(listenSocketFd_, NETSTACK_FDSAN_TAG);
        listenSocketFd_ = -1;
    }
    WaitForRcvThdExit();
    clientIdConnections_.clear();
    {
        std::lock_guard<std::mutex> lock(g_slotMutex);
        g_slotClientIds.erase(this);
        g_nextClientIds.erase(this);
    }
}

void TLSSocketServer::Listen(const TlsSocket::TLSConnectOptions &tlsListenOptions, const ListenCallback &callback)
{
    if (tlsListenOptions.GetTlsSecureOptions().GetCertAlias()) {
        CallListenCallback(TlsSocket::TLS_ALIAS_INVALID, callback);
        return;
    }
    if (!CommonUtils::HasInternetPermission()) {
        CallListenCallback(PERMISSION_DENIED_CODE, callback);
        return;
    }
    NETSTACK_LOGE("Listen 1 %{public}d", listenSocketFd_);
    if (listenSocketFd_ >= 0) {
        CallListenCallback(TlsSocket::TLSSOCKET_SUCCESS, callback);
        return;
    }
    NETSTACK_LOGE("Listen 2 %{public}d, %{public}d", listenSocketFd_, g_userCounter.load());
    if (ExecBind(tlsListenOptions.GetNetAddress(), callback)) {
        NETSTACK_LOGE("Listen 3 %{public}d", listenSocketFd_);
        ExecAccept(tlsListenOptions, callback);
    } else {
        shutdown(listenSocketFd_, SHUT_RDWR);
        NETSTACK_FDSAN_CLOSE(listenSocketFd_, NETSTACK_FDSAN_TAG);
        listenSocketFd_ = -1;
    }
    if (isRunning_) {
        isRunning_ = false;
        WaitForRcvThdExit();
    }
    PollThread(tlsListenOptions);
}

bool TLSSocketServer::ExecBind(const Socket::NetAddress &address, const ListenCallback &callback)
{
    MakeIpSocket(address.GetSaFamily());
    if (listenSocketFd_ < 0) {
        int resErr = ConvertErrno();
        NETSTACK_LOGE("make tcp socket failed errno is %{public}d %{public}s", errno, MakeErrnoString().c_str());
        CallOnErrorCallback(resErr, MakeErrnoString());
        CallListenCallback(resErr, callback);
        return false;
    }
    sockaddr_in addr4 = {0};
    sockaddr_in6 addr6 = {0};
    sockaddr *addr = nullptr;
    socklen_t len;
    GetAddr(address, &addr4, &addr6, &addr, &len);
    if (addr == nullptr) {
        NETSTACK_LOGE("TLSSocket::Bind Address Is Invalid");
        CallOnErrorCallback(-1, "Address Is Invalid");
        CallListenCallback(ConvertErrno(), callback);
        return false;
    }
    int reuse = 1; // 1 means enable reuseaddr feature
    if (setsockopt(listenSocketFd_, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<void *>(&reuse), sizeof(reuse)) < 0) {
        NETSTACK_LOGE("failed to set tls server listen socket reuseaddr on, sockfd: %{public}d", listenSocketFd_);
    }
#if defined(IOS_PLATFORM)
        constexpr int SSL_PERMISSION_DENIED_ERROR_CODE = 2303113;
        constexpr int WELL_KNOWN_PORT_THRESHOLD = 1024;
        uint16_t port = address.GetPort();
        if (port > 0 && port < WELL_KNOWN_PORT_THRESHOLD) {
            CallOnErrorCallback(-1, "Address binding failed");
            CallListenCallback(SSL_PERMISSION_DENIED_ERROR_CODE, callback);
            return false;
        }
#endif
    if (!BindWithRetry(addr, len, &addr4, &addr6, callback)) {
        return false;
    }
    NETSTACK_LOGI("bind success");
    address_ = address;
    return true;
}

bool TLSSocketServer::BindWithRetry(sockaddr *addr, socklen_t len, sockaddr_in *addr4, sockaddr_in6 *addr6,
                                    const ListenCallback &callback)
{
    if (bind(listenSocketFd_, addr, len) < 0) {
        if (errno != EADDRINUSE) {
            NETSTACK_LOGE("bind error is %{public}s %{public}d", strerror(errno), errno);
            CallOnErrorCallback(-1, "Address binding failed");
            CallListenCallback(ConvertErrno(), callback);
            return false;
        }
        if (addr->sa_family == AF_INET) {
            NETSTACK_LOGI("distribute a random port");
            addr4->sin_port = 0; /* distribute a random port */
        } else if (addr->sa_family == AF_INET6) {
            NETSTACK_LOGI("distribute a random port");
            addr6->sin6_port = 0; /* distribute a random port */
        }
        if (bind(listenSocketFd_, addr, len) < 0) {
            NETSTACK_LOGE("rebind error is %{public}s %{public}d", strerror(errno), errno);
            CallOnErrorCallback(-1, "Duplicate binding address failed");
            CallListenCallback(ConvertErrno(), callback);
            return false;
        }
        NETSTACK_LOGI("rebind success");
    }
    return true;
}

void TLSSocketServer::ExecAccept(const TlsSocket::TLSConnectOptions &tlsAcceptOptions, const ListenCallback &callback)
{
    if (listenSocketFd_ < 0) {
        int resErr = ConvertErrno();
        NETSTACK_LOGE("accept error is %{public}s %{public}d", MakeErrnoString().c_str(), errno);
        CallOnErrorCallback(resErr, MakeErrnoString());
        callback(resErr);
        return;
    }
    SetLocalTlsConfiguration(tlsAcceptOptions);
    int ret = 0;
    ret = listen(listenSocketFd_, LISETEN_COUNT);
    if (ret < 0) {
        int resErr = ConvertErrno();
        NETSTACK_LOGE("tcp server listen error");
        CallOnErrorCallback(resErr, MakeErrnoString());
        callback(resErr);
        return;
    }
    CallListenCallback(TlsSocket::TLSSOCKET_SUCCESS, callback);
}

bool TLSSocketServer::Send(const TLSServerSendOptions &data, const TlsSocket::SendCallback &callback)
{
    int socketFd = data.GetSocket();
    std::string info = data.GetSendData();

    std::shared_ptr<Connection> connect;
    {
        std::shared_lock<std::shared_mutex> its_lock(connectMutex_);
        auto connect_iterator = clientIdConnections_.find(socketFd);
        if (connect_iterator != clientIdConnections_.end()) {
            connect = connect_iterator->second;
        }
    }
    if (connect == nullptr) {
        NETSTACK_LOGE("socket = %{public}d The connection has been disconnected", socketFd);
        CallOnErrorCallback(TlsSocket::TLS_ERR_SYS_EINVAL, "The send failed with no corresponding socketFd");
        return false;
    }
    auto res = connect->Send(info);
    if (!res) {
        int resErr = connect->GetSSLError();
        NETSTACK_LOGE("send error is %{public}d %{public}d", resErr, errno);
        CallOnErrorCallback(resErr, MakeSSLErrorString(resErr));
        CallSendCallback(resErr, callback);
        return false;
    }
    CallSendCallback(TlsSocket::TLSSOCKET_SUCCESS, callback);
    return res;
}

void TLSSocketServer::CallSendCallback(int32_t err, TlsSocket::SendCallback callback)
{
    if (callback) {
        callback(err);
    }
}

void TLSSocketServer::Close(const int clientId, const TlsSocket::CloseCallback &callback)
{
    auto connect = GetConnectionByClientID(clientId);
    if (connect == nullptr) {
        NETSTACK_LOGE("clientId = %{public}d There is no corresponding connection", clientId);
        CallOnErrorCallback(-1, "The close failed with no corresponding connection");
        callback(TlsSocket::TLS_ERR_SYS_EINVAL);
        return;
    }
    int32_t socketFd = connect->GetSocketFd();
    auto res = connect->Close();
    RemoveConnectByClientID(connect->GetClientID());
    connect->CallOnCloseCallback(socketFd);
    if (!res) {
        int resErr = TlsSocket::TLS_ERR_SSL_NULL;
        NETSTACK_LOGE("close error is %{public}d %{public}d", resErr, errno);
        CallOnErrorCallback(resErr, MakeSSLErrorString(resErr));
        callback(resErr);
        return;
    }
    callback(TlsSocket::TLSSOCKET_SUCCESS);
}

void TLSSocketServer::Stop(const TlsSocket::CloseCallback &callback)
{
    if (!CommonUtils::HasInternetPermission()) {
        callback(PERMISSION_DENIED_CODE);
        return;
    }
    NETSTACK_FDSAN_CLOSE(listenSocketFd_, NETSTACK_FDSAN_TAG);
    listenSocketFd_ = -1;
    NETSTACK_LOGE("g_userCounter = %{public}d", g_userCounter.load());
    callback(TlsSocket::TLSSOCKET_SUCCESS);
}

void TLSSocketServer::GetRemoteAddress(const int socketFd, const TlsSocket::GetRemoteAddressCallback &callback)
{
    auto connect = GetConnectionByClientID(socketFd);
    if (connect == nullptr) {
        NETSTACK_LOGE("socket = %{public}d The connection has been disconnected", socketFd);
        CallOnErrorCallback(TlsSocket::TLS_ERR_SYS_EINVAL, "The send failed with no corresponding socketFd");
        callback(TlsSocket::TLS_ERR_SYS_EINVAL, {});
        return;
    }
    auto address = connect->GetAddress();
    callback(TlsSocket::TLSSOCKET_SUCCESS, address);
}

void TLSSocketServer::GetLocalAddress(const int socketFd, const TlsSocket::GetLocalAddressCallback &callback)
{
    auto connect = GetConnectionByClientID(socketFd);
    if (connect == nullptr) {
        NETSTACK_LOGE("socket = %{public}d The connection has been disconnected", socketFd);
        CallOnErrorCallback(TlsSocket::TLS_ERR_SYS_EINVAL, "The send failed with no corresponding socketFd");
        callback(TlsSocket::TLS_ERR_SYS_EINVAL, {});
        return;
    }
    auto localAddress = connect->GetLocalAddress();
    callback(TlsSocket::TLSSOCKET_SUCCESS, localAddress);
}

int32_t TLSSocketServer::GetClientSocketFd(int32_t clientId)
{
    std::shared_lock<std::shared_mutex> its_lock(connectMutex_);
    auto connect_iterator = clientIdConnections_.find(clientId);
    if (connect_iterator == clientIdConnections_.end()) {
        NETSTACK_LOGE("getClientSocketFd: clientId = %{public}d, connection not found", clientId);
        return -1;
    }
    auto connection = connect_iterator->second;
    return connection->GetSocketFd();
}

void TLSSocketServer::GetState(const TlsSocket::GetStateCallback &callback)
{
    int opt;
    socklen_t optLen = sizeof(int);
    int r = getsockopt(listenSocketFd_, SOL_SOCKET, SO_TYPE, &opt, &optLen);
    if (r < 0) {
        Socket::SocketStateBase state;
        state.SetIsClose(true);
        CallGetStateCallback(ConvertErrno(), state, callback);
        return;
    }
    sockaddr sockAddr = {0};
    socklen_t len = sizeof(sockaddr);
    Socket::SocketStateBase state;
    int ret = getsockname(listenSocketFd_, &sockAddr, &len);
    state.SetIsBound(ret == 0);
    ret = getpeername(listenSocketFd_, &sockAddr, &len);
    if (ret != 0) {
        NETSTACK_LOGE("getpeername failed");
    }
    state.SetIsConnected(GetConnectionClientCount() > 0);
    CallGetStateCallback(TlsSocket::TLSSOCKET_SUCCESS, state, callback);
}

void TLSSocketServer::CallGetStateCallback(int32_t err, const Socket::SocketStateBase &state,
                                           TlsSocket::GetStateCallback callback)
{
    if (callback) {
        callback(err, state);
    }
}
bool TLSSocketServer::SetExtraOptions(const Socket::TCPExtraOptions &tcpExtraOptions,
                                      const TlsSocket::SetExtraOptionsCallback &callback)
{
    if (tcpExtraOptions.IsKeepAlive()) {
        int keepalive = 1;
        if (setsockopt(listenSocketFd_, SOL_SOCKET, SO_KEEPALIVE, &keepalive, sizeof(keepalive)) < 0) {
            callback(ConvertErrno());
            return false;
        }
    }

    if (tcpExtraOptions.IsOOBInline()) {
        int oobInline = 1;
        if (setsockopt(listenSocketFd_, SOL_SOCKET, SO_OOBINLINE, &oobInline, sizeof(oobInline)) < 0) {
            callback(ConvertErrno());
            return false;
        }
    }

    if (tcpExtraOptions.IsTCPNoDelay()) {
        int tcpNoDelay = 1;
        if (setsockopt(listenSocketFd_, IPPROTO_TCP, TCP_NODELAY, &tcpNoDelay, sizeof(tcpNoDelay)) < 0) {
            callback(ConvertErrno());
            return false;
        }
    }

    if (tcpExtraOptions.IsTCPFastOpen()) {
        int tcpFastOpen = 1;
        NETSTACK_LOGE("set TCP_FastOpen %{public}d", tcpFastOpen);
    }

    linger soLinger = {0};
    soLinger.l_onoff = tcpExtraOptions.socketLinger.IsOn();
    soLinger.l_linger = (int)tcpExtraOptions.socketLinger.GetLinger();
    if (setsockopt(listenSocketFd_, SOL_SOCKET, SO_LINGER, &soLinger, sizeof(soLinger)) < 0) {
        callback(ConvertErrno());
        return false;
    }
    callback(TlsSocket::TLSSOCKET_SUCCESS);
    return true;
}

void TLSSocketServer::SetLocalTlsConfiguration(const TlsSocket::TLSConnectOptions &config)
{
    TLSServerConfiguration_.SetPrivateKey(config.GetTlsSecureOptions().GetKey(),
                                          config.GetTlsSecureOptions().GetKeyPass());
    TLSServerConfiguration_.SetLocalCertificate(config.GetTlsSecureOptions().GetCertChain());
    TLSServerConfiguration_.SetCaCertificate(config.GetTlsSecureOptions().GetCaChain());

    TLSServerConfiguration_.SetVerifyMode(config.GetTlsSecureOptions().GetVerifyMode());

    const auto protocolVec = config.GetTlsSecureOptions().GetProtocolChain();
    if (!protocolVec.empty()) {
        TLSServerConfiguration_.SetProtocol(protocolVec);
    }
}

void TLSSocketServer::GetCertificate(const TlsSocket::GetCertificateCallback &callback)
{
    const auto cert = TLSServerConfiguration_.GetCertificate();
    NETSTACK_LOGI("cert der is %{public}d", cert.encodingFormat);
    if (!cert.data.Length()) {
        CallOnErrorCallback(-1, "cert not data Length");
        callback(-1, {});
        return;
    }
    callback(TlsSocket::TLSSOCKET_SUCCESS, cert);
}

void TLSSocketServer::GetRemoteCertificate(const int socketFd, const TlsSocket::GetRemoteCertificateCallback &callback)
{
    auto connect = GetConnectionByClientID(socketFd);
    if (connect == nullptr) {
        NETSTACK_LOGE("socket = %{public}d The connection has been disconnected", socketFd);
        CallOnErrorCallback(TlsSocket::TLS_ERR_SYS_EINVAL, "The send failed with no corresponding socketFd");
        callback(TlsSocket::TLS_ERR_SYS_EINVAL, {});
        return;
    }
    const auto &remoteCert = connect->GetRemoteCertRawData();
    if (!remoteCert.data.Length()) {
        int resErr = connect->GetSSLError();
        NETSTACK_LOGE("GetRemoteCertificate error is %{public}d %{public}d", resErr, errno);
        CallOnErrorCallback(resErr, MakeSSLErrorString(resErr));
        callback(resErr, {});
        return;
    }
    callback(TlsSocket::TLSSOCKET_SUCCESS, remoteCert);
}

void TLSSocketServer::GetProtocol(const TlsSocket::GetProtocolCallback &callback)
{
    if (TLSServerConfiguration_.GetProtocol() == TlsSocket::TLS_V1_3) {
        callback(TlsSocket::TLSSOCKET_SUCCESS, TlsSocket::PROTOCOL_TLS_V13);
        return;
    }
    callback(TlsSocket::TLSSOCKET_SUCCESS, TlsSocket::PROTOCOL_TLS_V12);
}

void TLSSocketServer::GetCipherSuite(const int socketFd, const TlsSocket::GetCipherSuiteCallback &callback)
{
    auto connect = GetConnectionByClientID(socketFd);
    if (connect == nullptr) {
        NETSTACK_LOGE("socket = %{public}d The connection has been disconnected", socketFd);
        CallOnErrorCallback(TlsSocket::TLS_ERR_SYS_EINVAL, "The send failed with no corresponding socketFd");
        callback(TlsSocket::TLS_ERR_SYS_EINVAL, {});
        return;
    }
    auto cipherSuite = connect->GetCipherSuite();
    if (cipherSuite.empty()) {
        int resErr = connect->GetSSLError();
        NETSTACK_LOGE("GetCipherSuite error is %{public}d %{public}d", resErr, errno);
        CallOnErrorCallback(resErr, MakeSSLErrorString(resErr));
        callback(resErr, cipherSuite);
        return;
    }
    callback(TlsSocket::TLSSOCKET_SUCCESS, cipherSuite);
}

void TLSSocketServer::GetSignatureAlgorithms(const int socketFd,
                                             const TlsSocket::GetSignatureAlgorithmsCallback &callback)
{
    auto connect = GetConnectionByClientID(socketFd);
    if (connect == nullptr) {
        NETSTACK_LOGE("socket = %{public}d The connection has been disconnected", socketFd);
        CallOnErrorCallback(TlsSocket::TLS_ERR_SYS_EINVAL, "The send failed with no corresponding socketFd");
        callback(TlsSocket::TLS_ERR_SYS_EINVAL, {});
        return;
    }
    auto signatureAlgorithms = connect->GetSignatureAlgorithms();
    if (signatureAlgorithms.empty()) {
        int resErr = connect->GetSSLError();
        NETSTACK_LOGE("GetSignatureAlgorithms error is %{public}d %{public}d", resErr, errno);
        CallOnErrorCallback(resErr, MakeSSLErrorString(resErr));
        callback(resErr, signatureAlgorithms);
        return;
    }
    callback(TlsSocket::TLSSOCKET_SUCCESS, signatureAlgorithms);
}

void TLSSocketServer::Connection::OnMessage(const OnMessageCallback &onMessageCallback)
{
    {
        auto &state = GetConnectionState();
        std::lock_guard<std::mutex> lock(state.messageMutex);
        onMessageCallback_ = onMessageCallback;
    }
    DrainMessageCache();
}

void TLSSocketServer::Connection::OnClose(const OnCloseCallback &onCloseCallback)
{
    auto &state = GetConnectionState();
    std::lock_guard<std::mutex> lock(state.callbackMutex);
    onCloseCallback_ = onCloseCallback;
}

void TLSSocketServer::OnConnect(const OnConnectCallback &onConnectCallback)
{
    std::lock_guard<std::mutex> lock(mutex_);
    onConnectCallback_ = onConnectCallback;
}

void TLSSocketServer::OnError(const TlsSocket::OnErrorCallback &onErrorCallback)
{
    std::lock_guard<std::mutex> lock(mutex_);
    onErrorCallback_ = onErrorCallback;
}

void TLSSocketServer::Connection::OffMessage()
{
    auto &state = GetConnectionState();
    std::lock_guard<std::mutex> lock(state.messageMutex);
    onMessageCallback_ = nullptr;
}

void TLSSocketServer::OffConnect()
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (onConnectCallback_) {
        onConnectCallback_ = nullptr;
    }
}

void TLSSocketServer::Connection::OnError(const TlsSocket::OnErrorCallback &onErrorCallback)
{
    auto &state = GetConnectionState();
    std::lock_guard<std::mutex> lock(state.callbackMutex);
    onErrorCallback_ = onErrorCallback;
}

void TLSSocketServer::Connection::OffClose()
{
    auto &state = GetConnectionState();
    std::lock_guard<std::mutex> lock(state.callbackMutex);
    onCloseCallback_ = nullptr;
}

void TLSSocketServer::Connection::OffError()
{
    auto &state = GetConnectionState();
    std::lock_guard<std::mutex> lock(state.callbackMutex);
    onErrorCallback_ = nullptr;
}

void TLSSocketServer::Connection::CallOnErrorCallback(int32_t err, const std::string &errString)
{
    TlsSocket::OnErrorCallback CallBackfunc = nullptr;
    {
        auto &state = GetConnectionState();
        std::lock_guard<std::mutex> lock(state.callbackMutex);
        if (onErrorCallback_) {
            CallBackfunc = onErrorCallback_;
        }
    }

    if (CallBackfunc) {
        CallBackfunc(err, errString);
    }
}
void TLSSocketServer::OffError()
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (onErrorCallback_) {
        onErrorCallback_ = nullptr;
    }
}

void TLSSocketServer::MakeIpSocket(sa_family_t family)
{
    if (family != AF_INET && family != AF_INET6) {
        return;
    }
    int sock = socket(family, SOCK_STREAM, IPPROTO_IP);
    if (sock < 0) {
        int resErr = ConvertErrno();
        NETSTACK_LOGE("Create socket failed (%{public}d:%{public}s)", errno, MakeErrnoString().c_str());
        CallOnErrorCallback(resErr, MakeErrnoString());
        return;
    }
    NETSTACK_FDSAN_EXCHANGE(sock, NETSTACK_FDSAN_TAG);
    listenSocketFd_ = sock;
}

void TLSSocketServer::CallOnErrorCallback(int32_t err, const std::string &errString)
{
    TlsSocket::OnErrorCallback CallBackfunc = nullptr;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (onErrorCallback_) {
            CallBackfunc = onErrorCallback_;
        }
    }

    if (CallBackfunc) {
        CallBackfunc(err, errString);
    }
}
void TLSSocketServer::GetAddr(const Socket::NetAddress &address, sockaddr_in *addr4, sockaddr_in6 *addr6,
                              sockaddr **addr, socklen_t *len)
{
    if (!addr6 || !addr4 || !len) {
        return;
    }
    sa_family_t family = address.GetSaFamily();
    if (family == AF_INET) {
        addr4->sin_family = AF_INET;
        addr4->sin_port = htons(address.GetPort());
        addr4->sin_addr.s_addr = inet_addr(address.GetAddress().c_str());
        *addr = reinterpret_cast<sockaddr *>(addr4);
        *len = sizeof(sockaddr_in);
    } else if (family == AF_INET6) {
        addr6->sin6_family = AF_INET6;
        addr6->sin6_port = htons(address.GetPort());
        inet_pton(AF_INET6, address.GetAddress().c_str(), &addr6->sin6_addr);
        *addr = reinterpret_cast<sockaddr *>(addr6);
        *len = sizeof(sockaddr_in6);
    }
}

int TLSSocketServer::GetListenSocketFd()
{
    return listenSocketFd_;
}

void TLSSocketServer::SetLocalAddress(const Socket::NetAddress &address)
{
    localAddress_ = address;
}

Socket::NetAddress TLSSocketServer::GetLocalAddress()
{
    return localAddress_;
}

std::shared_ptr<TLSSocketServer::Connection> TLSSocketServer::GetConnectionBySocketFd(int socketFd)
{
    std::shared_lock<std::shared_mutex> its_lock(connectMutex_);
    for (auto &pair : clientIdConnections_) {
        if (pair.second != nullptr && pair.second->GetSocketFd() == socketFd) {
            return pair.second;
        }
    }
    return nullptr;
}

std::shared_ptr<TLSSocketServer::Connection> TLSSocketServer::GetConnectionByClientID(int clientid)
{
    std::shared_lock<std::shared_mutex> its_lock(connectMutex_);
    auto it = clientIdConnections_.find(clientid);
    if (it != clientIdConnections_.end()) {
        return it->second;
    }
    return nullptr;
}

int TLSSocketServer::GetConnectionClientCount()
{
    std::shared_lock<std::shared_mutex> its_lock(connectMutex_);
    return g_userCounter;
}

void TLSSocketServer::CallListenCallback(int32_t err, ListenCallback callback)
{
    if (callback) {
        callback(err);
    }
}

void TLSSocketServer::Connection::SetAddress(const Socket::NetAddress address)
{
    address_ = address;
}

void TLSSocketServer::Connection::SetLocalAddress(const Socket::NetAddress address)
{
    localAddress_ = address;
}

const TlsSocket::X509CertRawData &TLSSocketServer::Connection::GetRemoteCertRawData() const
{
    return remoteRawData_;
}

TLSSocketServer::Connection::~Connection()
{
    NETSTACK_LOGI("TLSSocketServer ~conn");
    Close();
    ReleaseConnectionState(this);
}

bool TLSSocketServer::Connection::TlsAcceptToHost(int sock, const TlsSocket::TLSConnectOptions &options)
{
    SetTlsConfiguration(options);
    std::string cipherSuite = options.GetTlsSecureOptions().GetCipherSuite();
    if (!cipherSuite.empty()) {
        connectionConfiguration_.SetCipherSuite(cipherSuite);
    }
    std::string signatureAlgorithms = options.GetTlsSecureOptions().GetSignatureAlgorithms();
    if (!signatureAlgorithms.empty()) {
        connectionConfiguration_.SetSignatureAlgorithms(signatureAlgorithms);
    }
    const auto protocolVec = options.GetTlsSecureOptions().GetProtocolChain();
    if (!protocolVec.empty()) {
        connectionConfiguration_.SetProtocol(protocolVec);
    }
    connectionConfiguration_.SetVerifyMode(options.GetTlsSecureOptions().GetVerifyMode());
    SetSocketFd(sock);
    return StartTlsAccept(options);
}

void TLSSocketServer::Connection::SetTlsConfiguration(const TlsSocket::TLSConnectOptions &config)
{
    connectionConfiguration_.SetPrivateKey(config.GetTlsSecureOptions().GetKey(),
                                           config.GetTlsSecureOptions().GetKeyPass());
    connectionConfiguration_.SetLocalCertificate(config.GetTlsSecureOptions().GetCertChain());
    connectionConfiguration_.SetCaCertificate(config.GetTlsSecureOptions().GetCaChain());
    connectionConfiguration_.SetNetAddress(config.GetNetAddress());
}

bool TLSSocketServer::Connection::Send(const std::string &data)
{
    auto &state = GetConnectionState();
    std::unique_lock<std::shared_mutex> lock(state.sslMutex);
    if (!ssl_ || state.closing) {
        NETSTACK_LOGE("ssl is null or closing");
        state.lastSslError = SSL_ERROR_ZERO_RETURN;
        return false;
    }
    if (data.empty()) {
        NETSTACK_LOGI("data is empty");
        return true;
    }
    int len = SSL_write(ssl_, data.c_str(), data.length());
    if (len <= 0) {
        state.lastSslError = SSL_get_error(ssl_, len);
        NETSTACK_LOGE("data send failed! error is %{public}d %{public}d",
                      MakeSslErrorCode(state.lastSslError.load()), errno);
        return false;
    }
    state.lastSslError = SSL_ERROR_NONE;
    NETSTACK_LOGD("data Sent successfully,sent in total %{public}d bytes!", len);
    return true;
}

int TLSSocketServer::Connection::Recv(char *buffer, int maxBufferSize)
{
    // SSL_read is only issued by the poll thread; Send/Close take the write lock so reads and writes
    // on the same SSL object are serialized.
    auto &state = GetConnectionState();
    std::unique_lock<std::shared_mutex> lock(state.sslMutex);
    if (!ssl_ || state.closing) {
        NETSTACK_LOGE("ssl is null or closing");
        state.lastSslError = SSL_ERROR_ZERO_RETURN;
        return 0;
    }
    int ret = SSL_read(ssl_, buffer, maxBufferSize);
    state.lastSslError = (ret <= 0) ? SSL_get_error(ssl_, ret) : SSL_ERROR_NONE;
    return ret;
}

bool TLSSocketServer::Connection::HasPendingSslData()
{
    auto &state = GetConnectionState();
    std::shared_lock<std::shared_mutex> lock(state.sslMutex);
    return !state.closing && ssl_ != nullptr && SSL_pending(ssl_) > 0;
}

bool TLSSocketServer::Connection::Close()
{
    auto &state = GetConnectionState();
    std::unique_lock<std::shared_mutex> lock(state.sslMutex);
    if (state.closing) {
        return true;
    }
    state.closing = true;
    bool ret = false;
    if (ssl_ != nullptr) {
        int result = SSL_shutdown(ssl_);
        if (result < 0) {
            state.lastSslError = SSL_get_error(ssl_, result);
            NETSTACK_LOGE("Error in shutdown, error is %{public}d %{public}d",
                          MakeSslErrorCode(state.lastSslError.load()), errno);
        }
        SSL_free(ssl_);
        ssl_ = nullptr;
        ret = true; // ����ֵֻ���������Ƿ��ȡssl������Ϣ
    }

    int32_t fd = GetSocketFd();
    if (fd != -1) {
        shutdown(fd, SHUT_RDWR);
        NETSTACK_FDSAN_CLOSE(socketFd_, NETSTACK_FDSAN_TAG);
        NETSTACK_LOGI("close connection socketFd %{public}d", fd);
        SetSocketFd(-1);
    }

    if (tlsContextServerPointer_ != nullptr) {
        tlsContextServerPointer_->CloseCtx();
    }
    return ret;
}

bool TLSSocketServer::Connection::SetAlpnProtocols(const std::vector<std::string> &alpnProtocols)
{
    auto &state = GetConnectionState();
    std::unique_lock<std::shared_mutex> lock(state.sslMutex);
    if (!ssl_) {
        NETSTACK_LOGE("ssl is null");
        return false;
    }
    size_t pos = 0;
    size_t len = std::accumulate(alpnProtocols.begin(), alpnProtocols.end(), static_cast<size_t>(0),
                                 [](size_t init, const std::string &alpnProt) { return init + alpnProt.length(); });
    auto result = std::make_unique<unsigned char[]>(alpnProtocols.size() + len);
    for (const auto &str : alpnProtocols) {
        len = str.length();
        result[pos++] = static_cast<unsigned char>(len);
        std::copy_n(str.data(), len, &result[pos]);
        pos += len;
    }

    NETSTACK_LOGD("alpnProtocols after splicing %{public}.*s", static_cast<int>(pos), result.get());
    if (SSL_set_alpn_protos(ssl_, result.get(), pos)) {
        int resErr = MakeSslErrorCode(SSL_ERROR_SSL);
        NETSTACK_LOGE("Failed to set negotiable protocol list, error is %{public}d %{public}d", resErr, errno);
        return false;
    }
    return true;
}

void TLSSocketServer::Connection::MakeRemoteInfo(Socket::SocketRemoteInfo &remoteInfo)
{
    remoteInfo.SetAddress(address_.GetAddress());
    remoteInfo.SetPort(address_.GetPort());
    remoteInfo.SetFamily(address_.GetSaFamily());
}

TlsSocket::TLSConfiguration TLSSocketServer::Connection::GetTlsConfiguration() const
{
    return connectionConfiguration_;
}

std::vector<std::string> TLSSocketServer::Connection::GetCipherSuite() const
{
    auto &state = GetConnectionState();
    std::shared_lock<std::shared_mutex> lock(state.sslMutex);
    if (!ssl_) {
        NETSTACK_LOGE("ssl in null");
        return {};
    }
    STACK_OF(SSL_CIPHER) *sk = SSL_get_ciphers(ssl_);
    if (!sk) {
        NETSTACK_LOGE("get ciphers failed");
        return {};
    }
    TlsSocket::CipherSuite cipherSuite;
    std::vector<std::string> cipherSuiteVec;
    for (int i = 0; i < sk_SSL_CIPHER_num(sk); i++) {
        const SSL_CIPHER *c = sk_SSL_CIPHER_value(sk, i);
        cipherSuite.cipherName_ = SSL_CIPHER_get_name(c);
        cipherSuiteVec.push_back(cipherSuite.cipherName_);
    }
    return cipherSuiteVec;
}

std::string TLSSocketServer::Connection::GetRemoteCertificate() const
{
    return remoteCert_;
}

TlsSocket::X509CertRawData TLSSocketServer::Connection::GetCertificate() const
{
    return connectionConfiguration_.GetCertificate();
}

std::vector<std::string> TLSSocketServer::Connection::GetSignatureAlgorithms() const
{
    return signatureAlgorithms_;
}

std::string TLSSocketServer::Connection::GetProtocol() const
{
    auto &state = GetConnectionState();
    std::shared_lock<std::shared_mutex> lock(state.sslMutex);
    if (!ssl_) {
        NETSTACK_LOGE("ssl in null");
        return PROTOCOL_UNKNOW;
    }
    if (connectionConfiguration_.GetProtocol() == TlsSocket::TLS_V1_3) {
        return TlsSocket::PROTOCOL_TLS_V13;
    }
    return TlsSocket::PROTOCOL_TLS_V12;
}

bool TLSSocketServer::Connection::SetSharedSigals()
{
    auto &state = GetConnectionState();
    std::shared_lock<std::shared_mutex> lock(state.sslMutex);
    return SetSharedSigalsLocked();
}

bool TLSSocketServer::Connection::SetSharedSigalsLocked()
{
    if (!ssl_) {
        NETSTACK_LOGE("ssl is null");
        return false;
    }
    int number = SSL_get_shared_sigalgs(ssl_, 0, nullptr, nullptr, nullptr, nullptr, nullptr);
    if (!number) {
        NETSTACK_LOGE("SSL_get_shared_sigalgs return value error");
        return false;
    }
    for (int i = 0; i < number; i++) {
        int hash_nid;
        int sign_nid;
        std::string sig_with_md;
        SSL_get_shared_sigalgs(ssl_, i, &sign_nid, &hash_nid, nullptr, nullptr, nullptr);
        switch (sign_nid) {
            case EVP_PKEY_RSA:
                sig_with_md = SIGN_NID_RSA;
                break;
            case EVP_PKEY_RSA_PSS:
                sig_with_md = SIGN_NID_RSA_PSS;
                break;
            case EVP_PKEY_DSA:
                sig_with_md = SIGN_NID_DSA;
                break;
            case EVP_PKEY_EC:
                sig_with_md = SIGN_NID_ECDSA;
                break;
            case NID_ED25519:
                sig_with_md = SIGN_NID_ED;
                break;
            case NID_ED448:
                sig_with_md = SIGN_NID_ED_FOUR_FOUR_EIGHT;
                break;
            default:
                const char *sn = OBJ_nid2sn(sign_nid);
                sig_with_md = (sn != nullptr) ? (std::string(sn) + OPERATOR_PLUS_SIGN) : SIGN_NID_UNDEF_ADD;
        }
        const char *sn_hash = OBJ_nid2sn(hash_nid);
        sig_with_md += (sn_hash != nullptr) ? std::string(sn_hash) : SIGN_NID_UNDEF;
        signatureAlgorithms_.push_back(sig_with_md);
    }
    return true;
}

ssl_st *TLSSocketServer::Connection::GetSSL() const
{
    auto &state = GetConnectionState();
    std::shared_lock<std::shared_mutex> lock(state.sslMutex);
    return ssl_;
}

int TLSSocketServer::Connection::GetLastSslError()
{
    auto &state = GetConnectionState();
    std::shared_lock<std::shared_mutex> lock(state.sslMutex);
    if (state.closing) {
        return SSL_ERROR_ZERO_RETURN;
    }
    return state.lastSslError.load();
}

int TLSSocketServer::Connection::GetSSLError()
{
    auto &state = GetConnectionState();
    std::shared_lock<std::shared_mutex> lock(state.sslMutex);
    if (!ssl_) {
        return TlsSocket::TLS_ERR_SSL_NULL;
    }
    return MakeSslErrorCode(state.lastSslError.load());
}

Socket::NetAddress TLSSocketServer::Connection::GetAddress() const
{
    return address_;
}

Socket::NetAddress TLSSocketServer::Connection::GetLocalAddress() const
{
    return localAddress_;
}

int TLSSocketServer::Connection::GetSocketFd() const
{
    auto &state = GetConnectionState();
    std::lock_guard<std::mutex> lock(state.socketFdMutex);
    return socketFd_;
}

void TLSSocketServer::Connection::SetClientID(int32_t clientID)
{
    clientID_ = clientID;
}

int TLSSocketServer::Connection::GetClientID()
{
    return clientID_;
}

void TLSSocketServer::Connection::MarkRemovedFromServer()
{
    GetConnectionState().isRemovedFromServer = true;
}

bool TLSSocketServer::Connection::IsRemovedFromServer() const
{
    return GetConnectionState().isRemovedFromServer.load();
}

bool TLSSocketServer::Connection::StartTlsAccept(const TlsSocket::TLSConnectOptions &options)
{
    if (!CreatTlsContext()) {
        NETSTACK_LOGE("failed to create tls context");
        return false;
    }
    if (!StartShakingHands(options)) {
        NETSTACK_LOGE("failed to shaking hands");
        return false;
    }
    return true;
}

bool TLSSocketServer::Connection::CreatTlsContext()
{
    auto &state = GetConnectionState();
    std::unique_lock<std::shared_mutex> lock(state.sslMutex);
    tlsContextServerPointer_ = TlsSocket::TLSContextServer::CreateConfiguration(connectionConfiguration_);
    if (!tlsContextServerPointer_) {
        NETSTACK_LOGE("failed to create tls context pointer");
        return false;
    }
    if (!(ssl_ = tlsContextServerPointer_->CreateSsl())) {
        NETSTACK_LOGE("failed to create ssl session");
        return false;
    }
    SSL_set_fd(ssl_, GetSocketFd());
    SSL_set_accept_state(ssl_);
    return true;
}

#if defined(IOS_PLATFORM)
int SSL_accept_with_retry(SSL* ssl)
{
    if (ssl == nullptr) {
        NETSTACK_LOGE("SSL_accept_with_retry: ssl pointer is null");
        return SSL_ERROR_RETURN;
    }

    constexpr int MAX_RETRY = 3;
    constexpr int TIME_OUT_USEC = 300000;
    int retryCount = 0;
    int result = -1;
    while (retryCount < MAX_RETRY) {
        result = SSL_accept(ssl);
        if (result == -1) {
            int ssl_error = SSL_get_error(ssl, result);
            int errorStatus = MakeSslErrorCode(ssl_error);
            if (ssl_error == SSL_ERROR_WANT_READ || ssl_error == SSL_ERROR_WANT_WRITE) {
                retryCount++;
                struct timeval timeOut = {0, TIME_OUT_USEC};
                select(0, nullptr, nullptr, nullptr, &timeOut);
                continue;
            } else {
                NETSTACK_LOGE("SSL connect is error, errno is %{public}d, error info is %{public}s", errorStatus,
                    MakeSSLErrorString(errorStatus).c_str());
                return result;
            }
        } else {
            break;
        }
    }
    return result;
}
#endif

bool TLSSocketServer::Connection::StartShakingHands(const TlsSocket::TLSConnectOptions &options)
{
    auto &state = GetConnectionState();
    std::unique_lock<std::shared_mutex> lock(state.sslMutex);
    if (!ssl_) {
        NETSTACK_LOGE("ssl is null");
        return false;
    }
#if defined(IOS_PLATFORM)
    int result = SSL_accept_with_retry(ssl_);
#else
    int result = SSL_accept(ssl_);
#endif
    if (result == -1) {
        state.lastSslError = SSL_get_error(ssl_, result);
        int errorStatus = MakeSslErrorCode(state.lastSslError.load());
        NETSTACK_LOGE("SSL connect is error, errno is %{public}d, error info is %{public}s", errorStatus,
                      MakeSSLErrorString(errorStatus).c_str());
        return false;
    }

    std::vector<std::string> SslProtocolVer({SSL_get_version(ssl_)});
    connectionConfiguration_.SetProtocol({SslProtocolVer});

    const char *cipherList = SSL_get_cipher_list(ssl_, 0);
    std::string list = (cipherList == NULL) ? "" : cipherList;
    NETSTACK_LOGI("SSL_get_cipher_list: %{public}s", list.c_str());
    connectionConfiguration_.SetCipherSuite(list);
    if (!SetSharedSigalsLocked()) {
        NETSTACK_LOGE("Failed to set sharedSigalgs");
    }
    X509 *peerX509 = SSL_get_peer_certificate(ssl_);
    if (!GetRemoteCertificateFromPeer(peerX509)) {
        NETSTACK_LOGE("Failed to get remote certificate");
    }
    if (peerX509 != nullptr) {
        NETSTACK_LOGE("peer x509Certificates is null");

        if (!SetRemoteCertRawData(peerX509)) {
            NETSTACK_LOGE("Failed to set remote x509 certificata Serialization data");
        }
        TlsSocket::CheckServerIdentity checkServerIdentity = options.GetCheckServerIdentity();
        if (checkServerIdentity) {
            checkServerIdentity(hostName_, {remoteCert_});
        }
    }
    X509_free(peerX509);
    return true;
}

bool TLSSocketServer::Connection::GetRemoteCertificateFromPeer(X509 *peerX509)
{
    if (SSL_get_verify_result(ssl_) == X509_V_OK) {
        NETSTACK_LOGE("SSL_get_verify_result ==X509_V_OK");
    }

    if (peerX509 == nullptr) {
        int resErr = MakeSslErrorCode(GetConnectionState().lastSslError.load());
        NETSTACK_LOGE("open fail errno, errno is %{public}d, error info is %{public}s", resErr,
                      MakeSSLErrorString(resErr).c_str());
        return false;
    }
    BIO *bio = BIO_new(BIO_s_mem());
    if (!bio) {
        NETSTACK_LOGE("TlsSocket::SetRemoteCertificate bio is null");
        return false;
    }
    X509_print(bio, peerX509);
    char data[REMOTE_CERT_LEN] = {0};
    if (!BIO_read(bio, data, REMOTE_CERT_LEN)) {
        NETSTACK_LOGE("BIO_read function returns error");
        BIO_free(bio);
        return false;
    }
    BIO_free(bio);
    remoteCert_ = std::string(data);
    return true;
}

bool TLSSocketServer::Connection::SetRemoteCertRawData(X509 *peerX509)
{
    if (peerX509 == nullptr) {
        NETSTACK_LOGE("peerX509 is null");
        return false;
    }
    int32_t length = i2d_X509(peerX509, nullptr);
    if (length <= 0) {
        NETSTACK_LOGE("Failed to convert peerX509 to der format");
        return false;
    }
    unsigned char *der = nullptr;
    (void)i2d_X509(peerX509, &der);
    TlsSocket::SecureData data(der, length);
    remoteRawData_.data = data;
    OPENSSL_free(der);
    remoteRawData_.encodingFormat = TlsSocket::EncodingFormat::DER;
    return true;
}

void TLSSocketServer::RemoveConnect(int socketFd)
{
    std::unique_lock<std::shared_mutex> its_lock(connectMutex_);
    for (auto it = clientIdConnections_.begin(); it != clientIdConnections_.end(); ++it) {
        if (it->second == nullptr) {
            NETSTACK_LOGE("tlsconnection is nullptr");
            continue;
        }
        if (it->second->GetSocketFd() == socketFd) {
            it->second->MarkRemovedFromServer();
            clientIdConnections_.erase(it);
            break;
        }
    }
}

void TLSSocketServer::RemoveConnectByClientID(int32_t clientId)
{
    // Poll list entries are owned by the poll thread; they are reclaimed by DropFdFromPollList when
    // POLLNVAL/POLLHUP is observed for the closed fd. Do not mutate fds_ from this thread.
    std::unique_lock<std::shared_mutex> its_lock(connectMutex_);
    auto it = clientIdConnections_.find(clientId);
    if (it == clientIdConnections_.end()) {
        return;
    }
    if (it->second != nullptr) {
        it->second->MarkRemovedFromServer();
    }
    clientIdConnections_.erase(it);
}

bool TLSSocketServer::RecvLoop(const std::shared_ptr<Connection> &connection, int socketFd, int index)
{
    char buffer[MAX_BUFFER_SIZE];
    for (;;) {
        int len = connection->Recv(buffer, MAX_BUFFER_SIZE);
        NETSTACK_LOGD("recv message size is %{public}d", len);
        if (len > 0) {
            Socket::SocketRemoteInfo remoteInfo;
            remoteInfo.SetSize(len);
            connection->MakeRemoteInfo(remoteInfo);
            connection->CallOnMessageCallback(socketFd, std::string(buffer, len), remoteInfo);
            fds_[index].events = POLLIN | POLLRDHUP | POLLERR;
            if (!connection->HasPendingSslData()) {
                return connection->IsRemovedFromServer();
            }
            continue;
        }
        if (len == 0) {
            NETSTACK_LOGE("tls connection is closed by peer, clientId: %{public}d, Fd: %{public}d",
                connection->GetClientID(), socketFd);
            connection->CallOnCloseCallback(socketFd);
            // Peer closed the TLS stream: release ssl/fd and mark the connection unusable.
            (void)connection->Close();
            return true;
        }
        int sslErr = connection->GetLastSslError();
        if (sslErr == SSL_ERROR_WANT_READ) {
            fds_[index].events = POLLIN | POLLRDHUP | POLLERR;
            return false;
        }
        if (sslErr == SSL_ERROR_WANT_WRITE) {
            NETSTACK_LOGE("recv needs write retry, clientId: %{public}d, Fd: %{public}d",
                          connection->GetClientID(), socketFd);
            fds_[index].events = POLLIN | POLLRDHUP | POLLERR | POLLOUT;
            return false;
        }
        int resErr = TlsSocket::TlsSocketError::TLS_ERR_SSL_BASE + sslErr;
        NETSTACK_LOGE("recv fail, clientId: %{public}d, Fd: %{public}d, "
            "ssl error is %{public}d, error info is %{public}s",
            connection->GetClientID(), socketFd, resErr, MakeSSLErrorString(resErr).c_str());
        connection->CallOnErrorCallback(resErr, MakeSSLErrorString(resErr));
        connection->CallOnCloseCallback(socketFd);
        // Fatal SSL error: release ssl/fd so later sends fail instead of writing to a dead stream.
        (void)connection->Close();
        return true;
    }
}

bool TLSSocketServer::RecvRemoteInfo(int socketFd, int index)
{
    auto connection = GetConnectionBySlot(index);
    if (connection == nullptr) {
        return DropFdFromPollList(index);
    }
    if (connection->IsRemovedFromServer()) {
        RemoveConnectByClientID(connection->GetClientID());
        return DropFdFromPollList(index);
    }
    int32_t clientId = connection->GetClientID();
    if (!RecvLoop(connection, socketFd, index)) {
        return false;
    }
    RemoveConnectByClientID(clientId);
    return DropFdFromPollList(index);
}

void TLSSocketServer::Connection::CallOnMessageCallback(int32_t socketFd, const std::string &data,
                                                        const Socket::SocketRemoteInfo &remoteInfo)
{
    (void)socketFd;
    bool overflow = false;
    {
        auto &state = GetConnectionState();
        std::lock_guard<std::mutex> lock(state.messageMutex);
        dataCache_->Set(CacheInfo{data, remoteInfo});
        state.cachedCount++;
        state.cachedBytes += data.size();
        if (state.cachedCount > MAX_CACHED_MESSAGE_COUNT || state.cachedBytes > MAX_CACHED_MESSAGE_BYTES) {
            dataCache_->Clear();
            state.cachedCount = 0;
            state.cachedBytes = 0;
            overflow = true;
        }
    }
    if (overflow) {
        HandleMessageCacheOverflow();
        return;
    }
    DrainMessageCache();
}

void TLSSocketServer::Connection::HandleMessageCacheOverflow()
{
    MarkRemovedFromServer();
    CallOnErrorCallback(TlsSocket::TlsSocketError::TLS_ERR_SYS_BASE + ENOBUFS,
                        "message cache overflow, connection closed");
    int32_t socketFd = GetSocketFd();
    (void)Close();
    CallOnCloseCallback(socketFd);
}

void TLSSocketServer::Connection::DeliverPendingMessages(const std::deque<CacheInfo> &pending,
                                                         const OnMessageCallback &callback, int32_t socketFd)
{
    if (socketFd < 0) {
        if (!pending.empty()) {
            NETSTACK_LOGE("drop %{public}d cached messages for invalid socketFd %{public}d",
                          static_cast<int>(pending.size()), socketFd);
        }
        return;
    }
    auto &state = GetConnectionState();
    for (const auto &cache : pending) {
        if (state.closing.load() || IsRemovedFromServer()) {
            break;
        }
        callback(socketFd, cache.data, cache.remoteInfo);
    }
}

void TLSSocketServer::Connection::DrainMessageCache()
{
    auto &state = GetConnectionState();
    for (;;) {
        std::deque<CacheInfo> pending;
        OnMessageCallback callback = nullptr;
        int32_t socketFd = -1;
        {
            std::lock_guard<std::mutex> lock(state.messageMutex);
            if (state.drainingMessage || !onMessageCallback_) {
                // Keep messages cached until a listener registers; Set() reports overflow instead of dropping.
                return;
            }
            state.drainingMessage = true;
            callback = onMessageCallback_;
            socketFd = GetSocketFd();
            CacheInfo cache;
            while (dataCache_->TryGet(cache)) {
                state.cachedCount--;
                state.cachedBytes -= cache.data.size();
                pending.push_back(std::move(cache));
            }
        }
        DeliverPendingMessages(pending, callback, socketFd);
        {
            std::lock_guard<std::mutex> lock(state.messageMutex);
            state.drainingMessage = false;
            if (state.closing.load() || IsRemovedFromServer()) {
                dataCache_->Clear();
                state.cachedCount = 0;
                state.cachedBytes = 0;
                return;
            }
            if (dataCache_->IsEmpty()) {
                return;
            }
        }
    }
}

void TLSSocketServer::AddConnect(int socketFd, std::shared_ptr<Connection> connection)
{
    std::unique_lock<std::shared_mutex> its_lock(connectMutex_);
    clientIdConnections_[connection->GetClientID()] = connection;
}

void TLSSocketServer::Connection::CallOnCloseCallback(const int32_t socketFd)
{
    OnCloseCallback CallBackfunc = nullptr;
    {
        auto &state = GetConnectionState();
        std::lock_guard<std::mutex> lock(state.callbackMutex);
        if (!onCloseCallback_) {
            return;
        }
        if (state.closeCallbackCalled.exchange(true)) {
            return;
        }
        CallBackfunc = onCloseCallback_;
    }

    if (CallBackfunc) {
        CallBackfunc(socketFd);
    }
}

void TLSSocketServer::CallOnConnectCallback(const int32_t socketFd)
{
    OnConnectCallback CallBackfunc = nullptr;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (onConnectCallback_) {
            CallBackfunc = onConnectCallback_;
        }
    }

    if (CallBackfunc) {
        CallBackfunc(socketFd);
    } else {
        NETSTACK_LOGE("CallOnConnectCallback  fun === null");
    }
}

bool TLSSocketServer::GetTlsConnectionLocalAddress(int acceptSockFD, Socket::NetAddress &localAddress)
{
    struct sockaddr_storage addr{};
    socklen_t addrLen = sizeof(addr);
    if (getsockname(acceptSockFD, (struct sockaddr *)&addr, &addrLen) < 0) {
        if (acceptSockFD > 0) {
            CallOnErrorCallback(errno, strerror(errno));
            return false;
        }
    }
    char ipStr[INET6_ADDRSTRLEN] = {0};
    if (addr.ss_family == AF_INET) {
        auto *addr_in = (struct sockaddr_in *)&addr;
        inet_ntop(AF_INET, &addr_in->sin_addr, ipStr, sizeof(ipStr));
        localAddress.SetFamilyBySaFamily(AF_INET);
        localAddress.SetRawAddress(ipStr);
        localAddress.SetPort(ntohs(addr_in->sin_port));
    } else if (addr.ss_family == AF_INET6) {
        auto *addr_in6 = (struct sockaddr_in6 *)&addr;
        inet_ntop(AF_INET6, &addr_in6->sin6_addr, ipStr, sizeof(ipStr));
        localAddress.SetFamilyBySaFamily(AF_INET6);
        localAddress.SetRawAddress(ipStr);
        localAddress.SetPort(ntohs(addr_in6->sin6_port));
    }
    return true;
}

void TLSSocketServer::ProcessTcpAccept(const TlsSocket::TLSConnectOptions &tlsListenOptions, int clientID)
{
    struct sockaddr_in clientAddress;
    socklen_t clientAddrLength = sizeof(clientAddress);
    int connectFD = accept(listenSocketFd_, (struct sockaddr *)&clientAddress, &clientAddrLength);
    if (connectFD < 0) {
        int resErr = ConvertErrno();
        NETSTACK_LOGE("Server accept new client ERROR");
        CallOnErrorCallback(resErr, MakeErrnoString());
        return;
    }
    NETSTACK_LOGI("Server accept new client SUCCESS");
    NETSTACK_FDSAN_EXCHANGE(connectFD, NETSTACK_FDSAN_TAG);
    std::shared_ptr<Connection> connection = std::make_shared<Connection>();
    Socket::NetAddress netAddress;
    Socket::NetAddress localAddress;
    char clientIp[INET6_ADDRSTRLEN] = {0};
    inet_ntop(address_.GetSaFamily(), &clientAddress.sin_addr, clientIp, INET_ADDRSTRLEN);
    int clientPort = ntohs(clientAddress.sin_port);
    netAddress.SetRawAddress(clientIp);
    netAddress.SetPort(clientPort);
    netAddress.SetFamilyBySaFamily(address_.GetSaFamily());
    connection->SetAddress(netAddress);
    if (!GetTlsConnectionLocalAddress(connectFD, localAddress)) {
        shutdown(connectFD, SHUT_RDWR);
        NETSTACK_FDSAN_CLOSE(connectFD, NETSTACK_FDSAN_TAG);
        NETSTACK_LOGE("GetTlsConnectionLocalAddress");
        return;
    }
    connection->SetLocalAddress(localAddress);
    SetTlsConnectionSecureOptions(tlsListenOptions, clientID, connectFD, connection);
}
void TLSSocketServer::SetTlsConnectionSecureOptions(const TlsSocket::TLSConnectOptions &tlsListenOptions, int clientID,
                                                    int connectFD, std::shared_ptr<Connection> &connection)
{
    connection->SetClientID(clientID);
    auto res = connection->TlsAcceptToHost(connectFD, tlsListenOptions);
    if (!res) {
        int resErr = connection->GetSSLError();
        NETSTACK_LOGE("setTlsConnectionSecureOptions error is %{public}d %{public}d", resErr, errno);
        CallOnErrorCallback(resErr, MakeSSLErrorString(resErr));
        return;
    }
    if (g_userCounter >= USER_LIMIT) {
        const std::string info = "Too many users!";
        connection->Send(info);
        connection->Close();
        NETSTACK_LOGE("Too many users");
        if (connection->GetSocketFd() != -1) {
            shutdown(connectFD, SHUT_RDWR);
            NETSTACK_FDSAN_CLOSE(connectFD, NETSTACK_FDSAN_TAG);
        }
        CallOnErrorCallback(-1, "Too many users");
        return;
    }
    g_userCounter++;
    fds_[g_userCounter].fd = connectFD;
#if defined(CROSS_PLATFORM)
    fds_[g_userCounter].events = POLLIN | POLLERR;
#else
    fds_[g_userCounter].events = POLLIN | POLLRDHUP | POLLERR;
#endif
    fds_[g_userCounter].revents = 0;
    SetSlotClientId(g_userCounter, clientID);
    AddConnect(connectFD, connection);
    CallOnConnectCallback(clientID);
    NETSTACK_LOGI("New client come in, fd is %{public}d", connectFD);
}

void TLSSocketServer::InitPollList(const int &listendFd)
{
    fds_[0].fd = listendFd;
    fds_[0].events = POLLIN | POLLERR;
    fds_[0].revents = 0;
}

bool TLSSocketServer::DropFdFromPollList(int &fd_index)
{
    if (g_userCounter < 0) {
        NETSTACK_LOGE("g_userCounter = %{public}d", g_userCounter.load());
        return true;
    }
    if (fd_index == 0) {
        // index 0 is for listen only
        fds_[0].fd = -1;
        fds_[0].events = 0;
        SetSlotClientId(0, 0);
        NETSTACK_LOGI("drop listenFd from poll List, g_userCounter = %{public}d", g_userCounter.load());
    } else {
        // remove the fd_index, and insert the last index
        int tailIndex = g_userCounter.load();
        fds_[fd_index].fd = fds_[tailIndex].fd;
        fds_[tailIndex].fd = -1;
        fds_[tailIndex].events = 0;
        fd_index--;
        g_userCounter--;
        // The moved connection keeps its own clientId; the slot mapping is rebuilt from the
        // connection table so it can never point at a different connection.
        RebindSlotClientId(fd_index + 1);
        SetSlotClientId(tailIndex, 0);
        NETSTACK_LOGI("drop clientFd from poll List, g_userCounter = %{public}d", g_userCounter.load());
    }
    for (int i = 0; i < g_userCounter + 1; ++i) {
        if (fds_[i].fd > 0) {
            return false;
        }
    }
    return true;
}

int32_t TLSSocketServer::GetSlotClientId(int index) const
{
    if (index < 0 || index > USER_LIMIT) {
        return 0;
    }
    std::lock_guard<std::mutex> lock(g_slotMutex);
    auto it = g_slotClientIds.find(this);
    if (it == g_slotClientIds.end() || static_cast<size_t>(index) >= it->second.size()) {
        return 0;
    }
    return it->second[index];
}

void TLSSocketServer::SetSlotClientId(int index, int32_t clientId)
{
    if (index < 0 || index > USER_LIMIT) {
        return;
    }
    std::lock_guard<std::mutex> lock(g_slotMutex);
    auto &slots = g_slotClientIds[this];
    if (slots.size() <= static_cast<size_t>(index)) {
        slots.resize(USER_LIMIT + 1, 0);
    }
    slots[index] = clientId;
}

std::shared_ptr<TLSSocketServer::Connection> TLSSocketServer::GetConnectionBySlot(int index)
{
    if (index <= 0 || index > USER_LIMIT) {
        return nullptr;
    }
    int32_t clientId = GetSlotClientId(index);
    if (clientId <= 0) {
        return nullptr;
    }
    auto connection = GetConnectionByClientID(clientId);
    if (connection == nullptr) {
        return nullptr;
    }
    if (connection->GetSocketFd() != fds_[index].fd) {
        return nullptr;
    }
    return connection;
}

void TLSSocketServer::RebindSlotClientId(int index)
{
    int fd = fds_[index].fd;
    if (fd < 0) {
        SetSlotClientId(index, 0);
        return;
    }
    std::shared_lock<std::shared_mutex> lock(connectMutex_);
    for (const auto &item : clientIdConnections_) {
        if (item.second == nullptr || item.second->IsRemovedFromServer()) {
            continue;
        }
        if (item.second->GetSocketFd() == fd) {
            SetSlotClientId(index, item.first);
            return;
        }
    }
    SetSlotClientId(index, 0);
}

void TLSSocketServer::NotifyRcvThdExit()
{
    std::unique_lock<std::mutex> lock(sockRcvThdMtx_);
    sockRcvExit_ = true;
    sockRcvThdCon_.notify_one();
    NETSTACK_LOGI("recv thread exit");
}

void TLSSocketServer::WaitForRcvThdExit()
{
    std::unique_lock<std::mutex> lock(sockRcvThdMtx_);
    sockRcvThdCon_.wait(lock, [this]() { return sockRcvExit_; });
}

int TLSSocketServer::GetPollErrorCode(int fd, uint16_t revents)
{
    if (revents & POLLNVAL) {
        return EBADF;
    }
    if (!(revents & POLLERR)) {
        return 0;
    }
    int soError = 0;
    socklen_t soLen = sizeof(soError);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &soLen) == 0 && soError != 0) {
        return soError;
    }
    return EIO;
}

bool TLSSocketServer::HandlePollError(int index)
{
    int fd = fds_[index].fd;
    auto connection = GetConnectionBySlot(index);
    if (connection == nullptr) {
        connection = GetConnectionBySocketFd(fd);
    }
    if (connection != nullptr) {
        uint16_t revents = static_cast<uint16_t>(fds_[index].revents);
        int errCode = GetPollErrorCode(fd, revents);
        if (errCode != 0) {
            connection->CallOnErrorCallback(TlsSocket::TlsSocketError::TLS_ERR_SYS_BASE + errCode,
                                            strerror(errCode));
        }
        connection->CallOnCloseCallback(fd);
        // Release the connection resources even when the slot mapping could not resolve it.
        (void)connection->Close();
        RemoveConnectByClientID(connection->GetClientID());
    }
    return DropFdFromPollList(index);
}

bool TLSSocketServer::HandleClientPollEvent(int index)
{
    uint16_t revents = static_cast<uint16_t>(fds_[index].revents);
    if (revents & POLLIN) {
        return RecvRemoteInfo(fds_[index].fd, index);
    }
#if !defined(CROSS_PLATFORM)
    if (revents & (POLLRDHUP | POLLERR | POLLNVAL | POLLHUP)) {
        return HandlePollError(index);
    }
#else
    if (revents & (POLLERR | POLLNVAL | POLLHUP)) {
        return HandlePollError(index);
    }
#endif
    if (revents & POLLOUT) {
        return RecvRemoteInfo(fds_[index].fd, index);
    }
    return false;
}

void TLSSocketServer::PollLoop(const TlsSocket::TLSConnectOptions &tlsListenOptions)
{
    InitPollList(listenSocketFd_);
    bool exitLoop = false;
    while (isRunning_.load() && !exitLoop) {
        int ret = poll(fds_, g_userCounter + 1, POLL_WAIT_TIME);
        if (ret < 0) {
            int resErr = ConvertErrno();
            NETSTACK_LOGE("Poll ERROR");
            CallOnErrorCallback(resErr, MakeErrnoString());
            break;
        }
        if (ret == 0) {
            continue;
        }
        for (int i = 0; i < g_userCounter + 1; ++i) {
            if (fds_[i].fd == listenSocketFd_ && (static_cast<uint16_t>(fds_[i].revents) & POLLIN)) {
                ProcessTcpAccept(tlsListenOptions, AllocateClientId(this));
            } else if (fds_[i].revents != 0) {
                exitLoop = HandleClientPollEvent(i);
            }
            if (exitLoop) {
                break;
            }
        }
    }
    isRunning_ = false;
}

void TLSSocketServer::PollThread(const TlsSocket::TLSConnectOptions &tlsListenOptions)
{
    int on = 1;
    isRunning_ = true;
    ioctl(listenSocketFd_, FIONBIO, (char *)&on);
    NETSTACK_LOGI("PollThread  start working %{public}d", isRunning_.load());
    std::thread thread_([this, tlsOption = tlsListenOptions]() {
#if defined(MAC_PLATFORM) || defined(IOS_PLATFORM)
        pthread_setname_np(TLS_SOCKET_SERVER_READ);
#else
        pthread_setname_np(pthread_self(), TLS_SOCKET_SERVER_READ);
#endif
        PollLoop(tlsOption);
        isRunning_ = false;
        NotifyRcvThdExit();
    });
    thread_.detach();
}
} // namespace TlsSocketServer
} // namespace NetStack
} // namespace OHOS
