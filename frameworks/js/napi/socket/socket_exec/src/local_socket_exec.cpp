/*
 * Copyright (c) 2023-2024 Huawei Device Co., Ltd.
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

#include "local_socket_exec.h"

#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>

#if defined(MAC_PLATFORM) || defined(IOS_PLATFORM)
#include <chrono>
#endif

#include "context_key.h"
#include "napi_utils.h"
#include "netstack_log.h"
#include "securec.h"
#include "socket_async_work.h"
#include "socket_module.h"
#include "module_template.h"

#ifndef EPOLLIN
#define EPOLLIN 0x001
#endif

namespace {
constexpr int BACKLOG = 32;

constexpr int DEFAULT_BUFFER_SIZE = 8192;

constexpr int MAX_SOCKET_BUFFER_SIZE = 262144;

constexpr int DEFAULT_POLL_TIMEOUT_MS = 500;

constexpr int UNKNOW_ERROR = -1;

constexpr int NO_MEMORY = -2;

#if defined(MAC_PLATFORM) || defined(IOS_PLATFORM)
constexpr int MAX_CLIENTS = 1024;

constexpr int DUP_RETRY_INTERVAL_MS = 100;
#endif

constexpr int ERRNO_BAD_FD = 9;

constexpr int SYSTEM_INTERNAL_ERROR = -998;

constexpr int DEFAULT_TIMEOUT_MS = 20000;

constexpr int UNIT_CONVERSION_1000 = 1000; // multiples of conversion between units

constexpr char LOCAL_SOCKET_CONNECTION[] = "LocalSocketConnection";

constexpr char LOCAL_SOCKET_SERVER_HANDLE_CLIENT[] = "OS_NET_LSAcc";

constexpr char LOCAL_SOCKET_SERVER_ACCEPT_RECV_DATA[] = "OS_NET_LSAccRD";

constexpr char LOCAL_SOCKET_CONNECT[] = "OS_NET_LSCon";
} // namespace

namespace OHOS::NetStack::Socket::LocalSocketExec {
struct MsgWithLocalRemoteInfo {
    MsgWithLocalRemoteInfo() = delete;
    MsgWithLocalRemoteInfo(void *d, size_t length, const std::string &path) : data(d), len(length)
    {
        remoteInfo.SetAddress(path);
    }
    ~MsgWithLocalRemoteInfo()
    {
        if (data) {
            free(data);
        }
    }
    void *data = nullptr;
    size_t len = 0;
    LocalSocketRemoteInfo remoteInfo;
};

// LCOV_EXCL_START
void LocalSocketServerConnectionFinalize(napi_env, void *data, void *)
{
    NETSTACK_LOGI("localsocket connection is finalized");
    auto sharedManager = reinterpret_cast<std::shared_ptr<EventManager> *>(data);
    if (sharedManager != nullptr && *sharedManager != nullptr) {
        auto manager = *sharedManager;
        {
            std::unique_lock<std::shared_mutex> lock(manager->GetDataMutex());
            LocalSocketConnectionData *connectData = reinterpret_cast<LocalSocketConnectionData *>(manager->GetData());
            if (connectData != nullptr) {
                manager->SetData(nullptr);
                auto serverManager = connectData->serverManager_;
                if (serverManager != nullptr) {
                    serverManager->RemoveEventManager(connectData->clientId_);
                    serverManager->RemoveAccept(connectData->clientId_);
                }
                delete connectData;
                connectData = nullptr;
            }
        }
        delete sharedManager;
    }
}

napi_value NewInstanceWithConstructor(napi_env env, napi_callback_info info, napi_value jsConstructor,
                                      LocalSocketConnectionData *data)
{
    napi_value result = nullptr;
    napi_status status = napi_new_instance(env, jsConstructor, 0, nullptr, &result);
    if (status != napi_ok || result == nullptr || data->serverManager_ == nullptr) {
        NETSTACK_LOGE("napi_new_instance failed");
        delete data;
        return NapiUtils::GetUndefined(env);
    }

    auto sharedManager = new std::shared_ptr<EventManager>();
    auto manager = std::make_shared<EventManager>();
    *sharedManager = manager;
    manager->SetData(reinterpret_cast<void *>(data));
    data->serverManager_->AddEventManager(data->clientId_, manager);
    manager->CreateEventReference(env, result);
    napi_status wrapStatus = napi_wrap(env, result, reinterpret_cast<void *>(sharedManager),
        LocalSocketServerConnectionFinalize, nullptr, nullptr);
    if (wrapStatus != napi_ok) {
        NETSTACK_LOGE("napi_wrap failed, status: %{public}d", wrapStatus);
        data->serverManager_->RemoveEventManager(data->clientId_);
        manager->DeleteEventReference(env);
        delete data;
        delete sharedManager;
        return NapiUtils::GetUndefined(env);
    }
    ModuleTemplate::SetWrappedObjectTypeTag(env, result, ModuleTemplate::WrappedObjectType::SHARED_MANAGER);
    return result;
}
// LCOV_EXCL_STOP

napi_value ConstructLocalSocketConnection(napi_env env, napi_callback_info info, LocalSocketConnectionData *data)
{
    std::initializer_list<napi_property_descriptor> properties = {
        DECLARE_NAPI_FUNCTION(SocketModuleExports::LocalSocketConnection::FUNCTION_SEND,
                              SocketModuleExports::LocalSocketConnection::Send),
        DECLARE_NAPI_FUNCTION(SocketModuleExports::LocalSocketConnection::FUNCTION_CLOSE,
                              SocketModuleExports::LocalSocketConnection::Close),
        DECLARE_NAPI_FUNCTION(SocketModuleExports::LocalSocketConnection::FUNCTION_GET_SOCKET_FD,
                              SocketModuleExports::LocalSocketConnection::GetSocketFd),
        DECLARE_NAPI_FUNCTION(SocketModuleExports::LocalSocketConnection::FUNCTION_ON,
                              SocketModuleExports::LocalSocketConnection::On),
        DECLARE_NAPI_FUNCTION(SocketModuleExports::LocalSocketConnection::FUNCTION_OFF,
                              SocketModuleExports::LocalSocketConnection::Off),
    };

    auto constructor = [](napi_env env, napi_callback_info info) -> napi_value {
        napi_value thisVal = nullptr;
        NAPI_CALL(env, napi_get_cb_info(env, info, nullptr, nullptr, &thisVal, nullptr));
        return thisVal;
    };

    napi_property_descriptor descriptors[properties.size()];
    std::copy(properties.begin(), properties.end(), descriptors);

    napi_value jsConstructor = nullptr;
    napi_define_class(env, LOCAL_SOCKET_CONNECTION, NAPI_AUTO_LENGTH, constructor, nullptr, properties.size(),
                      descriptors, &jsConstructor);

    if (jsConstructor != nullptr) {
        auto clientId = data->clientId_;
        napi_value result = NewInstanceWithConstructor(env, info, jsConstructor, data);
        NapiUtils::SetInt32Property(env, result, SocketModuleExports::LocalSocketConnection::PROPERTY_CLIENT_ID,
                                    clientId);
        return result;
    }
    delete data;
    return NapiUtils::GetUndefined(env);
}

static napi_value MakeLocalSocketConnectionMessage(napi_env env, void *para)
{
    auto pData = reinterpret_cast<LocalSocketConnectionData *>(para);
    napi_callback_info info = nullptr;
    return ConstructLocalSocketConnection(env, info, pData);
}

static napi_value MakeJsLocalSocketMessageParam(napi_env env, napi_value msgBuffer, MsgWithLocalRemoteInfo *msg)
{
    napi_value obj = NapiUtils::CreateObject(env);
    if (NapiUtils::GetValueType(env, obj) != napi_object) {
        return nullptr;
    }
    if (NapiUtils::ValueIsArrayBuffer(env, msgBuffer)) {
        NapiUtils::SetNamedProperty(env, obj, KEY_MESSAGE, msgBuffer);
    }
    NapiUtils::SetStringPropertyUtf8(env, obj, KEY_ADDRESS, msg->remoteInfo.GetAddress());
    NapiUtils::SetUint32Property(env, obj, KEY_SIZE, msg->len);
    return obj;
}

static napi_value MakeLocalSocketMessage(napi_env env, const std::shared_ptr<EventManager> &manager)
{
    auto *msg = reinterpret_cast<MsgWithLocalRemoteInfo *>(manager->GetQueueData());
    auto deleter = [](const MsgWithLocalRemoteInfo *p) { delete p; };
    std::unique_ptr<MsgWithLocalRemoteInfo, decltype(deleter)> handler(msg, deleter);
    if (msg == nullptr || msg->data == nullptr || msg->len == 0) {
        NETSTACK_LOGE("msg or msg->data or msg->len is invalid");
        return NapiUtils::GetUndefined(env);
    }
    void *dataHandle = nullptr;
    napi_value msgBuffer = NapiUtils::CreateArrayBuffer(env, msg->len, &dataHandle);
    if (dataHandle == nullptr || !NapiUtils::ValueIsArrayBuffer(env, msgBuffer)) {
        return NapiUtils::GetUndefined(env);
    }
    int result = memcpy_s(dataHandle, msg->len, msg->data, msg->len);
    if (result != EOK) {
        NETSTACK_LOGE("memcpy err, res: %{public}d, len: %{public}zu", result, msg->len);
        return NapiUtils::GetUndefined(env);
    }
    return MakeJsLocalSocketMessageParam(env, msgBuffer, msg);
}

static bool OnRecvLocalSocketMessage(const std::shared_ptr<EventManager> &manager,
    void *data, size_t len, const std::string &path)
{
    if (manager == nullptr || data == nullptr || len == 0) {
        NETSTACK_LOGE("manager or data or len is invalid");
        return false;
    }
    if (!manager->HasEventListener(EVENT_MESSAGE)) {
        NETSTACK_LOGE("no message listener, drop data");
        return false;
    }
    MsgWithLocalRemoteInfo *msg = new MsgWithLocalRemoteInfo(data, len, path);
    manager->SetQueueData(reinterpret_cast<void *>(msg));
    manager->EmitByUvWithoutCheckShared(EVENT_MESSAGE, nullptr,
        ModuleTemplate::CallbackTemplateWithSharedManager<MakeLocalSocketMessage>);
    return true;
}

static bool PollFd(pollfd *fds, nfds_t num, int timeout)
{
    int ret = poll(fds, num, timeout);
    if (ret == -1) {
        NETSTACK_LOGE("poll to send failed, socket is %{public}d, errno is %{public}d", fds->fd, errno);
        return false;
    }
    if (ret == 0) {
        NETSTACK_LOGE("poll to send timeout, socket is %{public}d, timeout is %{public}d", fds->fd, timeout);
        return false;
    }
    return true;
}

static int ConfirmSocketTimeoutMs(int sock, int type, int defaultValue)
{
    timeval timeout;
    socklen_t optlen = sizeof(timeout);
    if (getsockopt(sock, SOL_SOCKET, type, reinterpret_cast<void *>(&timeout), &optlen) < 0) {
        NETSTACK_LOGE("get timeout failed, type: %{public}d, sock: %{public}d, errno: %{public}d", type, sock, errno);
        return defaultValue;
    }
    auto socketTimeoutMs = timeout.tv_sec * UNIT_CONVERSION_1000 + timeout.tv_usec / UNIT_CONVERSION_1000;
    return socketTimeoutMs == 0 ? defaultValue : socketTimeoutMs;
}

static bool PollSendData(int sock, const char *data, size_t size, sockaddr *addr, socklen_t addrLen)
{
    int bufferSize = DEFAULT_BUFFER_SIZE;
    int opt = 0;
    socklen_t optLen = sizeof(opt);
    if (getsockopt(sock, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<void *>(&opt), &optLen) >= 0 && opt > 0) {
        bufferSize = opt;
    }
    int sockType = 0;
    optLen = sizeof(sockType);
    if (getsockopt(sock, SOL_SOCKET, SO_TYPE, reinterpret_cast<void *>(&sockType), &optLen) < 0) {
        NETSTACK_LOGI("get sock opt sock type failed, socket is %{public}d, errno is %{public}d", sock, errno);
        return false;
    }

    auto curPos = data;
    size_t leftSize = size;
    nfds_t num = 1;
    pollfd fds[1] = {{0}};
    fds[0].fd = sock;
    fds[0].events = static_cast<short>(POLLOUT);

    int sendTimeoutMs = ConfirmSocketTimeoutMs(sock, SO_SNDTIMEO, DEFAULT_TIMEOUT_MS);
    while (leftSize > 0) {
        if (!PollFd(fds, num, sendTimeoutMs)) {
            if (errno != EINTR) {
                return false;
            }
        }
        size_t sendSize = (sockType == SOCK_STREAM ? leftSize : std::min<size_t>(leftSize, bufferSize));
        auto sendLen = sendto(sock, curPos, sendSize, 0, addr, addrLen);
        if (sendLen < 0) {
            if (errno == EAGAIN || errno == EINTR) {
                continue;
            }
            NETSTACK_LOGE("send failed, socket is %{public}d, errno is %{public}d", sock, errno);
            return false;
        }
        if (sendLen == 0) {
            break;
        }
        curPos += sendLen;
        leftSize -= sendLen;
    }

    if (leftSize != 0) {
        NETSTACK_LOGE("send not complete, socket is %{public}d, errno is %{public}d", sock, errno);
        return false;
    }
    return true;
}

static bool LocalSocketSendEvent(LocalSocketSendContext *context)
{
    if (context == nullptr) {
        return false;
    }
    int sockFd = context->GetSocketFd();
    if (sockFd < 0) {
        context->SetErrorCode(EBADF);
        return false;
    }
    int sendFd = dup(sockFd);
    // LCOV_EXCL_START
    if (sendFd < 0) {
        int err = errno;
        NETSTACK_LOGE("dup fd failed, fd: %{public}d, errno: %{public}d", sockFd, err);
        context->SetErrorCode(err);
        return false;
    }
    // LCOV_EXCL_STOP
    NETSTACK_FDSAN_EXCHANGE(sendFd, NETSTACK_FDSAN_TAG);
    if (!PollSendData(sendFd, context->GetOptionsRef().GetBufferRef().c_str(),
                      context->GetOptionsRef().GetBufferRef().size(), nullptr, 0)) {
        int err = errno;
        NETSTACK_LOGE("send failed, socket is %{public}d, errno: %{public}d", sockFd, err);
        NETSTACK_FDSAN_CLOSE(sendFd, NETSTACK_FDSAN_TAG);
        context->SetErrorCode(err);
        return false;
    }
    NETSTACK_FDSAN_CLOSE(sendFd, NETSTACK_FDSAN_TAG);
    return true;
}

static napi_value MakeError(napi_env env, void *errCode)
{
    auto code = reinterpret_cast<int32_t *>(errCode);
    auto deleter = [](const int32_t *p) { delete p; };
    std::unique_ptr<int32_t, decltype(deleter)> handler(code, deleter);

    napi_value err = NapiUtils::CreateObject(env);
    if (NapiUtils::GetValueType(env, err) != napi_object) {
        return NapiUtils::GetUndefined(env);
    }
    NapiUtils::SetInt32Property(env, err, KEY_ERROR_CODE, *code);
    return err;
}

static napi_value MakeClose(napi_env env, void *data)
{
    (void)data;
    napi_value obj = NapiUtils::CreateObject(env);
    if (NapiUtils::GetValueType(env, obj) != napi_object) {
        return NapiUtils::GetUndefined(env);
    }

    return obj;
}

class LocalSocketMessageCallback {
public:
    LocalSocketMessageCallback() = delete;

    ~LocalSocketMessageCallback() = default;

    explicit LocalSocketMessageCallback(const std::shared_ptr<EventManager> &manager, const std::string &path = "")
        : manager_(manager), socketPath_(path)
    {
    }

    void OnError(int err) const
    {
        if (manager_ != nullptr && manager_->HasEventListener(EVENT_ERROR)) {
            manager_->EmitByUvWithoutCheckShared(EVENT_ERROR, new int(err),
                ModuleTemplate::CallbackTemplate<MakeError>);
        }
    }

    void OnCloseMessage(const std::shared_ptr<EventManager> &manager) const
    {
        if (manager == nullptr && manager_ != nullptr) {
            manager_->EmitByUvWithoutCheckShared(EVENT_CLOSE, nullptr, ModuleTemplate::CallbackTemplate<MakeClose>);
        } else if (manager != nullptr) {
            manager->EmitByUvWithoutCheckShared(EVENT_CLOSE, nullptr, ModuleTemplate::CallbackTemplate<MakeClose>);
        }
    }

    bool OnMessage(void *data, size_t dataLen) const
    {
        return OnRecvLocalSocketMessage(manager_, data, dataLen, socketPath_);
    }

    bool OnMessage(const std::shared_ptr<EventManager> &manager, void *data, size_t len) const
    {
        return OnRecvLocalSocketMessage(manager, data, len, socketPath_);
    }

    void OnLocalSocketConnectionMessage(int clientId, LocalSocketServerManager *serverManager) const
    {
        if (manager_ != nullptr && manager_->HasEventListener(EVENT_CONNECT)) {
            LocalSocketConnectionData *data = new (std::nothrow) LocalSocketConnectionData(clientId, serverManager);
            if (data != nullptr) {
                manager_->EmitByUvWithoutCheckShared(EVENT_CONNECT, data,
                    ModuleTemplate::CallbackTemplate<MakeLocalSocketConnectionMessage>);
            }
        }
    }

    std::shared_ptr<EventManager> GetSharedEventManager() const
    {
        return manager_;
    }

    std::shared_ptr<EventManager> manager_ = nullptr;

private:
    std::string socketPath_;
};

static bool SetSocketBufferSize(int sockfd, int type, uint32_t size)
{
    if (size > MAX_SOCKET_BUFFER_SIZE) {
        NETSTACK_LOGE("invalid socket buffer size: %{public}u", size);
        return false;
    }
    if (setsockopt(sockfd, SOL_SOCKET, type, reinterpret_cast<void *>(&size), sizeof(size)) < 0) {
        NETSTACK_LOGE("localsocket set sock size failed, sock: %{public}d, type: %{public}d, size: %{public}u, size",
                      sockfd, type, size);
        return false;
    }
    return true;
}

static bool SetLocalSocketOptions(int sockfd, const LocalExtraOptions &options)
{
    if (options.AlreadySetRecvBufSize()) {
        uint32_t recvBufSize = options.GetReceiveBufferSize();
        if (!SetSocketBufferSize(sockfd, SO_RCVBUF, recvBufSize)) {
            return false;
        }
    }
    if (options.AlreadySetSendBufSize()) {
        uint32_t sendBufSize = options.GetSendBufferSize();
        if (!SetSocketBufferSize(sockfd, SO_SNDBUF, sendBufSize)) {
            return false;
        }
    }
    if (options.AlreadySetTimeout()) {
        uint32_t timeMs = options.GetSocketTimeout();
        timeval timeout = {timeMs / UNIT_CONVERSION_1000, (timeMs % UNIT_CONVERSION_1000) * UNIT_CONVERSION_1000};
        if (setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<void *>(&timeout), sizeof(timeout)) < 0) {
            NETSTACK_LOGE("localsocket setsockopt error, SO_RCVTIMEO, fd: %{public}d", sockfd);
            return false;
        }
        if (setsockopt(sockfd, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<void *>(&timeout), sizeof(timeout)) < 0) {
            NETSTACK_LOGE("localsocket setsockopt error, SO_SNDTIMEO, fd: %{public}d", sockfd);
            return false;
        }
    }
    return true;
}

// LCOV_EXCL_START
static void SetSocketDefaultBufferSize(int sockfd, LocalSocketServerManager *mgr)
{
    if (mgr == nullptr) {
        NETSTACK_LOGE("mgr is nullptr");
        return;
    }
    std::lock_guard<std::mutex> lock(mgr->clientMutex_);
    uint32_t recvSize = DEFAULT_BUFFER_SIZE;
    if (mgr->alreadySetExtraOptions_ && mgr->extraOptions_.AlreadySetRecvBufSize()) {
        recvSize = mgr->extraOptions_.GetReceiveBufferSize();
    }
    SetSocketBufferSize(sockfd, SO_RCVBUF, recvSize);
    uint32_t sendSize = DEFAULT_BUFFER_SIZE;
    if (mgr->alreadySetExtraOptions_ && mgr->extraOptions_.AlreadySetSendBufSize()) {
        sendSize = mgr->extraOptions_.GetSendBufferSize();
    }
    SetSocketBufferSize(sockfd, SO_SNDBUF, sendSize);
}
// LCOV_EXCL_STOP

static int ConfirmBufferSize(int sock)
{
    int bufferSize = DEFAULT_BUFFER_SIZE;
    int opt = 0;
    socklen_t optLen = sizeof(opt);
    if (getsockopt(sock, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<void *>(&opt), &optLen) >= 0 && opt > 0) {
        bufferSize = opt;
    }
    return bufferSize;
}

static inline void RecvInErrorCondition(int reason, int clientId, const LocalSocketMessageCallback &callback,
                                        LocalSocketServerManager *serverManager)
{
    callback.OnError(reason);
    serverManager->RemoveAccept(clientId);
}

#if defined(MAC_PLATFORM) || defined(IOS_PLATFORM)
static void LocalSocketServerRecvHandler(int connectFd, LocalSocketServerManager *serverManager,
                                         const LocalSocketMessageCallback &callback, const std::string &path)
{
    serverManager->IncreaseThreadCounts();
    int clientId = serverManager->AddAccept(connectFd);
    {
        std::lock_guard<std::mutex> lock(serverManager->clientMutex_);
        if (serverManager->alreadySetExtraOptions_) {
            SetLocalSocketOptions(connectFd, serverManager->extraOptions_);
        }
    }
    NETSTACK_LOGI("local socket server accept new, fd: %{public}d, id: %{public}d", connectFd, clientId);
    callback.OnLocalSocketConnectionMessage(clientId, serverManager);
    auto eventManager = serverManager->WaitForSharedManager(clientId);
    int recvFd = dup(connectFd);
    if (recvFd < 0) {
        NETSTACK_LOGE("dup connect fd failed, fd: %{public}d, errno: %{public}d", connectFd, errno);
        RecvInErrorCondition(errno, clientId, callback, serverManager);
        serverManager->NotifyLoopFinished();
        return;
    }
    NETSTACK_FDSAN_EXCHANGE(recvFd, NETSTACK_FDSAN_TAG);
    int sockRecvSize = ConfirmBufferSize(recvFd);
    auto buffer = std::make_unique<char[]>(sockRecvSize);
    if (buffer == nullptr) {
        NETSTACK_LOGE("failed to malloc, connectFd: %{public}d, malloc size: %{public}d", connectFd, sockRecvSize);
        NETSTACK_FDSAN_CLOSE(recvFd, NETSTACK_FDSAN_TAG);
        RecvInErrorCondition(NO_MEMORY, clientId, callback, serverManager);
        serverManager->NotifyLoopFinished();
        return;
    }
    while (true) {
        if (memset_s(buffer.get(), sockRecvSize, 0, sockRecvSize) != EOK) {
            NETSTACK_LOGE("memset_s failed, connectFd: %{public}d, clientId: %{public}d", connectFd, clientId);
            continue;
        }
        int32_t recvSize = recv(recvFd, buffer.get(), sockRecvSize, 0);
        if (recvSize == 0) {
            NETSTACK_LOGI("session closed, errno:%{public}d,fd:%{public}d,id:%{public}d", errno, connectFd, clientId);
            callback.OnCloseMessage(eventManager);
            serverManager->RemoveAccept(clientId);
            break;
        } else if (recvSize < 0) {
            if (errno != EINTR && errno != EAGAIN) {
                NETSTACK_LOGE("recv error, errno:%{public}d,fd:%{public}d,id:%{public}d", errno, connectFd, clientId);
                RecvInErrorCondition(errno, clientId, callback, serverManager);
                break;
            }
        } else {
            NETSTACK_LOGD("recv, fd:%{public}d, size:%{public}d", connectFd, recvSize);
            void *data = malloc(recvSize);
            if (data == nullptr) {
                RecvInErrorCondition(NO_MEMORY, clientId, callback, serverManager);
                break;
            }
            if (memcpy_s(data, recvSize, buffer.get(), recvSize) != EOK ||
                !callback.OnMessage(eventManager, data, recvSize)) {
                free(data);
            }
        }
    }
    NETSTACK_FDSAN_CLOSE(recvFd, NETSTACK_FDSAN_TAG);
    serverManager->NotifyLoopFinished();
}

static void LocalSocketServerAccept(const std::shared_ptr<EventManager> &eventManager,
                                    LocalSocketServerManager *mgr, const LocalSocketMessageCallback &callback,
                                    const std::string &path)
{
    struct sockaddr_un clientAddress;
    socklen_t clientAddrLength = sizeof(clientAddress);
    nfds_t num = 1;
    mgr->IncreaseThreadCounts();
    while (true) {
        int listenFd = eventManager->GetSocketFd();
        int listenDupFd = listenFd >= 0 ? dup(listenFd) : -1;
        if (listenDupFd < 0) {
            if (listenFd < 0) {
                NETSTACK_LOGI("listen fd closed, accept loop finished");
                break;
            }
            NETSTACK_LOGE("dup listen fd failed, fd: %{public}d, errno: %{public}d", listenFd, errno);
            std::this_thread::sleep_for(std::chrono::milliseconds(DUP_RETRY_INTERVAL_MS));
            continue;
        }
        NETSTACK_FDSAN_EXCHANGE(listenDupFd, NETSTACK_FDSAN_TAG);
        pollfd fds[1] = {{.fd = listenDupFd, .events = POLLIN}};
        int ret = poll(fds, num, DEFAULT_POLL_TIMEOUT_MS);
        if (ret < 0) {
            NETSTACK_LOGE("poll to accept failed, socket is %{public}d, errno: %{public}d", listenFd, errno);
            callback.OnError(errno);
            NETSTACK_FDSAN_CLOSE(listenDupFd, NETSTACK_FDSAN_TAG);
            break;
        }
        if (mgr->isServerDestruct_) {
            NETSTACK_LOGI("server object destruction, loop finished");
            NETSTACK_FDSAN_CLOSE(listenDupFd, NETSTACK_FDSAN_TAG);
            break;
        }
        if ((ret > 0) && (fds[0].revents & POLLIN)) {
            int connectFd =
                accept(listenDupFd, reinterpret_cast<sockaddr *>(&clientAddress), &clientAddrLength);
            if (connectFd < 0) {
                NETSTACK_FDSAN_CLOSE(listenDupFd, NETSTACK_FDSAN_TAG);
                continue;
            }
            if (mgr->GetClientCounts() >= MAX_CLIENTS) {
                NETSTACK_LOGE("local socket server max number of clients reached, sockfd: %{public}d", listenFd);
                NETSTACK_FDSAN_CLOSE(connectFd, 0);
                NETSTACK_FDSAN_CLOSE(listenDupFd, NETSTACK_FDSAN_TAG);
                continue;
            }
            SetSocketDefaultBufferSize(connectFd, mgr);
            if (!mgr->isServerDestruct_) {
                std::thread handlerThread(LocalSocketServerRecvHandler, connectFd, mgr, std::ref(callback),
                                          std::ref(path));
                pthread_setname_np(LOCAL_SOCKET_SERVER_HANDLE_CLIENT);
                handlerThread.detach();
            } else {
                NETSTACK_FDSAN_CLOSE(connectFd, 0);
            }
        }
        NETSTACK_FDSAN_CLOSE(listenDupFd, NETSTACK_FDSAN_TAG);
    }
}

#else
// LCOV_EXCL_START
static void RecvHandler(int connectFd, const LocalSocketMessageCallback &callback, LocalSocketServerManager *mgr)
{
    int clientId = mgr->GetClientId(connectFd);
    if (clientId < 0) {
        NETSTACK_LOGI("connection already closed, fd: %{public}d", connectFd);
        return;
    }
    auto eventManager = mgr->GetSharedManager(clientId);
    if (eventManager == nullptr) {
        NETSTACK_LOGI("manager is null, remove connection, clientId: %{public}d, fd: %{public}d", clientId, connectFd);
        mgr->RemoveAccept(clientId);
        callback.OnError(UNKNOW_ERROR);
        return;
    }
    int recvFd = mgr->DupAcceptFd(clientId);
    if (recvFd < 0) {
        NETSTACK_LOGI("connection already closed, clientId: %{public}d", clientId);
        return;
    }
    int sockRecvSize = ConfirmBufferSize(recvFd);
    auto buffer = std::make_unique<char[]>(sockRecvSize);
    if (buffer == nullptr) {
        NETSTACK_LOGE("failed to malloc, connectFd: %{public}d, malloc size: %{public}d", connectFd, sockRecvSize);
        NETSTACK_FDSAN_CLOSE(recvFd, NETSTACK_FDSAN_TAG);
        RecvInErrorCondition(NO_MEMORY, clientId, callback, mgr);
        return;
    }
    int32_t recvSize = recv(recvFd, buffer.get(), sockRecvSize, 0);
    NETSTACK_FDSAN_CLOSE(recvFd, NETSTACK_FDSAN_TAG);
    if (recvSize == 0) {
        NETSTACK_LOGI("session closed, errno:%{public}d,fd:%{public}d,id:%{public}d", errno, connectFd, clientId);
        callback.OnCloseMessage(eventManager);
        mgr->RemoveAccept(clientId);
    } else if (recvSize < 0) {
        if (errno != EINTR && errno != EAGAIN) {
            if (mgr->GetAcceptFd(clientId) < 0) {
                callback.OnCloseMessage(eventManager);
                return;
            }
            NETSTACK_LOGE("recv error, errno:%{public}d,fd:%{public}d,id:%{public}d", errno, connectFd, clientId);
            RecvInErrorCondition(errno, clientId, callback, mgr);
        }
    } else {
        NETSTACK_LOGI("recv, fd:%{public}d, size:%{public}d", connectFd, recvSize);
        void *data = malloc(recvSize);
        if (data == nullptr) {
            RecvInErrorCondition(NO_MEMORY, clientId, callback, mgr);
            return;
        }
        if (memcpy_s(data, recvSize, buffer.get(), recvSize) != EOK ||
            !callback.OnMessage(eventManager, data, recvSize)) {
            free(data);
        }
    }
}

static void AcceptHandler(int fd, LocalSocketServerManager *mgr, const LocalSocketMessageCallback &callback)
{
    pthread_setname_np(pthread_self(), LOCAL_SOCKET_SERVER_HANDLE_CLIENT);
    if (fd < 0) {
        NETSTACK_LOGE("accept a invalid fd");
        return;
    }
    int clientId = mgr->AddAccept(fd);
    if (clientId < 0) {
        NETSTACK_LOGE("add connect fd err, fd:%{public}d", fd);
        callback.OnError(UNKNOW_ERROR);
        NETSTACK_FDSAN_CLOSE(fd, NETSTACK_FDSAN_TAG);
        return;
    }
    callback.OnLocalSocketConnectionMessage(clientId, mgr);
    mgr->WaitRegisteringEvent(clientId);
    if (mgr->GetServerDestructStatus()) {
        NETSTACK_LOGI("server is destructing, accept handler exits, clientId: %{public}d", clientId);
        return;
    }
    if (mgr->RegisterEpollEvent(fd, EPOLLIN) == -1) {
        NETSTACK_LOGE("new connection register err, fd:%{public}d, errno:%{public}d", fd, errno);
        callback.OnError(errno);
        mgr->RemoveAccept(clientId);
        return;
    }
    int setupFd = mgr->DupAcceptFd(clientId);
    if (setupFd < 0) {
        NETSTACK_LOGI("connection already closed, clientId: %{public}d", clientId);
        return;
    }
    SetSocketDefaultBufferSize(setupFd, mgr);
    {
        std::lock_guard<std::mutex> lock(mgr->clientMutex_);
        if (mgr->alreadySetExtraOptions_) {
            SetLocalSocketOptions(setupFd, mgr->extraOptions_);
        }
    }
    NETSTACK_FDSAN_CLOSE(setupFd, NETSTACK_FDSAN_TAG);
}

static void AcceptNewClient(const std::shared_ptr<EventManager> &eventManager, struct sockaddr_un &clientAddress,
                            socklen_t &clientAddrLength, LocalSocketServerManager *mgr,
                            const LocalSocketMessageCallback &callback)
{
    int listenFd = eventManager->GetSocketFd();
    int listenDupFd = listenFd >= 0 ? dup(listenFd) : -1;
    if (listenDupFd < 0) {
        NETSTACK_LOGE("dup listen fd failed, fd: %{public}d, errno: %{public}d", listenFd, errno);
        return;
    }
    NETSTACK_FDSAN_EXCHANGE(listenDupFd, NETSTACK_FDSAN_TAG);
    int connectFd = accept(listenDupFd, reinterpret_cast<sockaddr *>(&clientAddress), &clientAddrLength);
    NETSTACK_FDSAN_CLOSE(listenDupFd, NETSTACK_FDSAN_TAG);
    std::thread th(AcceptHandler, connectFd, mgr, callback);
    th.detach();
}

static void LocalSocketServerAccept(const std::shared_ptr<EventManager> &eventManager, LocalSocketServerManager *mgr,
                                    const LocalSocketMessageCallback &callback)
{
    pthread_setname_np(pthread_self(), LOCAL_SOCKET_SERVER_ACCEPT_RECV_DATA);
    struct sockaddr_un clientAddress;
    socklen_t clientAddrLength = sizeof(clientAddress);
    if (mgr->RegisterEpollEvent(eventManager->GetSocketFd(), EPOLLIN) == -1) {
        NETSTACK_LOGE("register listen fd err, fd:%{public}d, errno:%{public}d", eventManager->GetSocketFd(), errno);
        callback.OnError(errno);
        mgr->NotifyLoopFinished();
        return;
    }
    if (mgr->stopEventFd_ >= 0 && mgr->RegisterEpollEvent(mgr->stopEventFd_, EPOLLIN) == -1) {
        NETSTACK_LOGE("register stop fd err, errno:%{public}d", errno);
    }
    while (true) {
        int eventNum = mgr->EpollWait();
        if (eventNum == -1) {
            if (errno == EINTR) {
                continue;
            }
            NETSTACK_LOGE("epoll wait err, fd:%{public}d, errno:%{public}d", eventManager->GetSocketFd(), errno);
            callback.OnError(errno);
            break;
        }
        if (mgr->GetServerDestructStatus()) {
            NETSTACK_LOGI("server object destruct, exit the loop");
            break;
        }
        bool stopEventTriggered = false;
        for (int i = 0; i < eventNum; ++i) {
            if (mgr->events_[i].data.fd == mgr->stopEventFd_) {
                mgr->DrainStopEvent();
                NETSTACK_LOGI("stop event received, exit the accept loop");
                stopEventTriggered = true;
                break;
            }
            if ((mgr->events_[i].data.fd == eventManager->GetSocketFd()) && (mgr->events_[i].events & EPOLLIN)) {
                AcceptNewClient(eventManager, clientAddress, clientAddrLength, mgr, callback);
            } else if ((mgr->events_[i].data.fd != eventManager->GetSocketFd()) && (mgr->events_[i].events & EPOLLIN)) {
                RecvHandler(mgr->events_[i].data.fd, callback, mgr);
            }
        }
        if (stopEventTriggered) {
            break;
        }
    }
    mgr->NotifyLoopFinished();
}
// LCOV_EXCL_STOP
#endif

static int UpdateRecvBuffer(int sock, int &bufferSize, std::unique_ptr<char[]> &buf,
                            const LocalSocketMessageCallback &callback)
{
    if (int currentRecvBufferSize = ConfirmBufferSize(sock); currentRecvBufferSize != bufferSize) {
        bufferSize = currentRecvBufferSize;
        if (bufferSize <= 0 || bufferSize > MAX_SOCKET_BUFFER_SIZE) {
            NETSTACK_LOGE("buffer size is out of range, size: %{public}d", bufferSize);
            bufferSize = DEFAULT_BUFFER_SIZE;
        }
        buf.reset(new (std::nothrow) char[bufferSize]);
        if (buf == nullptr) {
            callback.OnError(NO_MEMORY);
            return NO_MEMORY;
        }
    }
    return 0;
}

// LCOV_EXCL_START
static void PollRecvData(int sock, const LocalSocketMessageCallback &callback)
{
    int bufferSize = ConfirmBufferSize(sock);
    auto buf = std::make_unique<char[]>(bufferSize);
    if (buf == nullptr) {
        callback.OnError(NO_MEMORY);
        NETSTACK_FDSAN_CLOSE(sock, NETSTACK_FDSAN_TAG);
        return;
    }
    nfds_t num = 1;
    pollfd fds[1] = {{.fd = sock, .events = POLLIN}};
    int recvTimeoutMs = ConfirmSocketTimeoutMs(sock, SO_RCVTIMEO, DEFAULT_POLL_TIMEOUT_MS);
    while (true) {
        int recvLen = -1;
        int ret = poll(fds, num, recvTimeoutMs);
        if (ret < 0) {
            NETSTACK_LOGE("poll to recv failed, socket is %{public}d, errno is %{public}d", sock, errno);
            callback.OnError(errno);
            NETSTACK_FDSAN_CLOSE(sock, NETSTACK_FDSAN_TAG);
            return;
        } else if (ret == 0) {
            continue;
        }
        if (memset_s(buf.get(), bufferSize, 0, bufferSize) != EOK) {
            NETSTACK_LOGE("memset_s failed, client fd: %{public}d, bufferSize: %{public}d", sock, bufferSize);
            continue;
        }
        if (UpdateRecvBuffer(sock, bufferSize, buf, callback) < 0) {
            NETSTACK_FDSAN_CLOSE(sock, NETSTACK_FDSAN_TAG);
            return;
        }
        recvLen = recv(sock, buf.get(), bufferSize, 0);
        if (recvLen < 0) {
            if (errno == EAGAIN || errno == EINTR) {
                continue;
            }
            NETSTACK_LOGE("recv failed, socket is %{public}d, errno is %{public}d", sock, errno);
            {
                std::shared_lock<std::shared_mutex> lock(callback.manager_->GetDataMutex());
                auto mgr = reinterpret_cast<LocalSocketManager *>(callback.manager_->GetData());
                if (mgr != nullptr) {
                    mgr->GetSocketCloseStatus() ? callback.OnCloseMessage(nullptr) : callback.OnError(errno);
                }
            }
            NETSTACK_FDSAN_CLOSE(sock, NETSTACK_FDSAN_TAG);
            return;
        } else if (recvLen == 0) {
            callback.OnCloseMessage(nullptr);
            NETSTACK_FDSAN_CLOSE(sock, NETSTACK_FDSAN_TAG);
            break;
        }
        void *data = malloc(recvLen);
        if (data == nullptr) {
            callback.OnError(NO_MEMORY);
            NETSTACK_FDSAN_CLOSE(sock, NETSTACK_FDSAN_TAG);
            return;
        }
        if (memcpy_s(data, recvLen, buf.get(), recvLen) != EOK || !callback.OnMessage(data, recvLen)) {
            free(data);
        }
    }
}
// LCOV_EXCL_STOP

bool ExecLocalSocketBind(LocalSocketBindContext *context)
{
    if (context == nullptr) {
        return false;
    }
    struct sockaddr_un addr;
    addr.sun_family = AF_UNIX;
    if (context->GetSocketPath().length() >= sizeof(addr.sun_path) - 1) {
        NETSTACK_LOGE("socket path is too long, len: ");
        context->SetErrorCode(UNKNOW_ERROR);
        return false;
    }
    if (strcpy_s(addr.sun_path, sizeof(addr.sun_path) - 1, context->GetSocketPath().c_str()) != 0) {
        NETSTACK_LOGE("failed to copy socket path, sockfd: %{public}d", context->GetSocketFd());
        context->SetErrorCode(UNKNOW_ERROR);
        return false;
    }
    if (bind(context->GetSocketFd(), reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) == -1) {
        NETSTACK_LOGE("failed to bind local socket, errno: %{public}d", errno);
        context->SetErrorCode(errno);
        return false;
    }
    return true;
}

static bool NonBlockConnect(int sock, sockaddr *addr, socklen_t addrLen, uint32_t timeoutMSec)
{
    if (connect(sock, addr, addrLen) == -1) {
        pollfd fds[1] = {{.fd = sock, .events = POLLOUT}};
        if (errno != EINPROGRESS) {
            NETSTACK_LOGE("connect error, fd: %{public}d, errno: %{public}d", sock, errno);
            return false;
        }
        int pollResult = poll(fds, 1, timeoutMSec);
        if (pollResult == 0) {
            NETSTACK_LOGE("connection timeout, fd: %{public}d, timeout: %{public}d", sock, timeoutMSec);
            return false;
        } else if (pollResult == -1) {
            NETSTACK_LOGE("poll connect error, fd: %{public}d, errno: %{public}d", sock, errno);
            return false;
        }
        int error = 0;
        socklen_t errorLen = sizeof(error);
        if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &error, &errorLen) < 0 || error != 0) {
            NETSTACK_LOGE("failed to get socket so_error, fd: %{public}d, errno: %{public}d", sock, errno);
            return false;
        }
    }
    return true;
}

bool ExecLocalSocketConnect(LocalSocketConnectContext *context)
{
    if (context == nullptr) {
        return false;
    }
    struct sockaddr_un addr;
    memset_s(&addr, sizeof(addr), 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    auto manager = context->GetSharedManager();
    if (manager == nullptr) {
        NETSTACK_LOGE("manager is nullptr");
        return false;
    }
    int sockfd = context->GetSocketFd();
    if (sockfd < 0) {
        NETSTACK_LOGE("fd is nullptr or closed");
        return false;
    }
    int ioFd = dup(sockfd);
    if (ioFd < 0) {
        NETSTACK_LOGE("dup fd failed, fd: %{public}d, errno: %{public}d", sockfd, errno);
        context->SetErrorCode(errno);
        return false;
    }
    NETSTACK_FDSAN_EXCHANGE(ioFd, NETSTACK_FDSAN_TAG);
    SetSocketBufferSize(ioFd, SO_RCVBUF, DEFAULT_BUFFER_SIZE);
    if (strcpy_s(addr.sun_path, sizeof(addr.sun_path) - 1, context->GetSocketPath().c_str()) != 0) {
        NETSTACK_LOGE("failed to copy local socket path, sockfd: %{public}d", sockfd);
        context->SetErrorCode(UNKNOW_ERROR);
        NETSTACK_FDSAN_CLOSE(ioFd, NETSTACK_FDSAN_TAG);
        return false;
    }
    NETSTACK_LOGI("local socket client fd: %{public}d", context->GetSocketFd());
    if (!NonBlockConnect(ioFd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr), context->GetTimeoutMs())) {
        NETSTACK_LOGE("failed to connect local socket, errno: %{public}d, %{public}s", errno, strerror(errno));
        context->SetErrorCode(errno);
        NETSTACK_FDSAN_CLOSE(ioFd, NETSTACK_FDSAN_TAG);
        return false;
    }
    // LCOV_EXCL_START
    {
        std::shared_lock<std::shared_mutex> lock(manager->GetDataMutex());
        if (auto pMgr = reinterpret_cast<LocalSocketManager *>(manager->GetData()); pMgr != nullptr) {
            pMgr->isConnected_ = true;
        }
    }
    std::thread serviceThread(PollRecvData, ioFd, LocalSocketMessageCallback(context->GetSharedManager(), context->
                              GetSocketPath()));
#if defined(MAC_PLATFORM) || defined(IOS_PLATFORM)
    pthread_setname_np(LOCAL_SOCKET_CONNECT);
#else
    pthread_setname_np(serviceThread.native_handle(), LOCAL_SOCKET_CONNECT);
#endif
    serviceThread.detach();
    return true;
    // LCOV_EXCL_STOP
}

bool ExecLocalSocketSend(LocalSocketSendContext *context)
{
    if (context == nullptr) {
        return false;
    }
#ifdef FUZZ_TEST
    return true;
#endif
    if (context->GetSocketFd() < 0) {
        context->SetErrorCode(EBADF);
        return false;
    }
    bool result = LocalSocketSendEvent(context);
    NapiUtils::CreateUvQueueWorkEnhanced(context->GetEnv(), context, SocketAsyncWork::LocalSocketSendCallback);
    return result;
}

bool ExecLocalSocketClose(LocalSocketCloseContext *context)
{
    if (context == nullptr) {
        return false;
    }
    auto manager = context->GetSharedManager();
    if (manager == nullptr) {
        NETSTACK_LOGE("manager is nullptr");
        return false;
    }
    bool closeFailed = false;
    auto fd = manager->GetSocketFd();
    if (fd >= 0) {
        // LCOV_EXCL_START
        if (!manager->SetSocketFdIfEqual(fd)) {
            return true;
        }
        // LCOV_EXCL_STOP
        if (shutdown(fd, SHUT_RDWR) != 0) {
            NETSTACK_LOGE("shutdown localsock failed, fd: %{public}d, errno: %{public}d", fd, errno);
        }
        if (NETSTACK_FDSAN_CLOSE(fd, NETSTACK_FDSAN_TAG) < 0) {
            NETSTACK_LOGE("failed to closed localsock, fd: %{public}d, errno: %{public}d", fd, errno);
            context->SetErrorCode(errno);
            closeFailed = true;
        }
    } else {
        manager->SetSocketFd(-1);
    }
    {
        std::shared_lock<std::shared_mutex> lock(manager->GetDataMutex());
        auto pMgr = reinterpret_cast<LocalSocketManager *>(manager->GetData());
        if (pMgr != nullptr) {
            pMgr->isConnected_ = false;
            pMgr->SetSocketCloseStatus(true);
        }
    }
    return !closeFailed;
}

bool ExecLocalSocketGetState(LocalSocketGetStateContext *context)
{
    if (context == nullptr || context->GetSharedManager() == nullptr) {
        return false;
    }
    struct sockaddr_un unAddr = {0};
    socklen_t len = sizeof(unAddr);
    SocketStateBase &state = context->GetStateRef();
    int sockFd = context->GetSocketFd();
    int dupFd = sockFd >= 0 ? dup(sockFd) : -1;
    if (dupFd >= 0) {
        NETSTACK_FDSAN_EXCHANGE(dupFd, NETSTACK_FDSAN_TAG);
    }
    if (dupFd < 0 || getsockname(dupFd, reinterpret_cast<struct sockaddr *>(&unAddr), &len) < 0) {
        NETSTACK_LOGI("local socket do not bind or socket has closed");
        state.SetIsBound(false);
    } else {
        state.SetIsBound(strlen(unAddr.sun_path) > 0);
    }
    if (dupFd >= 0) {
        NETSTACK_FDSAN_CLOSE(dupFd, NETSTACK_FDSAN_TAG);
    }
    {
        std::shared_lock<std::shared_mutex> lock(context->GetSharedManager()->GetDataMutex());
        auto pMgr = reinterpret_cast<LocalSocketManager *>(context->GetSharedManager()->GetData());
        if (pMgr != nullptr) {
            state.SetIsConnected(pMgr->isConnected_);
        }
    }
    return true;
}

bool ExecLocalSocketGetLocalAddress(LocalSocketGetLocalAddressContext *context)
{
    if (context == nullptr) {
        NETSTACK_LOGE("context is nullptr");
        return false;
    }
    struct sockaddr_un unAddr = {0};
    socklen_t len = sizeof(unAddr);
    int sockFd = context->GetSocketFd();
    int dupFd = sockFd >= 0 ? dup(sockFd) : -1;
    if (dupFd >= 0) {
        NETSTACK_FDSAN_EXCHANGE(dupFd, NETSTACK_FDSAN_TAG);
    }
    if (dupFd >= 0 && getsockname(dupFd, reinterpret_cast<struct sockaddr *>(&unAddr), &len) == 0) {
        NETSTACK_FDSAN_CLOSE(dupFd, NETSTACK_FDSAN_TAG);
        context->SetSocketPath(unAddr.sun_path);
        return true;
    }
    int err = dupFd < 0 ? EBADF : errno;
    if (dupFd >= 0) {
        NETSTACK_FDSAN_CLOSE(dupFd, NETSTACK_FDSAN_TAG);
    }
    NETSTACK_LOGE("local socket get socket name fail");
    context->SetNeedThrowException(true);
    context->SetErrorCode(err);
    return false;
}

bool ExecLocalSocketGetSocketFd(LocalSocketGetSocketFdContext *context)
{
    if (context == nullptr) {
        return false;
    }
    return true;
}

bool ExecLocalSocketSetExtraOptions(LocalSocketSetExtraOptionsContext *context)
{
    if (context == nullptr) {
        return false;
    }
    int sockFd = context->GetSocketFd();
    int dupFd = sockFd >= 0 ? dup(sockFd) : -1;
    if (dupFd >= 0) {
        NETSTACK_FDSAN_EXCHANGE(dupFd, NETSTACK_FDSAN_TAG);
    }
    if (dupFd >= 0 && SetLocalSocketOptions(dupFd, context->GetOptionsRef())) {
        NETSTACK_FDSAN_CLOSE(dupFd, NETSTACK_FDSAN_TAG);
        return true;
    }
    int err = dupFd < 0 ? EBADF : errno;
    if (dupFd >= 0) {
        NETSTACK_FDSAN_CLOSE(dupFd, NETSTACK_FDSAN_TAG);
    }
    context->SetErrorCode(err);
    return false;
}

static bool GetLocalSocketOptions(int sockfd, LocalExtraOptions &optionsRef)
{
    int result = 0;
    socklen_t len = sizeof(result);
    if (getsockopt(sockfd, SOL_SOCKET, SO_RCVBUF, &result, &len) == -1) {
        NETSTACK_LOGE("getsockopt error, SO_RCVBUF");
        return false;
    }
    optionsRef.SetReceiveBufferSize(result);
    if (getsockopt(sockfd, SOL_SOCKET, SO_SNDBUF, &result, &len) == -1) {
        NETSTACK_LOGE("getsockopt error, SO_SNDBUF");
        return false;
    }
    optionsRef.SetSendBufferSize(result);
    timeval timeout;
    socklen_t timeLen = sizeof(timeout);
    if (getsockopt(sockfd, SOL_SOCKET, SO_SNDTIMEO, &timeout, &timeLen) == -1) {
        NETSTACK_LOGE("getsockopt error, SO_SNDTIMEO");
        return false;
    }
    optionsRef.SetSocketTimeout(timeout.tv_sec * UNIT_CONVERSION_1000 + timeout.tv_usec / UNIT_CONVERSION_1000);
    return true;
}

bool ExecLocalSocketGetExtraOptions(LocalSocketGetExtraOptionsContext *context)
{
    if (context == nullptr) {
        return false;
    }
    LocalExtraOptions &optionsRef = context->GetOptionsRef();
    int sockFd = context->GetSocketFd();
    int dupFd = sockFd >= 0 ? dup(sockFd) : -1;
    if (dupFd >= 0) {
        NETSTACK_FDSAN_EXCHANGE(dupFd, NETSTACK_FDSAN_TAG);
    }
    if (dupFd >= 0 && GetLocalSocketOptions(dupFd, optionsRef)) {
        NETSTACK_FDSAN_CLOSE(dupFd, NETSTACK_FDSAN_TAG);
        return true;
    }
    int err = dupFd < 0 ? EBADF : errno;
    if (dupFd >= 0) {
        NETSTACK_FDSAN_CLOSE(dupFd, NETSTACK_FDSAN_TAG);
    }
    context->SetErrorCode(err);
    return false;
}

static bool LocalSocketServerBind(LocalSocketServerListenContext *context)
{
    unlink(context->GetSocketPath().c_str());
    struct sockaddr_un addr;
    addr.sun_family = AF_UNIX;
    if (int err = strcpy_s(addr.sun_path, sizeof(addr.sun_path) - 1, context->GetSocketPath().c_str()); err != 0) {
        NETSTACK_LOGE("failed to copy socket path");
        context->SetErrorCode(err);
        return false;
    }
    if (bind(context->GetSocketFd(), reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) == -1) {
        NETSTACK_LOGE("failed to bind local socket, fd: %{public}d, errno: %{public}d", context->GetSocketFd(), errno);
        context->SetErrorCode(errno);
        return false;
    }
    NETSTACK_LOGI("local socket server bind success");
    return true;
}

bool ExecLocalSocketServerListen(LocalSocketServerListenContext *context)
{
    if (context == nullptr || context->GetSharedManager() == nullptr) {
        return false;
    }
    if (!LocalSocketServerBind(context)) {
        return false;
    }
    if (listen(context->GetSocketFd(), BACKLOG) < 0) {
        NETSTACK_LOGE("local socket server listen error, fd: %{public}d", context->GetSocketFd());
        context->SetErrorCode(errno);
        return false;
    }
    NETSTACK_LOGI("local socket server listen success");
    std::shared_lock<std::shared_mutex> lock(context->GetSharedManager()->GetDataMutex());
    auto mgr = reinterpret_cast<LocalSocketServerManager *>(context->GetSharedManager()->GetData());
    if (mgr == nullptr) {
        NETSTACK_LOGE("LocalSocketServerManager reinterpret cast failed");
        context->SetErrorCode(UNKNOW_ERROR);
        return false;
    }
    // LCOV_EXCL_START
#if defined(MAC_PLATFORM) || defined(IOS_PLATFORM)
    std::thread serviceThread(LocalSocketServerAccept, context->GetSharedManager(), mgr,
                              LocalSocketMessageCallback(context->GetSharedManager()), context->GetSocketPath());
    pthread_setname_np(LOCAL_SOCKET_SERVER_ACCEPT_RECV_DATA);
#else
    std::thread serviceThread(LocalSocketServerAccept, context->GetSharedManager(), mgr,
                              LocalSocketMessageCallback(context->GetSharedManager(), context->GetSocketPath()));
#endif
    mgr->loopStarted_.store(true);
    serviceThread.detach();
    return true;
    // LCOV_EXCL_STOP
}

bool ExecLocalSocketServerEnd(LocalSocketServerEndContext *context)
{
    if (context == nullptr || context->GetSharedManager() == nullptr) {
        return false;
    }
    auto manager = context->GetSharedManager();
    {
        std::shared_lock<std::shared_mutex> lock(manager->GetDataMutex());
        auto mgr = reinterpret_cast<LocalSocketServerManager *>(manager->GetData());
        if (mgr == nullptr) {
            NETSTACK_LOGE("LocalSocketServerManager reinterpret cast failed");
            context->SetErrorCode(SYSTEM_INTERNAL_ERROR);
            return false;
        }
    }
    auto fd = manager->GetSocketFd();
    if (fd < 0) {
        NETSTACK_LOGE("LocalSocketServer is already closed");
        return true;
    }
    // LCOV_EXCL_START
    if (!manager->SetSocketFdIfEqual(fd)) {
        return true;
    }
    // LCOV_EXCL_STOP
    if (NETSTACK_FDSAN_CLOSE(fd, NETSTACK_FDSAN_TAG) < 0) {
        NETSTACK_LOGE("LocalSocketServer close listen failed, fd: %{public}d, errno: %{public}d", fd, errno);
    }
    NETSTACK_LOGI("LocalSocketServer close listen success");
    return true;
}

bool ExecLocalSocketServerGetState(LocalSocketServerGetStateContext *context)
{
    if (context == nullptr) {
        return false;
    }
    struct sockaddr_un unAddr = {0};
    socklen_t len = sizeof(unAddr);
    SocketStateBase &state = context->GetStateRef();
    int sockFd = context->GetSocketFd();
    int dupFd = sockFd >= 0 ? dup(sockFd) : -1;
    if (dupFd >= 0) {
        NETSTACK_FDSAN_EXCHANGE(dupFd, NETSTACK_FDSAN_TAG);
    }
    if (dupFd < 0 || getsockname(dupFd, reinterpret_cast<struct sockaddr *>(&unAddr), &len) != 0) {
        state.SetIsBound(false);
    } else {
        state.SetIsBound(true);
    }
    if (dupFd >= 0) {
        NETSTACK_FDSAN_CLOSE(dupFd, NETSTACK_FDSAN_TAG);
    }
    auto manager = context->GetSharedManager();
    if (manager == nullptr) {
        return false;
    }
    {
        std::shared_lock<std::shared_mutex> lock(manager->GetDataMutex());
        auto pMgr = reinterpret_cast<LocalSocketServerManager *>(manager->GetData());
        if (pMgr != nullptr) {
            state.SetIsConnected(pMgr->GetClientCounts() > 0);
        }
    }
    return true;
}

bool ExecLocalSocketServerGetLocalAddress(LocalSocketServerGetLocalAddressContext *context)
{
    if (context == nullptr) {
        NETSTACK_LOGE("context is nullptr");
        return false;
    }
    struct sockaddr_un unAddr = {0};
    socklen_t len = sizeof(unAddr);
    int sockFd = context->GetSocketFd();
    int dupFd = sockFd >= 0 ? dup(sockFd) : -1;
    if (dupFd >= 0) {
        NETSTACK_FDSAN_EXCHANGE(dupFd, NETSTACK_FDSAN_TAG);
    }
    if (dupFd >= 0 && getsockname(dupFd, reinterpret_cast<struct sockaddr *>(&unAddr), &len) == 0) {
        NETSTACK_FDSAN_CLOSE(dupFd, NETSTACK_FDSAN_TAG);
        context->SetSocketPath(unAddr.sun_path);
        return true;
    }
    int err = dupFd < 0 ? EBADF : errno;
    if (dupFd >= 0) {
        NETSTACK_FDSAN_CLOSE(dupFd, NETSTACK_FDSAN_TAG);
    }
    NETSTACK_LOGE("local socket get socket name fail");
    context->SetNeedThrowException(true);
    context->SetErrorCode(err);
    return false;
}

bool ExecLocalSocketServerSetExtraOptions(LocalSocketServerSetExtraOptionsContext *context)
{
    if (context == nullptr) {
        return false;
    }
    auto manager = context->GetSharedManager();
    if (manager == nullptr) {
        return false;
    }

    std::shared_lock<std::shared_mutex> dataLock(context->GetSharedManager()->GetDataMutex());
    auto serverManager = reinterpret_cast<LocalSocketServerManager *>(context->GetSharedManager()->GetData());
    if (serverManager == nullptr) {
        return false;
    }
    bool allSetOk = true;
    int firstErr = 0;
    {
        std::lock_guard<std::mutex> lock(serverManager->clientMutex_);
        for (const auto &[id, fd] : serverManager->acceptFds_) {
            int dupFd = fd >= 0 ? dup(fd) : -1;
            if (dupFd < 0) {
                NETSTACK_LOGE("dup accept fd failed when setting extra options, clientId: %{public}d, "
                              "fd: %{public}d, errno is %{public}d", id, fd, errno);
                allSetOk = false;
                if (firstErr == 0) {
                    firstErr = errno;
                }
                continue;
            }
            if (!SetLocalSocketOptions(dupFd, context->GetOptionsRef())) {
                allSetOk = false;
                if (firstErr == 0) {
                    firstErr = errno;
                }
            }
            close(dupFd);
        }
        if (allSetOk) {
            serverManager->extraOptions_ = context->GetOptionsRef();
            serverManager->alreadySetExtraOptions_ = true;
        }
    }
    if (!allSetOk) {
        context->SetErrorCode(firstErr);
        return false;
    }
    return true;
}

bool ExecLocalSocketServerGetExtraOptions(LocalSocketServerGetExtraOptionsContext *context)
{
    if (context == nullptr || context->GetSharedManager() == nullptr) {
        return false;
    }
    std::shared_lock<std::shared_mutex> dataLock(context->GetSharedManager()->GetDataMutex());
    auto pMgr = reinterpret_cast<LocalSocketServerManager *>(context->GetSharedManager()->GetData());
    if (pMgr != nullptr) {
        LocalExtraOptions &options = context->GetOptionsRef();
        std::lock_guard<std::mutex> lock(pMgr->clientMutex_);
        if (pMgr->alreadySetExtraOptions_) {
            options = pMgr->extraOptions_;
        } else {
            int sockFd = context->GetSocketFd();
            int dupFd = sockFd >= 0 ? dup(sockFd) : -1;
            if (dupFd >= 0) {
                NETSTACK_FDSAN_EXCHANGE(dupFd, NETSTACK_FDSAN_TAG);
            }
            if (dupFd >= 0 && GetLocalSocketOptions(dupFd, options)) {
                NETSTACK_FDSAN_CLOSE(dupFd, NETSTACK_FDSAN_TAG);
                options.SetReceiveBufferSize(DEFAULT_BUFFER_SIZE);
                options.SetSendBufferSize(DEFAULT_BUFFER_SIZE);
                return true;
            }
            int err = dupFd < 0 ? EBADF : errno;
            if (dupFd >= 0) {
                NETSTACK_FDSAN_CLOSE(dupFd, NETSTACK_FDSAN_TAG);
            }
            context->SetErrorCode(err);
            return false;
        }
        return true;
    }
    context->SetErrorCode(UNKNOW_ERROR);
    return false;
}

bool ExecLocalSocketServerGetSocketFd(LocalSocketServerGetSocketFdContext *context)
{
    if (context == nullptr) {
        return false;
    }
    return true;
}

bool ExecLocalSocketConnectionSend(LocalSocketServerSendContext *context)
{
    if (context == nullptr) {
        return false;
    }
    int clientId = context->GetClientId();
    auto manager = context->GetSharedManager();
    if (manager == nullptr) {
        NETSTACK_LOGE("localsocket connection send, manager is nullptr, id: %{public}d", clientId);
        return false;
    }
    std::shared_lock<std::shared_mutex> lock(manager->GetDataMutex());
    auto data = reinterpret_cast<LocalSocketConnectionData *>(manager->GetData());
    if (data == nullptr || data->serverManager_ == nullptr) {
        NETSTACK_LOGE("localsocket connection send, data or manager is nullptr, id: %{public}d", clientId);
        return false;
    }
    int acceptFd = data->serverManager_->DupAcceptFd(clientId);
    if (acceptFd < 0) {
        NETSTACK_LOGE("accept fd is invalid, id: %{public}d, fd: %{public}d", clientId, acceptFd);
        context->SetErrorCode(ERRNO_BAD_FD);
        return false;
    }

    if (!PollSendData(acceptFd, context->GetOptionsRef().GetBufferRef().c_str(),
                      context->GetOptionsRef().GetBufferRef().size(), nullptr, 0)) {
        int err = errno;
        NETSTACK_LOGE("localsocket connection send failed, fd: %{public}d, errno: %{public}d", acceptFd, err);
        NETSTACK_FDSAN_CLOSE(acceptFd, NETSTACK_FDSAN_TAG);
        context->SetErrorCode(err);
        return false;
    }
    NETSTACK_FDSAN_CLOSE(acceptFd, NETSTACK_FDSAN_TAG);
    return true;
}

bool ExecLocalSocketConnectionClose(LocalSocketServerCloseContext *context)
{
    if (context == nullptr) {
        return false;
    }
    auto manager = context->GetSharedManager();
    if (manager == nullptr) {
        NETSTACK_LOGE("manager is nullptr");
        return false;
    }
    std::unique_lock<std::shared_mutex> lock(manager->GetDataMutex());
    auto data = reinterpret_cast<LocalSocketConnectionData *>(context->GetSharedManager()->GetData());
    if (data == nullptr || data->serverManager_ == nullptr) {
        NETSTACK_LOGE("connection close callback reinterpret cast failed");
        return false;
    }
    int acceptFd = data->serverManager_->TakeAndDetachAccept(context->GetClientId());
    if (acceptFd < 0) {
        NETSTACK_LOGE("socket invalid, fd: %{public}d", acceptFd);
        context->SetErrorCode(EBADF);
        return false;
    }

    if (shutdown(acceptFd, SHUT_RDWR) != 0) {
        NETSTACK_LOGE("socket shutdown failed, socket is %{public}d, errno is %{public}d", acceptFd, errno);
    }
    if (NETSTACK_FDSAN_CLOSE(acceptFd, NETSTACK_FDSAN_TAG) < 0) {
        NETSTACK_LOGE("sock closed failed, socket is %{public}d, errno is %{public}d", acceptFd, errno);
    } else {
        NETSTACK_LOGI("sock %{public}d closed success", acceptFd);
    }
    return true;
}

bool ExecLocalSocketConnectionGetLocalAddress(LocalSocketServerGetLocalAddressContext *context)
{
    if (context == nullptr) {
        NETSTACK_LOGE("context is nullptr");
        return false;
    }
    int socketFD = -1;
    auto manager = context->GetSharedManager();
    if (manager == nullptr) {
        NETSTACK_LOGE("manager is nullptr");
        return false;
    }
    std::shared_lock<std::shared_mutex> lock(manager->GetDataMutex());
    auto data = reinterpret_cast<LocalSocketConnectionData *>(manager->GetData());
    if (data != nullptr) {
        if (data->serverManager_ == nullptr) {
            NETSTACK_LOGE("invalid serverManager or socket has closed");
            context->SetNeedThrowException(true);
            context->SetErrorCode(EBADF);
            return false;
        }
        socketFD = data->serverManager_->DupAcceptFd(context->GetClientId());
        if (socketFD >= 0) {
            struct sockaddr_un addr;
            socklen_t addrLen = sizeof(addr);
            if (getsockname(socketFD, reinterpret_cast<struct sockaddr *>(&addr), &addrLen) == 0) {
                NETSTACK_FDSAN_CLOSE(socketFD, NETSTACK_FDSAN_TAG);
                context->SetSocketPath(addr.sun_path);
                return true;
            // LCOV_EXCL_START
            } else {
                int err = errno;
                NETSTACK_LOGE("local accept socket get socket name fail");
                NETSTACK_FDSAN_CLOSE(socketFD, NETSTACK_FDSAN_TAG);
                context->SetNeedThrowException(true);
                context->SetErrorCode(err);
                return false;
            }
            // LCOV_EXCL_STOP
        }
    }
    NETSTACK_LOGE("invalid serverManager or socket has closed");
    context->SetNeedThrowException(true);
    context->SetErrorCode(EBADF);
    return false;
}

bool ExecLocalSocketConnectionGetSocketFd(LocalSocketServerGetSocketFdContext *context)
{
    if (context == nullptr) {
        NETSTACK_LOGE("context is nullptr");
        return false;
    }
    auto manager = context->GetSharedManager();
    if (manager == nullptr) {
        NETSTACK_LOGE("manager is nullptr");
        return false;
    }
    int socketFd = -1;
    std::shared_lock<std::shared_mutex> lock(manager->GetDataMutex());
    auto data = reinterpret_cast<LocalSocketConnectionData *>(manager->GetData());
    if (data != nullptr && data->serverManager_ != nullptr) {
        socketFd = data->serverManager_->GetAcceptFd(context->GetClientId());
    }
    context->SetConnectionSocketFd(socketFd);
    if (socketFd > 0) {
        NETSTACK_LOGI("get local socketfd success: %d for clientId: %d", socketFd, context->GetClientId());
    } else {
        NETSTACK_LOGE("invalid serverManager or socket has closed");
    }
    return true;
}

napi_value LocalSocketBindCallback(LocalSocketBindContext *context)
{
    return NapiUtils::GetUndefined(context->GetEnv());
}

napi_value LocalSocketConnectCallback(LocalSocketConnectContext *context)
{
    context->EmitSharedManager(EVENT_CONNECT, std::make_pair(NapiUtils::GetUndefined(context->GetEnv()),
        NapiUtils::GetUndefined(context->GetEnv())));
    return NapiUtils::GetUndefined(context->GetEnv());
}

napi_value LocalSocketSendCallback(LocalSocketSendContext *context)
{
    return NapiUtils::GetUndefined(context->GetEnv());
}

napi_value LocalSocketCloseCallback(LocalSocketCloseContext *context)
{
    auto manager = context->GetSharedManager();
    if (manager != nullptr) {
        NETSTACK_LOGD("local socket close, delete js ref");
        manager->DeleteEventReference(context->GetEnv());
    }
    return NapiUtils::GetUndefined(context->GetEnv());
}

napi_value LocalSocketGetStateCallback(LocalSocketGetStateContext *context)
{
    napi_value obj = NapiUtils::CreateObject(context->GetEnv());
    if (NapiUtils::GetValueType(context->GetEnv(), obj) != napi_object) {
        return NapiUtils::GetUndefined(context->GetEnv());
    }
    NapiUtils::SetBooleanProperty(context->GetEnv(), obj, KEY_IS_BOUND, context->GetStateRef().IsBound());
    NapiUtils::SetBooleanProperty(context->GetEnv(), obj, KEY_IS_CLOSE, context->GetStateRef().IsClose());
    NapiUtils::SetBooleanProperty(context->GetEnv(), obj, KEY_IS_CONNECTED, context->GetStateRef().IsConnected());
    return obj;
}

napi_value LocalSocketGetLocalAddressCallback(LocalSocketGetLocalAddressContext *context)
{
    auto path = context->GetSocketPath();
    auto strRes = NapiUtils::CreateStringUtf8(context->GetEnv(), path);
    if (NapiUtils::GetValueType(context->GetEnv(), strRes) != napi_string) {
        return NapiUtils::GetUndefined(context->GetEnv());
    }
    return strRes;
}

napi_value LocalSocketGetSocketFdCallback(LocalSocketGetSocketFdContext *context)
{
    int socketFd = context->GetSocketFd();
    if (socketFd <= 0) {
        return NapiUtils::GetUndefined(context->GetEnv());
    }
    return NapiUtils::CreateUint32(context->GetEnv(), socketFd);
}

napi_value LocalSocketSetExtraOptionsCallback(LocalSocketSetExtraOptionsContext *context)
{
    return NapiUtils::GetUndefined(context->GetEnv());
}

napi_value LocalSocketGetExtraOptionsCallback(LocalSocketGetExtraOptionsContext *context)
{
    napi_value obj = NapiUtils::CreateObject(context->GetEnv());
    if (NapiUtils::GetValueType(context->GetEnv(), obj) != napi_object) {
        return NapiUtils::GetUndefined(context->GetEnv());
    }
    NapiUtils::SetBooleanProperty(context->GetEnv(), obj, KEY_REUSE_ADDRESS, false);
    NapiUtils::SetInt32Property(context->GetEnv(), obj, KEY_RECEIVE_BUFFER_SIZE,
                                context->GetOptionsRef().GetReceiveBufferSize());
    NapiUtils::SetInt32Property(context->GetEnv(), obj, KEY_SEND_BUFFER_SIZE,
                                context->GetOptionsRef().GetSendBufferSize());
    NapiUtils::SetInt32Property(context->GetEnv(), obj, KEY_TIMEOUT, context->GetOptionsRef().GetSocketTimeout());
    return obj;
}

napi_value LocalSocketServerListenCallback(LocalSocketServerListenContext *context)
{
    context->EmitSharedManager(EVENT_LISTENING, std::make_pair(NapiUtils::GetUndefined(context->GetEnv()),
        NapiUtils::GetUndefined(context->GetEnv())));
    return NapiUtils::GetUndefined(context->GetEnv());
}

napi_value LocalSocketServerEndCallback(LocalSocketServerEndContext *context)
{
    return NapiUtils::GetUndefined(context->GetEnv());
}

napi_value LocalSocketServerGetStateCallback(LocalSocketServerGetStateContext *context)
{
    napi_value obj = NapiUtils::CreateObject(context->GetEnv());
    if (NapiUtils::GetValueType(context->GetEnv(), obj) != napi_object) {
        return NapiUtils::GetUndefined(context->GetEnv());
    }
    NapiUtils::SetBooleanProperty(context->GetEnv(), obj, KEY_IS_BOUND, context->GetStateRef().IsBound());
    NapiUtils::SetBooleanProperty(context->GetEnv(), obj, KEY_IS_CLOSE, context->GetStateRef().IsClose());
    NapiUtils::SetBooleanProperty(context->GetEnv(), obj, KEY_IS_CONNECTED, context->GetStateRef().IsConnected());
    return obj;
}

napi_value LocalSocketServerGetLocalAddressCallback(LocalSocketServerGetLocalAddressContext *context)
{
    auto path = context->GetSocketPath();
    auto strRes = NapiUtils::CreateStringUtf8(context->GetEnv(), path);
    if (NapiUtils::GetValueType(context->GetEnv(), strRes) != napi_string) {
        return NapiUtils::GetUndefined(context->GetEnv());
    }
    return strRes;
}

napi_value LocalSocketServerSetExtraOptionsCallback(LocalSocketServerSetExtraOptionsContext *context)
{
    return NapiUtils::GetUndefined(context->GetEnv());
}

napi_value LocalSocketServerGetExtraOptionsCallback(LocalSocketServerGetExtraOptionsContext *context)
{
    napi_value obj = NapiUtils::CreateObject(context->GetEnv());
    if (NapiUtils::GetValueType(context->GetEnv(), obj) != napi_object) {
        return NapiUtils::GetUndefined(context->GetEnv());
    }
    NapiUtils::SetBooleanProperty(context->GetEnv(), obj, KEY_REUSE_ADDRESS, false);
    NapiUtils::SetInt32Property(context->GetEnv(), obj, KEY_RECEIVE_BUFFER_SIZE,
                                context->GetOptionsRef().GetReceiveBufferSize());
    NapiUtils::SetInt32Property(context->GetEnv(), obj, KEY_SEND_BUFFER_SIZE,
                                context->GetOptionsRef().GetSendBufferSize());
    NapiUtils::SetInt32Property(context->GetEnv(), obj, KEY_TIMEOUT, context->GetOptionsRef().GetSocketTimeout());
    return obj;
}

napi_value LocalSocketServerGetSocketFdCallback(LocalSocketServerGetSocketFdContext *context)
{
    int socketFd = context->GetSocketFd();
    return NapiUtils::CreateInt32(context->GetEnv(), socketFd);
}

napi_value LocalSocketConnectionSendCallback(LocalSocketServerSendContext *context)
{
    return NapiUtils::GetUndefined(context->GetEnv());
}

napi_value LocalSocketConnectionCloseCallback(LocalSocketServerCloseContext *context)
{
    auto manager = context->GetSharedManager();
    if (manager != nullptr) {
        NETSTACK_LOGD("local socket connection close, delete js ref");
        manager->DeleteEventReference(context->GetEnv());
    }
    return NapiUtils::GetUndefined(context->GetEnv());
}

napi_value LocalSocketConnectionGetLocalAddressCallback(LocalSocketServerGetLocalAddressContext *context)
{
    auto path = context->GetSocketPath();
    auto strRes = NapiUtils::CreateStringUtf8(context->GetEnv(), path);
    if (NapiUtils::GetValueType(context->GetEnv(), strRes) != napi_string) {
        return NapiUtils::GetUndefined(context->GetEnv());
    }
    return strRes;
}

napi_value LocalSocketConnectionGetSocketFdCallback(LocalSocketServerGetSocketFdContext *context)
{
    int socketFd = context->GetConnectionSocketFd();
    return NapiUtils::CreateInt32(context->GetEnv(), socketFd);
}
} // namespace OHOS::NetStack::Socket::LocalSocketExec
