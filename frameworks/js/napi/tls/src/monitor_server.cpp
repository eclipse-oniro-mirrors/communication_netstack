/*
 * Copyright (c) 2023 Huawei Device Co., Ltd.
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

#include "monitor_server.h"

#include <cstddef>
#include <memory>
#include <shared_mutex>
#include <deque>
#include <mutex>
#include <new>
#include <cerrno>
#include <unordered_map>
#include <unordered_set>
#include <utility>

#include <napi/native_api.h>
#include <napi/native_common.h>
#include <securec.h>
#include <uv.h>

#include "module_template.h"
#include "napi_utils.h"
#include "netstack_log.h"

#include "tls_socket_server.h"
#include "tlssocketserver_module.h"

namespace OHOS {
namespace NetStack {
namespace TlsSocketServer {
namespace {
constexpr int PARAM_OPTION = 1;
constexpr int PARAM_OPTION_CALLBACK = 2;
constexpr std::string_view EVENT_MESSAGE = "message";
constexpr std::string_view EVENT_CONNECT = "connect";
constexpr std::string_view EVENT_CLOSE = "close";
constexpr std::string_view EVENT_ERROR = "error";

constexpr const char *PROPERTY_ADDRESS = "address";
constexpr const char *PROPERTY_FAMILY = "family";
constexpr const char *PROPERTY_PORT = "port";
constexpr const char *PROPERTY_SIZE = "size";
constexpr const char *ON_MESSAGE = "message";
constexpr const char *ON_REMOTE_INFO = "remoteInfo";

// LCOV_EXCL_START
napi_value NewInstanceWithConstructor(napi_env env, napi_callback_info info, napi_value jsConstructor, int32_t counter,
                                      std::shared_ptr<EventManager> eventManager)
{
    napi_value result = nullptr;
    NAPI_CALL(env, napi_new_instance(env, jsConstructor, 0, nullptr, &result));

    auto sharedManager = new (std::nothrow) std::shared_ptr<EventManager>();
    if (sharedManager == nullptr) {
        return result;
    }
    *sharedManager = eventManager;
    napi_status wrapStatus = napi_wrap(
        env, result, reinterpret_cast<void *>(sharedManager),
        [](napi_env, void *data, void *) {
            NETSTACK_LOGI("socket handle is finalized");
            auto sharedManager = static_cast<std::shared_ptr<EventManager> *>(data);
            if (sharedManager != nullptr) {
                auto manager = *sharedManager;
                std::shared_ptr<TLSSocketServer::Connection> ptrConnection;
                {
                    std::unique_lock<std::shared_mutex> lock(manager->GetDataMutex());
                    auto connWrapper =
                        static_cast<std::shared_ptr<TLSSocketServer::Connection> *>(manager->GetData());
                    if (connWrapper != nullptr) {
                        ptrConnection = *connWrapper;
                        manager->SetData(nullptr);
                        delete connWrapper;
                    }
                }
                if (ptrConnection != nullptr) {
                    int32_t clientId = ptrConnection->GetClientID();
                    int32_t socketFd = ptrConnection->GetSocketFd();
                    auto tlsServer = ptrConnection->GetOwner().lock();
                    ptrConnection->Close();
                    ptrConnection->CallOnCloseCallback(socketFd);
                    if (tlsServer != nullptr) {
                        tlsServer->RemoveConnectByClientID(clientId);
                    }
                }
            }
            delete sharedManager;
        },
        nullptr, nullptr);
    if (wrapStatus != napi_ok) {
        NETSTACK_LOGE("napi_wrap failed, status: %{public}d", wrapStatus);
        delete sharedManager;
        return result;
    }
    ModuleTemplate::SetWrappedObjectTypeTag(env, result, ModuleTemplate::WrappedObjectType::SHARED_MANAGER);

    return result;
}
// LCOV_EXCL_STOP

napi_value ConstructTLSSocketConnection(napi_env env, napi_callback_info info, int32_t counter,
                                        std::shared_ptr<EventManager> eventManager)
{
    napi_value jsConstructor = nullptr;
    std::initializer_list<napi_property_descriptor> properties = {
        DECLARE_NAPI_FUNCTION(TLSSocketServerModuleExports::TLSSocketConnection::FUNCTION_GET_CERTIFICATE,
                              TLSSocketServerModuleExports::TLSSocketConnection::GetCertificate),
        DECLARE_NAPI_FUNCTION(TLSSocketServerModuleExports::TLSSocketConnection::FUNCTION_GET_REMOTE_CERTIFICATE,
                              TlsSocketServer::TLSSocketServerModuleExports::TLSSocketConnection::GetRemoteCertificate),
        DECLARE_NAPI_FUNCTION(TLSSocketServerModuleExports::TLSSocketConnection::FUNCTION_GET_SIGNATURE_ALGORITHMS,
                              TLSSocketServerModuleExports::TLSSocketConnection::GetSignatureAlgorithms),
        DECLARE_NAPI_FUNCTION(TLSSocketServerModuleExports::TLSSocketConnection::FUNCTION_GET_CIPHER_SUITE,
                              TLSSocketServerModuleExports::TLSSocketConnection::GetCipherSuites),
        DECLARE_NAPI_FUNCTION(TLSSocketServerModuleExports::TLSSocketConnection::FUNCTION_SEND,
                              TLSSocketServerModuleExports::TLSSocketConnection::Send),
        DECLARE_NAPI_FUNCTION(TLSSocketServerModuleExports::TLSSocketConnection::FUNCTION_CLOSE,
                              TLSSocketServerModuleExports::TLSSocketConnection::Close),
        DECLARE_NAPI_FUNCTION(TLSSocketServerModuleExports::TLSSocketConnection::FUNCTION_GET_REMOTE_ADDRESS,
                              TLSSocketServerModuleExports::TLSSocketConnection::GetRemoteAddress),
        DECLARE_NAPI_FUNCTION(TLSSocketServerModuleExports::TLSSocketConnection::FUNCTION_GET_LOCAL_ADDRESS,
                              TLSSocketServerModuleExports::TLSSocketConnection::GetLocalAddress),
        DECLARE_NAPI_FUNCTION(TLSSocketServerModuleExports::TLSSocketConnection::FUNCTION_GET_SOCKET_FD,
                              TLSSocketServerModuleExports::TLSSocketConnection::GetSocketFd),
        DECLARE_NAPI_FUNCTION(TLSSocketServerModuleExports::TLSSocketConnection::FUNCTION_ON,
                              TLSSocketServerModuleExports::TLSSocketConnection::On),
        DECLARE_NAPI_FUNCTION(TLSSocketServerModuleExports::TLSSocketConnection::FUNCTION_OFF,
                              TLSSocketServerModuleExports::TLSSocketConnection::Off),
    };

    auto constructor = [](napi_env env, napi_callback_info info) -> napi_value {
        napi_value thisVal = nullptr;
        NAPI_CALL(env, napi_get_cb_info(env, info, nullptr, nullptr, &thisVal, nullptr));

        return thisVal;
    };

    napi_property_descriptor descriptors[properties.size()];
    std::copy(properties.begin(), properties.end(), descriptors);

    NAPI_CALL_BASE(env,
                   napi_define_class(env, TLSSocketServerModuleExports::INTERFACE_TLS_SOCKET_SERVER_CONNECTION,
                                     NAPI_AUTO_LENGTH, constructor, nullptr, properties.size(), descriptors,
                                     &jsConstructor),
                   NapiUtils::GetUndefined(env));

    if (jsConstructor != nullptr) {
        napi_value result = NewInstanceWithConstructor(env, info, jsConstructor, counter, eventManager);
        NapiUtils::SetInt32Property(env, result, TLSSocketServerModuleExports::TLSSocketConnection::PROPERTY_CLIENT_ID,
                                    counter);
        return result;
    }
    return NapiUtils::GetUndefined(env);
}

napi_value MakeMessageObj(napi_env env, std::shared_ptr<MonitorServer::MessageRecvParma> MessagePara)
{
    void *data = nullptr;
    napi_value arrayBuffer = NapiUtils::CreateArrayBuffer(env, MessagePara->data.size(), &data);
    if (data != nullptr && arrayBuffer != nullptr) {
        if (memcpy_s(data, MessagePara->data.size(), MessagePara->data.c_str(), MessagePara->data.size()) != EOK) {
            NETSTACK_LOGE("memcpy_s failed!");
            return nullptr;
        }
    } else {
        return nullptr;
    }

    napi_value obj = NapiUtils::CreateObject(env);
    napi_value remoteInfo = NapiUtils::CreateObject(env);

    napi_value message = nullptr;
    napi_create_typedarray(env, napi_uint8_array, MessagePara->data.size(), arrayBuffer, 0, &message);
    napi_value address = NapiUtils::CreateStringUtf8(env, MessagePara->remoteInfo_.GetAddress());
    napi_value family = NapiUtils::CreateStringUtf8(env, MessagePara->remoteInfo_.GetFamily());
    napi_value port = NapiUtils::CreateInt32(env, MessagePara->remoteInfo_.GetPort());
    napi_value size = NapiUtils::CreateInt32(env, MessagePara->remoteInfo_.GetSize());
    NapiUtils::SetNamedProperty(env, remoteInfo, PROPERTY_ADDRESS, address);
    NapiUtils::SetNamedProperty(env, remoteInfo, PROPERTY_FAMILY, family);
    NapiUtils::SetNamedProperty(env, remoteInfo, PROPERTY_PORT, port);
    NapiUtils::SetNamedProperty(env, remoteInfo, PROPERTY_SIZE, size);
    NapiUtils::SetNamedProperty(env, obj, ON_MESSAGE, message);
    NapiUtils::SetNamedProperty(env, obj, ON_REMOTE_INFO, remoteInfo);

    return obj;
}

struct OrderedMessageItem {
    napi_env env;
    std::shared_ptr<EventManager> manager;
    MonitorServer::MessageRecvParma *data;
};

struct OrderedMessageChannel {
    napi_env env = nullptr;
    uv_async_t *async = nullptr;
    std::mutex mutex;
    std::deque<OrderedMessageItem> queue;
    bool closing = false;
};

struct OrderedAsyncHandleData {
    std::shared_ptr<OrderedMessageChannel> channel;
};

std::mutex g_orderedChannelsMutex;
std::unordered_map<napi_env, std::shared_ptr<OrderedMessageChannel>> g_orderedChannels;
std::unordered_set<napi_env> g_cleanedEnvs;
constexpr size_t MAX_ORDERED_MESSAGE_QUEUE = 1024;

enum class OrderedPushResult {
    PUSHED,
    UNAVAILABLE,
    DROPPED,
    QUEUE_OVERFLOW,
};

void EmitMessageOnLoop(napi_env env, const std::shared_ptr<EventManager> &manager,
                       MonitorServer::MessageRecvParma *data)
{
    std::shared_ptr<MonitorServer::MessageRecvParma> param(data);
    napi_handle_scope scope = NapiUtils::OpenScope(env);
    auto obj = MakeMessageObj(env, param);
    if (obj != nullptr) {
        manager->Emit(std::string(EVENT_MESSAGE),
                      std::make_pair(NapiUtils::GetUndefined(env), obj));
    }
    NapiUtils::CloseScope(env, scope);
}

void CloseOrderedMessageChannel(std::shared_ptr<OrderedMessageChannel> channel)
{
    if (channel == nullptr) {
        return;
    }
    uv_async_t *async = nullptr;
    {
        std::lock_guard<std::mutex> lock(channel->mutex);
        async = channel->async;
        channel->async = nullptr;
    }
    if (async == nullptr) {
        return;
    }
    uv_close(reinterpret_cast<uv_handle_t *>(async), [](uv_handle_t *handle) {
        auto *handleData = static_cast<OrderedAsyncHandleData *>(handle->data);
        delete handleData;
        delete reinterpret_cast<uv_async_t *>(handle);
    });
}

void OrderedMessageAsyncCallback(uv_async_t *handle)
{
    auto *handleData = static_cast<OrderedAsyncHandleData *>(handle->data);
    if (handleData == nullptr || handleData->channel == nullptr) {
        return;
    }
    std::shared_ptr<OrderedMessageChannel> channel = handleData->channel;
    std::deque<OrderedMessageItem> local;
    {
        std::lock_guard<std::mutex> lock(channel->mutex);
        local.swap(channel->queue);
    }
    for (auto &item : local) {
        EmitMessageOnLoop(item.env, item.manager, item.data);
    }
}

void CleanupOrderedMessageChannel(void *arg)
{
    auto *rawChannel = static_cast<OrderedMessageChannel *>(arg);
    if (rawChannel == nullptr) {
        return;
    }
    std::shared_ptr<OrderedMessageChannel> channel;
    {
        std::lock_guard<std::mutex> lock(g_orderedChannelsMutex);
        auto it = g_orderedChannels.find(rawChannel->env);
        if (it == g_orderedChannels.end() || it->second.get() != rawChannel) {
            return;
        }
        channel = it->second;
        g_cleanedEnvs.insert(rawChannel->env);
        g_orderedChannels.erase(it);
    }
    std::deque<OrderedMessageItem> local;
    {
        std::lock_guard<std::mutex> lock(channel->mutex);
        channel->closing = true;
        local.swap(channel->queue);
    }
    if (!local.empty()) {
        NETSTACK_LOGE("env cleanup drops %{public}d pending message events", static_cast<int>(local.size()));
    }
    for (auto &item : local) {
        delete item.data;
    }
    CloseOrderedMessageChannel(channel);
}

bool EnsureOrderedMessageAsync(napi_env env)
{
    if (env == nullptr) {
        return false;
    }
    std::lock_guard<std::mutex> lock(g_orderedChannelsMutex);
    if (g_orderedChannels.find(env) != g_orderedChannels.end()) {
        return true;
    }
    uv_loop_s *loop = nullptr;
    if (napi_get_uv_event_loop(env, &loop) != napi_ok || loop == nullptr) {
        return false;
    }
    auto channel = std::make_shared<OrderedMessageChannel>();
    channel->env = env;
    auto *async = new (std::nothrow) uv_async_t;
    auto *handleData = new (std::nothrow) OrderedAsyncHandleData();
    if (async == nullptr || handleData == nullptr) {
        delete async;
        delete handleData;
        return false;
    }
    handleData->channel = channel;
    async->data = handleData;
    int ret = uv_async_init(loop, async, OrderedMessageAsyncCallback);
    if (ret != 0) {
        NETSTACK_LOGE("uv_async_init failed, ret=%{public}d", ret);
        delete async;
        delete handleData;
        return false;
    }
    uv_unref(reinterpret_cast<uv_handle_t *>(async));
    channel->async = async;
    g_orderedChannels[env] = channel;
    g_cleanedEnvs.erase(env);
    if (napi_add_env_cleanup_hook(env, CleanupOrderedMessageChannel, channel.get()) != napi_ok) {
        // handleData owns a shared_ptr to channel, so channel stays alive until the uv_close callback.
        g_orderedChannels.erase(env);
        CloseOrderedMessageChannel(channel);
        return false;
    }
    return true;
}

OrderedPushResult PushOrderedMessage(napi_env env, const std::shared_ptr<EventManager> &manager,
                                     MonitorServer::MessageRecvParma *data)
{
    std::shared_ptr<OrderedMessageChannel> channel;
    bool envCleaned = false;
    {
        std::lock_guard<std::mutex> lock(g_orderedChannelsMutex);
        envCleaned = (g_cleanedEnvs.find(env) != g_cleanedEnvs.end());
        auto it = g_orderedChannels.find(env);
        if (it != g_orderedChannels.end()) {
            channel = it->second;
        }
    }
    if (envCleaned) {
        delete data;
        return OrderedPushResult::DROPPED;
    }
    if (channel == nullptr || manager == nullptr) {
        return OrderedPushResult::UNAVAILABLE;
    }
    {
        std::lock_guard<std::mutex> lock(channel->mutex);
        if (channel->closing || channel->async == nullptr) {
            // Env is tearing down; do not fall back to uv_queue_work against a dying env.
            delete data;
            return OrderedPushResult::DROPPED;
        }
        if (channel->queue.size() >= MAX_ORDERED_MESSAGE_QUEUE) {
            NETSTACK_LOGE("ordered message queue overflow, clientId=%{public}d bytes=%{public}d",
                          data->clientID, static_cast<int>(data->data.size()));
            return OrderedPushResult::QUEUE_OVERFLOW;
        }
        bool empty = channel->queue.empty();
        channel->queue.push_back({env, manager, data});
        if (empty) {
            uv_async_send(channel->async);
        }
    }
    return OrderedPushResult::PUSHED;
}

void EventMessageCallback(uv_work_t *work, int status)
{
    (void)status;
    if (work == nullptr) {
        NETSTACK_LOGE("work is nullptr");
        return;
    }
    auto workWrapper = static_cast<UvWorkWrapperShared *>(work->data);
    if (workWrapper == nullptr) {
        NETSTACK_LOGE("workWrapper is nullptr");
        delete work;
        return;
    }
    std::shared_ptr<MonitorServer::MessageRecvParma> ptrMessageRecvParma(
        static_cast<MonitorServer::MessageRecvParma *>(workWrapper->data));
    if (ptrMessageRecvParma == nullptr) {
        NETSTACK_LOGE("messageRecvParma is nullptr");
        delete workWrapper;
        delete work;
        return;
    }
    if (workWrapper->manager == nullptr) {
        NETSTACK_LOGE("manager is nullptr");
        delete workWrapper;
        delete work;
        return;
    }
    napi_handle_scope scope = NapiUtils::OpenScope(workWrapper->env);
    auto obj = MakeMessageObj(workWrapper->env, ptrMessageRecvParma);
    if (obj == nullptr) {
        NapiUtils::CloseScope(workWrapper->env, scope);
        delete workWrapper;
        delete work;
        return;
    }

    workWrapper->manager->Emit(workWrapper->type, std::make_pair(NapiUtils::GetUndefined(workWrapper->env), obj));
    NapiUtils::CloseScope(workWrapper->env, scope);

    delete workWrapper;
    delete work;
}

void EventConnectCallback(uv_work_t *work, int status)
{
    (void)status;
    if (work == nullptr) {
        NETSTACK_LOGE("work is nullptr");
        return;
    }
    auto workWrapper = static_cast<UvWorkWrapperShared *>(work->data);
    if (workWrapper == nullptr) {
        NETSTACK_LOGE("workWrapper is nullptr");
        delete work;
        return;
    }
    std::shared_ptr<MonitorServer::MessageParma> messageParma(
        static_cast<MonitorServer::MessageParma *>(workWrapper->data));
    if (messageParma == nullptr) {
        NETSTACK_LOGE("messageParma is nullptr");
        delete workWrapper;
        delete work;
        return;
    }
    auto clientid = messageParma->clientID;
    auto eventManager = messageParma->eventManager;
    napi_handle_scope scope = NapiUtils::OpenScope(workWrapper->env);
    napi_callback_info info = nullptr;
    napi_value obj = ConstructTLSSocketConnection(workWrapper->env, info, clientid, eventManager);
    workWrapper->manager->Emit(workWrapper->type, std::make_pair(NapiUtils::GetUndefined(workWrapper->env), obj));
    NapiUtils::CloseScope(workWrapper->env, scope);
    delete workWrapper;
    delete work;
}

void EventCloseCallback(uv_work_t *work, int status)
{
    (void)status;
    if (work == nullptr) {
        NETSTACK_LOGE("work is nullptr");
        return;
    }
    auto workWrapper = static_cast<UvWorkWrapperShared *>(work->data);
    if (workWrapper == nullptr) {
        NETSTACK_LOGE("workWrapper is nullptr");
        delete work;
        return;
    }
    if (workWrapper->manager == nullptr) {
        NETSTACK_LOGE("manager is nullptr");
        delete workWrapper;
        delete work;
        return;
    }
    napi_handle_scope scope = NapiUtils::OpenScope(workWrapper->env);
    napi_value obj = nullptr;
    workWrapper->manager->Emit(workWrapper->type, std::make_pair(NapiUtils::GetUndefined(workWrapper->env), obj));
    NapiUtils::CloseScope(workWrapper->env, scope);
    delete workWrapper;
    delete work;
}

void EventErrorCallback(uv_work_t *work, int status)
{
    (void)status;
    if (work == nullptr) {
        NETSTACK_LOGE("work is nullptr");
        return;
    }
    auto workWrapper = static_cast<UvWorkWrapperShared *>(work->data);
    if (workWrapper == nullptr) {
        NETSTACK_LOGE("workWrapper is nullptr");
        delete work;
        return;
    }
    std::shared_ptr<std::pair<int32_t, std::string>> err(
        static_cast<std::pair<int32_t, std::string> *>(workWrapper->data));
    if (err == nullptr) {
        NETSTACK_LOGE("err is nullptr");
        delete workWrapper;
        delete work;
        return;
    }
    if (workWrapper->manager == nullptr) {
        NETSTACK_LOGE("manager is nullptr");
        delete workWrapper;
        delete work;
        return;
    }
    napi_handle_scope scope = NapiUtils::OpenScope(workWrapper->env);
    napi_value obj = NapiUtils::CreateObject(workWrapper->env);
    napi_value errorNumber = NapiUtils::CreateInt32(workWrapper->env, err->first);
    napi_value errorString = NapiUtils::CreateStringUtf8(workWrapper->env, err->second);
    NapiUtils::SetNamedProperty(workWrapper->env, obj, "errorNumber", errorNumber);
    NapiUtils::SetNamedProperty(workWrapper->env, obj, "errorString", errorString);
    std::pair<napi_value, napi_value> arg = {NapiUtils::GetUndefined(workWrapper->env), obj};
    workWrapper->manager->Emit(workWrapper->type, arg);
    NapiUtils::CloseScope(workWrapper->env, scope);
    delete workWrapper;
    delete work;
}

void DeleteErrorPair(void *data)
{
    delete static_cast<std::pair<int32_t, std::string> *>(data);
}

void EmitErrorEvent(const std::shared_ptr<EventManager> &eventManager, int32_t errorNumber,
                    const std::string &errorString)
{
    if (eventManager == nullptr || !eventManager->HasEventListener(std::string(EVENT_ERROR))) {
        return;
    }
    eventManager->EmitByUvWithoutCheckShared(std::string(EVENT_ERROR),
        new std::pair<int32_t, std::string>(errorNumber, errorString), EventErrorCallback, DeleteErrorPair);
}

void DropPendingOrderedMessages(const std::shared_ptr<EventManager> &manager)
{
    if (manager == nullptr) {
        return;
    }
    std::shared_ptr<OrderedMessageChannel> channel;
    {
        std::lock_guard<std::mutex> lock(g_orderedChannelsMutex);
        auto it = g_orderedChannels.find(manager->GetEnv());
        if (it != g_orderedChannels.end()) {
            channel = it->second;
        }
    }
    if (channel == nullptr) {
        return;
    }
    std::lock_guard<std::mutex> lock(channel->mutex);
    for (auto it = channel->queue.begin(); it != channel->queue.end();) {
        if (it->manager == manager) {
            delete it->data;
            it = channel->queue.erase(it);
        } else {
            ++it;
        }
    }
}
} // namespace

MonitorServer::MonitorServer() {}

MonitorServer::~MonitorServer() {}

// LCOV_EXCL_START
napi_value MonitorServer::On(napi_env env, napi_callback_info info)
{
    napi_value thisVal = nullptr;
    size_t paramsCount = MAX_PARAM_NUM;
    napi_value params[MAX_PARAM_NUM] = {nullptr};
    NAPI_CALL(env, napi_get_cb_info(env, info, &paramsCount, params, &thisVal, nullptr));

    if (paramsCount != PARAM_OPTION_CALLBACK || NapiUtils::GetValueType(env, params[0]) != napi_string ||
        NapiUtils::GetValueType(env, params[1]) != napi_function) {
        NETSTACK_LOGE("on off once interface para: [string, function]");
        napi_throw_error(env, std::to_string(PARSE_ERROR_CODE).c_str(), PARSE_ERROR_MSG);
        return NapiUtils::GetUndefined(env);
    }
    std::shared_ptr<EventManager> *sharedManager = nullptr;
    napi_unwrap(env, thisVal, reinterpret_cast<void **>(&sharedManager));
    if (!ModuleTemplate::CheckWrappedObjectTypeTag(
            env, thisVal, ModuleTemplate::WrappedObjectType::SHARED_MANAGER) ||
        sharedManager == nullptr || *sharedManager == nullptr) {
        NETSTACK_LOGE("manager is nullptr");
        return NapiUtils::GetUndefined(env);
    }
    auto manager = *sharedManager;
    std::shared_ptr<TLSSocketServer> tlsSocketServer;
    {
        std::shared_lock<std::shared_mutex> lock(manager->GetDataMutex());
        auto tlsServerWrapper = reinterpret_cast<std::shared_ptr<TLSSocketServer> *>(manager->GetData());
        if (tlsServerWrapper != nullptr) {
            tlsSocketServer = *tlsServerWrapper;
        }
    }
    if (tlsSocketServer == nullptr) {
        NETSTACK_LOGE("tlsSocketServer is null");
        return NapiUtils::GetUndefined(env);
    }

    const std::string event = NapiUtils::GetStringFromValueUtf8(env, params[0]);
    manager->AddListener(env, event, params[1], false, false);
    TLSServerRegEvent(event, tlsSocketServer.get(), manager);
    return NapiUtils::GetUndefined(env);
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
napi_value MonitorServer::ConnectionOn(napi_env env, napi_callback_info info)
{
    napi_value thisVal = nullptr;
    size_t paramsCount = MAX_PARAM_NUM;
    napi_value params[MAX_PARAM_NUM] = {nullptr};
    NAPI_CALL(env, napi_get_cb_info(env, info, &paramsCount, params, &thisVal, nullptr));

    if (!NapiUtils::HasNamedProperty(env, thisVal,
                                     TLSSocketServerModuleExports::TLSSocketConnection::PROPERTY_CLIENT_ID)) {
        NETSTACK_LOGI("not found Property clientId");
        return NapiUtils::GetUndefined(env);
    }

    int clientid = NapiUtils::GetInt32Property(env, thisVal,
                                               TLSSocketServerModuleExports::TLSSocketConnection::PROPERTY_CLIENT_ID);

    if (paramsCount != PARAM_OPTION_CALLBACK || NapiUtils::GetValueType(env, params[0]) != napi_string ||
        NapiUtils::GetValueType(env, params[1]) != napi_function) {
        NETSTACK_LOGE("on off once interface para: [string, function]");
        napi_throw_error(env, std::to_string(PARSE_ERROR_CODE).c_str(), PARSE_ERROR_MSG);
        return NapiUtils::GetUndefined(env);
    }
    std::shared_ptr<EventManager> *sharedManager = nullptr;
    napi_unwrap(env, thisVal, reinterpret_cast<void **>(&sharedManager));
    if (!ModuleTemplate::CheckWrappedObjectTypeTag(
            env, thisVal, ModuleTemplate::WrappedObjectType::SHARED_MANAGER) ||
        sharedManager == nullptr || *sharedManager == nullptr) {
        NETSTACK_LOGE("manager is nullptr");
        return NapiUtils::GetUndefined(env);
    }
    auto manager = *sharedManager;
    std::shared_ptr<TLSSocketServer::Connection> ptrConnection;
    {
        std::shared_lock<std::shared_mutex> lock(manager->GetDataMutex());
        auto connWrapper = static_cast<std::shared_ptr<TLSSocketServer::Connection> *>(manager->GetData());
        if (connWrapper != nullptr) {
            ptrConnection = *connWrapper;
        }
    }
    std::shared_ptr<TLSSocketServer> tlsSocketServer;
    if (ptrConnection != nullptr) {
        tlsSocketServer = ptrConnection->GetOwner().lock();
    }
    if (tlsSocketServer == nullptr) {
        NETSTACK_LOGE("tlsSocketServer is null");
        return NapiUtils::GetUndefined(env);
    }

    const std::string event = NapiUtils::GetStringFromValueUtf8(env, params[0]);

    manager->AddListener(env, event, params[1], false, false);
    TLSConnectionRegEvent(event, tlsSocketServer.get(), clientid, manager);
    return NapiUtils::GetUndefined(env);
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
napi_value MonitorServer::Off(napi_env env, napi_callback_info info)
{
    napi_value thisVal = nullptr;
    size_t paramsCount = MAX_PARAM_NUM;
    napi_value params[MAX_PARAM_NUM] = {nullptr};
    NAPI_CALL(env, napi_get_cb_info(env, info, &paramsCount, params, &thisVal, nullptr));

    if ((paramsCount != PARAM_OPTION && paramsCount != PARAM_OPTION_CALLBACK) ||
        NapiUtils::GetValueType(env, params[0]) != napi_string) {
        NETSTACK_LOGE("on off once interface para: [string, function?]");
        napi_throw_error(env, std::to_string(PARSE_ERROR_CODE).c_str(), PARSE_ERROR_MSG);
        return NapiUtils::GetUndefined(env);
    }

    if (paramsCount == PARAM_OPTION_CALLBACK && NapiUtils::GetValueType(env, params[1]) != napi_function) {
        NETSTACK_LOGE("on off once interface para: [string, function]");
        napi_throw_error(env, std::to_string(PARSE_ERROR_CODE).c_str(), PARSE_ERROR_MSG);
        return NapiUtils::GetUndefined(env);
    }
    std::shared_ptr<EventManager> *sharedManager = nullptr;
    napi_unwrap(env, thisVal, reinterpret_cast<void **>(&sharedManager));
    if (!ModuleTemplate::CheckWrappedObjectTypeTag(
            env, thisVal, ModuleTemplate::WrappedObjectType::SHARED_MANAGER) ||
        sharedManager == nullptr || *sharedManager == nullptr) {
        NETSTACK_LOGE("manager is nullptr");
        return NapiUtils::GetUndefined(env);
    }
    auto manager = *sharedManager;
    std::shared_ptr<TLSSocketServer> tlsSocketServer;
    {
        std::shared_lock<std::shared_mutex> lock(manager->GetDataMutex());
        auto tlsServerWrapper = reinterpret_cast<std::shared_ptr<TLSSocketServer> *>(manager->GetData());
        if (tlsServerWrapper != nullptr) {
            tlsSocketServer = *tlsServerWrapper;
        }
    }
    if (tlsSocketServer == nullptr) {
        NETSTACK_LOGE("tlsSocketServer is null");
        return NapiUtils::GetUndefined(env);
    }

    const std::string event = NapiUtils::GetStringFromValueUtf8(env, params[0]);
    if (event == EVENT_CONNECT) {
        tlsSocketServer->OffConnect();
    }
    if (event == EVENT_ERROR) {
        tlsSocketServer->OffError();
    }

    if (paramsCount == PARAM_OPTION_CALLBACK) {
        manager->DeleteListener(event, params[1]);
    } else {
        NETSTACK_LOGI("SubEvent op=off_all kit=networkKit event=%{public}s", event.c_str());
        manager->DeleteListener(event);
    }
    return NapiUtils::GetUndefined(env);
}
// LCOV_EXCL_STOP

// LCOV_EXCL_START
napi_value MonitorServer::ConnectionOff(napi_env env, napi_callback_info info)
{
    napi_value thisVal = nullptr;
    size_t paramsCount = MAX_PARAM_NUM;
    napi_value params[MAX_PARAM_NUM] = {nullptr};
    NAPI_CALL(env, napi_get_cb_info(env, info, &paramsCount, params, &thisVal, nullptr));

    int clientid = NapiUtils::GetInt32Property(env, thisVal,
                                               TLSSocketServerModuleExports::TLSSocketConnection::PROPERTY_CLIENT_ID);

    if ((paramsCount != PARAM_OPTION && paramsCount != PARAM_OPTION_CALLBACK) ||
        NapiUtils::GetValueType(env, params[0]) != napi_string) {
        NETSTACK_LOGE("on off once interface para: [string, function?]");
        napi_throw_error(env, std::to_string(PARSE_ERROR_CODE).c_str(), PARSE_ERROR_MSG);
        return NapiUtils::GetUndefined(env);
    }

    if (paramsCount == PARAM_OPTION_CALLBACK && NapiUtils::GetValueType(env, params[1]) != napi_function) {
        NETSTACK_LOGE("on off once interface para: [string, function]");
        napi_throw_error(env, std::to_string(PARSE_ERROR_CODE).c_str(), PARSE_ERROR_MSG);
        return NapiUtils::GetUndefined(env);
    }
    std::shared_ptr<EventManager> *sharedManager = nullptr;
    napi_unwrap(env, thisVal, reinterpret_cast<void **>(&sharedManager));
    if (!ModuleTemplate::CheckWrappedObjectTypeTag(
            env, thisVal, ModuleTemplate::WrappedObjectType::SHARED_MANAGER) ||
        sharedManager == nullptr || *sharedManager == nullptr) {
        NETSTACK_LOGE("manager is nullptr");
        return NapiUtils::GetUndefined(env);
    }
    auto manager = *sharedManager;
    std::shared_ptr<TLSSocketServer::Connection> ptrConnection;
    {
        std::shared_lock<std::shared_mutex> lock(manager->GetDataMutex());
        auto connWrapper = static_cast<std::shared_ptr<TLSSocketServer::Connection> *>(manager->GetData());
        if (connWrapper != nullptr) {
            ptrConnection = *connWrapper;
        }
    }
    std::shared_ptr<TLSSocketServer> tlsSocketServer;
    if (ptrConnection != nullptr) {
        tlsSocketServer = ptrConnection->GetOwner().lock();
    }
    if (tlsSocketServer == nullptr) {
        NETSTACK_LOGE("tlsSocketServer is null");
        return NapiUtils::GetUndefined(env);
    }

    const std::string event = NapiUtils::GetStringFromValueUtf8(env, params[0]);
    TLSConnectionUnRegEvent(event, tlsSocketServer.get(), clientid);
    if (paramsCount == PARAM_OPTION_CALLBACK) {
        manager->DeleteListener(event, params[1]);
    } else {
        NETSTACK_LOGI("SubEvent op=off_all kit=networkKit event=%{public}s", event.c_str());
        manager->DeleteListener(event);
    }
    return NapiUtils::GetUndefined(env);
}
// LCOV_EXCL_STOP


void MonitorServer::TLSServerRegEvent(std::string event, TLSSocketServer *tlsSocketServer,
                                      const std::shared_ptr<EventManager> &ServerEventManager)
{
    if (event == EVENT_CONNECT) {
        tlsSocketServer->OnConnect(
            [this, ServerEventManager](auto clientFd, std::shared_ptr<EventManager> eventManager) {
                if (ServerEventManager->HasEventListener(std::string(EVENT_CONNECT))) {
                    auto messageParma = new MonitorServer::MessageParma();
                    messageParma->clientID = clientFd;
                    messageParma->eventManager = eventManager;
                    ServerEventManager->EmitByUvWithoutCheckShared(std::string(EVENT_CONNECT), messageParma,
                        EventConnectCallback);
                }
            });
    }
    if (event == EVENT_ERROR) {
        tlsSocketServer->OnError([this, ServerEventManager](auto errorNumber, auto errorString) {
            errorNumber_ = errorNumber;
            errorString_ = errorString;
            EmitErrorEvent(ServerEventManager, errorNumber_, errorString_);
        });
    }
}

void MonitorServer::TLSConnectionRegEvent(std::string event, TLSSocketServer *tlsSocketServer, int clientId,
                                          const std::shared_ptr<EventManager> &eventManager)
{
    if (event == EVENT_MESSAGE) {
        InsertEventMessage(tlsSocketServer, clientId, eventManager);
    }
    if (event == EVENT_CLOSE) {
        auto ptrConnection = tlsSocketServer->GetConnectionByClientID(clientId);
        if (ptrConnection != nullptr) {
            ptrConnection->OnClose([this, eventManager](auto clientFd) {
                eventManager->EmitByUvWithoutCheckShared(std::string(EVENT_CLOSE), nullptr,
                    EventCloseCallback);
            });
        }
    }
    if (event == EVENT_ERROR) {
        auto ptrConnection = tlsSocketServer->GetConnectionByClientID(clientId);
        if (ptrConnection != nullptr) {
            ptrConnection->OnError([this, eventManager](auto errorNumber, auto errorString) {
                EmitErrorEvent(eventManager, errorNumber, errorString);
            });
        }
    }
}

void MonitorServer::InsertEventMessage(TLSSocketServer *tlsSocketServer, int clientId,
    const std::shared_ptr<EventManager> &eventManager)
{
    if (tlsSocketServer == nullptr) {
        return;
    }

    auto ptrConnection = tlsSocketServer->GetConnectionByClientID(clientId);
    if (ptrConnection != nullptr) {
        napi_env env = eventManager->GetEnv();
        EnsureOrderedMessageAsync(env);
        // Only message events are serialized by the ordered channel; connect/close/error still use
        // EmitByUvWithoutCheckShared, so ordering across different event types is not guaranteed.
        ptrConnection->OnMessage([this, eventManager, env](auto clientFd, auto data, auto remoteInfo) {
            EmitMessageEvent(eventManager, env, clientFd, data, remoteInfo);
        });
    }
}

namespace {
void DeleteMessageRecvParma(void *data)
{
    delete static_cast<MonitorServer::MessageRecvParma *>(data);
}
} // namespace

void MonitorServer::EmitMessageEvent(const std::shared_ptr<EventManager> &eventManager, napi_env env,
    const int &clientFd, std::string data, const Socket::SocketRemoteInfo &remoteInfo)
{
    if (!eventManager->HasEventListener(std::string(EVENT_MESSAGE))) {
        return;
    }
    auto messageRecvParma = new MessageRecvParma();
    messageRecvParma->clientID = clientFd;
    messageRecvParma->data = std::move(data);
    messageRecvParma->remoteInfo_.SetAddress(remoteInfo.GetAddress());
    messageRecvParma->remoteInfo_.SetFamilyByStr(remoteInfo.GetFamily());
    messageRecvParma->remoteInfo_.SetPort(remoteInfo.GetPort());
    messageRecvParma->remoteInfo_.SetSize(remoteInfo.GetSize());
    auto result = PushOrderedMessage(env, eventManager, messageRecvParma);
    if (result == OrderedPushResult::UNAVAILABLE) {
        eventManager->EmitByUvWithoutCheckShared(std::string(EVENT_MESSAGE), messageRecvParma,
            EventMessageCallback, DeleteMessageRecvParma);
    } else if (result == OrderedPushResult::QUEUE_OVERFLOW) {
        HandleOrderedQueueOverflow(eventManager, clientFd, messageRecvParma);
    }
}

void MonitorServer::HandleOrderedQueueOverflow(const std::shared_ptr<EventManager> &eventManager, int32_t clientId,
    MessageRecvParma *data)
{
    delete data;
    EmitErrorEvent(eventManager, TlsSocket::TlsSocketError::TLS_ERR_SYS_BASE + ENOBUFS,
                   "ordered message queue overflow, connection closed");
    std::shared_ptr<TLSSocketServer::Connection> connection;
    {
        std::shared_lock<std::shared_mutex> lock(eventManager->GetDataMutex());
        auto *wrapper = static_cast<std::shared_ptr<TLSSocketServer::Connection> *>(eventManager->GetData());
        if (wrapper != nullptr) {
            connection = *wrapper;
        }
    }
    if (connection == nullptr) {
        return;
    }
    int32_t socketFd = connection->GetSocketFd();
    auto server = connection->GetOwner().lock();
    (void)connection->Close();
    if (server != nullptr) {
        server->RemoveConnectByClientID(connection->GetClientID());
    }
    connection->CallOnCloseCallback(socketFd);
    DropPendingOrderedMessages(eventManager);
}

void MonitorServer::TLSConnectionUnRegEvent(std::string event, TLSSocketServer *tlsSocketServer, int clientId)
{
    if (event == EVENT_MESSAGE) {
        auto ptrConnection = tlsSocketServer->GetConnectionByClientID(clientId);
        if (ptrConnection != nullptr) {
            ptrConnection->OffMessage();
        }
    }
    if (event == EVENT_CLOSE) {
        auto ptrConnection = tlsSocketServer->GetConnectionByClientID(clientId);
        if (ptrConnection != nullptr) {
            ptrConnection->OffClose();
        }
    }
    if (event == EVENT_ERROR) {
        auto ptrConnection = tlsSocketServer->GetConnectionByClientID(clientId);
        if (ptrConnection != nullptr) {
            ptrConnection->OffError();
        }
    }
}
} // namespace TlsSocketServer
} // namespace NetStack
} // namespace OHOS
