/*
 * Copyright (c) 2021-2024 Huawei Device Co., Ltd.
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

#include "module_template.h"

#include <algorithm>
#include <cstring>
#include <functional>
#include <initializer_list>
#include <memory>
#include <new>
#include <string>

#include "event_manager.h"
#include "netstack_log.h"
#ifndef CROSS_PLATFORM
#include "hi_app_event_report.h"
#endif

namespace OHOS::NetStack::ModuleTemplate {
static constexpr const int EVENT_PARAM_NUM = 2;
static constexpr const char *INTERFACE_LOCAL_SOCKET = "LocalSocket";
static constexpr const char *INTERFACE_TLS_SOCKET = "TLSSocket";
static constexpr const char *INTERFACE_WEB_SOCKET = "WebSocket";
static constexpr const char *INTERFACE_HTTP_REQUEST = "OHOS_NET_HTTP_HttpRequest";
static constexpr const char *INTERFACE_WEB_SOCKET_SERVER = "WebSocketServer";
static constexpr const char *EVENT_MANAGER = "EVENT_MANAGER";

namespace {
// Use a non-enumerable own property instead of napi_type_tag_object: the ArkJS
// implementation of napi_type_tag_object exposes an enumerable BigInt property,
// which breaks JSON.stringify/Object.keys on wrapped socket and HTTP objects.
constexpr const char *WRAPPED_OBJECT_TYPE_PROPERTY = "__netstack_wrapped_object_type__";
constexpr const char *EVENT_MANAGER_WRAPPER_TAG = "netstack.event_manager_wrapper.v1";
constexpr const char *SHARED_MANAGER_TAG = "netstack.shared_manager.v1";
constexpr const char *HTTP_INTERCEPTOR_CHAIN_TAG = "netstack.http_interceptor_chain.v1";

const char *GetTypeTagName(WrappedObjectType type)
{
    switch (type) {
        case WrappedObjectType::EVENT_MANAGER_WRAPPER:
            return EVENT_MANAGER_WRAPPER_TAG;
        case WrappedObjectType::SHARED_MANAGER:
            return SHARED_MANAGER_TAG;
        case WrappedObjectType::HTTP_INTERCEPTOR_CHAIN:
            return HTTP_INTERCEPTOR_CHAIN_TAG;
        default:
            return nullptr;
    }
}
} // namespace

void SetWrappedObjectTypeTag(napi_env env, napi_value value, WrappedObjectType type)
{
    const char *tagName = GetTypeTagName(type);
    if (env == nullptr || value == nullptr || tagName == nullptr) {
        return;
    }
    napi_value tagValue = nullptr;
    napi_status status = napi_create_string_utf8(env, tagName, NAPI_AUTO_LENGTH, &tagValue);
    if (status != napi_ok || tagValue == nullptr) {
        NETSTACK_LOGE("create wrapped object type tag value failed, status: %{public}d", status);
        return;
    }
    napi_property_descriptor descriptor = {};
    descriptor.utf8name = WRAPPED_OBJECT_TYPE_PROPERTY;
    descriptor.value = tagValue;
    descriptor.attributes = napi_default;
    status = napi_define_properties(env, value, 1, &descriptor);
    if (status != napi_ok) {
        NETSTACK_LOGE("set wrapped object type tag failed, status: %{public}d", status);
    }
}

bool CheckWrappedObjectTypeTag(napi_env env, napi_value value, WrappedObjectType type)
{
    const char *tagName = GetTypeTagName(type);
    if (env == nullptr || value == nullptr || tagName == nullptr) {
        return false;
    }
    napi_value key = nullptr;
    napi_status status = napi_create_string_utf8(env, WRAPPED_OBJECT_TYPE_PROPERTY, NAPI_AUTO_LENGTH, &key);
    if (status != napi_ok || key == nullptr) {
        return false;
    }
    bool hasOwnProperty = false;
    status = napi_has_own_property(env, value, key, &hasOwnProperty);
    if (status != napi_ok || !hasOwnProperty) {
        NETSTACK_LOGE("wrapped object type tag missing, expected type: %{public}d", static_cast<int>(type));
        return false;
    }
    napi_value tagValue = nullptr;
    status = napi_get_property(env, value, key, &tagValue);
    if (status != napi_ok || tagValue == nullptr) {
        return false;
    }
    napi_valuetype valueType = napi_undefined;
    if (napi_typeof(env, tagValue, &valueType) != napi_ok || valueType != napi_string) {
        NETSTACK_LOGE("wrapped object type tag is not string, expected type: %{public}d", static_cast<int>(type));
        return false;
    }
    size_t length = 0;
    if (napi_get_value_string_utf8(env, tagValue, nullptr, 0, &length) != napi_ok) {
        return false;
    }
    std::string tag(length + 1, '\0');
    size_t copied = 0;
    if (napi_get_value_string_utf8(env, tagValue, &tag[0], tag.size(), &copied) != napi_ok) {
        return false;
    }
    bool matched = copied == std::strlen(tagName) && std::strcmp(tag.c_str(), tagName) == 0;
    if (!matched) {
        NETSTACK_LOGE("wrapped object type tag mismatch, expected type: %{public}d", static_cast<int>(type));
    }
    return matched;
}

bool ShouldCreateAsyncWorkForOutAsyncWork(const BaseContext &context,
                                          const std::shared_ptr<EventManager> &sharedManager)
{
    return !context.IsParseOK() || context.IsPermissionDenied() || context.IsNoAllowedHost() ||
           context.IsCleartextNotPermitted() || (sharedManager && sharedManager->IsEventDestroy());
}

static void ThrowParseCodeError(napi_env env, bool isThrowBusinessError)
{
    if (isThrowBusinessError) {
        napi_throw_business_error(env, PARSE_ERROR_CODE, PARSE_ERROR_MSG);
    } else {
        napi_throw_error(env, std::to_string(PARSE_ERROR_CODE).c_str(), PARSE_ERROR_MSG);
    }
}

napi_value OnManagerWrapper(napi_env env, napi_callback_info info, const std::initializer_list<std::string> &events,
                            bool asyncCallback, bool isThrowBusinessError)
{
    napi_value thisVal = nullptr;
    size_t paramsCount = MAX_PARAM_NUM;
    napi_value params[MAX_PARAM_NUM] = {nullptr};
    NAPI_CALL(env, napi_get_cb_info(env, info, &paramsCount, params, &thisVal, nullptr));

    if (paramsCount != EVENT_PARAM_NUM || NapiUtils::GetValueType(env, params[0]) != napi_string ||
        NapiUtils::GetValueType(env, params[1]) != napi_function) {
        NETSTACK_LOGE("on off once interface para: [string, function]");
        ThrowParseCodeError(env, isThrowBusinessError);
        return NapiUtils::GetUndefined(env);
    }

    std::string event = NapiUtils::GetStringFromValueUtf8(env, params[0]);
    if (std::find(events.begin(), events.end(), event) == events.end()) {
        return NapiUtils::GetUndefined(env);
    }

    EventManagerWrapper *wrapper = nullptr;
    auto napiRet = napi_unwrap(env, thisVal, reinterpret_cast<void **>(&wrapper));
    if (napiRet != napi_ok ||
        !CheckWrappedObjectTypeTag(env, thisVal, WrappedObjectType::EVENT_MANAGER_WRAPPER)) {
        NETSTACK_LOGE("event manager wrapper invalid: napi_unwrap or type tag check failed, status=%{public}d", napiRet);
        return NapiUtils::GetUndefined(env);
    }
    if (wrapper == nullptr) {
        NETSTACK_LOGE("event manager wrapper invalid: napi_unwrap or type tag check failed, status=%{public}d", napiRet);
        return NapiUtils::GetUndefined(env);
    }
    auto manager = wrapper->sharedManager;
    if (manager == nullptr) {
        NETSTACK_LOGE("event manager wrapper invalid: napi_unwrap or type tag check failed, status=%{public}d", napiRet);
        return NapiUtils::GetUndefined(env);
    }
    if (manager != nullptr) {
        manager->AddListener(env, event, params[1], false, asyncCallback);
    }

    return NapiUtils::GetUndefined(env);
}

napi_value OnceManagerWrapper(napi_env env, napi_callback_info info, const std::initializer_list<std::string> &events,
                              bool asyncCallback)
{
    napi_value thisVal = nullptr;
    size_t paramsCount = MAX_PARAM_NUM;
    napi_value params[MAX_PARAM_NUM] = {nullptr};
    NAPI_CALL(env, napi_get_cb_info(env, info, &paramsCount, params, &thisVal, nullptr));

    if (paramsCount != EVENT_PARAM_NUM || NapiUtils::GetValueType(env, params[0]) != napi_string ||
        NapiUtils::GetValueType(env, params[1]) != napi_function) {
        NETSTACK_LOGE("on off once interface para: [string, function]");
        return NapiUtils::GetUndefined(env);
    }

    std::string event = NapiUtils::GetStringFromValueUtf8(env, params[0]);
    if (std::find(events.begin(), events.end(), event) == events.end()) {
        return NapiUtils::GetUndefined(env);
    }

    EventManagerWrapper *wrapper = nullptr;
    auto napiRet = napi_unwrap(env, thisVal, reinterpret_cast<void **>(&wrapper));
    if (napiRet != napi_ok ||
        !CheckWrappedObjectTypeTag(env, thisVal, WrappedObjectType::EVENT_MANAGER_WRAPPER)) {
        NETSTACK_LOGE("event manager wrapper invalid: napi_unwrap or type tag check failed, status=%{public}d", napiRet);
        return NapiUtils::GetUndefined(env);
    }
    if (wrapper == nullptr) {
        NETSTACK_LOGE("event manager wrapper invalid: napi_unwrap or type tag check failed, status=%{public}d", napiRet);
        return NapiUtils::GetUndefined(env);
    }
    auto manager = wrapper->sharedManager;
    if (manager != nullptr) {
        manager->AddListener(env, event, params[1], true, asyncCallback);
    }

    return NapiUtils::GetUndefined(env);
}

napi_value OffManagerWrapper(napi_env env, napi_callback_info info, const std::initializer_list<std::string> &events,
                             bool isThrowBusinessError)
{
    napi_value thisVal = nullptr;
    size_t paramsCount = MAX_PARAM_NUM;
    napi_value params[MAX_PARAM_NUM] = {nullptr};
    NAPI_CALL(env, napi_get_cb_info(env, info, &paramsCount, params, &thisVal, nullptr));

    if ((paramsCount != 1 && paramsCount != EVENT_PARAM_NUM) ||
        NapiUtils::GetValueType(env, params[0]) != napi_string) {
        NETSTACK_LOGE("on off once interface para: [string, function?]");
        ThrowParseCodeError(env, isThrowBusinessError);
        return NapiUtils::GetUndefined(env);
    }

    if (paramsCount == EVENT_PARAM_NUM && NapiUtils::GetValueType(env, params[1]) != napi_function) {
        NETSTACK_LOGE("on off once interface para: [string, function]");
        ThrowParseCodeError(env, isThrowBusinessError);
        return NapiUtils::GetUndefined(env);
    }

    std::string event = NapiUtils::GetStringFromValueUtf8(env, params[0]);
    if (std::find(events.begin(), events.end(), event) == events.end()) {
        return NapiUtils::GetUndefined(env);
    }

    EventManagerWrapper *wrapper = nullptr;
    auto napiRet = napi_unwrap(env, thisVal, reinterpret_cast<void **>(&wrapper));
    if (napiRet != napi_ok ||
        !CheckWrappedObjectTypeTag(env, thisVal, WrappedObjectType::EVENT_MANAGER_WRAPPER)) {
        NETSTACK_LOGE("event manager wrapper invalid: napi_unwrap or type tag check failed, status=%{public}d", napiRet);
        return NapiUtils::GetUndefined(env);
    }
    if (wrapper == nullptr) {
        NETSTACK_LOGE("event manager wrapper invalid: napi_unwrap or type tag check failed, status=%{public}d", napiRet);
        return NapiUtils::GetUndefined(env);
    }
    auto manager = wrapper->sharedManager;
    if (manager == nullptr) {
        NETSTACK_LOGE("event manager wrapper invalid: napi_unwrap or type tag check failed, status=%{public}d", napiRet);
        return NapiUtils::GetUndefined(env);
    }
    if (manager != nullptr) {
        if (paramsCount == EVENT_PARAM_NUM) {
            manager->DeleteListener(event, params[1]);
        } else {
            NETSTACK_LOGI("SubEvent op=off_all kit=networkKit event=%{public}s", event.c_str());
            manager->DeleteListener(event);
        }
    }

    return NapiUtils::GetUndefined(env);
}

napi_value OnSharedManager(napi_env env, napi_callback_info info, const std::initializer_list<std::string> &events,
                           bool asyncCallback, bool isThrowBusinessError)
{
    napi_value thisVal = nullptr;
    size_t paramsCount = MAX_PARAM_NUM;
    napi_value params[MAX_PARAM_NUM] = {nullptr};
    NAPI_CALL(env, napi_get_cb_info(env, info, &paramsCount, params, &thisVal, nullptr));

    if (paramsCount != EVENT_PARAM_NUM || NapiUtils::GetValueType(env, params[0]) != napi_string ||
        NapiUtils::GetValueType(env, params[1]) != napi_function) {
        NETSTACK_LOGE("on off once interface para: [string, function]");
        ThrowParseCodeError(env, isThrowBusinessError);
        return NapiUtils::GetUndefined(env);
    }

    std::string event = NapiUtils::GetStringFromValueUtf8(env, params[0]);
    if (std::find(events.begin(), events.end(), event) == events.end()) {
        return NapiUtils::GetUndefined(env);
    }

    std::shared_ptr<EventManager> *sharedManager = nullptr;
    auto napiRet = napi_unwrap(env, thisVal, reinterpret_cast<void **>(&sharedManager));
    if (napiRet != napi_ok ||
        !CheckWrappedObjectTypeTag(env, thisVal, WrappedObjectType::SHARED_MANAGER)) {
        NETSTACK_LOGE("event manager wrapper invalid: napi_unwrap or type tag check failed, status=%{public}d", napiRet);
        return NapiUtils::GetUndefined(env);
    }
    if (sharedManager == nullptr) {
        NETSTACK_LOGE("event manager wrapper invalid: napi_unwrap or type tag check failed, status=%{public}d", napiRet);
        return NapiUtils::GetUndefined(env);
    }
    auto manager = *sharedManager;
    if (manager == nullptr) {
        NETSTACK_LOGE("event manager wrapper invalid: napi_unwrap or type tag check failed, status=%{public}d", napiRet);
        return NapiUtils::GetUndefined(env);
    }
    if (manager != nullptr) {
        manager->AddListener(env, event, params[1], false, asyncCallback);
    }

    return NapiUtils::GetUndefined(env);
}

napi_value OnceSharedManager(napi_env env, napi_callback_info info, const std::initializer_list<std::string> &events,
                             bool asyncCallback)
{
    napi_value thisVal = nullptr;
    size_t paramsCount = MAX_PARAM_NUM;
    napi_value params[MAX_PARAM_NUM] = {nullptr};
    NAPI_CALL(env, napi_get_cb_info(env, info, &paramsCount, params, &thisVal, nullptr));

    if (paramsCount != EVENT_PARAM_NUM || NapiUtils::GetValueType(env, params[0]) != napi_string ||
        NapiUtils::GetValueType(env, params[1]) != napi_function) {
        NETSTACK_LOGE("on off once interface para: [string, function]");
        return NapiUtils::GetUndefined(env);
    }

    std::string event = NapiUtils::GetStringFromValueUtf8(env, params[0]);
    if (std::find(events.begin(), events.end(), event) == events.end()) {
        return NapiUtils::GetUndefined(env);
    }

    std::shared_ptr<EventManager> *sharedManager = nullptr;
    auto napiRet = napi_unwrap(env, thisVal, reinterpret_cast<void **>(&sharedManager));
    if (napiRet != napi_ok ||
        !CheckWrappedObjectTypeTag(env, thisVal, WrappedObjectType::SHARED_MANAGER)) {
        NETSTACK_LOGE("event manager wrapper invalid: napi_unwrap or type tag check failed, status=%{public}d", napiRet);
        return NapiUtils::GetUndefined(env);
    }
    if (sharedManager == nullptr) {
        NETSTACK_LOGE("event manager wrapper invalid: napi_unwrap or type tag check failed, status=%{public}d", napiRet);
        return NapiUtils::GetUndefined(env);
    }
    auto manager = *sharedManager;
    if (manager != nullptr) {
        manager->AddListener(env, event, params[1], true, asyncCallback);
    }

    return NapiUtils::GetUndefined(env);
}

napi_value OffSharedManager(napi_env env, napi_callback_info info, const std::initializer_list<std::string> &events,
                            bool isThrowBusinessError)
{
    napi_value thisVal = nullptr;
    size_t paramsCount = MAX_PARAM_NUM;
    napi_value params[MAX_PARAM_NUM] = {nullptr};
    NAPI_CALL(env, napi_get_cb_info(env, info, &paramsCount, params, &thisVal, nullptr));

    if ((paramsCount != 1 && paramsCount != EVENT_PARAM_NUM) ||
        NapiUtils::GetValueType(env, params[0]) != napi_string) {
        NETSTACK_LOGE("on off once interface para: [string, function?]");
        ThrowParseCodeError(env, isThrowBusinessError);
        return NapiUtils::GetUndefined(env);
    }

    if (paramsCount == EVENT_PARAM_NUM && NapiUtils::GetValueType(env, params[1]) != napi_function) {
        NETSTACK_LOGE("on off once interface para: [string, function]");
        ThrowParseCodeError(env, isThrowBusinessError);
        return NapiUtils::GetUndefined(env);
    }

    std::string event = NapiUtils::GetStringFromValueUtf8(env, params[0]);
    if (std::find(events.begin(), events.end(), event) == events.end()) {
        return NapiUtils::GetUndefined(env);
    }

    std::shared_ptr<EventManager> *sharedManager = nullptr;
    auto napiRet = napi_unwrap(env, thisVal, reinterpret_cast<void **>(&sharedManager));
    if (napiRet != napi_ok ||
        !CheckWrappedObjectTypeTag(env, thisVal, WrappedObjectType::SHARED_MANAGER)) {
        NETSTACK_LOGE("event manager wrapper invalid: napi_unwrap or type tag check failed, status=%{public}d", napiRet);
        return NapiUtils::GetUndefined(env);
    }
    if (sharedManager == nullptr) {
        NETSTACK_LOGE("event manager wrapper invalid: napi_unwrap or type tag check failed, status=%{public}d", napiRet);
        return NapiUtils::GetUndefined(env);
    }
    auto manager = *sharedManager;
    if (manager == nullptr) {
        NETSTACK_LOGE("event manager wrapper invalid: napi_unwrap or type tag check failed, status=%{public}d", napiRet);
        return NapiUtils::GetUndefined(env);
    }
    if (manager != nullptr) {
        if (paramsCount == EVENT_PARAM_NUM) {
            manager->DeleteListener(event, params[1]);
        } else {
            NETSTACK_LOGI("SubEvent op=off_all kit=networkKit event=%{public}s", event.c_str());
            manager->DeleteListener(event);
        }
    }

    return NapiUtils::GetUndefined(env);
}

void CleanUpWithSharedManager(void* data)
{
    auto sharedManager = reinterpret_cast<std::shared_ptr<EventManager> *>(data);
    if (sharedManager == nullptr || *sharedManager == nullptr) {
        return;
    }
    auto manager = *sharedManager;
    auto env = manager->env_;
    auto closeScope = [&env](napi_handle_scope scope) {
        NapiUtils::CloseScope(env, scope);
    };
    std::unique_ptr<napi_handle_scope__, decltype(closeScope)> scope(NapiUtils::OpenScope(env), closeScope);
    napi_value obj = nullptr;
    void* result = nullptr;
    napi_status getStatus = napi_get_named_property(env, NapiUtils::GetGlobal(env), manager->className_.c_str(), &obj);
    if (getStatus != napi_ok) {
        return;
    }
    napi_remove_wrap(env, obj, &result);
}

void DefineClass(napi_env env, napi_value exports, const std::initializer_list<napi_property_descriptor> &properties,
                 const std::string &className)
{
    auto constructor = [](napi_env env, napi_callback_info info) -> napi_value {
        napi_value thisVal = nullptr;
        NAPI_CALL(env, napi_get_cb_info(env, info, nullptr, nullptr, &thisVal, nullptr));

        return thisVal;
    };

    napi_value jsConstructor = nullptr;

    napi_property_descriptor descriptors[properties.size()];
    std::copy(properties.begin(), properties.end(), descriptors);

    NAPI_CALL_RETURN_VOID(env, napi_define_class(env, className.c_str(), NAPI_AUTO_LENGTH, constructor, nullptr,
                                                 properties.size(), descriptors, &jsConstructor));
    (void)exports;
    auto global = NapiUtils::GetGlobal(env);
    NapiUtils::SetNamedProperty(env, global, className, jsConstructor);
}

void DefineClassNew(napi_env env, napi_value exports, const std::initializer_list<napi_property_descriptor> &properties,
    const std::string &className, napi_callback constructor)
{
    napi_value jsConstructor = nullptr;

    napi_property_descriptor descriptors[properties.size()];
    std::copy(properties.begin(), properties.end(), descriptors);

    NAPI_CALL_RETURN_VOID(env,
        napi_define_class(env, className.c_str(), NAPI_AUTO_LENGTH, constructor, nullptr, properties.size(),
            descriptors, &jsConstructor));
    NapiUtils::SetNamedProperty(env, exports, className, jsConstructor);
}

namespace {
// Owns the interceptor references created by Apply() until they are handed over to the event manager.
// Every early return keeps ownership, so the destructor releases them without a manual call per branch.
class InterceptorRefsGuard {
public:
    InterceptorRefsGuard(napi_env env, const std::map<std::string, napi_ref> &refs) : env_(env), refs_(refs) {}

    ~InterceptorRefsGuard()
    {
        if (handedOff_) {
            return;
        }
        for (const auto &item : refs_) {
            if (item.second != nullptr && env_ != nullptr) {
                (void)napi_delete_reference(env_, item.second);
            }
        }
    }

    void HandOff()
    {
        handedOff_ = true;
    }

private:
    napi_env env_ = nullptr;
    const std::map<std::string, napi_ref> &refs_;
    bool handedOff_ = false;
};
} // namespace

napi_value InterceptorChainApply(
    napi_env env, napi_callback_info info, const std::map<std::string, napi_ref> &interceptorReferences)
{
    InterceptorRefsGuard refsGuard(env, interceptorReferences);

    size_t argCount = 1;
    napi_value args[1];
    napi_status status = napi_get_cb_info(env, info, &argCount, args, nullptr, nullptr);
    if (status != napi_ok) {
        NETSTACK_LOGE("InterceptorChainApply failed to get callback info, napi_status: %{public}d", status);
        NapiUtils::ThrowError(env, "2300999", "Internal error");
        return NapiUtils::GetBoolean(env, false);
    }

    EventManagerWrapper *wrapper = nullptr;
    status = napi_unwrap(env, args[0], reinterpret_cast<void **>(&wrapper));
    if (status != napi_ok ||
        !CheckWrappedObjectTypeTag(env, args[0], WrappedObjectType::EVENT_MANAGER_WRAPPER)) {
        NETSTACK_LOGE("InterceptorChainApply failed to unwrap wrapper, napi_status: %{public}d", status);
        NapiUtils::ThrowError(env, "2300999", "Internal error");
        return NapiUtils::GetBoolean(env, false);
    }

    if (wrapper == nullptr) {
        NETSTACK_LOGE("InterceptorChainApply unwrap succeeded but wrapper is nullptr");
        NapiUtils::ThrowError(env, "2300999", "Internal error");
        return NapiUtils::GetBoolean(env, false);
    }

    NETSTACK_LOGD("InterceptorChainApply interceptor reference count: %{public}zu", interceptorReferences.size());
    wrapper->eventManager.ClearInterceptorRefs(env);
    // Ownership moves to the event manager from here on, so the guard must no longer release these refs.
    refsGuard.HandOff();
    wrapper->eventManager.interceptorRefs_ = interceptorReferences;
    return NapiUtils::GetBoolean(env, true);
}

napi_value NewInstanceWithManagerWrapper(napi_env env, napi_callback_info info, const std::string &className,
                                         Finalizer finalizer)
{
    NETSTACK_LOGD("create new instance for %{public}s", className.c_str());
    napi_value thisVal = nullptr;
    NAPI_CALL(env, napi_get_cb_info(env, info, nullptr, nullptr, &thisVal, nullptr));

    auto global = NapiUtils::GetGlobal(env);
    napi_value jsConstructor = NapiUtils::GetNamedProperty(env, global, className);
    if (NapiUtils::GetValueType(env, jsConstructor) == napi_undefined) {
        return nullptr;
    }

    napi_value result = nullptr;
    NAPI_CALL(env, napi_new_instance(env, jsConstructor, 0, nullptr, &result));

    auto wrapper = new EventManagerWrapper;
    auto manager = std::make_shared<EventManager>();
    wrapper->sharedManager = manager;
    if (className == INTERFACE_HTTP_REQUEST || className == INTERFACE_LOCAL_SOCKET ||
        className == INTERFACE_TLS_SOCKET || className == INTERFACE_WEB_SOCKET ||
        className == INTERFACE_WEB_SOCKET_SERVER) {
        NETSTACK_LOGD("create reference for %{public}s", className.c_str());
        manager->CreateEventReference(env, thisVal);
    }
    napi_status wrapStatus =
        napi_wrap(env, result, reinterpret_cast<void *>(wrapper), finalizer, nullptr, nullptr);
    if (wrapStatus != napi_ok) {
        NETSTACK_LOGE("napi_wrap failed for %{public}s, status: %{public}d", className.c_str(), wrapStatus);
        if (className == INTERFACE_HTTP_REQUEST || className == INTERFACE_LOCAL_SOCKET ||
            className == INTERFACE_TLS_SOCKET || className == INTERFACE_WEB_SOCKET ||
            className == INTERFACE_WEB_SOCKET_SERVER) {
            manager->DeleteEventReference(env);
        }
        delete wrapper;
        return result;
    }
    SetWrappedObjectTypeTag(env, result, WrappedObjectType::EVENT_MANAGER_WRAPPER);

    return result;
}

napi_value NewInstanceWithSharedManager(napi_env env, napi_callback_info info, const std::string &className,
                                        Finalizer finalizer)
{
    NETSTACK_LOGD("create new instance for %{public}s", className.c_str());
    #ifndef CROSS_PLATFORM
    HiAppEventReport hiAppEventReport("NetworkKit", "WebsocketConstructLocalSocketInstance");
    #endif
    napi_value thisVal = nullptr;
    NAPI_CALL(env, napi_get_cb_info(env, info, nullptr, nullptr, &thisVal, nullptr));

    auto global = NapiUtils::GetGlobal(env);
    napi_value jsConstructor = NapiUtils::GetNamedProperty(env, global, className);
    if (NapiUtils::GetValueType(env, jsConstructor) == napi_undefined) {
        return nullptr;
    }

    napi_value result = nullptr;
    NAPI_CALL(env, napi_new_instance(env, jsConstructor, 0, nullptr, &result));

    auto sharedManager = new (std::nothrow) std::shared_ptr<EventManager>();
    if (sharedManager == nullptr) {
        return result;
    }
    auto manager = std::make_shared<EventManager>();
    manager->env_ = env;
    manager->className_ = className + EVENT_MANAGER;
    manager->finalizer_ = finalizer;
    *sharedManager = manager;
    if (className == INTERFACE_HTTP_REQUEST || className == INTERFACE_LOCAL_SOCKET ||
        className == INTERFACE_TLS_SOCKET || className == INTERFACE_WEB_SOCKET ||
        className == INTERFACE_WEB_SOCKET_SERVER) {
        NETSTACK_LOGD("create reference for %{public}s", className.c_str());
        manager->CreateEventReference(env, thisVal);
    }
    napi_status wrapStatus = napi_wrap(env, result, reinterpret_cast<void *>(sharedManager),
        [](napi_env env, void *data, void *hint) {
            napi_remove_env_cleanup_hook(env, CleanUpWithSharedManager, data);
            auto sharedManager = reinterpret_cast<std::shared_ptr<EventManager> *>(data);
            if (sharedManager == nullptr || *sharedManager == nullptr || (*sharedManager)->finalizer_ == nullptr) {
                return;
            }
            auto manager = *sharedManager;
            manager->finalizer_(env, data, hint);
        },
        nullptr, nullptr);
    if (wrapStatus != napi_ok) {
        NETSTACK_LOGE("napi_wrap failed for %{public}s, status: %{public}d", className.c_str(), wrapStatus);
        if (className == INTERFACE_HTTP_REQUEST || className == INTERFACE_LOCAL_SOCKET ||
            className == INTERFACE_TLS_SOCKET || className == INTERFACE_WEB_SOCKET ||
            className == INTERFACE_WEB_SOCKET_SERVER) {
            manager->DeleteEventReference(env);
        }
        delete sharedManager;
        return result;
    }
    SetWrappedObjectTypeTag(env, result, WrappedObjectType::SHARED_MANAGER);
    napi_set_named_property(env, global, manager->className_.c_str(), result);
    napi_add_env_cleanup_hook(env, CleanUpWithSharedManager, reinterpret_cast<void *>(sharedManager));
    #ifndef CROSS_PLATFORM
    hiAppEventReport.ReportSdkEvent(RESULT_SUCCESS, ERR_NONE);
    #endif
    return result;
}

napi_value NewInstanceNoManager(napi_env env, napi_callback_info info, const std::string &name, Finalizer finalizer)
{
    napi_value thisVal = nullptr;
    NAPI_CALL(env, napi_get_cb_info(env, info, nullptr, nullptr, &thisVal, nullptr));
    (void)thisVal;
    auto global = NapiUtils::GetGlobal(env);
    napi_value jsConstructor = NapiUtils::GetNamedProperty(env, global, name);
    if (NapiUtils::GetValueType(env, jsConstructor) == napi_undefined) {
        return nullptr;
    }

    napi_value result = nullptr;
    NAPI_CALL(env, napi_new_instance(env, jsConstructor, 0, nullptr, &result));

    return result;
}
} // namespace OHOS::NetStack::ModuleTemplate
