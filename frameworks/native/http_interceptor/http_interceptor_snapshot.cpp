/*
 * Copyright (C) 2026 Huawei Device Co., Ltd.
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

#include "http_interceptor_snapshot.h"

#include <atomic>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <utility>

namespace OHOS {
namespace NetStack {
namespace HttpInterceptor {
namespace {

using SnapshotPtr = std::shared_ptr<const HttpInterceptorSnapshot>;

struct SnapshotRegistry {
    std::mutex mutex;
    std::unordered_map<const OH_Http_Interceptor_Response *, SnapshotPtr> snapshots;
};

SnapshotRegistry &GetRegistry()
{
    static SnapshotRegistry registry;
    return registry;
}

SnapshotPtr FindSnapshot(const OH_Http_Interceptor_Response *response)
{
    if (response == nullptr) {
        return nullptr;
    }
    SnapshotRegistry &registry = GetRegistry();
    std::lock_guard<std::mutex> lock(registry.mutex);
    auto iter = registry.snapshots.find(response);
    if (iter == registry.snapshots.end()) {
        return nullptr;
    }
    return iter->second;
}

struct CallbackScope;

thread_local CallbackScope *g_callbackScope = nullptr;

struct CallbackScope final {
    CallbackScope(const OH_Http_Interceptor_Response *response, SnapshotPtr snapshot)
        : response_(response), snapshot_(std::move(snapshot)), previous(g_callbackScope)
    {
        g_callbackScope = this;
    }

    ~CallbackScope()
    {
        g_callbackScope = previous;
    }

    CallbackScope(const CallbackScope &) = delete;
    CallbackScope &operator=(const CallbackScope &) = delete;

    const OH_Http_Interceptor_Response *response_ = nullptr;
    SnapshotPtr snapshot_;
    CallbackScope *previous = nullptr;
};

} // namespace

void *GetSharedHttpInterceptorMgrInstance(HttpInterceptorMgrCreator creator)
{
    static std::mutex createMutex;
    static std::atomic<void *> instance { nullptr };
    void *ptr = instance.load(std::memory_order_acquire);
    if (ptr != nullptr) {
        return ptr;
    }
    std::lock_guard<std::mutex> lock(createMutex);
    ptr = instance.load(std::memory_order_relaxed);
    if (ptr == nullptr && creator != nullptr) {
        ptr = creator();
        instance.store(ptr, std::memory_order_release);
    }
    return ptr;
}

void HttpInterceptorSnapshotStore::RegisterResponse(const OH_Http_Interceptor_Response *response)
{
    if (response == nullptr) {
        return;
    }
    SnapshotRegistry &registry = GetRegistry();
    std::lock_guard<std::mutex> lock(registry.mutex);
    registry.snapshots.emplace(response, nullptr);
}

void HttpInterceptorSnapshotStore::RemoveResponse(const OH_Http_Interceptor_Response *response)
{
    if (response == nullptr) {
        return;
    }
    SnapshotRegistry &registry = GetRegistry();
    std::lock_guard<std::mutex> lock(registry.mutex);
    registry.snapshots.erase(response);
}

void HttpInterceptorSnapshotStore::SetSnapshot(const OH_Http_Interceptor_Response *response,
    const HttpInterceptorSnapshot &snapshot)
{
    if (response == nullptr) {
        return;
    }
    SnapshotRegistry &registry = GetRegistry();
    std::lock_guard<std::mutex> lock(registry.mutex);
    auto iter = registry.snapshots.find(response);
    if (iter == registry.snapshots.end()) {
        return;
    }
    iter->second = std::make_shared<const HttpInterceptorSnapshot>(snapshot);
}

void HttpInterceptorSnapshotStore::CopySnapshot(const OH_Http_Interceptor_Response *src,
    const OH_Http_Interceptor_Response *dst)
{
    if (src == nullptr || dst == nullptr) {
        return;
    }
    SnapshotRegistry &registry = GetRegistry();
    std::lock_guard<std::mutex> lock(registry.mutex);
    auto srcIter = registry.snapshots.find(src);
    if (srcIter == registry.snapshots.end() || srcIter->second == nullptr) {
        return;
    }
    auto dstIter = registry.snapshots.find(dst);
    if (dstIter == registry.snapshots.end()) {
        return;
    }
    dstIter->second = srcIter->second;
}

OH_Interceptor_Result HttpInterceptorSnapshotStore::InvokeHandler(OH_Http_InterceptorHandler handler,
    OH_Http_Interceptor_Request *request, OH_Http_Interceptor_Response *response, int32_t *isModified)
{
    if (handler == nullptr) {
        return OH_CONTINUE;
    }
    CallbackScope scope(response, FindSnapshot(response));
    return handler(request, response, isModified);
}

int32_t HttpInterceptorSnapshotStore::GetTiming(const OH_Http_Interceptor_Response *response,
    OH_Http_PerformanceTimingInfo *timingInfo)
{
    if (response == nullptr || timingInfo == nullptr) {
        return OH_HTTP_PARAMETER_ERROR;
    }
    CallbackScope *scope = g_callbackScope;
    if (scope == nullptr || scope->response_ != response || scope->snapshot_ == nullptr ||
        !scope->snapshot_->valid || !scope->snapshot_->hasTiming) {
        return OH_HTTP_PARAMETER_ERROR;
    }
    *timingInfo = scope->snapshot_->timing;
    return OH_HTTP_RESULT_OK;
}

int32_t HttpInterceptorSnapshotStore::GetConnection(const OH_Http_Interceptor_Response *response,
    OH_Http_ConnectionExtraInfo *info)
{
    if (response == nullptr || info == nullptr) {
        return OH_HTTP_PARAMETER_ERROR;
    }
    CallbackScope *scope = g_callbackScope;
    if (scope == nullptr || scope->response_ != response || scope->snapshot_ == nullptr ||
        !scope->snapshot_->valid || !scope->snapshot_->hasConnectionInfo) {
        return OH_HTTP_PARAMETER_ERROR;
    }
    *info = scope->snapshot_->connection;
    return OH_HTTP_RESULT_OK;
}

} // namespace HttpInterceptor
} // namespace NetStack
} // namespace OHOS
