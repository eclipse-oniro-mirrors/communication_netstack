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

#ifndef COMMUNICATIONNETSTACK_HTTP_INTERCEPTOR_SNAPSHOT_H
#define COMMUNICATIONNETSTACK_HTTP_INTERCEPTOR_SNAPSHOT_H

#include "http_interceptor_type.h"

namespace OHOS {
namespace NetStack {
namespace HttpInterceptor {

using HttpInterceptorMgrCreator = void *(*)();

void *GetSharedHttpInterceptorMgrInstance(HttpInterceptorMgrCreator creator);

struct HttpInterceptorSnapshot {
    bool valid = false;
    bool hasTiming = false;
    bool hasConnectionInfo = false;
    OH_Http_PerformanceTimingInfo timing {};
    OH_Http_ConnectionExtraInfo connection {};
};

/**
 * @brief Process-wide snapshot registry shared by the HTTP client and the interceptor
 *        libraries. It must live in its own shared library so that all variants of
 *        libhttp_interceptor and libhttp_client observe the same registry.
 */
class HttpInterceptorSnapshotStore final {
public:
    HttpInterceptorSnapshotStore() = delete;
    ~HttpInterceptorSnapshotStore() = delete;

    static void RegisterResponse(const OH_Http_Interceptor_Response *response);
    static void RemoveResponse(const OH_Http_Interceptor_Response *response);
    static void SetSnapshot(const OH_Http_Interceptor_Response *response, const HttpInterceptorSnapshot &snapshot);
    static void CopySnapshot(const OH_Http_Interceptor_Response *src, const OH_Http_Interceptor_Response *dst);

    /**
     * @brief Invokes a user handler with the snapshot callback scope active.
     */
    static OH_Interceptor_Result InvokeHandler(OH_Http_InterceptorHandler handler,
        OH_Http_Interceptor_Request *request, OH_Http_Interceptor_Response *response, int32_t *isModified);

    static int32_t GetTiming(const OH_Http_Interceptor_Response *response,
        OH_Http_PerformanceTimingInfo *timingInfo);
    static int32_t GetConnection(const OH_Http_Interceptor_Response *response,
        OH_Http_ConnectionExtraInfo *info);
};

} // namespace HttpInterceptor
} // namespace NetStack
} // namespace OHOS

#endif // COMMUNICATIONNETSTACK_HTTP_INTERCEPTOR_SNAPSHOT_H
