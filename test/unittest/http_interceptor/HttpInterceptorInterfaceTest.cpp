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

#include "http_interceptor.h"
#include "http_interceptor_snapshot.h"
#include "gtest/gtest.h"
#include <cstring>
#include <iostream>

class HttpInterceptorInterfaceTest : public testing::Test {
public:
    static void SetUpTestCase() { }

    static void TearDownTestCase() { }

    virtual void SetUp() { }

    virtual void TearDown() { }
};

bool g_hasInternetPermission = true;
namespace OHOS::NetStack::CommonUtils {
bool HasInternetPermission()
{
    return g_hasInternetPermission;
}
} // namespace OHOS::NetStack::CommonUtils

namespace {
using namespace testing::ext;

bool g_isModified = false;
int32_t g_groupId = 0;
OH_Interceptor_Result g_Interceptor_Result = OH_CONTINUE;
int32_t g_interfaceTimingRet = -1;
int32_t g_interfaceConnectionRet = -1;

OH_Interceptor_Result SnapshotInterfaceHandler(
    OH_Http_Interceptor_Request *request, OH_Http_Interceptor_Response *response, int32_t *isModified)
{
    (void)request;
    (void)isModified;
    OH_Http_PerformanceTimingInfo timing = {};
    OH_Http_ConnectionExtraInfo info = {};
    g_interfaceTimingRet = OH_Http_GetResponsePerformanceTimingInfo(response, &timing);
    g_interfaceConnectionRet = OH_Http_GetResponseConnectionExtraInfo(response, &info);
    return OH_CONTINUE;
}

OH_Interceptor_Result OH_Http_InterceptorHandler(
    OH_Http_Interceptor_Request *request, OH_Http_Interceptor_Response *response, int32_t *isModified)
{
    (void)request;
    (void)response;
    if (isModified) {
        *isModified = g_isModified ? 1 : 0;
    }
    return g_Interceptor_Result;
}

OH_Http_Interceptor g_response_readonly_interceptor = {
    .groupId = g_groupId,
    .stage = OH_STAGE_RESPONSE,
    .type = OH_TYPE_READ_ONLY,
    .enabled = 0,
    .handler = OH_Http_InterceptorHandler,
};

OH_Http_Interceptor g_response_modify_interceptor = {
    .groupId = g_groupId,
    .stage = OH_STAGE_RESPONSE,
    .type = OH_TYPE_MODIFY_NETWORK_KIT,
    .enabled = 0,
    .handler = OH_Http_InterceptorHandler,
};

OH_Http_Interceptor g_request_readonly_interceptor = {
    .groupId = g_groupId,
    .stage = OH_STAGE_REQUEST,
    .type = OH_TYPE_READ_ONLY,
    .enabled = 0,
    .handler = OH_Http_InterceptorHandler,
};

HWTEST_F(HttpInterceptorInterfaceTest, OH_Http_AddInterceptor001, TestSize.Level1)
{
    g_hasInternetPermission = false;
    auto ret = OH_Http_AddReadOnlyInterceptor(&g_response_readonly_interceptor);
    EXPECT_EQ(ret, OH_HTTP_PERMISSION_DENIED);
    ret = OH_Http_AddWritableInterceptor(&g_response_modify_interceptor);
    EXPECT_EQ(ret, OH_HTTP_PERMISSION_DENIED);
    g_hasInternetPermission = true;
    ret = OH_Http_AddReadOnlyInterceptor(&g_response_readonly_interceptor);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = OH_Http_AddReadOnlyInterceptor(nullptr);
    EXPECT_EQ(ret, OH_HTTP_PARAMETER_ERROR);
    ret = OH_Http_AddWritableInterceptor(nullptr);
    EXPECT_EQ(ret, OH_HTTP_PARAMETER_ERROR);
    ret = OH_Http_AddReadOnlyInterceptor(&g_response_modify_interceptor);
    EXPECT_EQ(ret, OH_HTTP_PARAMETER_ERROR);
    ret = OH_Http_AddReadOnlyInterceptor(&g_response_readonly_interceptor);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = OH_Http_AddWritableInterceptor(&g_response_readonly_interceptor);
    EXPECT_EQ(ret, OH_HTTP_PARAMETER_ERROR);
    ret = OH_Http_AddWritableInterceptor(&g_response_modify_interceptor);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = OH_Http_AddReadOnlyInterceptor(&g_request_readonly_interceptor);
    EXPECT_EQ(ret, OH_HTTP_PARAMETER_ERROR);
}

HWTEST_F(HttpInterceptorInterfaceTest, OH_Http_RemoveInterceptor001, TestSize.Level1)
{
    g_hasInternetPermission = false;
    auto ret = OH_Http_RemoveInterceptor(&g_response_readonly_interceptor);
    EXPECT_EQ(ret, OH_HTTP_PERMISSION_DENIED);
    g_hasInternetPermission = true;
    ret = OH_Http_RemoveInterceptor(&g_response_readonly_interceptor);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = OH_Http_RemoveInterceptor(nullptr);
    EXPECT_EQ(ret, OH_HTTP_PARAMETER_ERROR);
}

HWTEST_F(HttpInterceptorInterfaceTest, OH_Http_StartStopDeleteAllInterceptors001, TestSize.Level1)
{
    g_hasInternetPermission = false;
    auto ret = OH_Http_StartAllInterceptors(g_groupId);
    EXPECT_EQ(ret, OH_HTTP_PERMISSION_DENIED);
    ret = OH_Http_StopAllInterceptors(g_groupId);
    EXPECT_EQ(ret, OH_HTTP_PERMISSION_DENIED);
    ret = OH_Http_RemoveAllInterceptors(g_groupId);
    EXPECT_EQ(ret, OH_HTTP_PERMISSION_DENIED);
    g_hasInternetPermission = true;
    ret = OH_Http_StartAllInterceptors(g_groupId);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = OH_Http_StopAllInterceptors(g_groupId);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = OH_Http_RemoveAllInterceptors(g_groupId);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
}

HWTEST_F(HttpInterceptorInterfaceTest, OH_Http_GetResponsePerformanceTimingInfo001, TestSize.Level1)
{
    OH_Http_Interceptor_Response response = {};
    OH_Http_PerformanceTimingInfo timing = {};
    timing.dnsTiming = 1.0;

    EXPECT_EQ(OH_Http_GetResponsePerformanceTimingInfo(nullptr, &timing), OH_HTTP_PARAMETER_ERROR);
    EXPECT_EQ(OH_Http_GetResponsePerformanceTimingInfo(&response, nullptr), OH_HTTP_PARAMETER_ERROR);
    EXPECT_EQ(OH_Http_GetResponsePerformanceTimingInfo(&response, &timing), OH_HTTP_PARAMETER_ERROR);
    EXPECT_DOUBLE_EQ(timing.dnsTiming, 1.0);

    const auto *fake = reinterpret_cast<const OH_Http_Interceptor_Response *>(0x1);
    EXPECT_EQ(OH_Http_GetResponsePerformanceTimingInfo(fake, &timing), OH_HTTP_PARAMETER_ERROR);
    EXPECT_DOUBLE_EQ(timing.dnsTiming, 1.0);
}

HWTEST_F(HttpInterceptorInterfaceTest, OH_Http_GetResponseConnectionExtraInfo001, TestSize.Level1)
{
    OH_Http_Interceptor_Response response = {};
    OH_Http_ConnectionExtraInfo info = {};
    info.localPort = -1;

    EXPECT_EQ(OH_Http_GetResponseConnectionExtraInfo(nullptr, &info), OH_HTTP_PARAMETER_ERROR);
    EXPECT_EQ(OH_Http_GetResponseConnectionExtraInfo(&response, nullptr), OH_HTTP_PARAMETER_ERROR);
    EXPECT_EQ(OH_Http_GetResponseConnectionExtraInfo(&response, &info), OH_HTTP_PARAMETER_ERROR);
    EXPECT_EQ(info.localPort, -1);

    const auto *fake = reinterpret_cast<const OH_Http_Interceptor_Response *>(0x1);
    EXPECT_EQ(OH_Http_GetResponseConnectionExtraInfo(fake, &info), OH_HTTP_PARAMETER_ERROR);
    EXPECT_EQ(info.localPort, -1);
}

HWTEST_F(HttpInterceptorInterfaceTest, OH_Http_GetResponseInfoSuccess001, TestSize.Level1)
{
    using namespace OHOS::NetStack::HttpInterceptor;
    OH_Http_Interceptor_Response response = {};
    HttpInterceptorSnapshotStore::RegisterResponse(&response);

    HttpInterceptorSnapshot snapshot;
    snapshot.valid = true;
    snapshot.hasTiming = true;
    snapshot.hasConnectionInfo = true;
    snapshot.timing.dnsTiming = 1.5;
    snapshot.connection.tlsVersion = OH_HTTP_TLS_VERSION_1_2;
    HttpInterceptorSnapshotStore::SetSnapshot(&response, snapshot);

    g_interfaceTimingRet = -1;
    g_interfaceConnectionRet = -1;
    EXPECT_EQ(HttpInterceptorSnapshotStore::InvokeHandler(
        SnapshotInterfaceHandler, nullptr, &response, nullptr), OH_CONTINUE);
    EXPECT_EQ(g_interfaceTimingRet, OH_HTTP_RESULT_OK);
    EXPECT_EQ(g_interfaceConnectionRet, OH_HTTP_RESULT_OK);

    HttpInterceptorSnapshotStore::RemoveResponse(&response);
    g_interfaceTimingRet = -1;
    g_interfaceConnectionRet = -1;
    EXPECT_EQ(HttpInterceptorSnapshotStore::InvokeHandler(
        SnapshotInterfaceHandler, nullptr, &response, nullptr), OH_CONTINUE);
    EXPECT_EQ(g_interfaceTimingRet, OH_HTTP_PARAMETER_ERROR);
    EXPECT_EQ(g_interfaceConnectionRet, OH_HTTP_PARAMETER_ERROR);
}

} // namespace
