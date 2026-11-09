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

#include "gtest/gtest.h"
#include <cstring>
#include <iostream>
#include "securec.h"
#define private public
#include "http_interceptor_mgr.h"
#include "http_interceptor_snapshot.h"

class HttpInterceptorTest : public testing::Test {
public:
    static void SetUpTestCase() { }

    static void TearDownTestCase() { }

    virtual void SetUp() { }

    virtual void TearDown() { }
};

namespace {
using namespace testing::ext;
using namespace OHOS::NetStack::HttpInterceptor;

bool g_IsModified = false;
int32_t g_groupId = 0;
OH_Interceptor_Result g_Interceptor_Result = OH_CONTINUE;
static bool g_IsRunning = false;
static OH_Http_Interceptor_Request *g_capturedRequest = nullptr;

char *MallocCString(const std::string &origin)
{
    if (origin.empty()) {
        return nullptr;
    }
    auto len = origin.length() + 1;
    char *res = static_cast<char *>(malloc(sizeof(char) * len));
    if (res == nullptr) {
        return nullptr;
    }
    return std::char_traits<char>::copy(res, origin.c_str(), len);
}

struct curl_slist *MakeHeaders(const std::vector<std::string> &vec)
{
    struct curl_slist *header = nullptr;
    for (const auto &s : vec) {
        header = curl_slist_append(header, s.c_str());
    }
    return header;
}

void InitHttpRequestData(std::shared_ptr<OH_Http_Interceptor_Request> req)
{
    std::vector<std::string> headersList = { "'Content-Type': 'application/x-www-form-urlencoded'",
        "'AAAAA': '1111111'", "'BBBBBB': '222222'" };
    std::string url = "http://192.168.34.104:8080";
    req->url.buffer = MallocCString(url);
    req->url.length = url.length();
    std::string method = "GET";
    req->method.buffer = MallocCString(method);
    req->method.length = method.length();
    std::string body = "hello world!";
    req->body.buffer = MallocCString(body);
    req->body.length = body.length();
    req->headers = MakeHeaders(headersList);
}

void InitHttpResponseData(std::shared_ptr<OH_Http_Interceptor_Response> resp)
{
    std::vector<std::string> headersList = { "'Content-Type': 'application/x-www-form-urlencoded'",
        "'AAAAA': '1111111'", "'BBBBBB': '222222'" };
    std::string body = "hello world!";
    resp->body.buffer = MallocCString(body);
    resp->body.length = body.length();
    resp->headers = MakeHeaders(headersList);
    resp->performanceTiming = {
        .dnsTiming = 11.11,
        .tcpTiming = 22.22,
        .tlsTiming = 33.33,
        .firstSendTiming = 44.44,
        .firstReceiveTiming = 55.55,
        .totalFinishTiming = 66.66,
        .redirectTiming = 77.77,
    };
}

OH_Interceptor_Result OH_Http_InterceptorHandler(
    OH_Http_Interceptor_Request *request, OH_Http_Interceptor_Response *response, int32_t *isModified)
{
    g_capturedRequest = request;
    (void)response;
    if (isModified) {
        *isModified = g_IsModified ? 1 : 0;
    }
    g_IsRunning = true;
    return g_Interceptor_Result;
}

OH_Http_Interceptor g_request_modify_interceptor = {
    .groupId = g_groupId,
    .stage = OH_STAGE_REQUEST,
    .type = OH_TYPE_MODIFY_NETWORK_KIT,
    .enabled = 0,
    .handler = OH_Http_InterceptorHandler,
};

OH_Http_Interceptor g_request_modify_interceptor2 = {
    .groupId = g_groupId,
    .stage = OH_STAGE_REQUEST,
    .type = OH_TYPE_MODIFY_NETWORK_KIT,
    .enabled = 0,
    .handler = nullptr,
};

OH_Http_Interceptor g_request_modify_interceptor3 = {
    .groupId = g_groupId,
    .stage = OH_STAGE_REQUEST,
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

OH_Http_Interceptor g_request_readonly_interceptor2 = {
    .groupId = g_groupId,
    .stage = OH_STAGE_REQUEST,
    .type = OH_TYPE_READ_ONLY,
    .enabled = 0,
    .handler = nullptr,
};

OH_Http_Interceptor g_request_readonly_interceptor3 = {
    .groupId = g_groupId,
    .stage = OH_STAGE_REQUEST,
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

OH_Http_Interceptor g_response_modify_interceptor2 = {
    .groupId = g_groupId,
    .stage = OH_STAGE_RESPONSE,
    .type = OH_TYPE_MODIFY_NETWORK_KIT,
    .enabled = 0,
    .handler = nullptr,
};

OH_Http_Interceptor g_response_modify_interceptor3 = {
    .groupId = g_groupId,
    .stage = OH_STAGE_RESPONSE,
    .type = OH_TYPE_MODIFY_NETWORK_KIT,
    .enabled = 0,
    .handler = OH_Http_InterceptorHandler,
};

OH_Http_Interceptor g_response_readonly_interceptor = {
    .groupId = g_groupId,
    .stage = OH_STAGE_RESPONSE,
    .type = OH_TYPE_READ_ONLY,
    .enabled = 0,
    .handler = OH_Http_InterceptorHandler,
};

OH_Http_Interceptor g_response_readonly_interceptor2 = {
    .groupId = g_groupId,
    .stage = OH_STAGE_RESPONSE,
    .type = OH_TYPE_READ_ONLY,
    .enabled = 0,
    .handler = nullptr,
};

OH_Http_Interceptor g_response_readonly_interceptor3 = {
    .groupId = g_groupId,
    .stage = OH_STAGE_RESPONSE,
    .type = OH_TYPE_READ_ONLY,
    .enabled = 0,
    .handler = OH_Http_InterceptorHandler,
};

constexpr int32_t SNAPSHOT_GROUP_ID = 1000;
constexpr double SNAPSHOT_DNS_TIMING_MS = 1.5;
constexpr double SNAPSHOT_RESPONSE_HEADER_TIMING_MS = 2.5;
constexpr double SNAPSHOT_RESPONSE_BODY_TIMING_MS = 3.5;
constexpr double SNAPSHOT_TOTAL_TIMING_MS = 4.5;
constexpr int32_t SNAPSHOT_LOCAL_PORT = 1234;
constexpr int32_t SNAPSHOT_REMOTE_PORT = 443;
constexpr int32_t SNAPSHOT_REDIRECT_COUNT = 2;
int32_t g_snapshotTimingRet = -1;
int32_t g_snapshotConnectionRet = -1;
OH_Http_PerformanceTimingInfo g_snapshotTiming = {};
OH_Http_ConnectionExtraInfo g_snapshotConnection = {};

OH_Interceptor_Result SnapshotHandler(
    OH_Http_Interceptor_Request *request, OH_Http_Interceptor_Response *response, int32_t *isModified)
{
    (void)request;
    (void)isModified;
    g_snapshotTimingRet = HttpInterceptorSnapshotStore::GetTiming(response, &g_snapshotTiming);
    g_snapshotConnectionRet = HttpInterceptorSnapshotStore::GetConnection(response, &g_snapshotConnection);
    return OH_CONTINUE;
}

OH_Http_Interceptor g_snapshot_readonly_interceptor = {
    .groupId = SNAPSHOT_GROUP_ID,
    .stage = OH_STAGE_RESPONSE,
    .type = OH_TYPE_READ_ONLY,
    .enabled = 0,
    .handler = SnapshotHandler,
};

OH_Http_Interceptor g_snapshot_modify_interceptor = {
    .groupId = SNAPSHOT_GROUP_ID,
    .stage = OH_STAGE_RESPONSE,
    .type = OH_TYPE_MODIFY_NETWORK_KIT,
    .enabled = 0,
    .handler = SnapshotHandler,
};

void InitTestSnapshot(const std::shared_ptr<OH_Http_Interceptor_Response> &resp)
{
    HttpInterceptorSnapshot snapshot;
    snapshot.valid = true;
    snapshot.hasTiming = true;
    snapshot.hasConnectionInfo = true;
    snapshot.timing.dnsTiming = SNAPSHOT_DNS_TIMING_MS;
    snapshot.timing.responseHeaderTiming = SNAPSHOT_RESPONSE_HEADER_TIMING_MS;
    snapshot.timing.responseBodyTiming = SNAPSHOT_RESPONSE_BODY_TIMING_MS;
    snapshot.timing.totalTiming = SNAPSHOT_TOTAL_TIMING_MS;
    snapshot.connection.tlsVersion = OH_HTTP_TLS_VERSION_1_2;
    ASSERT_EQ(strcpy_s(snapshot.connection.cipherSuite, sizeof(snapshot.connection.cipherSuite),
        "TLS_AES_128_GCM_SHA256"), EOK);
    ASSERT_EQ(strcpy_s(snapshot.connection.localAddress, sizeof(snapshot.connection.localAddress), "127.0.0.1"), EOK);
    ASSERT_EQ(strcpy_s(snapshot.connection.remoteAddress, sizeof(snapshot.connection.remoteAddress), "10.0.0.1"), EOK);
    snapshot.connection.localPort = SNAPSHOT_LOCAL_PORT;
    snapshot.connection.remotePort = SNAPSHOT_REMOTE_PORT;
    snapshot.connection.isReusedConnection = 1;
    snapshot.connection.redirectCount = SNAPSHOT_REDIRECT_COUNT;
    ASSERT_EQ(strcpy_s(snapshot.connection.networkProtocolName, sizeof(snapshot.connection.networkProtocolName),
        "HTTP/2"), EOK);
    HttpInterceptorSnapshotStore::SetSnapshot(resp.get(), snapshot);
}

HWTEST_F(HttpInterceptorTest, SetAllInterceptorEnabledTest001, TestSize.Level1)
{
    HttpInterceptorMgr &mgr = HttpInterceptorMgr::GetInstance();
    mgr.AddInterceptor(&g_request_modify_interceptor);
    mgr.AddInterceptor(&g_request_readonly_interceptor);
    mgr.AddInterceptor(&g_response_modify_interceptor);
    mgr.AddInterceptor(&g_response_readonly_interceptor);
    auto ret = mgr.SetAllInterceptorEnabled(g_groupId, 0);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr.SetAllInterceptorEnabled(1, 0);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr.DeleteAllInterceptor(g_groupId);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
}

HWTEST_F(HttpInterceptorTest, DeleteAllInterceptorTest001, TestSize.Level1)
{
    HttpInterceptorMgr mgr;
    auto ret = mgr.SetAllInterceptorEnabled(g_groupId, 1);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr.AddInterceptor(&g_request_modify_interceptor);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    EXPECT_EQ(mgr.requestInterceptorList_.size(), 1);
    ret = mgr.DeleteAllInterceptor(g_groupId);
    EXPECT_EQ(mgr.requestInterceptorList_.size(), 0);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr.SetAllInterceptorEnabled(g_groupId, 0);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
}

HWTEST_F(HttpInterceptorTest, DeleteInterceptorTest001, TestSize.Level1)
{
    HttpInterceptorMgr mgr;
    auto ret = mgr.DeleteInterceptor(nullptr);
    EXPECT_EQ(ret, OH_HTTP_PARAMETER_ERROR);
}

HWTEST_F(HttpInterceptorTest, DeleteRequestInterceptorTest001, TestSize.Level1)
{
    HttpInterceptorMgr mgr;
    auto ret = mgr.AddInterceptor(nullptr);
    EXPECT_EQ(ret, OH_HTTP_PARAMETER_ERROR);
    ret = mgr.AddInterceptor(&g_request_modify_interceptor);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr.AddInterceptor(&g_request_modify_interceptor);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr.DeleteInterceptor(nullptr);
    EXPECT_EQ(ret, OH_HTTP_PARAMETER_ERROR);
    ret = mgr.DeleteInterceptor(&g_request_modify_interceptor);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr.DeleteInterceptor(&g_request_readonly_interceptor);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
}

HWTEST_F(HttpInterceptorTest, DeleteResponseInterceptorTest001, TestSize.Level1)
{
    HttpInterceptorMgr mgr;
    auto ret = mgr.AddInterceptor(nullptr);
    EXPECT_EQ(ret, OH_HTTP_PARAMETER_ERROR);
    ret = mgr.AddInterceptor(&g_response_modify_interceptor);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr.AddInterceptor(&g_response_modify_interceptor);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr.DeleteInterceptor(nullptr);
    EXPECT_EQ(ret, OH_HTTP_PARAMETER_ERROR);
    ret = mgr.DeleteInterceptor(&g_response_modify_interceptor);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr.DeleteInterceptor(&g_response_readonly_interceptor);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr.DeleteAllInterceptor(g_groupId);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
}

HWTEST_F(HttpInterceptorTest, IteratorRequestInterceptorTest001, TestSize.Level1)
{
    std::shared_ptr<HttpInterceptorMgr> mgr = std::make_shared<HttpInterceptorMgr>();
    auto ret = mgr->SetAllInterceptorEnabled(g_groupId, 0);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    bool isModified = false;
    std::shared_ptr<OH_Http_Interceptor_Request> req = mgr->CreateHttpInterceptorRequest();
    InitHttpRequestData(req);
    ret = mgr->IteratorRequestInterceptor(req, isModified);
    EXPECT_EQ(ret, OH_CONTINUE);
    std::shared_ptr<OH_Http_Interceptor_Request> nullReq(nullptr);
    mgr->IteratorReadRequestInterceptor(nullReq);
    ret = mgr->IteratorRequestInterceptor(nullReq, isModified);
    EXPECT_EQ(ret, OH_CONTINUE);
    ret = mgr->AddInterceptor(&g_request_modify_interceptor);
    ret = mgr->AddInterceptor(&g_request_modify_interceptor2);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr->AddInterceptor(&g_request_readonly_interceptor);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr->AddInterceptor(&g_request_readonly_interceptor2);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr->SetAllInterceptorEnabled(g_groupId, 1);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr->AddInterceptor(&g_request_modify_interceptor3);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr->AddInterceptor(&g_request_readonly_interceptor3);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr->IteratorRequestInterceptor(req, isModified);
    EXPECT_EQ(ret, OH_CONTINUE);
    g_IsModified = true;
    g_Interceptor_Result = OH_ABORT;
    ret = mgr->IteratorRequestInterceptor(req, isModified, OH_TYPE_MODIFY_NETWORK_KIT, true);
    EXPECT_EQ(isModified, true);
    EXPECT_EQ(ret, OH_ABORT);
    g_IsModified = false;
    g_Interceptor_Result = OH_CONTINUE;
    ret = mgr->SetAllInterceptorEnabled(g_groupId, 0);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
}

HWTEST_F(HttpInterceptorTest, IteratorRequestInterceptorTest002, TestSize.Level1)
{
    std::shared_ptr<HttpInterceptorMgr> mgr = std::make_shared<HttpInterceptorMgr>();
    auto ret = mgr->SetAllInterceptorEnabled(g_groupId, 0);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    bool isModified = false;
    std::shared_ptr<OH_Http_Interceptor_Request> req = mgr->CreateHttpInterceptorRequest();
    InitHttpRequestData(req);
    ret = mgr->IteratorRequestInterceptor(req, isModified);
    EXPECT_EQ(ret, OH_CONTINUE);
    std::shared_ptr<OH_Http_Interceptor_Request> nullReq(nullptr);
    ret = mgr->IteratorRequestInterceptor(nullReq, isModified);
    mgr->CopyHttpInterceRequest(nullReq, req);
    mgr->CopyHttpInterceRequest(req, nullReq);
    EXPECT_EQ(ret, OH_CONTINUE);
    ret = mgr->AddInterceptor(&g_request_modify_interceptor);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr->AddInterceptor(&g_request_readonly_interceptor);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr->SetAllInterceptorEnabled(g_groupId, 1);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr->IteratorRequestInterceptor(req, isModified, OH_TYPE_MODIFY_NETWORK_KIT, true);
    EXPECT_EQ(ret, OH_CONTINUE);
    std::this_thread::sleep_for(std::chrono::seconds(1));
    g_IsModified = true;
    g_Interceptor_Result = OH_ABORT;
    ret = mgr->IteratorRequestInterceptor(req, isModified, OH_TYPE_MODIFY_NETWORK_KIT, true);
    EXPECT_EQ(isModified, true);
    EXPECT_EQ(ret, OH_ABORT);
    g_IsModified = false;
    g_Interceptor_Result = OH_CONTINUE;
    ret = mgr->SetAllInterceptorEnabled(g_groupId, 0);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
}

HWTEST_F(HttpInterceptorTest, IteratorResponseInterceptorTest001, TestSize.Level1)
{
    std::shared_ptr<HttpInterceptorMgr> mgr = std::make_shared<HttpInterceptorMgr>();
    auto ret = mgr->SetAllInterceptorEnabled(g_groupId, 0);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    std::shared_ptr<OH_Http_Interceptor_Response> resp = mgr->CreateHttpInterceptorResponse();
    bool isModified = false;
    std::shared_ptr<OH_Http_Interceptor_Response> nullResp(nullptr);
    mgr->IteratorReadResponseInterceptor(nullResp);
    mgr->CopyHttpInterceResponse(nullResp, resp);
    mgr->CopyHttpInterceResponse(resp, nullResp);
    EXPECT_EQ(ret, OH_CONTINUE);
    ret = mgr->AddInterceptor(&g_response_modify_interceptor);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr->AddInterceptor(&g_response_modify_interceptor2);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr->AddInterceptor(&g_response_readonly_interceptor);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr->AddInterceptor(&g_response_readonly_interceptor2);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr->SetAllInterceptorEnabled(g_groupId, 1);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr->AddInterceptor(&g_response_modify_interceptor3);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr->AddInterceptor(&g_response_readonly_interceptor3);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr->IteratorResponseInterceptor(resp, isModified);
    EXPECT_EQ(ret, OH_CONTINUE);
    InitHttpResponseData(resp);
    ret = mgr->IteratorResponseInterceptor(resp, isModified, OH_TYPE_MODIFY_NETWORK_KIT, true);
    EXPECT_EQ(ret, OH_CONTINUE);
    g_IsModified = true;
    g_Interceptor_Result = OH_ABORT;
    ret = mgr->IteratorResponseInterceptor(resp, isModified, OH_TYPE_MODIFY_NETWORK_KIT, true);
    EXPECT_EQ(isModified, true);
    EXPECT_EQ(ret, OH_ABORT);
    g_IsModified = false;
    g_Interceptor_Result = OH_CONTINUE;
    ret = mgr->SetAllInterceptorEnabled(g_groupId, 0);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
}

HWTEST_F(HttpInterceptorTest, IteratorResponseInterceptorTest002, TestSize.Level1)
{
    std::shared_ptr<HttpInterceptorMgr> mgr = std::make_shared<HttpInterceptorMgr>();
    auto ret = mgr->SetAllInterceptorEnabled(g_groupId, 0);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    std::shared_ptr<OH_Http_Interceptor_Response> resp = std::make_shared<OH_Http_Interceptor_Response>();
    bool isModified = false;
    std::shared_ptr<OH_Http_Interceptor_Response> nullResp(nullptr);
    mgr->IteratorReadResponseInterceptor(nullResp, nullptr);
    ret = mgr->IteratorResponseInterceptor(nullResp, isModified);
    EXPECT_EQ(ret, OH_CONTINUE);
    ret = mgr->AddInterceptor(&g_response_modify_interceptor);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr->AddInterceptor(&g_response_readonly_interceptor);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr->SetAllInterceptorEnabled(g_groupId, 1);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr->IteratorResponseInterceptor(resp, isModified);
    EXPECT_EQ(ret, OH_CONTINUE);
    InitHttpResponseData(resp);
    ret = mgr->IteratorResponseInterceptor(resp, isModified, OH_TYPE_MODIFY_NETWORK_KIT, true);
    EXPECT_EQ(ret, OH_CONTINUE);
    g_IsModified = true;
    g_Interceptor_Result = OH_ABORT;
    ret = mgr->IteratorResponseInterceptor(resp, isModified, OH_TYPE_MODIFY_NETWORK_KIT, true);
    EXPECT_EQ(isModified, true);
    EXPECT_EQ(ret, OH_ABORT);
    g_IsModified = false;
    g_Interceptor_Result = OH_CONTINUE;
    std::this_thread::sleep_for(std::chrono::seconds(1));
    ret = mgr->SetAllInterceptorEnabled(g_groupId, 0);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
}

HWTEST_F(HttpInterceptorTest, HasEnabledInterceptorTest001, TestSize.Level1)
{
    std::shared_ptr<HttpInterceptorMgr> mgr = std::make_shared<HttpInterceptorMgr>();
    auto ret = mgr->HasEnabledInterceptor(OH_STAGE_REQUEST);
    EXPECT_EQ(ret, false);
    ret = mgr->HasEnabledInterceptor(OH_STAGE_RESPONSE);
    EXPECT_EQ(ret, false);
    ret = mgr->AddInterceptor(&g_response_modify_interceptor);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr->AddInterceptor(&g_response_readonly_interceptor);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr->AddInterceptor(&g_request_modify_interceptor3);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr->SetAllInterceptorEnabled(g_groupId, 1);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr->HasEnabledInterceptor(OH_STAGE_REQUEST);
    EXPECT_EQ(ret, true);
    ret = mgr->HasEnabledInterceptor(OH_STAGE_RESPONSE);
    EXPECT_EQ(ret, true);
    ret = mgr->SetAllInterceptorEnabled(g_groupId, 0);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
}

HWTEST_F(HttpInterceptorTest, ReportHttpResponse001, TestSize.Level1)
{
    std::shared_ptr<HttpInterceptorMgr> mgr = std::make_shared<HttpInterceptorMgr>();
    std::string body;
    g_IsRunning = false;
    mgr->ReportHttpResponse(nullptr, nullptr, body);
    EXPECT_EQ(g_IsRunning, false);
    auto ret = mgr->AddInterceptor(&g_response_readonly_interceptor);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    g_response_readonly_interceptor.enabled = 1;
    g_IsRunning = false;
    mgr->ReportHttpResponse(nullptr, nullptr, body);
    EXPECT_EQ(g_IsRunning, false);
    std::shared_ptr<std::unordered_map<std::string, std::vector<std::string>>> headers =
        std::make_shared<std::unordered_map<std::string, std::vector<std::string>>>();
    CURL *handle = curl_easy_init();
    mgr->ReportHttpResponse(handle, nullptr, body);
    std::this_thread::sleep_for(std::chrono::seconds(1));
    EXPECT_EQ(g_IsRunning, true);
    (*headers)["key1"].push_back("aaaaa");
    (*headers)["key1"].push_back("bbbbb");
    (*headers)["key1"].push_back("ccccc");
    g_IsRunning = false;
    mgr->ReportHttpResponse(handle, headers, body);
    std::this_thread::sleep_for(std::chrono::seconds(1));
    EXPECT_EQ(g_IsRunning, true);
    g_IsRunning = false;
    body = "hello world";
    mgr->ReportHttpResponse(handle, headers, body);
    curl_easy_cleanup(handle);
    std::this_thread::sleep_for(std::chrono::seconds(1));
    EXPECT_EQ(g_IsRunning, true);
}

HWTEST_F(HttpInterceptorTest, GetTimingFromCurl001, TestSize.Level1)
{
    std::shared_ptr<HttpInterceptorMgr> mgr = std::make_shared<HttpInterceptorMgr>();
    auto ret = mgr->GetTimingFromCurl(nullptr, CURLINFO_NAMELOOKUP_TIME_T);
    EXPECT_EQ(ret, 0);
}

/**
 * @tc.number: HttpInterceptor_PrepareReadRequest_NullReq
 * @tc.name: Test PrepareReadRequest with null request
 * @tc.desc: Verify PrepareReadRequest returns nullptr when input req is nullptr
 */
HWTEST_F(HttpInterceptorTest, PrepareReadRequest_NullReq, TestSize.Level1)
{
    std::shared_ptr<HttpInterceptorMgr> mgr = std::make_shared<HttpInterceptorMgr>();
    std::shared_ptr<OH_Http_Interceptor_Request> nullReq;
    auto result = mgr->PrepareReadRequest(nullReq);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.number: HttpInterceptor_PrepareReadRequest_Success
 * @tc.name: Test PrepareReadRequest with valid request
 * @tc.desc: Verify PrepareReadRequest creates a copy of the request
 */
HWTEST_F(HttpInterceptorTest, PrepareReadRequest_Success, TestSize.Level1)
{
    std::shared_ptr<HttpInterceptorMgr> mgr = std::make_shared<HttpInterceptorMgr>();
    auto req = mgr->CreateHttpInterceptorRequest();
    InitHttpRequestData(req);
    auto result = mgr->PrepareReadRequest(req);
    EXPECT_NE(result, nullptr);
    EXPECT_NE(result.get(), req.get());
}

/**
 * @tc.number: HttpInterceptor_PrepareResponseCopy_NoDeepCopy
 * @tc.name: Test PrepareResponseCopy without deep copy
 * @tc.desc: Verify PrepareResponseCopy returns the same pointer when needDeepCopy is false
 */
HWTEST_F(HttpInterceptorTest, PrepareResponseCopy_NoDeepCopy, TestSize.Level1)
{
    std::shared_ptr<HttpInterceptorMgr> mgr = std::make_shared<HttpInterceptorMgr>();
    auto resp = mgr->CreateHttpInterceptorResponse();
    InitHttpResponseData(resp);
    auto result = mgr->PrepareResponseCopy(resp, false);
    EXPECT_EQ(result.get(), resp.get());
}

/**
 * @tc.number: HttpInterceptor_PrepareResponseCopy_DeepCopy
 * @tc.name: Test PrepareResponseCopy with deep copy
 * @tc.desc: Verify PrepareResponseCopy creates a deep copy when needDeepCopy is true
 */
HWTEST_F(HttpInterceptorTest, PrepareResponseCopy_DeepCopy, TestSize.Level1)
{
    std::shared_ptr<HttpInterceptorMgr> mgr = std::make_shared<HttpInterceptorMgr>();
    auto resp = mgr->CreateHttpInterceptorResponse();
    InitHttpResponseData(resp);
    auto result = mgr->PrepareResponseCopy(resp, true);
    EXPECT_NE(result, nullptr);
    EXPECT_NE(result.get(), resp.get());
}

/**
 * @tc.number: HttpInterceptor_ConvertToNetStackRequest_FullData
 * @tc.name: Test ConvertToNetStackRequest with full request data
 * @tc.desc: Verify ConvertToNetStackRequest correctly converts all fields including body and headers
 */
HWTEST_F(HttpInterceptorTest, ConvertToNetStackRequest_FullData, TestSize.Level1)
{
    std::shared_ptr<HttpInterceptorMgr> mgr = std::make_shared<HttpInterceptorMgr>();
    std::string url = "http://example.com";
    std::string method = "POST";
    auto headers = std::make_shared<std::unordered_map<std::string, std::vector<std::string>>>();
    (*headers)["Content-Type"].push_back("application/json");
    auto body = std::make_shared<std::string>("test body");
    HttpRequestData requestData{url, method, headers, body};
    auto result = mgr->ConvertToNetStackRequest(requestData);
    EXPECT_NE(result, nullptr);
    EXPECT_NE(result->url.buffer, nullptr);
    EXPECT_NE(result->method.buffer, nullptr);
    EXPECT_NE(result->body.buffer, nullptr);
    EXPECT_NE(result->headers, nullptr);
}

/**
 * @tc.number: HttpInterceptor_ConvertToNetStackRequest_NullBody
 * @tc.name: Test ConvertToNetStackRequest with null body
 * @tc.desc: Verify ConvertToNetStackRequest handles null body pointer correctly
 */
HWTEST_F(HttpInterceptorTest, ConvertToNetStackRequest_NullBody, TestSize.Level1)
{
    std::shared_ptr<HttpInterceptorMgr> mgr = std::make_shared<HttpInterceptorMgr>();
    std::string url = "http://example.com";
    std::string method = "GET";
    std::shared_ptr<std::unordered_map<std::string, std::vector<std::string>>> headers;
    std::shared_ptr<std::string> body;
    HttpRequestData requestData{url, method, headers, body};
    auto result = mgr->ConvertToNetStackRequest(requestData);
    EXPECT_NE(result, nullptr);
    EXPECT_NE(result->url.buffer, nullptr);
    EXPECT_NE(result->method.buffer, nullptr);
    EXPECT_EQ(result->headers, nullptr);
}

/**
 * @tc.number: HttpInterceptor_ConvertToNetStackRequest_NullHeaders
 * @tc.name: Test ConvertToNetStackRequest with null headers
 * @tc.desc: Verify ConvertToNetStackRequest handles null headers correctly
 */
HWTEST_F(HttpInterceptorTest, ConvertToNetStackRequest_NullHeaders, TestSize.Level1)
{
    std::shared_ptr<HttpInterceptorMgr> mgr = std::make_shared<HttpInterceptorMgr>();
    std::string url = "http://example.com";
    std::string method = "GET";
    std::shared_ptr<std::unordered_map<std::string, std::vector<std::string>>> headers;
    auto body = std::make_shared<std::string>("body");
    HttpRequestData requestData{url, method, headers, body};
    auto result = mgr->ConvertToNetStackRequest(requestData);
    EXPECT_NE(result, nullptr);
    EXPECT_EQ(result->headers, nullptr);
}

/**
 * @tc.number: HttpInterceptor_IteratorReadResponse_WithReadReq
 * @tc.name: Test IteratorReadResponseInterceptor with read request
 * @tc.desc: Verify read-only interceptor receives non-null request pointer when readReq is provided
 */
HWTEST_F(HttpInterceptorTest, IteratorReadResponseInterceptor_WithReadReq, TestSize.Level1)
{
    std::shared_ptr<HttpInterceptorMgr> mgr = std::make_shared<HttpInterceptorMgr>();
    auto ret = mgr->AddInterceptor(&g_response_readonly_interceptor);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr->SetAllInterceptorEnabled(g_groupId, 1);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    auto resp = mgr->CreateHttpInterceptorResponse();
    InitHttpResponseData(resp);
    auto req = mgr->CreateHttpInterceptorRequest();
    InitHttpRequestData(req);
    g_IsRunning = false;
    g_capturedRequest = nullptr;
    mgr->IteratorReadResponseInterceptor(resp, req);
    std::this_thread::sleep_for(std::chrono::seconds(1));
    EXPECT_EQ(g_IsRunning, true);
    EXPECT_NE(g_capturedRequest, nullptr);
    g_IsRunning = false;
    ret = mgr->SetAllInterceptorEnabled(g_groupId, 0);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
}

/**
 * @tc.number: HttpInterceptor_IteratorReadResponse_NullReadReq
 * @tc.name: Test IteratorReadResponseInterceptor with null read request
 * @tc.desc: Verify read-only interceptor receives null request pointer when readReq is nullptr
 */
HWTEST_F(HttpInterceptorTest, IteratorReadResponseInterceptor_NullReadReq, TestSize.Level1)
{
    std::shared_ptr<HttpInterceptorMgr> mgr = std::make_shared<HttpInterceptorMgr>();
    auto ret = mgr->AddInterceptor(&g_response_readonly_interceptor);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr->SetAllInterceptorEnabled(g_groupId, 1);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    auto resp = mgr->CreateHttpInterceptorResponse();
    InitHttpResponseData(resp);
    g_IsRunning = false;
    g_capturedRequest = nullptr;
    mgr->IteratorReadResponseInterceptor(resp, nullptr);
    std::this_thread::sleep_for(std::chrono::seconds(1));
    EXPECT_EQ(g_IsRunning, true);
    EXPECT_EQ(g_capturedRequest, nullptr);
    g_IsRunning = false;
    ret = mgr->SetAllInterceptorEnabled(g_groupId, 0);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
}

/**
 * @tc.number: HttpInterceptor_IteratorResponse_WithReq
 * @tc.name: Test IteratorResponseInterceptor with request parameter
 * @tc.desc: Verify modify interceptor receives non-null request pointer when req is provided
 */
HWTEST_F(HttpInterceptorTest, IteratorResponseInterceptor_WithReq, TestSize.Level1)
{
    std::shared_ptr<HttpInterceptorMgr> mgr = std::make_shared<HttpInterceptorMgr>();
    auto ret = mgr->AddInterceptor(&g_response_modify_interceptor);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr->SetAllInterceptorEnabled(g_groupId, 1);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    auto resp = mgr->CreateHttpInterceptorResponse();
    InitHttpResponseData(resp);
    auto req = mgr->CreateHttpInterceptorRequest();
    InitHttpRequestData(req);
    bool isModified = false;
    g_IsModified = false;
    g_Interceptor_Result = OH_CONTINUE;
    g_capturedRequest = nullptr;
    ret = mgr->IteratorResponseInterceptor(resp, isModified, OH_TYPE_MODIFY_NETWORK_KIT, false, req);
    EXPECT_EQ(ret, OH_CONTINUE);
    EXPECT_NE(g_capturedRequest, nullptr);
    ret = mgr->SetAllInterceptorEnabled(g_groupId, 0);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
}

/**
 * @tc.number: HttpInterceptor_IteratorResponse_NullReq
 * @tc.name: Test IteratorResponseInterceptor with null request parameter
 * @tc.desc: Verify modify interceptor receives null request pointer when req is nullptr
 */
HWTEST_F(HttpInterceptorTest, IteratorResponseInterceptor_NullReq, TestSize.Level1)
{
    std::shared_ptr<HttpInterceptorMgr> mgr = std::make_shared<HttpInterceptorMgr>();
    auto ret = mgr->AddInterceptor(&g_response_modify_interceptor);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr->SetAllInterceptorEnabled(g_groupId, 1);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    auto resp = mgr->CreateHttpInterceptorResponse();
    InitHttpResponseData(resp);
    bool isModified = false;
    g_IsModified = false;
    g_Interceptor_Result = OH_CONTINUE;
    g_capturedRequest = nullptr;
    ret = mgr->IteratorResponseInterceptor(resp, isModified, OH_TYPE_MODIFY_NETWORK_KIT, false, nullptr);
    EXPECT_EQ(ret, OH_CONTINUE);
    EXPECT_EQ(g_capturedRequest, nullptr);
    ret = mgr->SetAllInterceptorEnabled(g_groupId, 0);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
}

/**
 * @tc.number: HttpInterceptor_IteratorResponse_DeepCopyWithReq
 * @tc.name: Test IteratorResponseInterceptor with deep copy and request
 * @tc.desc: Verify deep copy mode with request parameter passes request to handler correctly
 */
HWTEST_F(HttpInterceptorTest, IteratorResponseInterceptor_DeepCopyWithReq, TestSize.Level1)
{
    std::shared_ptr<HttpInterceptorMgr> mgr = std::make_shared<HttpInterceptorMgr>();
    auto ret = mgr->AddInterceptor(&g_response_modify_interceptor);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    ret = mgr->SetAllInterceptorEnabled(g_groupId, 1);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    auto resp = mgr->CreateHttpInterceptorResponse();
    InitHttpResponseData(resp);
    auto req = mgr->CreateHttpInterceptorRequest();
    InitHttpRequestData(req);
    bool isModified = false;
    g_IsModified = true;
    g_Interceptor_Result = OH_ABORT;
    g_capturedRequest = nullptr;
    ret = mgr->IteratorResponseInterceptor(resp, isModified, OH_TYPE_MODIFY_NETWORK_KIT, true, req);
    EXPECT_EQ(isModified, true);
    EXPECT_EQ(ret, OH_ABORT);
    EXPECT_NE(g_capturedRequest, nullptr);
    g_IsModified = false;
    g_Interceptor_Result = OH_CONTINUE;
    ret = mgr->SetAllInterceptorEnabled(g_groupId, 0);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
}

/**
 * @tc.number: HttpInterceptor_ReportHttpResponse_WithRequestData
 * @tc.name: Test ReportHttpResponse with request data
 * @tc.desc: Verify ReportHttpResponse passes request info to interceptors when requestData is provided
 */
HWTEST_F(HttpInterceptorTest, ReportHttpResponse_WithRequestData, TestSize.Level1)
{
    std::shared_ptr<HttpInterceptorMgr> mgr = std::make_shared<HttpInterceptorMgr>();
    auto ret = mgr->AddInterceptor(&g_response_readonly_interceptor);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    g_response_readonly_interceptor.enabled = 1;
    std::string url = "http://example.com";
    std::string method = "GET";
    auto headers = std::make_shared<std::unordered_map<std::string, std::vector<std::string>>>();
    (*headers)["Content-Type"].push_back("application/json");
    auto body = std::make_shared<std::string>("request body");
    CURL *handle = curl_easy_init();
    std::string respBody = "response body";
    g_IsRunning = false;
    g_capturedRequest = nullptr;
    mgr->ReportHttpResponse(handle, headers, respBody,
        HttpRequestData{url, method, headers, body});
    std::this_thread::sleep_for(std::chrono::seconds(1));
    EXPECT_EQ(g_IsRunning, true);
    EXPECT_NE(g_capturedRequest, nullptr);
    curl_easy_cleanup(handle);
    g_IsRunning = false;
    g_response_readonly_interceptor.enabled = 0;
    ret = mgr->SetAllInterceptorEnabled(g_groupId, 0);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
}

/**
 * @tc.number: HttpInterceptor_ReportHttpResponse_WithoutRequestData
 * @tc.name: Test ReportHttpResponse without request data
 * @tc.desc: Verify ReportHttpResponse passes null request to interceptors when no requestData
 */
HWTEST_F(HttpInterceptorTest, ReportHttpResponse_WithoutRequestData, TestSize.Level1)
{
    std::shared_ptr<HttpInterceptorMgr> mgr = std::make_shared<HttpInterceptorMgr>();
    auto ret = mgr->AddInterceptor(&g_response_readonly_interceptor);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
    g_response_readonly_interceptor.enabled = 1;
    CURL *handle = curl_easy_init();
    std::string respBody = "response body";
    g_IsRunning = false;
    g_capturedRequest = nullptr;
    mgr->ReportHttpResponse(handle, nullptr, respBody);
    std::this_thread::sleep_for(std::chrono::seconds(1));
    EXPECT_EQ(g_IsRunning, true);
    EXPECT_EQ(g_capturedRequest, nullptr);
    curl_easy_cleanup(handle);
    g_IsRunning = false;
    g_response_readonly_interceptor.enabled = 0;
    ret = mgr->SetAllInterceptorEnabled(g_groupId, 0);
    EXPECT_EQ(ret, OH_HTTP_RESULT_OK);
}

/**
 * @tc.number: HttpInterceptor_ConvertToNetStackResponse_NullCurl
 * @tc.name: Test ConvertToNetStackResponse with null curl handle
 * @tc.desc: Verify ConvertToNetStackResponse returns nullptr when curl handle is null
 */
HWTEST_F(HttpInterceptorTest, ConvertToNetStackResponse_NullCurl, TestSize.Level1)
{
    std::shared_ptr<HttpInterceptorMgr> mgr = std::make_shared<HttpInterceptorMgr>();
    auto headers = std::make_shared<std::unordered_map<std::string, std::vector<std::string>>>();
    auto result = mgr->ConvertToNetStackResponse(nullptr, headers, "");
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.number: HttpInterceptor_CurlParseHeaderRawPtr_NullHeaders
 * @tc.name: Test CurlParseHeaderRawPtr with null headers
 * @tc.desc: Verify CurlParseHeaderRawPtr returns nullptr when headers map is null
 */
HWTEST_F(HttpInterceptorTest, CurlParseHeaderRawPtr_NullHeaders, TestSize.Level1)
{
    std::shared_ptr<HttpInterceptorMgr> mgr = std::make_shared<HttpInterceptorMgr>();
    auto result = mgr->CurlParseHeaderRawPtr(nullptr);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.number: HttpInterceptor_CurlParseHeaderRawPtr_ValidHeaders
 * @tc.name: Test CurlParseHeaderRawPtr with valid headers
 * @tc.desc: Verify CurlParseHeaderRawPtr correctly converts header map to curl_slist
 */
HWTEST_F(HttpInterceptorTest, CurlParseHeaderRawPtr_ValidHeaders, TestSize.Level1)
{
    std::shared_ptr<HttpInterceptorMgr> mgr = std::make_shared<HttpInterceptorMgr>();
    auto headers = std::make_shared<std::unordered_map<std::string, std::vector<std::string>>>();
    (*headers)["Content-Type"].push_back("application/json");
    (*headers)["Accept"].push_back("text/html");
    auto result = mgr->CurlParseHeaderRawPtr(headers);
    EXPECT_NE(result, nullptr);
    curl_slist_free_all(result);
}

/**
 * @tc.number: HttpInterceptor_CurlParseHeaderRawPtr_InvalidHeaders
 * @tc.name: Test CurlParseHeaderRawPtr with invalid headers
 * @tc.desc: Verify CurlParseHeaderRawPtr skips headers whose key or value contains control characters
 */
HWTEST_F(HttpInterceptorTest, CurlParseHeaderRawPtr_InvalidHeaders, TestSize.Level1)
{
    std::shared_ptr<HttpInterceptorMgr> mgr = std::make_shared<HttpInterceptorMgr>();
    auto headers = std::make_shared<std::unordered_map<std::string, std::vector<std::string>>>();
    (*headers)["Content-Type"].push_back("application/json");
    (*headers)["Bad\r\nKey"].push_back("value");
    (*headers)[std::string("Bad\0Key", 8)].push_back("value");
    (*headers)[""].push_back("value");
    (*headers)["X-Invalid-Value"].push_back("bad\r\nvalue");
    (*headers)["X-Invalid-Value2"].push_back(std::string("bad\0value", 9));
    (*headers)["X-Valid"].push_back("ok");
    auto result = mgr->CurlParseHeaderRawPtr(headers);
    ASSERT_NE(result, nullptr);
    size_t count = 0;
    for (struct curl_slist *item = result; item != nullptr; item = item->next) {
        ++count;
    }
    curl_slist_free_all(result);
    EXPECT_EQ(count, 2);
}

HWTEST_F(HttpInterceptorTest, SnapshotStoreTest001, TestSize.Level1)
{
    std::shared_ptr<HttpInterceptorMgr> mgr = std::make_shared<HttpInterceptorMgr>();
    auto resp = mgr->CreateHttpInterceptorResponse();
    ASSERT_NE(resp, nullptr);
    InitTestSnapshot(resp);

    OH_Http_PerformanceTimingInfo timing = {};
    timing.dnsTiming = 99.0;
    EXPECT_EQ(HttpInterceptorSnapshotStore::GetTiming(resp.get(), &timing), OH_HTTP_PARAMETER_ERROR);
    EXPECT_DOUBLE_EQ(timing.dnsTiming, 99.0);

    g_snapshotTimingRet = -1;
    g_snapshotConnectionRet = -1;
    EXPECT_EQ(HttpInterceptorSnapshotStore::InvokeHandler(SnapshotHandler, nullptr, resp.get(), nullptr), OH_CONTINUE);
    EXPECT_EQ(g_snapshotTimingRet, OH_HTTP_RESULT_OK);
    EXPECT_EQ(g_snapshotConnectionRet, OH_HTTP_RESULT_OK);
    EXPECT_DOUBLE_EQ(g_snapshotTiming.dnsTiming, SNAPSHOT_DNS_TIMING_MS);
    EXPECT_EQ(g_snapshotConnection.tlsVersion, OH_HTTP_TLS_VERSION_1_2);
    EXPECT_EQ(g_snapshotConnection.localPort, SNAPSHOT_LOCAL_PORT);
    EXPECT_EQ(g_snapshotConnection.remotePort, SNAPSHOT_REMOTE_PORT);
    EXPECT_EQ(g_snapshotConnection.isReusedConnection, 1);
    EXPECT_EQ(g_snapshotConnection.redirectCount, SNAPSHOT_REDIRECT_COUNT);

    auto copy = mgr->CreateHttpInterceptorResponse();
    ASSERT_NE(copy, nullptr);
    HttpInterceptorSnapshotStore::CopySnapshot(resp.get(), copy.get());
    g_snapshotTimingRet = -1;
    g_snapshotConnectionRet = -1;
    EXPECT_EQ(HttpInterceptorSnapshotStore::InvokeHandler(SnapshotHandler, nullptr, copy.get(), nullptr), OH_CONTINUE);
    EXPECT_EQ(g_snapshotTimingRet, OH_HTTP_RESULT_OK);
    EXPECT_EQ(g_snapshotConnectionRet, OH_HTTP_RESULT_OK);

    HttpInterceptorSnapshotStore::RemoveResponse(resp.get());
    g_snapshotTimingRet = -1;
    EXPECT_EQ(HttpInterceptorSnapshotStore::InvokeHandler(SnapshotHandler, nullptr, resp.get(), nullptr), OH_CONTINUE);
    EXPECT_EQ(g_snapshotTimingRet, OH_HTTP_PARAMETER_ERROR);
}

HWTEST_F(HttpInterceptorTest, IteratorResponseInterceptorSnapshotReadOnly, TestSize.Level1)
{
    std::shared_ptr<HttpInterceptorMgr> mgr = std::make_shared<HttpInterceptorMgr>();
    auto resp = mgr->CreateHttpInterceptorResponse();
    ASSERT_NE(resp, nullptr);
    InitTestSnapshot(resp);
    EXPECT_EQ(mgr->AddInterceptor(&g_snapshot_readonly_interceptor), OH_HTTP_RESULT_OK);
    EXPECT_EQ(mgr->SetAllInterceptorEnabled(SNAPSHOT_GROUP_ID, 1), OH_HTTP_RESULT_OK);

    g_snapshotTimingRet = -1;
    g_snapshotConnectionRet = -1;
    bool isModified = false;
    EXPECT_EQ(mgr->IteratorResponseInterceptor(resp, isModified), OH_CONTINUE);
    std::this_thread::sleep_for(std::chrono::seconds(1));
    EXPECT_EQ(g_snapshotTimingRet, OH_HTTP_RESULT_OK);
    EXPECT_EQ(g_snapshotConnectionRet, OH_HTTP_RESULT_OK);

    EXPECT_EQ(mgr->DeleteInterceptor(&g_snapshot_readonly_interceptor), OH_HTTP_RESULT_OK);
    EXPECT_EQ(mgr->SetAllInterceptorEnabled(SNAPSHOT_GROUP_ID, 0), OH_HTTP_RESULT_OK);
}

HWTEST_F(HttpInterceptorTest, IteratorResponseInterceptorSnapshotDeepCopy, TestSize.Level1)
{
    std::shared_ptr<HttpInterceptorMgr> mgr = std::make_shared<HttpInterceptorMgr>();
    auto resp = mgr->CreateHttpInterceptorResponse();
    ASSERT_NE(resp, nullptr);
    InitTestSnapshot(resp);
    EXPECT_EQ(mgr->AddInterceptor(&g_snapshot_modify_interceptor), OH_HTTP_RESULT_OK);
    EXPECT_EQ(mgr->SetAllInterceptorEnabled(SNAPSHOT_GROUP_ID, 1), OH_HTTP_RESULT_OK);

    g_snapshotTimingRet = -1;
    g_snapshotConnectionRet = -1;
    bool isModified = false;
    EXPECT_EQ(mgr->IteratorResponseInterceptor(resp, isModified, OH_TYPE_MODIFY_NETWORK_KIT, true), OH_CONTINUE);
    EXPECT_EQ(g_snapshotTimingRet, OH_HTTP_RESULT_OK);
    EXPECT_EQ(g_snapshotConnectionRet, OH_HTTP_RESULT_OK);

    g_snapshotTimingRet = -1;
    g_snapshotConnectionRet = -1;
    EXPECT_EQ(mgr->IteratorResponseInterceptor(resp, isModified, OH_TYPE_MODIFY_NETWORK_KIT, false), OH_CONTINUE);
    EXPECT_EQ(g_snapshotTimingRet, OH_HTTP_RESULT_OK);
    EXPECT_EQ(g_snapshotConnectionRet, OH_HTTP_RESULT_OK);

    EXPECT_EQ(mgr->DeleteInterceptor(&g_snapshot_modify_interceptor), OH_HTTP_RESULT_OK);
    EXPECT_EQ(mgr->SetAllInterceptorEnabled(SNAPSHOT_GROUP_ID, 0), OH_HTTP_RESULT_OK);
}
} // namespace
