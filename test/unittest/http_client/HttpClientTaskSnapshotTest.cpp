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

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdarg>
#include <ctime>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>

#include "curl/curl.h"
#include "gtest/gtest.h"
#include "openssl/ssl.h"
#include "securec.h"
#include "http_client_task.h"
#include "http_interceptor_mgr.h"
#include "http_interceptor_snapshot.h"

namespace OHOS::NetStack::HttpClient {
namespace {
constexpr unsigned int TASK_ID = 101;
constexpr unsigned int OTHER_TASK_ID = 102;
constexpr int64_t START_US = 1000000;
constexpr int64_t HEADER_US = START_US + 2500;
constexpr int64_t BODY_US = START_US + 3500;
constexpr int64_t TOTAL_US = START_US + 4500;
constexpr double HEADER_MS = 2.5;
constexpr double BODY_MS = 3.5;
constexpr double TOTAL_MS = 4.5;
constexpr double DNS_MS = 1.5;
constexpr double TCP_MS = 2.5;
constexpr double TLS_MS = 3.5;
constexpr double SEND_MS = 4.5;
constexpr double RECEIVE_MS = 5.5;
constexpr double FINISH_MS = 6.5;
constexpr double REDIRECT_MS = 7.5;
constexpr long LOCAL_PORT = 1234;
constexpr long REMOTE_PORT = 443;
constexpr long REDIRECT_COUNT = 2;
constexpr int32_t INTERCEPTOR_GROUP = 901;
constexpr size_t SMALL_BUFFER_SIZE = 4;

struct CurlInfoStub {
    std::map<CURLINFO, CURLcode> errors;
    std::map<CURLINFO, long> numbers;
    std::map<CURLINFO, const char *> strings;
    curl_tlssessioninfo session { CURLSSLBACKEND_OPENSSL, nullptr };
    const curl_tlssessioninfo *sessionInfo = nullptr;
    const char *version = "TLSv1.2";
    const char *cipher = "TLS_AES_128_GCM_SHA256";
    bool copyFails = false;
    int64_t nowUs = START_US;
    std::function<void(CURLINFO)> onQuery;
};

CurlInfoStub g_stub;
HttpInterceptor::HttpInterceptorSnapshot g_captured;
int32_t g_timingResult = OH_HTTP_PARAMETER_ERROR;
int32_t g_connectionResult = OH_HTTP_PARAMETER_ERROR;

CURL *FakeHandle()
{
    // Only the stub below receives this address. It is never passed to libcurl.
    return reinterpret_cast<CURL *>(&g_stub);
}

CURLcode ReadSnapshotCurlInfo(CURLINFO info, va_list &args)
{
    if (info == CURLINFO_TLS_SSL_PTR) {
        *va_arg(args, const curl_tlssessioninfo **) = g_stub.sessionInfo;
    } else if (info == CURLINFO_COOKIELIST) {
        *va_arg(args, curl_slist **) = nullptr;
    } else if ((info & CURLINFO_TYPEMASK) == CURLINFO_STRING) {
        *va_arg(args, char **) = const_cast<char *>(g_stub.strings[info]);
    } else if ((info & CURLINFO_TYPEMASK) == CURLINFO_LONG) {
        *va_arg(args, long *) = g_stub.numbers[info];
    } else {
        return CURLE_UNKNOWN_OPTION;
    }
    return CURLE_OK;
}
} // namespace

// Use the promoted integer type for the last named variadic parameter.
CURLcode SnapshotCurlGetInfo(CURL *, int infoValue, ...) __asm__("__wrap_curl_easy_getinfo");
const char *SnapshotSslVersion(const SSL *) __asm__("__wrap_SSL_get_version");

CURLcode SnapshotCurlGetInfo(CURL *, int infoValue, ...)
{
    auto info = static_cast<CURLINFO>(infoValue);
    if (g_stub.onQuery) {
        g_stub.onQuery(info);
    }
    auto error = g_stub.errors.find(info);
    if (error != g_stub.errors.end()) {
        return error->second;
    }
    va_list args;
    va_start(args, infoValue);
    auto result = ReadSnapshotCurlInfo(info, args);
    va_end(args);
    return result;
}

const char *SnapshotSslVersion(const SSL *)
{
    return g_stub.version;
}

// Use __real_memcpy_s to delegate successful copies without re-entering the wrapper.
errno_t SnapshotRealMemcpy(void *dst, size_t size, const void *src, size_t count) __asm__("__real_memcpy_s");
errno_t SnapshotMemcpy(void *dst, size_t size, const void *src, size_t count) __asm__("__wrap_memcpy_s");

errno_t SnapshotMemcpy(void *dst, size_t size, const void *src, size_t count)
{
    if (g_stub.copyFails) {
        return EINVAL;
    }
    errno_t result = SnapshotRealMemcpy(dst, size, src, count);
    if (result != EOK) {
        return result;
    }
    return EOK;
}

// SSL_get_cipher expands to these two OpenSSL calls. Wrap both so the
// synthetic TLS session is never passed to the real OpenSSL implementation.
const SSL_CIPHER *SnapshotSslCurrentCipher(const SSL *) __asm__("__wrap_SSL_get_current_cipher");
const char *SnapshotSslCipherName(const SSL_CIPHER *) __asm__("__wrap_SSL_CIPHER_get_name");

const SSL_CIPHER *SnapshotSslCurrentCipher(const SSL *)
{
    return reinterpret_cast<const SSL_CIPHER *>(&g_stub);
}

const char *SnapshotSslCipherName(const SSL_CIPHER *)
{
    return g_stub.cipher;
}
} // namespace OHOS::NetStack::HttpClient

namespace OHOS::NetStack::Timing {
// Match the test target's --wrap symbol without renaming the production class.
time_t SnapshotNowMicroseconds() __asm__("__wrap__ZN4OHOS8NetStack6Timing9TimeUtils22GetNowTimeMicrosecondsEv");

time_t SnapshotNowMicroseconds()
{
    return HttpClient::g_stub.nowUs;
}
} // namespace OHOS::NetStack::Timing

namespace OHOS::NetStack::CommonUtils {
// Match the test target's --wrap symbol without renaming production tokens.
bool SnapshotHasInternetPermission() __asm__("__wrap__ZN4OHOS8NetStack11CommonUtils21HasInternetPermissionEv");

bool SnapshotHasInternetPermission()
{
    // Make Start() fail the permission check before sending a network request.
    return false;
}
} // namespace OHOS::NetStack::CommonUtils

// Compile the real anonymous-namespace helpers in the test translation unit.
// This is a separate executable: do not add this file to http_client_unittest,
// which would introduce a second set of HttpClientTask method definitions.
#include "http_client_task.cpp"

namespace OHOS::NetStack::HttpClient {
namespace {
using namespace testing::ext;
using HttpInterceptor::HttpInterceptorSnapshotStore;

OH_Interceptor_Result CaptureSnapshot(OH_Http_Interceptor_Request *, OH_Http_Interceptor_Response *response,
    int32_t *)
{
    g_timingResult = HttpInterceptorSnapshotStore::GetTiming(response, &g_captured.timing);
    g_connectionResult = HttpInterceptorSnapshotStore::GetConnection(response, &g_captured.connection);
    return OH_CONTINUE;
}

class HttpClientTaskSnapshotTest : public testing::Test {
protected:
    void SetUp() override
    {
        g_stub = {};
        g_captured = {};
        g_timingResult = OH_HTTP_PARAMETER_ERROR;
        g_connectionResult = OH_HTTP_PARAMETER_ERROR;
        g_stub.numbers[CURLINFO_NUM_CONNECTS] = 1;
        g_stub.numbers[CURLINFO_RESPONSE_CODE] = OH_HTTP_OK;
        response_ = {};
        HttpInterceptorSnapshotStore::RegisterResponse(&response_);
    }

    void TearDown() override
    {
        HttpInterceptorSnapshotStore::RemoveResponse(&response_);
        std::lock_guard<std::mutex> lock(g_httpTimingMutex);
        g_httpTimingMap.clear();
        g_httpTimingTaskCount.store(0);
    }

    void EnableTls()
    {
        g_stub.strings[CURLINFO_SCHEME] = "HTTPS";
        g_stub.session.internals = &g_stub;
        g_stub.sessionInfo = &g_stub.session;
    }

    void Capture(unsigned int taskId = TASK_ID, CURL *handle = FakeHandle())
    {
        RegisterHttpInterceptorSnapshot(taskId, handle, &response_);
        HttpInterceptorSnapshotStore::InvokeHandler(CaptureSnapshot, nullptr, &response_, nullptr);
    }

    OH_Http_Interceptor_Response response_ {};
};

HWTEST_F(HttpClientTaskSnapshotTest, ToMillisecondsValidAndInvalid, TestSize.Level1)
{
    EXPECT_DOUBLE_EQ(ToMilliseconds(START_US, HEADER_US), HEADER_MS);
    EXPECT_DOUBLE_EQ(ToMilliseconds(START_US, START_US), 0.0);
    EXPECT_DOUBLE_EQ(ToMilliseconds(0, HEADER_US), 0.0);
    EXPECT_DOUBLE_EQ(ToMilliseconds(-1, HEADER_US), 0.0);
    EXPECT_DOUBLE_EQ(ToMilliseconds(HEADER_US, START_US), 0.0);
}

HWTEST_F(HttpClientTaskSnapshotTest, TimingEmptyAndMissingTask, TestSize.Level1)
{
    EXPECT_EQ(GetTaskTiming(TASK_ID).startUs, 0);
    UpdateBodyTiming(TASK_ID);
    UpdateTotalTiming(TASK_ID);
    UpdateHeaderTiming(TASK_ID, FakeHandle());
    EraseTaskTiming(TASK_ID);
    StartTaskTiming(OTHER_TASK_ID);
    EXPECT_EQ(GetTaskTiming(TASK_ID).startUs, 0);
    UpdateBodyTiming(TASK_ID);
    UpdateTotalTiming(TASK_ID);
    UpdateHeaderTiming(TASK_ID, FakeHandle());
    EraseTaskTiming(TASK_ID);
    EXPECT_EQ(g_httpTimingTaskCount.load(), 1U);
    EXPECT_EQ(GetTaskTiming(OTHER_TASK_ID).bodyUs, 0);
    EXPECT_EQ(GetTaskTiming(OTHER_TASK_ID).totalUs, 0);
}

HWTEST_F(HttpClientTaskSnapshotTest, TimingInsertResetUpdateAndErase, TestSize.Level1)
{
    StartTaskTiming(TASK_ID);
    EXPECT_EQ(g_httpTimingTaskCount.load(), 1U);
    EXPECT_EQ(GetTaskTiming(TASK_ID).startUs, START_US);
    g_stub.nowUs = BODY_US;
    UpdateBodyTiming(TASK_ID);
    EXPECT_EQ(GetTaskTiming(TASK_ID).bodyUs, BODY_US);
    g_stub.nowUs = TOTAL_US;
    UpdateTotalTiming(TASK_ID);
    EXPECT_EQ(GetTaskTiming(TASK_ID).totalUs, TOTAL_US);
    StartTaskTiming(TASK_ID);
    EXPECT_EQ(g_httpTimingTaskCount.load(), 1U);
    EXPECT_EQ(GetTaskTiming(TASK_ID).startUs, TOTAL_US);
    EXPECT_EQ(GetTaskTiming(TASK_ID).bodyUs, 0);
    EXPECT_EQ(GetTaskTiming(TASK_ID).totalUs, 0);
    EraseTaskTiming(TASK_ID);
    EXPECT_EQ(g_httpTimingTaskCount.load(), 0U);
    EXPECT_EQ(GetTaskTiming(TASK_ID).startUs, 0);
    EraseTaskTiming(TASK_ID);
    EXPECT_EQ(g_httpTimingTaskCount.load(), 0U);
}

HWTEST_F(HttpClientTaskSnapshotTest, CopyCStringNullAndZeroSize, TestSize.Level1)
{
    char buffer[SMALL_BUFFER_SIZE] = "old";
    CopyCString(nullptr, sizeof(buffer), "new");
    CopyCString(buffer, 0, "new");
    EXPECT_STREQ(buffer, "old");
    CopyCString(buffer, sizeof(buffer), nullptr);
    EXPECT_STREQ(buffer, "");
}

HWTEST_F(HttpClientTaskSnapshotTest, CopyCStringCompleteTruncatedAndFailed, TestSize.Level1)
{
    char buffer[SMALL_BUFFER_SIZE] = {};
    CopyCString(buffer, sizeof(buffer), "abc");
    EXPECT_STREQ(buffer, "abc");
    CopyCString(buffer, sizeof(buffer), "abcdef");
    EXPECT_STREQ(buffer, "abc");
    CopyCString(buffer, sizeof(buffer), "");
    EXPECT_STREQ(buffer, "");
    g_stub.copyFails = true;
    CopyCString(buffer, sizeof(buffer), "abc");
    EXPECT_STREQ(buffer, "");
}

HWTEST_F(HttpClientTaskSnapshotTest, ConvertAllTlsVersions, TestSize.Level1)
{
    EXPECT_EQ(ConvertTlsVersionFromOpenSSL(""), TlsVersion::DEFAULT);
    EXPECT_EQ(ConvertTlsVersionFromOpenSSL("TLSv1"), TlsVersion::TLSv1_0);
    EXPECT_EQ(ConvertTlsVersionFromOpenSSL("TLSv1.1"), TlsVersion::TLSv1_1);
    EXPECT_EQ(ConvertTlsVersionFromOpenSSL("TLSv1.2"), TlsVersion::TLSv1_2);
    EXPECT_EQ(ConvertTlsVersionFromOpenSSL("TLSv1.3"), TlsVersion::TLSv1_3);
    EXPECT_EQ(ConvertTlsVersionFromOpenSSL("unknown"), TlsVersion::DEFAULT);
}

HWTEST_F(HttpClientTaskSnapshotTest, TlsNullHandleAndSchemeFailure, TestSize.Level1)
{
    EXPECT_EQ(GetHttpTlsInfo(nullptr).tlsVersion, OH_HTTP_TLS_VERSION_DEFAULT);
    g_stub.errors[CURLINFO_SCHEME] = CURLE_UNKNOWN_OPTION;
    EXPECT_EQ(GetHttpTlsInfo(FakeHandle()).tlsVersion, OH_HTTP_TLS_VERSION_DEFAULT);
    g_stub.errors.clear();
    EXPECT_EQ(GetHttpTlsInfo(FakeHandle()).tlsVersion, OH_HTTP_TLS_VERSION_DEFAULT);
    g_stub.strings[CURLINFO_SCHEME] = "http";
    EXPECT_EQ(GetHttpTlsInfo(FakeHandle()).tlsVersion, OH_HTTP_TLS_VERSION_DEFAULT);
}

HWTEST_F(HttpClientTaskSnapshotTest, TlsQueryNullSessionAndNullInternals, TestSize.Level1)
{
    EnableTls();
    g_stub.errors[CURLINFO_TLS_SSL_PTR] = CURLE_UNKNOWN_OPTION;
    EXPECT_EQ(GetHttpTlsInfo(FakeHandle()).tlsVersion, OH_HTTP_TLS_VERSION_DEFAULT);
    g_stub.errors.clear();
    g_stub.sessionInfo = nullptr;
    EXPECT_EQ(GetHttpTlsInfo(FakeHandle()).tlsVersion, OH_HTTP_TLS_VERSION_DEFAULT);
    g_stub.sessionInfo = &g_stub.session;
    g_stub.session.internals = nullptr;
    EXPECT_EQ(GetHttpTlsInfo(FakeHandle()).tlsVersion, OH_HTTP_TLS_VERSION_DEFAULT);
}

HWTEST_F(HttpClientTaskSnapshotTest, TlsUnsupportedBackend, TestSize.Level1)
{
    EnableTls();
    g_stub.session.backend = CURLSSLBACKEND_NONE;
    auto info = GetHttpTlsInfo(FakeHandle());
    EXPECT_EQ(info.tlsVersion, OH_HTTP_TLS_VERSION_DEFAULT);
    EXPECT_STREQ(info.cipherSuite, "");
}

HWTEST_F(HttpClientTaskSnapshotTest, TlsVersionCipherAndValueCopies, TestSize.Level1)
{
    EnableTls();
    g_stub.strings[CURLINFO_SCHEME] = "hTtPs";
    auto info = GetHttpTlsInfo(FakeHandle());
    EXPECT_EQ(info.tlsVersion, OH_HTTP_TLS_VERSION_1_2);
    EXPECT_STREQ(info.cipherSuite, "TLS_AES_128_GCM_SHA256");
    g_stub.version = nullptr;
    auto nullVersion = GetHttpTlsInfo(FakeHandle());
    EXPECT_EQ(nullVersion.tlsVersion, OH_HTTP_TLS_VERSION_DEFAULT);
    EXPECT_STREQ(nullVersion.cipherSuite, "TLS_AES_128_GCM_SHA256");
    g_stub.version = "unknown";
    EXPECT_EQ(GetHttpTlsInfo(FakeHandle()).tlsVersion, OH_HTTP_TLS_VERSION_DEFAULT);
    g_stub.version = "TLSv1.3";
    g_stub.cipher = "ECDHE-RSA-AES128-GCM-SHA256";
    auto next = GetHttpTlsInfo(FakeHandle());
    EXPECT_EQ(next.tlsVersion, OH_HTTP_TLS_VERSION_1_3);
    EXPECT_STREQ(next.cipherSuite, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256");
    EXPECT_STREQ(info.cipherSuite, "TLS_AES_128_GCM_SHA256");
}

HWTEST_F(HttpClientTaskSnapshotTest, TlsNullAndUnknownCipher, TestSize.Level1)
{
    EnableTls();
    g_stub.cipher = nullptr;
    auto info = GetHttpTlsInfo(FakeHandle());
    EXPECT_EQ(info.tlsVersion, OH_HTTP_TLS_VERSION_1_2);
    EXPECT_STREQ(info.cipherSuite, "");
    g_stub.cipher = "unsupported-cipher";
    EXPECT_STREQ(GetHttpTlsInfo(FakeHandle()).cipherSuite, "");
}

HWTEST_F(HttpClientTaskSnapshotTest, HeaderCapturesAndClearsRedirectTls, TestSize.Level1)
{
    EnableTls();
    StartTaskTiming(TASK_ID);
    g_stub.nowUs = HEADER_US;
    UpdateHeaderTiming(TASK_ID, FakeHandle());
    EXPECT_EQ(GetTaskTiming(TASK_ID).headerUs, HEADER_US);
    EXPECT_EQ(GetTaskTiming(TASK_ID).tlsInfo.tlsVersion, OH_HTTP_TLS_VERSION_1_2);
    g_stub.strings[CURLINFO_SCHEME] = "http";
    g_stub.nowUs = TOTAL_US;
    UpdateHeaderTiming(TASK_ID, FakeHandle());
    EXPECT_EQ(GetTaskTiming(TASK_ID).headerUs, TOTAL_US);
    EXPECT_EQ(GetTaskTiming(TASK_ID).tlsInfo.tlsVersion, OH_HTTP_TLS_VERSION_DEFAULT);
    EXPECT_STREQ(GetTaskTiming(TASK_ID).tlsInfo.cipherSuite, "");
}

HWTEST_F(HttpClientTaskSnapshotTest, HeaderTaskRemovedDuringCurlQuery, TestSize.Level1)
{
    EnableTls();
    StartTaskTiming(TASK_ID);
    g_stub.onQuery = [](CURLINFO info) {
        if (info == CURLINFO_SCHEME) {
            EraseTaskTiming(TASK_ID);
        }
    };
    UpdateHeaderTiming(TASK_ID, FakeHandle());
    EXPECT_EQ(g_httpTimingTaskCount.load(), 0U);
    EXPECT_EQ(GetTaskTiming(TASK_ID).headerUs, 0);
}

HWTEST_F(HttpClientTaskSnapshotTest, HttpVersionNullFailedAndAllMappings, TestSize.Level1)
{
    EXPECT_EQ(GetHttpVersionName(nullptr), "Unknown/Non-HTTP");
    g_stub.errors[CURLINFO_HTTP_VERSION] = CURLE_UNKNOWN_OPTION;
    EXPECT_EQ(GetHttpVersionName(FakeHandle()), "Unknown/Non-HTTP");
    g_stub.errors.clear();
    const std::map<long, std::string> versions = {
        { CURL_HTTP_VERSION_NONE, "Unknown/Non-HTTP" },
        { CURL_HTTP_VERSION_1_0, "HTTP/1.0" },
        { CURL_HTTP_VERSION_1_1, "HTTP/1.1" },
        { CURL_HTTP_VERSION_2_0, "HTTP/2" },
        { CURL_HTTP_VERSION_2TLS, "HTTP/2 over TLS" },
        { CURL_HTTP_VERSION_3, "HTTP/3" },
    };
    for (const auto &[version, name] : versions) {
        g_stub.numbers[CURLINFO_HTTP_VERSION] = version;
        EXPECT_EQ(GetHttpVersionName(FakeHandle()), name);
    }
}

HWTEST_F(HttpClientTaskSnapshotTest, ConnectionNullHandleAndQueryFailures, TestSize.Level1)
{
    OH_Http_ConnectionExtraInfo info {};
    EXPECT_FALSE(DumpHttpConnectionInfo(nullptr, info));
    EXPECT_EQ(info.localPort, -1);
    EXPECT_EQ(info.remotePort, -1);
    for (CURLINFO key : { CURLINFO_LOCAL_IP, CURLINFO_PRIMARY_IP, CURLINFO_LOCAL_PORT,
        CURLINFO_PRIMARY_PORT, CURLINFO_REDIRECT_COUNT, CURLINFO_USED_PROXY, CURLINFO_NUM_CONNECTS }) {
        g_stub.errors[key] = CURLE_UNKNOWN_OPTION;
    }
    EXPECT_TRUE(DumpHttpConnectionInfo(FakeHandle(), info));
    EXPECT_STREQ(info.localAddress, "");
    EXPECT_STREQ(info.remoteAddress, "");
    EXPECT_EQ(info.localPort, -1);
    EXPECT_EQ(info.remotePort, -1);
    EXPECT_EQ(info.redirectCount, 0);
    EXPECT_EQ(info.isProxyConnection, 0);
    EXPECT_EQ(info.isReusedConnection, 0);
    EXPECT_EQ(info.isCacheHit, 0);
}

HWTEST_F(HttpClientTaskSnapshotTest, ConnectionValuesProxyAndReused, TestSize.Level1)
{
    g_stub.strings[CURLINFO_LOCAL_IP] = "127.0.0.1";
    g_stub.strings[CURLINFO_PRIMARY_IP] = "10.0.0.1";
    g_stub.numbers[CURLINFO_LOCAL_PORT] = LOCAL_PORT;
    g_stub.numbers[CURLINFO_PRIMARY_PORT] = REMOTE_PORT;
    g_stub.numbers[CURLINFO_REDIRECT_COUNT] = REDIRECT_COUNT;
    g_stub.numbers[CURLINFO_USED_PROXY] = 1;
    g_stub.numbers[CURLINFO_NUM_CONNECTS] = 0;
    g_stub.numbers[CURLINFO_HTTP_VERSION] = CURL_HTTP_VERSION_2_0;
    OH_Http_ConnectionExtraInfo info {};
    ASSERT_TRUE(DumpHttpConnectionInfo(FakeHandle(), info));
    EXPECT_STREQ(info.localAddress, "127.0.0.1");
    EXPECT_STREQ(info.remoteAddress, "10.0.0.1");
    EXPECT_EQ(info.localPort, LOCAL_PORT);
    EXPECT_EQ(info.remotePort, REMOTE_PORT);
    EXPECT_EQ(info.redirectCount, REDIRECT_COUNT);
    EXPECT_EQ(info.isProxyConnection, 1);
    EXPECT_EQ(info.isReusedConnection, 1);
    EXPECT_EQ(info.isCacheHit, 0);
    EXPECT_STREQ(info.networkProtocolName, "HTTP/2");
}

HWTEST_F(HttpClientTaskSnapshotTest, ConnectionZeroPortsDirectAndNew, TestSize.Level1)
{
    OH_Http_ConnectionExtraInfo info {};
    ASSERT_TRUE(DumpHttpConnectionInfo(FakeHandle(), info));
    EXPECT_EQ(info.localPort, -1);
    EXPECT_EQ(info.remotePort, -1);
    EXPECT_EQ(info.isProxyConnection, 0);
    EXPECT_EQ(info.isReusedConnection, 0);
    g_stub.numbers[CURLINFO_LOCAL_PORT] = -1;
    g_stub.numbers[CURLINFO_PRIMARY_PORT] = -1;
    ASSERT_TRUE(DumpHttpConnectionInfo(FakeHandle(), info));
    EXPECT_EQ(info.localPort, -1);
    EXPECT_EQ(info.remotePort, -1);
}

HWTEST_F(HttpClientTaskSnapshotTest, SnapshotNoStateAndUnavailableConnection, TestSize.Level1)
{
    Capture(TASK_ID, nullptr);
    EXPECT_EQ(g_timingResult, OH_HTTP_RESULT_OK);
    EXPECT_EQ(g_connectionResult, OH_HTTP_PARAMETER_ERROR);
    EXPECT_DOUBLE_EQ(g_captured.timing.responseHeaderTiming, 0.0);
    EXPECT_DOUBLE_EQ(g_captured.timing.responseBodyTiming, 0.0);
    EXPECT_DOUBLE_EQ(g_captured.timing.totalTiming, 0.0);
}

HWTEST_F(HttpClientTaskSnapshotTest, SnapshotMissingEventsFallbackToNow, TestSize.Level1)
{
    StartTaskTiming(TASK_ID);
    g_stub.nowUs = TOTAL_US;
    Capture();
    EXPECT_EQ(g_timingResult, OH_HTTP_RESULT_OK);
    EXPECT_EQ(g_connectionResult, OH_HTTP_RESULT_OK);
    EXPECT_DOUBLE_EQ(g_captured.timing.responseHeaderTiming, TOTAL_MS);
    EXPECT_DOUBLE_EQ(g_captured.timing.responseBodyTiming, TOTAL_MS);
    EXPECT_DOUBLE_EQ(g_captured.timing.totalTiming, TOTAL_MS);
}

HWTEST_F(HttpClientTaskSnapshotTest, SnapshotBodyFallbackAndCachedTls, TestSize.Level1)
{
    EnableTls();
    StartTaskTiming(TASK_ID);
    g_stub.nowUs = HEADER_US;
    UpdateHeaderTiming(TASK_ID, FakeHandle());
    g_stub.nowUs = TOTAL_US;
    UpdateTotalTiming(TASK_ID);
    // Completion no longer has an SSL connection. Cached TLS must survive.
    g_stub.errors[CURLINFO_TLS_SSL_PTR] = CURLE_UNKNOWN_OPTION;
    Capture();
    EXPECT_DOUBLE_EQ(g_captured.timing.responseHeaderTiming, HEADER_MS);
    EXPECT_DOUBLE_EQ(g_captured.timing.responseBodyTiming, HEADER_MS);
    EXPECT_DOUBLE_EQ(g_captured.timing.totalTiming, TOTAL_MS);
    EXPECT_EQ(g_captured.connection.tlsVersion, OH_HTTP_TLS_VERSION_1_2);
    EXPECT_STREQ(g_captured.connection.cipherSuite, "TLS_AES_128_GCM_SHA256");
}

HWTEST_F(HttpClientTaskSnapshotTest, SnapshotRecordedEventsAndLegacyTimings, TestSize.Level1)
{
    response_.performanceTiming = { DNS_MS, TCP_MS, TLS_MS, SEND_MS, RECEIVE_MS, FINISH_MS, REDIRECT_MS };
    StartTaskTiming(TASK_ID);
    g_stub.nowUs = HEADER_US;
    UpdateHeaderTiming(TASK_ID, FakeHandle());
    g_stub.nowUs = BODY_US;
    UpdateBodyTiming(TASK_ID);
    g_stub.nowUs = TOTAL_US;
    UpdateTotalTiming(TASK_ID);
    g_stub.nowUs = TOTAL_US + START_US;
    Capture();
    EXPECT_DOUBLE_EQ(g_captured.timing.dnsTiming, DNS_MS);
    EXPECT_DOUBLE_EQ(g_captured.timing.tcpTiming, TCP_MS);
    EXPECT_DOUBLE_EQ(g_captured.timing.tlsTiming, TLS_MS);
    EXPECT_DOUBLE_EQ(g_captured.timing.firstSendTiming, SEND_MS);
    EXPECT_DOUBLE_EQ(g_captured.timing.firstReceiveTiming, RECEIVE_MS);
    EXPECT_DOUBLE_EQ(g_captured.timing.totalFinishTiming, FINISH_MS);
    EXPECT_DOUBLE_EQ(g_captured.timing.redirectTiming, REDIRECT_MS);
    EXPECT_DOUBLE_EQ(g_captured.timing.responseHeaderTiming, HEADER_MS);
    EXPECT_DOUBLE_EQ(g_captured.timing.responseBodyTiming, BODY_MS);
    EXPECT_DOUBLE_EQ(g_captured.timing.totalTiming, TOTAL_MS);
}

HWTEST_F(HttpClientTaskSnapshotTest, StartWithResponseInterceptorEnabledAndDisabled, TestSize.Level1)
{
    auto &manager = HttpInterceptor::HttpInterceptorMgr::GetInstance();
    OH_Http_Interceptor interceptor { INTERCEPTOR_GROUP, OH_STAGE_RESPONSE,
        OH_TYPE_MODIFY_NETWORK_KIT, CaptureSnapshot, 0 };
    ASSERT_EQ(manager.AddInterceptor(&interceptor), OH_HTTP_RESULT_OK);
    auto task = std::make_shared<HttpClientTask>(HttpClientRequest {});
    EXPECT_FALSE(task->Start());
    EXPECT_EQ(GetTaskTiming(task->GetTaskId()).startUs, 0);
    EXPECT_EQ(manager.SetAllInterceptorEnabled(INTERCEPTOR_GROUP, 1), OH_HTTP_RESULT_OK);
    EXPECT_FALSE(task->Start());
    EXPECT_EQ(GetTaskTiming(task->GetTaskId()).startUs, START_US);
    EXPECT_EQ(manager.DeleteInterceptor(&interceptor), OH_HTTP_RESULT_OK);
    task.reset();
    EXPECT_EQ(g_httpTimingTaskCount.load(), 0U);
}

HWTEST_F(HttpClientTaskSnapshotTest, HeaderCallbackPartialAndComplete, TestSize.Level1)
{
    auto task = std::make_shared<HttpClientTask>(HttpClientRequest {});
    StartTaskTiming(task->GetTaskId());
    const std::string partial = "HTTP/1.1 204 No Content\r\n";
    const std::string end = "\r\n";
    g_stub.nowUs = HEADER_US;
    EXPECT_EQ(HttpClientTask::HeaderReceiveCallback(partial.data(), 1, partial.size(), task.get()), partial.size());
    EXPECT_EQ(GetTaskTiming(task->GetTaskId()).headerUs, 0);
    EXPECT_EQ(HttpClientTask::HeaderReceiveCallback(end.data(), 1, end.size(), task.get()), end.size());
    EXPECT_EQ(GetTaskTiming(task->GetTaskId()).headerUs, HEADER_US);
}

HWTEST_F(HttpClientTaskSnapshotTest, BodyCallbackUpdatesTaskTiming, TestSize.Level1)
{
    auto task = std::make_shared<HttpClientTask>(HttpClientRequest {});
    StartTaskTiming(task->GetTaskId());
    const std::string body = "body";
    g_stub.nowUs = BODY_US;
    EXPECT_EQ(HttpClientTask::DataReceiveCallback(body.data(), 1, body.size(), task.get()), body.size());
    EXPECT_EQ(GetTaskTiming(task->GetTaskId()).bodyUs, BODY_US);
    EXPECT_EQ(task->GetResponse().GetResult(), body);
}

HWTEST_F(HttpClientTaskSnapshotTest, CoreResponseUpdatesTotalTiming, TestSize.Level1)
{
    auto task = std::make_shared<HttpClientTask>(HttpClientRequest {});
    StartTaskTiming(task->GetTaskId());
    task->GetResponse().SetRawHeader("HTTP/1.1 200 OK\r\n\r\n");
    g_stub.nowUs = TOTAL_US;
    EXPECT_TRUE(task->ProcessResponseCoreLogic());
    EXPECT_EQ(GetTaskTiming(task->GetTaskId()).totalUs, TOTAL_US);
}

HWTEST_F(HttpClientTaskSnapshotTest, ConvertResponseRegistersQueryableSnapshot, TestSize.Level1)
{
    auto task = std::make_shared<HttpClientTask>(HttpClientRequest {});
    auto response = HttpInterceptor::HttpInterceptorMgr::GetInstance().CreateHttpInterceptorResponse();
    ASSERT_NE(response, nullptr);
    StartTaskTiming(task->GetTaskId());
    g_stub.nowUs = TOTAL_US;
    UpdateTotalTiming(task->GetTaskId());
    ASSERT_TRUE(task->ConvertResponseContextToInterceptorResp(response));
    HttpInterceptorSnapshotStore::InvokeHandler(CaptureSnapshot, nullptr, response.get(), nullptr);
    EXPECT_EQ(g_timingResult, OH_HTTP_RESULT_OK);
    EXPECT_EQ(g_connectionResult, OH_HTTP_RESULT_OK);
    EXPECT_DOUBLE_EQ(g_captured.timing.totalTiming, TOTAL_MS);
}
} // namespace
} // namespace OHOS::NetStack::HttpClient
