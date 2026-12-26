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

#include "http_client_task.h"
#include "request_tracer.h"
#include "trace_events.h"
#include <unistd.h>
#include <openssl/ssl.h>
#ifdef HTTP_CERT_REVOCATION_ENABLE
#include "http_cert_revocation.h"
#endif
#ifdef HTTP_MULTIPATH_CERT_ENABLE
#include "cert_chain_verify_helper.h"
#endif
#ifdef HTTP_ONLY_VERIFY_ROOT_CA_ENABLE
#ifndef HTTP_MULTIPATH_CERT_ENABLE
#include <openssl/ssl.h>
#endif
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#endif
#include <cstring>
#include <iostream>
#include <sstream>
#include <memory>
#include <limits>
#include <mutex>
#include <unordered_map>
#include "http_client.h"
#include "http_client_constant.h"
#include "http_client_time.h"
#include "net_conn_client.h"
#include "network_security_config.h"
#include "netstack_common_utils.h"
#include "netstack_log.h"
#include "timing.h"
#if ENABLE_HTTP_GLOBAL_INTERCEPT
#include "http_interceptor_snapshot.h"
#endif
#if HAS_NETMANAGER_BASE
#include "http_client_network_message.h"
#include "netsys_client.h"
#endif
#include "netstack_hisysevent.h"
#include "cache_proxy.h"
#include "cJSON.h"
#ifdef HTTP_HANDOVER_FEATURE
#include "http_handover_info.h"
#endif

#define NETSTACK_CURL_EASY_SET_OPTION(handle, opt, data)                                                 \
    do {                                                                                                 \
        CURLcode result = curl_easy_setopt(handle, opt, data);                                           \
        if (result != CURLE_OK) {                                                                        \
            const char *err = curl_easy_strerror(result);                                                \
            error_.SetCURLResult(result);                                                                \
            NETSTACK_LOGE("Failed to set option: %{public}s, %{public}s %{public}d", #opt, err, result); \
            return false;                                                                                \
        }                                                                                                \
    } while (0)

namespace OHOS {
namespace NetStack {
namespace HttpClient {

static const double MAX_HTTP_PERF_TOTAL_TIME = 60 * 1000;
static const size_t MAX_LIMIT = HttpConstant::MAX_DATA_LIMIT;
static constexpr const char *HTTP_AF_ONLYV4 = "ONLY_V4";
static constexpr const char *HTTP_AF_ONLYV6 = "ONLY_V6";
static constexpr const char *TLS12_SECURITY_CIPHER_SUITE = R"(DEFAULT:!eNULL:!EXPORT)";
static constexpr long MIN_APP_VISIBLE_RESPONSE_CODE = 100;
static constexpr long MAX_APP_VISIBLE_RESPONSE_CODE = 999;
static constexpr size_t MIN_HTTP_STATUS_LINE_LENGTH = 8;
static constexpr char HTTP_STATUS_LINE_PREFIX[] = "HTTP/";
static constexpr size_t HTTP_VERSION_OFFSET = sizeof(HTTP_STATUS_LINE_PREFIX) - 1;

static bool IsAppVisibleResponseCode(long responseCode)
{
    return responseCode >= MIN_APP_VISIBLE_RESPONSE_CODE && responseCode <= MAX_APP_VISIBLE_RESPONSE_CODE;
}

static bool IsStatusLineBlock(const std::string &headerBlock)
{
    return headerBlock.size() >= MIN_HTTP_STATUS_LINE_LENGTH &&
        headerBlock.compare(0, HTTP_VERSION_OFFSET, HTTP_STATUS_LINE_PREFIX) == 0 &&
        headerBlock[HTTP_VERSION_OFFSET] >= '0' && headerBlock[HTTP_VERSION_OFFSET] <= '9';
}

static std::string GetCurrentResponseHeaderBlock(const std::string &rawHeader)
{
    const std::string &separator = HttpConstant::HTTP_RESPONSE_HEADER_SEPARATOR;
    if (rawHeader.size() < separator.size() || !CommonUtils::EndsWith(rawHeader, separator)) {
        return {};
    }
    size_t end = rawHeader.size() - separator.size();
    size_t prev = rawHeader.rfind(separator, end > 0 ? end - 1 : 0);
    size_t start = (prev == std::string::npos) ? 0 : prev + separator.size();
    if (end < start) {
        return {};
    }
    return rawHeader.substr(start, end - start + separator.size());
}

static std::string GetLastMetadataResponseHeaderBlock(const std::string &rawHeader)
{
    const std::string &separator = HttpConstant::HTTP_RESPONSE_HEADER_SEPARATOR;
    std::string lastBlock;
    size_t start = 0;
    while (start < rawHeader.size()) {
        size_t end = rawHeader.find(separator, start);
        if (end == std::string::npos) {
            return IsStatusLineBlock(rawHeader.substr(start)) ? std::string{} : lastBlock;
        }
        std::string block = rawHeader.substr(start, end - start + separator.size());
        if (IsStatusLineBlock(block)) {
            lastBlock = std::move(block);
        }
        start = end + separator.size();
    }
    return lastBlock;
}

static std::map<std::string, std::string> MakeMetadataHeader(const HttpClientResponse &response)
{
    std::map<std::string, std::string> headers = response.GetHeaders();
    std::string setCookies;
    size_t loop = 0;
    for (const auto &setCookie : response.GetsetCookie()) {
        setCookies += setCookie;
        if (loop + 1 < response.GetsetCookie().size()) {
            setCookies += HttpConstant::RESPONSE_KEY_SET_COOKIE_SEPARATOR;
        }
        ++loop;
    }
    headers[HttpConstant::RESPONSE_KEY_SET_COOKIE] = setCookies;
    return headers;
}

static constexpr const uint32_t MIN_NON_SYSTEM_NETID = 100;
static constexpr const uint32_t DUAL_NETWORK_BOOT_COUNT = 2;
static constexpr const uint32_t SINGLE_CELLULAR_NETWORK_COUNT = 1;
static constexpr const uint32_t DEFAULT_MAX_REDIRECTS = 30;
static constexpr uint64_t MILLISECONDS_PER_SECOND = 1000;
static constexpr uint64_t MAX_LOW_SPEED_TIME_SECONDS = INT32_MAX / MILLISECONDS_PER_SECOND;

#ifdef HTTP_ONLY_VERIFY_ROOT_CA_ENABLE
static constexpr const int SSL_CTX_EX_DATA_REQUEST_CONTEXT_INDEX = 1;
#endif

std::atomic<uint32_t> HttpClientTask::nextTaskId_(0);

[[maybe_unused]] static TlsVersion ConvertTlsVersionFromOpenSSL(const std::string &tlsVersion);

#if ENABLE_HTTP_GLOBAL_INTERCEPT
namespace {
constexpr double MICROSECONDS_PER_MILLISECOND = 1000.0;

static_assert(static_cast<int32_t>(TlsVersion::DEFAULT) == OH_HTTP_TLS_VERSION_DEFAULT);
static_assert(static_cast<int32_t>(TlsVersion::TLSv1_0) == OH_HTTP_TLS_VERSION_1_0);
static_assert(static_cast<int32_t>(TlsVersion::TLSv1_1) == OH_HTTP_TLS_VERSION_1_1);
static_assert(static_cast<int32_t>(TlsVersion::TLSv1_2) == OH_HTTP_TLS_VERSION_1_2);
static_assert(static_cast<int32_t>(TlsVersion::TLSv1_3) == OH_HTTP_TLS_VERSION_1_3);

struct HttpTlsInfo {
    int32_t tlsVersion = OH_HTTP_TLS_VERSION_DEFAULT;
    char cipherSuite[64] = {};
};

struct HttpTimingState {
    int64_t startUs = 0;
    int64_t headerUs = 0;
    int64_t bodyUs = 0;
    int64_t totalUs = 0;
    HttpTlsInfo tlsInfo {};
};

std::mutex g_httpTimingMutex;
std::unordered_map<unsigned int, HttpTimingState> g_httpTimingMap;
std::atomic<size_t> g_httpTimingTaskCount { 0 };

int64_t GetNowUs()
{
    return static_cast<int64_t>(Timing::TimeUtils::GetNowTimeMicroseconds());
}

double ToMilliseconds(int64_t startUs, int64_t endUs)
{
    if (startUs <= 0 || endUs < startUs) {
        return 0.0;
    }
    return static_cast<double>(endUs - startUs) / MICROSECONDS_PER_MILLISECOND;
}

void StartTaskTiming(unsigned int taskId)
{
    std::lock_guard<std::mutex> lock(g_httpTimingMutex);
    HttpTimingState state;
    state.startUs = GetNowUs();
    auto result = g_httpTimingMap.insert_or_assign(taskId, state);
    if (result.second) {
        g_httpTimingTaskCount.fetch_add(1, std::memory_order_relaxed);
    }
}

void UpdateBodyTiming(unsigned int taskId)
{
    if (g_httpTimingTaskCount.load(std::memory_order_relaxed) == 0) {
        return;
    }
    std::lock_guard<std::mutex> lock(g_httpTimingMutex);
    auto iter = g_httpTimingMap.find(taskId);
    if (iter != g_httpTimingMap.end()) {
        iter->second.bodyUs = GetNowUs();
    }
}

void UpdateTotalTiming(unsigned int taskId)
{
    if (g_httpTimingTaskCount.load(std::memory_order_relaxed) == 0) {
        return;
    }
    std::lock_guard<std::mutex> lock(g_httpTimingMutex);
    auto iter = g_httpTimingMap.find(taskId);
    if (iter != g_httpTimingMap.end()) {
        iter->second.totalUs = GetNowUs();
    }
}

HttpTimingState GetTaskTiming(unsigned int taskId)
{
    if (g_httpTimingTaskCount.load(std::memory_order_relaxed) == 0) {
        return {};
    }
    std::lock_guard<std::mutex> lock(g_httpTimingMutex);
    auto iter = g_httpTimingMap.find(taskId);
    if (iter == g_httpTimingMap.end()) {
        return {};
    }
    return iter->second;
}

bool HasTaskTiming(unsigned int taskId)
{
    if (g_httpTimingTaskCount.load(std::memory_order_relaxed) == 0) {
        return false;
    }

    std::lock_guard<std::mutex> lock(g_httpTimingMutex);
    auto iter = g_httpTimingMap.find(taskId);
    return iter != g_httpTimingMap.end() && iter->second.startUs > 0;
}

void EraseTaskTiming(unsigned int taskId)
{
    if (g_httpTimingTaskCount.load(std::memory_order_relaxed) == 0) {
        return;
    }

    std::lock_guard<std::mutex> lock(g_httpTimingMutex);
    if (g_httpTimingMap.erase(taskId) > 0) {
        g_httpTimingTaskCount.fetch_sub(1, std::memory_order_relaxed);
    }
}

void CopyCString(char *dst, size_t dstSize, const char *src)
{
    if (dst == nullptr || dstSize == 0) {
        return;
    }
    if (src == nullptr) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= dstSize) {
        len = dstSize - 1;
    }
    if (memcpy_s(dst, dstSize, src, len) != EOK) {
        dst[0] = '\0';
        return;
    }
    dst[len] = '\0';
}

HttpTlsInfo GetHttpTlsInfo(CURL *handle)
{
    HttpTlsInfo info;
    // Use the current transfer's scheme, not the original URL: redirects may
    // change it, and a plain HTTP request can itself use an HTTPS proxy.
    char *scheme = nullptr;
    if (handle == nullptr || curl_easy_getinfo(handle, CURLINFO_SCHEME, &scheme) != CURLE_OK ||
        scheme == nullptr || CommonUtils::ToLower(scheme) != "https") {
        return info;
    }

    const struct curl_tlssessioninfo *tlsInfo = nullptr;
    if (curl_easy_getinfo(handle, CURLINFO_TLS_SSL_PTR, &tlsInfo) != CURLE_OK || tlsInfo == nullptr ||
        tlsInfo->internals == nullptr) {
        return info;
    }
    if (tlsInfo->backend != CURLSSLBACKEND_OPENSSL) {
        NETSTACK_LOGD("Unsupported SSL backend for connection info: %{public}d", tlsInfo->backend);
        return info;
    }

    SSL *ssl = static_cast<SSL *>(tlsInfo->internals);
    const char *version = SSL_get_version(ssl);
    if (version != nullptr) {
        info.tlsVersion = static_cast<int32_t>(ConvertTlsVersionFromOpenSSL(version));
    }
    const char *cipher = SSL_get_cipher(ssl);
    if (cipher != nullptr) {
        auto cipherSuite = GetCipherSuiteFromInnerName(cipher);
        auto standardName = GetStandardNameFromCipherSuite(cipherSuite);
        CopyCString(info.cipherSuite, sizeof(info.cipherSuite), standardName.c_str());
    }
    return info;
}

void UpdateHeaderTiming(unsigned int taskId, CURL *handle)
{
    if (!HasTaskTiming(taskId)) {
        return;
    }
    int64_t headerUs = GetNowUs();
    // Capture while curl still owns the connection. Only retain value copies,
    // never SSL pointers, and do not hold the state mutex while querying curl.
    auto tlsInfo = GetHttpTlsInfo(handle);
    std::lock_guard<std::mutex> lock(g_httpTimingMutex);
    auto iter = g_httpTimingMap.find(taskId);
    if (iter != g_httpTimingMap.end()) {
        iter->second.headerUs = headerUs;
        // Replace for every response, including redirects/CONNECT responses.
        // In particular, HTTPS -> HTTP must clear the preceding TLS values.
        iter->second.tlsInfo = tlsInfo;
    }
}

std::string GetHttpVersionName(CURL *handle)
{
    long httpVersion = CURL_HTTP_VERSION_NONE;
    if (handle == nullptr || curl_easy_getinfo(handle, CURLINFO_HTTP_VERSION, &httpVersion) != CURLE_OK) {
        return "Unknown/Non-HTTP";
    }
    switch (httpVersion) {
        case CURL_HTTP_VERSION_1_0:
            return "HTTP/1.0";
        case CURL_HTTP_VERSION_1_1:
            return "HTTP/1.1";
        case CURL_HTTP_VERSION_2_0:
            return "HTTP/2";
        case CURL_HTTP_VERSION_2TLS:
            return "HTTP/2 over TLS";
        case CURL_HTTP_VERSION_3:
            return "HTTP/3";
        default:
            return "Unknown/Non-HTTP";
    }
}

bool DumpHttpConnectionInfo(CURL *handle, OH_Http_ConnectionExtraInfo &info)
{
    info = {};
    info.localPort = -1;
    info.remotePort = -1;
    if (handle == nullptr) {
        return false;
    }

    char *localIp = nullptr;
    if (curl_easy_getinfo(handle, CURLINFO_LOCAL_IP, &localIp) == CURLE_OK) {
        CopyCString(info.localAddress, sizeof(info.localAddress), localIp);
    }
    char *remoteIp = nullptr;
    if (curl_easy_getinfo(handle, CURLINFO_PRIMARY_IP, &remoteIp) == CURLE_OK) {
        CopyCString(info.remoteAddress, sizeof(info.remoteAddress), remoteIp);
    }

    long localPort = 0;
    if (curl_easy_getinfo(handle, CURLINFO_LOCAL_PORT, &localPort) == CURLE_OK && localPort > 0) {
        info.localPort = static_cast<int32_t>(localPort);
    }
    long remotePort = 0;
    if (curl_easy_getinfo(handle, CURLINFO_PRIMARY_PORT, &remotePort) == CURLE_OK && remotePort > 0) {
        info.remotePort = static_cast<int32_t>(remotePort);
    }

    long redirectCount = 0;
    if (curl_easy_getinfo(handle, CURLINFO_REDIRECT_COUNT, &redirectCount) == CURLE_OK) {
        info.redirectCount = static_cast<int32_t>(redirectCount);
    }
    long usedProxy = 0;
    if (curl_easy_getinfo(handle, CURLINFO_USED_PROXY, &usedProxy) == CURLE_OK) {
        info.isProxyConnection = usedProxy > 0 ? 1 : 0;
    }
    long numConnects = -1;
    if (curl_easy_getinfo(handle, CURLINFO_NUM_CONNECTS, &numConnects) == CURLE_OK) {
        info.isReusedConnection = numConnects == 0 ? 1 : 0;
    }
    info.isCacheHit = 0;
    CopyCString(info.networkProtocolName, sizeof(info.networkProtocolName), GetHttpVersionName(handle).c_str());
    return true;
}

void RegisterHttpInterceptorSnapshot(unsigned int taskId, CURL *handle, const OH_Http_Interceptor_Response *response)
{
    OHOS::NetStack::HttpInterceptor::HttpInterceptorSnapshot snapshot;
    snapshot.valid = true;
    snapshot.hasTiming = true;
    const auto &performanceInfo = response->performanceTiming;
    snapshot.timing.dnsTiming = performanceInfo.dnsTiming;
    snapshot.timing.tcpTiming = performanceInfo.tcpTiming;
    snapshot.timing.tlsTiming = performanceInfo.tlsTiming;
    snapshot.timing.firstSendTiming = performanceInfo.firstSendTiming;
    snapshot.timing.firstReceiveTiming = performanceInfo.firstReceiveTiming;
    snapshot.timing.totalFinishTiming = performanceInfo.totalFinishTiming;
    snapshot.timing.redirectTiming = performanceInfo.redirectTiming;

    auto timing = GetTaskTiming(taskId);
    int64_t totalUs = timing.totalUs != 0 ? timing.totalUs : GetNowUs();
    int64_t headerUs = timing.headerUs != 0 ? timing.headerUs : totalUs;
    int64_t bodyUs = timing.bodyUs != 0 ? timing.bodyUs : headerUs;
    snapshot.timing.responseHeaderTiming = ToMilliseconds(timing.startUs, headerUs);
    snapshot.timing.responseBodyTiming = ToMilliseconds(timing.startUs, bodyUs);
    snapshot.timing.totalTiming = ToMilliseconds(timing.startUs, totalUs);
    snapshot.hasConnectionInfo = DumpHttpConnectionInfo(handle, snapshot.connection);
    snapshot.connection.tlsVersion = timing.tlsInfo.tlsVersion;
    CopyCString(snapshot.connection.cipherSuite, sizeof(snapshot.connection.cipherSuite), timing.tlsInfo.cipherSuite);

    OHOS::NetStack::HttpInterceptor::HttpInterceptorSnapshotStore::SetSnapshot(response, snapshot);
    NETSTACK_LOGD("Register interceptor snapshot taskId=%{public}d hasConnectionInfo=%{public}d",
        taskId, static_cast<int32_t>(snapshot.hasConnectionInfo));
}
} // namespace
#endif

[[maybe_unused]] static TlsVersion ConvertTlsVersionFromOpenSSL(const std::string &tlsVersion)
{
    if (tlsVersion == "TLSv1") {
        return TlsVersion::TLSv1_0;
    }
    if (tlsVersion == "TLSv1.1") {
        return TlsVersion::TLSv1_1;
    }
    if (tlsVersion == "TLSv1.2") {
        return TlsVersion::TLSv1_2;
    }
    if (tlsVersion == "TLSv1.3") {
        return TlsVersion::TLSv1_3;
    }
    return TlsVersion::DEFAULT;
}

#ifdef HTTP_MULTIPATH_CERT_ENABLE
static bool LoadCaCertFromString(X509_STORE *store, const std::string &certData)
{
    if (!store || certData.empty() || certData.size() > static_cast<size_t>(INT_MAX)) {
        NETSTACK_LOGE("store or certData is empty, or cert size is over INT_MAX");
        return false;
    }

    auto cbio = BIO_new_mem_buf(certData.data(), static_cast<int>(certData.size()));
    if (!cbio) {
        NETSTACK_LOGE("cbio is nullptr");
        return false;
    }

    auto inf = PEM_X509_INFO_read_bio(cbio, nullptr, nullptr, nullptr);
    if (!inf) {
        NETSTACK_LOGE("read cert failed.");
        BIO_free(cbio);
        return false;
    }

    for (int i = 0; i < static_cast<int>(sk_X509_INFO_num(inf)); ++i) {
        auto itmp = sk_X509_INFO_value(inf, i);
        if (!itmp) {
            continue;
        }
        if ((itmp->x509 && X509_STORE_add_cert(store, itmp->x509) != 1) ||
            (itmp->crl && X509_STORE_add_crl(store, itmp->crl) != 1)) {
            NETSTACK_LOGE("add caCert or crt failed");
            sk_X509_INFO_pop_free(inf, X509_INFO_free);
            BIO_free(cbio);
            return false;
        }
    }

    sk_X509_INFO_pop_free(inf, X509_INFO_free);
    BIO_free(cbio);
    return true;
}
#endif // HTTP_MULTIPATH_CERT_ENABLE

bool CheckFilePath(const std::string &fileName, std::string &realPath)
{
    char tmpPath[PATH_MAX] = {0};
    if (!realpath(static_cast<const char *>(fileName.c_str()), tmpPath)) {
        NETSTACK_LOGE("file name is error");
        return false;
    }

    realPath = tmpPath;
    return true;
}

HttpClientTask::HttpClientTask(const HttpClientRequest &request)
    : HttpClientTask(request, DEFAULT, std::string())
{
}

HttpClientTask::HttpClientTask(const HttpClientRequest &request, TaskType type, const std::string &filePath)
    : isHeaderOnce_(false),
      isHeadersOnce_(false),
      isRequestInStream_(false),
      request_(request),
      type_(type),
      status_(IDLE),
      taskId_(nextTaskId_++),
      curlHeaderList_(nullptr),
      canceled_(false),
      filePath_(filePath),
      file_(nullptr),
      trace_(std::make_unique<RequestTracer::Trace>("HttpClientTask" + std::to_string(taskId_)))
{
    curlHandle_ = curl_easy_init();
    if (!curlHandle_) {
        NETSTACK_LOGE("Failed to create task!");
        return;
    }

    SetCurlOptions();
#if HAS_NETMANAGER_BASE
    networkProfilerUtils_ = std::make_unique<NetworkProfilerUtils>();
#endif
}

HttpClientTask::~HttpClientTask()
{
    NETSTACK_LOGD("Destroy: taskId_=%{public}d", taskId_);
#if ENABLE_HTTP_GLOBAL_INTERCEPT
    EraseTaskTiming(taskId_);
#endif
    if (curlHeaderList_ != nullptr) {
        curl_slist_free_all(curlHeaderList_);
        curlHeaderList_ = nullptr;
    }

    if (curlHandle_) {
        curl_easy_cleanup(curlHandle_);
        curlHandle_ = nullptr;
    }

    if (file_ != nullptr) {
        fclose(file_);
        file_ = nullptr;
    }
}

uint32_t HttpClientTask::GetHttpVersion(HttpProtocol ptcl) const
{
    if (ptcl == HttpProtocol::HTTP1_1) {
        NETSTACK_LOGD("CURL_HTTP_VERSION_1_1");
        return CURL_HTTP_VERSION_1_1;
    } else if (ptcl == HttpProtocol::HTTP2) {
        NETSTACK_LOGD("CURL_HTTP_VERSION_2_0");
        return CURL_HTTP_VERSION_2_0;
    } else if (ptcl == HttpProtocol::HTTP3) {
        NETSTACK_LOGD("CURL_HTTP_VERSION_3");
        return CURL_HTTP_VERSION_3;
    }
    return CURL_HTTP_VERSION_NONE;
}

void HttpClientTask::GetHttpProxyInfo(std::string &host, int32_t &port, std::string &exclusions, bool &tunnel)
{
    if (request_.GetHttpProxyType() == HttpProxyType::USE_SPECIFIED) {
        HttpProxy proxy = request_.GetHttpProxy();
        host = proxy.host;
        port = proxy.port;
        exclusions = proxy.exclusions;
        tunnel = proxy.tunnel;
    } else {
        using namespace NetManagerStandard;
        NetManagerStandard::HttpProxy httpProxy;
        NetConnClient::GetInstance().GetDefaultHttpProxy(httpProxy);
        host = httpProxy.GetHost();
        port = httpProxy.GetPort();
        exclusions = CommonUtils::ToString(httpProxy.GetExclusionList());
    }
}

void HttpClientTask::GetHttpProxyInfo(std::string &host, int32_t &port, std::string &exclusions,
    SecureData &username, SecureData &password)
{
    if (request_.GetHttpProxyType() == HttpProxyType::USE_SPECIFIED) {
        HttpProxy proxy = request_.GetHttpProxy();
        host = proxy.host;
        port = proxy.port;
        exclusions = proxy.exclusions;
        username.assign(proxy.username);
        password.assign(proxy.password);
    } else {
        using namespace NetManagerStandard;
        NetManagerStandard::HttpProxy httpProxy;
        NetConnClient::GetInstance().GetDefaultHttpProxy(httpProxy);
        host = httpProxy.GetHost();
        port = httpProxy.GetPort();
        exclusions = CommonUtils::ToString(httpProxy.GetExclusionList());
        username.assign(httpProxy.GetUsername());
        password.assign(httpProxy.GetPassword());
    }
}

[[maybe_unused]] void TrustUser0AndUserCa(std::vector<std::string> &certs)
{
#ifdef HTTP_MULTIPATH_CERT_ENABLE
    if (NetManagerStandard::NetworkSecurityConfig::GetInstance().TrustUser0Ca()) {
        certs.emplace_back(HttpConstant::USER_CERT_ROOT_PATH);
    }
    if (NetManagerStandard::NetworkSecurityConfig::GetInstance().TrustUserCa()) {
        certs.emplace_back(
            HttpConstant::USER_CERT_BASE_PATH + std::to_string(getuid() / HttpConstant::UID_TRANSFORM_DIVISOR));
    }
#endif
}

#ifdef HTTP_ONLY_VERIFY_ROOT_CA_ENABLE
static std::string X509_to_PEM(X509 *cert)
{
    if (cert == nullptr) {
        NETSTACK_LOGE("X509_to_PEM: cert is null");
        return {};
    }
    BIO *bio = BIO_new(BIO_s_mem());
    if (!bio) {
        return {};
    }
    if (!PEM_write_bio_X509(bio, cert)) {
        BIO_free(bio);
        return {};
    }

    char *data = nullptr;
    auto pemStringLength = BIO_get_mem_data(bio, &data);
    if (!data) {
        BIO_free(bio);
        return {};
    }
    std::string certificateInPEM(data, pemStringLength);
    BIO_free(bio);
    return certificateInPEM;
}

static std::vector<std::string> GetRemotePartyCertificates(X509_STORE_CTX *ctx)
{
    if (!ctx) {
        return {};
    }
    auto ssl = reinterpret_cast<SSL *>(X509_STORE_CTX_get_ex_data(ctx, SSL_get_ex_data_X509_STORE_CTX_idx()));
    if (!ssl) {
        return {};
    }
    auto certificatesStack = SSL_get_peer_cert_chain(ssl);
    if (!certificatesStack) {
        return {};
    }
    auto numCertificates = sk_X509_num(certificatesStack);
    std::vector<std::string> remoteCertificates;
    for (decltype(numCertificates) i = 0; i < numCertificates; ++i) {
        auto cert = sk_X509_value(certificatesStack, i);
        if (cert == nullptr) {
            continue;
        }
        auto certificateInPEM = X509_to_PEM(cert);
        if (!certificateInPEM.empty()) {
            remoteCertificates.emplace_back(certificateInPEM);
        }
    }
    return remoteCertificates;
}

static void GetConnectionInfoFromCurl(HttpClientTask *task, std::string &hostname, std::string &ip)
{
    CURL *curl = task->GetCurlHandle();
    if (curl) {
        char *primaryIp = nullptr;
        if (curl_easy_getinfo(curl, CURLINFO_PRIMARY_IP, &primaryIp) == CURLE_OK && primaryIp) {
            ip = primaryIp;
        }
    }

    if (hostname.empty()) {
        char *effectiveUrl = nullptr;
        if (curl && curl_easy_getinfo(curl, CURLINFO_EFFECTIVE_URL, &effectiveUrl) == CURLE_OK && effectiveUrl) {
            hostname = CommonUtils::GetHostnameFromURL(effectiveUrl);
        }
    }
}

static int CustomValidationCallback(X509_STORE_CTX *x509StoreCtx, void *arg)
{
    auto task = reinterpret_cast<HttpClientTask *>(arg);
    if (!task) {
        NETSTACK_LOGE("CustomValidationCallback: HttpClientTask is null");
        return 0;
    }

    const ValidationCallback &validationCallback = task->GetRequest().GetValidationCallback();
    if (!validationCallback) {
        NETSTACK_LOGE("CustomValidationCallback: validation callback is null");
        return 0;
    }

    std::vector<std::string> pemCerts = GetRemotePartyCertificates(x509StoreCtx);
    if (pemCerts.empty()) {
        NETSTACK_LOGE("CustomValidationCallback: no certificates in chain");
        return 0;
    }

    std::string hostname = CommonUtils::GetHostnameFromURL(task->GetRequest().GetURL());
    std::string ip;
    GetConnectionInfoFromCurl(task, hostname, ip);

    bool validationResult = validationCallback(pemCerts, hostname, ip);
    NETSTACK_LOGI("CustomValidationCallback: validation result = %{public}d", static_cast<int>(validationResult));
    return validationResult ? 1 : 0;
}
#endif

CURLcode HttpClientTask::SslCtxFunction(CURL *curl, void *sslCtx)
{
    if (request_.GetValidationCallback()) {
#ifdef HTTP_ONLY_VERIFY_ROOT_CA_ENABLE
        SSL_CTX *ctx = static_cast<SSL_CTX *>(sslCtx);
        if (!ctx) {
            NETSTACK_LOGE("SslCtxFunction: SSL_CTX is null");
            return CURLE_SSL_CERTPROBLEM;
        }
        SSL_CTX_set_cert_verify_callback(ctx, CustomValidationCallback, this);
        NETSTACK_LOGI("SslCtxFunction: custom validation callback registered via SSL_CTX_set_cert_verify_callback");
#endif
        return CURLE_OK;
    }

    CURLcode result = MultiPathSslCtxFunction(curl, sslCtx);
    if (result != CURLE_OK) {
        return result;
    }
#ifdef HTTP_CERT_REVOCATION_ENABLE
    if (ShouldCheckCertRevocation()) {
        auto ctx = static_cast<SSL_CTX *>(sslCtx);
        if (ctx == nullptr) {
            return CURLE_SSL_CERTPROBLEM;
        }
#ifdef HTTP_MULTIPATH_CERT_ENABLE
        // Verify the selected chain and its pin policy before checking revocation.
        SSL_CTX_set_cert_verify_callback(ctx, CertRevocationMultiCandidateCallback, this);
        return CURLE_OK;
#else
        if (request_.GetPinnedPubkey().empty()) {
            SSL_CTX_set_verify(ctx, SSL_CTX_get_verify_mode(ctx), CertRevocationVerifyCallback);
            return CURLE_OK;
        }
#endif
    }
#endif
    if (!request_.GetPinnedPubkey().empty()) {
        return VerifyRootCaSslCtxFunction(curl, sslCtx);
    }
    return CURLE_OK;
}

CURLcode HttpClientTask::MultiPathSslCtxFunction(CURL *curl, void *sslCtx)
{
#ifdef HTTP_MULTIPATH_CERT_ENABLE
    if (sslCtx == nullptr) {
        NETSTACK_LOGE("sslCtx is null");
        return CURLE_SSL_CERTPROBLEM;
    }
    auto hostname = CommonUtils::GetHostnameFromURL(request_.GetURL());
    std::vector<std::string> certs;
    auto ret = NetManagerStandard::NetworkSecurityConfig::GetInstance().GetTrustAnchorsForHostName(hostname, certs);
    if (ret != 0) {
        NETSTACK_LOGE("GetTrustAnchorsForHostName error. ret [%{public}d]", ret);
    }
    if (!request_.GetCanSkipCertVerifyFlag()) {
        TrustUser0AndUserCa(certs);
        certs.emplace_back(HttpConstant::HTTP_PREPARE_CA_PATH);
        request_.SetCertsPath(std::move(certs), request_.GetCaPath());
    }

    auto certsPath = request_.GetCertsPath();
    for (const auto &path : certsPath.certPathList) {
        if (path.empty() || access(path.c_str(), F_OK) != 0) {
            NETSTACK_LOGD("certificate directory path is not exist");
            continue;
        }
        if (!SSL_CTX_load_verify_locations(static_cast<SSL_CTX *>(sslCtx), nullptr, path.c_str())) {
            NETSTACK_LOGE("loading certificates from directory error.");
            continue;
        }
    }

    if (access(certsPath.certFile.c_str(), F_OK) != 0) {
        NETSTACK_LOGD("certificate directory path is not exist");
    } else if (!SSL_CTX_load_verify_locations(static_cast<SSL_CTX *>(sslCtx), certsPath.certFile.c_str(), nullptr)) {
        NETSTACK_LOGE("loading certificates from context cert error.");
    }

    if (!request_.GetCaData().empty()) {
        auto x509Store = SSL_CTX_get_cert_store(static_cast<SSL_CTX *>(sslCtx));
        if (!x509Store || !LoadCaCertFromString(x509Store, request_.GetCaData())) {
            return CURLE_SSL_CACERT_BADFILE;
        }
    }

    // Retry alternate certificate paths only when verification is enabled.
    if (!request_.GetCanSkipCertVerifyFlag()) {
        SSL_CTX_set_cert_verify_callback(
            static_cast<SSL_CTX *>(sslCtx),
            OHOS::NetStack::CertChain::CustomCertVerifyCallback,
            nullptr);
    }
#endif // HTTP_MULTIPATH_CERT_ENABLE
    return CURLE_OK;
}

#ifdef HTTP_ONLY_VERIFY_ROOT_CA_ENABLE
static int VerifyCertPubkey(X509 *cert, const std::string &pinnedPubkey)
{
    if (pinnedPubkey.empty()) {
        return CURLE_OK;
    }
    if (cert == nullptr) {
        NETSTACK_LOGE("no cert specified.");
        return CURLE_BAD_FUNCTION_ARGUMENT;
    }
    unsigned char *certPubkey = nullptr;
    int pubkeyLen = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(cert), &certPubkey);
    std::string certPubKeyDigest;
    if (pubkeyLen <= 0 || certPubkey == nullptr) {
        NETSTACK_LOGE("i2d_X509_PUBKEY failed");
        return CURLE_BAD_FUNCTION_ARGUMENT;
    }
    if (!CommonUtils::Sha256sum(certPubkey, static_cast<size_t>(pubkeyLen), certPubKeyDigest)) {
        OPENSSL_free(certPubkey);
        return CURLE_BAD_FUNCTION_ARGUMENT;
    }
    OPENSSL_free(certPubkey);
    if (CommonUtils::IsCertPubKeyInPinned(certPubKeyDigest, pinnedPubkey)) {
        return CURLE_OK;
    }
    return CURLE_SSL_PINNEDPUBKEYNOTMATCH;
}

static int VerifyCallback(int preverifyOk, X509_STORE_CTX *ctx)
{
    X509 *cert = X509_STORE_CTX_get_current_cert(ctx);
    int err = X509_STORE_CTX_get_error(ctx);
    int depth = X509_STORE_CTX_get_error_depth(ctx);
    NETSTACK_LOGI("X509_STORE_CTX error code %{public}d, depth %{public}d", err, depth);
    SSL *ssl = static_cast<SSL *>(X509_STORE_CTX_get_ex_data(ctx, SSL_get_ex_data_X509_STORE_CTX_idx()));
    if (ssl == nullptr) {
        NETSTACK_LOGE("ssl is null, fail");
        return 0;
    }
    SSL_CTX *sslCtx = SSL_get_SSL_CTX(ssl);
    if (sslCtx == nullptr) {
        NETSTACK_LOGE("sslCtx is null, fail");
        return 0;
    }
    HttpClientTask *task = static_cast<HttpClientTask *>(SSL_CTX_get_ex_data(sslCtx,
        SSL_CTX_EX_DATA_REQUEST_CONTEXT_INDEX));
    if (task == nullptr) {
        NETSTACK_LOGE("HttpClientTask is null, fail");
        return 0;
    }
    if (!task->IsRootCaVerifiedOk()) {
        int verifyResult = VerifyCertPubkey(cert, task->GetRequest().GetPinnedPubkey());
        if (!task->IsRootCaVerified()) {
            NETSTACK_LOGD("Verifying Root CA.");
            task->SetRootCaVerifiedOk(verifyResult == CURLE_OK);
            task->SetRootCaVerified();
        }
        if (verifyResult != CURLE_OK && depth == 0) {
            return 0;
        }
    }
#ifdef HTTP_CERT_REVOCATION_ENABLE
    const auto &request = task->GetRequest();
    if (preverifyOk == 1 && depth == 0 && request.GetEnableCertRevocationCheck() &&
        !request.GetCanSkipCertVerifyFlag() && !request.GetValidationCallback()) {
        return HttpCertRevocation::ApplyRevocationResult(preverifyOk, ctx);
    }
#endif
    return preverifyOk;
}

bool HttpClientTask::IsRootCaVerified() const
{
    return isRootCaVerified_;
}

void HttpClientTask::SetRootCaVerified()
{
    isRootCaVerified_ = true;
}

bool HttpClientTask::IsRootCaVerifiedOk() const
{
    return isRootCaVerifiedOk_;
}

void HttpClientTask::SetRootCaVerifiedOk(bool ok)
{
    isRootCaVerifiedOk_ = ok;
}
#endif

bool HttpClientTask::ShouldCheckCertRevocation() const
{
    return request_.GetEnableCertRevocationCheck() && !request_.GetCanSkipCertVerifyFlag() &&
        !request_.GetValidationCallback();
}

#ifdef HTTP_CERT_REVOCATION_ENABLE
int HttpClientTask::CertRevocationVerifyCallback(int preverifyOk, X509_STORE_CTX *ctx)
{
    if (ctx == nullptr) {
        NETSTACK_LOGE("CertRevocationVerifyCallback: ctx is nullptr, reject handshake");
        return 0;
    }
    if (preverifyOk != 1 || X509_STORE_CTX_get_error_depth(ctx) != 0) {
        return preverifyOk;
    }
    return HttpCertRevocation::ApplyRevocationResult(preverifyOk, ctx);
}

#ifdef HTTP_MULTIPATH_CERT_ENABLE
int HttpClientTask::CertRevocationMultiCandidateCallback(X509_STORE_CTX *ctx, void *context)
{
    auto task = static_cast<HttpClientTask *>(context);
    if (ctx == nullptr || task == nullptr) {
        return 0;
    }
    OHOS::NetStack::CertChain::CertVerifyPolicy policy = {
        [](STACK_OF(X509) *chain, void *data) {
#ifdef HTTP_ONLY_VERIFY_ROOT_CA_ENABLE
            const auto &pins = static_cast<HttpClientTask *>(data)->GetRequest().GetPinnedPubkey();
            if (!pins.empty()) {
                if (chain == nullptr) {
                    return false;
                }
                auto count = sk_X509_num(chain);
                return count > 0 && (VerifyCertPubkey(sk_X509_value(chain, count - 1), pins) == CURLE_OK ||
                    VerifyCertPubkey(sk_X509_value(chain, 0), pins) == CURLE_OK);
            }
#endif
            return true;
        }, task};
    int result = OHOS::NetStack::CertChain::CustomCertVerifyCallback(ctx, &policy);
    if (result != 1 || !task->ShouldCheckCertRevocation()) {
        return result;
    }
    return HttpCertRevocation::ApplyRevocationResult(result, ctx);
}
#endif
#endif

CURLcode HttpClientTask::VerifyRootCaSslCtxFunction(CURL *curl, void *sslCtx)
{
#ifdef HTTP_ONLY_VERIFY_ROOT_CA_ENABLE
    SSL_CTX *ctx = static_cast<SSL_CTX *>(sslCtx);
    if (ctx == nullptr) {
        NETSTACK_LOGE("VerifyRootCaSslCtxFunction: sslCtx is null");
        return CURLE_SSL_CERTPROBLEM;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, VerifyCallback);
    SSL_CTX_set_ex_data(ctx, SSL_CTX_EX_DATA_REQUEST_CONTEXT_INDEX, this);
#endif
    return CURLE_OK;
}

long HttpClientTask::GetSslVerifyHostValue(const HttpClientRequest &request)
{
    return request.GetSslServerHostnameVerification() ? 2L : 0L;
}

bool HttpClientTask::SetSSLCertOption(CURL *handle)
{
#ifndef WINDOWS_PLATFORM
#ifdef HTTP_MULTIPATH_CERT_ENABLE
    SetSslCtxFunctionOption(handle);
    NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_CAINFO, nullptr);
    if (request_.GetCanSkipCertVerifyFlag()) {
        NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_SSL_VERIFYPEER, 0L);
        NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_SSL_VERIFYHOST, 0L);
    } else if (request_.GetValidationCallback()) {
#ifdef HTTP_ONLY_VERIFY_ROOT_CA_ENABLE
        NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_SSL_VERIFYPEER, 0L);
        NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_SSL_VERIFYHOST, 0L);
        NETSTACK_LOGI("SSL default verification disabled, custom validation callback will be used");
#endif
    } else {
        NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_SSL_VERIFYPEER, 1L);
        NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_SSL_VERIFYHOST, GetSslVerifyHostValue(request_));
    }
#else
    NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_CAINFO, nullptr);
    NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_SSL_VERIFYPEER, 0L);
    NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_SSL_VERIFYHOST, 0L);
#endif // HTTP_MULTIPATH_CERT_ENABLE
#else
    NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_SSL_VERIFYPEER, 0L);
    NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_SSL_VERIFYHOST, 0L);
#endif // WINDOWS_PLATFORM
    SetServerSSLCertOption(handle);

    HttpClientCert clientCert = request_.GetClientCert();
    if (clientCert.certPath.empty()) {
        NETSTACK_LOGD("SetSSLCertOption param is empty.");
        return false;
    }
    NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_SSLCERT, clientCert.certPath.c_str());
    if (!clientCert.keyPath.empty()) {
        NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_SSLKEY, clientCert.keyPath.c_str());
    }
    if (!clientCert.certType.empty()) {
        NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_SSLCERTTYPE, clientCert.certType.c_str());
    }
    if (clientCert.keyPassword.length() > 0) {
        NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_KEYPASSWD, clientCert.keyPassword.c_str());
    }
    return true;
}

bool HttpClientTask::SetRequestOption(CURL *handle)
{
    NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_TIMEOUT_MS, request_.GetTimeout());
    NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_CONNECTTIMEOUT_MS, request_.GetConnectTimeout());
    const std::string range = GetRangeString();
    if (!range.empty()) {
        if (request_.GetMethod() == HttpConstant::HTTP_METHOD_PUT) {
            error_.SetErrorCode(HttpErrorCode::HTTP_CURLE_RANGE_ERROR);
            NETSTACK_LOGE("For HTTP PUT uploads this option should not be used");
            return false;
        }
        NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_RANGE, range.c_str());
    } else {
        // Some servers don't like requests that are made without a user-agent field, so we provide one
        NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_USERAGENT, HttpConstant::HTTP_DEFAULT_USER_AGENT);
    }
    if (!request_.GetDNSOverHttps().empty()) {
        NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_DOH_URL, request_.GetDNSOverHttps().c_str());
    }

    SetCertPinnerOption(handle);
    SetDnsOption(handle);
    SetSSLCertOption(handle);
    SetMultiPartOption(handle);
    SetDnsCacheOption(handle);
    SetIpResolve(handle);
    return true;
}

bool HttpClientTask::SetAuthOptions(CURL *handle)
{
    long authType = CURLAUTH_ANY;
    auto authentication = request_.GetServerAuthentication();
    switch (authentication.authenticationType) {
        case HttpAuthenticationType::BASIC:
            authType = CURLAUTH_BASIC;
            break;
        case HttpAuthenticationType::NTLM:
            authType = CURLAUTH_NTLM;
            break;
        case HttpAuthenticationType::DIGEST:
            authType = CURLAUTH_DIGEST;
            break;
        case HttpAuthenticationType::AUTO:
        default:
            break;
    }
    auto username = authentication.credential.username;
    auto password = authentication.credential.password;
    if (!username.empty()) {
        NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_HTTPAUTH, authType);
        NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_USERNAME, username.c_str());
    }
    if (!password.empty()) {
        NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_PASSWORD, password.c_str());
    }

    return true;
}

bool HttpClientTask::SetProxyOption(CURL *handle)
{
    const auto &socks5Proxy = request_.GetSocks5Proxy();
    if (!socks5Proxy.host.empty() && socks5Proxy.port > 0) {
        return SetSocks5ProxyOption(handle);
    }
    return SetHttpProxyOption(handle);
}

bool HttpClientTask::SetHttpProxyOption(CURL *handle)
{
    std::string host;
    std::string exclusions;
    int32_t port = 0;
    SecureData username;
    SecureData password;
    std::string url = request_.GetURL();
    GetHttpProxyInfo(host, port, exclusions, username, password);
    if (!host.empty() && !CommonUtils::IsHostNameExcluded(url, exclusions, ",")) {
        NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_PROXY, host.c_str());
        NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_PROXYPORT, port);
        auto curlTunnelValue = (url.find("https://") != std::string::npos) ? 1L : 0L;
        NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_HTTPPROXYTUNNEL, curlTunnelValue);
        auto proxyType = (host.find("https://") != std::string::npos) ? CURLPROXY_HTTPS : CURLPROXY_HTTP;
        NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_PROXYTYPE, proxyType);
        if (!username.empty() && !password.empty()) {
            NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_PROXYUSERNAME, username.c_str());
            NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_PROXYPASSWORD, password.c_str());
        }
    }
    return true;
}

bool HttpClientTask::SetSocks5ProxyOption(CURL *handle)
{
    std::string url = request_.GetURL();
    const auto &socks5Proxy = request_.GetSocks5Proxy();
    if (!socks5Proxy.host.empty() && socks5Proxy.port > 0 &&
        !CommonUtils::IsHostNameExcluded(url, socks5Proxy.exclusionList, ",")) {
        NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_PROXY, socks5Proxy.host.c_str());
        NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_PROXYPORT, socks5Proxy.port);
        auto proxyType = CURLPROXY_SOCKS5;
        switch (socks5Proxy.dnsStrategy) {
            case Socks5DnsStrategy::PROXY_MODE:
                proxyType = CURLPROXY_SOCKS5_HOSTNAME;
                break;
            case Socks5DnsStrategy::SYSTEM_MODE:
                proxyType = CURLPROXY_SOCKS5;
                break;
            case Socks5DnsStrategy::UNSPECIFIED:
                proxyType = socks5Proxy.host.find("socks5h://") != std::string::npos ?
                    CURLPROXY_SOCKS5_HOSTNAME : CURLPROXY_SOCKS5;
                break;
        }
        NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_PROXYTYPE, proxyType);

        if (!socks5Proxy.username.empty() && !socks5Proxy.password.empty()) {
            NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_PROXYUSERNAME, socks5Proxy.username.c_str());
            NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_PROXYPASSWORD, socks5Proxy.password.c_str());
        }
    }
    return true;
}

bool HttpClientTask::SetExtraInfoOption(CURL *curl)
{
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_PREREQDATA, this);
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_PREREQFUNCTION,
                                  +[](void *clientp, char *primaryIp, char *localIp, int primaryPort,
                                      int localPort) {
        if (!clientp) {
            NETSTACK_LOGE("prereq_functon clientp pointer is null");
            return CURL_PREREQFUNC_OK;
        }
        HttpClientTask *task = static_cast<HttpClientTask *>(clientp);
        task->GetTrace().Tracepoint(TraceEvents::SENDING);
        task->response_.SetExtraInfoItem(HttpConstant::PARAM_KEY_REMOTE_ADDRESS, primaryIp ? primaryIp : "");
        task->response_.SetExtraInfoItem(HttpConstant::PARAM_KEY_LOCAL_ADDRESS, localIp ? localIp : "");
        task->response_.SetExtraInfoItem(HttpConstant::PARAM_KEY_REMOTE_PORT, std::to_string(primaryPort));
        task->response_.SetExtraInfoItem(HttpConstant::PARAM_KEY_LOCAL_PORT, std::to_string(localPort));
        auto tlsPair = task->GetTlsVersionAndCipherSuite();
        task->response_.SetExtraInfoItem(HttpConstant::PARAM_KEY_TLS_VERSION,
            ConvertTlsVersionToString(tlsPair.first));
        task->response_.SetExtraInfoItem(HttpConstant::PARAM_KEY_CIPHER_SUITE,
            GetStandardNameFromCipherSuite(tlsPair.second));
        return CURL_PREREQFUNC_OK;
    });
    return true;
}

bool HttpClientTask::SetOtherCurlOption(CURL *handle)
{
    if (!SetProxyOption(handle)) {
        return false;
    }

    SetTlsOption(handle);

    const std::string range = GetRangeString();
    if (!range.empty()) {
        if (request_.GetMethod() == HttpConstant::HTTP_METHOD_PUT) {
            error_.SetErrorCode(HttpErrorCode::HTTP_CURLE_RANGE_ERROR);
            NETSTACK_LOGE("For HTTP PUT uploads this option should not be used");
            return false;
        }
        NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_RANGE, range.c_str());
    } else {
        // Some servers don't like requests that are made without a user-agent field, so we provide one
        NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_USERAGENT, HttpConstant::HTTP_DEFAULT_USER_AGENT);
    }

    SetSSLCertOption(handle);
    SetDnsCacheOption(handle);
    SetIpResolve(handle);
    SetExtraInfoOption(handle);

#ifdef HTTP_CURL_PRINT_VERBOSE
    NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_VERBOSE, 1L);
#endif

#ifndef WINDOWS_PLATFORM
    NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_ACCEPT_ENCODING, "");
#endif
    if (!SetSslTypeAndClientEncCert(curlHandle_)) {
        return false;
    }
    return true;
}

bool HttpClientTask::SetIpResolve(CURL *handle)
{
    std::string addressFamily = request_.GetAddressFamily();
    if (addressFamily.empty()) {
#if HAS_NETMANAGER_BASE
        bool ipv6Enable = NetSysIsIpv6Enable(0);
        bool ipv4Enable = NetSysIsIpv4Enable(0);
        if (!ipv6Enable) {
            NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_IPRESOLVE, CURL_IPRESOLVE_V4);
        } else if (!ipv4Enable) {
            NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_IPRESOLVE, CURL_IPRESOLVE_V6);
        }
#endif
        return true;
    }
    if (addressFamily.compare(HTTP_AF_ONLYV4) == 0) {
        NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_IPRESOLVE, CURL_IPRESOLVE_V4);
    }
    if (addressFamily.compare(HTTP_AF_ONLYV6) == 0) {
        NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_IPRESOLVE, CURL_IPRESOLVE_V6);
    }
    return true;
}

bool HttpClientTask::IsBuiltWithOpenSSL()
{
    const auto data = curl_version_info(CURLVERSION_NOW);
    if (data == nullptr || data->ssl_version == nullptr) {
        return false;
    }

    const auto sslVersion = CommonUtils::ToLower(data->ssl_version);
    return sslVersion.find("openssl") != std::string::npos;
}

unsigned long GetTlsVersion(TlsVersion tlsVersionMin, TlsVersion tlsVersionMax)
{
    unsigned long tlsVersion = CURL_SSLVERSION_DEFAULT;
    if (tlsVersionMin == TlsVersion::DEFAULT || tlsVersionMax == TlsVersion::DEFAULT) {
        return tlsVersion;
    }
    if (tlsVersionMin > tlsVersionMax) {
        return tlsVersion;
    }
    if (tlsVersionMin == TlsVersion::TLSv1_0) {
        tlsVersion |= static_cast<unsigned long>(CURL_SSLVERSION_TLSv1_0);
    } else if (tlsVersionMin == TlsVersion::TLSv1_1) {
        tlsVersion |= static_cast<unsigned long>(CURL_SSLVERSION_TLSv1_1);
    } else if (tlsVersionMin == TlsVersion::TLSv1_2) {
        tlsVersion |= static_cast<unsigned long>(CURL_SSLVERSION_TLSv1_2);
    } else if (tlsVersionMin == TlsVersion::TLSv1_3) {
        tlsVersion |= static_cast<unsigned long>(CURL_SSLVERSION_TLSv1_3);
    }

    if (tlsVersionMax == TlsVersion::TLSv1_0) {
        tlsVersion |= static_cast<unsigned long>(CURL_SSLVERSION_MAX_TLSv1_0);
    } else if (tlsVersionMax == TlsVersion::TLSv1_1) {
        tlsVersion |= static_cast<unsigned long>(CURL_SSLVERSION_MAX_TLSv1_1);
    } else if (tlsVersionMax == TlsVersion::TLSv1_2) {
        tlsVersion |= static_cast<unsigned long>(CURL_SSLVERSION_MAX_TLSv1_2);
    } else if (tlsVersionMax == TlsVersion::TLSv1_3) {
        tlsVersion |= static_cast<unsigned long>(CURL_SSLVERSION_MAX_TLSv1_3);
    }

    return tlsVersion;
}

bool HttpClientTask::SetTlsOption(CURL *handle)
{
    const auto &tlsOption = request_.GetTLSOptions();
    unsigned long tlsVersion = GetTlsVersion(tlsOption.tlsVersionMin, tlsOption.tlsVersionMax);
    NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_SSLVERSION, static_cast<long>(tlsVersion));
    const auto &cipherSuite = tlsOption.cipherSuite;
    const auto &cipherSuiteString = ConvertCipherSuiteToCipherString(cipherSuite);
    const auto &normalString = cipherSuiteString.ciperSuiteString;
    const auto &tlsV13String = cipherSuiteString.tlsV13CiperSuiteString;
    if (tlsVersion == CURL_SSLVERSION_DEFAULT) {
        NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);
        NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_SSL_CIPHER_LIST, TLS12_SECURITY_CIPHER_SUITE);
    } else if (normalString.empty() && tlsV13String.empty()) {
        NETSTACK_LOGD("no cipherSuite config");
    } else if (!normalString.empty()) {
        NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_SSL_CIPHER_LIST, normalString.c_str());
        if (!tlsV13String.empty() && IsBuiltWithOpenSSL()) {
            NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_TLS13_CIPHERS, tlsV13String.c_str());
        }
    } else if (!tlsV13String.empty() && IsBuiltWithOpenSSL()) {
        NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_TLS13_CIPHERS, tlsV13String.c_str());
    } else {
        NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);
        NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_SSL_CIPHER_LIST, TLS12_SECURITY_CIPHER_SUITE);
    }
    return true;
}

std::string HttpClientTask::GetRangeString() const
{
    bool isSetFrom = request_.GetResumeFrom() >= MIN_RESUM_NUMBER;
    bool isSetTo = request_.GetResumeTo() >= MIN_RESUM_NUMBER;
    if (!isSetTo && !isSetFrom) {
        return "";
    } else if (!isSetTo && isSetFrom) {
        return std::to_string(request_.GetResumeFrom()) + '-';
    } else if (isSetTo && !isSetFrom) {
        return '-' + std::to_string(request_.GetResumeTo());
    } else if (request_.GetResumeTo() <= request_.GetResumeFrom()) {
        return "";
    } else {
        return std::to_string(request_.GetResumeFrom()) + '-' + std::to_string(request_.GetResumeTo());
    }
}

bool HttpClientTask::MethodForGet(const std::string &method)
{
    return (method == HttpConstant::HTTP_METHOD_HEAD || method == HttpConstant::HTTP_METHOD_OPTIONS ||
            method == HttpConstant::HTTP_METHOD_TRACE || method == HttpConstant::HTTP_METHOD_GET ||
            method == HttpConstant::HTTP_METHOD_CONNECT);
}

bool HttpClientTask::MethodForPost(const std::string &method)
{
    return (method == HttpConstant::HTTP_METHOD_POST || method == HttpConstant::HTTP_METHOD_PUT ||
            method == HttpConstant::HTTP_METHOD_DELETE || method == HttpConstant::HTTP_METHOD_PATCH ||
            method.empty());
}

bool HttpClientTask::SetFormDataOption(const HttpMultiFormData &multiFormData, curl_mimepart *part, CURL *curl)
{
    CURLcode result = curl_mime_name(part, multiFormData.name.c_str());
    if (result != CURLE_OK) {
        NETSTACK_LOGE("Failed to set name error: %{public}s", curl_easy_strerror(result));
        error_.SetCURLResult(result);
        return false;
    }
    if (!multiFormData.contentType.empty()) {
        result = curl_mime_type(part, multiFormData.contentType.c_str());
        if (result != CURLE_OK) {
            NETSTACK_LOGE("Failed to set contentType error: %{public}s", curl_easy_strerror(result));
            error_.SetCURLResult(result);
            return false;
        }
    }
    if (!multiFormData.remoteFileName.empty()) {
        result = curl_mime_filename(part, multiFormData.remoteFileName.c_str());
        if (result != CURLE_OK) {
            NETSTACK_LOGE("Failed to set remoteFileName error: %{public}s", curl_easy_strerror(result));
            error_.SetCURLResult(result);
            return false;
        }
    }
    if (!multiFormData.data.empty()) {
        result = curl_mime_data(part, multiFormData.data.c_str(), multiFormData.data.length());
        if (result != CURLE_OK) {
            NETSTACK_LOGE("Failed to set data error: %{public}s", curl_easy_strerror(result));
            error_.SetCURLResult(result);
            return false;
        }
    } else {
        if (!multiFormData.remoteFileName.empty()) {
            std::string fileData;
            bool isReadFile = CommonUtils::GetFileDataFromFilePath(multiFormData.filePath.c_str(), fileData);
            if (isReadFile) {
                result = curl_mime_data(part, fileData.c_str(), fileData.size());
            } else {
                result = curl_mime_filedata(part, multiFormData.filePath.c_str());
            }
        } else {
            result = curl_mime_filedata(part, multiFormData.filePath.c_str());
        }
        if (result != CURLE_OK) {
            error_.SetCURLResult(result);
            return false;
        }
    }

    return true;
}

bool HttpClientTask::SetMultiPartOption(CURL *handle)
{
    auto header = request_.GetHeaders();
    auto type = CommonUtils::ToLower(header[HttpConstant::HTTP_CONTENT_TYPE]);
    if (type != HttpConstant::HTTP_CONTENT_TYPE_MULTIPART) {
        return true;
    }
    auto multiPartDataList = request_.GetMultiFormDataList();
    if (multiPartDataList.empty()) {
        return true;
    }
    auto *curMultiPart = curl_mime_init(handle);
    if (curMultiPart == nullptr) {
        return false;
    }
    curl_mimepart *part = nullptr;
    bool hasData = false;
    for (auto &multiFormData : multiPartDataList) {
        if (multiFormData.name.empty()) {
            continue;
        }
        if (multiFormData.data.empty() && multiFormData.filePath.empty()) {
            NETSTACK_LOGE("Failed to set multiFormData error no data and filepath at the same time");
            continue;
        }
        part = curl_mime_addpart(curMultiPart);
        if (SetFormDataOption(multiFormData, part, handle)) {
            hasData = true;
        }
    }
    if (hasData) {
        NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_MIMEPOST, curMultiPart);
    }
    if (curMultiPart != nullptr) {
        curl_mime_free(curMultiPart);
        curMultiPart = nullptr;
    }

    return true;
}

bool HttpClientTask::SetServerSSLCertOption(CURL *curl)
{
    auto hostname = CommonUtils::GetHostnameFromURL(request_.GetURL());
    if (!SetPinnedPubkeyOption(curl, hostname)) {
        return false;
    }
    int partialChain = request_.GetPartialChain();
    if (partialChain >= 0) {
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSLPARTIALCHAIN, partialChain);
    }
    return true;
}

bool HttpClientTask::SetPinnedPubkeyOption(CURL *curl, const std::string &hostname)
{
    if (!NetManagerStandard::NetworkSecurityConfig::GetInstance().IsPinOpenMode(hostname) ||
        NetManagerStandard::NetworkSecurityConfig::GetInstance().IsPinOpenModeVerifyRootCa(hostname)) {
        std::string pins;
        auto ret = NetManagerStandard::NetworkSecurityConfig::GetInstance().GetPinSetForHostName(hostname, pins);
        if (ret != 0 || pins.empty()) {
            NETSTACK_LOGD("Get no pin set by host name invalid");
        } else if (NetManagerStandard::NetworkSecurityConfig::GetInstance().IsPinOpenModeVerifyRootCa(hostname)) {
            request_.SetPinnedPubkey(pins);
        } else {
            NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_PINNEDPUBLICKEY, pins.c_str());
        }
    }

    return true;
}

bool HttpClientTask::SetSslCtxFunctionOption(CURL *curl)
{
#if defined(HTTP_MULTIPATH_CERT_ENABLE) || defined(HTTP_ONLY_VERIFY_ROOT_CA_ENABLE)
    curl_ssl_ctx_callback sslCtxFunc = [](CURL *curl, void *sslCtx, void *parm) -> CURLcode {
        HttpClientTask *task = static_cast<HttpClientTask *>(parm);
        if (!task) {
            return CURLE_SSL_CERTPROBLEM;
        }
        task->GetTrace().Tracepoint(TraceEvents::TLS);
        return task->SslCtxFunction(curl, sslCtx);
    };
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSL_CTX_FUNCTION, sslCtxFunc);
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSL_CTX_DATA, this);
#endif
    return true;
}

bool HttpClientTask::SetUploadOptions(CURL *handle)
{
    if (filePath_.empty()) {
        NETSTACK_LOGE("HttpClientTask::SetUploadOptions() filePath_ is empty");
        error_.SetErrorCode(HttpErrorCode::HTTP_UPLOAD_FAILED);
        return false;
    }

    std::string realPath;
    if (!CheckFilePath(filePath_, realPath)) {
        NETSTACK_LOGE("filePath_ does not exist! ");
        error_.SetErrorCode(HttpErrorCode::HTTP_UPLOAD_FAILED);
        return false;
    }

    file_ = fopen(realPath.c_str(), "rb");
    if (file_ == nullptr) {
        NETSTACK_LOGE("HttpClientTask::SetUploadOptions() Failed to open file");
        error_.SetErrorCode(HttpErrorCode::HTTP_UPLOAD_FAILED);
        return false;
    }

    fseek(file_, 0, SEEK_END);
    long size = ftell(file_);
    rewind(file_);

    // Set the file data and file size to upload
    NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_READDATA, file_);
    NETSTACK_LOGD("CURLOPT_INFILESIZE=%{public}ld", size);
    NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_INFILESIZE, size);
    NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_UPLOAD, 1L);

    return true;
}

bool HttpClientTask::SetTraceOptions(CURL *curl)
{
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_RESOLVER_START_DATA, this);
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_RESOLVER_START_FUNCTION,
                                  +[](void *, void *, void *clientp) {
        if (!clientp) {
            NETSTACK_LOGE("resolver_start_function clientp pointer is null");
            return 0;
        }
        HttpClientTask *task = static_cast<HttpClientTask *>(clientp);
        task->GetTrace().Tracepoint(TraceEvents::DNS);
        return 0;
    });

    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SOCKOPTDATA, this);
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SOCKOPTFUNCTION,
                                  +[](void *clientp, curl_socket_t, curlsocktype) {
        if (!clientp) {
            NETSTACK_LOGE("sockopt_functon clientp pointer is null");
            return 0;
        }
        HttpClientTask *task = static_cast<HttpClientTask *>(clientp);
        task->GetTrace().Tracepoint(TraceEvents::TCP);
        return CURL_SOCKOPT_OK;
    });

    //this option may be overriden if HTTP_MULTIPATH_CERT_ENABLE enabled
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSL_CTX_DATA, this);
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSL_CTX_FUNCTION,
                                  +[](CURL *, void *, void *clientp) {
        if (!clientp) {
            NETSTACK_LOGE("ssl_ctx func clientp pointer is null");
            return 0;
        }
        HttpClientTask *task = static_cast<HttpClientTask *>(clientp);
        task->GetTrace().Tracepoint(TraceEvents::TLS);
        return CURL_SOCKOPT_OK;
    });

    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_PREREQDATA, this);
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_PREREQFUNCTION,
                                  +[](void *clientp, char *, char *, int, int) {
        if (!clientp) {
            NETSTACK_LOGE("prereq_functon clientp pointer is null");
            return CURL_PREREQFUNC_OK;
        }
        HttpClientTask *task = static_cast<HttpClientTask *>(clientp);
        task->GetTrace().Tracepoint(TraceEvents::SENDING);
        return CURL_PREREQFUNC_OK;
    });
    return true;
}

bool HttpClientTask::SetLowSpeedOption(CURL *handle)
{
    // LCOV_EXCL_START
    uint32_t limit = request_.GetLowSpeedLimit();
    uint32_t time = request_.GetLowSpeedTime();
    if (limit > 0 && time > 0) {
        uint64_t seconds = (static_cast<uint64_t>(time) + MILLISECONDS_PER_SECOND - 1) / MILLISECONDS_PER_SECOND;
        // curl may multiply seconds by 1000 using 32-bit arithmetic.
        seconds = std::min(seconds, MAX_LOW_SPEED_TIME_SECONDS);
        NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_LOW_SPEED_LIMIT, static_cast<long>(limit));
        NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_LOW_SPEED_TIME, static_cast<long>(seconds));
    } else if (limit > 0 || time > 0) {
        NETSTACK_LOGI("lowSpeedLimit and lowSpeedTime must both be greater than 0, low speed detection not enabled");
    }
    return true;
    // LCOV_EXCL_STOP
}

bool HttpClientTask::SetCertRevocationOptions(CURL *curl)
{
#ifdef HTTP_CERT_REVOCATION_ENABLE
    if (request_.GetEnableCertRevocationCheck()) {
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_FRESH_CONNECT, 1L);
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSL_SESSIONID_CACHE, 0L);
    }
#endif
    return true;
}

bool HttpClientTask::DoSetCurlOptions()
{
    NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_FOLLOWLOCATION, 1L);
    if (request_.GetMaxRedirects() != DEFAULT_MAX_REDIRECTS) {
        NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_MAXREDIRS, static_cast<long>(request_.GetMaxRedirects()));
    }
    if (request_.GetFollowRedirectPostToGet()) {
        NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_POSTREDIR, static_cast<long>(CURL_REDIR_GET_ALL));
    }
    if (!request_.GetSniHostName().empty()) {
        NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_SNI_HOSTNAME, request_.GetSniHostName().c_str());
    }
    if (!request_.GetReuseConnections()) {
        NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_FORBID_REUSE, 1L);
        NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_FRESH_CONNECT, 1L);
    }
    if (request_.GetInactivityMs() > 0) {
        NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_MAXAGE_CONN,
            static_cast<long>(request_.GetInactivityMs() / 1000));
    }

#ifdef HAS_NETMANAGER_BASE
    if (request_.GetPathPreference() != PathPreference::autoPath) {
        SetInterface(curlHandle_);
    }
#endif

    /* first #undef CURL_DISABLE_COOKIES in curl config */
    NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_COOKIEFILE, "");

    NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_NOSIGNAL, 1L);

    NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_HTTP_VERSION, GetHttpVersion(request_.GetHttpProtocol()));
    return true;
}

bool HttpClientTask::SetCurlOptions()
{
    if (!SetHttpHeaders()) {
        return false;
    }
    if (!SetCurlMethod()) {
        return false;
    }

    CacheProxy proxy(request_);
    if (request_.GetUsingCache() && proxy.ReadResponseFromCache()) {
        return false;
    }
    if (!SetCallbackFunctions()) {
        return false;
    }
    if (!DoSetCurlOptions()) {
        return false;
    }

    if (!SetRequestOption(curlHandle_)) {
        return false;
    }
    if (!SetOtherCurlOption(curlHandle_)) {
        return false;
    }
    if (!SetLowSpeedOption(curlHandle_)) {
        return false;
    }
    if (!SetAuthOptions(curlHandle_)) {
        return false;
    }
    if (!SetCertRevocationOptions(curlHandle_)) {
        return false;
    }
    return true;
}

bool HttpClientTask::SetCurlMethod()
{
    auto method = request_.GetMethod();
    if (!MethodForGet(method) && !MethodForPost(method)) {
        NETSTACK_LOGE("method %{public}s not supported", method.c_str());
        return false;
    }

    bool isFollowRedirectPostToGet =
        request_.GetFollowRedirectPostToGet() && method == HttpConstant::HTTP_METHOD_POST;
    if (method == HttpConstant::HTTP_METHOD_HEAD) {
        NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_NOBODY, 1L);
    }
    auto extraData = request_.GetExtraData();
    if (extraData.dataType != HttpDataType::NO_DATA_TYPE && !extraData.data.empty()) {
        if (request_.MethodForGet(method)) {
            HandleMethodForGet();
        } else if (request_.MethodForPost(method)) {
            GetRequestBody();
        }
    }
    BuildUrlWithQueryParams();
    SetTraceOptions(curlHandle_);

    NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_URL, request_.GetURL().c_str());

    if (type_ == TaskType::UPLOAD) {
        if (!SetUploadOptions(curlHandle_)) {
            return false;
        }
    } else {
        // CURLOPT_CUSTOMREQUEST pins the method and suppresses libcurl's redirect-based
        // POST->GET conversion, so skip it for POST when followRedirectPostToGet is enabled.
        if (!method.empty() && !isFollowRedirectPostToGet) {
            NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_CUSTOMREQUEST, request_.GetMethod().c_str());
        }

        bool needPost = (method.empty() || MethodForPost(method)) && !request_.GetBody().empty();
        if (isFollowRedirectPostToGet) {
            // Ensure the initial request is a POST (even with an empty body) so that
            // CURLOPT_POSTREDIR can convert it to GET on 301/302/303.
            needPost = true;
        }
        if (needPost) {
            NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_POST, 1L);
            NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_POSTFIELDS, request_.GetBody().c_str());
            NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_POSTFIELDSIZE, request_.GetBody().size());
        }
    }
    return true;
}

bool HttpClientTask::SetCallbackFunctions()
{
    NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_XFERINFOFUNCTION, ProgressCallback);
    NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_XFERINFODATA, this);
    NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_NOPROGRESS, 0L);

    NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_WRITEFUNCTION, DataReceiveCallback);
    NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_WRITEDATA, this);

    NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_HEADERFUNCTION, HeaderReceiveCallback);
    NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_HEADERDATA, this);

    return true;
}

bool HttpClientTask::SetHttpHeaders()
{
    if (curlHeaderList_ != nullptr) {
        curl_slist_free_all(curlHeaderList_);
        curlHeaderList_ = nullptr;
    }
    for (const auto &header : request_.GetHeaders()) {
        std::string headerStr;
        if (!header.second.empty()) {
            headerStr = header.first + HttpConstant::HTTP_HEADER_SEPARATOR + header.second;
        } else {
            headerStr = header.first + HttpConstant::HTTP_HEADER_BLANK_SEPARATOR;
        }
        curlHeaderList_ = curl_slist_append(curlHeaderList_, headerStr.c_str());
    }
    NETSTACK_CURL_EASY_SET_OPTION(curlHandle_, CURLOPT_HTTPHEADER, curlHeaderList_);
    return true;
}

bool HttpClientTask::Start()
{
    if (GetStatus() != TaskStatus::IDLE) {
        NETSTACK_LOGD("task is running, taskId_=%{public}d", taskId_);
        return false;
    }

#if ENABLE_HTTP_GLOBAL_INTERCEPT
    if (OHOS::NetStack::HttpInterceptor::HttpInterceptorMgr::GetInstance().HasEnabledResponseInterceptor()) {
        StartTaskTiming(taskId_);
    }
#endif

    if (!CommonUtils::HasInternetPermission()) {
        NETSTACK_LOGE("Don't Has Internet Permission()");
        error_.SetErrorCode(HttpErrorCode::HTTP_PERMISSION_DENIED_CODE);
        return false;
    }

    if (!CommonUtils::IsCleartextPermitted(request_.GetURL(), "http://")) {
        NETSTACK_LOGE("Cleartext not permitted");
        error_.SetErrorCode(HttpErrorCode::HTTP_CLEARTEXT_NOT_PERMITTED);
        return false;
    }

    if (error_.GetErrorCode() != HttpErrorCode::HTTP_NONE_ERR) {
        NETSTACK_LOGE("error_.GetErrorCode()=%{public}d", error_.GetErrorCode());
        if (request_.GetHttpProtocol() == HttpProtocol::HTTP3) {
            error_.SetErrorCode(HttpErrorCode::HTTP_UNKNOWN_OTHER_ERROR);
        }
        return false;
    }
#if ENABLE_HTTP_GLOBAL_INTERCEPT
    if (!GlobalRequestInterceptorCheck()) {
        NETSTACK_LOGI("GlobalRequestInterceptorCheck fail taskId = %{public}d", taskId_);
        error_.SetErrorCode(HttpErrorCode::HTTP_REQUEST_INTERCEPTED);
        return false;
    }
#endif
    request_.SetRequestTime(HttpTime::GetNowTimeGMT());

    HttpSession &session = HttpSession::GetInstance();
    NETSTACK_LOGD("taskId_=%{public}d", taskId_);
    canceled_ = false;

    response_.SetRequestTime(HttpTime::GetNowTimeGMT());

    auto task = shared_from_this();
    session.StartTask(task);
    return true;
}

void HttpClientTask::Cancel()
{
    canceled_ = true;
}

void HttpClientTask::SetStatus(TaskStatus status)
{
    status_ = status;
}

TaskStatus HttpClientTask::GetStatus()
{
    return status_;
}

TaskType HttpClientTask::GetType()
{
    return type_;
}

const std::string &HttpClientTask::GetFilePath()
{
    return filePath_;
}

unsigned int HttpClientTask::GetTaskId()
{
    return taskId_;
}

void HttpClientTask::OnSuccess(
    const std::function<void(const HttpClientRequest &request, const HttpClientResponse &response)> &onSucceeded)
{
    onSucceeded_ = onSucceeded;
}

void HttpClientTask::OnCancel(
    const std::function<void(const HttpClientRequest &request, const HttpClientResponse &response)> &onCanceled)
{
    onCanceled_ = onCanceled;
}

void HttpClientTask::OnFail(const std::function<void(
    const HttpClientRequest &request, const HttpClientResponse &response, const HttpClientError &error)> &onFailed)
{
    onFailed_ = onFailed;
}

void HttpClientTask::OnDataReceive(
    const std::function<void(const HttpClientRequest &request, const uint8_t *data, size_t length)> &onDataReceive)
{
    onDataReceive_ = onDataReceive;
}

void HttpClientTask::OnProgress(const std::function<void(
    const HttpClientRequest &request, u_long dlTotal, u_long dlNow, u_long ulTotal, u_long ulNow)> &onProgress)
{
    onProgress_ = onProgress;
}

void HttpClientTask::OnHeadersReceive(
    const std::function<void(const HttpClientRequest &request, std::map<std::string, std::string> headersWithSetCookie)>
        &onHeadersReceive)
{
    onHeadersReceive_ = onHeadersReceive;
}

void HttpClientTask::OnMetadataReceive(
    const std::function<void(const HttpClientRequest &request, uint32_t responseCode,
        std::map<std::string, std::string> headersWithSetCookie)> &onMetadataReceive)
{
    onMetadataReceive_ = onMetadataReceive;
}

void HttpClientTask::OnHeaderReceive(
    const std::function<void(const HttpClientRequest &request, const std::string &)> &onHeaderReceive)
{
    onHeaderReceive_ = onHeaderReceive;
}

bool HttpClientTask::OffDataReceive()
{
    if (onDataReceive_ == nullptr) {
        return false;
    }
    onDataReceive_ = nullptr;
    return true;
}

bool HttpClientTask::OffProgress()
{
    if (onProgress_ == nullptr) {
        return false;
    }
    onProgress_ = nullptr;
    return true;
}

bool HttpClientTask::OffHeaderReceive()
{
    if (onHeaderReceive_ == nullptr) {
        return false;
    }
    onHeaderReceive_ = nullptr;
    isHeaderOnce_ = false;
    return true;
}

bool HttpClientTask::OffHeadersReceive()
{
    if (onHeadersReceive_ == nullptr) {
        return false;
    }
    onHeadersReceive_ = nullptr;
    isHeadersOnce_ = false;
    return true;
}

bool HttpClientTask::OffMetadataReceive()
{
    if (onMetadataReceive_ == nullptr) {
        return false;
    }
    onMetadataReceive_ = nullptr;
    return true;
}

void HttpClientTask::SetIsHeaderOnce(bool isOnce)
{
    isHeaderOnce_ = isOnce;
}

bool HttpClientTask::IsHeaderOnce() const
{
    return isHeaderOnce_;
}

void HttpClientTask::SetIsHeadersOnce(bool isOnce)
{
    isHeadersOnce_ = isOnce;
}

bool HttpClientTask::IsHeadersOnce() const
{
    return isHeadersOnce_;
}

void HttpClientTask::SetIsRequestInStream(bool isRequestInStream)
{
    isRequestInStream_ = isRequestInStream;
}

bool HttpClientTask::IsRequestInStream()
{
    return isRequestInStream_;
}

size_t HttpClientTask::DataReceiveCallback(const void *data, size_t size, size_t memBytes, void *userData)
{
    auto task = static_cast<HttpClientTask *>(userData);
    NETSTACK_LOGD("taskId=%{public}d size=%{public}zu memBytes=%{public}zu", task->taskId_, size, memBytes);

    if (task->canceled_) {
        NETSTACK_LOGD("canceled");
        return 0;
    }
#if ENABLE_HTTP_GLOBAL_INTERCEPT
    UpdateBodyTiming(task->taskId_);
#endif
    if (task->onDataReceive_) {
        HttpClientRequest request = task->request_;
        task->onDataReceive_(request, static_cast<const uint8_t *>(data), size * memBytes);
    }
    if (task->IsRequestInStream()) {
        return size * memBytes;
    }
    if (task->response_.GetResult().size() < task->request_.GetMaxLimit()) {
        task->response_.AppendResult(data, size * memBytes);
    }

    return size * memBytes;
}

int HttpClientTask::ProgressCallback(void *userData, curl_off_t dltotal, curl_off_t dlnow, curl_off_t ultotal,
                                     curl_off_t ulnow)
{
    auto task = static_cast<HttpClientTask *>(userData);
    NETSTACK_LOGD("taskId=%{public}d dltotal=%{public}" CURL_FORMAT_CURL_OFF_T " dlnow=%{public}" CURL_FORMAT_CURL_OFF_T
                  " ultotal=%{public}" CURL_FORMAT_CURL_OFF_T " ulnow=%{public}" CURL_FORMAT_CURL_OFF_T,
                  task->taskId_, dltotal, dlnow, ultotal, ulnow);

    if (task->canceled_) {
        NETSTACK_LOGD("canceled");
        return CURLE_ABORTED_BY_CALLBACK;
    }

    if (task->onProgress_) {
        task->onProgress_(task->request_, dltotal, dlnow, ultotal, ulnow);
    }

    return 0;
}

void HttpClientTask::NotifyResponseMetadata()
{
    if (canceled_ || !onMetadataReceive_ || curlHandle_ == nullptr ||
        !CommonUtils::EndsWith(response_.GetHeader(), HttpConstant::HTTP_RESPONSE_HEADER_SEPARATOR)) {
        return;
    }
    long responseCode = 0;
    if (curl_easy_getinfo(curlHandle_, CURLINFO_RESPONSE_CODE, &responseCode) != CURLE_OK ||
        !IsAppVisibleResponseCode(responseCode)) {
        return;
    }
    std::string currentBlock = GetCurrentResponseHeaderBlock(response_.GetRawHeader());
    if (!IsStatusLineBlock(currentBlock)) {
        return;
    }
    HttpClientResponse metadataResponse;
    metadataResponse.SetRawHeader(currentBlock);
    metadataResponse.ParseHeaders();
    onMetadataReceive_(request_, static_cast<uint32_t>(responseCode), MakeMetadataHeader(metadataResponse));
}

void HttpClientTask::NotifyCachedResponseMetadata()
{
    if (!onMetadataReceive_) {
        return;
    }
    std::string currentBlock = GetLastMetadataResponseHeaderBlock(response_.GetRawHeader());
    if (currentBlock.empty()) {
        return;
    }
    HttpClientResponse metadataResponse;
    metadataResponse.SetRawHeader(currentBlock);
    metadataResponse.ParseHeaders();
    onMetadataReceive_(request_, static_cast<uint32_t>(response_.GetResponseCode()),
                       MakeMetadataHeader(metadataResponse));
}

size_t HttpClientTask::HeaderReceiveCallback(const void *data, size_t size, size_t memBytes, void *userData)
{
    auto task = static_cast<HttpClientTask *>(userData);
    if (task == nullptr) {
        return 0;
    }
    task->GetTrace().Tracepoint(TraceEvents::RECEIVING);
    if (task->canceled_) {
        NETSTACK_LOGD("canceled");
        return 0;
    }

    NETSTACK_LOGD("taskId=%{public}d size=%{public}zu memBytes=%{public}zu", task->taskId_, size, memBytes);

    if (size != 0 && memBytes > SIZE_MAX / size) {
        NETSTACK_LOGE("HeaderReceiveCallback: integer overflow detected");
        return 0;
    }
    if (size * memBytes > MAX_LIMIT) {
        NETSTACK_LOGE("size * memBytes(%{public}zu) > MAX_LIMIT(%{public}zu)", size * memBytes, MAX_LIMIT);
        return 0;
    }

    task->response_.AppendHeader(static_cast<const char *>(data), size * memBytes);
#if ENABLE_HTTP_GLOBAL_INTERCEPT
    if (CommonUtils::EndsWith(task->response_.GetRawHeader(), HttpConstant::HTTP_RESPONSE_HEADER_SEPARATOR)) {
        UpdateHeaderTiming(task->taskId_, task->curlHandle_);
    }
#endif
    if (!task->canceled_ && task->onHeaderReceive_ && !task->response_.GetRawHeader().empty()) {
        task->onHeaderReceive_(task->request_, task->response_.GetRawHeader());
        if (task->IsHeaderOnce()) {
            task->OffHeaderReceive();
        }
    }
    if (!task->canceled_ && task->onHeadersReceive_ &&
        CommonUtils::EndsWith(task->response_.GetHeader(), HttpConstant::HTTP_RESPONSE_HEADER_SEPARATOR)) {
        task->response_.ParseHeaders();
        std::map<std::string, std::string> headerWithSetCookie = task->response_.GetHeaders();
        std::string setCookies;
        size_t loop = 0;
        for (const auto &setCookie : task->response_.GetsetCookie()) {
            setCookies += setCookie;
            if (loop + 1 < task->response_.GetsetCookie().size()) {
                setCookies += HttpConstant::RESPONSE_KEY_SET_COOKIE_SEPARATOR;
            }
            ++loop;
        }
        headerWithSetCookie[HttpConstant::RESPONSE_KEY_SET_COOKIE] = setCookies;
        task->onHeadersReceive_(task->request_, headerWithSetCookie);
        if (task->IsHeadersOnce()) {
            task->OffHeadersReceive();
        }
    }
    task->NotifyResponseMetadata();
    return size * memBytes;
}

void HttpClientTask::ProcessCookie(CURL *handle)
{
    struct curl_slist *cookies = nullptr;
    if (handle == nullptr) {
        NETSTACK_LOGE("HttpClientTask::ProcessCookie() handle == nullptr");
        return;
    }

    CURLcode res = curl_easy_getinfo(handle, CURLINFO_COOKIELIST, &cookies);
    if (res != CURLE_OK) {
        NETSTACK_LOGE("HttpClientTask::ProcessCookie() curl_easy_getinfo() error! res = %{public}d", res);
        return;
    }

    while (cookies) {
        response_.AppendCookies(cookies->data, strlen(cookies->data));
        if (cookies->next != nullptr) {
            response_.AppendCookies(HttpConstant::HTTP_LINE_SEPARATOR, strlen(HttpConstant::HTTP_LINE_SEPARATOR));
        }
        cookies = cookies->next;
    }
}

bool HttpClientTask::ProcessResponseCode()
{
    int64_t result = 0;
    CURLcode code = curl_easy_getinfo(curlHandle_, CURLINFO_RESPONSE_CODE, &result);
    if (code != CURLE_OK) {
        error_.SetCURLResult(code);
        return false;
    }
    auto resultCode = static_cast<ResponseCode>(result);
    NETSTACK_LOGD("id=%{public}d, code=%{public}d", taskId_, resultCode);
    response_.SetResponseCode(resultCode);

    return true;
}

double HttpClientTask::GetTimingFromCurl(CURL *handle, CURLINFO info) const
{
    curl_off_t timing;
    CURLcode result = curl_easy_getinfo(handle, info, &timing);
    if (result != CURLE_OK) {
        NETSTACK_LOGE("Failed to get timing: %{public}d, %{public}s", info, curl_easy_strerror(result));
        return 0;
    }
    return Timing::TimeUtils::Microseconds2Milliseconds(timing);
}

curl_off_t HttpClientTask::GetSizeFromCurl(CURL *handle) const
{
    auto info = CURLINFO_SIZE_DOWNLOAD_T;
    auto method = request_.GetMethod();
    if (((method.empty() || method == HttpConstant::HTTP_METHOD_POST || method == HttpConstant::HTTP_METHOD_PUT ||
          method == HttpConstant::HTTP_METHOD_PATCH) && !request_.GetBody().empty()) || type_ == TaskType::UPLOAD) {
        info = CURLINFO_SIZE_UPLOAD_T;
    }
    curl_off_t size = 0;
    CURLcode result = curl_easy_getinfo(handle, info, &size);
    if (result != CURLE_OK) {
        NETSTACK_LOGE("curl_easy_getinfo failed, %{public}d, %{public}s", info, curl_easy_strerror(result));
        return 0;
    }
    return size;
}

void HttpClientTask::DumpHttpPerformance()
{
    if (curlHandle_ == nullptr) {
        NETSTACK_LOGE("Ignore dumping http performance, curlHandle_ == nullptr");
        return;
    }
    auto dnsTime = GetTimingFromCurl(curlHandle_, CURLINFO_NAMELOOKUP_TIME_T);
    auto connectTime = GetTimingFromCurl(curlHandle_, CURLINFO_CONNECT_TIME_T);
    auto tlsTime = GetTimingFromCurl(curlHandle_, CURLINFO_APPCONNECT_TIME_T);
    auto firstSendTime = GetTimingFromCurl(curlHandle_, CURLINFO_PRETRANSFER_TIME_T);
    auto firstRecvTime = GetTimingFromCurl(curlHandle_, CURLINFO_STARTTRANSFER_TIME_T);
    auto totalTime = GetTimingFromCurl(curlHandle_, CURLINFO_TOTAL_TIME_T);
    auto redirectTime = GetTimingFromCurl(curlHandle_, CURLINFO_REDIRECT_TIME_T);

    response_.performanceInfo_.dnsTiming = dnsTime;
    response_.performanceInfo_.connectTiming = connectTime;
    response_.performanceInfo_.tlsTiming = tlsTime;
    response_.performanceInfo_.firstSendTiming = firstSendTime;
    response_.performanceInfo_.firstReceiveTiming = firstRecvTime;
    response_.performanceInfo_.totalTiming = totalTime;
    response_.performanceInfo_.redirectTiming = redirectTime;

    int64_t responseCode = 0;
    (void)curl_easy_getinfo(curlHandle_,  CURLINFO_RESPONSE_CODE, &responseCode);

    /*
    CURL_HTTP_VERSION_NONE         0
    CURL_HTTP_VERSION_1_0          1
    CURL_HTTP_VERSION_1_1          2
    CURL_HTTP_VERSION_2            3
    */
    int64_t httpVer = CURL_HTTP_VERSION_NONE;
    (void)curl_easy_getinfo(curlHandle_,  CURLINFO_HTTP_VERSION, &httpVer);
    long osErr = 0;
    (void)curl_easy_getinfo(curlHandle_,  CURLINFO_OS_ERRNO, &osErr);

    curl_off_t size = GetSizeFromCurl(curlHandle_);
    char *ip = nullptr;
    curl_easy_getinfo(curlHandle_, CURLINFO_PRIMARY_IP, &ip);
#ifdef HTTP_HANDOVER_FEATURE
    std::string handoverInfo = GetRequestHandoverInfo();
#endif
    NETSTACK_LOGI(
        "taskid=%{public}d"
        ", size:%{public}" CURL_FORMAT_CURL_OFF_T
        ", dns:%{public}.3f"
        ", connect:%{public}.3f"
        ", tls:%{public}.3f"
        ", firstSend:%{public}.3f"
        ", firstRecv:%{public}.3f"
        ", total:%{public}.3f"
        ", redirect:%{public}.3f"
#ifdef HTTP_HANDOVER_FEATURE
        ", %{public}s"
#endif
        ", errCode:%{public}d"
        ", RespCode:%{public}s"
        ", httpVer:%{public}s"
        ", method:%{public}s"
        ", osErr:%{public}ld",
        taskId_, size, dnsTime, connectTime == 0 ? 0 : connectTime - dnsTime,
        tlsTime == 0 ? 0 : tlsTime - connectTime,
        firstSendTime == 0 ? 0 : firstSendTime - std::max({dnsTime, connectTime, tlsTime}),
        firstRecvTime == 0 ? 0 : firstRecvTime - firstSendTime, totalTime, redirectTime,
#ifdef HTTP_HANDOVER_FEATURE
        handoverInfo.c_str(),
#endif
        error_.GetErrorCode(), std::to_string(responseCode).c_str(), std::to_string(httpVer).c_str(),
        request_.GetMethod().c_str(), osErr);
    // LCOV_EXCL_START
    if (totalTime > MAX_HTTP_PERF_TOTAL_TIME) {
        return;
    }
    // LCOV_EXCL_STOP
    if (EventReport::GetInstance().IsValid()) {
        HttpPerfInfo httpPerfInfo;
        httpPerfInfo.totalTime = totalTime;
        httpPerfInfo.size = static_cast<int64_t>(size);
        httpPerfInfo.dnsTime = dnsTime;
        httpPerfInfo.tlsTime = tlsTime == 0 ? 0 : tlsTime - connectTime;
        httpPerfInfo.tcpTime = connectTime == 0 ? 0 : connectTime - dnsTime;
        httpPerfInfo.firstRecvTime = firstRecvTime == 0 ? 0 : firstRecvTime - firstSendTime;
        httpPerfInfo.responseCode = responseCode;
        httpPerfInfo.version = std::to_string(httpVer);
        httpPerfInfo.osErr = static_cast<int64_t>(osErr);
        httpPerfInfo.errCode = error_.GetErrorCode();
        httpPerfInfo.ipType = CommonUtils::DetectIPType((ip != nullptr) ? ip : "");
        EventReport::GetInstance().ProcessHttpPerfHiSysevent(httpPerfInfo);
    }
}

AddressFamily HttpClientTask::ConvertSaFamily(int saFamily)
{
    switch (saFamily) {
        case AF_INET:
            return AddressFamily::FAMILY_IPV4;
        case AF_INET6:
            return AddressFamily::FAMILY_IPV6;
        default:
            return AddressFamily::FAMILY_INVALID;
    }
}
 
void HttpClientTask::ProcessNetAddress()
{
    char *ip = nullptr;
    curl_easy_getinfo(curlHandle_, CURLINFO_PRIMARY_IP, &ip);
    if (ip == nullptr) {
        return;
    }
    std::string ipServer(ip);
    long dport = 0;
    curl_easy_getinfo(curlHandle_, CURLINFO_PRIMARY_PORT, &dport);
    NetAddress netAddress;
    netAddress.port_ = static_cast<uint16_t>(dport);
    netAddress.address_ = ipServer;
    netAddress.family_ = ConvertSaFamily(CommonUtils::DetectIPType(ipServer));
    response_.SetNetAddress(netAddress);
}

std::pair<TlsVersion, CipherSuite> HttpClientTask::GetTlsVersionAndCipherSuite()
{
    auto tlsVersion = TlsVersion::DEFAULT;
    auto cipherSuite = CipherSuite::INVALID;
    if (curlHandle_ == nullptr) {
        return std::make_pair(tlsVersion, cipherSuite);
    }
    const struct curl_tlssessioninfo *tlsInfo = nullptr;
    CURLcode res = curl_easy_getinfo(curlHandle_, CURLINFO_TLS_SSL_PTR, &tlsInfo);
    if (res == CURLE_OK && tlsInfo && tlsInfo->internals) {
#if defined(HTTP_MULTIPATH_CERT_ENABLE) || defined(HTTP_ONLY_VERIFY_ROOT_CA_ENABLE)
        // only support OpenSSL backend
        if (tlsInfo->backend == CURLSSLBACKEND_OPENSSL) {
            SSL *ssl = (SSL *)tlsInfo->internals;
            auto version = SSL_get_version(ssl);
            if (version) {
                tlsVersion = ConvertTlsVersionFromOpenSSL(version);
            }
            auto cipher = SSL_get_cipher(ssl);
            if (cipher) {
                cipherSuite = GetCipherSuiteFromInnerName(cipher);
            }
        } else {
            NETSTACK_LOGE("Cannot support this SSL backend %{public}d.", tlsInfo->backend);
        }
#endif
    }
    return std::make_pair(tlsVersion, cipherSuite);
}

void HttpClientTask::ProcessTransferBytes()
{
    response_.SetExtraInfoItem(HttpConstant::PARAM_KEY_SENT_TOTAL_BYTES, "0");
    response_.SetExtraInfoItem(HttpConstant::PARAM_KEY_RECEIVED_TOTAL_BYTES, "0");
    long version = CURL_HTTP_VERSION_NONE;
    if (curlHandle_ == nullptr || curl_easy_getinfo(curlHandle_, CURLINFO_HTTP_VERSION, &version) != CURLE_OK ||
        version == CURL_HTTP_VERSION_NONE) {
        return;
    }
    long sent = 0;
    if (curl_easy_getinfo(curlHandle_, CURLINFO_REQUEST_SIZE, &sent) == CURLE_OK && sent > 0) {
        response_.SetExtraInfoItem(HttpConstant::PARAM_KEY_SENT_TOTAL_BYTES, std::to_string(sent));
    }
    long headers = 0;
    curl_off_t body = 0;
    if (curl_easy_getinfo(curlHandle_, CURLINFO_HEADER_SIZE, &headers) == CURLE_OK && headers > 0 &&
        curl_easy_getinfo(curlHandle_, CURLINFO_SIZE_DOWNLOAD_T, &body) == CURLE_OK && body >= 0 &&
        body <= std::numeric_limits<curl_off_t>::max() - headers) {
        auto received = static_cast<curl_off_t>(headers) + body;
        response_.SetExtraInfoItem(HttpConstant::PARAM_KEY_RECEIVED_TOTAL_BYTES, std::to_string(received));
    }
}

void HttpClientTask::ProcessConnectionExtraInfo()
{
    ProcessTransferBytes();
    if (curlHandle_ == nullptr) {
        return;
    }
    long httpVer = CURL_HTTP_VERSION_NONE;
    if (curl_easy_getinfo(curlHandle_, CURLINFO_HTTP_VERSION, &httpVer) != CURLE_OK) {
        response_.SetExtraInfoItem(HttpConstant::PARAM_KEY_NETWORK_PROTOCOL_NAME, "Unknown/Non-HTTP");
    } else {
        switch (httpVer) {
            case CURL_HTTP_VERSION_1_0:
                response_.SetExtraInfoItem(HttpConstant::PARAM_KEY_NETWORK_PROTOCOL_NAME, "HTTP/1.0");
                break;
            case CURL_HTTP_VERSION_1_1:
                response_.SetExtraInfoItem(HttpConstant::PARAM_KEY_NETWORK_PROTOCOL_NAME, "HTTP/1.1");
                break;
            case CURL_HTTP_VERSION_2_0:
                response_.SetExtraInfoItem(HttpConstant::PARAM_KEY_NETWORK_PROTOCOL_NAME, "HTTP/2");
                break;
            case CURL_HTTP_VERSION_2TLS:
                response_.SetExtraInfoItem(HttpConstant::PARAM_KEY_NETWORK_PROTOCOL_NAME, "HTTP/2 over TLS");
                break;
            case CURL_HTTP_VERSION_3:
                response_.SetExtraInfoItem(HttpConstant::PARAM_KEY_NETWORK_PROTOCOL_NAME, "HTTP/3");
                break;
            default:
                response_.SetExtraInfoItem(HttpConstant::PARAM_KEY_NETWORK_PROTOCOL_NAME, "Unknown/Non-HTTP");
                break;
        }
    }
    auto getLongCurlInfo = [this](CURLINFO info) {
        long value = 0;
        if (curl_easy_getinfo(curlHandle_, info, &value) != CURLE_OK) {
            NETSTACK_LOGE("Curl get info %{public}d failed", info);
            value = 0;
        }
        return value;
    };
    long redirectCount = getLongCurlInfo(CURLINFO_REDIRECT_COUNT);
    long isUsedProxy = getLongCurlInfo(CURLINFO_USED_PROXY);
    long connections = getLongCurlInfo(CURLINFO_NUM_CONNECTS);
    response_.SetExtraInfoItem(HttpConstant::PARAM_KEY_REDIRECT_COUNT, std::to_string(redirectCount));
    response_.SetExtraInfoItem(HttpConstant::PARAM_KEY_IS_PROXY_CONNECTION, isUsedProxy > 0 ? "true" : "false");
    response_.SetExtraInfoItem(HttpConstant::PARAM_KEY_IS_REUSED_CONNECTION, connections == 0 ? "true" : "false");
    response_.SetExtraInfoItem(HttpConstant::PARAM_KEY_IS_CACHE_HIT, "false");
}

void HttpClientTask::LogResponseInfo(CURLcode code)
{
    NETSTACK_LOGD("taskid=%{public}d code=%{public}d", taskId_, code);
    error_.SetCURLResult(code);
    response_.SetResponseTime(HttpTime::GetNowTimeGMT());
}

bool HttpClientTask::HandleCancelCallback(CURLcode code)
{
    if (CURLE_ABORTED_BY_CALLBACK != code) {
        return false;
    }
    (void)ProcessResponseCode();
    if (onCanceled_) {
        onCanceled_(request_, response_);
    }
    SetSuccess(false);
    return true;
}

bool HttpClientTask::HandleErrorCallback(CURLcode code)
{
    if (code == CURLE_OK) {
        return false;
    }
    if (onFailed_) {
        onFailed_(request_, response_, error_);
    }
    SetSuccess(false);
    return true;
}

bool HttpClientTask::ProcessResponseCoreLogic()
{
    ProcessCookie(curlHandle_);
    response_.ParseHeaders();
    ProcessResponseExpectType();
    auto ret = ProcessResponseCode();

#if ENABLE_HTTP_GLOBAL_INTERCEPT
    UpdateTotalTiming(taskId_);
    if (!GlobalResponseInterceptorCheck()) {
        NETSTACK_LOGI("GlobalResponseInterceptorCheck fail taskId = %{public}d", taskId_);
    }
#endif
    return ret;
}

void HttpClientTask::HandleResultCallback(bool isResponseOk)
{
    if (isResponseOk) {
        if (onSucceeded_) {
            onSucceeded_(request_, response_);
        }
        SetSuccess(true);
    } else if (onFailed_) {
        onFailed_(request_, response_, error_);
        SetSuccess(false);
    }
}

void HttpClientTask::HandleNetworkProfiling()
{
#if HAS_NETMANAGER_BASE
    if (networkProfilerUtils_ == nullptr) {
        NETSTACK_LOGE("networkProfilerUtils_ is nullptr");
        return;
    }
    HttpClientNetworkMessage httpClientNetworkMessage(std::to_string(GetTaskId()), request_, response_, curlHandle_);
    networkProfilerUtils_->NetworkProfiling(httpClientNetworkMessage);
#endif
}

void HttpClientTask::ProcessResponse(CURLMsg *msg)
{
    trace_->Finish();
    CURLcode code = msg->data.result;
    LogResponseInfo(code);
    ProcessNetAddress();
    DumpHttpPerformance();
    if (ProcessUsingCache()) {
        return;
    }
    if (HandleCancelCallback(code)) {
        return;
    }
    if (HandleErrorCallback(code)) {
        return;
    }
    bool ret = ProcessResponseCoreLogic();
    ProcessConnectionExtraInfo();
    HandleResultCallback(ret);
    WriteResopnseToCache(response_);
    HandleNetworkProfiling();
}

void HttpClientTask::SetResponse(const HttpClientResponse &response)
{
    response_ = response;
}

RequestTracer::Trace &HttpClientTask::GetTrace()
{
    return *trace_;
}

bool HttpClientTask::SetDnsOption(CURL *handle)
{
    auto dnsServers = request_.GetDNSServers();
    if (dnsServers.empty()) {
        return false;
    }
    std::string serverList;
    for (auto &server : dnsServers) {
        serverList += server + ",";
        NETSTACK_LOGD("SetDns server: %{public}s", CommonUtils::AnonymizeIp(server).c_str());
    }
    serverList.pop_back();
    NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_DNS_SERVERS, serverList.c_str());
    return true;
}

bool HttpClientTask::SetDnsCacheOption(CURL *handle)
{
#if HAS_NETMANAGER_BASE
    NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_DNS_CACHE_TIMEOUT, 0);
#endif
    return true;
}

void HttpClientTask::SetSuccess(bool isSuccess)
{
#ifdef HTTP_HANDOVER_FEATURE
    isSuccess_ = isSuccess;
#endif
}

#ifdef HTTP_HANDOVER_FEATURE
void HttpClientTask::SetRequestHandoverInfo(const HttpHandoverInfo &httpHandoverInfo)
{
    if (httpHandoverInfo.handOverNum <= 0) {
        httpHandoverInfoStr_ = "no handover";
    }
    httpHandoverInfoStr_ = "HandoverNum:";
    httpHandoverInfoStr_ += std::to_string(httpHandoverInfo.handOverNum);
    httpHandoverInfoStr_ += ", handoverReason:";
    switch (httpHandoverInfo.handOverReason) {
        case HandoverRequestType::INCOMING:
            httpHandoverInfoStr_ += "flowControl, flowControlTime:";
            break;
        case HandoverRequestType::NETWORKERROR:
            httpHandoverInfoStr_ += "netErr, retransTime:";
            break;
        case HandoverRequestType::UNDONE:
            httpHandoverInfoStr_ += "undone, retransTime:";
            break;
        default:
            httpHandoverInfoStr_ += "unkown type";
            break;
    }
    httpHandoverInfoStr_ += std::to_string(httpHandoverInfo.flowControlTime);
    httpHandoverInfoStr_ += ", isRead:";
    httpHandoverInfoStr_ +=
        httpHandoverInfo.readFlag == 1 ? "true" : (httpHandoverInfo.readFlag == 0 ? "false" : "error");
    httpHandoverInfoStr_ += ", isIInQueue:";
    httpHandoverInfoStr_ +=
        httpHandoverInfo.inQueueFlag == 1 ? "true" : (httpHandoverInfo.inQueueFlag == 0 ? "false" : "error");
    httpHandoverInfoStr_ += ", isStream:";
    httpHandoverInfoStr_ += onDataReceive_ ? "true" : "false";
}
 
std::string HttpClientTask::GetRequestHandoverInfo()
{
    return httpHandoverInfoStr_;
}
#endif

bool HttpClientTask::SetSslTypeAndClientEncCert(CURL *handle)
{
    auto sslType = request_.GetSslType();
    if (sslType != SslType::TLCP) {
        return true;
    } else {
        NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLCPv1_1);
        if (!request_.GetCaPath().empty()) {
            NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_CAINFO, request_.GetCaPath().c_str());
        }
        HttpClientCert clientEncCert = request_.GetClientEncCert();
        if (!clientEncCert.certPath.empty()) {
            NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_SSLENCCERT, clientEncCert.certPath.c_str());
        }
        if (!clientEncCert.keyPath.empty()) {
            NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_SSLENCKEY, clientEncCert.keyPath.c_str());
        }
        if (!clientEncCert.certType.empty()) {
            NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_SSLCERTTYPE, clientEncCert.certType.c_str());
        }
        if (clientEncCert.keyPassword.length() > 0) {
            NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_KEYPASSWD, clientEncCert.keyPassword.c_str());
        }
    }
    return true;
}

bool HttpClientTask::ReadResopnseFromCache()
{
    CacheProxy proxy(request_);
    auto response = proxy.ReadResponseFromCache();
    if (response == nullptr) {
        return false;
    }
    auto status = proxy.RunStrategy(response);
    if (status == CacheStatus::FRESH) {
        SetResponse(*response);
        return true;
    }
    if (status == CacheStatus::STALE) {
        SetResponse(*response);
        return false;
    }
    NETSTACK_LOGD("cache should not be used");
    return false;
}

void HttpClientTask::WriteResopnseToCache(const HttpClientResponse &response)
{
    CacheProxy proxy(request_);
    proxy.WriteResponseToCache(response);
}

bool HttpClientTask::ProcessUsingCache()
{
    if (!request_.GetUsingCache()) {
        return false;
    }
    if (!ReadResopnseFromCache()) {
        return false;
    }
    if (response_.GetResponseCode() == OK) {
        NotifyCachedResponseMetadata();
        if (onSucceeded_) {
            onSucceeded_(request_, response_);
        }
    } else if (onFailed_) {
        onFailed_(request_, response_, error_);
    }
    return true;
}

bool HttpClientTask::IsUnReserved(unsigned char in)
{
    if ((in >= '0' && in <= '9') || (in >= 'a' && in <= 'z') || (in >= 'A' && in <= 'Z')) {
        return true;
    }
    switch (in) {
        case '-':
        case '.':
        case '_':
        case '~':
            return true;
        default:
            break;
    }
    return false;
}

bool HttpClientTask::EncodeUrlParam(std::string &str)
{
    char encoded[4];
    std::string encodeOut;
    size_t length = strlen(str.c_str());
    for (size_t i = 0; i < length; ++i) {
        auto c = static_cast<uint8_t>(str.c_str()[i]);
        if (IsUnReserved(c)) {
            encodeOut += static_cast<char>(c);
        } else {
            if (sprintf_s(encoded, sizeof(encoded), "%%%02X", c) < 0) {
                return false;
            }
            encodeOut += encoded;
        }
    }

    if (str == encodeOut) {
        return false;
    }
    str = encodeOut;
    return true;
}

std::string HttpClientTask::MakeUrl(const std::string &url, std::string param, const std::string &extraParam)
{
    if (param.empty()) {
        param += extraParam;
    } else {
        param += HttpConstant::HTTP_URL_PARAM_SEPARATOR;
        param += extraParam;
    }

    if (param.empty()) {
        return url;
    }

    return url + HttpConstant::HTTP_URL_PARAM_START + param;
}

std::string HttpClientTask::GetJsonFieldValue(const cJSON* item)
{
    std::string result;
    if (item == nullptr) {
        return result;
    }
    std::stringstream ss;
    switch (item->type) {
        case cJSON_String:
            ss << item->valuestring;
            break;
        case cJSON_Number:
            ss << item->valuedouble;
            break;
        case cJSON_True:
            ss << "true";
            break;
        case cJSON_False:
            ss << "false";
            break;
        case cJSON_NULL:
            ss << "null";
            break;
        default:
            NETSTACK_LOGE("unknown type");
    }
    result = ss.str();
    return result;
}

void HttpClientTask::TraverseJson(const cJSON *item, std::string &output)
{
    if (item == nullptr) {
        return;
    }
    if (item->type == cJSON_Object) {
        cJSON *child = item->child;
        while (child != nullptr) {
            if (child->type == cJSON_Object || child->type == cJSON_Array) {
                TraverseJson(child, output);
            }
            std::string key(child->string);
            std::string value = GetJsonFieldValue(child);
            if (key.empty() || value.empty()) {
                child = child->next;
                continue;
            }
            bool encodeName = EncodeUrlParam(key);
            bool encodeValue = EncodeUrlParam(value);
            if (encodeName || encodeValue) {
                request_.SetHeader(
                    CommonUtils::ToLower(HttpConstant::HTTP_CONTENT_TYPE), HttpConstant::HTTP_CONTENT_TYPE_URL_ENCODE);
            }
            output +=
                key + HttpConstant::HTTP_URL_NAME_VALUE_SEPARATOR + value + HttpConstant::HTTP_URL_PARAM_SEPARATOR;
            child = child->next;
        }
    } else if (item->type == cJSON_Array) {
        auto size = cJSON_GetArraySize(item);
        for (int i = 0; i < size; ++i) {
            cJSON *arrayItem = cJSON_GetArrayItem(item, i);
            TraverseJson(arrayItem, output);
        }
    }
}

std::string HttpClientTask::ParseJsonValueToExtraParam(const std::string &jsonStr)
{
    std::string extraParam;
    cJSON *root = cJSON_Parse(jsonStr.c_str());
    if (root == nullptr) {
        NETSTACK_LOGE("json parse failed");
        return extraParam;
    }
    TraverseJson(root, extraParam);
    cJSON_Delete(root);
    return extraParam;
}

void HttpClientTask::HandleMethodForGet()
{
    std::string url = request_.GetURL();
    std::string param;
    auto index = url.find(HttpConstant::HTTP_URL_PARAM_START);
    if (index != std::string::npos) {
        param = url.substr(index + 1);
        url.resize(index);
    }

    auto extraData = request_.GetExtraData();
    switch (extraData.dataType) {
        case HttpDataType::STRING:
            request_.SetURL(MakeUrl(url, param, extraData.data));
            break;
        case HttpDataType::ARRAY_BUFFER:
        case HttpDataType::OBJECT: {
            auto extraParam = ParseJsonValueToExtraParam(extraData.data);
            if (!extraParam.empty()) {
                extraParam.pop_back();
            }
            request_.SetURL(MakeUrl(url, param, extraParam));
            break;
        }
        default:
            break;
    }
}

void HttpClientTask::ProcessQueryParamValue(const std::string &name, bool encodeName, cJSON *value,
    std::string &queryParams)
{
    if (cJSON_IsNull(value)) {
        queryParams += name + HttpConstant::HTTP_URL_PARAM_SEPARATOR;
        return;
    }
    std::string strValue;
    if (cJSON_IsString(value)) {
        strValue = value->valuestring;
    } else if (cJSON_IsBool(value)) {
        strValue = cJSON_IsTrue(value) ? "true" : "false";
    } else if (cJSON_IsNumber(value)) {
        char *print = cJSON_PrintUnformatted(value);
        if (print != nullptr) {
            strValue = print;
            cJSON_free(print);
        }
    } else {
        return;
    }
    bool encodeValue = EncodeUrlParam(strValue);
    if (encodeName || encodeValue) {
        request_.SetHeader(CommonUtils::ToLower(HttpConstant::HTTP_CONTENT_TYPE),
            HttpConstant::HTTP_CONTENT_TYPE_URL_ENCODE);
    }
    queryParams += name + HttpConstant::HTTP_URL_NAME_VALUE_SEPARATOR + strValue +
        HttpConstant::HTTP_URL_PARAM_SEPARATOR;
}

std::string HttpClientTask::ParseJsonValueToQueryParams(const std::string &jsonParams)
{
    std::string queryParam;
    cJSON *root = cJSON_Parse(jsonParams.c_str());
    if (root == nullptr) {
        NETSTACK_LOGE("query params json parse failed");
        return queryParam;
    }
    if (!cJSON_IsObject(root)) {
        cJSON_Delete(root);
        return queryParam;
    }
    cJSON *item = nullptr;
    cJSON_ArrayForEach(item, root) {
        if (item->string == nullptr) {
            continue;
        }
        std::string name(item->string);
        bool encodeName = EncodeUrlParam(name);
        if (cJSON_IsArray(item)) {
            cJSON *child = nullptr;
            cJSON_ArrayForEach(child, item) {
                ProcessQueryParamValue(name, encodeName, child, queryParam);
            }
            continue;
        }
        ProcessQueryParamValue(name, encodeName, item, queryParam);
    }
    cJSON_Delete(root);
    return queryParam;
}

void HttpClientTask::BuildUrlWithQueryParams()
{
    auto queryParams = request_.GetQueryParams();
    if (queryParams.dataType == HttpDataType::NO_DATA_TYPE || queryParams.data.empty()) {
        return;
    }
    std::string params;
    if (queryParams.dataType != HttpDataType::OBJECT) {
        params = queryParams.data;
    } else {
        params = ParseJsonValueToQueryParams(queryParams.data);
        if (!params.empty()) {
            params.pop_back();
        }
    }
    std::string url = request_.GetURL();
    std::string param;
    auto index = url.find(HttpConstant::HTTP_URL_PARAM_START);
    if (index != std::string::npos) {
        param = url.substr(index + 1);
        url.resize(index);
    }
    request_.SetURL(MakeUrl(url, param, params));
}

#ifdef HAS_NETMANAGER_BASE
bool HttpClientTask::GetNetStatus(std::list<sptr<NetManagerStandard::NetHandle>> netList,
    std::list<sptr<NetManagerStandard::NetHandle>> &cellularNetworks, uint8_t &cellCount, uint8_t &wifiCount)
{
    if (netList.size() != DUAL_NETWORK_BOOT_COUNT) {
        return false;
    }

    for (auto &net : netList) {
        NetManagerStandard::NetAllCapabilities netAllCap;
        if (net != nullptr && NetManagerStandard::NetConnClient::GetInstance().GetNetCapabilities(*net, netAllCap) ==
            NetManagerStandard::NETMANAGER_SUCCESS) {
            if (netAllCap.bearerTypes_.find(NetManagerStandard::NetBearType::BEARER_CELLULAR) !=
                netAllCap.bearerTypes_.end()) {
                cellCount++;
                cellularNetworks.push_back(net);
            }
            if (netAllCap.bearerTypes_.find(NetManagerStandard::NetBearType::BEARER_WIFI) !=
                netAllCap.bearerTypes_.end()) {
                wifiCount++;
            }
        }
    }
    return true;
}

bool HttpClientTask::GetPrimaryCellularInterface(CURL *curl,
    std::list<sptr<NetManagerStandard::NetHandle>> netList, std::string &interfaceName, int32_t &netId)
{
    if (curl == nullptr || netList.size() != DUAL_NETWORK_BOOT_COUNT) {
        return false;
    }

    NetManagerStandard::NetHandle defaultHandle;
    if (NetManagerStandard::NetConnClient::GetInstance().GetDefaultNet(defaultHandle) !=
        NetManagerStandard::NETMANAGER_SUCCESS) {
        return false;
    }
    NetManagerStandard::NetAllCapabilities netAllCap;
    if (NetManagerStandard::NetConnClient::GetInstance().GetNetCapabilities(defaultHandle, netAllCap) ==
        NetManagerStandard::NETMANAGER_SUCCESS) {
        if (netAllCap.bearerTypes_.find(NetManagerStandard::NetBearType::BEARER_CELLULAR) !=
            netAllCap.bearerTypes_.end()) {
            return false;
        }
    }

    uint8_t cellCount = 0;
    uint8_t wifiCount = 0;
    std::list<sptr<NetManagerStandard::NetHandle>> cellularNetworks;
    if (!GetNetStatus(netList, cellularNetworks, cellCount, wifiCount)) {
        return false;
    }

    if (cellCount == SINGLE_CELLULAR_NETWORK_COUNT && netList.size() == DUAL_NETWORK_BOOT_COUNT) {
        NetManagerStandard::NetLinkInfo info;
        if (cellularNetworks.size() == SINGLE_CELLULAR_NETWORK_COUNT &&
            NetManagerStandard::NetConnClient::GetInstance().GetConnectionProperties(*(cellularNetworks.front()),
            info) == NetManagerStandard::NETMANAGER_SUCCESS) {
            interfaceName = info.ifaceName_;
            netId = cellularNetworks.front()->GetNetId();
            return true;
        }
    }

    return false;
}

bool HttpClientTask::GetSecondaryCellularInterface(CURL *curl,
    std::list<sptr<NetManagerStandard::NetHandle>> netList, std::string &interfaceName, int32_t &netId)
{
    if (curl == nullptr || netList.size() != DUAL_NETWORK_BOOT_COUNT) {
        return false;
    }
    uint8_t cellCount = 0;
    uint8_t wifiCount = 0;
    std::list<sptr<NetManagerStandard::NetHandle>> cellularNetworks;

    if (!GetNetStatus(netList, cellularNetworks, cellCount, wifiCount)) {
        return false;
    }

    if (cellCount == SINGLE_CELLULAR_NETWORK_COUNT) {
        return false;
    } else if (cellCount == DUAL_NETWORK_BOOT_COUNT) {
        NetManagerStandard::NetHandle defaultHandle;
        if (NetManagerStandard::NetConnClient::GetInstance().GetDefaultNet(defaultHandle) !=
            NetManagerStandard::NETMANAGER_SUCCESS) {
            return false;
        }
        for (auto net : cellularNetworks) {
            if (defaultHandle.GetNetId() == net->GetNetId()) {
                continue;
            }
            NetManagerStandard::NetLinkInfo info;
            if (NetManagerStandard::NetConnClient::GetInstance().GetConnectionProperties(*net, info) ==
                NetManagerStandard::NETMANAGER_SUCCESS) {
                interfaceName = info.ifaceName_;
                netId = net->GetNetId();
                return true;
            }
        }
    }
    return false;
}

bool HttpClientTask::GetInterfaceName(CURL *curl, std::string &interfaceName, int32_t &netId)
{
    if (curl == nullptr) {
        return false;
    }
    std::list<sptr<NetManagerStandard::NetHandle>> netList;
    if (NetManagerStandard::NetConnClient::GetInstance().GetAllNets(netList)
        == NetManagerStandard::NetConnResultCode::NET_CONN_SUCCESS) {
        netList.remove_if([](const sptr<NetManagerStandard::NetHandle>& net) {
            return net == nullptr || net->GetNetId() < MIN_NON_SYSTEM_NETID;
        });
    }
    if (netList.size() == DUAL_NETWORK_BOOT_COUNT) {
        if (request_.GetPathPreference() == PathPreference::primaryCellular) {
            bool ret = GetPrimaryCellularInterface(curl, netList, interfaceName, netId);
            return ret;
        } else if (request_.GetPathPreference() == PathPreference::secondaryCellular) {
            bool ret = GetSecondaryCellularInterface(curl, netList, interfaceName, netId);
            return ret;
        }
    }
    return false;
}

bool HttpClientTask::SetInterface(CURL *curl)
{
    if (curl == nullptr) {
        return false;
    }
    std::string interfaceName;
    int32_t netId;
    bool ret = GetInterfaceName(curl, interfaceName, netId);
    if (ret && !interfaceName.empty() && netId >= MIN_NON_SYSTEM_NETID) {
        NETSTACK_LOGI("PathPreference: SetInterface, interfaceName:%{public}s, netId:%{public}d",
            interfaceName.c_str(), netId);
        bool ipv6Enable = NetSysIsIpv6Enable(netId);
        bool ipv4Enable = NetSysIsIpv4Enable(netId);
        if (!ipv6Enable) {
            NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_IPRESOLVE, CURL_IPRESOLVE_V4);
        } else if (!ipv4Enable) {
            NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_IPRESOLVE, CURL_IPRESOLVE_V6);
        }
#ifdef HTTP_HANDOVER_FEATURE
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_OHOS_SOCKET_BIND_NET_ID, netId);
#endif
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_INTERFACE, interfaceName.c_str());
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_DNS_INTERFACE, interfaceName.c_str());
        return true;
    }
    return false;
}
#endif

bool HttpClientTask::GetRequestBody()
{
    auto extraDataStr = request_.GetExtraData().data;
    if (extraDataStr.empty()) {
        return false;
    }
    request_.SetBody(extraDataStr.c_str(), extraDataStr.size());
    return true;
}

void HttpClientTask::ProcessResponseExpectType()
{
    if (request_.GetExpectDataType() != HttpDataType::NO_DATA_TYPE) {
        response_.SetExpectDataType(request_.GetExpectDataType());
        return;
    }
    auto contentType = CommonUtils::ToLower(const_cast<std::map<std::string, std::string> &>(
        response_.GetHeaders())[HttpConstant::HTTP_CONTENT_TYPE]);
    if (contentType.find(HttpConstant::HTTP_CONTENT_TYPE_OCTET_STREAM) != std::string::npos ||
        contentType.find(HttpConstant::HTTP_CONTENT_TYPE_IMAGE) != std::string::npos) {
        response_.SetExpectDataType(HttpDataType::ARRAY_BUFFER);
        return;
    }
    response_.SetExpectDataType(HttpDataType::STRING);
}

bool HttpClientTask::SetCertPinnerOption(CURL *handle)
{
    auto certPIN = request_.GetCertificatePinning();
    if (certPIN.empty()) {
        NETSTACK_LOGD("CertificatePinning is empty");
        return true;
    }
    NETSTACK_CURL_EASY_SET_OPTION(handle, CURLOPT_PINNEDPUBLICKEY, certPIN.c_str());
    return true;
}

#if ENABLE_HTTP_GLOBAL_INTERCEPT
bool HttpClientTask::ConvertRequestContextToInterceptorReq(std::shared_ptr<OH_Http_Interceptor_Request> &req)
{
    if (req == nullptr) {
        NETSTACK_LOGE("Convert failed: req is null");
        return false;
    }

    if (!request_.GetURL().empty()) {
        req->url.buffer = CommonUtils::MallocCString(request_.GetURL());
        req->url.length = request_.GetURL().length();
    }
    if (!request_.GetMethod().empty()) {
        req->method.buffer = CommonUtils::MallocCString(request_.GetMethod());
        req->method.length = request_.GetMethod().length();
    }
    if (!request_.GetBody().empty()) {
        req->body.buffer = CommonUtils::MallocCString(request_.GetBody());
        req->body.length = request_.GetBody().length();
    }
    std::map<std::string, std::string> headers;
    headers = request_.GetHeaders();
    if (!headers.empty()) {
        curl_slist *curlHeaderList_ = nullptr;
        for (const auto &header : headers) {
            std::string headerStr;
            if (!header.second.empty()) {
                headerStr = header.first + HttpConstant::HTTP_HEADER_SEPARATOR + header.second;
            } else {
                headerStr = header.first + HttpConstant::HTTP_HEADER_BLANK_SEPARATOR;
            }
            curlHeaderList_ = curl_slist_append(curlHeaderList_, headerStr.c_str());
        }
        req->headers = curlHeaderList_;
    }
    return true;
}

bool HttpClientTask::ConvertInterceptorReqToRequestContext(std::shared_ptr<OH_Http_Interceptor_Request> &req)
{
    if (req == nullptr) {
        NETSTACK_LOGE("Convert failed: req is null");
        return false;
    }
    if (req->url.buffer != nullptr && req->url.length > 0) {
        request_.SetURL(std::string(req->url.buffer, req->url.length));
    }
    if (req->method.buffer != nullptr && req->method.length > 0) {
        request_.SetMethod(std::string(req->method.buffer, req->method.length));
    }
    if (req->body.buffer != nullptr && req->body.length > 0) {
        request_.ReplaceBody(req->body.buffer, req->body.length);
    }
    std::string rawHeader;
    OH_Http_Interceptor_Headers *headers = req->headers;
    while (headers != nullptr) {
        if (headers->data) {
            rawHeader += headers->data;
            rawHeader += HttpConstant::HTTP_LINE_SEPARATOR;
        }
        headers = headers->next;
    }
    request_.SetRawHeader(rawHeader);
    request_.ClearHeaderCache();
    request_.ParseHeaders();
    SetCurlOptions();
    return true;
}

bool HttpClientTask::GlobalRequestInterceptorCheck()
{
    if (!OHOS::NetStack::HttpInterceptor::HttpInterceptorMgr::GetInstance().HasEnabledRequestInterceptor()) {
        return true;
    }

    std::shared_ptr<OH_Http_Interceptor_Request> req =
        OHOS::NetStack::HttpInterceptor::HttpInterceptorMgr::GetInstance().CreateHttpInterceptorRequest();
    bool isModified = false;
    if (!ConvertRequestContextToInterceptorReq(req)) {
        NETSTACK_LOGE("Convert RequestContext to InterceptorReq failed taskId = %{public}d", taskId_);
        return false;
    }
    if (OHOS::NetStack::HttpInterceptor::HttpInterceptorMgr::GetInstance().IteratorRequestInterceptor(
        req, isModified) == OH_ABORT) {
        NETSTACK_LOGI("IteratorRequestInterceptor return ABORT taskId = %{public}d", taskId_);
        return false;
    }
    if (isModified) {
        NETSTACK_LOGI("Request interceptor modified the request, taskId = %{public}d", taskId_);
        if (!ConvertInterceptorReqToRequestContext(req)) {
            NETSTACK_LOGE("Restore InterceptorReq to RequestContext failed taskId = %{public}d", taskId_);
            return false;
        }
    }
    return true;
}

bool HttpClientTask::ConvertResponseContextToInterceptorResp(std::shared_ptr<OH_Http_Interceptor_Response> &resp)
{
    if (resp == nullptr) {
        NETSTACK_LOGE("Convert failed: resp is null");
        return false;
    }

    if (!response_.GetResult().empty()) {
        resp->body.buffer = CommonUtils::MallocCString(response_.GetResult());
        resp->body.length = response_.GetResult().length();
    }

    resp->responseCode = static_cast<Http_ResponseCode>(response_.GetResponseCode());
    if (!response_.GetHeader().empty() || !response_.GetCookies().empty()) {
        struct curl_slist *header = nullptr;
        auto vec = CommonUtils::Split(response_.GetRawHeader(), HttpConstant::HTTP_LINE_SEPARATOR);
        std::for_each(vec.begin(), vec.end(), [&header](const std::string &s) {
            if (!s.empty()) {
                header = curl_slist_append(header, s.c_str());
            }
        });
        resp->headers = reinterpret_cast<OH_Http_Interceptor_Headers *>(header);
    }

    auto performanceInfo = response_.GetPerformanceTiming();
    resp->performanceTiming = {
        .dnsTiming = performanceInfo.dnsTiming,
        .tcpTiming = performanceInfo.connectTiming,
        .tlsTiming = performanceInfo.tlsTiming,
        .firstSendTiming = performanceInfo.firstSendTiming,
        .firstReceiveTiming = performanceInfo.firstReceiveTiming,
        .totalFinishTiming = performanceInfo.totalTiming,
        .redirectTiming = performanceInfo.redirectTiming,
    };

    RegisterHttpInterceptorSnapshot(taskId_, curlHandle_, resp.get());
    return true;
}

bool HttpClientTask::ConvertInterceptorRespToResponseContext(std::shared_ptr<OH_Http_Interceptor_Response> &resp)
{
    if (resp == nullptr) {
        NETSTACK_LOGE("Convert failed: resp is null");
        return false;
    }

    if (resp->body.buffer != NULL && resp->body.length > 0) {
        response_.SetResult(std::string(resp->body.buffer, resp->body.length));
    }
    response_.SetResponseCode(static_cast<ResponseCode>(resp->responseCode));
    std::string rawHeader;
    OH_Http_Interceptor_Headers *headers = resp->headers;
    while (headers != nullptr) {
        if (headers->data) {
            rawHeader += headers->data;
            rawHeader += HttpConstant::HTTP_LINE_SEPARATOR;
        }
        headers = headers->next;
    }
    response_.SetRawHeader(rawHeader);
    response_.ClearHeaderCache();
    response_.ParseHeaders();
    return true;
}

bool HttpClientTask::GlobalResponseInterceptorCheck()
{
    if (!OHOS::NetStack::HttpInterceptor::HttpInterceptorMgr::GetInstance().HasEnabledResponseInterceptor()) {
        return true;
    }
    std::shared_ptr<OH_Http_Interceptor_Response> resp =
        OHOS::NetStack::HttpInterceptor::HttpInterceptorMgr::GetInstance().CreateHttpInterceptorResponse();
    std::shared_ptr<OH_Http_Interceptor_Request> req =
        OHOS::NetStack::HttpInterceptor::HttpInterceptorMgr::GetInstance().CreateHttpInterceptorRequest();
    if (!ConvertResponseContextToInterceptorResp(resp)) {
        NETSTACK_LOGE("Convert RequestContext to InterceptorReq failed taskId = %{public}d", taskId_);
        return false;
    }
    if (!ConvertRequestContextToInterceptorReq(req)) {
        NETSTACK_LOGE("Convert RequestContext to request snapshot failed taskId = %{public}d", taskId_);
        return false;
    }
    bool isModified = false;
    auto result = OHOS::NetStack::HttpInterceptor::HttpInterceptorMgr::GetInstance().IteratorResponseInterceptor(
        resp, isModified, OH_TYPE_MODIFY_NETWORK_KIT, false, req);
    if (isModified) {
        NETSTACK_LOGI("Response interceptor modified the response, taskId = %{public}d", taskId_);
        if (!ConvertInterceptorRespToResponseContext(resp)) {
            NETSTACK_LOGE("Restore InterceptorReq to RequestContext failed taskId = %{public}d", taskId_);
            return false;
        }
    }
    return result == OH_CONTINUE ? true : false;
}
#endif

static void CurlShareLock(CURL *, curl_lock_data, curl_lock_access, void *userData)
{
    auto handle = static_cast<CookieShareHandle *>(userData);
    if (handle == nullptr) {
        NETSTACK_LOGE("CurlShareLock handle is null");
        return;
    }
    handle->GetMutex().lock();
}

static void CurlShareUnlock(CURL *, curl_lock_data, void *userData)
{
    auto handle = static_cast<CookieShareHandle *>(userData);
    if (handle == nullptr) {
        NETSTACK_LOGE("CurlShareUnlock handle is null");
        return;
    }
    handle->GetMutex().unlock();
}

CookieShareHandle::CookieShareHandle() : handle_(curl_share_init())
{
    if (handle_ == nullptr) {
        NETSTACK_LOGE("CookieShareHandle: failed to init curl share");
        return;
    }
    auto setShareOption = [this](CURLSHoption option, auto value) {
        auto result = curl_share_setopt(handle_, option, value);
        if (result != CURLSHE_OK) {
            NETSTACK_LOGE("CookieShareHandle: curl_share_setopt failed, option=%{public}d, result=%{public}d",
                option, result);
            return false;
        }
        return true;
    };
    if (!setShareOption(CURLSHOPT_USERDATA, this) ||
        !setShareOption(CURLSHOPT_LOCKFUNC, CurlShareLock) ||
        !setShareOption(CURLSHOPT_UNLOCKFUNC, CurlShareUnlock) ||
        !setShareOption(CURLSHOPT_SHARE, CURL_LOCK_DATA_COOKIE)) {
        curl_share_cleanup(handle_);
        handle_ = nullptr;
    }
}

CookieShareHandle::~CookieShareHandle()
{
    if (handle_ != nullptr) {
        auto result = curl_share_cleanup(handle_);
        if (result != CURLSHE_OK) {
            NETSTACK_LOGE("CookieShareHandle: curl_share_cleanup failed, result=%{public}d", result);
        }
        handle_ = nullptr;
    }
}

std::mutex &CookieShareHandle::GetMutex()
{
    return mutex_;
}

std::shared_ptr<CookieShareHandle> CreateCookieShareHandle()
{
    auto shareHandle = std::make_shared<CookieShareHandle>();
    if (shareHandle->Get() == nullptr) {
        return nullptr;
    }
    return shareHandle;
}

void HttpClientTask::SetCookieShareHandle(std::shared_ptr<CookieShareHandle> shareHandle)
{
    cookieShareHandle_ = shareHandle;
    if (curlHandle_ == nullptr || shareHandle == nullptr || shareHandle->Get() == nullptr) {
        return;
    }
    CURLcode result = curl_easy_setopt(curlHandle_, CURLOPT_SHARE, shareHandle->Get());
    if (result != CURLE_OK) {
        error_.SetCURLResult(result);
        NETSTACK_LOGE("Failed to set CURLOPT_SHARE: %{public}s", curl_easy_strerror(result));
    }
}
} // namespace HttpClient
} // namespace NetStack
} // namespace OHOS
