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

#include <iostream>
#include <vector>
#include <algorithm>
#include <cctype>

#include "http_client_request.h"
#include "http_client_constant.h"
#include "netstack_common_utils.h"
#include "netstack_log.h"
#include "curl/curl.h"

namespace OHOS {
namespace NetStack {
namespace HttpClient {
static constexpr const uint32_t HTTP_MIN_PRIORITY = 1;
static constexpr const uint32_t HTTP_DEFAULT_PRIORITY = 500;
static constexpr const uint32_t HTTP_MAX_PRIORITY = 1000;
static constexpr const uint32_t HTTP_DEFAULT_RANGE = 0;
static constexpr const uint32_t HTTP_DEFAULT_MAX_REDIRECTS = 30;

HttpClientRequest::HttpClientRequest()
    : method_(HttpConstant::HTTP_METHOD_GET),
      timeout_(HttpConstant::DEFAULT_READ_TIMEOUT),
      connectTimeout_(HttpConstant::DEFAULT_CONNECT_TIMEOUT),
      protocol_(HttpProtocol::HTTP_NONE),
      proxyType_(HttpProxyType::NOT_USE),
      priority_(HTTP_DEFAULT_PRIORITY),
      resumeFrom_(HTTP_DEFAULT_RANGE),
      resumeTo_(HTTP_DEFAULT_RANGE),
      sslType_(SslType::TLS),
      maxLimit_(HttpConstant::MAX_DATA_LIMIT),
      usingCache_(false),
      dataType_(HttpDataType::NO_DATA_TYPE),
      maxRedirects_(HTTP_DEFAULT_MAX_REDIRECTS),
      followRedirectPostToGet_(false),
      reuseConnections_(true),
      inactivityMs_(0),
      bodyOrQueryConfigured_(false),
      pathPreference_(PathPreference::autoPath),
      partialChain_(-1)
{
    extraData_.dataType = HttpDataType::NO_DATA_TYPE;
    queryParams_.dataType = HttpDataType::NO_DATA_TYPE;
}

void HttpClientRequest::SetURL(const std::string &url)
{
    url_ = url;
}

void HttpClientRequest::SetHeader(const std::string &key, const std::string &val)
{
    headers_[CommonUtils::ToLower(key)] = val;
}

bool HttpClientRequest::MethodForGet(const std::string &method)
{
    return (method == HttpConstant::HTTP_METHOD_HEAD || method == HttpConstant::HTTP_METHOD_OPTIONS ||
            method == HttpConstant::HTTP_METHOD_TRACE || method == HttpConstant::HTTP_METHOD_GET ||
            method == HttpConstant::HTTP_METHOD_CONNECT);
}

bool HttpClientRequest::MethodForPost(const std::string &method)
{
    return (method == HttpConstant::HTTP_METHOD_POST || method == HttpConstant::HTTP_METHOD_PUT ||
            method == HttpConstant::HTTP_METHOD_DELETE || method == HttpConstant::HTTP_METHOD_PATCH);
}

void HttpClientRequest::SetMethod(const std::string &method)
{
    if (!MethodForGet(method) && !MethodForPost(method) && !method.empty()) {
        NETSTACK_LOGE("HttpClientRequest::SetMethod method %{public}s not supported", method.c_str());
        return;
    }

    method_ = method;
}

void HttpClientRequest::SetBody(const void *data, size_t length)
{
    body_.append(static_cast<const char *>(data), length);
}

void HttpClientRequest::ReplaceBody(const void *data, size_t length)
{
    body_.assign(static_cast<const char *>(data), length);
}

void HttpClientRequest::SetTimeout(unsigned int timeout)
{
    timeout_ = timeout;
}

void HttpClientRequest::SetConnectTimeout(unsigned int timeout)
{
    connectTimeout_ = timeout;
}

void HttpClientRequest::SetLowSpeedLimit(uint32_t limit)
{
    lowSpeedLimit_ = std::min(limit, static_cast<uint32_t>(INT32_MAX));
}

void HttpClientRequest::SetLowSpeedTime(uint32_t time)
{
    lowSpeedTime_ = std::min(time, static_cast<uint32_t>(INT32_MAX));
}

uint32_t HttpClientRequest::GetLowSpeedLimit() const
{
    return lowSpeedLimit_;
}

uint32_t HttpClientRequest::GetLowSpeedTime() const
{
    return lowSpeedTime_;
}

void HttpClientRequest::SetHttpProtocol(HttpProtocol protocol)
{
    protocol_ = protocol;
}

void HttpClientRequest::SetHttpProxyType(HttpProxyType type)
{
    proxyType_ = type;
}

void HttpClientRequest::SetMaxLimit(uint32_t maxLimit)
{
    if (maxLimit > HttpConstant::MAX_LIMIT) {
        NETSTACK_LOGD("maxLimit setting exceeds the maximum limit, use max limit");
        maxLimit_ = HttpConstant::MAX_LIMIT;
        return;
    }
    maxLimit_ = maxLimit;
}

void HttpClientRequest::SetCaPath(const std::string &path)
{
    if (path.empty()) {
        NETSTACK_LOGE("HttpClientRequest::SetCaPath path is empty");
        return;
    }
    caPath_ = path;
}

void HttpClientRequest::SetCertsPath(std::vector<std::string> &&certPathList, const std::string &certFile)
{
    certsPath_.certPathList = std::move(certPathList);
    certsPath_.certFile = certFile;
}

void HttpClientRequest::SetPriority(unsigned int priority)
{
    if (priority < HTTP_MIN_PRIORITY || priority > HTTP_MAX_PRIORITY) {
        NETSTACK_LOGE("HttpClientRequest::SetPriority priority %{public}d is invalid", priority);
        return;
    }
    priority_ = priority;
}

const std::string &HttpClientRequest::GetURL() const
{
    return url_;
}

const std::string &HttpClientRequest::GetMethod() const
{
    return method_;
}

const std::string &HttpClientRequest::GetBody() const
{
    return body_;
}

const std::map<std::string, std::string> &HttpClientRequest::GetHeaders() const
{
    return headers_;
}

void HttpClientRequest::SetRawHeader(const std::string &header)
{
    rawHeader_ = header;
}

const std::string &HttpClientRequest::GetRawHeader() const
{
    return rawHeader_;
}

void HttpClientRequest::ParseHeaders()
{
    std::vector<std::string> vec = CommonUtils::Split(rawHeader_, HttpConstant::HTTP_LINE_SEPARATOR);
    for (const auto &header : vec) {
        if (CommonUtils::Strip(header).empty()) {
            continue;
        }
        auto index = header.find(HttpConstant::HTTP_HEADER_SEPARATOR);
        if (index == std::string::npos) {
            headers_[CommonUtils::Strip(header)] = "";
            NETSTACK_LOGD("HEAD: %{public}s", CommonUtils::Strip(header).c_str());
            continue;
        }
        headers_[CommonUtils::ToLower(CommonUtils::Strip(header.substr(0, index)))] =
            CommonUtils::Strip(header.substr(index + 1));
    }
}

void HttpClientRequest::ClearHeaderCache()
{
    headers_.clear();
}

unsigned int HttpClientRequest::GetTimeout()
{
    return timeout_;
}

unsigned int HttpClientRequest::GetConnectTimeout()
{
    return connectTimeout_;
}

HttpProtocol HttpClientRequest::GetHttpProtocol()
{
    return protocol_;
}

HttpProxyType HttpClientRequest::GetHttpProxyType()
{
    return proxyType_;
}

const std::string &HttpClientRequest::GetCaPath()
{
    return caPath_;
}

const CertsPath &HttpClientRequest::GetCertsPath()
{
    return certsPath_;
}

uint32_t HttpClientRequest::GetPriority() const
{
    return priority_;
}

uint32_t HttpClientRequest::GetMaxLimit() const
{
    return maxLimit_;
}

void HttpClientRequest::SetHttpProxy(const HttpProxy &proxy)
{
    proxy_.host = proxy.host;
    proxy_.port = proxy.port;
    proxy_.exclusions = proxy.exclusions;
    proxy_.username.assign(proxy.username);
    proxy_.password.assign(proxy.password);
    proxy_.tunnel = proxy.tunnel;
}

const HttpProxy &HttpClientRequest::GetHttpProxy() const
{
    return proxy_;
}

void HttpClientRequest::SetRequestTime(const std::string &time)
{
    requestTime_ = time;
}

const std::string &HttpClientRequest::GetRequestTime() const
{
    return requestTime_;
}

void HttpClientRequest::SetResumeFrom(int64_t resumeFrom)
{
    if (resumeFrom >= MIN_RESUM_NUMBER && resumeFrom <= MAX_RESUM_NUMBER) {
        resumeFrom_ = resumeFrom;
    }
}

void HttpClientRequest::SetResumeTo(int64_t resumeTo)
{
    if (resumeTo >= MIN_RESUM_NUMBER && resumeTo <= MAX_RESUM_NUMBER) {
        resumeTo_ = resumeTo;
    }
}

int64_t HttpClientRequest::GetResumeFrom() const
{
    return resumeFrom_;
}

int64_t HttpClientRequest::GetResumeTo() const
{
    return resumeTo_;
}

void HttpClientRequest::SetClientCert(const HttpClientCert &clientCert)
{
    clientCert_ = clientCert;
}

const HttpClientCert &HttpClientRequest::GetClientCert() const
{
    return clientCert_;
}

void HttpClientRequest::SetAddressFamily(const std::string &addressFamily)
{
    addressFamily_ = addressFamily;
}

const std::string &HttpClientRequest::GetAddressFamily() const
{
    return addressFamily_;
}

void HttpClientRequest::SetSslType(SslType sslType)
{
    sslType_ = sslType;
}

const SslType &HttpClientRequest::GetSslType() const
{
    return sslType_;
}

void HttpClientRequest::SetClientEncCert(const HttpClientCert &clientEncCert)
{
    clientEncCert_ = clientEncCert;
}

const HttpClientCert &HttpClientRequest::GetClientEncCert() const
{
    return clientEncCert_;
}

void HttpClientRequest::SetUsingCache(bool usingCache)
{
    usingCache_ = usingCache;
}

void HttpClientRequest::SetDNSOverHttps(const std::string &dnsOverHttps)
{
    dnsOverHttps_ = dnsOverHttps;
}

void HttpClientRequest::SetRemoteValidation(const std::string &remoteValidation)
{
    remoteValidation_ = remoteValidation;

    if (remoteValidation == "skip") {
        NETSTACK_LOGI("set remoteValidation skip");
        SetCanSkipCertVerifyFlag(true);
    } else if (remoteValidation != "system") {
        remoteValidation_ = "";
        NETSTACK_LOGE("remoteValidation config error");
    }
}

void HttpClientRequest::SetCanSkipCertVerifyFlag(bool canCertVerify)
{
    canSkipCertVerify_ = canCertVerify;
}

void HttpClientRequest::SetValidationCallback(const ValidationCallback &validationCallback)
{
    validationCallback_ = validationCallback;
}

void HttpClientRequest::SetTLSOptions(const TlsOption &tlsOptions)
{
    tlsOptions_ = tlsOptions;
}

void HttpClientRequest::SetExtraData(const EscapedData& extraData)
{
    extraData_ = extraData;
}

void HttpClientRequest::SetExpectDataType(HttpDataType dataType)
{
    if (dataType != HttpDataType::STRING && dataType != HttpDataType::ARRAY_BUFFER &&
        dataType != HttpDataType::OBJECT) {
        return;
    }
    dataType_ = dataType;
}

void HttpClientRequest::SetDNSServers(const std::vector<std::string>& dnsServers)
{
    dnsServers_ = dnsServers;
}

void HttpClientRequest::AddMultiFormData(const HttpMultiFormData& data)
{
    multiFormDataList_.emplace_back(data);
}

void HttpClientRequest::SetServerAuthentication(const HttpServerAuthentication& server_auth)
{
    serverAuth_ = server_auth;
}

bool HttpClientRequest::GetUsingCache() const
{
    return usingCache_;
}

const std::string& HttpClientRequest::GetDNSOverHttps() const
{
    return dnsOverHttps_;
}

const std::string& HttpClientRequest::GetRemoteValidation() const
{
    return remoteValidation_;
}

bool HttpClientRequest::GetCanSkipCertVerifyFlag() const
{
    return canSkipCertVerify_;
}

const ValidationCallback& HttpClientRequest::GetValidationCallback() const
{
    return validationCallback_;
}

const TlsOption& HttpClientRequest::GetTLSOptions() const
{
    return tlsOptions_;
}

const EscapedData& HttpClientRequest::GetExtraData() const
{
    return extraData_;
}

HttpDataType HttpClientRequest::GetExpectDataType() const
{
    return dataType_;
}

const std::vector<std::string>& HttpClientRequest::GetDNSServers() const
{
    return dnsServers_;
}

const std::vector<HttpMultiFormData>& HttpClientRequest::GetMultiFormDataList() const
{
    return multiFormDataList_;
}

const HttpServerAuthentication& HttpClientRequest::GetServerAuthentication() const
{
    return serverAuth_;
}

uint32_t HttpClientRequest::GetHttpVersion()
{
    if (protocol_ == HttpProtocol::HTTP3) {
        NETSTACK_LOGD("CURL_HTTP_VERSION_3");
        return CURL_HTTP_VERSION_3;
    }
    if (protocol_ == HttpProtocol::HTTP2) {
        NETSTACK_LOGD("CURL_HTTP_VERSION_2_0");
        return CURL_HTTP_VERSION_2_0;
    }
    if (protocol_ == HttpProtocol::HTTP1_1) {
        NETSTACK_LOGD("CURL_HTTP_VERSION_1_1");
        return CURL_HTTP_VERSION_1_1;
    }
    return CURL_HTTP_VERSION_NONE;
}

void HttpClientRequest::SetCertificatePinning(const HttpClient::SecureData &certPIN)
{
    certificatePinning_ = certPIN;
}

const HttpClient::SecureData& HttpClientRequest::GetCertificatePinning() const
{
    return certificatePinning_;
}

void HttpClientRequest::SetMaxRedirects(uint32_t maxRedirects)
{
    maxRedirects_ = maxRedirects;
}

uint32_t HttpClientRequest::GetMaxRedirects() const
{
    return maxRedirects_;
}

void HttpClientRequest::SetFollowRedirectPostToGet(bool followRedirectPostToGet)
{
    followRedirectPostToGet_ = followRedirectPostToGet;
}

bool HttpClientRequest::GetFollowRedirectPostToGet() const
{
    return followRedirectPostToGet_;
}

void HttpClientRequest::SetSniHostName(const std::string &sniHostName)
{
    sniHostName_ = sniHostName;
}

const std::string &HttpClientRequest::GetSniHostName() const
{
    return sniHostName_;
}

void HttpClientRequest::SetEnableCertRevocationCheck(bool enable)
{
    enableCertRevocationCheck_ = enable;
}

bool HttpClientRequest::GetEnableCertRevocationCheck() const
{
    return enableCertRevocationCheck_;
}

void HttpClientRequest::SetSslServerHostnameVerification(bool sslServerHostnameVerification)
{
    sslServerHostnameVerification_ = sslServerHostnameVerification;
}

bool HttpClientRequest::GetSslServerHostnameVerification() const
{
    return sslServerHostnameVerification_;
}

void HttpClientRequest::SetReuseConnections(bool reuseConnections)
{
    reuseConnections_ = reuseConnections;
}

bool HttpClientRequest::GetReuseConnections() const
{
    return reuseConnections_;
}

void HttpClientRequest::SetInactivityMs(uint32_t inactivityMs)
{
    inactivityMs_ = inactivityMs;
}

uint32_t HttpClientRequest::GetInactivityMs() const
{
    return inactivityMs_;
}

void HttpClientRequest::SetBodyOrQueryConfigured(bool bodyOrQueryConfigured)
{
    bodyOrQueryConfigured_ = bodyOrQueryConfigured;
}

bool HttpClientRequest::GetBodyOrQueryConfigured() const
{
    return bodyOrQueryConfigured_;
}

void HttpClientRequest::SetCaData(const std::string &caData)
{
    caData_ = caData;
}

const std::string &HttpClientRequest::GetCaData() const
{
    return caData_;
}

void HttpClientRequest::SetPathPreference(PathPreference pathPreference)
{
    pathPreference_ = pathPreference;
}

PathPreference HttpClientRequest::GetPathPreference() const
{
    return pathPreference_;
}

void HttpClientRequest::SetSocks5Proxy(const Socks5Proxy &socks5Proxy)
{
    socks5Proxy_.host = socks5Proxy.host;
    socks5Proxy_.port = socks5Proxy.port;
    socks5Proxy_.username.assign(socks5Proxy.username);
    socks5Proxy_.password.assign(socks5Proxy.password);
    socks5Proxy_.dnsStrategy = socks5Proxy.dnsStrategy;
    socks5Proxy_.exclusionList = socks5Proxy.exclusionList;
}

const Socks5Proxy &HttpClientRequest::GetSocks5Proxy() const
{
    return socks5Proxy_;
}

void HttpClientRequest::SetPartialChain(bool partialChain)
{
    partialChain_ = partialChain ? 1 : 0;
}

int HttpClientRequest::GetPartialChain() const
{
    return partialChain_;
}

void HttpClientRequest::SetPinnedPubkey(const std::string &pubkey)
{
    pinnedPubkey_ = pubkey;
}

std::string HttpClientRequest::GetPinnedPubkey() const
{
    return pinnedPubkey_;
}

void HttpClientRequest::SetQueryParams(const EscapedData &queryParams)
{
    queryParams_ = queryParams;
}

const EscapedData &HttpClientRequest::GetQueryParams() const
{
    return queryParams_;
}

void HttpClientRequest::SetEnableAutoCookie(bool enable)
{
    enableAutoCookie_ = enable;
}

bool HttpClientRequest::GetEnableAutoCookie() const
{
    return enableAutoCookie_;
}
} // namespace HttpClient
} // namespace NetStack
} // namespace OHOS
