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

#include "http_exec.h"
#include "curl/curl.h"
#include "request_context.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <future>
#include <iterator>
#include <memory>
#include <pthread.h>
#include <sstream>
#include <thread>
#include <unistd.h>
#ifdef HTTP_MULTIPATH_CERT_ENABLE
#include <openssl/ssl.h>
#include "cert_chain_verify_helper.h"
#endif
#ifdef HTTP_ONLY_VERIFY_ROOT_CA_ENABLE
#ifndef HTTP_MULTIPATH_CERT_ENABLE
#include <openssl/ssl.h>
#endif
#ifdef HTTP_CERT_REVOCATION_ENABLE
#include "cert_chain_validator.h"
#include "x509_certificate.h"
#include <openssl/x509_vfy.h>
#endif
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#endif
#if HAS_NETMANAGER_BASE
#include <netdb.h>
#endif

#ifdef HTTP_PROXY_ENABLE
#include "parameter.h"
#endif
#ifdef HAS_NETMANAGER_BASE
#include "http_proxy.h"
#include "net_conn_client.h"
#include "netsys_client.h"
#include "network_security_config.h"
#endif
#include "base64_utils.h"
#include "cache_proxy.h"
#include "constant.h"
#if HAS_NETMANAGER_BASE
#include "epoll_request_handler.h"
#endif
#include "event_list.h"
#if HAS_NETMANAGER_BASE
#include "hitrace_meter.h"
#include "netstack_hisysevent.h"
#endif
#include "hi_app_event_report.h"
#include "http_async_work.h"
#include "http_time.h"
#include "napi_utils.h"
#include "netstack_common_utils.h"
#include "netstack_log.h"
#include "secure_char.h"
#include "securec.h"
#include "trace_events.h"
#ifdef HTTP_HANDOVER_FEATURE
#include "http_handover_info.h"
#endif
#if ENABLE_HTTP_GLOBAL_INTERCEPT
#include "http_interceptor_mgr.h"
#endif
#ifdef HTTP_DEADFLOWRESET_FEATURE
static constexpr const long DEAD_FLOW_RESET_TIMEOUT = 20000; // ms
#endif
#include "http_utils.h"
#include "event_manager.h"

#define NETSTACK_CURL_EASY_SET_OPTION(handle, opt, data, asyncContext)                                   \
    do {                                                                                                 \
        CURLcode result = curl_easy_setopt(handle, opt, data);                                           \
        if (result != CURLE_OK) {                                                                        \
            const char *err = curl_easy_strerror(result);                                                \
            NETSTACK_LOGE("Failed to set option: %{public}s, %{public}s %{public}d", #opt, err, result); \
            (asyncContext)->SetErrorCode(result);                                                        \
            return false;                                                                                \
        }                                                                                                \
    } while (0)

namespace OHOS::NetStack::Http {
static constexpr uint64_t MILLISECONDS_PER_SECOND = 1000;
static constexpr uint64_t MAX_LOW_SPEED_TIME_SECONDS = INT32_MAX / 1000;

bool HttpExec::SetLowSpeedOption(CURL *curl, RequestContext *context)
{
    uint32_t lowSpeedLimit = context->options.GetLowSpeedLimit();
    uint32_t lowSpeedTime = context->options.GetLowSpeedTime();
    if (lowSpeedLimit > 0 && lowSpeedTime > 0) {
        uint64_t lowSpeedTimeSec = (static_cast<uint64_t>(lowSpeedTime) + MILLISECONDS_PER_SECOND - 1) /
            MILLISECONDS_PER_SECOND;
        if (lowSpeedTimeSec > MAX_LOW_SPEED_TIME_SECONDS) {
            NETSTACK_LOGD("lowSpeedTime setting exceeds the maximum supportable seconds, use maximum");
            lowSpeedTimeSec = MAX_LOW_SPEED_TIME_SECONDS;
        }
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_LOW_SPEED_LIMIT, static_cast<long>(lowSpeedLimit), context);
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_LOW_SPEED_TIME, static_cast<long>(lowSpeedTimeSec), context);
    } else if (lowSpeedLimit > 0 || lowSpeedTime > 0) {
        NETSTACK_LOGI("lowSpeedLimit and lowSpeedTime must both be greater than 0, low speed detection not enabled");
    }
    return true;
}

#ifdef USE_ARES
static constexpr const char *EXTENDINFO = "extendInfo";

class ExtResInfoNapiParser : public ExtResInfoParser {
public:
    ExtResInfoNapiParser(napi_env env, napi_value extendInfo) : env_(env), extendInfo_(extendInfo) {}

private:
    napi_env env_ = nullptr;
    napi_value extendInfo_ = nullptr;
    void SetErrorInfo(const std::string &key, const std::string &value) override;
};

void ExtResInfoNapiParser::SetErrorInfo(const std::string &key, const std::string &value)
{
    NapiUtils::SetStringPropertyUtf8(env_, extendInfo_, key, value);
}
#endif

static void AsyncWorkRequestInStreamCallback(napi_env env, napi_status status, void *data)
{
    if (status != napi_ok) {
        return;
    }
    std::unique_ptr<RequestContext, decltype(&RequestContextDeleter)> context(static_cast<RequestContext *>(data),
                                                                              RequestContextDeleter);
    auto closeScope = [env](napi_handle_scope scope) { NapiUtils::CloseScope(env, scope); };
    std::unique_ptr<napi_handle_scope__, decltype(closeScope)> scope(NapiUtils::OpenScope(env), closeScope);
    napi_value undefined = NapiUtils::GetUndefined(env);
    napi_value argv[EVENT_PARAM_TWO] = {nullptr};
    if (context->IsParseOK() && context->IsExecOK()) {
        context->EmitSharedManager(ON_DATA_END, std::make_pair(undefined, undefined));
        argv[EVENT_PARAM_ZERO] = undefined;
        argv[EVENT_PARAM_ONE] = HttpExec::RequestInStreamCallback(context.get());
        if (argv[EVENT_PARAM_ONE] == nullptr) {
            if (context->GetDeferred() != nullptr) {
                napi_value err = NapiUtils::CreateErrorMessage(env, context->GetErrorCode(),
                                                               context->GetErrorMessage());
                napi_reject_deferred(env, context->GetDeferred(), err != nullptr ? err : undefined);
            }
            return;
        }
    } else {
#ifdef USE_ARES
        ExtendResponseInfo info = context->extendInfo_;
        NETSTACK_LOGI(
        "extendInfo taskid=%{public}d, errCode:%{public}d, osErr:%{public}d, lastRecvErrno:%{public}ld"
        ", lastSendErrno:%{public}ld, sslErr:%{public}s, sslConnectErrno:%{public}ld, minTlsVersion:%{public}s"
        ", maxTlsVersion:%{public}s, ciphers:%{public}s, lastSslRecvErr:%{public}s, lastSslSendErr:%{public}s"
        ", dnsStatus:%{public}ld, dnsSockErr:%{public}d, dnsConnErr:%{public}d, tcpConnectErrno:%{public}ld"
        ", srcAddr:%{public}s, dstAddr:%{public}s, srcPort:%{public}d, dstPort:%{public}d"
        ", dlSpeed:%{public}ld, ulSpeed:%{public}ld, dlSize:%{public}ld, ulSize:%{public}ld"
        ", dnsDur:%{public}.3f, connectDur:%{public}.3f, tlsDur:%{public}.3f, firstSendDur:%{public}.3f"
        ", firstRecvDur:%{public}.3f, totalDur:%{public}.3f, redirectDur:%{public}.3f, certIssuerNames:%{public}s",
        context->GetTaskId(), context->GetErrorCode(), info->osErr, info->lastRecvErrno, info->lastSendErrno,
        info->sslErr.c_str(), info->sslConnectErrno, ConvertTlsVersionToString(info->minTlsVersion).c_str(),
        ConvertTlsVersionToString(info->maxTlsVersion).c_str(), CommonUtils::CombineStrings(info->ciphers, "|").c_str(),
        info->lastSslRecvErr.c_str(),info->lastSslSendErr.c_str(), info->dnsStatus, info->dnsSockErr,
        info->dnsConnErr, info->tcpConnectErrno, info->srcAddr.c_str(), info->dstAddr.c_str(), info->srcPort,
        info->dstPort, info->dlSpeed, info->ulSpeed, info->dlSize, info->ulSize, info->dnsDur, info->connectDur,
        info->tlsDur, info->firstSendDur, info->firstRecvDur, info->totalDur, info->redirectDur,
        CommonUtils::CombineStrings(info->certIssuerNames, "|").c_str());
        argv[EVENT_PARAM_ZERO] =
            HttpExec::CreateErrorMessageExt(env, context->GetErrorCode(), context->GetErrorMessage(),
                context->extendInfo_);
#else
        argv[EVENT_PARAM_ZERO] =
            NapiUtils::CreateErrorMessage(env, context->GetErrorCode(), context->GetErrorMessage());
#endif
        if (argv[EVENT_PARAM_ZERO] == nullptr) {
            if (context->GetDeferred() != nullptr) {
                napi_reject_deferred(env, context->GetDeferred(), undefined);
            }
            return;
        }

        argv[EVENT_PARAM_ONE] = undefined;
    }

    if (context->GetDeferred() != nullptr) {
        context->GetTrace().Finish();
        if (context->IsExecOK()) {
            napi_resolve_deferred(env, context->GetDeferred(), argv[EVENT_PARAM_ONE]);
        } else {
            napi_reject_deferred(env, context->GetDeferred(), argv[EVENT_PARAM_ZERO]);
        }
        return;
    }
    napi_value func = context->GetCallback();
    if (NapiUtils::GetValueType(env, func) == napi_function) {
        napi_call_function(env, undefined, func, EVENT_PARAM_TWO, argv, nullptr);
    }
}

#if HAS_NETMANAGER_BASE
#ifdef HTTP_DEADFLOWRESET_FEATURE
HttpDeadFlowInfo GetDeadFlowInfoCallback(void *opaqueData)
{
    auto context = static_cast<RequestContext *>(opaqueData);
    if (context == nullptr) {
        NETSTACK_LOGE("setDeadFlowInfoCallback context is nullptr, Error!");
        return {};
    }
    return context->GetHttpDeadFlowInfo();
};
#endif

void HttpExec::SetRequestInfoCallbacks(HttpOverCurl::TransferCallbacks &callbacks)
{
    static auto startedCallback = +[](CURL *easyHandle, void *opaqueData) {
        char *url = nullptr;
        curl_easy_getinfo(easyHandle, CURLINFO_EFFECTIVE_URL, &url);
        auto context = static_cast<RequestContext *>(opaqueData);  //
        context->GetTrace().Tracepoint(TraceEvents::QUEUE);
    };

    static auto responseCallback = +[](CURLMsg *curlMessage, void *opaqueData) {
        auto context = static_cast<RequestContext *>(opaqueData);
        context->GetTrace().Tracepoint(TraceEvents::NAPI_QUEUE);
        HttpExec::HandleCurlData(curlMessage, context);
    };
    callbacks.startedCallback = startedCallback;
    callbacks.doneCallback = responseCallback;

#ifdef HTTP_HANDOVER_FEATURE
    SetHandoverCallbacks(callbacks);
#endif
#ifdef HTTP_DEADFLOWRESET_FEATURE
    callbacks.getDeadFlowInfoCallback = GetDeadFlowInfoCallback;
#endif
}
#endif

#ifdef HTTP_HANDOVER_FEATURE
void HttpExec::SetHandoverCallbacks(HttpOverCurl::TransferCallbacks &callbacks)
{
    static auto handoverInfoCallback = +[](void *opaqueData) {
        HttpHandoverStackInfo httpHandoverStackInfo;
        auto context = static_cast<RequestContext *>(opaqueData);
        if (context == nullptr) {
            NETSTACK_LOGE("handoverInfoCallback context is nullptr, error!");
            return httpHandoverStackInfo;
        }
        httpHandoverStackInfo.taskId = context->GetTaskId();
        httpHandoverStackInfo.readTimeout = context->options.GetReadTimeout();
        httpHandoverStackInfo.connectTimeout = context->options.GetConnectTimeout();
        httpHandoverStackInfo.method = context->options.GetMethod();
        httpHandoverStackInfo.requestUrl = context->options.GetUrl();
        httpHandoverStackInfo.isInStream = context->IsRequestInStream();
        httpHandoverStackInfo.isSuccess = (context->IsParseOK() && context->IsExecOK());
        return httpHandoverStackInfo;
    };
    static auto setHandoverInfoCallback = +[](HttpHandoverInfo httpHandoverInfo, void *opaqueData) {
        auto context = static_cast<RequestContext *>(opaqueData);
        if (context == nullptr) {
            NETSTACK_LOGE("setHandoverInfoCallback context is nullptr, error!");
            return;
        }
        context->SetRequestHandoverInfo(httpHandoverInfo);
    };
    static auto resetResponseCallback = +[](void *opaqueData) {
        auto context = static_cast<RequestContext *>(opaqueData);
        if (context == nullptr) {
            NETSTACK_LOGE("resetResponseCallback context is nullptr, error!");
            return;
        }
        context->response.Reset();
    };
    callbacks.handoverInfoCallback = handoverInfoCallback;
    callbacks.setHandoverInfoCallback = setHandoverInfoCallback;
    callbacks.resetResponseCallback = resetResponseCallback;
}
#endif

void HttpExec::FinalResponseProcessing(RequestContext *requestContext)
{
    std::unique_ptr<RequestContext, decltype(&RequestContextDeleter)> context(requestContext, RequestContextDeleter);
    auto env = context->GetEnv();
    auto closeScope = [env](napi_handle_scope scope) { NapiUtils::CloseScope(env, scope); };
    std::unique_ptr<napi_handle_scope__, decltype(closeScope)> scope(NapiUtils::OpenScope(env), closeScope);
    napi_value argv[EVENT_PARAM_TWO] = { nullptr };
    if (context->IsParseOK() && context->IsExecOK()) {
        argv[EVENT_PARAM_ZERO] = NapiUtils::GetUndefined(env);
        argv[EVENT_PARAM_ONE] = HttpExec::RequestCallback(context.get());
        if (argv[EVENT_PARAM_ONE] == nullptr) {
            return;
        }
    } else {
#ifdef USE_ARES
        ExtendResponseInfo info = context->extendInfo_;
        NETSTACK_LOGI(
        "extendInfo taskid=%{public}d, errCode:%{public}d, osErr:%{public}d, lastRecvErrno:%{public}ld"
        ", lastSendErrno:%{public}ld, sslErr:%{public}s, sslConnectErrno:%{public}ld, minTlsVersion:%{public}s"
        ", maxTlsVersion:%{public}s, ciphers:%{public}s, lastSslRecvErr:%{public}s, lastSslSendErr:%{public}s"
        ", dnsStatus:%{public}ld, dnsSockErr:%{public}d, dnsConnErr:%{public}d, tcpConnectErrno:%{public}ld"
        ", srcAddr:%{public}s, dstAddr:%{public}s, srcPort:%{public}d, dstPort:%{public}d"
        ", dlSpeed:%{public}ld, ulSpeed:%{public}ld, dlSize:%{public}ld, ulSize:%{public}ld"
        ", dnsDur:%{public}.3f, connectDur:%{public}.3f, tlsDur:%{public}.3f, firstSendDur:%{public}.3f"
        ", firstRecvDur:%{public}.3f, totalDur:%{public}.3f, redirectDur:%{public}.3f, certIssuerNames:%{public}s",
        context->GetTaskId(), context->GetErrorCode(), info->osErr, info->lastRecvErrno, info->lastSendErrno,
        info->sslErr.c_str(), info->sslConnectErrno, ConvertTlsVersionToString(info->minTlsVersion).c_str(),
        ConvertTlsVersionToString(info->maxTlsVersion).c_str(), CommonUtils::CombineStrings(info->ciphers, "|").c_str(),
        info->lastSslRecvErr.c_str(),info->lastSslSendErr.c_str(), info->dnsStatus, info->dnsSockErr,
        info->dnsConnErr, info->tcpConnectErrno, info->srcAddr.c_str(), info->dstAddr.c_str(), info->srcPort,
        info->dstPort, info->dlSpeed, info->ulSpeed, info->dlSize, info->ulSize, info->dnsDur, info->connectDur,
        info->tlsDur, info->firstSendDur, info->firstRecvDur, info->totalDur, info->redirectDur,
        CommonUtils::CombineStrings(info->certIssuerNames, "|").c_str());
        argv[EVENT_PARAM_ZERO] =
            HttpExec::CreateErrorMessageExt(env, context->GetErrorCode(), context->GetErrorMessage(),
                context->extendInfo_);
#else
        argv[EVENT_PARAM_ZERO] =
            NapiUtils::CreateErrorMessage(env, context->GetErrorCode(), context->GetErrorMessage());
#endif
        if (argv[EVENT_PARAM_ZERO] == nullptr) {
            return;
        }

        argv[EVENT_PARAM_ONE] = NapiUtils::GetUndefined(env);
    }
    napi_value undefined = NapiUtils::GetUndefined(env);
    if (context->GetDeferred() != nullptr) {
        context->GetTrace().Finish();
        if (context->IsExecOK()) {
            napi_resolve_deferred(env, context->GetDeferred(), argv[EVENT_PARAM_ONE]);
        } else {
            napi_reject_deferred(env, context->GetDeferred(), argv[EVENT_PARAM_ZERO]);
        }
        return;
    }
    napi_value func = context->GetCallback();
    if (NapiUtils::GetValueType(env, func) == napi_function) {
        napi_call_function(env, undefined, func, EVENT_PARAM_TWO, argv, nullptr);
    }
}

void HttpExec::AsyncWorkRequestCallback(napi_env env, napi_status status, void *data)
{
    if (status != napi_ok) {
        return;
    }
    if (!data) {
        return;
    }
    auto context = reinterpret_cast<RequestContext *>(data);
    if (context->magicNumber_ != MAGIC_NUMBER) {
        return;
    }
    auto handleFinalResponseProcessing = std::bind(FinalResponseProcessing, context);
#if ENABLE_HTTP_INTERCEPT
    if (HttpInterceptor::FinalResponseInterceptorCallback(context, handleFinalResponseProcessing)) {
        return;
    }
#endif
    handleFinalResponseProcessing();
}

#ifdef USE_ARES
void HttpExec::GetTlsVersionFromOption(const HttpRequestOptions options, ExtendResponseInfo &extendInfo)
{
    const auto &tlsOption = options.GetTlsOption();
    extendInfo->minTlsVersion = tlsOption.tlsVersionMin;
    extendInfo->maxTlsVersion = tlsOption.tlsVersionMax;
}

void HttpExec::GetExtendInfoFromCurl(CURL *curl, ExtendResponseInfo &extendInfo)
{
    if (curl == nullptr) {
        return;
    }
    GetOsErrInfoFromCurl(curl, extendInfo);
    GetTlsInfoFromCurl(curl, extendInfo);
    GetDnsInfoFromCurl(curl, extendInfo);
    GetSrcAndDstInfoFromCurl(curl, extendInfo);
    GetTcpInfoFromCurl(curl, extendInfo);
    GetTcpConnectInfoFromCurl(curl, extendInfo);
    GetPerfInfoFromCurl(curl, extendInfo);
    GetTimeInfoFromCurl(curl, extendInfo);
}

void HttpExec::GetOsErrInfoFromCurl(CURL *curl, ExtendResponseInfo &extendInfo)
{
    if (curl == nullptr) {
        return;
    }
    long osErr = 0;
    auto resultForOSerr = curl_easy_getinfo(curl, CURLINFO_OS_ERRNO, &osErr);
    if (resultForOSerr != CURLE_OK) {
        NETSTACK_LOGE("get curl kernel errno fail, result: %{public}d", resultForOSerr);
    } else {
        extendInfo->osErr = static_cast<int>(osErr);
    }

    long lastRecvErrno = 0;
    curl_easy_getinfo(curl, CURLINFO_LAST_RECV_ERRNO, &lastRecvErrno);
    extendInfo->lastRecvErrno = lastRecvErrno;

    long lastSendErrno = 0;
    curl_easy_getinfo(curl, CURLINFO_LAST_SEND_ERRNO, &lastSendErrno);
    extendInfo->lastSendErrno = lastSendErrno;
}

void HttpExec::GetTlsInfoFromCurl(CURL *curl, ExtendResponseInfo &extendInfo)
{
    if (curl == nullptr) {
        return;
    }
    char *sslErr = nullptr;
    curl_easy_getinfo(curl, CURLINFO_SSL_ERROR, &sslErr);
    if (sslErr) {
        extendInfo->sslErr = sslErr;
    }

    long sslConnectErrno = 0;
    curl_easy_getinfo(curl, CURLINFO_SSL_CONNECT_ERRNO, &sslConnectErrno);
    extendInfo->sslConnectErrno = sslConnectErrno;

    long cipherNum = 0;
    curl_easy_getinfo(curl, CURLINFO_CIPHER_NUM, &cipherNum);
    char **ciphers = nullptr;
    curl_easy_getinfo(curl, CURLINFO_CIPHERS, &ciphers);
    for (long i = 0; i < std::min<long>(cipherNum, CURL_MAX_CIPHER_NUM); ++i) {
        if (ciphers && ciphers[i]) {
            extendInfo->ciphers.emplace_back(ciphers[i]);
        }
    }

    char *lastSslRecvErr = nullptr;
    curl_easy_getinfo(curl, CURLINFO_LAST_RECV_SSL_ERROR, &lastSslRecvErr);
    if (lastSslRecvErr) {
        extendInfo->lastSslRecvErr = lastSslRecvErr;
    }
    char *lastSslSendErr = nullptr;
    curl_easy_getinfo(curl, CURLINFO_LAST_SEND_SSL_ERROR, &lastSslSendErr);
    if (lastSslSendErr) {
        extendInfo->lastSslSendErr = lastSslSendErr;
    }
}

void HttpExec::GetDnsInfoFromCurl(CURL *curl, ExtendResponseInfo &extendInfo)
{
    if (curl == nullptr) {
        return;
    }
#ifdef CURLINFO_DNS_STATUS
    auto dnsStatus = static_cast<long>(CURL_DNS_STATUS_INIT);
    curl_easy_getinfo(curl, CURLINFO_DNS_STATUS, &dnsStatus);
    extendInfo->dnsStatus = dnsStatus;
#endif

#ifdef CURLINFO_IS_DNS_FROM_NETSYS_CACHE
    long isDnsFromNetsysCache = 0;
    curl_easy_getinfo(curl, CURLINFO_IS_DNS_FROM_NETSYS_CACHE, &isDnsFromNetsysCache);
    extendInfo->isDnsFromNetsysCache = isDnsFromNetsysCache;
#endif
}

void HttpExec::GetSrcAndDstInfoFromCurl(CURL *curl, ExtendResponseInfo &extendInfo)
{
    if (curl == nullptr) {
        return;
    }
    char *srcAddr = nullptr;
    char *dstAddr = nullptr;
    long srcPort = 0;
    long dstPort = 0;
    curl_easy_getinfo(curl, CURLINFO_LOCAL_IP, &srcAddr);
    extendInfo->srcAddr = CommonUtils::ToAnonymousIp(srcAddr != nullptr ? srcAddr : "");
    curl_easy_getinfo(curl, CURLINFO_LOCAL_PORT, &srcPort);
    curl_easy_getinfo(curl, CURLINFO_PRIMARY_IP, &dstAddr);
    extendInfo->dstAddr = CommonUtils::ToAnonymousIp(dstAddr != nullptr ? dstAddr : "");
    curl_easy_getinfo(curl, CURLINFO_PRIMARY_PORT, &dstPort);
    extendInfo->srcPort = srcPort;
    extendInfo->dstPort = dstPort;
}

void HttpExec::GetTcpConnectInfoFromCurl(CURL *curl, ExtendResponseInfo &extendInfo)
{
    if (curl == nullptr) {
        return;
    }
#ifdef CURLINFO_CONNECTED_IP_NUM
    long connectedIpNum = 0;
    curl_easy_getinfo(curl, CURLINFO_CONNECTED_IP_NUM, &connectedIpNum);
    if (connectedIpNum <= 0) {
        return;
    }

    char connectedIp[CURL_MAX_CONNECTED_IP_NUM][CURL_MAX_IP_LENGTH]{};
    if (memset_s(connectedIp, sizeof(connectedIp), 0, sizeof(connectedIp)) != EOK) {
        return;
    }
    curl_easy_getinfo(curl, CURLINFO_CONNECTED_IP, connectedIp);

    uint16_t *connectedPort = nullptr;
    curl_easy_getinfo(curl, CURLINFO_CONNECTED_PORT, &connectedPort);
    if (connectedPort == nullptr) {
        return;
    }

    for (long i = 0; i < std::min<long>(connectedIpNum, CURL_MAX_CONNECTED_IP_NUM); ++i) {
        if (connectedPort && connectedIp[i] && connectedIp[i][0]) {
            extendInfo->tryConnectIp.emplace_back(CommonUtils::ToAnonymousIp(connectedIp[i]));
            extendInfo->tryConnectPort.emplace_back(std::to_string(connectedPort[i]));
        }
    }
#endif
}

void HttpExec::GetTcpInfoFromCurl(CURL *curl, ExtendResponseInfo &extendInfo)
{
    if (curl == nullptr) {
        return;
    }
#ifdef CURLINFO_TRY_CONN_IPV4
    long tryConnectIPv4 = 0;
    curl_easy_getinfo(curl, CURLINFO_TRY_CONN_IPV4, &tryConnectIPv4);
    if (tryConnectIPv4) {
        extendInfo->tryConnectIpv4 = true;
    }
    long tryConnectIPv6 = 0;
    curl_easy_getinfo(curl, CURLINFO_TRY_CONN_IPV6, &tryConnectIPv6);
    if (tryConnectIPv6) {
        extendInfo->tryConnectIpv6 = true;
    }
#endif

    long lastPollinTime = 0;
    curl_easy_getinfo(curl, CURLINFO_LAST_POLLIN_TIME, &lastPollinTime);
    extendInfo->lastPollinTimeUs = lastPollinTime;

    long lastOsPollinTime = 0;
    curl_easy_getinfo(curl, CURLINFO_LAST_OS_POLLIN_TIME, &lastOsPollinTime);
    extendInfo->lastOsPollinTimeUs = lastOsPollinTime;

    long lastPolloutTime = 0;
    curl_easy_getinfo(curl, CURLINFO_LAST_POLLOUT_TIME, &lastPolloutTime);
    extendInfo->lastPolloutTimeUs = lastPolloutTime;

    long lastOsPolloutTime = 0;
    curl_easy_getinfo(curl, CURLINFO_LAST_OS_POLLOUT_TIME, &lastOsPolloutTime);
    extendInfo->lastOsPolloutTimeUs = lastOsPolloutTime;

    long lastSslRecvSize = 0;
    curl_easy_getinfo(curl, CURLINFO_LAST_SSL_RECV_SIZE, &lastSslRecvSize);
    extendInfo->lastSslRecvSize = lastSslRecvSize;

    long lastSslSendSize = 0;
    curl_easy_getinfo(curl, CURLINFO_LAST_SSL_SEND_SIZE, &lastSslSendSize);
    extendInfo->lastSslSendSize = lastSslSendSize;

    long totalSslRecvSize = 0;
    curl_easy_getinfo(curl, CURLINFO_TOTAL_SSL_RECV_SIZE, &totalSslRecvSize);
    extendInfo->totalSslRecvSize = totalSslRecvSize;

    long totalSslSendSize = 0;
    curl_easy_getinfo(curl, CURLINFO_TOTAL_SSL_SEND_SIZE, &totalSslSendSize);
    extendInfo->totalSslSendSize = totalSslSendSize;

    long tcpConnectErrno = 0;
    curl_easy_getinfo(curl, CURLINFO_TCP_CONNECT_ERRNO, &tcpConnectErrno);
    extendInfo->tcpConnectErrno = tcpConnectErrno;
}

void HttpExec::GetPerfInfoFromCurl(CURL *curl, ExtendResponseInfo &extendInfo)
{
    if (curl == nullptr) {
        return;
    }
    curl_off_t dlSpeed;
    auto resForDlSpeed = curl_easy_getinfo(curl, CURLINFO_SPEED_DOWNLOAD_T, &dlSpeed);
    if (resForDlSpeed != CURLE_OK) {
        NETSTACK_LOGE("get curl download speed fail, result: %{public}d", resForDlSpeed);
    }
    extendInfo->dlSpeed = static_cast<long>(dlSpeed);

    curl_off_t ulSpeed;
    auto resForUlSpeed = curl_easy_getinfo(curl, CURLINFO_SPEED_UPLOAD_T, &ulSpeed);
    if (resForUlSpeed != CURLE_OK) {
        NETSTACK_LOGE("get curl upload speed fail, result: %{public}d", resForUlSpeed);
    }
    extendInfo->ulSpeed = static_cast<long>(ulSpeed);

    curl_off_t dlSize;
    auto resForDlSize = curl_easy_getinfo(curl, CURLINFO_SIZE_DOWNLOAD_T, &dlSize);
    if (resForDlSize != CURLE_OK) {
        NETSTACK_LOGE("get curl download size fail, result: %{public}d", resForDlSize);
    }
    extendInfo->dlSize = static_cast<long>(dlSize);

    curl_off_t ulSize;
    auto resForUlSize = curl_easy_getinfo(curl, CURLINFO_SIZE_UPLOAD_T, &ulSize);
    if (resForUlSize != CURLE_OK) {
        NETSTACK_LOGE("get curl upload size fail, result: %{public}d", resForUlSize);
    }
    extendInfo->ulSize = static_cast<long>(ulSize);

#ifdef CURLINFO_ISSUER_NAMES
    char certIssuerNames[CURL_MAX_CERT_NUM][CURL_MAX_ISSUER_NAME] = {{0}};
    // curl will copy memory into certIssuerNames.
    curl_easy_getinfo(curl, CURLINFO_ISSUER_NAMES, certIssuerNames);
    long certNum = 0;
    curl_easy_getinfo(curl, CURLINFO_CERT_NUM, &certNum);
    for (long i = 0; i < std::min<long>(certNum, CURL_MAX_CERT_NUM); ++i) {
        if (certIssuerNames[i][0] != '\0') {
            extendInfo->certIssuerNames.emplace_back(certIssuerNames[i]);
        }
    }
#endif
}

void HttpExec::GetTimeInfoFromCurl(CURL *curl, ExtendResponseInfo &extendInfo)
{
    if (curl == nullptr) {
        return;
    }
    auto dnsTime = HttpExec::GetTimingFromCurl(curl, CURLINFO_NAMELOOKUP_TIME_T);
    auto connectTime = HttpExec::GetTimingFromCurl(curl, CURLINFO_CONNECT_TIME_T);
    auto tlsTime = HttpExec::GetTimingFromCurl(curl, CURLINFO_APPCONNECT_TIME_T);
    auto firstSendTime = HttpExec::GetTimingFromCurl(curl, CURLINFO_PRETRANSFER_TIME_T);
    auto firstRecvTime = HttpExec::GetTimingFromCurl(curl, CURLINFO_STARTTRANSFER_TIME_T);
    auto totalTime = HttpExec::GetTimingFromCurl(curl, CURLINFO_TOTAL_TIME_T);
    auto redirectTime = HttpExec::GetTimingFromCurl(curl, CURLINFO_REDIRECT_TIME_T);

    extendInfo->dnsDur = dnsTime;
    extendInfo->connectDur = connectTime == 0 ? 0 : connectTime - dnsTime;
    extendInfo->tlsDur = tlsTime == 0 ? 0 : tlsTime - connectTime;
    extendInfo->firstSendDur = firstSendTime == 0 ? 0 :
                firstSendTime - std::max({dnsTime, connectTime, tlsTime});
    extendInfo->firstRecvDur = firstRecvTime == 0 ? 0 : firstRecvTime - firstSendTime;
    extendInfo->totalDur = totalTime;
    extendInfo->redirectDur = redirectTime;
}

napi_value HttpExec::CreateErrorMessageExt(napi_env env, int32_t errorCode, const std::string &errorMessage,
    ExtendResponseInfo &info)
{
    napi_value result = NapiUtils::CreateErrorMessage(env, errorCode, errorMessage);
    napi_value extendInfo = NapiUtils::CreateObject(env);
    ExtResInfoNapiParser parser{env, extendInfo};
    parser.TraverseErrInfo(info, errorCode);
    NapiUtils::SetNamedProperty(env, result, EXTENDINFO, extendInfo);
    return result;
}
#endif

#if HAS_NETMANAGER_BASE
bool SetTraceOptions(CURL *curl, RequestContext *context)
{
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_RESOLVER_START_DATA, context, context);
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_RESOLVER_START_FUNCTION,
                                  +[](void *, void *, void *clientp) {
        if (!clientp) {
            NETSTACK_LOGE("resolver_start_function clientp pointer is null");
            return 0;
        }
        auto ctx = reinterpret_cast<RequestContext *>(clientp);
        ctx->GetTrace().Tracepoint(TraceEvents::DNS);
        return 0;
    }, context);

    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SOCKOPTDATA, context, context);
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SOCKOPTFUNCTION,
                                  +[](void *clientp, curl_socket_t, curlsocktype) {
        if (!clientp) {
            NETSTACK_LOGE("sockopt_functon clientp pointer is null");
            return 0;
        }
        auto ctx = reinterpret_cast<RequestContext *>(clientp);
        ctx->GetTrace().Tracepoint(TraceEvents::TCP);
        return CURL_SOCKOPT_OK;
    }, context);

    //this option may be overriden if HTTP_MULTIPATH_CERT_ENABLE enabled
    if (context->options.GetSslType() != SslType::TLCP) {
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSL_CTX_DATA, context, context);
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSL_CTX_FUNCTION,
                                    +[](CURL *, void *, void *clientp) {
            if (!clientp) {
                NETSTACK_LOGE("ssl_ctx func clientp pointer is null");
                return 0;
            }
            auto ctx = reinterpret_cast<RequestContext *>(clientp);
            ctx->GetTrace().Tracepoint(TraceEvents::TLS);
            return CURL_SOCKOPT_OK;
        }, context);
    }

    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_PREREQDATA, context, context);
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_PREREQFUNCTION,
                                  +[](void *clientp, char *, char *, int, int) {
        if (!clientp) {
            NETSTACK_LOGE("prereq_functon clientp pointer is null");
            return CURL_PREREQFUNC_OK;
        }
        auto ctx = reinterpret_cast<RequestContext *>(clientp);
        ctx->GetTrace().Tracepoint(TraceEvents::SENDING);
        return CURL_PREREQFUNC_OK;
    }, context);
    return true;
}
#endif

#if ENABLE_HTTP_INTERCEPT
bool HttpExec::SetFollowLocation(CURL *curl, RequestContext *context)
{
    if (context == nullptr) {
        return true;
    }
    auto interceptor = context->GetInterceptor();
    if (interceptor != nullptr && interceptor->IsRedirectionInterceptor()) {
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_FOLLOWLOCATION, 0L, context);
    }
    return true;
}
#endif

bool HttpExec::AddCurlHandle(CURL *handle, RequestContext *context)
{
#if HAS_NETMANAGER_BASE
    if (handle == nullptr) {
#else
    if (handle == nullptr || staticVariable_.curlMulti == nullptr) {
#endif
        NETSTACK_LOGE("handle nullptr");
        return false;
    }

#if HAS_NETMANAGER_BASE
    std::stringstream name;
    auto isDebugMode = HttpUtils::IsDebugMode();
    if (context == nullptr) {
        NETSTACK_LOGE("context nullptr");
        return false;
    }
    auto urlWithoutParam = HttpUtils::RemoveUrlParameters(context->options.GetUrl());
    name << HTTP_REQ_TRACE_NAME << "_" << std::this_thread::get_id() << (isDebugMode ? ("_" + urlWithoutParam) : "");
    SetTraceOptions(handle, context);
    SetServerSSLCertOption(handle, context);
    SetPreRequestOption(handle, context);
#if ENABLE_HTTP_INTERCEPT
    HttpInterceptor::SetFollowLocation(handle, context);
#endif
    HttpOverCurl::TransferCallbacks callbacks;
    SetRequestInfoCallbacks(callbacks);
    return HttpInterceptor::ExecuteConnectNetworkInterceptor(context, handle, callbacks);
#else
    std::thread([context, handle] {
        std::lock_guard guard(staticVariable_.curlMultiMutex);
        // Do SetServerSSLCertOption here to avoid blocking the main thread.
#if defined(MAC_PLATFORM) || defined(IOS_PLATFORM)
        pthread_setname_np(HTTP_CLIENT_TASK_THREAD);
#else
        pthread_setname_np(pthread_self(), HTTP_CLIENT_TASK_THREAD);
#endif
        SetServerSSLCertOption(handle, context);
        staticVariable_.infoQueue.emplace(context, handle);
        staticVariable_.conditionVariable.notify_all();
    }).detach();

    return true;
#endif
}

#if !HAS_NETMANAGER_BASE
HttpExec::StaticVariable HttpExec::staticVariable_; /* NOLINT */
#endif

bool HttpExec::RequestWithoutCache(RequestContext *context)
{
#if !HAS_NETMANAGER_BASE
    if (!staticVariable_.initialized) {
        NETSTACK_LOGE("curl not init");
        return false;
    }
#endif

    std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> handle(curl_easy_init(), curl_easy_cleanup);
    if (!handle) {
        NETSTACK_LOGE("Failed to create fetch task");
        return false;
    }

#if HAS_NETMANAGER_BASE
    NETSTACK_CURL_EASY_SET_OPTION(handle.get(), CURLOPT_PRIVATE, context, context);
#endif

    std::vector<std::string> vec;
    std::for_each(context->options.GetHeader().begin(), context->options.GetHeader().end(),
                  [&vec](const std::pair<std::string, std::string> &p) {
                      if (!p.second.empty()) {
                          vec.emplace_back(p.first + HttpConstant::HTTP_HEADER_SEPARATOR + p.second);
                      } else {
                          vec.emplace_back(p.first + HttpConstant::HTTP_HEADER_BLANK_SEPARATOR);
                      }
                  });
    context->SetCurlHeaderList(MakeHeaders(vec));
    if (!SetOption(handle.get(), context, context->GetCurlHeaderList())) {
        NETSTACK_LOGE("set option failed");
        return false;
    }

    context->response.SetRequestTime(HttpTime::GetNowTimeGMT());
    CURL* rawHandle = handle.release();
    context->SetCurlHandle(rawHandle);

#if ENABLE_HTTP_GLOBAL_INTERCEPT
    if (!HttpExec::GlobalRequestInterceptorCheck(context)) {
        NETSTACK_LOGE("GlobalRequestInterceptorCheck failed taskId = %{public}d", context->GetTaskId());
        curl_easy_cleanup(rawHandle);
        return false;
    }
#endif

    if (!AddCurlHandle(rawHandle, context)) {
        NETSTACK_LOGE("add handle failed");
        curl_easy_cleanup(rawHandle);
        return false;
    }

    return true;
}

bool HttpExec::GetCurlDataFromHandle(CURL *handle, RequestContext *context, CURLMSG curlMsg, CURLcode result)
{
    if (curlMsg != CURLMSG_DONE) {
        NETSTACK_LOGE("taskid=%{public}d, CURLMSG %{public}s", context->GetTaskId(), std::to_string(curlMsg).c_str());
        context->SetErrorCode(NapiUtils::NETSTACK_NAPI_INTERNAL_ERROR);
        return false;
    }

    if (result != CURLE_OK) {
        context->SetErrorCode(result);
        NETSTACK_LOGE("CURLcode result %{public}s", std::to_string(result).c_str());
        return false;
    }

    context->response.SetResponseTime(HttpTime::GetNowTimeGMT());

    CURLcode code;
    if (!context->response.isApplyBlockRedirectionInterceptor_) {
        long responseCode = 0;
        code = curl_easy_getinfo(handle, CURLINFO_RESPONSE_CODE, &responseCode);
        if (code != CURLE_OK) {
            context->SetErrorCode(code);
            return false;
        }
        context->response.SetResponseCode(responseCode);
        NETSTACK_LOGD("responseCode is %{public}s", std::to_string(responseCode).c_str());
    }

    struct curl_slist *cookies = nullptr;
    code = curl_easy_getinfo(handle, CURLINFO_COOKIELIST, &cookies);
    if (code != CURLE_OK) {
        context->SetErrorCode(code);
        return false;
    }
#if ENABLE_HTTP_INTERCEPT
    auto interceptor = context->GetInterceptor();
    if (interceptor != nullptr && interceptor->IsRedirectionInterceptor()) {
        context->response.SetCookies("");
    }
#endif
    std::unique_ptr<struct curl_slist, decltype(&curl_slist_free_all)> cookiesHandle(cookies, curl_slist_free_all);
    while (cookies) {
        context->response.AppendCookies(cookies->data, strlen(cookies->data));
        if (cookies->next != nullptr) {
            context->response.AppendCookies(HttpConstant::HTTP_LINE_SEPARATOR,
                                            strlen(HttpConstant::HTTP_LINE_SEPARATOR));
        }
        cookies = cookies->next;
    }
    return true;
}

double HttpExec::GetTimingFromCurl(CURL *handle, CURLINFO info)
{
    curl_off_t timing;
    CURLcode result = curl_easy_getinfo(handle, info, &timing);
    if (result != CURLE_OK) {
        NETSTACK_LOGE("Failed to get timing: %{public}d, %{public}s", info, curl_easy_strerror(result));
        return 0;
    }
    return Timing::TimeUtils::Microseconds2Milliseconds(timing);
}

curl_off_t HttpExec::GetSizeFromCurl(CURL *handle, RequestContext *context)
{
    auto info = CURLINFO_SIZE_DOWNLOAD_T;
    auto method = context->options.GetMethod();
    NETSTACK_LOGD("method is %{public}s", method.c_str());
    if (MethodForPost(method)) {
        info = CURLINFO_SIZE_UPLOAD_T;
    }

    curl_off_t size = 0;
    CURLcode result = curl_easy_getinfo(handle, info, &size);
    if (result != CURLE_OK) {
        NETSTACK_LOGE("Failed to get timing: %{public}d, %{public}s", info, curl_easy_strerror(result));
        return 0;
    }
    return size;
}

void HttpExec::CacheCurlPerformanceTiming(CURL *handle, RequestContext *context)
{
    auto dnsTime = HttpExec::GetTimingFromCurl(handle, CURLINFO_NAMELOOKUP_TIME_T);
    auto connectTime = HttpExec::GetTimingFromCurl(handle, CURLINFO_CONNECT_TIME_T);
    auto tlsTime = HttpExec::GetTimingFromCurl(handle, CURLINFO_APPCONNECT_TIME_T);
    auto firstSendTime = HttpExec::GetTimingFromCurl(handle, CURLINFO_PRETRANSFER_TIME_T);
    auto firstRecvTime = HttpExec::GetTimingFromCurl(handle, CURLINFO_STARTTRANSFER_TIME_T);
    auto totalTime = HttpExec::GetTimingFromCurl(handle, CURLINFO_TOTAL_TIME_T);
    auto redirectTime = HttpExec::GetTimingFromCurl(handle, CURLINFO_REDIRECT_TIME_T);

    context->CachePerformanceTimingItem(HttpConstant::RESPONSE_DNS_TIMING, dnsTime);
    context->CachePerformanceTimingItem(HttpConstant::RESPONSE_TCP_TIMING, connectTime);
    context->CachePerformanceTimingItem(HttpConstant::RESPONSE_TLS_TIMING, tlsTime);
    context->CachePerformanceTimingItem(HttpConstant::RESPONSE_FIRST_SEND_TIMING, firstSendTime);
    context->CachePerformanceTimingItem(HttpConstant::RESPONSE_FIRST_RECEIVE_TIMING, firstRecvTime);
    context->CachePerformanceTimingItem(HttpConstant::RESPONSE_TOTAL_FINISH_TIMING, totalTime);
    context->CachePerformanceTimingItem(HttpConstant::RESPONSE_REDIRECT_TIMING, redirectTime);

    long responseCode = 0;
    (void)curl_easy_getinfo(handle, CURLINFO_RESPONSE_CODE, &responseCode);
    long osErr = 0;
    (void)curl_easy_getinfo(handle, CURLINFO_OS_ERRNO, &osErr);

    /*
    CURL_HTTP_VERSION_NONE         0
    CURL_HTTP_VERSION_1_0          1
    CURL_HTTP_VERSION_1_1          2
    CURL_HTTP_VERSION_2            3
    */
    long httpVer = CURL_HTTP_VERSION_NONE;
    (void)curl_easy_getinfo(handle, CURLINFO_HTTP_VERSION, &httpVer);
    curl_off_t size = GetSizeFromCurl(handle, context);
    char *ip = nullptr;
    curl_easy_getinfo(handle, CURLINFO_PRIMARY_IP, &ip);
    int32_t errCode = context->IsExecOK() ? 0 : context->GetErrorCode();
    char *daddr = nullptr;
    char *saddr = nullptr;
    long dport = 0;
    long sport = 0;
    curl_easy_getinfo(handle, CURLINFO_LOCAL_IP, &saddr);
    std::string anomSaddr = CommonUtils::ToAnonymousIp(saddr != nullptr ? saddr : "");
    curl_easy_getinfo(handle, CURLINFO_LOCAL_PORT, &sport);
    curl_easy_getinfo(handle, CURLINFO_PRIMARY_IP, &daddr);
    std::string anomDaddr = CommonUtils::ToAnonymousIp(daddr != nullptr ? daddr : "");
    curl_easy_getinfo(handle, CURLINFO_PRIMARY_PORT, &dport);
#ifdef HTTP_HANDOVER_FEATURE
    std::string handoverInfo = context->GetRequestHandoverInfo();
#endif
    NETSTACK_LOGI(
        "taskid=%{public}d"
        ", size:%{public}" CURL_FORMAT_CURL_OFF_T
        ", dns:%{public}.3f, connect:%{public}.3f, tls:%{public}.3f, firstSend:%{public}.3f"
        ", firstRecv:%{public}.3f, total:%{public}.3f, redirect:%{public}.3f, reuse:%{public}d"
        ", inactivityMs:%{public}d"
#ifdef HTTP_HANDOVER_FEATURE
        ", %{public}s"
#endif
        ", errCode:%{public}d, RespCode:%{public}s, httpVer:%{public}s, method:%{public}s, osErr:%{public}ld"
        ", saddr:%{public}s, sport:%{public}ld, daddr:%{public}s, dport:%{public}ld",
        context->GetTaskId(), size, dnsTime, connectTime == 0 ? 0 : connectTime - dnsTime,
        tlsTime == 0 ? 0 : tlsTime - connectTime,
        firstSendTime == 0 ? 0 : firstSendTime - std::max({dnsTime, connectTime, tlsTime}),
        firstRecvTime == 0 ? 0 : firstRecvTime - firstSendTime, totalTime, redirectTime,
        context->options.GetReuseConnectionsFlag(),
        context->options.GetInactivityMs(),
#ifdef HTTP_HANDOVER_FEATURE
        handoverInfo.c_str(),
#endif
        errCode, std::to_string(responseCode).c_str(),
        std::to_string(httpVer).c_str(), context->options.GetMethod().c_str(), osErr,
        anomSaddr.c_str(), sport, anomDaddr.c_str(), dport);
#if HAS_NETMANAGER_BASE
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
        httpPerfInfo.errCode = errCode;
        httpPerfInfo.ipType = CommonUtils::DetectIPType((ip != nullptr) ? ip : "");
        EventReport::GetInstance().ProcessHttpPerfHiSysevent(httpPerfInfo);
    }
#endif
}

#if ENABLE_HTTP_GLOBAL_INTERCEPT
bool HttpExec::ConvertResponseContextToInterceptorResp(
    RequestContext *context, std::shared_ptr<OH_Http_Interceptor_Response> &resp)
{
    if (context == nullptr || resp == nullptr) {
        NETSTACK_LOGE("Convert failed: context or resp is null");
        return false;
    }

    if (!context->response.GetResult().empty()) {
        resp->body.buffer = HttpUtils::MallocCString(context->response.GetResult());
        if (resp->body.buffer == nullptr) {
            NETSTACK_LOGE("MallocCString failed for response body");
            return false;
        }
        resp->body.length = static_cast<uint32_t>(context->response.GetResult().length());
    }

    resp->responseCode = static_cast<Http_ResponseCode>(context->response.GetResponseCode());
    if (!context->response.GetHeader().empty() || !context->response.GetCookies().empty()) {
        resp->headers = reinterpret_cast<OH_Http_Interceptor_Headers *>(
            MakeHeaders(CommonUtils::Split(context->response.GetRawHeader(), HttpConstant::HTTP_LINE_SEPARATOR)));
    }
    {
        std::lock_guard<std::mutex> lock(context->performanceTimingMapLock_);
        resp->performanceTiming = {
            .dnsTiming = context->performanceTimingMap_[HttpConstant::RESPONSE_DNS_TIMING],
            .tcpTiming = context->performanceTimingMap_[HttpConstant::RESPONSE_TCP_TIMING],
            .tlsTiming = context->performanceTimingMap_[HttpConstant::RESPONSE_TLS_TIMING],
            .firstSendTiming = context->performanceTimingMap_[HttpConstant::RESPONSE_FIRST_SEND_TIMING],
            .firstReceiveTiming = context->performanceTimingMap_[HttpConstant::RESPONSE_FIRST_RECEIVE_TIMING],
            .totalFinishTiming = context->performanceTimingMap_[HttpConstant::RESPONSE_TOTAL_FINISH_TIMING],
            .redirectTiming = context->performanceTimingMap_[HttpConstant::RESPONSE_REDIRECT_TIMING],
        };
    }
    return true;
}

bool HttpExec::ConvertInterceptorRespToResponseContext(
    std::shared_ptr<OH_Http_Interceptor_Response> &resp, RequestContext *context)
{
    if (resp == nullptr || context == nullptr) {
        NETSTACK_LOGE("Convert failed: resp or context is null");
        return false;
    }

    if (resp->body.buffer != NULL && resp->body.length > 0) {
        context->response.SetResult(std::string(resp->body.buffer, resp->body.length));
    }
    context->response.SetResponseCode(static_cast<uint32_t>(resp->responseCode));
    std::string rawHeader;
    OH_Http_Interceptor_Headers *headers = resp->headers;
    while (headers != nullptr) {
        if (headers->data) {
            rawHeader += headers->data;
            rawHeader += HttpConstant::HTTP_LINE_SEPARATOR;
        }
        headers = headers->next;
    }
    context->response.SetRawHeader(rawHeader);
    context->response.ClearHeaderCache();
    context->response.ParseHeaders();
    return true;
}

bool HttpExec::GlobalResponseInterceptorCheck(RequestContext *context)
{
    if (!OHOS::NetStack::HttpInterceptor::HttpInterceptorMgr::GetInstance().HasEnabledResponseInterceptor()) {
        return true;
    }

    if (context == nullptr) {
        NETSTACK_LOGE("GlobalResponseInterceptorCheck failed: context is null");
        return false;
    }
    std::shared_ptr<OH_Http_Interceptor_Response> resp =
        OHOS::NetStack::HttpInterceptor::HttpInterceptorMgr::GetInstance().CreateHttpInterceptorResponse();
    std::shared_ptr<OH_Http_Interceptor_Request> req =
        OHOS::NetStack::HttpInterceptor::HttpInterceptorMgr::GetInstance().CreateHttpInterceptorRequest();
    if (!ConvertResponseContextToInterceptorResp(context, resp)) {
        NETSTACK_LOGE("Convert RequestContext to InterceptorReq failed taskId = %{public}d", context->GetTaskId());
        return false;
    }
    if (!ConvertRequestContextToInterceptorReq(context, req)) {
        NETSTACK_LOGE("Convert RequestContext to request snapshot failed taskId = %{public}d", context->GetTaskId());
        return false;
    }
    bool isModified = false;
    auto result = OHOS::NetStack::HttpInterceptor::HttpInterceptorMgr::GetInstance().IteratorResponseInterceptor(
        resp, isModified, OH_TYPE_MODIFY_NETWORK_KIT, false, req);
    if (isModified) {
        NETSTACK_LOGI("Response interceptor modified the response, taskId = %{public}d", context->GetTaskId());
        if (!ConvertInterceptorRespToResponseContext(resp, context)) {
            NETSTACK_LOGE("Restore InterceptorReq to RequestContext failed taskId = %{public}d", context->GetTaskId());
            return false;
        }
    }
    return result == OH_CONTINUE ? true : false;
}

bool HttpExec::ConvertRequestContextToInterceptorReq(
    RequestContext *context, std::shared_ptr<OH_Http_Interceptor_Request> &req)
{
    if (context == nullptr || req == nullptr) {
        NETSTACK_LOGE("Convert failed: context or req is null");
        return false;
    }

    if (!context->options.GetUrl().empty()) {
        req->url.buffer = HttpUtils::MallocCString(context->options.GetUrl());
        if (req->url.buffer == nullptr) {
            NETSTACK_LOGE("MallocCString failed for url");
            return false;
        }
        req->url.length = context->options.GetUrl().length();
    }
    if (!context->options.GetMethod().empty()) {
        req->method.buffer = HttpUtils::MallocCString(context->options.GetMethod());
        if (req->method.buffer == nullptr) {
            NETSTACK_LOGE("MallocCString failed for method");
            return false;
        }
        req->method.length = context->options.GetMethod().length();
    }
    if (!context->options.GetBody().empty()) {
        req->body.buffer = HttpUtils::MallocCString(context->options.GetBody());
        if (req->body.buffer == nullptr) {
            NETSTACK_LOGE("MallocCString failed for body");
            return false;
        }
        req->body.length = context->options.GetBody().length();
    }
    if (context->GetCurlHeaderList() != nullptr) {
        req->headers = DeepCopyHeaders(context->GetCurlHeaderList());
    }
    return true;
}

bool HttpExec::ConvertInterceptorReqToRequestContext(
    std::shared_ptr<OH_Http_Interceptor_Request> &req, RequestContext *context)
{
    if (req == nullptr || context == nullptr) {
        NETSTACK_LOGE("Convert failed: req or context is null");
        return false;
    }
    if (req->url.buffer != nullptr && req->url.length > 0) {
        context->options.SetUrl(std::string(req->url.buffer, req->url.length));
    }
    if (req->method.buffer != nullptr && req->method.length > 0) {
        context->options.SetMethod(std::string(req->method.buffer, req->method.length));
    }
    if (req->body.buffer != nullptr && req->body.length > 0) {
        context->options.ReplaceBody(req->body.buffer, req->body.length);
    }
    if (req->headers != nullptr) {
        context->SetCurlHeaderList(DeepCopyHeaders(req->headers));
    }
    if (!SetOption(context->GetCurlHandle(), context, context->GetCurlHeaderList())) {
        NETSTACK_LOGE("set option failed");
        return false;
    }
    return true;
}

bool HttpExec::GlobalRequestInterceptorCheck(RequestContext *context)
{
    if (!OHOS::NetStack::HttpInterceptor::HttpInterceptorMgr::GetInstance().HasEnabledRequestInterceptor()) {
        return true;
    }

    if (context == nullptr) {
        NETSTACK_LOGE("GlobalRequestInterceptorCheck failed: context is null");
        return false;
    }
    std::shared_ptr<OH_Http_Interceptor_Request> req =
        OHOS::NetStack::HttpInterceptor::HttpInterceptorMgr::GetInstance().CreateHttpInterceptorRequest();
    bool isModified = false;
    if (!ConvertRequestContextToInterceptorReq(context, req)) {
        NETSTACK_LOGE("Convert RequestContext to InterceptorReq failed taskId = %{public}d", context->GetTaskId());
        return false;
    }
    if (OHOS::NetStack::HttpInterceptor::HttpInterceptorMgr::GetInstance().IteratorRequestInterceptor(
            req, isModified) == OH_ABORT) {
        NETSTACK_LOGE("IteratorRequestInterceptor return ABORT taskId = %{public}d", context->GetTaskId());
        context->SetRequestIntercepted(true);
        return false;
    }
    if (isModified) {
        NETSTACK_LOGI("Request interceptor modified the request, taskId = %{public}d", context->GetTaskId());
        if (!ConvertInterceptorReqToRequestContext(req, context)) {
            NETSTACK_LOGE("Restore InterceptorReq to RequestContext failed taskId = %{public}d", context->GetTaskId());
            return false;
        }
    }
    return true;
}
#endif

#if HAS_NETMANAGER_BASE
void HttpExec::HandleCurlData(CURLMsg *msg, RequestContext *context)
#else
void HttpExec::HandleCurlData(CURLMsg *msg)
#endif
{
    if (msg == nullptr || msg->easy_handle == nullptr) {
        return;
    }
    auto handle = msg->easy_handle;
#if !HAS_NETMANAGER_BASE
    auto it = staticVariable_.contextMap.find(handle);
    if (it == staticVariable_.contextMap.end()) {
        NETSTACK_LOGE("can not find context");
        return;
    }
    auto context = it->second;
    staticVariable_.contextMap.erase(it);
    if (context == nullptr) {
        NETSTACK_LOGE("can not find context");
        return;
    }
#endif
    context->SetExecOK(GetCurlDataFromHandle(handle, context, msg->msg, msg->data.result));
    CacheCurlPerformanceTiming(handle, context);
    CacheCurlPostRequestExtraInfo(handle, context);
#if ENABLE_HTTP_GLOBAL_INTERCEPT
    if (!GlobalResponseInterceptorCheck(context)) {
        NETSTACK_LOGI("GlobalResponseInterceptorCheck fail taskId = %{public}d", context->GetTaskId());
    }
#endif
    if (context->IsExecOK()) {
        CacheProxy proxy(context->options);
        proxy.WriteResponseToCache(context->response);
#ifdef USE_ARES
    } else {
        HttpExec::GetTlsVersionFromOption(context->options, context->extendInfo_);
        HttpExec::GetExtendInfoFromCurl(context->GetCurlHandle(), context->extendInfo_);
#endif
    }
    context->SendNetworkProfiler();
#if !HAS_NETMANAGER_BASE
    if (handle) {
        (void)curl_multi_remove_handle(staticVariable_.curlMulti, handle);
        (void)curl_easy_cleanup(handle);
    }
#else
     if (handle) {
         (void)curl_easy_cleanup(handle);
     }
#endif
    if (context->IsSyncWait()) {
        context->NotifySyncComplete();
        return;
    }
    if (context->GetSharedManager() == nullptr) {
        NETSTACK_LOGE("can not find context manager");
        return;
    }
    if (context->IsRequestInStream()) {
        NapiUtils::CreateUvQueueWorkByModuleId(
            context->GetEnv(), std::bind(AsyncWorkRequestInStreamCallback, context->GetEnv(), napi_ok, context),
            context->GetModuleId());
    } else {
        NapiUtils::CreateUvQueueWorkByModuleId(context->GetEnv(),
                                               std::bind(AsyncWorkRequestCallback, context->GetEnv(), napi_ok, context),
                                               context->GetModuleId());
    }
}

static bool ExecRequestCheck(RequestContext *context)
{
    if (!CommonUtils::HasInternetPermission()) {
        context->SetPermissionDenied(true);
        return false;
    }
    if (context->IsAtomicService() &&
        !CommonUtils::IsAllowedHostname(context->GetBundleName(), CommonUtils::DOMAIN_TYPE_HTTP_REQUEST,
                                        context->options.GetUrl())) {
        context->SetNoAllowedHost(true);
        return false;
    }
    if (!CommonUtils::IsCleartextPermitted(context->options.GetUrl(), "http://")) {
        context->SetCleartextNotPermitted(true);
        return false;
    }
    return true;
}

void HttpExec::EnqueueCallback(RequestContext *context)
{
    if (context->GetSharedManager()) {
        auto env = context->GetEnv();
        auto moduleId = context->GetModuleId();
        if (context->IsRequestInStream()) {
            NapiUtils::CreateUvQueueWorkByModuleId(
                env, std::bind(AsyncWorkRequestInStreamCallback, env, napi_ok, context), moduleId);
        } else {
            NapiUtils::CreateUvQueueWorkByModuleId(
                env, std::bind(AsyncWorkRequestCallback, env, napi_ok, context), moduleId);
        }
    }
}

bool HttpExec::HandleInitialRequestPostProcessing(
    RequestContext *context, HiAppEventReport hiAppEventReport, std::atomic<int64_t> &limitSdkReport)
{
    context->options.SetRequestTime(HttpTime::GetNowTimeGMT());
    CacheProxy proxy(context->options);

    if (context->IsUsingCache() && proxy.ReadResponseFromCache(context)) {
        auto handleCacheCheckedPostProcessing [[maybe_unused]] = std::bind(
            [](RequestContext *ctx) {
                EmitResponseMetadataFromRawHeader(
                    ctx, ctx->response.GetResponseCode(), ctx->response.GetRawHeader());
                EnqueueCallback(ctx);
                return true;
            },
            context);
        auto blockCacheCheckedPostProcessing [[maybe_unused]] = std::bind(
            [](RequestContext *ctx) {
                EmitResponseMetadataFromRawHeader(
                    ctx, ctx->response.GetResponseCode(), ctx->response.GetRawHeader());
                EnqueueCallback(ctx);
                return false;
            },
            context);
#if ENABLE_HTTP_INTERCEPT
        if (HttpInterceptor::CacheCheckedInterceptorCallback(context, handleCacheCheckedPostProcessing,
                                                             blockCacheCheckedPostProcessing)) {
            return true;
        }
#endif
        return handleCacheCheckedPostProcessing();
    }

    if (!RequestWithoutCache(context)) {
        context->SetErrorCode(NapiUtils::NETSTACK_NAPI_INTERNAL_ERROR);
        EnqueueCallback(context);
        return false;
    }

    int64_t expected = 0;
    if (limitSdkReport.compare_exchange_strong(expected, 1)) {
        hiAppEventReport.ReportSdkEvent(RESULT_SUCCESS, ERR_NONE);
    }

    return true;
}

void HttpExec::ProcessResponseBodyAndEmitEvents(RequestContext *context)
{
    if (context == nullptr || !context->GetSharedManager()) {
        return;
    }
    if (context->GetSharedManager()->IsEventDestroy()) {
        context->StopAndCacheNapiPerformanceTiming(HttpConstant::RESPONSE_BODY_TIMING);
        return;
    }
    if (context->IsRequestInStream()) {
        NapiUtils::CreateUvQueueWorkByModuleId(
            context->GetEnv(), std::bind(OnDataReceive, context->GetEnv(), napi_ok, context), context->GetModuleId());
    }
    context->StopAndCacheNapiPerformanceTiming(HttpConstant::RESPONSE_BODY_TIMING);
}

void HttpExec::ProcessResponseHeadersAndEmitEvents(RequestContext *context)
{
    if (context == nullptr || context->GetSharedManager() == nullptr) {
        return;
    }
    context->GetTrace().Tracepoint(TraceEvents::RECEIVING);
    if (context->GetSharedManager()->IsEventDestroy()) {
        context->StopAndCacheNapiPerformanceTiming(HttpConstant::RESPONSE_HEADER_TIMING);
        return;
    }
    if (CommonUtils::EndsWith(context->response.GetRawHeader(), HttpConstant::HTTP_RESPONSE_HEADER_SEPARATOR)) {
        context->response.ParseHeaders();
        if (context->GetSharedManager()) {
            auto headerMap = new std::map<std::string, std::string>(MakeHeaderWithSetCookie(context));
            context->GetSharedManager()->EmitByUvWithoutCheckShared(
                ON_HEADER_RECEIVE, headerMap, ResponseHeaderCallback);
            auto headersMap = new std::map<std::string, std::string>(MakeHeaderWithSetCookie(context));
            context->GetSharedManager()->EmitByUvWithoutCheckShared(
                ON_HEADERS_RECEIVE, headersMap, ResponseHeaderCallback);
        }
    }

    uint32_t responseCode = context->response.GetResponseCode();
    if (IsAppVisibleResponseCode(responseCode) && !context->response.GetRawHeader().empty()) {
        EmitResponseMetadataFromRawHeader(context, responseCode, context->response.GetRawHeader());
    }
    context->StopAndCacheNapiPerformanceTiming(HttpConstant::RESPONSE_HEADER_TIMING);
}

bool HttpExec::ExecRequest(RequestContext *context)
{
    HiAppEventReport hiAppEventReport("NetworkKit", "HttpRequest");
    if (!ExecRequestCheck(context)) {
        return false;
    }
    if (context->GetSharedManager() == nullptr || context->GetSharedManager()->IsEventDestroy()) {
        return false;
    }
    auto continueCallback =
        std::bind(&HandleInitialRequestPostProcessing, context, hiAppEventReport, std::ref(g_limitSdkReport));
    auto blockCallback [[maybe_unused]] = std::bind(
        [](RequestContext *ctx) {
            ProcessResponseHeadersAndEmitEvents(ctx);
            ProcessResponseBodyAndEmitEvents(ctx);
            EnqueueCallback(ctx);
        },
        context);
#if ENABLE_HTTP_INTERCEPT
    if (HttpInterceptor::InitialRequestInterceptorCallback(context, continueCallback, blockCallback)) {
        return true;
    }
#endif
    return continueCallback();
}

napi_value HttpExec::BuildRequestCallback(RequestContext *context)
{
    napi_value object = NapiUtils::CreateObject(context->GetEnv());
    if (NapiUtils::GetValueType(context->GetEnv(), object) != napi_object) {
        return nullptr;
    }

    NapiUtils::SetUint32Property(context->GetEnv(), object, HttpConstant::RESPONSE_KEY_RESPONSE_CODE,
                                 context->response.GetResponseCode());
    NapiUtils::SetStringPropertyUtf8(context->GetEnv(), object, HttpConstant::RESPONSE_KEY_COOKIES,
                                     context->response.GetCookies());

    napi_value header = MakeResponseHeader(context->GetEnv(), context);
    if (NapiUtils::GetValueType(context->GetEnv(), header) == napi_object) {
        NapiUtils::SetNamedProperty(context->GetEnv(), object, HttpConstant::RESPONSE_KEY_HEADER, header);
    }

    if (context->options.GetHttpDataType() != HttpDataType::NO_DATA_TYPE && ProcByExpectDataType(object, context)) {
        return object;
    }

    auto contentType = CommonUtils::ToLower(const_cast<std::map<std::string, std::string> &>(
        context->response.GetHeader())[HttpConstant::HTTP_CONTENT_TYPE]);
    if (contentType.find(HttpConstant::HTTP_CONTENT_TYPE_OCTET_STREAM) != std::string::npos ||
        contentType.find(HttpConstant::HTTP_CONTENT_TYPE_IMAGE) != std::string::npos) {
        void *data = nullptr;
        auto body = context->response.GetResult();
        napi_value arrayBuffer = NapiUtils::CreateArrayBuffer(context->GetEnv(), body.size(), &data);
        if (data != nullptr && arrayBuffer != nullptr) {
            if (memcpy_s(data, body.size(), body.c_str(), body.size()) != EOK) {
                NETSTACK_LOGE("memcpy_s failed!");
                return object;
            }
            NapiUtils::SetNamedProperty(context->GetEnv(), object, HttpConstant::RESPONSE_KEY_RESULT, arrayBuffer);
        }
        NapiUtils::SetUint32Property(context->GetEnv(), object, HttpConstant::RESPONSE_KEY_RESULT_TYPE,
                                     static_cast<uint32_t>(HttpDataType::ARRAY_BUFFER));
        return object;
    }

    /* now just support utf8 */
    NapiUtils::SetStringPropertyUtf8(context->GetEnv(), object, HttpConstant::RESPONSE_KEY_RESULT,
                                     context->response.GetResult());
    NapiUtils::SetUint32Property(context->GetEnv(), object, HttpConstant::RESPONSE_KEY_RESULT_TYPE,
                                 static_cast<uint32_t>(HttpDataType::STRING));
    return object;
}

napi_value HttpExec::RequestCallback(RequestContext *context)
{
    napi_value result = HttpExec::BuildRequestCallback(context);
    context->StopAndCacheNapiPerformanceTiming(HttpConstant::RESPONSE_TOTAL_TIMING);
    context->SetPerformanceTimingToResult(result);
    context->SetConnectionExtraInfoToResult(result);
    return result;
}

napi_value HttpExec::RequestInStreamCallback(OHOS::NetStack::Http::RequestContext *context)
{
    napi_value number = NapiUtils::CreateUint32(context->GetEnv(), context->response.GetResponseCode());
    if (NapiUtils::GetValueType(context->GetEnv(), number) != napi_number) {
        return nullptr;
    }
    return number;
}

std::string HttpExec::MakeUrl(const std::string &url, std::string param, const std::string &extraParam)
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

bool HttpExec::MethodForGet(const std::string &method)
{
    return (method == HttpConstant::HTTP_METHOD_HEAD || method == HttpConstant::HTTP_METHOD_OPTIONS ||
            method == HttpConstant::HTTP_METHOD_TRACE || method == HttpConstant::HTTP_METHOD_GET ||
            method == HttpConstant::HTTP_METHOD_CONNECT);
}

bool HttpExec::MethodForPost(const std::string &method)
{
    return (method == HttpConstant::HTTP_METHOD_POST || method == HttpConstant::HTTP_METHOD_PUT ||
            method == HttpConstant::HTTP_METHOD_DELETE || method == HttpConstant::HTTP_METHOD_PATCH ||
            method.empty());
}

bool HttpExec::EncodeUrlParam(std::string &str)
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

#if !HAS_NETMANAGER_BASE
void HttpExec::AddRequestInfo()
{
    std::lock_guard guard(staticVariable_.curlMultiMutex);
    int num = 0;
    while (!staticVariable_.infoQueue.empty()) {
        if (!staticVariable_.runThread || staticVariable_.curlMulti == nullptr) {
            break;
        }

        auto info = staticVariable_.infoQueue.top();
        staticVariable_.infoQueue.pop();
        auto ret = curl_multi_add_handle(staticVariable_.curlMulti, info.handle);
        if (ret == CURLM_OK) {
            staticVariable_.contextMap[info.handle] = info.context;
        }

        ++num;
        if (num >= CURL_HANDLE_NUM) {
            break;
        }
    }
}
#endif

#if !HAS_NETMANAGER_BASE
void HttpExec::RunThread()
{
#if defined(MAC_PLATFORM) || defined(IOS_PLATFORM)
    pthread_setname_np(HTTP_TASK_RUN_THREAD);
#else
    pthread_setname_np(pthread_self(), HTTP_TASK_RUN_THREAD);
#endif
    while (staticVariable_.runThread && staticVariable_.curlMulti != nullptr) {
        AddRequestInfo();
        SendRequest();
        ReadResponse();
        std::this_thread::sleep_for(std::chrono::milliseconds(CURL_TIMEOUT_MS));
        std::unique_lock l(staticVariable_.curlMultiMutex);
        staticVariable_.conditionVariable.wait_for(l, std::chrono::seconds(CONDITION_TIMEOUT_S), [] {
            return !staticVariable_.infoQueue.empty() || !staticVariable_.contextMap.empty();
        });
    }
}

void HttpExec::SendRequest()
{
    std::lock_guard guard(staticVariable_.curlMultiMutex);

    int runningHandle = 0;
    int num = 0;
    do {
        if (!staticVariable_.runThread || staticVariable_.curlMulti == nullptr) {
            break;
        }

        auto ret = curl_multi_perform(staticVariable_.curlMulti, &runningHandle);

        if (runningHandle > 0) {
            ret = curl_multi_poll(staticVariable_.curlMulti, nullptr, 0, CURL_MAX_WAIT_MSECS, nullptr);
        }

        if (ret != CURLM_OK) {
            return;
        }

        ++num;
        if (num >= CURL_HANDLE_NUM) {
            break;
        }
    } while (runningHandle > 0);
}

void HttpExec::ReadResponse()
{
    std::lock_guard guard(staticVariable_.curlMultiMutex);
    CURLMsg *msg = nullptr; /* NOLINT */
    do {
        if (!staticVariable_.runThread || staticVariable_.curlMulti == nullptr) {
            break;
        }

        int leftMsg;
        msg = curl_multi_info_read(staticVariable_.curlMulti, &leftMsg);
        if (msg && msg->easy_handle) {
            if (msg->msg == CURLMSG_DONE) {
                HandleCurlData(msg);
            }
        }
    } while (msg);
}
#endif

void HttpExec::GetGlobalHttpProxyInfo(std::string &host, int32_t &port, std::string &exclusions)
{
#ifdef HTTP_PROXY_ENABLE
    char httpProxyHost[SYSPARA_MAX_SIZE] = {0};
    char httpProxyPort[SYSPARA_MAX_SIZE] = {0};
    char httpProxyExclusions[SYSPARA_MAX_SIZE] = {0};
    GetParameter(HTTP_PROXY_HOST_KEY, DEFAULT_HTTP_PROXY_HOST, httpProxyHost, sizeof(httpProxyHost));
    GetParameter(HTTP_PROXY_PORT_KEY, DEFAULT_HTTP_PROXY_PORT, httpProxyPort, sizeof(httpProxyPort));
    GetParameter(HTTP_PROXY_EXCLUSIONS_KEY, DEFAULT_HTTP_PROXY_EXCLUSION_LIST, httpProxyExclusions,
                 sizeof(httpProxyExclusions));

    host = Base64::Decode(httpProxyHost);
    if (host == DEFAULT_HTTP_PROXY_HOST) {
        host = std::string();
    }
    exclusions = httpProxyExclusions;
    if (exclusions == DEFAULT_HTTP_PROXY_EXCLUSION_LIST) {
        exclusions = std::string();
    }
    int32_t parsed_port = 0;
    if (CommonUtils::ParseDecimalInteger(httpProxyPort, parsed_port) && parsed_port >= 1) {
        port = parsed_port;
    } else {
        port = 0;
    }
#endif
}

void HttpExec::GetHttpProxyInfo(RequestContext *context, std::string &host, int32_t &port, std::string &exclusions,
    NapiUtils::SecureData &username, NapiUtils::SecureData &password)
{
    if (context->options.GetUsingHttpProxyType() == UsingHttpProxyType::USE_DEFAULT) {
#ifdef HAS_NETMANAGER_BASE
        NetManagerStandard::HttpProxy httpProxy;
        NetManagerStandard::NetConnClient::GetInstance().GetDefaultHttpProxy(httpProxy);
        host = httpProxy.GetHost();
        port = httpProxy.GetPort();
        exclusions = CommonUtils::ToString(httpProxy.GetExclusionList());
        NetManagerStandard::SecureData usernameTmp = httpProxy.GetUsername();
        NetManagerStandard::SecureData passwordTmp = httpProxy.GetPassword();
        username = usernameTmp.c_str();
        password = passwordTmp.c_str();
#else
        GetGlobalHttpProxyInfo(host, port, exclusions);
        username = "";
        password = "";
#endif
    } else if (context->options.GetUsingHttpProxyType() == UsingHttpProxyType::USE_SPECIFIED) {
        context->options.GetSpecifiedHttpProxy(host, port, exclusions, username, password);
    }
}

#if !HAS_NETMANAGER_BASE
bool HttpExec::Initialize()
{
    std::lock_guard<std::mutex> lock(staticVariable_.mutexForInitialize);
    if (staticVariable_.initialized) {
        return true;
    }
    NETSTACK_LOGD("call curl_global_init");
    if (curl_global_init(CURL_GLOBAL_ALL) != CURLE_OK) {
        NETSTACK_LOGE("Failed to initialize 'curl'");
        return false;
    }

    staticVariable_.curlMulti = curl_multi_init();
    if (staticVariable_.curlMulti == nullptr) {
        NETSTACK_LOGE("Failed to initialize 'curl_multi'");
        return false;
    }

    staticVariable_.runThread = true;
    staticVariable_.workThread = std::thread(RunThread);
    staticVariable_.initialized = true;
    return staticVariable_.initialized;
}
#endif

bool HttpExec::IsBuiltWithOpenSSL()
{
    const auto data = curl_version_info(CURLVERSION_NOW);
    if (!data || !data->ssl_version) {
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
    if (tlsVersionMin < TlsVersion::TLSv1_0 || tlsVersionMin > TlsVersion::TLSv1_3 ||
        tlsVersionMax < TlsVersion::TLSv1_0 || tlsVersionMax > TlsVersion::TLSv1_3) {
        return tlsVersion;
    }
    if (tlsVersionMin == TlsVersion::TLSv1_0) {
        tlsVersion |= static_cast<unsigned long>(CURL_SSLVERSION_TLSv1_0);
    } else if (tlsVersionMin == TlsVersion::TLSv1_1) {
        tlsVersion |= static_cast<unsigned long>(CURL_SSLVERSION_TLSv1_1);
    }  else if (tlsVersionMin == TlsVersion::TLSv1_2) {
        tlsVersion |= static_cast<unsigned long>(CURL_SSLVERSION_TLSv1_2);
    }  else if (tlsVersionMin == TlsVersion::TLSv1_3) {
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

bool HttpExec::SetProxyOption(CURL *curl, OHOS::NetStack::Http::RequestContext *context)
{
    if (context->options.HasSocks5Proxy()) {
        return SetSocks5ProxyOption(curl, context);
    }
    return SetHttpProxyOption(curl, context);
}

bool HttpExec::SetHttpProxyOption(CURL *curl, OHOS::NetStack::Http::RequestContext *context)
{
    std::string url = context->options.GetUrl();
    std::string host, exclusions;
    int32_t port = 0;
    NapiUtils::SecureData username;
    NapiUtils::SecureData password;
    GetHttpProxyInfo(context, host, port, exclusions, username, password);
    if (!host.empty() && !CommonUtils::IsHostNameExcluded(url, exclusions, ",")) {
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_PROXY, host.c_str(), context);
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_PROXYPORT, port, context);
        auto curlTunnelValue = (url.find("https://") != std::string::npos) ? 1L : 0L;
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_HTTPPROXYTUNNEL, curlTunnelValue, context);
        auto proxyType = (host.find("https://") != std::string::npos) ? CURLPROXY_HTTPS : CURLPROXY_HTTP;
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_PROXYTYPE, proxyType, context);
        if (!username.empty() && !password.empty()) {
            NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_PROXYUSERNAME, username.c_str(), context);
            NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_PROXYPASSWORD, password.c_str(), context);
        }
    }
    return true;
}

bool HttpExec::SetSocks5ProxyOption(CURL *curl, OHOS::NetStack::Http::RequestContext *context)
{
    std::string url = context->options.GetUrl();
    std::string socks5Host;
    int32_t socks5Port = 0;
    NapiUtils::SecureData socks5Username;
    NapiUtils::SecureData socks5Password;
    Socks5DnsStrategy dnsStrategy = Socks5DnsStrategy::UNSPECIFIED;
    std::string exclusionList;
    context->options.GetSocks5Proxy(socks5Host, socks5Port, socks5Username, socks5Password,
        dnsStrategy, exclusionList);

    if (!CommonUtils::IsHostNameExcluded(url, exclusionList, ",")) {
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_PROXY, socks5Host.c_str(), context);
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_PROXYPORT, socks5Port, context);
        auto proxyType = CURLPROXY_SOCKS5;
        switch (dnsStrategy) {
            case Socks5DnsStrategy::PROXY_MODE:
                proxyType = CURLPROXY_SOCKS5_HOSTNAME;
                break;
            case Socks5DnsStrategy::SYSTEM_MODE:
                proxyType = CURLPROXY_SOCKS5;
                break;
            case Socks5DnsStrategy::UNSPECIFIED:
                // Default to system mode. So the only exception is socks5h:// scheme.
                proxyType = socks5Host.find("socks5h://") != std::string::npos ?
                    CURLPROXY_SOCKS5_HOSTNAME : CURLPROXY_SOCKS5;
                break;
        }
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_PROXYTYPE, proxyType, context);

        if (!socks5Username.empty() && !socks5Password.empty()) {
            NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_PROXYUSERNAME, socks5Username.c_str(), context);
            NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_PROXYPASSWORD, socks5Password.c_str(), context);
        }
    }
    return true;
}

bool HttpExec::SetOtherOption(CURL *curl, OHOS::NetStack::Http::RequestContext *context)
{
    if (!SetProxyOption(curl, context)) {
        return false;
    }
    const auto &tlsOption = context->options.GetTlsOption();
    unsigned long tlsVersion = GetTlsVersion(tlsOption.tlsVersionMin, tlsOption.tlsVersionMax);
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSLVERSION, static_cast<long>(tlsVersion), context);
    const auto &cipherSuite = tlsOption.cipherSuite;
    const auto &cipherSuiteString = ConvertCipherSuiteToCipherString(cipherSuite);
    const auto &normalString = cipherSuiteString.ciperSuiteString;
    const auto &tlsV13String = cipherSuiteString.tlsV13CiperSuiteString;
    if (tlsVersion == CURL_SSLVERSION_DEFAULT) {
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2, context);
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSL_CIPHER_LIST, TLS12_SECURITY_CIPHER_SUITE, context);
    } else if (normalString.empty() && tlsV13String.empty()) {
        NETSTACK_LOGD("no cipherSuite config");
    } else if (!normalString.empty()) {
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSL_CIPHER_LIST, normalString.c_str(), context);
        if (!tlsV13String.empty() && IsBuiltWithOpenSSL()) {
            NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_TLS13_CIPHERS, tlsV13String.c_str(), context);
        }
    } else if (!tlsV13String.empty() && IsBuiltWithOpenSSL()) {
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_TLS13_CIPHERS, tlsV13String.c_str(), context);
    } else {
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2, context);
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSL_CIPHER_LIST, TLS12_SECURITY_CIPHER_SUITE, context);
    }
    if (!SetOtherFixedOption(curl, context)) {
        return false;
    }

    return true;
}

bool HttpExec::SetOtherFixedOption(CURL *curl, OHOS::NetStack::Http::RequestContext *context)
{
#ifdef NETSTACK_PROXY_PASS
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_PROXYUSERPWD, NETSTACK_PROXY_PASS, context);
#endif // NETSTACK_PROXY_PASS

#ifdef HTTP_CURL_PRINT_VERBOSE
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_VERBOSE, 1L, context);
#endif

#ifndef WINDOWS_PLATFORM
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_ACCEPT_ENCODING, "", context);
#endif
    return true;
}

bool HttpExec::SetAuthOptions(CURL *curl, OHOS::NetStack::Http::RequestContext *context)
{
    long authType = CURLAUTH_ANY;
    auto authentication = context->options.GetServerAuthentication();
    switch (authentication.authenticationType) {
        case AuthenticationType::BASIC:
            authType = CURLAUTH_BASIC;
            break;
        case AuthenticationType::NTLM:
            authType = CURLAUTH_NTLM;
            break;
        case AuthenticationType::DIGEST:
            authType = CURLAUTH_DIGEST;
            break;
        case AuthenticationType::AUTO:
        default:
            break;
    }
    auto username = authentication.credential.username;
    auto password = authentication.credential.password;
    if (!username.empty()) {
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_HTTPAUTH, authType, context);
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_USERNAME, username.c_str(), context);
    }
    if (!password.empty()) {
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_PASSWORD, password.c_str(), context);
    }

    return true;
}

bool HttpExec::SetSSLCertOption(CURL *curl, OHOS::NetStack::Http::RequestContext *context)
{
    std::string cert;
    std::string certType;
    std::string key;
    Secure::SecureChar keyPasswd;
    context->options.GetClientCert(cert, certType, key, keyPasswd);
    if (cert.empty()) {
        NETSTACK_LOGD("SetSSLCertOption param is empty.");
        return false;
    }
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSLCERT, cert.c_str(), context);
    if (!key.empty()) {
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSLKEY, key.c_str(), context);
    }
    if (!certType.empty()) {
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSLCERTTYPE, certType.c_str(), context);
    }
    if (keyPasswd.Length() > 0) {
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_KEYPASSWD, keyPasswd.Data(), context);
    }
    return true;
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

struct ValidationCallbackData {
    std::vector<std::string> pemCerts;
    std::string host;
    std::string ip;
    std::shared_ptr<std::promise<bool>> resultPromise;
};

static napi_value ValidationCallbackThen(napi_env env, napi_callback_info info)
{
    napi_value thisVal = nullptr;
    size_t paramsCount = 1;
    napi_value params[1] = {};
    void *data = nullptr;
    napi_get_cb_info(env, info, &paramsCount, params, &thisVal, &data);
    if (data == nullptr) {
        return NapiUtils::GetUndefined(env);
    }
    auto promise = static_cast<std::promise<bool> *>(data);
    if (paramsCount == 0 || NapiUtils::GetValueType(env, params[0]) != napi_boolean) {
        promise->set_value(false);
        return NapiUtils::GetUndefined(env);
    }
    promise->set_value(NapiUtils::GetBooleanFromValue(env, params[0]));
    return NapiUtils::GetUndefined(env);
}

static napi_value ValidationCallbackCatch(napi_env env, napi_callback_info info)
{
    napi_value thisVal = nullptr;
    size_t paramsCount = 0;
    napi_value params[1] = {};
    void *data = nullptr;
    napi_get_cb_info(env, info, &paramsCount, params, &thisVal, &data);
    (void)params;
    (void)paramsCount;
    if (data == nullptr) {
        return NapiUtils::GetUndefined(env);
    }
    auto promise = static_cast<std::promise<bool> *>(data);
    promise->set_value(false);
    return NapiUtils::GetUndefined(env);
}

static napi_value CreateValidationContextJsObject(napi_env env,
    const std::vector<std::string> &pemCerts, const std::string &host,
    const std::string &ip)
{
    napi_value jsContext;
    napi_create_object(env, &jsContext);

    napi_value jsHost;
    napi_create_string_utf8(env, host.c_str(), host.length(), &jsHost);
    napi_set_named_property(env, jsContext, "host", jsHost);

    napi_value jsIp;
    napi_create_string_utf8(env, ip.c_str(), ip.length(), &jsIp);
    napi_set_named_property(env, jsContext, "ip", jsIp);

    napi_value jsPemCertsArray;
    napi_create_array_with_length(env, pemCerts.size(), &jsPemCertsArray);
    for (size_t i = 0; i < pemCerts.size(); i++) {
        napi_value jsPemCert;
        napi_create_string_utf8(env, pemCerts[i].c_str(), pemCerts[i].length(), &jsPemCert);
        napi_set_element(env, jsPemCertsArray, i, jsPemCert);
    }
    napi_set_named_property(env, jsContext, "pemCerts", jsPemCertsArray);

    napi_value jsX509CertsArray;
    napi_create_array_with_length(env, 0, &jsX509CertsArray);
    napi_set_named_property(env, jsContext, "x509Certs", jsX509CertsArray);

    return jsContext;
}

static void HandlePromiseResult(napi_env env, napi_value jsResult,
    std::shared_ptr<std::promise<bool>> resultPromise)
{
    napi_value thenFunc;
    napi_get_named_property(env, jsResult, "then", &thenFunc);
    napi_valuetype thenType;
    napi_typeof(env, thenFunc, &thenType);
    if (thenType != napi_function) {
        NETSTACK_LOGE("HandlePromiseResult: result is not a Promise");
        resultPromise->set_value(false);
        return;
    }

    NETSTACK_LOGI("HandlePromiseResult: callback returned Promise, attaching then/catch");
    auto *promisePtr = resultPromise.get();

    napi_value thenCallback;
    napi_create_function(env, "ValidationCallbackThen", NAPI_AUTO_LENGTH,
        ValidationCallbackThen, promisePtr, &thenCallback);

    napi_value catchCallback;
    napi_create_function(env, "ValidationCallbackCatch", NAPI_AUTO_LENGTH,
        ValidationCallbackCatch, promisePtr, &catchCallback);

    napi_value promiseArgs[2] = {thenCallback, catchCallback};
    napi_value promiseResult;
    napi_call_function(env, jsResult, thenFunc, 2, promiseArgs, &promiseResult);
}

static ValidationCallbackData *GetAndValidateCallbackData(napi_env env, napi_value js_callback, void *data)
{
    auto *callbackData = static_cast<ValidationCallbackData *>(data);
    if (!callbackData || !callbackData->resultPromise) {
        NETSTACK_LOGE("GetAndValidateCallbackData: invalid callback data");
        return nullptr;
    }

    if (js_callback == nullptr || NapiUtils::GetValueType(env, js_callback) != napi_function) {
        NETSTACK_LOGE("GetAndValidateCallbackData: js_callback is not a valid function");
        callbackData->resultPromise->set_value(false);
        return nullptr;
    }
    return callbackData;
}

static void OnValidationCallbackJsThread(napi_env env, napi_value js_callback, void *context, void *data)
{
    (void)context;
    std::unique_ptr<ValidationCallbackData> callbackDataPtr(static_cast<ValidationCallbackData *>(data));
    ValidationCallbackData *callbackData = GetAndValidateCallbackData(env, js_callback, callbackDataPtr.get());
    if (callbackData == nullptr) {
        return;
    }

    napi_handle_scope scope = nullptr;
    if (napi_open_handle_scope(env, &scope) != napi_ok) {
        NETSTACK_LOGE("OnValidationCallbackJsThread: failed to open handle scope");
        callbackData->resultPromise->set_value(false);
        return;
    }

    napi_value jsContext = CreateValidationContextJsObject(env, callbackData->pemCerts,
        callbackData->host, callbackData->ip);

    napi_value undefined = NapiUtils::GetUndefined(env);
    napi_value jsResult;
    napi_value argv[1] = {jsContext};
    napi_status status = napi_call_function(env, undefined, js_callback, 1, argv, &jsResult);
    if (status != napi_ok) {
        NETSTACK_LOGE("OnValidationCallbackJsThread: failed to call validation callback");
        callbackData->resultPromise->set_value(false);
        napi_close_handle_scope(env, scope);
        return;
    }

    napi_valuetype resultType;
    napi_typeof(env, jsResult, &resultType);
    if (resultType == napi_boolean) {
        bool validationResult = false;
        napi_get_value_bool(env, jsResult, &validationResult);
        callbackData->resultPromise->set_value(validationResult);
        napi_close_handle_scope(env, scope);
        return;
    }
    if (resultType == napi_object) {
        HandlePromiseResult(env, jsResult, callbackData->resultPromise);
        napi_close_handle_scope(env, scope);
        return;
    }

    NETSTACK_LOGE("OnValidationCallbackJsThread: callback returned invalid type");
    callbackData->resultPromise->set_value(false);
    napi_close_handle_scope(env, scope);
}

static void GetConnectionInfoFromCurl(RequestContext *context, std::string &hostname, std::string &ip)
{
    CURL *curl = context->GetCurlHandle();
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

static ValidationCallbackData *CreateValidationCallbackData(std::vector<std::string> &pemCerts,
    const std::string &host, const std::string &ip, std::shared_ptr<std::promise<bool>> resultPromise)
{
    auto *callbackData = new ValidationCallbackData();
    callbackData->pemCerts = std::move(pemCerts);
    callbackData->host = host;
    callbackData->ip = ip;
    callbackData->resultPromise = resultPromise;
    return callbackData;
}

static int CustomValidationCallback(X509_STORE_CTX *x509StoreCtx, void *arg)
{
    auto context = reinterpret_cast<RequestContext *>(arg);
    if (!context) {
        NETSTACK_LOGE("CustomValidationCallback: RequestContext is null");
        return 0;
    }

    napi_threadsafe_function tsfn = context->GetValidationCallbackTsfn();
    if (!tsfn) {
        NETSTACK_LOGE("CustomValidationCallback: threadsafe function is null");
        return 0;
    }

    std::vector<std::string> pemCerts = GetRemotePartyCertificates(x509StoreCtx);
    if (pemCerts.empty()) {
        NETSTACK_LOGE("CustomValidationCallback: no certificates in chain");
        return 0;
    }

    std::string hostname = CommonUtils::GetHostnameFromURL(context->options.GetUrl());
    std::string ip;
    GetConnectionInfoFromCurl(context, hostname, ip);

    auto resultPromise = std::make_shared<std::promise<bool>>();
    std::future<bool> future = resultPromise->get_future();
    auto *callbackData = CreateValidationCallbackData(pemCerts, hostname, ip, resultPromise);

    napi_status status = napi_call_threadsafe_function(tsfn, callbackData, napi_tsfn_blocking);
    if (status != napi_ok) {
        NETSTACK_LOGE("CustomValidationCallback: napi_call_threadsafe_function failed, status=%{public}d", status);
        delete callbackData;
        return 0;
    }

    auto waitStatus = future.wait_for(std::chrono::seconds(30));
    if (waitStatus == std::future_status::timeout) {
        NETSTACK_LOGE("CustomValidationCallback: validation callback timed out");
        return 0;
    }

    bool validationResult = future.get();
    NETSTACK_LOGI("CustomValidationCallback: validation result = %{public}d", validationResult);
    return validationResult ? 1 : 0;
}

static bool CreateValidationCallbackTsfn(RequestContext *requestContext, napi_ref validationCallback)
{
    napi_env env = requestContext->GetEnv();
    napi_value jsCallback;
    napi_status status = napi_get_reference_value(env, validationCallback, &jsCallback);
    if (status != napi_ok) {
        NETSTACK_LOGE("CreateValidationCallbackTsfn: failed to get callback from reference");
        return false;
    }

    napi_value resourceName = nullptr;
    napi_create_string_utf8(env, "ValidationCallback", NAPI_AUTO_LENGTH, &resourceName);
    napi_threadsafe_function tsfn = nullptr;
    status = napi_create_threadsafe_function(env, jsCallback, nullptr, resourceName, 0, 1,
        nullptr, nullptr, nullptr, OnValidationCallbackJsThread, &tsfn);
    if (status != napi_ok) {
        NETSTACK_LOGE("CreateValidationCallbackTsfn: failed to create threadsafe function");
        return false;
    }
    requestContext->SetValidationCallbackTsfn(tsfn);
    return true;
}
#endif

#if defined(HTTP_ONLY_VERIFY_ROOT_CA_ENABLE) && defined(HTTP_CERT_REVOCATION_ENABLE)

static HcfX509Certificate *ConvertToHcfCertificate(X509 *cert)
{
    if (cert == nullptr) {
        return nullptr;
    }
    unsigned char *derBuf = nullptr;
    int derLen = i2d_X509(cert, &derBuf);
    if (derLen <= 0 || derBuf == nullptr) {
        return nullptr;
    }
    CfEncodingBlob certBlob = {derBuf, static_cast<size_t>(derLen), CF_FORMAT_DER};
    HcfX509Certificate *hcfCert = nullptr;
    CfResult ret = HcfX509CertificateCreate(&certBlob, &hcfCert);
    OPENSSL_free(derBuf);
    return ret == CF_SUCCESS ? hcfCert : nullptr;
}

static bool FillVerifiedCertChain(STACK_OF(X509) *chain, HcfX509CertValidatorParams &params,
                                  std::vector<HcfX509Certificate *> &untrustedCerts,
                                  std::vector<HcfX509Certificate *> &trustedCerts)
{
    if (chain == nullptr) {
        return false;
    }
    using ChainSize = decltype(sk_X509_num(chain));
    const ChainSize count = sk_X509_num(chain);
    if (count == 0) {
        return false;
    }
    for (ChainSize i = 1; i < count - 1; i++) {
        HcfX509Certificate *hcfCert = ConvertToHcfCertificate(sk_X509_value(chain, i));
        if (hcfCert == nullptr) {
            return false;
        }
        untrustedCerts.emplace_back(hcfCert);
    }
    HcfX509Certificate *trustAnchor = ConvertToHcfCertificate(sk_X509_value(chain, count - 1));
    if (trustAnchor == nullptr) {
        return false;
    }
    trustedCerts.emplace_back(trustAnchor);
    if (!untrustedCerts.empty()) {
        params.untrustedCerts.data = untrustedCerts.data();
        params.untrustedCerts.count = static_cast<uint32_t>(untrustedCerts.size());
    }
    params.trustedCerts.data = trustedCerts.data();
    params.trustedCerts.count = static_cast<uint32_t>(trustedCerts.size());
    return true;
}

enum RevocationStatus {
    REVOCATION_OK = 0,
    REVOCATION_REVOKED = 1,
    REVOCATION_FAILED = 2,
};

struct RevocationCheckContext {
    RevocationCheckContext() = default;
    ~RevocationCheckContext();
    RevocationCheckContext(const RevocationCheckContext &) = delete;
    RevocationCheckContext &operator=(const RevocationCheckContext &) = delete;

    unsigned char *derBuf = nullptr;
    HcfCertChainValidator *validator = nullptr;
    HcfX509Certificate *x509Cert = nullptr;
    std::vector<HcfX509Certificate *> untrustedCerts;
    std::vector<HcfX509Certificate *> trustedCerts;
    int32_t revocationFlags[3] = {static_cast<int32_t>(CERT_REVOCATION_CRL_CHECK),
                                  static_cast<int32_t>(CERT_REVOCATION_OCSP_CHECK),
                                  static_cast<int32_t>(CERT_REVOCATION_PREFER_OCSP)};
    HcfX509CertRevokedParams revokedParams = {};
    HcfX509CertValidatorParams params = {};
    HcfCertVerifyResult result = {};
};

static void DestroyHcfCertificates(std::vector<HcfX509Certificate *> &certificates)
{
    for (auto certificate : certificates) {
        certificate->base.base.destroy(&certificate->base.base);
    }
    certificates.clear();
}

RevocationCheckContext::~RevocationCheckContext()
{
    HcfFreeCertVerifyResult(&result);
    DestroyHcfCertificates(untrustedCerts);
    DestroyHcfCertificates(trustedCerts);
    if (x509Cert != nullptr) {
        x509Cert->base.base.destroy(&x509Cert->base.base);
        x509Cert = nullptr;
    }
    if (validator != nullptr) {
        validator->base.destroy(&validator->base);
        validator = nullptr;
    }
    OPENSSL_free(derBuf);
    derBuf = nullptr;
}

static bool CreateRevocationCheckContext(X509 *cert, RevocationCheckContext &context)
{
    int derLen = i2d_X509(cert, &context.derBuf);
    if (derLen <= 0 || context.derBuf == nullptr) {
        NETSTACK_LOGE("CheckCertRevocation: i2d_X509 failed");
        return false;
    }
    CfResult ret = HcfCertChainValidatorCreate("PKIX", &context.validator);
    if (ret != CF_SUCCESS || context.validator == nullptr) {
        NETSTACK_LOGE("CheckCertRevocation: create validator failed, ret=%{public}d", ret);
        return false;
    }
    CfEncodingBlob certBlob = {context.derBuf, static_cast<size_t>(derLen), CF_FORMAT_DER};
    ret = HcfX509CertificateCreate(&certBlob, &context.x509Cert);
    if (ret != CF_SUCCESS || context.x509Cert == nullptr) {
        NETSTACK_LOGE("CheckCertRevocation: create x509 cert failed, ret=%{public}d", ret);
        return false;
    }
    return true;
}

static bool PrepareRevocationParams(STACK_OF(X509) *chain, RevocationCheckContext &context)
{
    context.revokedParams.size = sizeof(HcfX509CertRevokedParams);
    context.revokedParams.revocationFlags = {
        context.revocationFlags, static_cast<uint32_t>(std::size(context.revocationFlags))};
    context.revokedParams.crls = {nullptr, 0};
    context.revokedParams.allowDownloadCrl = true;
    context.revokedParams.allowOcspCheckOnline = true;
    context.revokedParams.ocspResponses = {nullptr, 0};
    context.revokedParams.ocspDigest = OCSP_DIGEST_SHA256;
    context.revokedParams.enableRevocationCache = true;
    context.params.size = sizeof(HcfX509CertValidatorParams);
    context.params.allowDownloadIntermediateCa = false;
    context.params.validateDate = true;
    context.params.revokedParams = &context.revokedParams;
    if (!FillVerifiedCertChain(chain, context.params, context.untrustedCerts, context.trustedCerts)) {
        NETSTACK_LOGE("PrepareRevocationParams: failed to copy the verified certificate chain");
        return false;
    }
    context.params.trustSystemCa = true;
    return true;
}

static RevocationStatus GetRevocationStatus(CfResult result, const std::string &errorMessage)
{
    if (result == CF_ERR_CERT_REVOKED) {
        NETSTACK_LOGE("CheckCertRevocation: certificate is revoked");
        return REVOCATION_REVOKED;
    }
    if (result != CF_SUCCESS) {
        NETSTACK_LOGE("CheckCertRevocation: status undetermined, ret=%{public}d msg=%{public}s", result,
                      errorMessage.c_str());
        return REVOCATION_FAILED;
    }
    return REVOCATION_OK;
}

static RevocationStatus CheckCertRevocation(STACK_OF(X509) *chain, X509 *cert)
{
    if (chain == nullptr || cert == nullptr) {
        return REVOCATION_FAILED;
    }
    RevocationCheckContext context;
    if (!CreateRevocationCheckContext(cert, context)) {
        return REVOCATION_FAILED;
    }
    if (!PrepareRevocationParams(chain, context)) {
        return REVOCATION_FAILED;
    }
    CfResult result =
        context.validator->validateX509Cert(context.validator, context.x509Cert, &context.params, &context.result);
    std::string errorMessage;
    if (result != CF_SUCCESS && context.result.error != nullptr && context.result.error->errorMsg != nullptr) {
        errorMessage = context.result.error->errorMsg;
    }
    return GetRevocationStatus(result, errorMessage);
}

static bool ShouldCheckCertRevocation(const RequestContext *requestContext)
{
    return requestContext != nullptr && requestContext->options.GetEnableCertRevocationCheck() &&
        !requestContext->options.GetCanSkipCertVerifyFlag();
}

static int ApplyRevocationResult(int preverifyOk, X509_STORE_CTX *ctx)
{
    RevocationStatus status = CheckCertRevocation(
        X509_STORE_CTX_get0_chain(ctx), X509_STORE_CTX_get0_cert(ctx));
    if (status == REVOCATION_REVOKED) {
        X509_STORE_CTX_set_error(ctx, X509_V_ERR_CERT_REVOKED);
        return 0;
    }
    if (status == REVOCATION_FAILED) {
        NETSTACK_LOGE("ApplyRevocationResult: revocation status undetermined, rejecting handshake");
        X509_STORE_CTX_set_error(ctx, X509_V_ERR_APPLICATION_VERIFICATION);
        return 0;
    }
    return preverifyOk;
}

#ifdef NETSTACK_CERT_CHAIN_BORINGSSL
static bool CheckVerifiedChainRevocation(STACK_OF(X509) *chain)
{
    if (chain == nullptr || sk_X509_num(chain) == 0) {
        return false;
    }
    return CheckCertRevocation(chain, sk_X509_value(chain, 0)) == REVOCATION_OK;
}
#endif

#ifndef HTTP_MULTIPATH_CERT_ENABLE
static int CertRevocationVerifyCallback(int preverifyOk, X509_STORE_CTX *ctx)
{
    if (ctx == nullptr) {
        return preverifyOk;
    }
    int depth = X509_STORE_CTX_get_error_depth(ctx);
    if (depth != 0 || preverifyOk != 1) {
        return preverifyOk;
    }
    return ApplyRevocationResult(preverifyOk, ctx);
}

static CURLcode InstallCertRevocationVerifyCallback(void *sslCtx, RequestContext *requestContext)
{
    if (!ShouldCheckCertRevocation(requestContext)) {
        return CURLE_OK;
    }
    SSL_CTX *revocationCtx = static_cast<SSL_CTX *>(sslCtx);
    if (revocationCtx == nullptr) {
        NETSTACK_LOGE("SslCtxFunction: SSL_CTX is null, cannot register revocation callback");
        return CURLE_SSL_CERTPROBLEM;
    }
    int verifyMode = SSL_CTX_get_verify_mode(revocationCtx);
    if ((verifyMode & SSL_VERIFY_PEER) == 0) {
        NETSTACK_LOGI("SslCtxFunction: peer verification disabled, revocation check skipped");
        return CURLE_OK;
    }
    SSL_CTX_set_verify(revocationCtx, verifyMode, CertRevocationVerifyCallback);
    NETSTACK_LOGI("SslCtxFunction: cert revocation verify callback registered");
    return CURLE_OK;
}
#endif // HTTP_MULTIPATH_CERT_ENABLE
#endif // HTTP_ONLY_VERIFY_ROOT_CA_ENABLE && HTTP_CERT_REVOCATION_ENABLE

CURLcode HttpExec::SslCtxFunction(CURL *curl, void *sslCtx, void *request_context)
{
    auto requestContext = static_cast<RequestContext *>(request_context);
    if (requestContext == nullptr) {
        NETSTACK_LOGE("requestContext is null");
        return CURLE_SSL_CERTPROBLEM;
    }

    napi_ref validationCallback = requestContext->options.GetValidationCallback();
    if (validationCallback != nullptr) {
#ifdef HTTP_ONLY_VERIFY_ROOT_CA_ENABLE
        SSL_CTX *ctx = static_cast<SSL_CTX *>(sslCtx);
        if (!ctx) {
            NETSTACK_LOGE("SslCtxFunction: SSL_CTX is null");
            return CURLE_SSL_CERTPROBLEM;
        }
        SSL_CTX_set_cert_verify_callback(ctx, CustomValidationCallback, requestContext);
        NETSTACK_LOGI("SslCtxFunction: custom validation callback registered via SSL_CTX_set_cert_verify_callback");
#endif
        return CURLE_OK;
    }

    CURLcode result = MultiPathSslCtxFunction(curl, sslCtx, requestContext);
    if (result != CURLE_OK) {
        return result;
    }

#ifdef HTTP_ONLY_VERIFY_ROOT_CA_ENABLE
#ifdef HTTP_MULTIPATH_CERT_ENABLE
    // Preserve pin verification when certificate verification is skipped.
    if (requestContext->options.GetCanSkipCertVerifyFlag() &&
        !requestContext->GetPinnedPubkey().empty()) {
        return VerifyRootCaSslCtxFunction(curl, sslCtx, requestContext);
    }
#else
    if (!requestContext->GetPinnedPubkey().empty()) {
        return VerifyRootCaSslCtxFunction(curl, sslCtx, requestContext);
    }
#endif
#endif

#ifdef HTTP_MULTIPATH_CERT_ENABLE
    InstallMultiCandidateCertVerifyCallback(sslCtx, requestContext);
#elif defined(HTTP_ONLY_VERIFY_ROOT_CA_ENABLE) && defined(HTTP_CERT_REVOCATION_ENABLE)
    return InstallCertRevocationVerifyCallback(sslCtx, requestContext);
#endif
    return CURLE_OK;
}

#ifdef HTTP_MULTIPATH_CERT_ENABLE
void HttpExec::InstallMultiCandidateCertVerifyCallback(void *sslCtx, RequestContext *requestContext)
{
    if (requestContext->options.GetCanSkipCertVerifyFlag() || sslCtx == nullptr) {
        return;
    }
    SSL_CTX_set_cert_verify_callback(
        static_cast<SSL_CTX *>(sslCtx),
#ifdef HTTP_ONLY_VERIFY_ROOT_CA_ENABLE
        HttpMultiCandidateCertVerifyCallback,
        requestContext);
#else
#ifdef NETSTACK_CERT_CHAIN_BORINGSSL
        OHOS::NetStack::CertChainBsl::CustomCertVerifyCallback,
#else
        OHOS::NetStack::CertChain::CustomCertVerifyCallback,
#endif
        nullptr);
#endif
    NETSTACK_LOGI("SslCtxFunction: cert chain multi-round verifier installed");
}
#endif // HTTP_MULTIPATH_CERT_ENABLE

#ifdef HTTP_MULTIPATH_CERT_ENABLE
static void FreeX509InfoStack(STACK_OF(X509_INFO) *inf)
{
    if (inf == nullptr) {
        return;
    }
    /* sk_X509_INFO_pop_free calls X509_INFO_free through a void(*)(void) cast: the type-punned
     * indirect call is rejected by CFI when the crypto library is statically linked into a
     * cfi-instrumented module, so free each element with a direct call and release the stack
     * container separately. */
    for (int i = 0; i < sk_X509_INFO_num(inf); ++i) {
        X509_INFO_free(sk_X509_INFO_value(inf, i));
    }
    sk_X509_INFO_free(inf);
}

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

    /* add each entry from PEM file to x509_store */
    for (int i = 0; i < static_cast<int>(sk_X509_INFO_num(inf)); ++i) {
        auto itmp = sk_X509_INFO_value(inf, i);
        if (!itmp) {
            continue;
        }
        if ((itmp->x509 && X509_STORE_add_cert(store, itmp->x509) != 1) ||
            (itmp->crl && X509_STORE_add_crl(store, itmp->crl) != 1)) {
            NETSTACK_LOGE("add caCert or crt failed");
            FreeX509InfoStack(inf);
            BIO_free(cbio);
            return false;
        }
    }

    FreeX509InfoStack(inf);
    BIO_free(cbio);
    return true;
}
#endif // HTTP_MULTIPATH_CERT_ENABLE

CURLcode HttpExec::MultiPathSslCtxFunction(CURL *curl, void *sslCtx, void *request_context)
{
#ifdef HTTP_MULTIPATH_CERT_ENABLE
    auto requestContext = static_cast<RequestContext *>(request_context);
    if (requestContext == nullptr) {
        NETSTACK_LOGE("requestContext is null");
        return CURLE_SSL_CERTPROBLEM;
    }
    requestContext->GetTrace().Tracepoint(TraceEvents::TLS);
    auto &certsPath = requestContext->GetCertsPath();
    if (sslCtx == nullptr) {
        NETSTACK_LOGE("ssl_ctx is null");
        return CURLE_SSL_CERTPROBLEM;
    }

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
    if (!requestContext->options.GetCaData().empty()) {
        auto x509Store = SSL_CTX_get_cert_store(static_cast<SSL_CTX *>(sslCtx));
        if (!x509Store || !LoadCaCertFromString(x509Store, requestContext->options.GetCaData())) {
            return CURLE_SSL_CACERT_BADFILE;
        }
    }
#endif // HTTP_MULTIPATH_CERT_ENABLE
    return CURLE_OK;
}

#ifdef HTTP_ONLY_VERIFY_ROOT_CA_ENABLE
static int VerifyCertPubkey(X509 *cert, const std::string &pinnedPubkey)
{
    if (pinnedPubkey.empty()) {
        // if no pinned pubkey specified, don't pin (Curl default)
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

#ifdef HTTP_MULTIPATH_CERT_ENABLE
int HttpExec::HttpMultiCandidateCertVerifyCallback(X509_STORE_CTX *ctx, void *arg)
{
    auto requestContext = static_cast<RequestContext *>(arg);
    if (ctx == nullptr || requestContext == nullptr) {
        return 0;
    }
    OHOS::NetStack::CertChain::CertVerifyPolicy policy = {
        [](STACK_OF(X509) *chain, void *context) {
            auto request = static_cast<RequestContext *>(context);
            if (!HttpExec::VerifyPinnedPubkeyForChain(chain, request->GetPinnedPubkey())) {
                return false;
            }
#if defined(NETSTACK_CERT_CHAIN_BORINGSSL) && defined(HTTP_CERT_REVOCATION_ENABLE)
            if (ShouldCheckCertRevocation(request)) {
                return CheckVerifiedChainRevocation(chain);
            }
#endif
            return true;
        }, requestContext};
#ifdef NETSTACK_CERT_CHAIN_BORINGSSL
    return OHOS::NetStack::CertChainBsl::CustomCertVerifyCallback(ctx, &policy);
#else
    int result = OHOS::NetStack::CertChain::CustomCertVerifyCallback(ctx, &policy);
#ifdef HTTP_CERT_REVOCATION_ENABLE
    if (result != 1 || !ShouldCheckCertRevocation(requestContext)) {
        return result;
    }
    return ApplyRevocationResult(result, ctx);
#else
    return result;
#endif
#endif
}

bool HttpExec::VerifyPinnedPubkeyForChain(STACK_OF(X509) *chain, const std::string &pinnedPubkey)
{
    if (pinnedPubkey.empty()) {
        return true;
    }
    if (chain == nullptr) {
        return false;
    }
    auto count = sk_X509_num(chain);
    if (count == 0) {
        return false;
    }
    X509 *root = sk_X509_value(chain, count - 1);
    X509 *leaf = sk_X509_value(chain, 0);
    // Preserve the existing root-or-leaf pin policy.
    return VerifyCertPubkey(root, pinnedPubkey) == CURLE_OK ||
        VerifyCertPubkey(leaf, pinnedPubkey) == CURLE_OK;
}
#endif // HTTP_MULTIPATH_CERT_ENABLE

static int VerifyCallback(int preverifyOk, X509_STORE_CTX *ctx)
{
    X509 *cert;
    int err, depth;
    SSL *ssl;

    cert = X509_STORE_CTX_get_current_cert(ctx);
    err = X509_STORE_CTX_get_error(ctx);
    depth = X509_STORE_CTX_get_error_depth(ctx);

    NETSTACK_LOGI("X509_STORE_CTX error code %{public}d, depth %{public}d", err, depth);

    ssl = static_cast<SSL *>(X509_STORE_CTX_get_ex_data(ctx, SSL_get_ex_data_X509_STORE_CTX_idx()));
    if (ssl == nullptr) {
        NETSTACK_LOGE("ssl is null, fail");
        return 0;
    }
    SSL_CTX *sslCtx = SSL_get_SSL_CTX(ssl);
    if (sslCtx == nullptr) {
        NETSTACK_LOGE("sslCtx is null, fail");
        return 0;
    }
    RequestContext *requestContext = static_cast<RequestContext *>(SSL_CTX_get_ex_data(sslCtx,
        SSL_CTX_EX_DATA_REQUEST_CONTEXT_INDEX));
    if (requestContext == nullptr) {
        NETSTACK_LOGE("requestContext is null, fail");
        return 0;
    }

#ifdef HTTP_CERT_REVOCATION_ENABLE
    if (ShouldCheckCertRevocation(requestContext) && depth == 0 && preverifyOk == 1) {
        if (ApplyRevocationResult(preverifyOk, ctx) == 0) {
            return 0;
        }
    }
#endif
    if (requestContext->IsRootCaVerifiedOk()) {
        // root CA hash verified, normal procedure.
        return preverifyOk;
    }
    int verifyResult = VerifyCertPubkey(cert, requestContext->GetPinnedPubkey());
    if (!requestContext->IsRootCaVerified()) {
        // not verified yet, so this is the root CA verifying.
        NETSTACK_LOGD("Verifying Root CA.");
        requestContext->SetRootCaVerifiedOk(verifyResult == CURLE_OK);
        requestContext->SetRootCaVerified();
    }
    if (verifyResult != CURLE_OK && depth == 0) {
        // peer site certificate, since root ca verify not ok, and peer site is also not ok
        // return failed.
        return 0;
    }
    return preverifyOk;
}
#endif

CURLcode HttpExec::VerifyRootCaSslCtxFunction(CURL *curl, void *sslCtx, void *context)
{
#ifdef HTTP_ONLY_VERIFY_ROOT_CA_ENABLE
    SSL_CTX *ctx = static_cast<SSL_CTX *>(sslCtx);
    if (ctx == nullptr) {
        NETSTACK_LOGE("VerifyRootCaSslCtxFunction: sslCtx is null");
        return CURLE_SSL_CERTPROBLEM;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, VerifyCallback);
    SSL_CTX_set_ex_data(ctx, SSL_CTX_EX_DATA_REQUEST_CONTEXT_INDEX, context);
#endif
    return CURLE_OK;
}

[[maybe_unused]] void TrustUser0AndUserCa(std::vector<std::string> &certs)
{
#ifdef HTTP_MULTIPATH_CERT_ENABLE
    if (NetManagerStandard::NetworkSecurityConfig::GetInstance().TrustUser0Ca()) {
        certs.emplace_back(USER_CERT_ROOT_PATH);
    }
    if (NetManagerStandard::NetworkSecurityConfig::GetInstance().TrustUserCa()) {
        certs.emplace_back(BASE_PATH + std::to_string(getuid() / UID_TRANSFORM_DIVISOR));
    }
#endif
}

bool HttpExec::SetServerSSLCertOption(CURL *curl, OHOS::NetStack::Http::RequestContext *context)
{
#ifndef NO_SSL_CERTIFICATION
#ifdef HAS_NETMANAGER_BASE
    auto hostname = CommonUtils::GetHostnameFromURL(context->options.GetUrl());
#if !defined(WINDOWS_PLATFORM) && !defined(MAC_PLATFORM)
    std::vector<std::string> certs;
    // add app cert path
    auto ret = NetManagerStandard::NetworkSecurityConfig::GetInstance().GetTrustAnchorsForHostName(hostname, certs);
    if (ret != 0) {
        NETSTACK_LOGE("GetTrustAnchorsForHostName error. ret [%{public}d]", ret);
    }
#ifdef HTTP_MULTIPATH_CERT_ENABLE
    if (context->options.GetCanSkipCertVerifyFlag()) {
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSL_VERIFYPEER, 0L, context);
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSL_VERIFYHOST, 0L, context);
    } else if (context->options.GetValidationCallback() != nullptr) {
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSL_VERIFYPEER, 0L, context);
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSL_VERIFYHOST, 0L, context);
        if (context->GetValidationCallbackTsfn() == nullptr) {
            if (!CreateValidationCallbackTsfn(context, context->options.GetValidationCallback())) {
                NETSTACK_LOGE("SetServerSSLCertOption: failed to create validation callback tsfn");
                return false;
            }
        }
        NETSTACK_LOGI("SSL default verification disabled, custom validation callback will be used");
    } else {
        // add user cert path
        TrustUser0AndUserCa(certs);
        // add system cert path
        certs.emplace_back(HttpConstant::HTTP_PREPARE_CA_PATH);
        context->SetCertsPath(std::move(certs), context->options.GetCaPath());
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSL_VERIFYPEER, 1L, context);
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSL_VERIFYHOST,
            GetSslVerifyHostValue(context->options), context);
    }
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_CAINFO, nullptr, context);
#else
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_CAINFO, nullptr, context);
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSL_VERIFYPEER, 0L, context);
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSL_VERIFYHOST, 0L, context);
#endif // HTTP_MULTIPATH_CERT_ENABLE
#else
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSL_VERIFYPEER, 0L, context);
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSL_VERIFYHOST, 0L, context);
#endif //  !defined(WINDOWS_PLATFORM) && !defined(MAC_PLATFORM)
    // pin trusted certifcate keys.
    if (!NetManagerStandard::NetworkSecurityConfig::GetInstance().IsPinOpenMode(hostname) ||
        NetManagerStandard::NetworkSecurityConfig::GetInstance().IsPinOpenModeVerifyRootCa(hostname)) {
        std::string pins;
        auto ret1 = NetManagerStandard::NetworkSecurityConfig::GetInstance().GetPinSetForHostName(hostname, pins);
        if (ret1 != 0 || pins.empty()) {
            NETSTACK_LOGD("Get no pinset by host name[%{public}s]", hostname.c_str());
        } else if (NetManagerStandard::NetworkSecurityConfig::GetInstance().IsPinOpenModeVerifyRootCa(hostname)) {
            context->SetPinnedPubkey(pins);
        } else {
            NETSTACK_LOGD("curl set pin =[%{public}s]", pins.c_str());
            NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_PINNEDPUBLICKEY, pins.c_str(), context);
        }
    }
#if defined(HTTP_MULTIPATH_CERT_ENABLE) || defined(HTTP_ONLY_VERIFY_ROOT_CA_ENABLE)
    if (context->options.GetSslType() != SslType::TLCP) {
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSL_CTX_FUNCTION, SslCtxFunction, context);
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSL_CTX_DATA, context, context);
    }
#endif
#else
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_CAINFO, nullptr, context);
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSL_VERIFYPEER, 0L, context);
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSL_VERIFYHOST, 0L, context);
#endif // HAS_NETMANAGER_BASE
#else
    // in real life, you should buy a ssl certification and rename it to /etc/ssl/cert.pem
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSL_VERIFYHOST, 0L, context);
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSL_VERIFYPEER, 0L, context);
#endif // NO_SSL_CERTIFICATION
    if (!SetSslTypeAndClientEncCert(curl, context)) {
        return false;
    }
    int partialChain = context->options.GetPartialChain();
    if (partialChain >= 0) {
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSLPARTIALCHAIN, partialChain, context);
    }

    return true;
}

long HttpExec::GetSslVerifyHostValue(const HttpRequestOptions &options)
{
    long verifyHost = options.GetSslServerHostnameVerification() ? 2L : 0L;
    return verifyHost;
}

bool HttpExec::SetCertPinnerOption(CURL *curl, RequestContext *context)
{
    auto certPIN = context->options.GetCertificatePinning();
    if (certPIN.empty()) {
        NETSTACK_LOGD("CertificatePinning is empty");
        return true;
    }

    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_PINNEDPUBLICKEY, certPIN.c_str(), context);
    return true;
}

bool HttpExec::SetDnsOption(CURL *curl, RequestContext *context)
{
    std::vector<std::string> dnsServers = context->options.GetDnsServers();
    if (dnsServers.empty()) {
        return true;
    }
    std::string serverList;
    for (auto &server : dnsServers) {
        serverList += server + ",";
        NETSTACK_LOGD("SetDns server: %{public}s", CommonUtils::AnonymizeIp(server).c_str());
    }
    serverList.pop_back();
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_DNS_SERVERS, serverList.c_str(), context);
    return true;
}

bool HttpExec::SetPreRequestOption(CURL *curl, RequestContext *context)
{
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_PREREQFUNCTION, CacheCurlPreRequestExtraInfo, context);
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_PREREQDATA, context, context);
    return true;
}

bool HttpExec::ParseHostAndPortFromUrl(const std::string &url, std::string &host, uint16_t &port)
{
    CURLU *cu = curl_url();
    if (!cu) {
        NETSTACK_LOGE("out of memory");
        return false;
    }
    if (curl_url_set(cu, CURLUPART_URL, url.c_str(), 0)) {
        NETSTACK_LOGE("not a normalized URL");
        curl_url_cleanup(cu);
        return false;
    }
    char *chost = nullptr;
    char *cport = nullptr;

    (void)curl_url_get(cu, CURLUPART_HOST, &chost, 0);
    (void)curl_url_get(cu, CURLUPART_PORT, &cport, CURLU_DEFAULT_PORT);
    if (chost != nullptr) {
        host = chost;
        curl_free(chost);
    }
    if (cport != nullptr) {
        int parsedPort = atoi(cport);
        if (parsedPort >= 0 && parsedPort <= 65535) {
            port = static_cast<uint16_t>(parsedPort);
        }
        curl_free(cport);
    }
    curl_url_cleanup(cu);
    return !host.empty();
}

bool HttpExec::SetDnsResolvOption(CURL *curl, RequestContext *context)
{
    std::string host = "";
    uint16_t port = 0;
    if (!ParseHostAndPortFromUrl(context->options.GetUrl(), host, port)) {
        NETSTACK_LOGE("get host and port failed");
        return true;
    }
#ifdef HAS_NETMANAGER_BASE
    struct addrinfo *res = nullptr;
    int ret = getaddrinfo_custom(host.c_str(), nullptr, nullptr, &res);
    if (ret == 0) {
        NETSTACK_LOGI("SetDnsResolvOption use getaddrinfo_custom");
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_USE_DNS_INTERCEPTOR, 1L, context);
    } else {
        ret = getaddrinfo_hook(host.c_str(), nullptr, nullptr, &res);
    }
    if (ret < 0) {
        return true;
    }

    struct curl_slist *hostSlist = nullptr;
    for (struct addrinfo *p = res; p != nullptr; p = p->ai_next) {
        char ipstr[INET6_ADDRSTRLEN];
        void *addr = nullptr;

        if (p->ai_family == AF_INET) {
            struct sockaddr_in *ipv4 = reinterpret_cast<struct sockaddr_in *>(p->ai_addr);
            addr = &ipv4->sin_addr;
        } else if (p->ai_family == AF_INET6) {
            struct sockaddr_in6 *ipv6 = reinterpret_cast<struct sockaddr_in6 *>(p->ai_addr);
            addr = &ipv6->sin6_addr;
        } else {
            continue;
        }
        if (inet_ntop(p->ai_family, addr, ipstr, sizeof(ipstr)) == NULL) {
            continue;
        }
        std::string resolvHost = host + ":" + std::to_string(port) + ":" + ipstr;
        hostSlist = curl_slist_append(hostSlist, resolvHost.c_str());
    }
    freeaddrinfo(res);
    if (hostSlist == nullptr) {
        NETSTACK_LOGE("no valid ip");
        return true;
    }
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_RESOLVE, hostSlist, context);
    context->SetCurlHostList(hostSlist);
#endif
    return true;
}

bool HttpExec::SetRequestOption(CURL *curl, RequestContext *context)
{
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_HTTP_VERSION, context->options.GetHttpVersion(), context);
    const std::string range = context->options.GetRangeString();
    if (range.empty()) {
        // Some servers don't like requests that are made without a user-agent field, so we provide one
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_USERAGENT, HttpConstant::HTTP_DEFAULT_USER_AGENT, context);
    } else {
        // https://curl.se/libcurl/c/CURLOPT_RANGE.html
        if (context->options.GetMethod() == HttpConstant::HTTP_METHOD_PUT) {
            context->SetErrorCode(CURLE_RANGE_ERROR);
            NETSTACK_LOGE(
                "For HTTP PUT uploads this option should not be used, since it may conflict with other options.");
            return false;
        }
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_RANGE, range.c_str(), context);
    }
    if (!context->options.GetDohUrl().empty()) {
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_DOH_URL, context->options.GetDohUrl().c_str(), context);
    }

    SetCertPinnerOption(curl, context);
    SetDnsOption(curl, context);
    SetSSLCertOption(curl, context);
    SetMultiPartOption(curl, context);
    SetDnsResolvOption(curl, context);
    SetDnsCacheOption(curl, context);
    SetIpResolve(curl, context);
    SetTCPOption(curl, context);
#ifdef HTTP_DEADFLOWRESET_FEATURE
    SetDeadFlowResetOption(curl, context);
#endif
    return true;
}

// Returns false if any curl option cannot be applied. NETSTACK_CURL_EASY_SET_OPTION returns from
// this helper on failure, while successful configuration reaches the final true result.
bool HttpExec::SetConnectionPolicyOptions(CURL *curl, RequestContext *context)
{
    CurlLongOptionSetter setOption = [](CURL *handle, CURLoption option, long value) {
        return curl_easy_setopt(handle, option, value);
    };
    return SetConnectionPolicyOptions(curl, context, setOption);
}

bool HttpExec::SetConnectionPolicyOptions(CURL *curl, RequestContext *context,
    const CurlLongOptionSetter &setOption)
{
    auto applyOption = [curl, context, &setOption](CURLoption option, long value) {
        CURLcode result = setOption(curl, option, value);
        if (result == CURLE_OK) {
            return true;
        }
        NETSTACK_LOGE("Failed to set connection option: %{public}d, error: %{public}d", option, result);
        context->SetErrorCode(result);
        return false;
    };
    if (!context->options.GetReuseConnectionsFlag()) {
        if (!applyOption(CURLOPT_FORBID_REUSE, 1L) || !applyOption(CURLOPT_FRESH_CONNECT, 1L)) {
            return false;
        }
    }
#ifdef HTTP_CERT_REVOCATION_ENABLE
    if (context->options.GetEnableCertRevocationCheck()) {
        if (!applyOption(CURLOPT_FRESH_CONNECT, 1L) || !applyOption(CURLOPT_SSL_SESSIONID_CACHE, 0L)) {
            return false;
        }
    }
#endif
    return true;
}

bool HttpExec::SetOption(CURL *curl, RequestContext *context, struct curl_slist *requestHeader)
{
    const std::string &method = context->options.GetMethod();

    if (context->options.GetMethod() == HttpConstant::HTTP_METHOD_HEAD) {
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_NOBODY, 1L, context);
    }

    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_URL, context->options.GetUrl().c_str(), context);
#ifdef HAS_NETMANAGER_BASE
    bool ipv6Enable = NetSysIsIpv6Enable(0);
    bool ipv4Enable = NetSysIsIpv4Enable(0);
    if (!ipv6Enable) {
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_IPRESOLVE, CURL_IPRESOLVE_V4, context);
    } else if (!ipv4Enable) {
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_IPRESOLVE, CURL_IPRESOLVE_V6, context);
    }
#endif
    bool isFollowRedirectPostToGet =
        context->options.GetFollowRedirectPostToGet() && method == HttpConstant::HTTP_METHOD_POST;
    if (!method.empty()) {
        // When followRedirectPostToGet is enabled for a POST, do NOT pin the method via
        // CURLOPT_CUSTOMREQUEST: a custom request method suppresses libcurl's redirect-based
        // POST->GET conversion (CURLOPT_POSTREDIR), so the request would stay POST on 301/302/303.
        // Skipping it lets CURLOPT_POST below define the method and CURLOPT_POSTREDIR convert it.
        // For every other case (and when the option is off) keep the original behavior.
        if (!isFollowRedirectPostToGet) {
            NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_CUSTOMREQUEST, method.c_str(), context);
        }
    }

    bool needPost = (!MethodForGet(method) || context->bodyOrQueryConfigured_) && !context->options.GetBody().empty();
    if (isFollowRedirectPostToGet) {
        // Ensure the initial request really is a POST (even with an empty body) so that
        // CURLOPT_POSTREDIR can convert it to GET on 301/302/303.
        needPost = true;
    }
    if (needPost) {
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_POST, 1L, context);
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_POSTFIELDS, context->options.GetBody().c_str(), context);
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_POSTFIELDSIZE, context->options.GetBody().size(), context);
    }

    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_XFERINFOFUNCTION, ProgressCallback, context);
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_XFERINFODATA, context, context);
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_NOPROGRESS, 0L, context);

    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_WRITEFUNCTION, OnWritingMemoryBody, context);
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_WRITEDATA, context, context);

    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_HEADERFUNCTION, OnWritingMemoryHeader, context);
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_HEADERDATA, context, context);
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_HTTPHEADER, requestHeader, context);
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_FOLLOWLOCATION, 1L, context);
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_MAXREDIRS, context->options.GetMaxRedirects(), context);

    /* first #undef CURL_DISABLE_COOKIES in curl config */
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_COOKIEFILE, "", context);
    if (context->options.GetEnableAutoCookie()) {
        auto shareHandle = context->GetShareHandle();
        if (shareHandle) {
            NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SHARE, shareHandle.get(), context);
        }
    }
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_NOSIGNAL, 1L, context);
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_TIMEOUT_MS, context->options.GetReadTimeout(), context);
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_CONNECTTIMEOUT_MS, context->options.GetConnectTimeout(), context);
    if (!context->options.GetSniHostName().empty()) {
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SNI_HOSTNAME, context->options.GetSniHostName().c_str(), context);
    }

    if (!SetConnectionPolicyOptions(curl, context)) {
        return false;
    }

    int inactivityMs = context->options.GetInactivityMs();
    if (inactivityMs > 0) {
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_MAXAGE_CONN, static_cast<long>(inactivityMs / 1000), context);
    }

    if (!SetLowSpeedOption(curl, context)) {
        return false;
    }

#ifdef HAS_NETMANAGER_BASE
    if (context->options.GetPathPreference() == PathPreference::primaryCellular ||
        context->options.GetPathPreference() == PathPreference::secondaryCellular) {
        SetInterface(curl, context);
    }
#endif

    if (!SetRequestOption(curl, context)) {
        return false;
    }

    if (!SetOtherOption(curl, context)) {
        return false;
    }

    if (!SetAuthOptions(curl, context)) {
        return false;
    }
    if (context->options.GetFollowRedirectPostToGet()) {
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_POSTREDIR, CURL_REDIR_GET_ALL, context);
    }
    return true;
}

size_t HttpExec::OnWritingMemoryBody(const void *data, size_t size, size_t memBytes, void *userData)
{
    auto context = static_cast<RequestContext *>(userData);
    if (context == nullptr || !context->GetSharedManager()) {
        return 0;
    }
    if (size != 0 && memBytes > SIZE_MAX / size) {
        NETSTACK_LOGE("OnWritingMemoryBody: integer overflow detected");
        return 0;
    }
    if (context->GetSharedManager()->IsEventDestroy()) {
        context->StopAndCacheNapiPerformanceTiming(HttpConstant::RESPONSE_BODY_TIMING);
        return 0;
    }
    if (context->IsRequestInStream()) {
        if (size * memBytes > context->options.GetMaxLimit()) {
            NETSTACK_LOGE("stream response data exceeds the maximum limit");
            context->StopAndCacheNapiPerformanceTiming(HttpConstant::RESPONSE_BODY_TIMING);
            return 0;
        }
        context->SetTempData(data, size * memBytes);
        NapiUtils::CreateUvQueueWorkByModuleId(
            context->GetEnv(), std::bind(OnDataReceive, context->GetEnv(), napi_ok, context), context->GetModuleId());
        context->StopAndCacheNapiPerformanceTiming(HttpConstant::RESPONSE_BODY_TIMING);
        return size * memBytes;
    }

#if ENABLE_HTTP_INTERCEPT
    if (HttpInterceptor::RedirectionInterceptorBodyCallback(context, data, size, memBytes)) {
        return size * memBytes;
    }
#endif

    if (context->response.GetResult().size() > context->options.GetMaxLimit() ||
        (memBytes > 0 && size > context->options.GetMaxLimit() / memBytes) ||
        size * memBytes > context->options.GetMaxLimit()) {
        NETSTACK_LOGE("response data exceeds the maximum limit");
        context->StopAndCacheNapiPerformanceTiming(HttpConstant::RESPONSE_BODY_TIMING);
        return 0;
    }
    context->response.AppendResult(data, size * memBytes);
    context->StopAndCacheNapiPerformanceTiming(HttpConstant::RESPONSE_BODY_TIMING);
    return size * memBytes;
}

static void MakeSetCookieArray(napi_env env, napi_value header,
                               const std::pair<const std::basic_string<char>, std::basic_string<char>> &headerElement)
{
    std::vector<std::string> cookieVec =
        CommonUtils::Split(headerElement.second, HttpConstant::RESPONSE_KEY_SET_COOKIE_SEPARATOR);
    uint32_t index = 0;
    auto len = cookieVec.size();
    auto array = NapiUtils::CreateArray(env, len);
    for (const auto &setCookie : cookieVec) {
        auto str = NapiUtils::CreateStringUtf8(env, setCookie);
        NapiUtils::SetArrayElement(env, array, index, str);
        ++index;
    }
    NapiUtils::SetArrayProperty(env, header, HttpConstant::RESPONSE_KEY_SET_COOKIE, array);
}

static void MakeHeaderWithSetCookieArray(napi_env env, napi_value header, std::map<std::string, std::string> *headerMap)
{
    for (const auto &it : *headerMap) {
        if (!it.first.empty() && !it.second.empty()) {
            if (it.first == HttpConstant::RESPONSE_KEY_SET_COOKIE) {
                MakeSetCookieArray(env, header, it);
                continue;
            }
            NapiUtils::SetStringPropertyUtf8(env, header, it.first, it.second);
        }
    }
}

static void MakeHeaderStringMap(napi_env env, napi_value header, std::map<std::string, std::string> *headerMap)
{
    for (const auto &it : *headerMap) {
        if (!it.first.empty() && !it.second.empty()) {
            NapiUtils::SetStringPropertyUtf8(env, header, it.first, it.second);
        }
    }
}

void HttpExec::ResponseHeaderCallback(uv_work_t *work, int status)
{
    (void)status;

    if (work == nullptr || work->data == nullptr) {
        return;
    }
    auto workWrapper = static_cast<UvWorkWrapperShared *>(work->data);
    if (workWrapper == nullptr) {
        delete work;
        return;
    }
    napi_env env = workWrapper->env;
    auto headerMap = static_cast<std::map<std::string, std::string> *>(workWrapper->data);
    auto manager = workWrapper->manager;
    auto closeScope = [env](napi_handle_scope scope) { NapiUtils::CloseScope(env, scope); };
    std::unique_ptr<napi_handle_scope__, decltype(closeScope)> scope(NapiUtils::OpenScope(env), closeScope);
    napi_value header = NapiUtils::CreateObject(env);
    if (NapiUtils::GetValueType(env, header) == napi_object && headerMap != nullptr) {
        MakeHeaderWithSetCookieArray(env, header, headerMap);
    }
    std::pair<napi_value, napi_value> arg = {NapiUtils::GetUndefined(env), header};
    if (manager != nullptr) {
        manager->Emit(workWrapper->type, arg);
    }
    delete headerMap;
    headerMap = nullptr;
    delete workWrapper;
    workWrapper = nullptr;
    delete work;
    work = nullptr;
}

std::map<std::string, std::string> HttpExec::MakeHeaderWithSetCookie(RequestContext *context)
{
    std::map<std::string, std::string> tempMap = context->response.GetHeader();
    std::string setCookies;
    size_t loop = 0;
    for (const auto &setCookie : context->response.GetsetCookie()) {
        setCookies += setCookie;
        if (loop + 1 < context->response.GetsetCookie().size()) {
            setCookies += HttpConstant::RESPONSE_KEY_SET_COOKIE_SEPARATOR;
        }
        ++loop;
    }
    tempMap[HttpConstant::RESPONSE_KEY_SET_COOKIE] = setCookies;
    return tempMap;
}

std::map<std::string, std::string> HttpExec::MakeMetadataHeaderWithSetCookie(const HttpResponse &response)
{
    std::map<std::string, std::string> tempMap = response.GetHeader();
    std::string setCookies;
    size_t loop = 0;
    for (const auto &setCookie : response.GetsetCookie()) {
        setCookies += setCookie;
        if (loop + 1 < response.GetsetCookie().size()) {
            setCookies += HttpConstant::RESPONSE_KEY_SET_COOKIE_SEPARATOR;
        }
        ++loop;
    }
    tempMap[HttpConstant::RESPONSE_KEY_SET_COOKIE] = setCookies;
    return tempMap;
}

bool HttpExec::IsAppVisibleResponseCode(long responseCode)
{
    return responseCode >= 100 && responseCode <= 999;
}

bool HttpExec::IsStatusLineBlock(const std::string &headerBlock)
{
    return headerBlock.size() >= 8 && headerBlock.compare(0, 5, "HTTP/") == 0 &&
        headerBlock[5] >= '0' && headerBlock[5] <= '9';
}

std::string HttpExec::GetCurrentResponseHeaderBlock(const std::string &rawHeader)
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

std::string HttpExec::GetLastMetadataResponseHeaderBlock(const std::string &rawHeader)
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

void HttpExec::EmitResponseMetadata(RequestContext *context, uint32_t responseCode,
                                    std::map<std::string, std::string> &&headerMap)
{
    if (context == nullptr || context->GetSharedManager() == nullptr) {
        return;
    }
    auto manager = context->GetSharedManager();
    if (!manager->HasEventListener(ON_METADATA_RECEIVE)) {
        return;
    }
    auto headerPtr = std::make_shared<std::map<std::string, std::string>>(std::move(headerMap));
    napi_env env = context->GetEnv();
    uint64_t moduleId = context->GetModuleId();
    NapiUtils::CreateUvQueueWorkByModuleId(env, [env, manager, headerPtr, responseCode]() {
        if (!manager || manager->IsEventDestroy()) {
            return;
        }
        napi_value metadata = NapiUtils::CreateObject(env);
        if (NapiUtils::GetValueType(env, metadata) != napi_object) {
            return;
        }
        NapiUtils::SetUint32Property(env, metadata, HttpConstant::RESPONSE_KEY_RESPONSE_CODE, responseCode);
        napi_value header = NapiUtils::CreateObject(env);
        if (NapiUtils::GetValueType(env, header) == napi_object) {
            MakeHeaderStringMap(env, header, headerPtr.get());
            NapiUtils::SetNamedProperty(env, metadata, HttpConstant::RESPONSE_KEY_HEADER, header);
        }
        std::pair<napi_value, napi_value> arg = {NapiUtils::GetUndefined(env), metadata};
        manager->Emit(ON_METADATA_RECEIVE, arg);
    }, moduleId);
}

void HttpExec::EmitResponseMetadataFromRawHeader(RequestContext *context, uint32_t responseCode,
                                                 const std::string &rawHeader)
{
    if (context == nullptr || context->GetSharedManager() == nullptr ||
        !IsAppVisibleResponseCode(responseCode) ||
        !context->GetSharedManager()->HasEventListener(ON_METADATA_RECEIVE) || rawHeader.empty()) {
        return;
    }
    std::string currentBlock = GetLastMetadataResponseHeaderBlock(rawHeader);
    if (currentBlock.empty()) {
        return;
    }
    HttpResponse metadataResponse;
    metadataResponse.SetRawHeader(currentBlock);
    metadataResponse.ParseHeaders();
    EmitResponseMetadata(context, responseCode, MakeMetadataHeaderWithSetCookie(metadataResponse));
}

void HttpExec::EmitResponseMetadataFromCurl(RequestContext *context)
{
    if (context == nullptr || context->GetSharedManager() == nullptr ||
        !context->GetSharedManager()->HasEventListener(ON_METADATA_RECEIVE)) {
        return;
    }
    long responseCode = 0;
    CURL *curl = context->GetCurlHandle();
    if (curl == nullptr || curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &responseCode) != CURLE_OK ||
        !IsAppVisibleResponseCode(responseCode)) {
        return;
    }
    std::string currentBlock = GetCurrentResponseHeaderBlock(context->response.GetRawHeader());
    if (!IsStatusLineBlock(currentBlock)) {
        return;
    }
    EmitResponseMetadataFromRawHeader(context, static_cast<uint32_t>(responseCode), currentBlock);
}

size_t HttpExec::OnWritingMemoryHeader(const void *data, size_t size, size_t memBytes, void *userData)
{
    auto context = static_cast<RequestContext *>(userData);
    if (context == nullptr) {
        return 0;
    }
    if (size != 0 && memBytes > SIZE_MAX / size) {
        NETSTACK_LOGE("OnWritingMemoryHeader: integer overflow detected");
        return 0;
    }
    context->GetTrace().Tracepoint(TraceEvents::RECEIVING);
    auto sharedManager = context->GetSharedManager();
    if (sharedManager == nullptr || sharedManager->IsEventDestroy()) {
        context->StopAndCacheNapiPerformanceTiming(HttpConstant::RESPONSE_HEADER_TIMING);
        return 0;
    }
    context->response.AppendRawHeader(data, size * memBytes);
    if (CommonUtils::EndsWith(context->response.GetRawHeader(), HttpConstant::HTTP_RESPONSE_HEADER_SEPARATOR)) {
        context->response.ParseHeaders();
        auto headerMap = new std::map<std::string, std::string>(MakeHeaderWithSetCookie(context));
        sharedManager->EmitByUvWithoutCheckShared(ON_HEADER_RECEIVE, headerMap, ResponseHeaderCallback);
        auto headersMap = new std::map<std::string, std::string>(MakeHeaderWithSetCookie(context));
        sharedManager->EmitByUvWithoutCheckShared(ON_HEADERS_RECEIVE, headersMap, ResponseHeaderCallback);

        EmitResponseMetadataFromCurl(context);
    }
    context->StopAndCacheNapiPerformanceTiming(HttpConstant::RESPONSE_HEADER_TIMING);
    return size * memBytes;
}

void HttpExec::OnDataReceive(napi_env env, napi_status status, void *data)
{
    auto context = static_cast<RequestContext *>(data);
    if (context == nullptr) {
        NETSTACK_LOGE("context is nullptr");
        return;
    }

    void *buffer = nullptr;
    auto tempData = context->GetTempData();
    context->PopTempData();
    if (tempData.empty()) {
        NETSTACK_LOGI("[GetTempData] tempDate is empty!");
        return;
    }
    napi_value arrayBuffer = NapiUtils::CreateArrayBuffer(context->GetEnv(), tempData.size(), &buffer);
    if (buffer == nullptr || arrayBuffer == nullptr) {
        return;
    }
    if (memcpy_s(buffer, tempData.size(), tempData.data(), tempData.size()) != EOK) {
        NETSTACK_LOGE("[CreateArrayBuffer] memory copy failed");
        return;
    }
    context->EmitSharedManager(ON_DATA_RECEIVE,
                               std::make_pair(NapiUtils::GetUndefined(context->GetEnv()), arrayBuffer));
}

void HttpExec::OnDataProgress(napi_env env, napi_status status, void *data)
{
    auto context = static_cast<RequestContext *>(data);
    if (context == nullptr) {
        NETSTACK_LOGD("OnDataProgress context is null");
        return;
    }
    auto progress = NapiUtils::CreateObject(context->GetEnv());
    if (NapiUtils::GetValueType(context->GetEnv(), progress) == napi_undefined) {
        return;
    }
    auto dlLen = context->GetDlLen();
    if (dlLen.tLen && dlLen.nLen) {
        NapiUtils::SetUint32Property(context->GetEnv(), progress, "receiveSize", static_cast<uint32_t>(dlLen.nLen));
        NapiUtils::SetUint32Property(context->GetEnv(), progress, "totalSize", static_cast<uint32_t>(dlLen.tLen));

        context->EmitSharedManager(ON_DATA_RECEIVE_PROGRESS,
                                   std::make_pair(NapiUtils::GetUndefined(context->GetEnv()), progress));
    }
}

__attribute__((no_sanitize("cfi"))) void HttpExec::OnDataUploadProgress(napi_env env, napi_status status, void *data)
{
    auto context = static_cast<RequestContext *>(data);
    if (context == nullptr) {
        NETSTACK_LOGD("OnDataUploadProgress context is null");
        return;
    }
    auto progress = NapiUtils::CreateObject(context->GetEnv());
    if (NapiUtils::GetValueType(context->GetEnv(), progress) == napi_undefined) {
        NETSTACK_LOGD("OnDataUploadProgress napi_undefined");
        return;
    }
    NapiUtils::SetUint32Property(context->GetEnv(), progress, "sendSize",
                                 static_cast<uint32_t>(context->GetUlLen().nLen));
    NapiUtils::SetUint32Property(context->GetEnv(), progress, "totalSize",
                                 static_cast<uint32_t>(context->GetUlLen().tLen));
    context->EmitSharedManager(ON_DATA_SEND_PROGRESS,
                               std::make_pair(NapiUtils::GetUndefined(context->GetEnv()), progress));
}

__attribute__((no_sanitize("cfi"))) int HttpExec::ProgressCallback(void *userData, curl_off_t dltotal, curl_off_t dlnow,
                                                                   curl_off_t ultotal, curl_off_t ulnow)
{
    auto context = static_cast<RequestContext *>(userData);
    if (context == nullptr) {
        return 0;
    }
    if (ultotal != 0 && ultotal >= ulnow && !context->CompareWithLastElement(ulnow, ultotal)) {
        context->SetUlLen(ulnow, ultotal);
        NapiUtils::CreateUvQueueWorkByModuleId(context->GetEnv(),
                                               std::bind(OnDataUploadProgress, context->GetEnv(), napi_ok, context),
                                               context->GetModuleId());
    }
    if (!context->IsRequestInStream()) {
        return 0;
    }
    auto sharedManager = context->GetSharedManager();
    if (sharedManager == nullptr || sharedManager->IsEventDestroy()) {
        return 0;
    }
    if (dltotal != 0) {
        context->SetDlLen(dlnow, dltotal);
        NapiUtils::CreateUvQueueWorkByModuleId(
            context->GetEnv(), std::bind(OnDataProgress, context->GetEnv(), napi_ok, context), context->GetModuleId());
    }
    return 0;
}

struct curl_slist *HttpExec::MakeHeaders(const std::vector<std::string> &vec)
{
    struct curl_slist *header = nullptr;
    std::for_each(vec.begin(), vec.end(), [&header](const std::string &s) {
        if (!s.empty()) {
            header = curl_slist_append(header, s.c_str());
        }
    });
    return header;
}

napi_value HttpExec::MakeResponseHeader(napi_env env, void *ctx)
{
    auto context = reinterpret_cast<RequestContext *>(ctx);
    if (context == nullptr || context->magicNumber_ != MAGIC_NUMBER) {
        return NapiUtils::CreateObject(env);
    }
    (void)env;
    napi_value header = NapiUtils::CreateObject(context->GetEnv());
    if (NapiUtils::GetValueType(context->GetEnv(), header) == napi_object) {
        for (const auto &it : context->response.header_) {
            if (!it.first.empty() && !it.second.empty()) {
                NapiUtils::SetStringPropertyUtf8(context->GetEnv(), header, it.first, it.second);
            }
        }
        if (!context->response.setCookie_.empty()) {
            uint32_t index = 0;
            auto len = context->response.setCookie_.size();
            auto array = NapiUtils::CreateArray(context->GetEnv(), len);
            for (const auto &setCookie : context->response.setCookie_) {
                auto str = NapiUtils::CreateStringUtf8(context->GetEnv(), setCookie);
                NapiUtils::SetArrayElement(context->GetEnv(), array, index, str);
                ++index;
            }
            NapiUtils::SetArrayProperty(context->GetEnv(), header, HttpConstant::RESPONSE_KEY_SET_COOKIE, array);
        }
    }
    return header;
}

bool HttpExec::IsUnReserved(unsigned char in)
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

bool HttpExec::ProcByExpectDataType(napi_value object, RequestContext *context)
{
    switch (context->options.GetHttpDataType()) {
        case HttpDataType::STRING: {
            NapiUtils::SetStringPropertyUtf8(context->GetEnv(), object, HttpConstant::RESPONSE_KEY_RESULT,
                                             context->response.GetResult());
            NapiUtils::SetUint32Property(context->GetEnv(), object, HttpConstant::RESPONSE_KEY_RESULT_TYPE,
                                         static_cast<uint32_t>(HttpDataType::STRING));
            return true;
        }
        case HttpDataType::OBJECT: {
            if (context->response.GetResult().size() > HttpConstant::MAX_JSON_PARSE_SIZE) {
                return false;
            }

            napi_value obj = NapiUtils::JsonParse(context->GetEnv(), context->response.GetResult());
            if (obj) {
                NapiUtils::SetNamedProperty(context->GetEnv(), object, HttpConstant::RESPONSE_KEY_RESULT, obj);
                NapiUtils::SetUint32Property(context->GetEnv(), object, HttpConstant::RESPONSE_KEY_RESULT_TYPE,
                                             static_cast<uint32_t>(HttpDataType::OBJECT));
                return true;
            }

            // parse maybe failed
            return false;
        }
        case HttpDataType::ARRAY_BUFFER: {
            auto body = context->response.GetResult();
            if (body.size() > context->options.GetMaxLimit()) {
                NETSTACK_LOGE("array buffer size exceeds the maximum limit");
                return false;
            }
            void *data = nullptr;
            napi_value arrayBuffer = NapiUtils::CreateArrayBuffer(context->GetEnv(), body.size(), &data);
            if (data != nullptr && arrayBuffer != nullptr) {
                if (memcpy_s(data, body.size(), body.c_str(), body.size()) != EOK) {
                    NETSTACK_LOGE("[ProcByExpectDataType] memory copy failed");
                    return false;
                }
                NapiUtils::SetNamedProperty(context->GetEnv(), object, HttpConstant::RESPONSE_KEY_RESULT, arrayBuffer);
                NapiUtils::SetUint32Property(context->GetEnv(), object, HttpConstant::RESPONSE_KEY_RESULT_TYPE,
                                             static_cast<uint32_t>(HttpDataType::ARRAY_BUFFER));
            }
            return true;
        }
        default:
            break;
    }
    return false;
}

void HttpExec::AsyncRunRequest(RequestContext *context)
{
    HttpAsyncWork::ExecRequest(context->GetEnv(), context);
}

#if !HAS_NETMANAGER_BASE
bool HttpExec::IsInitialized()
{
    return staticVariable_.initialized;
}

void HttpExec::DeInitialize()
{
    std::lock_guard<std::mutex> lock(staticVariable_.curlMultiMutex);
    staticVariable_.runThread = false;
    staticVariable_.conditionVariable.notify_all();
    if (staticVariable_.workThread.joinable()) {
        staticVariable_.workThread.join();
    }
    if (staticVariable_.curlMulti) {
        curl_multi_cleanup(staticVariable_.curlMulti);
        staticVariable_.curlMulti = nullptr;
    }
    staticVariable_.initialized = false;
}
#endif

bool HttpResponseCacheExec::ExecFlush(BaseContext *context)
{
    (void)context;
    CacheProxy::FlushCache();
    return true;
}

napi_value HttpResponseCacheExec::FlushCallback(BaseContext *context)
{
    return NapiUtils::GetUndefined(context->GetEnv());
}

bool HttpResponseCacheExec::ExecDelete(BaseContext *context)
{
    (void)context;
    CacheProxy::StopCacheAndDelete();
    return true;
}

napi_value HttpResponseCacheExec::DeleteCallback(BaseContext *context)
{
    return NapiUtils::GetUndefined(context->GetEnv());
}

bool HttpExec::SetMultiPartOption(CURL *curl, RequestContext *context)
{
    auto header = context->options.GetHeader();
    auto type = CommonUtils::ToLower(header[HttpConstant::HTTP_CONTENT_TYPE]);
    if (type != HttpConstant::HTTP_CONTENT_TYPE_MULTIPART) {
        return true;
    }
    auto multiPartDataList = context->options.GetMultiPartDataList();
    if (multiPartDataList.empty()) {
        return true;
    }
    curl_mime *multipart = curl_mime_init(curl);
    if (multipart == nullptr) {
        return false;
    }
    context->SetMultipart(multipart);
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
        part = curl_mime_addpart(multipart);
        if (part == nullptr) {
            NETSTACK_LOGE("curl_mime_addpart failed");
            continue;
        }
        SetFormDataOption(multiFormData, part, curl, context);
        hasData = true;
    }
    if (hasData) {
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_MIMEPOST, multipart, context);
    }
    return true;
}

void HttpExec::SetFormDataOption(MultiFormData &multiFormData, curl_mimepart *part, CURL *curl, RequestContext *context)
{
    CURLcode result = curl_mime_name(part, multiFormData.name.c_str());
    if (result != CURLE_OK) {
        NETSTACK_LOGE("Failed to set name error: %{public}s", curl_easy_strerror(result));
        return;
    }
    if (!multiFormData.contentType.empty()) {
        result = curl_mime_type(part, multiFormData.contentType.c_str());
        if (result != CURLE_OK) {
            NETSTACK_LOGE("Failed to set contentType error: %{public}s", curl_easy_strerror(result));
        }
    }
    if (!multiFormData.data.empty()) {
        result = curl_mime_data(part, multiFormData.data.c_str(), multiFormData.data.length());
        if (result != CURLE_OK) {
            NETSTACK_LOGE("Failed to set data error: %{public}s", curl_easy_strerror(result));
        }
    } else {
        result = curl_mime_filedata(part, multiFormData.filePath.c_str());
        if (result != CURLE_OK) {
            NETSTACK_LOGE("Failed to set file data error: %{public}s", curl_easy_strerror(result));
        }
    }
    if (!multiFormData.remoteFileName.empty()) {
        result = curl_mime_filename(part, multiFormData.remoteFileName.c_str());
        if (result != CURLE_OK) {
            NETSTACK_LOGE("Failed to set remoteFileName error: %{public}s", curl_easy_strerror(result));
        }
    }
}

bool HttpExec::SetDnsCacheOption(CURL *curl, RequestContext *context)
{
#ifdef HAS_NETMANAGER_BASE
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_DNS_CACHE_TIMEOUT, 0, context);
#endif
    return true;
}

bool HttpExec::SetTCPOption(CURL *curl, RequestContext *context)
{
    if (!context) {
        NETSTACK_LOGE("context is nullptr");
        return false;
    }
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SOCKOPTDATA, &context->options, context);
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SOCKOPTFUNCTION,
        +[](void *clientp, curl_socket_t sock, curlsocktype type) -> int {
            if (!clientp) {
                return CURL_SOCKOPT_OK;
            }
            auto resp = reinterpret_cast<HttpRequestOptions *>(clientp);
            HttpRequestOptions::TcpConfiguration config = resp->GetTCPOption();
            if (config.SetOptionToSocket(sock)) {
                NETSTACK_LOGD("SetOptionToSocket %{public}d, userTimeout = %{public}d", sock, config.userTimeout_);
            }

            return CURL_SOCKOPT_OK;
        }, context);
    return true;
}

#ifdef HTTP_DEADFLOWRESET_FEATURE
bool UserTimeoutFunction(void *clientp, curl_socket_t sock, bool isReused,
    int retryCount, int sPort, long long diff)
{
    if (!clientp || sock <= 0) {
        NETSTACK_LOGE("userData is nullptr or invalid sock");
        return false;
    }
    // only in stream-resued scene
    if (!isReused) {
        NETSTACK_LOGI("not stream-resued scene");
        return false;
    }
    struct tcp_info tcpInfo = {};
    socklen_t infoLen = sizeof(tcpInfo);
    if (getsockopt(sock, IPPROTO_TCP, TCP_INFO, &tcpInfo, &infoLen) < 0) {
        NETSTACK_LOGI("getsockopt failed, errno: %{public}d", errno);
        return false;
    }

    if ((tcpInfo.tcpi_state == TCP_CLOSE || tcpInfo.tcpi_state == TCP_CLOSE_WAIT ||
        tcpInfo.tcpi_state == TCP_LAST_ACK) && tcpInfo.tcpi_retransmits > 0) {
        auto context = reinterpret_cast<RequestContext *>(clientp);
        context->SetHttpDeadFlowInfo(sPort, isReused, sock, retryCount + 1, static_cast<int32_t>(diff));
        return true;
    }
    return false;
}

bool HttpExec::SetDeadFlowResetOption(CURL *curl, RequestContext *context)
{
    if (!context) {
        NETSTACK_LOGE("context is nullptr");
        return false;
    }
    if (!context->IsDeadFlowResetTargetApp()) {
        return false;
    }
    long timeout = context->options.GetTCPOption().userTimeout_;
    if (timeout > DEAD_FLOW_RESET_TIMEOUT || timeout == 0) {
        timeout = DEAD_FLOW_RESET_TIMEOUT;
    }
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_USER_TIME_OUT, timeout, context);
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_USER_TIME_OUT_FUNCTION, UserTimeoutFunction, context);
    NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_USER_TIME_OUT_DATA, context, context);
    
    return true;
}
#endif

bool HttpExec::SetIpResolve(CURL *curl, RequestContext *context)
{
    std::string addressFamily = context->options.GetAddressFamily();
    if (addressFamily.empty()) {
        return true;
    }
    if (addressFamily.compare(HTTP_AF_ONLYV4) == 0) {
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_IPRESOLVE, CURL_IPRESOLVE_V4, context);
    } else if (addressFamily.compare(HTTP_AF_ONLYV6) == 0) {
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_IPRESOLVE, CURL_IPRESOLVE_V6, context);
    }
    return true;
}

bool HttpExec::SetSslTypeAndClientEncCert(CURL *curl, RequestContext *context)
{
    auto sslType = context->options.GetSslType();
    if (sslType != SslType::TLCP) {
        return true;
    } else {
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLCPv1_1, context);

        if (!context->options.GetCaPath().empty()) {
            NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_CAINFO, context->options.GetCaPath().c_str(), context);
        }

        std::string encCert;
        std::string encCertType;
        std::string encKey;
        Secure::SecureChar encKeyPasswd;
        context->options.GetClientEncCert(encCert, encCertType, encKey, encKeyPasswd);

        if (encCert.empty()) {
            return false;
        }
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSLENCCERT, encCert.c_str(), context);
        if (!encKey.empty()) {
            NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSLENCKEY, encKey.c_str(), context);
        }
        if (!encCertType.empty()) {
            NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_SSLCERTTYPE, encCertType.c_str(), context);
        }
        if (encKeyPasswd.Length() > 0) {
            NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_KEYPASSWD, encKeyPasswd.Data(), context);
        }
    }
    return true;
}

#ifdef HAS_NETMANAGER_BASE
bool HttpExec::SetInterface(CURL *curl, RequestContext *context)
{
    if (curl == nullptr || context == nullptr) {
        return false;
    }
    std::string interfaceName;
    int32_t netId;
    bool ret = GetInterfaceName(curl, context, interfaceName, netId);
    if (ret && !interfaceName.empty() && netId >= MIN_NON_SYSTEM_NETID) {
        NETSTACK_LOGI("PathPreference: SetInterface, interfaceName:%{public}s, netId:%{public}d",
                       interfaceName.c_str(), netId);
        bool ipv6Enable = NetSysIsIpv6Enable(netId);
        bool ipv4Enable = NetSysIsIpv4Enable(netId);
        if (!ipv6Enable) {
            NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_IPRESOLVE, CURL_IPRESOLVE_V4, context);
        } else if (!ipv4Enable) {
            NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_IPRESOLVE, CURL_IPRESOLVE_V6, context);
        }
#ifdef HTTP_HANDOVER_FEATURE
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_OHOS_SOCKET_BIND_NET_ID, netId, context);
#endif
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_INTERFACE, interfaceName.c_str(), context);
        NETSTACK_CURL_EASY_SET_OPTION(curl, CURLOPT_DNS_INTERFACE, interfaceName.c_str(), context);
        return true;
    }
    return false;
}

bool HttpExec::GetInterfaceName(CURL *curl, RequestContext *context, std::string &interfaceName, int32_t &netId)
{
    if (curl == nullptr || context == nullptr) {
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
        if (context->options.GetPathPreference() == PathPreference::primaryCellular) {
            bool ret = GetPrimaryCellularInterface(curl, context, netList, interfaceName, netId);
            return ret;
        } else if (context->options.GetPathPreference() == PathPreference::secondaryCellular) {
            bool ret = GetSecondaryCellularInterface(curl, context, netList, interfaceName, netId);
            return ret;
        }
    }
    return false;
}

bool HttpExec::GetPrimaryCellularInterface(CURL *curl, RequestContext *context,
    std::list<sptr<NetManagerStandard::NetHandle>> netList, std::string &interfaceName, int32_t &netId)
{
    if (curl == nullptr || context == nullptr) {
        return false;
    }
    if (netList.size() != DUAL_NETWORK_BOOT_COUNT) {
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

bool HttpExec::GetSecondaryCellularInterface(CURL *curl, RequestContext *context,
    std::list<sptr<NetManagerStandard::NetHandle>> netList, std::string &interfaceName, int32_t &netId)
{
    if (curl == nullptr || context == nullptr) {
        return false;
    }
    if (netList.size() != DUAL_NETWORK_BOOT_COUNT) {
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

bool HttpExec::GetNetStatus(std::list<sptr<NetManagerStandard::NetHandle>> netList,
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
#endif

std::string HttpExec::GetHttpVersion(CURL *handle)
{
    long httpVer = CURL_HTTP_VERSION_NONE;
    if (handle == nullptr || curl_easy_getinfo(handle, CURLINFO_HTTP_VERSION, &httpVer) != CURLE_OK) {
        return "Unknown/Non-HTTP";
    }

    switch (httpVer) {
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

TlsVersion HttpExec::ConvertTlsVersionFromOpenSSL(const std::string &tlsVersion)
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

std::pair<TlsVersion, CipherSuite> HttpExec::GetTlsVersionAndCipherSuite(CURL *handle)
{
    auto tlsVersion = TlsVersion::DEFAULT;
    auto cipherSuite = CipherSuite::INVALID;
    if (handle == nullptr) {
        return std::make_pair(tlsVersion, cipherSuite);
    }

    const struct curl_tlssessioninfo *tlsInfo = NULL;
    CURLcode res = curl_easy_getinfo(handle, CURLINFO_TLS_SSL_PTR, &tlsInfo);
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

int HttpExec::CacheCurlPreRequestExtraInfo(void *userData, char *primaryIp, char *localIp,
    int primaryPort, int localPort)
{
    if (userData == nullptr) {
        return CURL_PREREQFUNC_ABORT;
    }
    auto requestContext = static_cast<RequestContext *>(userData);
    auto handle = requestContext->GetCurlHandle();
    if (handle == nullptr) {
        return CURL_PREREQFUNC_ABORT;
    }

    requestContext->response.SetExtraInfoItem(HttpConstant::PARAM_KEY_REMOTE_ADDRESS, primaryIp ? primaryIp : "");
    requestContext->response.SetExtraInfoItem(HttpConstant::PARAM_KEY_LOCAL_ADDRESS, localIp ? localIp : "");
    requestContext->response.SetExtraInfoItem(HttpConstant::PARAM_KEY_REMOTE_PORT, std::to_string(primaryPort));
    requestContext->response.SetExtraInfoItem(HttpConstant::PARAM_KEY_LOCAL_PORT, std::to_string(localPort));
    auto [tlsVersion, cipherSuite] = GetTlsVersionAndCipherSuite(handle);
    requestContext->response.SetExtraInfoItem(HttpConstant::PARAM_KEY_TLS_VERSION,
        ConvertTlsVersionToString(tlsVersion));
    requestContext->response.SetExtraInfoItem(HttpConstant::PARAM_KEY_CIPHER_SUITE,
        GetStandardNameFromCipherSuite(cipherSuite));

    return CURL_PREREQFUNC_OK;
}

void HttpExec::CacheCurlPostRequestExtraInfo(CURL *handle, RequestContext *context)
{
    if (handle == nullptr || context == nullptr) {
        return;
    }

    auto httpVersion = GetHttpVersion(handle);
    auto getLongCurlInfo = [](CURL *handle, CURLINFO info) {
        long value = 0;
        if (curl_easy_getinfo(handle, info, &value) != CURLE_OK) {
            NETSTACK_LOGE("Curl get info %{public}d failed", info);
            value = 0;
        }
        return value;
    };

    long redirectCount = getLongCurlInfo(handle, CURLINFO_REDIRECT_COUNT);
    long isUsedProxy = getLongCurlInfo(handle, CURLINFO_USED_PROXY);
    long connections = getLongCurlInfo(handle, CURLINFO_NUM_CONNECTS);
    context->response.SetExtraInfoItem(HttpConstant::PARAM_KEY_NETWORK_PROTOCOL_NAME, httpVersion);
    context->response.SetExtraInfoItem(HttpConstant::PARAM_KEY_REDIRECT_COUNT, std::to_string(redirectCount));
    context->response.SetExtraInfoItem(HttpConstant::PARAM_KEY_IS_PROXY_CONNECTION,
        isUsedProxy > 0 ? "true" : "false");
    context->response.SetExtraInfoItem(HttpConstant::PARAM_KEY_IS_REUSED_CONNECTION,
        connections == 0 ? "true" : "false");
    context->response.SetExtraInfoItem(HttpConstant::PARAM_KEY_IS_CACHE_HIT, "false");
    context->response.SetExtraInfoItem(HttpConstant::PARAM_KEY_SENT_TOTAL_BYTES, "0");
    context->response.SetExtraInfoItem(HttpConstant::PARAM_KEY_RECEIVED_TOTAL_BYTES, "0");
    if (httpVersion != "Unknown/Non-HTTP") {
        bool bodySizeOk = false;
        auto getCurlOffInfo = [](CURL *handle, CURLINFO info, bool &ok) {
            curl_off_t value = 0;
            ok = (curl_easy_getinfo(handle, info, &value) == CURLE_OK);
            if (!ok) {
                NETSTACK_LOGE("Curl get info %{public}d failed", info);
            }
            return value;
        };
        long sentTotalBytes = getLongCurlInfo(handle, CURLINFO_REQUEST_SIZE);
        long receivedHeaderBytes = getLongCurlInfo(handle, CURLINFO_HEADER_SIZE);
        curl_off_t receivedBodyBytes = getCurlOffInfo(handle, CURLINFO_SIZE_DOWNLOAD_T, bodySizeOk);
        if (sentTotalBytes > 0) {
            context->response.SetExtraInfoItem(HttpConstant::PARAM_KEY_SENT_TOTAL_BYTES,
                std::to_string(sentTotalBytes));
        }
        if (receivedHeaderBytes > 0 && bodySizeOk) {
            context->response.SetExtraInfoItem(HttpConstant::PARAM_KEY_RECEIVED_TOTAL_BYTES,
                std::to_string(static_cast<curl_off_t>(receivedHeaderBytes) + receivedBodyBytes));
        }
    }
}
} // namespace OHOS::NetStack::Http
