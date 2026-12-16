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

#include "request_context.h"

#include <algorithm>
#include <atomic>
#include <ctime>
#include <iomanip>
#include <limits>
#include <string>
#include <utility>
#include <sstream>
#include <cmath>

#include "constant.h"
#include "http_exec.h"
#include "http_tls_config.h"
#include "napi_utils.h"
#include "netstack_common_utils.h"
#include "netstack_log.h"
#include "request_tracer.h"
#include "secure_char.h"
#include "timing.h"
#if HAS_NETMANAGER_BASE
#include "http_network_message.h"
#endif
#ifdef HTTP_HANDOVER_FEATURE
#include "http_handover_handler.h"
#include "http_handover_info.h"
#endif

static constexpr const int MAX_CUSTOMMETHOD_LENGTH = 128;

static constexpr const int PARAM_JUST_URL = 1;

static constexpr const int PARAM_JUST_URL_OR_CALLBACK = 1;

static constexpr const int PARAM_URL_AND_OPTIONS_OR_CALLBACK = 2;

static constexpr const int PARAM_URL_AND_OPTIONS_AND_CALLBACK = 3;

static constexpr const uint32_t DNS_SERVER_SIZE = 3;

static constexpr size_t CADATA_STRING_MAX_LENGTH = 8000;
namespace OHOS::NetStack::Http {
bool RequestContext::ConvertToPositiveInt32(double number, uint32_t &result)
{
    if (!std::isfinite(number) || std::floor(number) != number || number <= 0 || number > INT32_MAX) {
        return false;
    }
    result = static_cast<uint32_t>(number);
    return true;
}

void RequestContext::ParseLowSpeedOption(napi_value optionsValue, const char *key,
    void (HttpRequestOptions::*setter)(uint32_t))
{
    if (!NapiUtils::HasNamedProperty(GetEnv(), optionsValue, key)) {
        return;
    }
    napi_value value = NapiUtils::GetNamedProperty(GetEnv(), optionsValue, key);
    uint32_t result = 0;
    double number = 0;
    if (NapiUtils::GetValueType(GetEnv(), value) == napi_number &&
        napi_get_value_double(GetEnv(), value, &number) == napi_ok && ConvertToPositiveInt32(number, result)) {
        (options.*setter)(result);
        return;
    }
    NETSTACK_LOGI("%{public}s is invalid, ignored", key);
}

static const std::map<int32_t, const char *> HTTP_ERR_MAP = {
    {HTTP_UNSUPPORTED_PROTOCOL, "Unsupported protocol"},
    {HTTP_URL_MALFORMAT, "Invalid URL format or missing URL"},
    {HTTP_COULDNT_RESOLVE_PROXY, "Failed to resolve the proxy name"},
    {HTTP_COULDNT_RESOLVE_HOST, "Failed to resolve the host name"},
    {HTTP_COULDNT_CONNECT, "Failed to connect to the server"},
    {HTTP_WEIRD_SERVER_REPLY, "Invalid server response"},
    {HTTP_REMOTE_ACCESS_DENIED, "Access to the remote resource denied"},
    {HTTP_HTTP2_ERROR, "Error in the HTTP2 framing layer"},
    {HTTP_PARTIAL_FILE, "Transferred a partial file"},
    {HTTP_WRITE_ERROR, "Failed to write the received data to the disk or application"},
    {HTTP_UPLOAD_FAILED, "Upload failed"},
    {HTTP_READ_ERROR, "Failed to open or read local data from the file or application"},
    {HTTP_OUT_OF_MEMORY, "Out of memory"},
    {HTTP_OPERATION_TIMEDOUT, "Operation timeout"},
    {HTTP_TOO_MANY_REDIRECTS, "The number of redirections reaches the maximum allowed"},
    {HTTP_GOT_NOTHING, "The server returned nothing (no header or data)"},
    {HTTP_SEND_ERROR, "Failed to send data to the peer"},
    {HTTP_RECV_ERROR, "Failed to receive data from the peer"},
    {HTTP_SSL_CERTPROBLEM, "Local SSL certificate error"},
    {HTTP_SSL_CIPHER, "The specified SSL cipher cannot be used"},
    {HTTP_PEER_FAILED_VERIFICATION, "Invalid SSL peer certificate or SSH remote key"},
    {HTTP_BAD_CONTENT_ENCODING, "Invalid HTTP encoding format"},
    {HTTP_FILESIZE_EXCEEDED, "Maximum file size exceeded"},
    {HTTP_REMOTE_DISK_FULL, "Remote disk full"},
    {HTTP_REMOTE_FILE_EXISTS, "Remote file already exists"},
    {HTTP_SSL_CACERT_BADFILE, "The SSL CA certificate does not exist or is inaccessible"},
    {HTTP_REMOTE_FILE_NOT_FOUND, "Remote file not found"},
    {HTTP_AUTH_ERROR, "Authentication error"},
    {HTTP_SSL_PINNEDPUBKEYNOTMATCH, "Specified pinned public key did not match"},
    {HTTP_CLEARTEXT_NOT_PERMITTED, "Cleartext traffic not permitted"},
    {HTTP_NOT_ALLOWED_HOST, "It is not allowed to access this domain"},
    {HTTP_REQUEST_INTERCEPTED, "The request was intercepted by the HTTP global interceptor"},
    {HTTP_UNKNOWN_OTHER_ERROR, "Internal error"},
};
static std::atomic<int32_t> g_currentTaskId = std::numeric_limits<int32_t>::min();
RequestContext::RequestContext(napi_env env, const std::shared_ptr<EventManager> &manager)
    : BaseContext(env, manager),
      taskId_(g_currentTaskId++),
      usingCache_(true),
      requestInStream_(false),
      curlHeaderList_(nullptr),
      multipart_(nullptr),
      curlHostList_(nullptr),
      isAtomicService_(false),
      bundleName_(""),
      trace_("HttpRequest_" + std::to_string(taskId_))
{
    StartTiming();
#if HAS_NETMANAGER_BASE
    networkProfilerUtils_ = std::make_unique<NetworkProfilerUtils>();
#endif
}

void RequestContext::StartTiming()
{
    time_t startTime = Timing::TimeUtils::GetNowTimeMicroseconds();
    timerMap_.RecieveTimer(HttpConstant::RESPONSE_HEADER_TIMING).Start(startTime);
    timerMap_.RecieveTimer(HttpConstant::RESPONSE_BODY_TIMING).Start(startTime);
    timerMap_.RecieveTimer(HttpConstant::RESPONSE_TOTAL_TIMING).Start(startTime);

    // init RESPONSE_HEADER_TIMING and RESPONSE_BODY_TIMING
    {
        std::lock_guard<std::mutex> lock(performanceTimingMapLock_);
        performanceTimingMap_[HttpConstant::RESPONSE_HEADER_TIMING] = 0.0;
        performanceTimingMap_[HttpConstant::RESPONSE_BODY_TIMING] = 0.0;
    }
}

void RequestContext::ParseParams(napi_value *params, size_t paramsCount)
{
    bool valid = CheckParamsType(params, paramsCount);
    if (!valid) {
        if (paramsCount == PARAM_JUST_URL_OR_CALLBACK) {
            if (NapiUtils::GetValueType(GetEnv(), params[0]) == napi_function) {
                SetCallback(params[0]);
            }
            return;
        }
        if (paramsCount == PARAM_URL_AND_OPTIONS_OR_CALLBACK) {
            if (NapiUtils::GetValueType(GetEnv(), params[1]) == napi_function) {
                SetCallback(params[1]);
            }
            return;
        }
        if (paramsCount == PARAM_URL_AND_OPTIONS_AND_CALLBACK) {
            if (NapiUtils::GetValueType(GetEnv(), params[PARAM_URL_AND_OPTIONS_AND_CALLBACK - 1]) == napi_function) {
                SetCallback(params[PARAM_URL_AND_OPTIONS_AND_CALLBACK - 1]);
            }
            return;
        }
        return;
    }

    if (paramsCount == PARAM_JUST_URL) {
        options.SetUrl(NapiUtils::GetStringFromValueUtf8(GetEnv(), params[0]));
        SetParseOK(true);
        return;
    }

    if (paramsCount == PARAM_URL_AND_OPTIONS_OR_CALLBACK) {
        napi_valuetype type = NapiUtils::GetValueType(GetEnv(), params[1]);
        if (type == napi_function) {
            options.SetUrl(NapiUtils::GetStringFromValueUtf8(GetEnv(), params[0]));
            SetParseOK(SetCallback(params[1]) == napi_ok);
            return;
        }
        if (type == napi_object) {
            UrlAndOptions(params[0], params[1]);
            return;
        }
        return;
    }

    if (paramsCount == PARAM_URL_AND_OPTIONS_AND_CALLBACK) {
        if (SetCallback(params[PARAM_URL_AND_OPTIONS_AND_CALLBACK - 1]) != napi_ok) {
            return;
        }
        UrlAndOptions(params[0], params[1]);
    }
}

#if ENABLE_HTTP_INTERCEPT
void RequestContext::SetInterceptorRefs(const std::map<std::string, napi_ref> &interceptorRefs)
{
    // Release the refs created by the previous call, then clone the ones apply() registered.
    for (const auto &item : interceptorRefs_) {
        if (item.second != nullptr && GetEnv() != nullptr) {
            NapiUtils::DeleteReference(GetEnv(), item.second);
        }
    }
    interceptorRefs_.clear();
    napi_env env = GetEnv();
    if (env == nullptr) {
        // Without a valid env nothing can be cloned. Keep the request on the no-interceptor path, but say
        // so explicitly: a dropped interceptor chain must not look the same as an empty one.
        NETSTACK_LOGE("SetInterceptorRefs skipped, napi_env is nullptr, %{public}zu interceptor refs dropped",
            interceptorRefs.size());
        interceptor_ = std::make_unique<HttpInterceptor>(interceptorRefs_);
        return;
    }
    size_t createdCount = 0;
    size_t failedCount = 0;
    for (const auto &item : interceptorRefs) {
        if (item.second == nullptr) {
            continue;
        }
        napi_value interceptorInstance = NapiUtils::GetReference(env, item.second);
        if (interceptorInstance == nullptr) {
            NETSTACK_LOGE("Failed to get interceptor instance of type %{public}s", item.first.c_str());
            ++failedCount;
            continue;
        }
        napi_ref ownRef = nullptr;
        napi_status status = napi_create_reference(env, interceptorInstance, 1, &ownRef);
        if (status == napi_ok) {
            interceptorRefs_[item.first] = ownRef;
            ++createdCount;
        } else {
            NETSTACK_LOGE("Failed to create reference for interceptor of type %{public}s, napi_status: %{public}d",
                item.first.c_str(), status);
            ++failedCount;
        }
    }
    if (failedCount > 0) {
        NETSTACK_LOGE("Interceptor refs cloned with failures, created %{public}zu, failed %{public}zu of %{public}zu",
            createdCount, failedCount, interceptorRefs.size());
    } else {
        NETSTACK_LOGD("Interceptor refs cloned: created %{public}zu, failed %{public}zu", createdCount, failedCount);
    }
    interceptor_ = std::make_unique<HttpInterceptor>(interceptorRefs_);
}

HttpInterceptor *RequestContext::GetInterceptor()
{
    return interceptor_.get();
}
#endif

bool RequestContext::CheckParamsType(napi_value *params, size_t paramsCount)
{
    if (paramsCount == PARAM_JUST_URL) {
        // just url
        return NapiUtils::GetValueType(GetEnv(), params[0]) == napi_string;
    }
    if (paramsCount == PARAM_URL_AND_OPTIONS_OR_CALLBACK) {
        // should be url, callback or url, options
        napi_valuetype type = NapiUtils::GetValueType(GetEnv(), params[1]);
        return NapiUtils::GetValueType(GetEnv(), params[0]) == napi_string &&
               (type == napi_function || type == napi_object);
    }
    if (paramsCount == PARAM_URL_AND_OPTIONS_AND_CALLBACK) {
        // should be url options and callback
        return NapiUtils::GetValueType(GetEnv(), params[0]) == napi_string &&
               NapiUtils::GetValueType(GetEnv(), params[1]) == napi_object &&
               NapiUtils::GetValueType(GetEnv(), params[PARAM_URL_AND_OPTIONS_AND_CALLBACK - 1]) == napi_function;
    }
    return false;
}

void RequestContext::ParseNumberOptions(napi_value optionsValue)
{
    if (NapiUtils::HasNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_READ_TIMEOUT)) {
        options.SetReadTimeout(
            NapiUtils::GetUint32Property(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_READ_TIMEOUT));
    }

    if (NapiUtils::HasNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_MAX_LIMIT)) {
        options.SetMaxLimit(NapiUtils::GetUint32Property(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_MAX_LIMIT));
    }

    if (NapiUtils::HasNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_CONNECT_TIMEOUT)) {
        options.SetConnectTimeout(
            NapiUtils::GetUint32Property(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_CONNECT_TIMEOUT));
    }

    ParseLowSpeedOption(optionsValue, HttpConstant::PARAM_KEY_LOW_SPEED_LIMIT,
        &HttpRequestOptions::SetLowSpeedLimit);
    ParseLowSpeedOption(optionsValue, HttpConstant::PARAM_KEY_LOW_SPEED_TIME,
        &HttpRequestOptions::SetLowSpeedTime);

    if (NapiUtils::HasNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_USING_CACHE)) {
        napi_value value = NapiUtils::GetNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_USING_CACHE);
        if (NapiUtils::GetValueType(GetEnv(), value) == napi_boolean) {
            usingCache_ = NapiUtils::GetBooleanFromValue(GetEnv(), value);
        }
    }

    if (NapiUtils::HasNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_USING_PROTOCOL)) {
        napi_value value = NapiUtils::GetNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_USING_PROTOCOL);
        if (NapiUtils::GetValueType(GetEnv(), value) == napi_number) {
            uint32_t number = NapiUtils::GetUint32FromValue(GetEnv(), value);
            if (number == static_cast<uint32_t>(HttpProtocol::HTTP1_1) ||
                number == static_cast<uint32_t>(HttpProtocol::HTTP2) ||
                number == static_cast<uint32_t>(HttpProtocol::HTTP3)) {
                options.SetUsingProtocol(static_cast<HttpProtocol>(number));
            }
        }
    }
    if (NapiUtils::HasNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_EXPECT_DATA_TYPE)) {
        napi_value value =
            NapiUtils::GetNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_EXPECT_DATA_TYPE);
        if (NapiUtils::GetValueType(GetEnv(), value) == napi_number) {
            uint32_t type = NapiUtils::GetUint32FromValue(GetEnv(), value);
            options.SetHttpDataType(static_cast<HttpDataType>(type));
        }
    }

    if (NapiUtils::HasNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_PRIORITY)) {
        napi_value value = NapiUtils::GetNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_PRIORITY);
        if (NapiUtils::GetValueType(GetEnv(), value) == napi_number) {
            uint32_t priority = NapiUtils::GetUint32FromValue(GetEnv(), value);
            options.SetPriority(priority);
        }
    }
}

void RequestContext::ParseMaxRedirects(napi_value optionsValue)
{
    if (!NapiUtils::HasNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_MAX_REDIRECTS)) {
        return;
    }
    napi_value value = NapiUtils::GetNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_MAX_REDIRECTS);
    if (NapiUtils::GetValueType(GetEnv(), value) != napi_number) {
        NETSTACK_LOGE("ParseMaxRedirects: maxRedirects not number");
        return;
    }
    int64_t maxRedirects = 0;
    if (napi_get_value_int64(GetEnv(), value, &maxRedirects) != napi_ok) {
        NETSTACK_LOGE("ParseMaxRedirects: napi_get_value_int64 error");
        return;
    }
    if (maxRedirects > INT32_MAX || maxRedirects < 0) {
        NETSTACK_LOGE("ParseMaxRedirects: invalid maxRedirects value");
        return;
    }
    options.SetMaxRedirects(static_cast<uint32_t>(maxRedirects));
}

void RequestContext::ParseRemoteValidationMode(napi_value optionsValue)
{
    if (!NapiUtils::HasNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_REMOTE_VALIDATION)) {
        NETSTACK_LOGD("no remote validation mode config");
        return;
    }
    napi_value value = NapiUtils::GetNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_REMOTE_VALIDATION);
    napi_valuetype type = NapiUtils::GetValueType(GetEnv(), value);
    if (type == napi_string) {
        auto remoteValidationMode = NapiUtils::GetStringFromValueUtf8(GetEnv(), value);
        if (remoteValidationMode == "skip") {
            NETSTACK_LOGI("ParseRemoteValidationMode remoteValidationMode skip");
            options.SetCanSkipCertVerifyFlag(true);
        } else if (remoteValidationMode != "system") {
            NETSTACK_LOGE("RemoteValidationMode config error: invalid string value");
        }
    } else if (type == napi_function) {
        // Store the validation callback reference for later use
        napi_ref callbackRef = nullptr;
        napi_status status = napi_create_reference(GetEnv(), value, 1, &callbackRef);
        if (status == napi_ok) {
            if (options.GetValidationCallback() != nullptr) {
                (void)napi_delete_reference(GetEnv(), options.GetValidationCallback());
            }
            options.SetValidationCallback(callbackRef);
            NETSTACK_LOGI("ParseRemoteValidationMode validation callback registered");
        } else {
            NETSTACK_LOGE("Failed to create reference for validation callback");
        }
    } else {
        NETSTACK_LOGE("RemoteValidationMode type error: expected string or function");
    }
}

void RequestContext::ParseTlsOption(napi_value optionsValue)
{
    if (!NapiUtils::HasNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_TLS_OPTION)) {
        NETSTACK_LOGD("no tls config");
        return;
    }
    napi_value tlsVersionValue = NapiUtils::GetNamedProperty(
        GetEnv(), optionsValue, HttpConstant::PARAM_KEY_TLS_OPTION);
    napi_valuetype type = NapiUtils::GetValueType(GetEnv(), tlsVersionValue);
    if (type != napi_object && type != napi_string) {
        NETSTACK_LOGE("tlsVersionValue type error");
        return;
    }
    uint32_t tlsVersionMin = NapiUtils::GetUint32Property(GetEnv(), tlsVersionValue, "tlsVersionMin");
    uint32_t tlsVersionMax = NapiUtils::GetUint32Property(GetEnv(), tlsVersionValue, "tlsVersionMax");
    NETSTACK_LOGD("tlsVersionMin = %{public}d, tlsVersionMax = %{public}d", tlsVersionMin, tlsVersionMax);
    TlsOption tlsOption;
    tlsOption.tlsVersionMin = static_cast<TlsVersion>(tlsVersionMin);
    tlsOption.tlsVersionMax = static_cast<TlsVersion>(tlsVersionMax);
    if (!NapiUtils::HasNamedProperty(GetEnv(), tlsVersionValue, "cipherSuites")) {
        NETSTACK_LOGD("no cipherSuites");
        options.SetTlsOption(tlsOption);
        return;
    }
    auto cipherSuiteNapi = NapiUtils::GetNamedProperty(GetEnv(), tlsVersionValue, "cipherSuites");
    if (!NapiUtils::IsArray(GetEnv(), cipherSuiteNapi)) {
        options.SetTlsOption(tlsOption);
        return;
    }
    auto length = NapiUtils::GetArrayLength(GetEnv(), cipherSuiteNapi);
    for (uint32_t i = 0; i < length; ++i) {
        auto standardNameNapi = NapiUtils::GetArrayElement(GetEnv(), cipherSuiteNapi, i);
        auto cipherSuite = GetTlsCipherSuiteFromStandardName(
            NapiUtils::GetStringFromValueUtf8(GetEnv(), standardNameNapi));
        if (cipherSuite != CipherSuite::INVALID) {
            tlsOption.cipherSuite.emplace(cipherSuite);
        }
    }

    options.SetTlsOption(tlsOption);
}

void RequestContext::ParseServerAuthentication(napi_value optionsValue)
{
    if (!NapiUtils::HasNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_SERVER_AUTH)) {
        NETSTACK_LOGD("no server authentication config");
        return;
    }
    napi_value serverAuthenticationValue = NapiUtils::GetNamedProperty(
        GetEnv(), optionsValue, HttpConstant::PARAM_KEY_SERVER_AUTH);
    napi_valuetype type = NapiUtils::GetValueType(GetEnv(), serverAuthenticationValue);
    if (type != napi_object) {
        NETSTACK_LOGE("server authentication type error");
        return;
    }
    ServerAuthentication serverAuthentication;
    auto credentialNapi = NapiUtils::GetNamedProperty(GetEnv(), serverAuthenticationValue, "credential");
    NapiUtils::GetSecureDataPropertyUtf8(GetEnv(),
        credentialNapi, "username", serverAuthentication.credential.username);
    NapiUtils::GetSecureDataPropertyUtf8(GetEnv(),
        credentialNapi, "password", serverAuthentication.credential.password);
    auto authenticationType = NapiUtils::GetStringPropertyUtf8(GetEnv(),
        serverAuthenticationValue, "authenticationType");
    if (authenticationType == "basic") {
        serverAuthentication.authenticationType = AuthenticationType::BASIC;
    } else if (authenticationType == "ntlm") {
        serverAuthentication.authenticationType = AuthenticationType::NTLM;
    } else if (authenticationType == "digest") {
        serverAuthentication.authenticationType = AuthenticationType::DIGEST;
    }
    options.SetServerAuthentication(serverAuthentication);
}

void RequestContext::ParseEnableCertRevocationCheck(napi_value optionsValue)
{
    if (!NapiUtils::HasNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_ENABLE_CERT_REVOCATION_CHECK)) {
        return;
    }
    napi_value value =
        NapiUtils::GetNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_ENABLE_CERT_REVOCATION_CHECK);
    if (NapiUtils::GetValueType(GetEnv(), value) == napi_boolean) {
        options.SetEnableCertRevocationCheck(NapiUtils::GetBooleanFromValue(GetEnv(), value));
    }
}

void RequestContext::ParseSniHostName(napi_value optionsValue)
{
    if (!NapiUtils::HasNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_SNI_HOSTNAME)) {
        return;
    }
    napi_value sniHostName =
        NapiUtils::GetNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_SNI_HOSTNAME);
    napi_valuetype type = NapiUtils::GetValueType(GetEnv(), sniHostName);
    if (type != napi_string) {
        NETSTACK_LOGE("sniHostName type error");
        return;
    }
    auto sniHostNameString = NapiUtils::GetStringFromValueUtf8(GetEnv(), sniHostName);
    if (!sniHostNameString.empty() && sniHostNameString.back() == '.') {
        sniHostNameString.pop_back();
    }
    if (!sniHostNameString.empty() && sniHostNameString.length() <= HttpConstant::MAX_SNI_HOSTNAME_LEN) {
        options.SetSniHostName(sniHostNameString);
    } else {
        NETSTACK_LOGE("sniHostName length error");
        return;
    }
}

void RequestContext::ParseSslServerHostnameVerification(napi_value optionsValue)
{
    if (!NapiUtils::HasNamedProperty(
        GetEnv(), optionsValue, HttpConstant::PARAM_KEY_SSL_SERVER_HOSTNAME_VERIFICATION)) {
        return;
    }
    napi_value value = NapiUtils::GetNamedProperty(
        GetEnv(), optionsValue, HttpConstant::PARAM_KEY_SSL_SERVER_HOSTNAME_VERIFICATION);
    if (NapiUtils::GetValueType(GetEnv(), value) != napi_boolean) {
        return;
    }
    options.SetSslServerHostnameVerification(NapiUtils::GetBooleanFromValue(GetEnv(), value));
}

void RequestContext::ParseFollowRedirectPostToGet(napi_value optionsValue)
{
    if (!NapiUtils::HasNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_FOLLOW_REDIRECT_POST_TO_GET)) {
        return;
    }

    napi_value isFollow =
        NapiUtils::GetNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_FOLLOW_REDIRECT_POST_TO_GET);
    if (NapiUtils::GetValueType(GetEnv(), isFollow) != napi_boolean) {
        NETSTACK_LOGE("followRedirectPostToGet type error");
        return;
    }
    bool isFollowBool = NapiUtils::GetBooleanFromValue(GetEnv(), isFollow);
    options.SetFollowRedirectPostToGet(isFollowBool);
}

void RequestContext::ParseHeader(napi_value optionsValue)
{
    if (!NapiUtils::HasNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_HEADER)) {
        return;
    }
    napi_value header = NapiUtils::GetNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_HEADER);
    if (NapiUtils::GetValueType(GetEnv(), header) != napi_object) {
        return;
    }
    if (HttpExec::MethodForPost(options.GetMethod())) {
        options.SetHeader(CommonUtils::ToLower(HttpConstant::HTTP_CONTENT_TYPE),
                          HttpConstant::HTTP_CONTENT_TYPE_JSON); // default
    }
    auto names = NapiUtils::GetPropertyNames(GetEnv(), header);
    if (names.size() == 0) {
        NETSTACK_LOGD("ParseHeader set fail");
        return;
    }
    std::for_each(names.begin(), names.end(), [header, this](const std::string &name) {
        napi_value value = NapiUtils::GetNamedProperty(GetEnv(), header, name);
        std::string valueStr = NapiUtils::NapiValueToString(GetEnv(), value);
        options.SetHeader(CommonUtils::ToLower(name), valueStr);
    });
}

bool RequestContext::HandleMethodForGet(napi_value extraData)
{
    std::string url = options.GetUrl();
    std::string param;
    auto index = url.find(HttpConstant::HTTP_URL_PARAM_START);
    if (index != std::string::npos) {
        param = url.substr(index + 1);
        url.resize(index);
    }

    napi_valuetype type = NapiUtils::GetValueType(GetEnv(), extraData);
    if (type == napi_string) {
        std::string extraParam = NapiUtils::GetStringFromValueUtf8(GetEnv(), extraData);

        options.SetUrl(HttpExec::MakeUrl(url, param, extraParam));
        return true;
    }
    if (type != napi_object) {
        return true;
    }

    std::string extraParam;
    auto names = NapiUtils::GetPropertyNames(GetEnv(), extraData);
    if (names.size() == 0) {
        NETSTACK_LOGD("HandleMethodForGet extraData invalid");
    }
    std::for_each(names.begin(), names.end(), [this, extraData, &extraParam](std::string name) {
        auto value = NapiUtils::GetStringPropertyUtf8(GetEnv(), extraData, name);
        if (!name.empty() && !value.empty()) {
            bool encodeName = HttpExec::EncodeUrlParam(name);
            bool encodeValue = HttpExec::EncodeUrlParam(value);
            if (encodeName || encodeValue) {
                options.SetHeader(CommonUtils::ToLower(HttpConstant::HTTP_CONTENT_TYPE),
                                  HttpConstant::HTTP_CONTENT_TYPE_URL_ENCODE);
            }
            extraParam +=
                name + HttpConstant::HTTP_URL_NAME_VALUE_SEPARATOR + value + HttpConstant::HTTP_URL_PARAM_SEPARATOR;
        }
    });
    if (!extraParam.empty()) {
        extraParam.pop_back(); // remove the last &
    }

    options.SetUrl(HttpExec::MakeUrl(url, param, extraParam));
    return true;
}

bool RequestContext::ParseExtraData(napi_value optionsValue)
{
    if (!NapiUtils::HasNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_EXTRA_DATA)) {
        NETSTACK_LOGD("no extraData");
        return true;
    }

    napi_value extraData = NapiUtils::GetNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_EXTRA_DATA);
    if (NapiUtils::GetValueType(GetEnv(), extraData) == napi_undefined ||
        NapiUtils::GetValueType(GetEnv(), extraData) == napi_null) {
        NETSTACK_LOGD("extraData is undefined or null");
        return true;
    }

    if (HttpExec::MethodForGet(options.GetMethod())) {
        return HandleMethodForGet(extraData);
    }

    if (HttpExec::MethodForPost(options.GetMethod())) {
        return GetRequestBody(extraData);
    }
    
    if (!options.GetMethod().empty()) {
        return GetRequestBody(extraData);
    }
    return false;
}

bool RequestContext::ParseBody(napi_value optionsValue)
{
    if (!NapiUtils::HasNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_BODY)) {
        NETSTACK_LOGD("no body");
        return false;
    }

    napi_value bodyValue = NapiUtils::GetNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_BODY);
    if (NapiUtils::GetValueType(GetEnv(), bodyValue) == napi_undefined ||
        NapiUtils::GetValueType(GetEnv(), bodyValue) == napi_null) {
        NETSTACK_LOGD("body is undefined or null");
        return false;
    }

    return GetRequestBody(bodyValue);
}

bool RequestContext::ParseQueryParams(napi_value optionsValue)
{
    if (!NapiUtils::HasNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_QUERY_PARAMS)) {
        NETSTACK_LOGD("no queryParams");
        return false;
    }

    napi_value queryParamsValue =
        NapiUtils::GetNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_QUERY_PARAMS);
    if (NapiUtils::GetValueType(GetEnv(), queryParamsValue) == napi_undefined ||
        NapiUtils::GetValueType(GetEnv(), queryParamsValue) == napi_null) {
        NETSTACK_LOGD("queryParams is undefined or null");
        return false;
    }

    napi_valuetype type = NapiUtils::GetValueType(GetEnv(), queryParamsValue);
    if (type == napi_string) {
        std::string queryParams = NapiUtils::GetStringFromValueUtf8(GetEnv(), queryParamsValue);
        options.SetQueryParams(queryParams);
        return true;
    }

    if (type == napi_object) {
        std::string queryParams;
        auto names = NapiUtils::GetPropertyNames(GetEnv(), queryParamsValue);
        std::for_each(names.begin(), names.end(),
            [this, queryParamsValue, &queryParams](std::string name) {
                napi_value value = NapiUtils::GetNamedProperty(GetEnv(), queryParamsValue, name);
                bool encodeName = HttpExec::EncodeUrlParam(name);
                if (NapiUtils::IsArray(GetEnv(), value)) {
                    ProcessQueryParamArray(name, encodeName, value, queryParams);
                } else {
                    ProcessQueryParamValue(name, encodeName, value, queryParams);
                }
            });
        if (!queryParams.empty()) {
            queryParams.pop_back();
        }
        options.SetQueryParams(queryParams);
        return true;
    }
    return false;
}

void RequestContext::ProcessQueryParamArray(const std::string &name, bool encodeName, napi_value value,
                                            std::string &queryParams)
{
    uint32_t arrayLength = NapiUtils::GetArrayLength(GetEnv(), value);
    for (uint32_t i = 0; i < arrayLength; ++i) {
        napi_value element = NapiUtils::GetArrayElement(GetEnv(), value, i);
        napi_valuetype elemType = NapiUtils::GetValueType(GetEnv(), element);
        if (elemType == napi_null || elemType == napi_undefined) {
            queryParams += name + HttpConstant::HTTP_URL_PARAM_SEPARATOR;
        } else {
            std::string strValue = NapiUtils::NapiValueToString(GetEnv(), element);
            bool encodeValue = HttpExec::EncodeUrlParam(strValue);
            if (encodeName || encodeValue) {
                options.SetHeader(CommonUtils::ToLower(HttpConstant::HTTP_CONTENT_TYPE),
                                  HttpConstant::HTTP_CONTENT_TYPE_URL_ENCODE);
            }
            queryParams += name + HttpConstant::HTTP_URL_NAME_VALUE_SEPARATOR + strValue +
                           HttpConstant::HTTP_URL_PARAM_SEPARATOR;
        }
    }
}

void RequestContext::ProcessQueryParamValue(const std::string &name, bool encodeName, napi_value value,
                                            std::string &queryParams)
{
    napi_valuetype valueType = NapiUtils::GetValueType(GetEnv(), value);
    if (valueType == napi_null || valueType == napi_undefined) {
        queryParams += name + HttpConstant::HTTP_URL_PARAM_SEPARATOR;
        return;
    }
    std::string strValue = NapiUtils::NapiValueToString(GetEnv(), value);
    bool encodeValue = HttpExec::EncodeUrlParam(strValue);
    if (encodeName || encodeValue) {
        options.SetHeader(CommonUtils::ToLower(HttpConstant::HTTP_CONTENT_TYPE),
                          HttpConstant::HTTP_CONTENT_TYPE_URL_ENCODE);
    }
    queryParams += name + HttpConstant::HTTP_URL_NAME_VALUE_SEPARATOR + strValue +
                   HttpConstant::HTTP_URL_PARAM_SEPARATOR;
}

void RequestContext::ParseUsingHttpProxy(napi_value optionsValue)
{
    if (!NapiUtils::HasNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_USING_HTTP_PROXY)) {
        NETSTACK_LOGD("Use default proxy");
        return;
    }
    napi_value httpProxyValue =
        NapiUtils::GetNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_USING_HTTP_PROXY);
    napi_valuetype type = NapiUtils::GetValueType(GetEnv(), httpProxyValue);
    if (type == napi_boolean) {
        bool usingProxy = NapiUtils::GetBooleanFromValue(GetEnv(), httpProxyValue);
        UsingHttpProxyType usingType = usingProxy ? UsingHttpProxyType::USE_DEFAULT : UsingHttpProxyType::NOT_USE;
        options.SetUsingHttpProxyType(usingType);
        return;
    }
    if (type != napi_object) {
        return;
    }
    std::string host = NapiUtils::GetStringPropertyUtf8(GetEnv(), httpProxyValue, HttpConstant::HTTP_PROXY_KEY_HOST);
    int32_t port = NapiUtils::GetInt32Property(GetEnv(), httpProxyValue, HttpConstant::HTTP_PROXY_KEY_PORT);
    std::string exclusionList;
    if (NapiUtils::HasNamedProperty(GetEnv(), httpProxyValue, HttpConstant::HTTP_PROXY_KEY_EXCLUSION_LIST)) {
        napi_value exclusionListValue =
            NapiUtils::GetNamedProperty(GetEnv(), httpProxyValue, HttpConstant::HTTP_PROXY_KEY_EXCLUSION_LIST);
        uint32_t listLength = NapiUtils::GetArrayLength(GetEnv(), exclusionListValue);
        for (uint32_t index = 0; index < listLength; ++index) {
            napi_value exclusionValue = NapiUtils::GetArrayElement(GetEnv(), exclusionListValue, index);
            std::string exclusion = NapiUtils::GetStringFromValueUtf8(GetEnv(), exclusionValue);
            if (index != 0) {
                exclusionList = exclusionList + HttpConstant::HTTP_PROXY_EXCLUSIONS_SEPARATOR;
            }
            exclusionList += exclusion;
        }
    }

    NapiUtils::SecureData username;
    NapiUtils::SecureData password;
    if (NapiUtils::HasNamedProperty(GetEnv(), httpProxyValue, HttpConstant::HTTP_PROXY_KEY_USERNAME) &&
        NapiUtils::HasNamedProperty(GetEnv(), httpProxyValue, HttpConstant::HTTP_PROXY_KEY_PASSWORD)) {
        NapiUtils::GetSecureDataPropertyUtf8(GetEnv(), httpProxyValue, HttpConstant::HTTP_PROXY_KEY_PASSWORD, password);
        NapiUtils::GetSecureDataPropertyUtf8(GetEnv(), httpProxyValue, HttpConstant::HTTP_PROXY_KEY_USERNAME, username);
    }

    options.SetSpecifiedHttpProxy(host, port, exclusionList, username, password);
    options.SetUsingHttpProxyType(UsingHttpProxyType::USE_SPECIFIED);
}

void RequestContext::ParseSocks5Proxy(napi_value optionsValue)
{
    if (!NapiUtils::HasNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_USING_SOCKS5_PROXY)) {
        NETSTACK_LOGD("no socks5 proxy config");
        return;
    }
    napi_value proxyValue =
        NapiUtils::GetNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_USING_SOCKS5_PROXY);
    if (NapiUtils::GetValueType(GetEnv(), proxyValue) != napi_object) {
        NETSTACK_LOGE("socks5 proxy type error");
        return;
    }

    std::string host = NapiUtils::GetStringPropertyUtf8(GetEnv(), proxyValue, HttpConstant::SOCKS5_PROXY_KEY_HOST);
    int32_t port = NapiUtils::GetInt32Property(GetEnv(), proxyValue, HttpConstant::SOCKS5_PROXY_KEY_PORT);
    if (host.empty() || port <= 0) {
        NETSTACK_LOGE("socks5 proxy host or port invalid");
        return;
    }

    Socks5DnsStrategy dnsStrategy = Socks5DnsStrategy::UNSPECIFIED;
    if (NapiUtils::HasNamedProperty(GetEnv(), proxyValue, HttpConstant::SOCKS5_PROXY_KEY_DNS_STRATEGY)) {
        uint32_t strategyValue = NapiUtils::GetUint32Property(GetEnv(), proxyValue,
            HttpConstant::SOCKS5_PROXY_KEY_DNS_STRATEGY);
        dnsStrategy = strategyValue == 0 ? Socks5DnsStrategy::SYSTEM_MODE : Socks5DnsStrategy::PROXY_MODE;
    }

    std::string exclusionList;
    if (NapiUtils::HasNamedProperty(GetEnv(), proxyValue, HttpConstant::SOCKS5_PROXY_KEY_EXCLUSION_LIST)) {
        napi_value exclusionListValue =
            NapiUtils::GetNamedProperty(GetEnv(), proxyValue, HttpConstant::SOCKS5_PROXY_KEY_EXCLUSION_LIST);
        uint32_t listLength = NapiUtils::GetArrayLength(GetEnv(), exclusionListValue);
        for (uint32_t i = 0; i < listLength; ++i) {
            napi_value exclusionValue = NapiUtils::GetArrayElement(GetEnv(), exclusionListValue, i);
            std::string exclusion = NapiUtils::GetStringFromValueUtf8(GetEnv(), exclusionValue);
            if (i != 0) {
                exclusionList = exclusionList + HttpConstant::HTTP_PROXY_EXCLUSIONS_SEPARATOR;
            }
            exclusionList += exclusion;
        }
    }

    NapiUtils::SecureData username;
    NapiUtils::SecureData password;
    if (NapiUtils::HasNamedProperty(GetEnv(), proxyValue, HttpConstant::SOCKS5_PROXY_KEY_USERNAME) &&
        NapiUtils::HasNamedProperty(GetEnv(), proxyValue, HttpConstant::SOCKS5_PROXY_KEY_PASSWORD)) {
        NapiUtils::GetSecureDataPropertyUtf8(GetEnv(), proxyValue, HttpConstant::SOCKS5_PROXY_KEY_PASSWORD, password);
        NapiUtils::GetSecureDataPropertyUtf8(GetEnv(), proxyValue, HttpConstant::SOCKS5_PROXY_KEY_USERNAME, username);
    }

    options.SetSocks5Proxy(host, port, username, password, dnsStrategy, exclusionList);
}

bool RequestContext::GetRequestBody(napi_value extraData)
{
    /* if body is empty, return false, or curl will wait for body */

    napi_valuetype type = NapiUtils::GetValueType(GetEnv(), extraData);
    if (type == napi_string) {
        auto body = NapiUtils::GetStringFromValueUtf8(GetEnv(), extraData);
        if (body.empty()) {
            return false;
        }
        options.SetBody(body.c_str(), body.size());
        return true;
    }

    if (NapiUtils::ValueIsArrayBuffer(GetEnv(), extraData)) {
        size_t length = 0;
        void *data = NapiUtils::GetInfoFromArrayBufferValue(GetEnv(), extraData, &length);
        if (data == nullptr) {
            return false;
        }
        options.SetBody(data, length);
        return true;
    }

    if (type == napi_object) {
        std::string body = NapiUtils::GetStringFromValueUtf8(GetEnv(), NapiUtils::JsonStringify(GetEnv(), extraData));
        if (body.empty()) {
            NETSTACK_LOGD("GetRequestBody extraData null for post method");
            return false;
        }
        options.SetBody(body.c_str(), body.length());
        return true;
    }

    NETSTACK_LOGE("only support string arraybuffer and object");
    return false;
}

void RequestContext::ParseCaPath(napi_value optionsValue)
{
    std::string caPath = NapiUtils::GetStringPropertyUtf8(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_CA_PATH);
    if (!caPath.empty()) {
        options.SetCaPath(caPath);
    }
}

void RequestContext::ParseCaData(napi_value optionsValue)
{
    std::string caPath = NapiUtils::GetStringPropertyUtf8(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_CA_PATH);
    std::string caData = NapiUtils::GetStringPropertyUtf8(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_CA_DATA);
    if (caPath.empty() && !caData.empty() && caData.size() < CADATA_STRING_MAX_LENGTH) {
        options.SetCaData(caData);
    }
}

void RequestContext::ParseDohUrl(napi_value optionsValue)
{
    std::string dohUrl = NapiUtils::GetStringPropertyUtf8(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_DOH_URL);
    if (!dohUrl.empty()) {
        options.SetDohUrl(dohUrl);
    }
}

void RequestContext::ParseResumeFromToNumber(napi_value optionsValue)
{
    napi_env env = GetEnv();
    int64_t from = NapiUtils::GetInt64Property(env, optionsValue, HttpConstant::PARAM_KEY_RESUME_FROM);
    int64_t to = NapiUtils::GetInt64Property(env, optionsValue, HttpConstant::PARAM_KEY_RESUME_TO);
    options.SetRangeNumber(from, to);
}

void RequestContext::BuildUrlWithQueryParams()
{
    std::string url = options.GetUrl();
    std::string param;
    auto index = url.find(HttpConstant::HTTP_URL_PARAM_START);
    if (index != std::string::npos) {
        param = url.substr(index + 1);
        url.resize(index);
    }
    options.SetUrl(HttpExec::MakeUrl(url, param, options.GetQueryParams()));
}

bool RequestContext::ParseBodyQueryParamsOrExtraData(napi_value optionsValue)
{
    bool hasBody = NapiUtils::HasNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_BODY);
    bool hasQueryParams = NapiUtils::HasNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_QUERY_PARAMS);
    bodyOrQueryConfigured_ = hasBody || hasQueryParams;
    if (hasBody || hasQueryParams) {
        options.SetBodyOrQueryConfigured(true);
        if (hasBody) {
            ParseBody(optionsValue);
        }
        if (hasQueryParams) {
            ParseQueryParams(optionsValue);
        }
        BuildUrlWithQueryParams();
        return true;
    }
    return ParseExtraData(optionsValue);
}

void RequestContext::ParseMethod(napi_value optionsValue)
{
    std::string customMethod;
    if (NapiUtils::HasNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_CUSTOM_METHOD)) {
        napi_value requestMethod =
            NapiUtils::GetNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_CUSTOM_METHOD);
        if (NapiUtils::GetValueType(GetEnv(), requestMethod) == napi_string &&
            NapiUtils::GetStringPropertyUtf8(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_CUSTOM_METHOD).length() <=
            MAX_CUSTOMMETHOD_LENGTH) {
            customMethod =
                 NapiUtils::GetStringPropertyUtf8(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_CUSTOM_METHOD);
            options.SetMethod(customMethod);
        } else {
            NETSTACK_LOGE("ParseCustomMethod: invalid customMethod value");
        }
    }
    if (customMethod.empty() && NapiUtils::HasNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_METHOD)) {
        napi_value requestMethod = NapiUtils::GetNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_METHOD);
        if (NapiUtils::GetValueType(GetEnv(), requestMethod) == napi_string) {
            options.SetMethod(NapiUtils::GetStringPropertyUtf8(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_METHOD));
        }
    }
}

void RequestContext::UrlAndOptions(napi_value urlValue, napi_value optionsValue)
{
    options.SetUrl(NapiUtils::GetStringFromValueUtf8(GetEnv(), urlValue));
    ParseMethod(optionsValue);
    ParseNumberOptions(optionsValue);
    ParseUsingHttpProxy(optionsValue);
    ParseSocks5Proxy(optionsValue);
    ParseClientCert(optionsValue);
    ParseMaxRedirects(optionsValue);

    if (!ParseBodyQueryParamsOrExtraData(optionsValue)) {
        return;
    }

    ParseSniHostName(optionsValue);
    ParseSslServerHostnameVerification(optionsValue);
    ParseHeader(optionsValue);
    ParseCaPath(optionsValue);
    ParseCaData(optionsValue);
    ParseDohUrl(optionsValue);
    ParseResumeFromToNumber(optionsValue);
    ParseDnsServers(optionsValue);
    ParseMultiFormData(optionsValue);
    ParseCertificatePinning(optionsValue);
    ParseRemoteValidationMode(optionsValue);
    ParseEnableCertRevocationCheck(optionsValue);
    ParseTlsOption(optionsValue);
    ParseServerAuthentication(optionsValue);
    SetParseOK(true);
    ParseAddressFamily(optionsValue);
    ParseSslType(optionsValue);
    ParseClientEncCert(optionsValue);
    ParsePartialChain(optionsValue);
    ParsePathPreference(optionsValue);
    ParseReuseConnections(optionsValue);
    ParseInactivityMs(optionsValue);
    ParseFollowRedirectPostToGet(optionsValue);
}

void RequestContext::SetEnableAutoCookie(bool enableAutoCookie)
{
    options.SetEnableAutoCookie(enableAutoCookie);
}

void RequestContext::SetShareHandle(std::shared_ptr<CURLSH> shareHandle)
{
    std::lock_guard<std::mutex> lock(shareHandleMutex_);
    shareHandle_ = std::move(shareHandle);
}

std::shared_ptr<CURLSH> RequestContext::GetShareHandle() const
{
    std::lock_guard<std::mutex> lock(shareHandleMutex_);
    return shareHandle_;
}

bool RequestContext::IsUsingCache() const
{
    return usingCache_;
}

void RequestContext::SetCurlHeaderList(curl_slist *curlHeaderList)
{
    if (curlHeaderList_ != nullptr) {
        curl_slist_free_all(curlHeaderList_);
    }
    curlHeaderList_ = curlHeaderList;
}

curl_slist *RequestContext::GetCurlHeaderList()
{
    return curlHeaderList_;
}

void RequestContext::SetCurlHostList(curl_slist *curlHostList)
{
    curlHostList_ = curlHostList;
}

curl_slist *RequestContext::GetCurlHostList()
{
    return curlHostList_;
}

RequestContext::~RequestContext()
{
#if ENABLE_HTTP_INTERCEPT
    for (const auto &item : interceptorRefs_) {
        if (item.second != nullptr && GetEnv() != nullptr) {
            NapiUtils::DeleteReference(GetEnv(), item.second);
        }
    }
    interceptorRefs_.clear();
#endif
    trace_.Finish();
    if (validationCallbackTsfn_ != nullptr) {
        napi_release_threadsafe_function(validationCallbackTsfn_, napi_tsfn_abort);
        validationCallbackTsfn_ = nullptr;
    }
    if (options.GetValidationCallback() != nullptr) {
        NapiUtils::DeleteReference(GetEnv(), options.GetValidationCallback());
        options.SetValidationCallback(nullptr);
    }
    if (curlHeaderList_ != nullptr) {
        curl_slist_free_all(curlHeaderList_);
    }
    if (curlHostList_ != nullptr) {
        curl_slist_free_all(curlHostList_);
    }
    if (multipart_ != nullptr) {
        curl_mime_free(multipart_);
        multipart_ = nullptr;
    }
    NETSTACK_LOGD("the destructor of request context is invoked");
}

void RequestContext::SetCacheResponse(const HttpResponse &cacheResponse)
{
    cacheResponse_ = cacheResponse;
}
void RequestContext::SetResponseByCache()
{
    response = cacheResponse_;
}

int32_t RequestContext::GetErrorCode() const
{
    auto err = BaseContext::GetErrorCode();
    if (err == PARSE_ERROR_CODE) {
        return PARSE_ERROR_CODE;
    }

    if (BaseContext::IsPermissionDenied()) {
        return PERMISSION_DENIED_CODE;
    }

    if (BaseContext::IsNoAllowedHost()) {
        return HTTP_NOT_ALLOWED_HOST;
    }

    if (BaseContext::IsCleartextNotPermitted()) {
        return HTTP_CLEARTEXT_NOT_PERMITTED;
    }

    if (BaseContext::IsRequestIntercepted()) {
        return HTTP_REQUEST_INTERCEPTED;
    }

    if (HTTP_ERR_MAP.find(err + HTTP_ERROR_CODE_BASE) != HTTP_ERR_MAP.end()) {
        return err + HTTP_ERROR_CODE_BASE;
    }
    return HTTP_UNKNOWN_OTHER_ERROR;
}

std::string RequestContext::GetErrorMessage() const
{
    auto err = BaseContext::GetErrorCode();
    if (err == PARSE_ERROR_CODE) {
        return PARSE_ERROR_MSG;
    }

    if (BaseContext::IsPermissionDenied()) {
        return PERMISSION_DENIED_MSG;
    }

    if (BaseContext::IsNoAllowedHost()) {
        return HTTP_ERR_MAP.at(HTTP_NOT_ALLOWED_HOST);
    }

    if (BaseContext::IsCleartextNotPermitted()) {
        return HTTP_ERR_MAP.at(HTTP_CLEARTEXT_NOT_PERMITTED);
    }

    if (BaseContext::IsRequestIntercepted()) {
        return HTTP_ERR_MAP.at(HTTP_REQUEST_INTERCEPTED);
    }

    auto pos = HTTP_ERR_MAP.find(err + HTTP_ERROR_CODE_BASE);
    if (pos != HTTP_ERR_MAP.end()) {
        return pos->second;
    }
    return HTTP_ERR_MAP.at(HTTP_UNKNOWN_OTHER_ERROR);
}

void RequestContext::EnableRequestInStream()
{
    requestInStream_ = true;
}

bool RequestContext::IsRequestInStream() const
{
    return requestInStream_;
}

void RequestContext::SetDlLen(curl_off_t nowLen, curl_off_t totalLen)
{
    std::lock_guard<std::mutex> lock(dlLenLock_);
    LoadBytes dlBytes{nowLen, totalLen};
    dlBytes_.push(dlBytes);
}

void RequestContext::SetCertsPath(std::vector<std::string> &&certPathList, const std::string &certFile)
{
    certsPath_.certPathList = std::move(certPathList);
    certsPath_.certFile = certFile;
}

const CertsPath &RequestContext::GetCertsPath()
{
    return certsPath_;
}

LoadBytes RequestContext::GetDlLen()
{
    std::lock_guard<std::mutex> lock(dlLenLock_);
    LoadBytes dlBytes;
    if (!dlBytes_.empty()) {
        dlBytes.nLen = dlBytes_.front().nLen;
        dlBytes.tLen = dlBytes_.front().tLen;
        dlBytes_.pop();
    }
    return dlBytes;
}

void RequestContext::SetUlLen(curl_off_t nowLen, curl_off_t totalLen)
{
    std::lock_guard<std::mutex> lock(ulLenLock_);
    if (!ulBytes_.empty()) {
        ulBytes_.pop();
    }
    LoadBytes ulBytes{nowLen, totalLen};
    ulBytes_.push(ulBytes);
}

LoadBytes RequestContext::GetUlLen()
{
    std::lock_guard<std::mutex> lock(ulLenLock_);
    LoadBytes ulBytes;
    if (!ulBytes_.empty()) {
        ulBytes.nLen = ulBytes_.back().nLen;
        ulBytes.tLen = ulBytes_.back().tLen;
    }
    return ulBytes;
}

bool RequestContext::CompareWithLastElement(curl_off_t nowLen, curl_off_t totalLen)
{
    std::lock_guard<std::mutex> lock(ulLenLock_);
    if (ulBytes_.empty()) {
        return false;
    }
    const LoadBytes &lastElement = ulBytes_.back();
    return nowLen == lastElement.nLen && totalLen == lastElement.tLen;
}

void RequestContext::SetTempData(const void *data, size_t size)
{
    std::lock_guard<std::mutex> lock(tempDataLock_);
    std::string tempString;
    tempString.append(reinterpret_cast<const char *>(data), size);
    tempData_.push(tempString);
}

std::string RequestContext::GetTempData()
{
    std::lock_guard<std::mutex> lock(tempDataLock_);
    if (!tempData_.empty()) {
        return tempData_.front();
    }
    return {};
}

void RequestContext::PopTempData()
{
    std::lock_guard<std::mutex> lock(tempDataLock_);
    if (!tempData_.empty()) {
        tempData_.pop();
    }
}

void RequestContext::ParseDnsServers(napi_value optionsValue)
{
    napi_env env = GetEnv();
    if (!NapiUtils::HasNamedProperty(env, optionsValue, HttpConstant::PARAM_KEY_DNS_SERVERS)) {
        NETSTACK_LOGD("ParseDnsServers no data");
        return;
    }
    napi_value dnsServerValue = NapiUtils::GetNamedProperty(env, optionsValue, HttpConstant::PARAM_KEY_DNS_SERVERS);
    if (NapiUtils::GetValueType(env, dnsServerValue) != napi_object) {
        return;
    }
    uint32_t dnsLength = NapiUtils::GetArrayLength(env, dnsServerValue);
    if (dnsLength == 0) {
        return;
    }
    std::vector<std::string> dnsServers;
    uint32_t dnsSize = 0;
    for (uint32_t i = 0; i < dnsLength && dnsSize < DNS_SERVER_SIZE; i++) {
        napi_value element = NapiUtils::GetArrayElement(env, dnsServerValue, i);
        std::string dnsServer = NapiUtils::GetStringFromValueUtf8(env, element);
        if (dnsServer.length() == 0) {
            continue;
        }
        if (!CommonUtils::IsValidIPV4(dnsServer) && !CommonUtils::IsValidIPV6(dnsServer)) {
            continue;
        }
        dnsServers.push_back(dnsServer);
        dnsSize++;
    }
    if (dnsSize == 0 || dnsServers.data() == nullptr || dnsServers.empty()) {
        NETSTACK_LOGD("dnsServersArray is empty.");
        return;
    }
    options.SetDnsServers(dnsServers);
    NETSTACK_LOGD("SetDnsServers success");
}

void RequestContext::CachePerformanceTimingItem(const std::string &key, double value)
{
    std::lock_guard<std::mutex> lock(performanceTimingMapLock_);
    performanceTimingMap_[key] = value;
}

void RequestContext::StopAndCacheNapiPerformanceTiming(const char *key)
{
    Timing::Timer &timer = timerMap_.RecieveTimer(key);
    timer.Stop();
    CachePerformanceTimingItem(key, timer.Elapsed());
}

void RequestContext::SetPerformanceTimingToResult(napi_value result)
{
    std::map<std::string, double> performanceTimingMap;
    {
        std::lock_guard<std::mutex> lock(performanceTimingMapLock_);
        performanceTimingMap = performanceTimingMap_;
    }
    if (performanceTimingMap.empty()) {
        NETSTACK_LOGD("Get performanceTiming data is empty.");
        return;
    }
    napi_value performanceTimingValue = nullptr;
    napi_env env = GetEnv();
    napi_create_object(env, &performanceTimingValue);
    for (const auto &pair : performanceTimingMap) {
        NapiUtils::SetDoubleProperty(env, performanceTimingValue, pair.first, pair.second);
    }
    NapiUtils::SetNamedProperty(env, result, HttpConstant::RESPONSE_PERFORMANCE_TIMING, performanceTimingValue);
}

void RequestContext::ParseClientCert(napi_value optionsValue)
{
    if (!NapiUtils::HasNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_CLIENT_CERT)) {
        return;
    }
    napi_value clientCertValue =
        NapiUtils::GetNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_CLIENT_CERT);
    napi_valuetype type = NapiUtils::GetValueType(GetEnv(), clientCertValue);
    if (type != napi_object) {
        return;
    }
    std::string cert = NapiUtils::GetStringPropertyUtf8(GetEnv(), clientCertValue, HttpConstant::HTTP_CLIENT_CERT);
    std::string certType =
        NapiUtils::GetStringPropertyUtf8(GetEnv(), clientCertValue, HttpConstant::HTTP_CLIENT_CERT_TYPE);
    std::string key = NapiUtils::GetStringPropertyUtf8(GetEnv(), clientCertValue, HttpConstant::HTTP_CLIENT_KEY);
    Secure::SecureChar keyPasswd = Secure::SecureChar(
        NapiUtils::GetStringPropertyUtf8(GetEnv(), clientCertValue, HttpConstant::HTTP_CLIENT_KEY_PASSWD));
    options.SetClientCert(cert, certType, key, keyPasswd);
}

void RequestContext::ParseMultiFormData(napi_value optionsValue)
{
    napi_env env = GetEnv();
    if (!NapiUtils::HasNamedProperty(env, optionsValue, HttpConstant::PARAM_KEY_MULTI_FORM_DATA_LIST)) {
        NETSTACK_LOGD("ParseMultiFormData multiFormDataList is null.");
        return;
    }
    napi_value multiFormDataListValue =
        NapiUtils::GetNamedProperty(env, optionsValue, HttpConstant::PARAM_KEY_MULTI_FORM_DATA_LIST);
    if (NapiUtils::GetValueType(env, multiFormDataListValue) != napi_object) {
        NETSTACK_LOGE("ParseMultiFormData multiFormDataList type is not object.");
        return;
    }
    uint32_t dataLength = NapiUtils::GetArrayLength(env, multiFormDataListValue);
    if (dataLength == 0) {
        NETSTACK_LOGD("ParseMultiFormData multiFormDataList length is 0.");
        return;
    }
    for (uint32_t i = 0; i < dataLength; i++) {
        napi_value formDataValue = NapiUtils::GetArrayElement(env, multiFormDataListValue, i);
        MultiFormData multiFormData = NapiValue2FormData(formDataValue);
        options.AddMultiFormData(multiFormData);
    }
}

MultiFormData RequestContext::NapiValue2FormData(napi_value formDataValue)
{
    napi_env env = GetEnv();
    MultiFormData multiFormData;
    multiFormData.name = NapiUtils::GetStringPropertyUtf8(env, formDataValue, HttpConstant::HTTP_MULTI_FORM_DATA_NAME);
    multiFormData.contentType =
        NapiUtils::GetStringPropertyUtf8(env, formDataValue, HttpConstant::HTTP_MULTI_FORM_DATA_CONTENT_TYPE);
    multiFormData.remoteFileName =
        NapiUtils::GetStringPropertyUtf8(env, formDataValue, HttpConstant::HTTP_MULTI_FORM_DATA_REMOTE_FILE_NAME);
    RequestContext::SaveFormData(
        env, NapiUtils::GetNamedProperty(env, formDataValue, HttpConstant::HTTP_MULTI_FORM_DATA_DATA), multiFormData);
    multiFormData.filePath =
        NapiUtils::GetStringPropertyUtf8(env, formDataValue, HttpConstant::HTTP_MULTI_FORM_DATA_FILE_PATH);
    return multiFormData;
}

CertificatePinning RequestContext::NapiValue2CertPinning(napi_value certPIN)
{
    napi_env env = GetEnv();
    CertificatePinning singleCertPIN;
    auto algorithm = NapiUtils::GetStringPropertyUtf8(env, certPIN, HttpConstant::HTTP_HASH_ALGORITHM);
    if (algorithm == "SHA-256") {
        singleCertPIN.hashAlgorithm = HashAlgorithm::SHA256;
    } else {
        singleCertPIN.hashAlgorithm = HashAlgorithm::INVALID;
    }

    singleCertPIN.publicKeyHash = NapiUtils::GetStringPropertyUtf8(env, certPIN, HttpConstant::HTTP_PUBLIC_KEY_HASH);
    return singleCertPIN;
}

void RequestContext::SaveFormData(napi_env env, napi_value dataValue, MultiFormData &multiFormData)
{
    napi_valuetype type = NapiUtils::GetValueType(env, dataValue);
    if (type == napi_string) {
        multiFormData.data = NapiUtils::GetStringFromValueUtf8(GetEnv(), dataValue);
        NETSTACK_LOGD("SaveFormData string");
    } else if (NapiUtils::ValueIsArrayBuffer(GetEnv(), dataValue)) {
        size_t length = 0;
        void *data = NapiUtils::GetInfoFromArrayBufferValue(GetEnv(), dataValue, &length);
        if (data == nullptr) {
            return;
        }
        multiFormData.data = std::string(static_cast<const char *>(data), length);
        NETSTACK_LOGD("SaveFormData ArrayBuffer");
    } else if (type == napi_object) {
        multiFormData.data = NapiUtils::GetStringFromValueUtf8(GetEnv(), NapiUtils::JsonStringify(GetEnv(), dataValue));
        NETSTACK_LOGD("SaveFormData Object");
    } else {
        NETSTACK_LOGD("only support string, ArrayBuffer and Object");
    }
}

void RequestContext::ParseCertificatePinning(napi_value optionsValue)
{
    auto env = GetEnv();
    if (!NapiUtils::HasNamedProperty(env, optionsValue, HttpConstant::PARAM_KEY_CERTIFICATE_PINNING)) {
        NETSTACK_LOGD("NO CertificatePinning option");
        return;
    }
    napi_value certificatePin =
        NapiUtils::GetNamedProperty(env, optionsValue, HttpConstant::PARAM_KEY_CERTIFICATE_PINNING);
    std::stringstream certPinBuilder;

    if (NapiUtils::IsArray(env, certificatePin)) {
        auto arrayLen = NapiUtils::GetArrayLength(env, certificatePin);
        for (uint32_t i = 0; i < arrayLen; i++) {
            napi_value certPIN = NapiUtils::GetArrayElement(env, certificatePin, i);
            CertificatePinning singleCertPIN = NapiValue2CertPinning(certPIN);
            if (singleCertPIN.hashAlgorithm == HashAlgorithm::SHA256) {
                certPinBuilder << "sha256//" << singleCertPIN.publicKeyHash << ';';
            }
        }
    } else {
        CertificatePinning singleCertPIN = NapiValue2CertPinning(certificatePin);
        if (singleCertPIN.hashAlgorithm == HashAlgorithm::SHA256) {
            certPinBuilder << "sha256//" << singleCertPIN.publicKeyHash << ';';
        }
    }

    if (!certPinBuilder.str().empty()) {
        NapiUtils::SecureData securePin(certPinBuilder.str());
        securePin.pop_back();
        options.SetCertificatePinning(securePin);
    }
}

void RequestContext::SetMultipart(curl_mime *multipart)
{
    multipart_ = multipart;
}

int32_t RequestContext::GetTaskId() const
{
    return taskId_;
}

void RequestContext::SetModuleId(uint64_t moduleId)
{
    moduleId_ = moduleId;
}

uint64_t RequestContext::GetModuleId() const
{
    return moduleId_;
}

bool RequestContext::IsAtomicService() const
{
    return isAtomicService_;
}

void RequestContext::SetAtomicService(bool isAtomicService)
{
    isAtomicService_ = isAtomicService;
}

void RequestContext::SetBundleName(const std::string &bundleName)
{
    bundleName_ = bundleName;
}

std::string RequestContext::GetBundleName() const
{
    return bundleName_;
}

#ifdef USE_ARES
std::shared_ptr<ExtendInfoWrapper> ExtendResponseInfo::operator->() const
{
    return info_;
}

std::string ExtendResponseInfo::ToString()
{
    std::string eResInfo;
    ExtResInfoInnerParser parser{eResInfo};
    parser.TraverseErrInfo(*this, (*this)->errorCode);
    return eResInfo;
}

std::string ExtendResponseInfo::ToStringForErrLog(int errorCode)
{
    std::string eResInfo;
    ExtResInfoInnerParser parser{eResInfo};
    parser.TraverseErrInfo(*this, errorCode);
    return eResInfo;
}

void ExtResInfoParser::AddBasicInfo(ExtendResponseInfo &extResInfo)
{
    SetErrorInfo("osErr", std::to_string(extResInfo->osErr));
    SetErrorInfo("lastRecvE", std::to_string(extResInfo->lastRecvErrno));
    SetErrorInfo("lstSendE", std::to_string(extResInfo->lastSendErrno));
    SetErrorInfo("lastOsIn",
                 extResInfo->lastOsPollinTimeUs == 0 ? "never" : GetEpollTimeInfo(extResInfo->lastOsPollinTimeUs));
    SetErrorInfo("lastOsOut",
                 extResInfo->lastOsPolloutTimeUs == 0 ? "never" : GetEpollTimeInfo(extResInfo->lastOsPolloutTimeUs));
}

void ExtResInfoParser::AddSslTlsInfo(ExtendResponseInfo &extResInfo)
{
    SetErrorInfo("sslErr", extResInfo->sslErr);
    SetErrorInfo("sslConnE", std::to_string(extResInfo->sslConnectErrno));

    SetErrorInfo("lastSslRecvE", extResInfo->lastSslRecvErr);
    SetErrorInfo("lastSslRendE", extResInfo->lastSslSendErr);

    SetErrorInfo("minTlsVersion", extResInfo->minTlsVersion >= TlsVersion::DEFAULT ?
                    ConvertTlsVersionToString(extResInfo->minTlsVersion) : "");
    SetErrorInfo("maxTlsVersion", extResInfo->maxTlsVersion >= TlsVersion::DEFAULT ?
                    ConvertTlsVersionToString(extResInfo->maxTlsVersion) : "");

    SetErrorInfo("ciphers", CommonUtils::CombineStrings(extResInfo->ciphers, "|"));
    SetErrorInfo("issuers", CommonUtils::CombineStrings(extResInfo->certIssuerNames, "|"));
}

void ExtResInfoParser::AddDnsErrorInfo(ExtendResponseInfo &extResInfo)
{
    SetErrorInfo("dnsSockE", std::to_string(extResInfo->dnsSockErr));
    SetErrorInfo("dnsCloseE", std::to_string(extResInfo->dnsCloseErr));
    SetErrorInfo("dnsConnE", std::to_string(extResInfo->dnsConnErr));
    SetErrorInfo("dnsRecvE", std::to_string(extResInfo->dnsRecvErr));
    SetErrorInfo("dnsSendE", std::to_string(extResInfo->dnsSockErr));
    SetErrorInfo("dnsFromNetsys", std::to_string(extResInfo->isDnsFromNetsysCache));
}

void ExtResInfoParser::AddTcpConnInfo(ExtendResponseInfo &extResInfo)
{
    SetErrorInfo("tcpConnE", std::to_string(extResInfo->tcpConnectErrno));
    SetErrorInfo("srcAddr", extResInfo->srcAddr);
    SetErrorInfo("srcPort", std::to_string(extResInfo->srcPort));
    SetErrorInfo("dstAddr", extResInfo->dstAddr);
    SetErrorInfo("dstPort", std::to_string(extResInfo->dstPort));
    SetErrorInfo("tryConnV4", std::to_string(extResInfo->tryConnectIpv4));
    SetErrorInfo("tryConnV6", std::to_string(extResInfo->tryConnectIpv6));
    SetErrorInfo("tryConnIp", CommonUtils::CombineStringsAnonymous(extResInfo->tryConnectIp, "|"));
    SetErrorInfo("tryConnPort", CommonUtils::CombineStrings(extResInfo->tryConnectPort, "|"));
}

void ExtResInfoParser::AddSpeedAndSizeInfo(ExtendResponseInfo &extResInfo)
{
    SetErrorInfo("dlSpeed", std::to_string(extResInfo->dlSpeed));
    SetErrorInfo("ulSpeed", std::to_string(extResInfo->ulSpeed));
    SetErrorInfo("dlSz", std::to_string(extResInfo->dlSize));
    SetErrorInfo("ulSz", std::to_string(extResInfo->ulSize));
}

void ExtResInfoParser::AddTimeConsumingInfo(ExtendResponseInfo &extResInfo)
{
    SetErrorInfo("dnsDur", DoubleToString(extResInfo->dnsDur, PRECISION));
    SetErrorInfo("tcpDur", DoubleToString(extResInfo->connectDur, PRECISION));
    SetErrorInfo("tlsDur", DoubleToString(extResInfo->tlsDur, PRECISION));
    SetErrorInfo("sndDur", DoubleToString(extResInfo->firstSendDur, PRECISION));
    SetErrorInfo("rcvDur", DoubleToString(extResInfo->firstRecvDur, PRECISION));
    SetErrorInfo("totDur", DoubleToString(extResInfo->totalDur, PRECISION));
    SetErrorInfo("redDur", DoubleToString(extResInfo->redirectDur, PRECISION));
}

std::string ExtResInfoParser::GetEpollTimeInfo(long timeStamp)
{
    std::string timeInfo;
    time_t tick = static_cast<time_t>(timeStamp / MSEC_BOUNDARY);
    auto localTime = std::localtime(&tick);
    if (localTime) {
        timeInfo.append(std::to_string(localTime->tm_hour))
            .append(":")
            .append(std::to_string(localTime->tm_min))
            .append(":")
            .append(std::to_string(localTime->tm_sec))
            .append(".")
            .append(std::to_string(timeStamp % MSEC_BOUNDARY));
        return timeInfo;
    }
    return timeInfo;
}

void ExtResInfoParser::AddEpollInfo(ExtendResponseInfo &extResInfo)
{
    SetErrorInfo("lastHttpIn", extResInfo->lastPollinTimeUs > 0 ?
                GetEpollTimeInfo(extResInfo->lastPollinTimeUs) : "");
    SetErrorInfo("lastHttpOut", extResInfo->lastPolloutTimeUs > 0 ?
                GetEpollTimeInfo(extResInfo->lastPolloutTimeUs) : "");
    SetErrorInfo("lastOsIn", extResInfo->lastOsPollinTimeUs > 0 ?
                GetEpollTimeInfo(extResInfo->lastOsPollinTimeUs) : "");
    SetErrorInfo("lastOsOut", extResInfo->lastOsPolloutTimeUs > 0 ?
                GetEpollTimeInfo(extResInfo->lastOsPolloutTimeUs) : "");
    SetErrorInfo("lastSslRecvSz", std::to_string(extResInfo->lastSslRecvSize));
    SetErrorInfo("lastSslSendSz", std::to_string(extResInfo->lastSslSendSize));
    SetErrorInfo("totalSslRecvSz", std::to_string(extResInfo->totalSslRecvSize));
    SetErrorInfo("totalSslSendSz", std::to_string(extResInfo->totalSslSendSize));

}

void ExtResInfoParser::TraverseErrInfo(ExtendResponseInfo &extResInfo, int errorCode)
{
    extResInfo->errorCode = errorCode;
    AddAllErrInfo(extResInfo);
}

void ExtResInfoParser::AddAllErrInfo(ExtendResponseInfo &extResInfo)
{
    AddBasicInfo(extResInfo);
    AddSslTlsInfo(extResInfo);
    AddDnsErrorInfo(extResInfo);
    AddTcpConnInfo(extResInfo);
    AddSpeedAndSizeInfo(extResInfo);
    AddTimeConsumingInfo(extResInfo);
    AddEpollInfo(extResInfo);
}

std::string ExtResInfoParser::DoubleToString(double num, int precision)
{
    std::string str = std::to_string(num);
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(precision) << num;
    return oss.str();
}

void ExtResInfoInnerParser::SetErrorInfo(const std::string &key, const std::string &value)
{
    extResInfoStr_.append(key).append(":").append(value).append(", ");
}
#endif

#ifdef HTTP_DEADFLOWRESET_FEATURE
void RequestContext::SetDeadFlowResetResult(bool result)
{
    isDeadFlowResetTargetApp_ = result;
}

bool RequestContext::IsDeadFlowResetTargetApp()
{
    return isDeadFlowResetTargetApp_;
}
#endif

void RequestContext::SetCurlHandle(CURL *handle)
{
    curlHandle_ = handle;
}

CURL *RequestContext::GetCurlHandle()
{
    return curlHandle_;
}

void RequestContext::SendNetworkProfiler()
{
#if HAS_NETMANAGER_BASE
    HttpNetworkMessage networkMessage(std::to_string(GetTaskId()), options, response, curlHandle_);
    networkProfilerUtils_->NetworkProfiling(networkMessage);
#endif
}

RequestTracer::Trace &RequestContext::GetTrace()
{
    return trace_;
}

bool RequestContext::IsRootCaVerified() const
{
    return isRootCaVerified_;
}

void RequestContext::SetRootCaVerified()
{
    isRootCaVerified_ = true;
}

bool RequestContext::IsRootCaVerifiedOk() const
{
    return isRootCaVerifiedOk_;
}

void RequestContext::SetRootCaVerifiedOk(bool ok)
{
    isRootCaVerifiedOk_ = ok;
}

void RequestContext::SetPinnedPubkey(std::string &pubkey)
{
    pinnedPubkey_ = pubkey;
}

std::string RequestContext::GetPinnedPubkey() const
{
    return pinnedPubkey_;
}

void RequestContext::IncreaseRedirectCount()
{
    redirects_ += 1;
}

bool RequestContext::IsReachRedirectLimit()
{
    return redirects_ >= options.GetMaxRedirects();
}

#ifdef HTTP_HANDOVER_FEATURE
void RequestContext::SetRequestHandoverInfo(const HttpHandoverInfo &httpHandoverInfo)
{
    if (httpHandoverInfo.handOverNum <= 0) {
        httpHandoverInfoStr_ = "no handover";
    }
    httpHandoverInfoStr_ = "HandoverNum:";
    httpHandoverInfoStr_ += std::to_string(httpHandoverInfo.handOverNum);
    httpHandoverInfoStr_ += ", handverReason:";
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
            httpHandoverInfoStr_ += "unknown type";
            break;
    }
    httpHandoverInfoStr_ += std::to_string(httpHandoverInfo.flowControlTime);
    httpHandoverInfoStr_ += ", isRead:";
    httpHandoverInfoStr_ +=
        httpHandoverInfo.readFlag == 1 ? "true" : (httpHandoverInfo.readFlag == 0 ? "false" : "error");
    httpHandoverInfoStr_ += ", isInQueue:";
    httpHandoverInfoStr_ +=
        httpHandoverInfo.inQueueFlag == 1 ? "true" : (httpHandoverInfo.inQueueFlag == 0 ? "false" : "error");
    httpHandoverInfoStr_ += ", isStream:";
    httpHandoverInfoStr_ += this->IsRequestInStream() ? "true" : "false";
}
 
std::string RequestContext::GetRequestHandoverInfo()
{
    return httpHandoverInfoStr_;
}
#endif

#ifdef HTTP_DEADFLOWRESET_FEATURE
void RequestContext::SetHttpDeadFlowInfo(int32_t port, bool reused, int32_t socket,
    int32_t retries, int32_t diff)
{
    deadFlowInfo_.sPortStr += std::to_string(port) + ";";
    deadFlowInfo_.isReused = reused;
    deadFlowInfo_.sock = socket;
    deadFlowInfo_.retryCount = retries;
    deadFlowInfo_.tdiff += std::to_string(diff) + ";";
}

const HttpDeadFlowInfo &RequestContext::GetHttpDeadFlowInfo()
{
    return deadFlowInfo_;
}
#endif

void RequestContext::ParseAddressFamily(napi_value optionsValue)
{
    std::string addressFamily = NapiUtils::GetStringPropertyUtf8(GetEnv(), optionsValue,
        HttpConstant::PARAM_KEY_ADDRESS_FAMILY);
    if (!addressFamily.empty()) {
        options.SetAddressFamily(addressFamily);
    }
}

void RequestContext::ParseSslType(napi_value optionsValue)
{
    napi_env env = GetEnv();
    SslType sslType;
    auto sType = NapiUtils::GetStringPropertyUtf8(env, optionsValue, HttpConstant::SSL_TYPE_TLCP);
    if (sType == "TLCP") {
        sslType = SslType::TLCP;
    } else {
        sslType = SslType::TLS;
    }
    options.SetSslType(sslType);
}

void RequestContext::ParseClientEncCert(napi_value optionsValue)
{
    if (!NapiUtils::HasNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_CLIENT_ENC_CERT)) {
        return;
    }
    napi_value clientCertValue =
        NapiUtils::GetNamedProperty(GetEnv(), optionsValue, HttpConstant::PARAM_KEY_CLIENT_ENC_CERT);
    napi_valuetype type = NapiUtils::GetValueType(GetEnv(), clientCertValue);
    if (type != napi_object) {
        return;
    }
    std::string cert = NapiUtils::GetStringPropertyUtf8(GetEnv(), clientCertValue, HttpConstant::HTTP_CLIENT_CERT);
    std::string certType =
        NapiUtils::GetStringPropertyUtf8(GetEnv(), clientCertValue, HttpConstant::HTTP_CLIENT_CERT_TYPE);
    std::string key = NapiUtils::GetStringPropertyUtf8(GetEnv(), clientCertValue, HttpConstant::HTTP_CLIENT_KEY);
    Secure::SecureChar keyPasswd = Secure::SecureChar(
        NapiUtils::GetStringPropertyUtf8(GetEnv(), clientCertValue, HttpConstant::HTTP_CLIENT_KEY_PASSWD));
    options.SetClientEncCert(cert, certType, key, keyPasswd);
}

void RequestContext::ParsePartialChain(napi_value optionsValue)
{
    if (!NapiUtils::HasNamedProperty(GetEnv(), optionsValue, HttpConstant::ENABLE_PARTIAL_CHAIN)) {
        return;
    }

    napi_value partialChainValue =
        NapiUtils::GetNamedProperty(GetEnv(), optionsValue, HttpConstant::ENABLE_PARTIAL_CHAIN);
    napi_valuetype type = NapiUtils::GetValueType(GetEnv(), partialChainValue);
    if (type != napi_boolean) {
        return;
    }
    bool partialChain = NapiUtils::GetBooleanFromValue(GetEnv(), partialChainValue);
    options.SetPartialChain(partialChain);
}

void RequestContext::ParsePathPreference(napi_value optionsValue)
{
    napi_env env = GetEnv();
    if (!NapiUtils::HasNamedProperty(env, optionsValue, HttpConstant::PATH_PREFERENCE)) {
        PathPreference pathPre = PathPreference::autoPath;
        options.SetPathPreference(pathPre);
        return;
    }
    PathPreference pathPre;
    auto pathType = NapiUtils::GetStringPropertyUtf8(env, optionsValue, HttpConstant::PATH_PREFERENCE);
    if (pathType == "primaryCellular") {
        pathPre = PathPreference::primaryCellular;
        NETSTACK_LOGI("ParsePathPreference: parsed pathPreference primaryCellular");
    } else if (pathType == "secondaryCellular") {
        pathPre = PathPreference::secondaryCellular;
        NETSTACK_LOGI("ParsePathPreference: parsed pathPreference secondaryCellular");
    } else {
        pathPre = PathPreference::autoPath;
    }
    options.SetPathPreference(pathPre);
}

void RequestContext::ParseReuseConnections(napi_value optionsValue)
{
    napi_env env = GetEnv();
    if (!NapiUtils::HasNamedProperty(env, optionsValue, HttpConstant::REUSE_CONNECTIONS)) {
        options.SetReuseConnectionsFlag(true);
        return;
    }

    napi_value value = NapiUtils::GetNamedProperty(GetEnv(), optionsValue, HttpConstant::REUSE_CONNECTIONS);
    if (NapiUtils::GetValueType(GetEnv(), value) == napi_boolean) {
        bool reuseConnections = NapiUtils::GetBooleanFromValue(GetEnv(), value);
        options.SetReuseConnectionsFlag(reuseConnections);
        return;
    } else {
        options.SetReuseConnectionsFlag(true);
        return;
    }
}

void RequestContext::SetConnectionExtraInfoToResult(napi_value result)
{
    auto readInt = [this](const std::string& key, int32_t defaultValue) -> int32_t {
        std::string value = response.GetExtraInfoItem(key);
        int32_t result;
        return CommonUtils::ParseDecimalInteger(value, result, false) ? result : defaultValue;
    };
    napi_value extraInfoValue = nullptr;
    napi_env env = GetEnv();
    napi_create_object(env, &extraInfoValue);
    NapiUtils::SetStringPropertyUtf8(env, extraInfoValue, HttpConstant::PARAM_KEY_NETWORK_PROTOCOL_NAME,
        response.GetExtraInfoItem(HttpConstant::PARAM_KEY_NETWORK_PROTOCOL_NAME));
    auto tlsVersion = ConvertStringToTlsVersion(response.GetExtraInfoItem(HttpConstant::PARAM_KEY_TLS_VERSION));
    if (tlsVersion != TlsVersion::DEFAULT) {
        NapiUtils::SetInt32Property(env, extraInfoValue, HttpConstant::PARAM_KEY_TLS_VERSION,
            static_cast<uint32_t>(tlsVersion));
    }
    auto cipherSuite = response.GetExtraInfoItem(HttpConstant::PARAM_KEY_CIPHER_SUITE);
    if (!cipherSuite.empty()) {
        NapiUtils::SetStringPropertyUtf8(env, extraInfoValue, HttpConstant::PARAM_KEY_CIPHER_SUITE, cipherSuite);
    }
    NapiUtils::SetStringPropertyUtf8(env, extraInfoValue, HttpConstant::PARAM_KEY_LOCAL_ADDRESS,
        response.GetExtraInfoItem(HttpConstant::PARAM_KEY_LOCAL_ADDRESS));
    NapiUtils::SetStringPropertyUtf8(env, extraInfoValue, HttpConstant::PARAM_KEY_REMOTE_ADDRESS,
        response.GetExtraInfoItem(HttpConstant::PARAM_KEY_REMOTE_ADDRESS));
    NapiUtils::SetInt32Property(env, extraInfoValue, HttpConstant::PARAM_KEY_LOCAL_PORT,
        readInt(HttpConstant::PARAM_KEY_LOCAL_PORT, -1));
    NapiUtils::SetInt32Property(env, extraInfoValue, HttpConstant::PARAM_KEY_REMOTE_PORT,
        readInt(HttpConstant::PARAM_KEY_REMOTE_PORT, -1));
    auto connectNums = response.GetExtraInfoItem(HttpConstant::PARAM_KEY_IS_REUSED_CONNECTION);
    NapiUtils::SetBooleanProperty(env, extraInfoValue, HttpConstant::PARAM_KEY_IS_REUSED_CONNECTION,
        CommonUtils::ToLower(CommonUtils::Strip(connectNums)) == "true");
    auto isProxy = response.GetExtraInfoItem(HttpConstant::PARAM_KEY_IS_PROXY_CONNECTION);
    NapiUtils::SetBooleanProperty(env, extraInfoValue, HttpConstant::PARAM_KEY_IS_PROXY_CONNECTION,
        CommonUtils::ToLower(CommonUtils::Strip(isProxy)) == "true");
    auto isCacheHit = response.GetExtraInfoItem(HttpConstant::PARAM_KEY_IS_CACHE_HIT);
    NapiUtils::SetBooleanProperty(env, extraInfoValue, HttpConstant::PARAM_KEY_IS_CACHE_HIT,
        CommonUtils::ToLower(CommonUtils::Strip(isCacheHit)) == "true");
    NapiUtils::SetInt32Property(env, extraInfoValue, HttpConstant::PARAM_KEY_REDIRECT_COUNT,
        readInt(HttpConstant::PARAM_KEY_REDIRECT_COUNT, 0));
    SetExtraInfoInt64Property(env, extraInfoValue, HttpConstant::PARAM_KEY_SENT_TOTAL_BYTES);
    SetExtraInfoInt64Property(env, extraInfoValue, HttpConstant::PARAM_KEY_RECEIVED_TOTAL_BYTES);

    NapiUtils::SetNamedProperty(env, result, HttpConstant::PARAM_KEY_CONNECTION_EXTRA_INFO, extraInfoValue);
}

void RequestContext::SetExtraInfoInt64Property(napi_env env, napi_value extraInfoValue, const std::string &key)
{
    int64_t result = GetExtraInfoInt64Value(key);
    napi_value jsValue = nullptr;
    if (napi_create_int64(env, result, &jsValue) != napi_ok) {
        return;
    }
    napi_set_named_property(env, extraInfoValue, key.c_str(), jsValue);
}

int64_t RequestContext::GetExtraInfoInt64Value(const std::string &key) const
{
    int64_t result = 0;
    std::string value = response.GetExtraInfoItem(key);
    if (!CommonUtils::ParseDecimalInteger(value, result, false)) {
        result = 0;
    }
    return result;
}

void RequestContext::ParseInactivityMs(napi_value optionsValue)
{
    napi_env env = GetEnv();
    if (!NapiUtils::HasNamedProperty(env, optionsValue, HttpConstant::INACTIVITY_MS)) {
        options.SetInactivityMs(0);
        return;
    }

    napi_value value = NapiUtils::GetNamedProperty(GetEnv(), optionsValue, HttpConstant::INACTIVITY_MS);
    if (NapiUtils::GetValueType(GetEnv(), value) == napi_number) {
        int inactivityMs = NapiUtils::GetInt32FromValue(GetEnv(), value);
        if (inactivityMs > 0) {
            options.SetInactivityMs(inactivityMs);
        }
        return;
    } else {
        options.SetInactivityMs(0);
        return;
    }
}

void RequestContext::SetSyncWait(bool isSync)
{
    isSyncWait_ = isSync;
}

bool RequestContext::IsSyncWait() const
{
    return isSyncWait_;
}

void RequestContext::NotifySyncComplete()
{
    std::lock_guard<std::mutex> lock(syncMutex_);
    syncComplete_ = true;
    syncCv_.notify_one();
}

void RequestContext::WaitForSyncComplete()
{
    std::unique_lock<std::mutex> lock(syncMutex_);
    syncCv_.wait(lock, [this] { return syncComplete_; });
}

void RequestContext::SetValidationCallbackTsfn(napi_threadsafe_function tsfn)
{
    if (validationCallbackTsfn_ != nullptr) {
        napi_release_threadsafe_function(validationCallbackTsfn_, napi_tsfn_abort);
    }
    validationCallbackTsfn_ = tsfn;
}

napi_threadsafe_function RequestContext::GetValidationCallbackTsfn() const
{
    return validationCallbackTsfn_;
}
} // namespace OHOS::NetStack::Http
