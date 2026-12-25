/*
 * Copyright (c) 2022 Huawei Device Co., Ltd.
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

#include "tls_context.h"

#include <cinttypes>
#include <string>
#include <openssl/ssl.h>
#include <openssl/x509_vfy.h>
#include <dirent.h>

#include "netstack_log.h"
#include "netstack_common_utils.h"
#include "tls_utils.h"
#include "socket_error.h"
#include "cert_chain_verify_helper.h"
#ifdef HAS_NETMANAGER_BASE
#include "network_security_config.h"
#endif

namespace OHOS {
namespace NetStack {
namespace TlsSocket {
TLSContext::~TLSContext()
{
    CloseCtx();
}

std::unique_ptr<TLSContext> TLSContext::CreateConfiguration(const TLSConfiguration &configuration)
{
    auto tlsContext = std::make_unique<TLSContext>();
    if (!InitTlsContext(tlsContext.get(), configuration)) {
        NETSTACK_LOGE("Failed to init tls context");
        return nullptr;
    }
    return tlsContext;
}

void InitEnv()
{
    SSL_library_init();
    OpenSSL_add_all_algorithms();
    SSL_load_error_strings();
}

bool TLSContext::SetCipherList(TLSContext *tlsContext, const TLSConfiguration &configuration)
{
    if (!tlsContext) {
        NETSTACK_LOGE("tlsContext is null");
        return false;
    }
    NETSTACK_LOGD("GetCipherSuite = %{public}s", configuration.GetCipherSuite().c_str());
    int rc1 = SSL_CTX_set_cipher_list(tlsContext->ctx_, configuration.GetCipherSuite().c_str());
    int rc2 = SSL_CTX_set_ciphersuites(tlsContext->ctx_, configuration.GetCipherSuite().c_str());
    if (rc1 <= 0 && rc2 <= 0) {
        NETSTACK_LOGE("Error setting the cipher list");
        return false;
    }
    return true;
}

void TLSContext::GetCiphers(TLSContext *tlsContext)
{
    if (!tlsContext) {
        NETSTACK_LOGE("tlsContext is null");
        return;
    }
    std::vector<CipherSuite> cipherSuiteVec;
    STACK_OF(SSL_CIPHER) *sk = SSL_CTX_get_ciphers(tlsContext->ctx_);
    if (!sk) {
        NETSTACK_LOGE("sk is null");
        return;
    }
    CipherSuite cipherSuite;
    for (int i = 0; i < sk_SSL_CIPHER_num(sk); i++) {
        const SSL_CIPHER *cipher = sk_SSL_CIPHER_value(sk, i);
        cipherSuite.cipherId_ = SSL_CIPHER_get_id(cipher);
        cipherSuite.cipherName_ = SSL_CIPHER_get_name(cipher);
        cipherSuiteVec.push_back(cipherSuite);
    }
}

bool TLSContext::SetSignatureAlgorithms(TLSContext *tlsContext, const TLSConfiguration &configuration)
{
    if (!tlsContext) {
        NETSTACK_LOGE("tlsContext is null");
        return false;
    }
    if (configuration.GetSignatureAlgorithms().empty()) {
        NETSTACK_LOGE("configuration get signature algorithms is empty");
        return false;
    }

    if (!SSL_CTX_set1_sigalgs_list(tlsContext->ctx_, configuration.GetSignatureAlgorithms().c_str())) {
        NETSTACK_LOGE("Error setting the Signature Algorithms");
        return false;
    }
    return true;
}

void TLSContext::UseRemoteCipher(TLSContext *tlsContext)
{
    if (!tlsContext) {
        NETSTACK_LOGE("TLSContext::UseRemoteCipher: tlsContext is null");
        return;
    }
    if (tlsContext->tlsConfiguration_.GetUseRemoteCipherPrefer()) {
        SSL_CTX_set_options(tlsContext->ctx_, SSL_OP_CIPHER_SERVER_PREFERENCE);
    }
    NETSTACK_LOGI("SSL_CTX_get_options = %{public}" PRIx64,
                  static_cast<uint64_t>(SSL_CTX_get_options(tlsContext->ctx_)));
}

void TLSContext::SetMinAndMaxProtocol(TLSContext *tlsContext)
{
    if (!tlsContext) {
        NETSTACK_LOGE("TLSContext::SetMinAndMaxProtocol: tlsContext is null");
        return;
    }
    const long anyVersion = TLS_ANY_VERSION;
    long minVersion = anyVersion;
    long maxVersion = anyVersion;

    switch (tlsContext->tlsConfiguration_.GetMinProtocol()) {
        case TLS_V1_2:
            minVersion = TLS1_2_VERSION;
            break;
        case TLS_V1_3:
            minVersion = TLS1_3_VERSION;
            break;
        case UNKNOW_PROTOCOL:
            break;
        default:
            break;
    }

    switch (tlsContext->tlsConfiguration_.GetMaxProtocol()) {
        case TLS_V1_2:
            maxVersion = TLS1_2_VERSION;
            break;
        case TLS_V1_3:
            maxVersion = TLS1_3_VERSION;
            break;
        case UNKNOW_PROTOCOL:
            break;
        default:
            break;
    }

    if (minVersion != anyVersion && !SSL_CTX_set_min_proto_version(tlsContext->ctx_, minVersion)) {
        NETSTACK_LOGE("Error while setting the minimal protocol version");
        return;
    }

    if (maxVersion != anyVersion && !SSL_CTX_set_max_proto_version(tlsContext->ctx_, maxVersion)) {
        NETSTACK_LOGE("Error while setting the maximum protocol version");
        return;
    }

    NETSTACK_LOGD("minProtocol = %{public}lx, maxProtocol = %{public}lx",
                  SSL_CTX_get_min_proto_version(tlsContext->ctx_), SSL_CTX_get_max_proto_version(tlsContext->ctx_));
}

bool TLSContext::SetDefaultCa(TLSContext *tlsContext, const TLSConfiguration &configuration)
{
#ifdef HAS_NETMANAGER_BASE
    auto hostname = CommonUtils::GetHostnameFromURL(configuration.GetNetAddress().GetAddress());
    // customize trusted CAs.
    std::vector<std::string> cert_paths;

    if (NetManagerStandard::NetworkSecurityConfig::GetInstance().
        GetTrustAnchorsForHostName(hostname, cert_paths) != 0) {
        NETSTACK_LOGE("get customize trusted CAs failed");
        return false;
    }
    for (const auto &path : cert_paths) {
        if (!X509_STORE_load_path(SSL_CTX_get_cert_store(tlsContext->ctx_), path.c_str())) {
            NETSTACK_LOGE("load customize certificates failed");
            return false;
        }
    }
    if (NetManagerStandard::NetworkSecurityConfig::GetInstance().TrustUser0Ca() &&
        access(ROOT_CERT_PATH.c_str(), F_OK | R_OK) == 0) {
        NETSTACK_LOGD("root CA certificates folder exist and can read");
        if (!X509_STORE_load_path(SSL_CTX_get_cert_store(tlsContext->ctx_), ROOT_CERT_PATH.c_str())) {
            NETSTACK_LOGE("load root certificates failed");
            return false;
        }
    } else {
        NETSTACK_LOGD("root CA certificates folder not exist or can not read");
    }
    std::string userCertPath = BASE_PATH + std::to_string(getuid() / UID_TRANSFORM_DIVISOR);
    if (NetManagerStandard::NetworkSecurityConfig::GetInstance().TrustUserCa() &&
        access(userCertPath.c_str(), F_OK | R_OK) == 0) {
        NETSTACK_LOGD("user CA certificates folder exist and can read");
        if (!X509_STORE_load_path(SSL_CTX_get_cert_store(tlsContext->ctx_), userCertPath.c_str())) {
            NETSTACK_LOGE("load user certificates failed");
            return false;
        }
    } else {
        NETSTACK_LOGD("user CA certificates folder not exist or can not read");
    }
#endif // HAS_NETMANAGER_BASE
    if (!X509_STORE_load_path(SSL_CTX_get_cert_store(tlsContext->ctx_), SYSTEM_REPLACE_CA_PATH.c_str())) {
        NETSTACK_LOGE("load system replace certificates failed");
        return false;
    }
    return true;
}

bool TLSContext::SetCaAndVerify(TLSContext *tlsContext, const TLSConfiguration &configuration)
{
    if (!tlsContext) {
        NETSTACK_LOGE("tlsContext is null");
        return false;
    }

    if (configuration.GetCaCertificate().empty()) {
        if (!SetDefaultCa(tlsContext, configuration)) {
            NETSTACK_LOGE("Failed to set default CA certificates");
            return false;
        }
    } else {
        if (!SetDefaultCa(tlsContext, configuration)) {
            NETSTACK_LOGE("Failed to set default CA certificates");
            return false;
        }
        for (const auto &cert : configuration.GetCaCertificate()) {
            TLSCertificate ca(cert, CA_CERT);
            if (X509_STORE_add_cert(SSL_CTX_get_cert_store(tlsContext->ctx_), static_cast<X509 *>(ca.handle())) != 1) {
                NETSTACK_LOGE("Failed to add x509 cert");
                return false;
            }
        }
    }

    // Retry alternate certificate paths only when verification is enabled.
    if (!tlsContext->tlsConfiguration_.GetSkipFlag()) {
        SSL_CTX_set_cert_verify_callback(
            tlsContext->ctx_,
            OHOS::NetStack::CertChain::CustomCertVerifyCallback,
            nullptr);
        NETSTACK_LOGD("SetCaAndVerify: cert chain multi-round verifier installed");
    }

    return true;
}

bool TLSContext::SetLocalCertificate(TLSContext *tlsContext, const TLSConfiguration &configuration)
{
    if (!tlsContext) {
        NETSTACK_LOGE("tlsContext is null");
        return false;
    }

    const auto &certificate = configuration.GetLocalCertificate();
    if (certificate.empty()) {
        NETSTACK_LOGE("Certificate list is empty");
        return false;
    }

    if (!SSL_CTX_use_certificate(tlsContext->ctx_, static_cast<X509*>(certificate.front().handle()))) {
        NETSTACK_LOGE("Failed to set main certificate");
        return false;
    }

    for (uint32_t i = 1; i < certificate.size(); ++i) {
        X509 *dupCert = X509_dup(static_cast<X509 *>(certificate[i].handle()));
        if (dupCert == nullptr) {
            NETSTACK_LOGE("Failed to duplicate chain certificate");
            return false;
        }
        if (!SSL_CTX_add_extra_chain_cert(tlsContext->ctx_, dupCert)) {
            NETSTACK_LOGE("Failed to add chain certificate");
            X509_free(dupCert);
            return false;
        }
    }

    return true;
}

bool TLSContext::SetAliasKeyAndCheck(TLSContext *tlsContext, const TLSConfiguration &configuration)
{
    auto key = tlsContext->aliasRuntime_->GetKey();
    bool ok = key && SSL_CTX_use_PrivateKey(tlsContext->ctx_, key) == 1 &&
        SSL_CTX_check_private_key(tlsContext->ctx_) == 1;
    if (!ok) {
        configuration.GetAttemptState()->SetFirstError(TLS_ERR_SSL_NULL);
    }
    return ok;
}

bool TLSContext::SetKeyAndCheck(TLSContext *tlsContext, const TLSConfiguration &configuration)
{
    if (!tlsContext) {
        NETSTACK_LOGE("The parameter tlsContext is null");
        return false;
    }
    if (tlsContext->aliasRuntime_) {
        return SetAliasKeyAndCheck(tlsContext, configuration);
    }
    if (configuration.GetPrivateKey().Algorithm() == OPAQUE) {
        tlsContext->pkey_ = reinterpret_cast<EVP_PKEY *>(configuration.GetPrivateKey().handle());
    } else {
        if (configuration.GetPrivateKey().handle() == nullptr) {
            NETSTACK_LOGE("private key handle is null, cannot set private key");
            return false;
        }
        tlsContext->pkey_ = EVP_PKEY_new();
        if (tlsContext->pkey_ == nullptr) {
            NETSTACK_LOGE("pkey_ is nullptr, cannot create private key");
            return false;
        }
        if (configuration.GetPrivateKey().Algorithm() == ALGORITHM_RSA) {
            EVP_PKEY_set1_RSA(tlsContext->pkey_, reinterpret_cast<RSA *>(configuration.GetPrivateKey().handle()));
        } else if (configuration.GetPrivateKey().Algorithm() == ALGORITHM_DSA) {
            EVP_PKEY_set1_DSA(tlsContext->pkey_, reinterpret_cast<DSA *>(configuration.GetPrivateKey().handle()));
        } else if (configuration.GetPrivateKey().Algorithm() == ALGORITHM_DH) {
            EVP_PKEY_set1_DH(tlsContext->pkey_, reinterpret_cast<DH *>(configuration.GetPrivateKey().handle()));
        } else if (configuration.GetPrivateKey().Algorithm() == ALGORITHM_EC) {
            EVP_PKEY_set1_EC_KEY(tlsContext->pkey_,
                                   reinterpret_cast<EC_KEY *>(configuration.GetPrivateKey().handle()));
        } else {
            NETSTACK_LOGE("Unsupported private key algorithm");
            return false;
        }
    }

    auto pkey_ = tlsContext->pkey_;
    if (pkey_ == nullptr) {
        NETSTACK_LOGE("pkey_ is nullptr, cannot use private key");
        return false;
    }
    if (!SSL_CTX_use_PrivateKey(tlsContext->ctx_, pkey_)) {
        NETSTACK_LOGE("SSL_CTX_use_PrivateKey is error");
        return false;
    }

    // Check if the certificate matches the private key.
    if (!SSL_CTX_check_private_key(tlsContext->ctx_)) {
        NETSTACK_LOGE("Check if the certificate matches the private key is error");
        return false;
    }
    return true;
}

void TLSContext::SetVerify(TLSContext *tlsContext)
{
    if (!tlsContext) {
        NETSTACK_LOGE("tlsContext is null");
        return;
    }

    if (tlsContext->tlsConfiguration_.GetAliasCredential()) {
        tlsContext->verifyMode_ = TWO_WAY_MODE;
        SSL_CTX_set_verify(tlsContext->ctx_, SSL_VERIFY_PEER, nullptr);
    } else if (!tlsContext->tlsConfiguration_.GetCertificate().data.Length() ||
        !tlsContext->tlsConfiguration_.GetPrivateKey().GetKeyData().Length()) {
        tlsContext->verifyMode_ = ONE_WAY_MODE;
        SSL_CTX_set_verify(tlsContext->ctx_, SSL_VERIFY_PEER, nullptr);
    } else {
        tlsContext->verifyMode_ = TWO_WAY_MODE;
        SSL_CTX_set_verify(tlsContext->ctx_, SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
    }

    if (tlsContext->tlsConfiguration_.GetSkipFlag()) {
        NETSTACK_LOGI("Choose to skip remote validation.");
        SSL_CTX_set_verify(tlsContext->ctx_, SSL_VERIFY_NONE, nullptr);
    }

    NETSTACK_LOGD("Authentication mode is %{public}s",
                  tlsContext->verifyMode_ ? "two-way authentication" : "one-way authentication");
}

bool TLSContext::CreateSslContext(TLSContext *tlsContext, const TLSConfiguration &configuration)
{
    if (configuration.GetAliasCredential()) {
        tlsContext->aliasRuntime_ = std::make_unique<AliasProviderRuntime>();
        if (!tlsContext->aliasRuntime_->Initialize(
            configuration.GetAliasCredential(), configuration.GetAttemptState())) {
            return false;
        }
        tlsContext->ctx_ = tlsContext->aliasRuntime_->CreateClientContext();
    } else {
        tlsContext->ctx_ = SSL_CTX_new(TLS_client_method());
    }
    if (tlsContext->ctx_ == nullptr) {
        if (configuration.GetAliasCredential()) {
            configuration.GetAttemptState()->SetFirstError(TLS_ALIAS_SERVICE_ERROR);
        }
        NETSTACK_LOGE("ctx is nullptr");
        return false;
    }
    return true;
}

bool TLSContext::InitTlsContext(TLSContext *tlsContext, const TLSConfiguration &configuration)
{
    if (!tlsContext) {
        NETSTACK_LOGE("tlsContext is null");
        return false;
    }
    InitEnv();
    tlsContext->tlsConfiguration_ = configuration;
    if (!CreateSslContext(tlsContext, configuration)) {
        return false;
    }
    if (!configuration.GetCipherSuite().empty()) {
        if (!SetCipherList(tlsContext, configuration)) {
            NETSTACK_LOGE("Failed to set cipher suite");
            return false;
        }
    }
    if (!configuration.GetSignatureAlgorithms().empty()) {
        if (!SetSignatureAlgorithms(tlsContext, configuration)) {
            NETSTACK_LOGE("Failed to set signature algorithms");
            return false;
        }
    }
    GetCiphers(tlsContext);
    UseRemoteCipher(tlsContext);
    SetMinAndMaxProtocol(tlsContext);
    SetVerify(tlsContext);
    if (!SetCaAndVerify(tlsContext, configuration)) {
        return false;
    }
    if (!tlsContext->verifyMode_) {
        NETSTACK_LOGD("one way authentication");
        return true;
    }
    if (!SetLocalCertificate(tlsContext, configuration)) {
        if (configuration.GetAliasCredential()) {
            configuration.GetAttemptState()->SetFirstError(TLS_ALIAS_SERVICE_ERROR);
        }
        return false;
    }
    if (!SetKeyAndCheck(tlsContext, configuration)) {
        return false;
    }
    return true;
}
SSL *TLSContext::CreateSsl()
{
    if (ctxSsl_ == nullptr) {
        ctxSsl_ = SSL_new(ctx_);
    }
    return ctxSsl_;
}

void TLSContext::CloseCtx()
{
    if (ctxSsl_ != nullptr) {
        int result = SSL_shutdown(ctxSsl_);
        if (result < 0) {
            int resErr = TlsSocketError::TLS_ERR_SSL_BASE + SSL_get_error(ctxSsl_, result);
            NETSTACK_LOGE("Error in shutdown, errno is %{public}d, error info is %{public}s", resErr,
                          MakeSSLErrorString(resErr).c_str());
        }
        int sslFd = SSL_get_fd(ctxSsl_);
        if (sslFd >= 0) {
            NETSTACK_FDSAN_CLOSE_BY_OWNER_TAG(sslFd);
        }
        SSL_free(ctxSsl_);
        ctxSsl_ = nullptr;
    }
    if (ctx_ != nullptr) {
        SSL_CTX_free(ctx_);
        ctx_ = nullptr;
    }
    if (pkey_ != nullptr && tlsConfiguration_.GetPrivateKey().Algorithm() != OPAQUE) {
        EVP_PKEY_free(pkey_);
        pkey_ = nullptr;
    }
    aliasRuntime_.reset();
}
} // namespace TlsSocket
} // namespace NetStack
} // namespace OHOS
