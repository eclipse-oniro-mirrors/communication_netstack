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

#include "http_cert_revocation.h"

#include <iterator>
#include <openssl/crypto.h>
#include <string>
#include <vector>

#include "cert_chain_validator.h"
#include "netstack_log.h"
#include "x509_certificate.h"

namespace OHOS::NetStack::HttpCertRevocation {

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
    std::vector<HcfX509Certificate *> &untrustedCerts, std::vector<HcfX509Certificate *> &trustedCerts)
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

RevocationStatus CheckCertRevocation(STACK_OF(X509) *chain, X509 *cert)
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

int ApplyRevocationResult(int preverifyOk, X509_STORE_CTX *ctx, RevocationCheck check)
{
    if (ctx == nullptr || check == nullptr || preverifyOk != 1) {
        return 0;
    }
    RevocationStatus status = check(X509_STORE_CTX_get0_chain(ctx), X509_STORE_CTX_get0_cert(ctx));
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

} // namespace OHOS::NetStack::HttpCertRevocation
