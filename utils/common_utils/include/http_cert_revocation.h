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

#ifndef NETSTACK_HTTP_CERT_REVOCATION_H
#define NETSTACK_HTTP_CERT_REVOCATION_H

#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

namespace OHOS::NetStack::HttpCertRevocation {

enum RevocationStatus {
    REVOCATION_OK = 0,
    REVOCATION_REVOKED = 1,
    REVOCATION_FAILED = 2,
};

// The caller must first verify the chain, including its TLS purpose and peer identity.
RevocationStatus CheckCertRevocation(STACK_OF(X509) *chain, X509 *cert);
using RevocationCheck = RevocationStatus (*)(STACK_OF(X509) *chain, X509 *cert);
int ApplyRevocationResult(int preverifyOk, X509_STORE_CTX *ctx, RevocationCheck check = CheckCertRevocation);

} // namespace OHOS::NetStack::HttpCertRevocation
#endif // NETSTACK_HTTP_CERT_REVOCATION_H
