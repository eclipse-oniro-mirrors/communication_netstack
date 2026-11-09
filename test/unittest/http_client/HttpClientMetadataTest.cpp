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

#include <chrono>
#include <map>
#include <netinet/in.h>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>
#include "gtest/gtest.h"

#define private public
#include "http_client_task.h"
#undef private

using namespace OHOS::NetStack::HttpClient;
using namespace testing::ext;

class HttpClientMetadataTest : public testing::Test {};

namespace {
static constexpr long METADATA_TIMEOUT_MS = 3000;
static constexpr size_t METADATA_READ_BUFFER_SIZE = 1024;
static constexpr size_t METADATA_MAX_REQUEST_HEADER_SIZE = 8192;

class MetadataHttpServer final {
public:
    ~MetadataHttpServer()
    {
        if (socket_ >= 0) {
            shutdown(socket_, SHUT_RDWR);
        }
        if (thread_.joinable()) {
            thread_.join();
        }
        if (socket_ >= 0) {
            close(socket_);
        }
    }

    bool Start(const std::string &response)
    {
        socket_ = socket(AF_INET, SOCK_STREAM, 0);
        if (socket_ < 0) {
            return false;
        }
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::bind(socket_, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0 ||
            listen(socket_, 1) != 0) {
            return false;
        }
        socklen_t length = sizeof(address);
        if (getsockname(socket_, reinterpret_cast<sockaddr *>(&address), &length) != 0) {
            return false;
        }
        url_ = "http://127.0.0.1:" + std::to_string(ntohs(address.sin_port)) + "/metadata";
        thread_ = std::thread([this, response]() { Serve(response); });
        return true;
    }

    const std::string &GetUrl() const
    {
        return url_;
    }

private:
    void Serve(const std::string &response)
    {
        pollfd descriptor{socket_, POLLIN, 0};
        if (poll(&descriptor, 1, METADATA_TIMEOUT_MS) <= 0) {
            return;
        }
        int client = accept(socket_, nullptr, nullptr);
        if (client < 0) {
            return;
        }
        timeval timeout{std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::milliseconds(METADATA_TIMEOUT_MS)).count(), 0};
        setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
        std::string request;
        char buffer[METADATA_READ_BUFFER_SIZE];
        while (request.find("\r\n\r\n") == std::string::npos && request.size() < METADATA_MAX_REQUEST_HEADER_SIZE) {
            ssize_t received = recv(client, buffer, sizeof(buffer), 0);
            if (received <= 0) {
                close(client);
                return;
            }
            request.append(buffer, static_cast<size_t>(received));
        }
        size_t offset = 0;
        while (offset < response.size()) {
            ssize_t sent = send(client, response.data() + offset, response.size() - offset, MSG_NOSIGNAL);
            if (sent <= 0) {
                break;
            }
            offset += static_cast<size_t>(sent);
        }
        close(client);
    }

    int socket_ = -1;
    std::string url_;
    std::thread thread_;
};

static void ConfigureMetadataTransfer(HttpClientTask &task, const std::string &url)
{
    curl_easy_reset(task.curlHandle_);
    EXPECT_EQ(curl_easy_setopt(task.curlHandle_, CURLOPT_URL, url.c_str()), CURLE_OK);
    EXPECT_EQ(curl_easy_setopt(task.curlHandle_, CURLOPT_PROXY, ""), CURLE_OK);
    EXPECT_EQ(curl_easy_setopt(task.curlHandle_, CURLOPT_TIMEOUT_MS, METADATA_TIMEOUT_MS), CURLE_OK);
    EXPECT_EQ(curl_easy_setopt(task.curlHandle_, CURLOPT_NOSIGNAL, 1L), CURLE_OK);
    EXPECT_EQ(curl_easy_setopt(task.curlHandle_, CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_1_1), CURLE_OK);
    EXPECT_EQ(curl_easy_setopt(task.curlHandle_, CURLOPT_HEADERFUNCTION,
        HttpClientTask::HeaderReceiveCallback), CURLE_OK);
    EXPECT_EQ(curl_easy_setopt(task.curlHandle_, CURLOPT_HEADERDATA, &task), CURLE_OK);
    auto writeBody = +[](char *data, size_t size, size_t count, void *userData) -> size_t {
        static_cast<HttpClientResponse *>(userData)->AppendResult(data, size * count);
        return size * count;
    };
    EXPECT_EQ(curl_easy_setopt(task.curlHandle_, CURLOPT_WRITEFUNCTION, writeBody), CURLE_OK);
    EXPECT_EQ(curl_easy_setopt(task.curlHandle_, CURLOPT_WRITEDATA, &task.response_), CURLE_OK);
}

HWTEST_F(HttpClientMetadataTest, MetadataSubscriptionAndGuards001, TestSize.Level1)
{
    HttpClientRequest request;
    request.SetURL("http://127.0.0.1/metadata-guards");
    HttpClientTask task(request);
    ASSERT_NE(task.curlHandle_, nullptr);
    const std::string complete = "HTTP/1.1 200 OK\r\n\r\n";
    const std::string partial = "HTTP/1.1 200 OK\r\n";
    auto receive = [&task](const std::string &header) {
        task.response_.Reset();
        return HttpClientTask::HeaderReceiveCallback(header.data(), 1, header.size(), &task);
    };
    EXPECT_FALSE(task.OffMetadataReceive());
    EXPECT_EQ(receive(complete), complete.size());
    size_t calls = 0;
    auto listener = [&calls](const HttpClientRequest &, uint32_t, std::map<std::string, std::string>) { ++calls; };
    task.OnMetadataReceive(listener);
    EXPECT_EQ(receive(partial), partial.size());
    EXPECT_EQ(receive(complete), complete.size());
    CURL *savedHandle = task.curlHandle_;
    task.curlHandle_ = nullptr;
    EXPECT_EQ(receive(complete), complete.size());
    task.curlHandle_ = savedHandle;
    task.OnHeaderReceive([&task](const HttpClientRequest &, const std::string &) { task.Cancel(); });
    EXPECT_EQ(receive(complete), complete.size());
    EXPECT_EQ(receive(complete), 0U);
    EXPECT_TRUE(task.OffHeaderReceive());
    task.canceled_ = false;
    EXPECT_TRUE(task.OffMetadataReceive());
    EXPECT_FALSE(task.OffMetadataReceive());
    task.OnMetadataReceive(listener);
    EXPECT_TRUE(task.OffMetadataReceive());
    EXPECT_EQ(receive(complete), complete.size());
    EXPECT_EQ(calls, 0U);
}

HWTEST_F(HttpClientMetadataTest, MetadataResponseCodes001, TestSize.Level1)
{
    const std::vector<std::pair<std::string, std::vector<uint32_t>>> responses = {
        {"HTTP/1.1 100 Continue\r\nX-Interim: yes\r\n\r\n"
         "HTTP/1.1 200 OK\r\nX-Final: yes\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody", {100, 200}},
        {"HTTP/1.1 103 Early Hints\r\nX-Interim: yes\r\n\r\n"
         "HTTP/1.1 200 OK\r\nX-Final: yes\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody", {103, 200}},
        {"HTTP/1.1 999 Custom\r\nX-Final: yes\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", {999}},
    };
    for (const auto &response : responses) {
        SCOPED_TRACE(response.second.front());
        MetadataHttpServer server;
        ASSERT_TRUE(server.Start(response.first));
        HttpClientRequest request;
        request.SetURL(server.GetUrl());
        HttpClientTask task(request);
        ASSERT_NE(task.curlHandle_, nullptr);
        ConfigureMetadataTransfer(task, server.GetUrl());
        std::vector<std::string> events;
        std::vector<uint32_t> codes;
        task.OnHeadersReceive([&events](const HttpClientRequest &, std::map<std::string, std::string>) {
            events.emplace_back("headers");
        });
        task.OnMetadataReceive([&events, &codes, &task](const HttpClientRequest &, uint32_t code,
            std::map<std::string, std::string> headers) {
            events.emplace_back("metadata");
            codes.push_back(code);
            EXPECT_EQ(headers[code < 200 ? "x-interim" : "x-final"], "yes");
            EXPECT_EQ(headers.count(code < 200 ? "x-final" : "x-interim"), 0U);
            EXPECT_TRUE(task.response_.GetResult().empty());
        });
        ASSERT_EQ(curl_easy_perform(task.curlHandle_), CURLE_OK);
        EXPECT_EQ(codes, response.second);
        const std::vector<std::string> expected = response.second.size() == 2 ?
            std::vector<std::string>{"headers", "metadata", "headers", "metadata"} :
            std::vector<std::string>{"headers", "metadata"};
        EXPECT_EQ(events, expected);
        EXPECT_EQ(task.response_.GetResult(), response.second.back() == 200 ? "body" : "");
    }
}

HWTEST_F(HttpClientMetadataTest, MetadataHeaderSizeOverflow001, TestSize.Level1)
{
    HttpClientRequest request;
    HttpClientTask task(request);
    const char data[] = "header";
    EXPECT_EQ(HttpClientTask::HeaderReceiveCallback(data, 2, SIZE_MAX / 2 + 2, &task), 0U);
    EXPECT_TRUE(task.response_.GetRawHeader().empty());
}

HWTEST_F(HttpClientMetadataTest, MetadataCachedHeaderIsolation001, TestSize.Level1)
{
    HttpClientRequest request;
    HttpClientTask task(request);
    task.response_.SetResponseCode(OK);
    size_t calls = 0;
    std::map<std::string, std::string> metadata;
    task.OnMetadataReceive([&calls, &metadata](const HttpClientRequest &, uint32_t code,
        std::map<std::string, std::string> headers) {
        EXPECT_EQ(code, 200U);
        ++calls;
        metadata = std::move(headers);
    });
    const std::string finalBlock = "HTTP/1.1 200 OK\r\nX-Final: yes\r\n"
        "Set-Cookie: first=1\r\nSet-Cookie: second=2\r\n\r\n";
    const std::string previousBlocks = "HTTP/1.1 103 Early Hints\r\nX-Interim: yes\r\n\r\n"
        "HTTP/1.1 302 Found\r\nX-Old: yes\r\nSet-Cookie: old=1\r\n\r\n";
    for (const auto &rawHeader : {finalBlock, previousBlocks + finalBlock,
        previousBlocks + finalBlock + "X-Trailer: ignored\r\n\r\n"}) {
        task.response_.SetRawHeader(rawHeader);
        task.NotifyCachedResponseMetadata();
        EXPECT_EQ(metadata["x-final"], "yes");
        EXPECT_EQ(metadata["set-cookie"], "first=1\r\nsecond=2");
        EXPECT_EQ(metadata.count("x-interim") + metadata.count("x-old") + metadata.count("x-trailer"), 0U);
    }
    EXPECT_EQ(calls, 3U);
    task.response_.SetRawHeader("X-Trailer: only\r\n\r\n");
    task.NotifyCachedResponseMetadata();
    task.response_.SetRawHeader(finalBlock + "HTTP/1.1 201 Created\r\n");
    task.NotifyCachedResponseMetadata();
    EXPECT_EQ(calls, 3U);
    EXPECT_TRUE(task.OffMetadataReceive());
    task.response_.SetRawHeader(finalBlock);
    task.NotifyCachedResponseMetadata();
    EXPECT_EQ(calls, 3U);
}

HWTEST_F(HttpClientMetadataTest, MetadataCurrentHeaderBlock001, TestSize.Level1)
{
    MetadataHttpServer server;
    ASSERT_TRUE(server.Start("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
    HttpClientRequest request;
    request.SetURL(server.GetUrl());
    HttpClientTask task(request);
    ASSERT_NE(task.curlHandle_, nullptr);
    ConfigureMetadataTransfer(task, server.GetUrl());
    ASSERT_EQ(curl_easy_perform(task.curlHandle_), CURLE_OK);
    size_t calls = 0;
    std::map<std::string, std::string> metadata;
    task.OnMetadataReceive([&calls, &metadata](const HttpClientRequest &, uint32_t code,
        std::map<std::string, std::string> headers) {
        EXPECT_EQ(code, 200U);
        ++calls;
        metadata = std::move(headers);
    });
    const std::vector<std::string> invalidBlocks = {
        "\r\n\r\n", "X\r\n\r\n", "X-Trailer: value\r\n\r\n",
        "HTTP// 200 Invalid\r\n\r\n", "HTTP/: 200 Invalid\r\n\r\n",
    };
    for (const auto &block : invalidBlocks) {
        SCOPED_TRACE(block);
        task.response_.Reset();
        EXPECT_EQ(HttpClientTask::HeaderReceiveCallback(block.data(), 1, block.size(), &task), block.size());
        EXPECT_EQ(calls, 0U);
    }
    const std::string blocks = "HTTP/1.1 302 Found\r\nX-Old: stale\r\nSet-Cookie: old=1\r\n\r\n"
        "HTTP/1.1 200 OK\r\nX-New: fresh\r\nSet-Cookie: first=1\r\nSet-Cookie: second=2\r\n\r\n";
    task.response_.Reset();
    EXPECT_EQ(HttpClientTask::HeaderReceiveCallback(blocks.data(), 1, blocks.size(), &task), blocks.size());
    EXPECT_EQ(calls, 1U);
    EXPECT_EQ(metadata["x-new"], "fresh");
    EXPECT_EQ(metadata.count("x-old"), 0U);
    EXPECT_EQ(metadata["set-cookie"], "first=1\r\nsecond=2");
    EXPECT_TRUE(task.OffMetadataReceive());
    EXPECT_EQ(HttpClientTask::HeaderReceiveCallback(blocks.data(), 1, blocks.size(), &task), blocks.size());
    EXPECT_EQ(calls, 1U);
}

}
