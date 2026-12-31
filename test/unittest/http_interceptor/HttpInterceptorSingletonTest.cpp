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

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <thread>
#include <utility>
#include <vector>

#include "gtest/gtest.h"
#include "http_interceptor_snapshot.h"

namespace OHOS::NetStack::HttpInterceptor {
namespace {
constexpr size_t CREATOR_COUNT = 4;

std::atomic<int32_t> g_creatorCalls[CREATOR_COUNT];
std::atomic<int32_t> g_extraCreatorCalls { 0 };
int32_t g_creatorResults[CREATOR_COUNT] = {};
int32_t g_extraCreatorResult = 0;

template <size_t I>
void *CreateManagerInstance()
{
    g_creatorCalls[I].fetch_add(1, std::memory_order_relaxed);
    return &g_creatorResults[I];
}

void *CreateExtraManagerInstance()
{
    g_extraCreatorCalls.fetch_add(1, std::memory_order_relaxed);
    return &g_extraCreatorResult;
}

template <size_t... I>
std::array<HttpInterceptorMgrCreator, sizeof...(I)> MakeCreators(std::index_sequence<I...>)
{
    return { &CreateManagerInstance<I>... };
}
} // namespace

class HttpInterceptorSingletonTest : public testing::Test {
public:
    void SetUp() override
    {
        for (auto &calls : g_creatorCalls) {
            calls.store(0);
        }
        g_extraCreatorCalls.store(0);
    }
};

namespace {
using namespace testing::ext;

HWTEST_F(HttpInterceptorSingletonTest, SharedManagerCreatedOnceAndUsedByAllCallers, TestSize.Level1)
{
    EXPECT_EQ(GetSharedHttpInterceptorMgrInstance(nullptr), nullptr);

    auto creators = MakeCreators(std::make_index_sequence<CREATOR_COUNT>{});
    std::atomic<size_t> ready { 0 };
    std::atomic<bool> start { false };
    std::vector<void *> results(CREATOR_COUNT, nullptr);
    std::vector<std::thread> threads;
    threads.reserve(CREATOR_COUNT);
    for (size_t i = 0; i < CREATOR_COUNT; ++i) {
        threads.emplace_back([&, i]() {
            ready.fetch_add(1, std::memory_order_acq_rel);
            while (!start.load(std::memory_order_acquire)) {
            }
            results[i] = GetSharedHttpInterceptorMgrInstance(creators[i]);
        });
    }
    while (ready.load(std::memory_order_acquire) != CREATOR_COUNT) {
    }
    start.store(true, std::memory_order_release);
    for (auto &thread : threads) {
        thread.join();
    }

    size_t calledCreators = 0;
    size_t calledIndex = 0;
    for (size_t i = 0; i < CREATOR_COUNT; ++i) {
        int32_t count = g_creatorCalls[i].load(std::memory_order_relaxed);
        calledCreators += static_cast<size_t>(count);
        if (count > 0) {
            calledIndex = i;
        }
    }
    EXPECT_EQ(calledCreators, 1U);
    ASSERT_NE(results[0], nullptr);
    for (size_t i = 1; i < CREATOR_COUNT; ++i) {
        EXPECT_EQ(results[i], results[0]);
    }
    EXPECT_EQ(results[0], &g_creatorResults[calledIndex]);

    EXPECT_EQ(GetSharedHttpInterceptorMgrInstance(CreateExtraManagerInstance), results[0]);
    EXPECT_EQ(g_extraCreatorCalls.load(std::memory_order_relaxed), 0);
    EXPECT_EQ(GetSharedHttpInterceptorMgrInstance(nullptr), results[0]);
}
} // namespace
} // namespace OHOS::NetStack::HttpInterceptor
