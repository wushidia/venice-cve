#include "kernelsnitch/futex_hash.h"

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdio>

#if !defined(GHOSTLOCK_ARM32)
#error "This test must be compiled with GHOSTLOCK_ARM32"
#endif

using namespace ghostlock::kernelsnitch;

static_assert(sizeof(futex_word_t) == 4);
static_assert(sizeof(futex_key_t) == 16);
static_assert(alignof(futex_key_t) == 8);
static_assert(offsetof(futex_key_t, both.ptr) == 0);
static_assert(offsetof(futex_key_t, both.word) == 8);
static_assert(offsetof(futex_key_t, both.offset) == 12);
static_assert(offsetof(futex_key_t, private_key.mm) == 0);
static_assert(offsetof(futex_key_t, private_key.padding) == 4);
static_assert(offsetof(futex_key_t, private_key.address) == 8);
static_assert(offsetof(futex_key_t, private_key.offset) == 12);
static_assert(kFutexCollisionMultiplier == 2);
static_assert(kFutexMappingBytes == 192U << 20);
static_assert(kFutexMappingChunkBytes == 32U << 20);
static_assert(kFutexMappingBytes % kFutexMappingChunkBytes == 0);


int32_t main() {
    static const struct {
        size_t addr;
        size_t mm;
        uint32_t hash;
        uint32_t bucket;
    } vectors[] = {
        {0x10001000U, 0xc8830000U, 0x2147248fU, 0x08fU},
        {0x10001ffcU, 0xc8830000U, 0x9698e129U, 0x129U},
        {0x20002000U, 0xc1ab1234U, 0xf46a9e34U, 0x234U},
        {0x30003a80U, 0xc0008000U, 0x1f9113bcU, 0x3bcU},
    };
    assert(futex_hash_table_size_for(4) == 1024);
    FutexHashContext context = {};
    assert(futex_hash_context_init(&context, 1024) == 0);
    for (const auto &vector : vectors) {
        futex_key_t key = {};
        key.private_key.mm = static_cast<futex_word_t>(vector.mm);
        key.private_key.address =
            static_cast<futex_word_t>(vector.addr & ~size_t{0xfff});
        key.private_key.offset = static_cast<uint32_t>(vector.addr & 0xfff);
        assert(futex_hash_no_trunc(&key) == vector.hash);
        assert(futex_hash_context_key(&context, &key) == vector.bucket);
        assert(futex_hash_context_bucket(&context, vector.addr, vector.mm) ==
               vector.bucket);
    }

    /* The ARM32 candidate budget must cover every encoded address plus its page. */
    const size_t total = 1024 * 16 * kFutexCollisionMultiplier;
    size_t maximum_id = 0;
    for (size_t i = 2; i < total; ++i) {
        const size_t id = (i * 4096) | (i * 8 % 4096);
        if (id > maximum_id) maximum_id = id;
    }
    assert(total == 32768);
    assert(maximum_id == 0x07fffff8U);
    assert(maximum_id < kFutexMappingBytes);
    assert(maximum_id + 4096 <= kFutexMappingBytes);

    if constexpr (sizeof(size_t) > sizeof(futex_word_t)) {
        assert(futex_hash_context_bucket(
            &context, size_t{1} << 32, 0xc8830000U) == UINT32_MAX);
        assert(futex_hash_context_bucket(
            &context, 0x10001000U, size_t{1} << 32) == UINT32_MAX);
    }
    puts("arm32_futex_hash_test: ok");
    return 0;
}
