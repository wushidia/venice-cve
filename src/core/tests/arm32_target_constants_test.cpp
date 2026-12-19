#include "kernel/constants.hpp"
#include "kernel/target.h"

#include <cstdint>

using namespace ghostlock;

#if !defined(GHOSTLOCK_ARM32)
#error "This test must be compiled with GHOSTLOCK_ARM32"
#endif

static_assert(sizeof(void *) >= sizeof(uint32_t));
static_assert(kernel::KIMAGE_TEXT_BASE == 0xc0008000U);
static_assert(kernel::MTK_VADDR_BASE == 0xc0000000U);
static_assert(kernel::P0_PAGE_OFFSET == 0xc0000000U);
static_assert(kernel::P0_PHYS_OFFSET == 0U);
static_assert(kernel::KERNELSNITCH_IDENTITY_START == 0xc0000000U);
static_assert(kernel::KERNELSNITCH_IDENTITY_END == 0xf0000000U);
static_assert(kernel::DIRECT_MAP_BASE == 0xc0000000U);
static_assert(kernel::DIRECT_MAP_END == 0xf0000000U);
static_assert(kernel::P0_KERNEL_PHYS_LOAD == 0x8000U);
static_assert(kernel::KERNEL_POINTER_BYTES == 4);
static_assert(kernel::RB_PARENT_WRITE_DELTA == 4);
static_assert(kernel::MM_STRUCT_SZ == 0x1ec);
static_assert(kernel::MM_ORDER == 0);
static_assert(kernel::ORDER3_SIZE == 4096);
static_assert(kernel::SKB_DATA_DELTA == 0);
static_assert(kernel::FAKE_TASK_OFF == 0x100);
static_assert(kernel::LOCK_OFF == 0x800);
static_assert(kernel::W0_OFF == 0x840);
static_assert(kernel::RIGHT_OFF == 0x880);
static_assert(kernel::LEFT_OFF == 0x8a0);
static_assert(kernel::FAKE_TASK_OFF + kernel::FAKE_TASK_PI_BLOCKED_ON_OFF + 4 <=
               kernel::PAGE_SIZE);
static_assert(kernel::INIT_TASK == 0xc1b11600U);
static_assert(kernel::INIT_CRED == 0xc1b17e20U);
static_assert(kernel::ROOT_TASK_GROUP == 0xc1c30180U);
static_assert(kernel::SELINUX_ENFORCING == 0xc1eab718U);
static_assert(kernel::SELINUX_BLOB_SIZES == 0xc187c8bcU);
static_assert(kernel::SECURITY_HOOK_HEADS == 0xc187c570U);
static_assert(kernel::FAKE_WAITER_PI_TREE_ENTRY_OFF == 0x0c);
static_assert(kernel::FAKE_WAITER_TASK_OFF == 0x18);
static_assert(kernel::FAKE_WAITER_LOCK_OFF == 0x1c);
static_assert(kernel::FAKE_WAITER_PI_TREE_PRIO_OFF == 0x20);
static_assert(kernel::FAKE_WAITER_PI_TREE_DEADLINE_OFF == 0x28);
static_assert(kernel::FAKE_TASK_PRIO_OFF == 0x34);
static_assert(kernel::FAKE_TASK_NORMAL_PRIO_OFF == 0x3c);
static_assert(kernel::FAKE_TASK_TASK_GROUP_OFF == 0x330);
static_assert(kernel::FAKE_TASK_PI_LOCK_OFF == 0x6b4);
static_assert(kernel::FAKE_TASK_PI_WAITERS_OFF == 0x6bc);
static_assert(kernel::FAKE_TASK_PI_TOP_TASK_OFF == 0x6c4);
static_assert(kernel::FAKE_TASK_PI_BLOCKED_ON_OFF == 0x6c8);
static_assert(kernel::TASK_ATOMIC_FLAGS_OFF == 0x4e4);
static_assert(kernel::TASK_PID_OFF == 0x510);
static_assert(kernel::TASK_TGID_OFF == 0x514);
static_assert(kernel::TASK_REAL_CRED_OFF == 0x61c);
static_assert(kernel::TASK_CRED_OFF == 0x620);
static_assert(kernel::TASK_COMM_OFF == 0x628);
static_assert(kernel::TASK_TASKS_OFF == 0x460);
static_assert(kernel::TASK_SECCOMP_OFF == 0x694);
static_assert(kernel::CRED_UID_OFF == 4);
static_assert(kernel::CRED_SECUREBITS_OFF == 36);
static_assert(kernel::CRED_CAPS_OFF == 48);
static_assert(kernel::CRED_SECURITY_OFF == 100);
static_assert(kernel::SECCOMP_MODE_OFF == 0);
static_assert(kernel::SECCOMP_FILTER_COUNT_OFF == 4);
static_assert(kernel::SECCOMP_FILTER_OFF == 8);
static_assert(kernel::TIF_SECCOMP_BIT == 7);

int32_t main() {
    return 0;
}
