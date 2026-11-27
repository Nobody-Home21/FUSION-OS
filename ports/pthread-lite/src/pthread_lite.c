#include "pthread.h"

#define DOS_EPERM 1
#define DOS_ESRCH 3
#define DOS_EAGAIN 11
#define DOS_ENOMEM 12
#define DOS_EBUSY 16
#define DOS_EINVAL 22
#define DOS_EDEADLK 35
#define DOS_ENOTSUP 95

#define DOS_ARCH_SET_FS 0x1002UL
#define DOS_ARCH_GET_FS 0x1003UL
#define DOS_CLONE_VM 0x00000100UL
#define DOS_CLONE_FS 0x00000200UL
#define DOS_CLONE_FILES 0x00000400UL
#define DOS_CLONE_SIGHAND 0x00000800UL
#define DOS_CLONE_THREAD 0x00010000UL
#define DOS_CLONE_SYSVSEM 0x00040000UL
#define DOS_CLONE_SETTLS 0x00080000UL
#define DOS_CLONE_PARENT_SETTID 0x00100000UL
#define DOS_CLONE_CHILD_CLEARTID 0x00200000UL
#define DOS_CLONE_CHILD_SETTID 0x01000000UL
#define DOS_FUTEX_WAIT_PRIVATE 128UL
#define DOS_FUTEX_WAKE_PRIVATE 129UL
#define DOS_MUTEX_OWNER_DIED 0x40000000U
#define DOS_MUTEX_WAITERS 0x80000000U
#define DOS_MUTEX_TID_MASK 0x3FFFFFFFU
#define DOS_MUTEX_ROBUST_FLAG 0x00000001U
#define DOS_MUTEX_INCONSISTENT_FLAG 0x00000002U
#define DOS_MUTEX_NOT_RECOVERABLE_FLAG 0x00000004U
#define DOS_MAX_THREADS 16
#define DOS_STACK_GUARD 4096UL
#define DOS_STACK_BYTES (64UL * 1024UL)
#define DOS_STACK_MAPPING_BYTES (DOS_STACK_GUARD + DOS_STACK_BYTES)

struct dos_robust_head {
    uintptr_t next;
    intptr_t futex_offset;
    uintptr_t pending;
};

struct dos_pthread {
    struct dos_pthread *self;
    volatile uint32_t tid;
    volatile uint32_t completed;
    volatile uint32_t detached;
    volatile uint32_t cancel_requested;
    volatile uint32_t cancel_state;
    volatile uint32_t cancel_type;
    void *return_value;
    void *stack_mapping;
    size_t stack_mapping_size;
    void *stack_base;
    size_t stack_size;
    void *(*start_routine)(void *);
    void *argument;
    struct dos_robust_head robust;
};

extern long dos_pthread_clone_start(unsigned long flags, void *child_stack,
    volatile uint32_t *tid_address, void *tls, void *child_entry, void *tcb);

static volatile uint32_t g_registry_lock;
static volatile uint32_t g_init_state;
static volatile uint32_t g_tls_owned;
static pthread_t g_threads[DOS_MAX_THREADS];

static long syscall1(unsigned long number, unsigned long argument)
{
    return dos_syscall6(number, argument, 0, 0, 0, 0, 0);
}

static uint32_t current_tid(void)
{
    long value = dos_syscall6(DOS_SYS_GETTID, 0, 0, 0, 0, 0, 0);
    return value > 0 ? (uint32_t)value : 0;
}

static void registry_acquire(void)
{
    while (__atomic_exchange_n(&g_registry_lock, 1U, __ATOMIC_ACQUIRE) != 0U)
        (void)dos_syscall6(DOS_SYS_SCHED_YIELD, 0, 0, 0, 0, 0, 0);
}

static void registry_release(void)
{
    __atomic_store_n(&g_registry_lock, 0U, __ATOMIC_RELEASE);
}

static void zero_bytes(void *pointer, size_t length)
{
    unsigned char *bytes = (unsigned char *)pointer;
    for (size_t index = 0; index < length; ++index) bytes[index] = 0;
}

static void unmap_thread_storage(pthread_t thread)
{
    if (thread == 0) return;
    void *stack = thread->stack_mapping;
    size_t stack_size = thread->stack_mapping_size;
    (void)dos_syscall6(DOS_SYS_MUNMAP, (unsigned long)thread, 4096, 0, 0, 0, 0);
    if (stack != 0 && stack_size != 0)
        (void)dos_syscall6(DOS_SYS_MUNMAP, (unsigned long)stack,
            (unsigned long)stack_size, 0, 0, 0, 0);
}

static void reap_detached(void)
{
    pthread_t reaped[DOS_MAX_THREADS];
    size_t count = 0;
    registry_acquire();
    for (size_t index = 0; index < DOS_MAX_THREADS; ++index) {
        pthread_t thread = g_threads[index];
        if (thread != 0 && __atomic_load_n(&thread->detached, __ATOMIC_ACQUIRE) != 0U &&
            __atomic_load_n(&thread->completed, __ATOMIC_ACQUIRE) != 0U &&
            __atomic_load_n(&thread->tid, __ATOMIC_ACQUIRE) == 0U) {
            g_threads[index] = 0;
            reaped[count++] = thread;
        }
    }
    registry_release();
    for (size_t index = 0; index < count; ++index) unmap_thread_storage(reaped[index]);
}

static int register_thread(pthread_t thread)
{
    int result = DOS_EAGAIN;
    registry_acquire();
    for (size_t index = 0; index < DOS_MAX_THREADS; ++index) {
        if (g_threads[index] == 0) {
            g_threads[index] = thread;
            result = 0;
            break;
        }
    }
    registry_release();
    return result;
}

static int unregister_thread(pthread_t thread)
{
    int found = 0;
    registry_acquire();
    for (size_t index = 0; index < DOS_MAX_THREADS; ++index) {
        if (g_threads[index] == thread) {
            g_threads[index] = 0;
            found = 1;
            break;
        }
    }
    registry_release();
    return found;
}

static pthread_t lookup_tid(uint32_t tid)
{
    pthread_t result = 0;
    registry_acquire();
    for (size_t index = 0; index < DOS_MAX_THREADS; ++index) {
        pthread_t thread = g_threads[index];
        if (thread != 0 && __atomic_load_n(&thread->tid, __ATOMIC_ACQUIRE) == tid) {
            result = thread;
            break;
        }
    }
    registry_release();
    return result;
}

static void initialize_robust_head(pthread_t thread)
{
    thread->robust.next = (uintptr_t)&thread->robust;
    thread->robust.futex_offset = (intptr_t)offsetof(pthread_mutex_t, futex_word) -
        (intptr_t)offsetof(pthread_mutex_t, robust_next);
    thread->robust.pending = 0;
}

int pthread_runtime_init_np(void)
{
    uint32_t state = __atomic_load_n(&g_init_state, __ATOMIC_ACQUIRE);
    if (state == 2U) return 0;
    uint32_t expected = 0;
    if (!__atomic_compare_exchange_n(&g_init_state, &expected, 1U, 0,
        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        while (__atomic_load_n(&g_init_state, __ATOMIC_ACQUIRE) != 2U)
            (void)dos_syscall6(DOS_SYS_SCHED_YIELD, 0, 0, 0, 0, 0, 0);
        return 0;
    }

    long mapping = dos_syscall6(DOS_SYS_MMAP, 0, 4096,
        DOS_PROT_READ | DOS_PROT_WRITE, DOS_MAP_PRIVATE | DOS_MAP_ANONYMOUS,
        (unsigned long)-1, 0);
    if (mapping < 0) {
        __atomic_store_n(&g_init_state, 0U, __ATOMIC_RELEASE);
        return DOS_ENOMEM;
    }
    pthread_t main_thread = (pthread_t)(uintptr_t)mapping;
    zero_bytes(main_thread, 4096);
    main_thread->self = main_thread;
    main_thread->tid = current_tid();
    main_thread->stack_size = DOS_STACK_BYTES;
    initialize_robust_head(main_thread);

    uint64_t existing_fs = 0;
    long get_fs = dos_syscall6(DOS_SYS_ARCH_PRCTL, DOS_ARCH_GET_FS,
        (unsigned long)&existing_fs, 0, 0, 0, 0);
    if (get_fs == 0 && existing_fs == 0) {
        if (dos_syscall6(DOS_SYS_ARCH_PRCTL, DOS_ARCH_SET_FS,
            (unsigned long)main_thread, 0, 0, 0, 0) == 0)
            __atomic_store_n(&g_tls_owned, 1U, __ATOMIC_RELEASE);
    }
    if (dos_syscall6(DOS_SYS_SET_ROBUST_LIST, (unsigned long)&main_thread->robust,
        sizeof(main_thread->robust), 0, 0, 0, 0) < 0 || register_thread(main_thread) != 0) {
        (void)dos_syscall6(DOS_SYS_SET_ROBUST_LIST, 0, sizeof(main_thread->robust), 0, 0, 0, 0);
        if (__atomic_load_n(&g_tls_owned, __ATOMIC_ACQUIRE) != 0U) {
            (void)dos_syscall6(DOS_SYS_ARCH_PRCTL, DOS_ARCH_SET_FS,
                (unsigned long)existing_fs, 0, 0, 0, 0);
            __atomic_store_n(&g_tls_owned, 0U, __ATOMIC_RELEASE);
        }
        (void)dos_syscall6(DOS_SYS_MUNMAP, (unsigned long)main_thread, 4096, 0, 0, 0, 0);
        __atomic_store_n(&g_init_state, 0U, __ATOMIC_RELEASE);
        return DOS_EAGAIN;
    }
    __atomic_store_n(&g_init_state, 2U, __ATOMIC_RELEASE);
    return 0;
}

pthread_t pthread_self(void)
{
    if (pthread_runtime_init_np() != 0) return 0;
    if (__atomic_load_n(&g_tls_owned, __ATOMIC_ACQUIRE) != 0U) {
        pthread_t thread;
        __asm__ volatile("movq %%fs:0,%0" : "=r"(thread));
        if (thread != 0 && thread->self == thread) return thread;
    }
    return lookup_tid(current_tid());
}

int pthread_equal(pthread_t left, pthread_t right) { return left == right; }

int pthread_attr_init(pthread_attr_t *attr)
{
    if (attr == 0) return DOS_EINVAL;
    attr->stack_size = DOS_STACK_BYTES;
    attr->detach_state = PTHREAD_CREATE_JOINABLE;
    return 0;
}

int pthread_attr_destroy(pthread_attr_t *attr)
{
    if (attr == 0) return DOS_EINVAL;
    attr->stack_size = 0;
    attr->detach_state = PTHREAD_CREATE_JOINABLE;
    return 0;
}

int pthread_attr_setstacksize(pthread_attr_t *attr, size_t stack_size)
{
    if (attr == 0 || stack_size != DOS_STACK_BYTES) return DOS_EINVAL;
    attr->stack_size = stack_size;
    return 0;
}

int pthread_attr_setdetachstate(pthread_attr_t *attr, int detach_state)
{
    if (attr == 0 || (detach_state != PTHREAD_CREATE_JOINABLE &&
        detach_state != PTHREAD_CREATE_DETACHED)) return DOS_EINVAL;
    attr->detach_state = detach_state;
    return 0;
}

static void *thread_entry(void *opaque)
{
    pthread_t thread = (pthread_t)opaque;
    thread->self = thread;
    initialize_robust_head(thread);
    if (dos_syscall6(DOS_SYS_SET_ROBUST_LIST, (unsigned long)&thread->robust,
        sizeof(thread->robust), 0, 0, 0, 0) < 0) {
        thread->return_value = (void *)(intptr_t)-1;
        __atomic_store_n(&thread->completed, 1U, __ATOMIC_RELEASE);
        return thread->return_value;
    }
    void *result = thread->start_routine(thread->argument);
    thread->return_value = result;
    __atomic_store_n(&thread->completed, 1U, __ATOMIC_RELEASE);
    return result;
}

int pthread_create(pthread_t *thread_output, const pthread_attr_t *attr,
    void *(*start_routine)(void *), void *argument)
{
    if (thread_output == 0 || start_routine == 0) return DOS_EINVAL;
    int initialized = pthread_runtime_init_np();
    if (initialized != 0) return initialized;
    reap_detached();
    size_t stack_size = attr == 0 ? DOS_STACK_BYTES : attr->stack_size;
    int detached = attr == 0 ? PTHREAD_CREATE_JOINABLE : attr->detach_state;
    if (stack_size != DOS_STACK_BYTES || (detached != PTHREAD_CREATE_JOINABLE &&
        detached != PTHREAD_CREATE_DETACHED)) return DOS_EINVAL;

    long tcb_mapping = dos_syscall6(DOS_SYS_MMAP, 0, 4096,
        DOS_PROT_READ | DOS_PROT_WRITE, DOS_MAP_PRIVATE | DOS_MAP_ANONYMOUS,
        (unsigned long)-1, 0);
    if (tcb_mapping < 0) return DOS_ENOMEM;
    long stack_mapping = dos_syscall6(DOS_SYS_MMAP, 0, DOS_STACK_MAPPING_BYTES,
        DOS_PROT_READ | DOS_PROT_WRITE, DOS_MAP_PRIVATE | DOS_MAP_ANONYMOUS,
        (unsigned long)-1, 0);
    if (stack_mapping < 0) {
        (void)dos_syscall6(DOS_SYS_MUNMAP, (unsigned long)tcb_mapping, 4096, 0, 0, 0, 0);
        return DOS_ENOMEM;
    }
    if (dos_syscall6(DOS_SYS_MUNMAP, (unsigned long)stack_mapping,
        DOS_STACK_GUARD, 0, 0, 0, 0) < 0) {
        (void)dos_syscall6(DOS_SYS_MUNMAP, (unsigned long)stack_mapping,
            DOS_STACK_MAPPING_BYTES, 0, 0, 0, 0);
        (void)dos_syscall6(DOS_SYS_MUNMAP, (unsigned long)tcb_mapping, 4096, 0, 0, 0, 0);
        return DOS_ENOMEM;
    }

    pthread_t thread = (pthread_t)(uintptr_t)tcb_mapping;
    zero_bytes(thread, 4096);
    thread->self = thread;
    thread->detached = (uint32_t)(detached == PTHREAD_CREATE_DETACHED);
    thread->cancel_state = PTHREAD_CANCEL_ENABLE;
    thread->cancel_type = PTHREAD_CANCEL_DEFERRED;
    thread->stack_mapping = (void *)(uintptr_t)stack_mapping;
    thread->stack_mapping_size = DOS_STACK_MAPPING_BYTES;
    thread->stack_base = (void *)(uintptr_t)((unsigned long)stack_mapping + DOS_STACK_GUARD);
    thread->stack_size = DOS_STACK_BYTES;
    thread->start_routine = start_routine;
    thread->argument = argument;
    initialize_robust_head(thread);
    if (register_thread(thread) != 0) {
        unmap_thread_storage(thread);
        return DOS_EAGAIN;
    }

    unsigned long flags = DOS_CLONE_VM | DOS_CLONE_FS | DOS_CLONE_FILES |
        DOS_CLONE_SIGHAND | DOS_CLONE_THREAD | DOS_CLONE_SYSVSEM |
        DOS_CLONE_PARENT_SETTID | DOS_CLONE_CHILD_SETTID | DOS_CLONE_CHILD_CLEARTID;
    void *tls = 0;
    if (__atomic_load_n(&g_tls_owned, __ATOMIC_ACQUIRE) != 0U) {
        flags |= DOS_CLONE_SETTLS;
        tls = thread;
    }
    void *child_stack = (void *)((uintptr_t)thread->stack_base + thread->stack_size);
    long tid = dos_pthread_clone_start(flags, child_stack, &thread->tid,
        tls, (void *)thread_entry, thread);
    if (tid < 0) {
        (void)unregister_thread(thread);
        unmap_thread_storage(thread);
        return tid == -11 ? DOS_EAGAIN : DOS_EINVAL;
    }
    *thread_output = thread;
    return 0;
}

int pthread_join(pthread_t thread, void **return_value)
{
    if (thread == 0 || thread == pthread_self()) return DOS_EDEADLK;
    if (__atomic_load_n(&thread->detached, __ATOMIC_ACQUIRE) != 0U) return DOS_EINVAL;
    for (;;) {
        uint32_t tid = __atomic_load_n(&thread->tid, __ATOMIC_ACQUIRE);
        if (tid == 0U) break;
        long result = dos_syscall6(DOS_SYS_FUTEX, (unsigned long)&thread->tid,
            DOS_FUTEX_WAIT_PRIVATE, tid, 0, 0, 0);
        if (result < 0 && result != -11) return DOS_EINVAL;
        pthread_testcancel();
    }
    if (return_value != 0) *return_value = thread->return_value;
    if (!unregister_thread(thread)) return DOS_ESRCH;
    unmap_thread_storage(thread);
    return 0;
}

int pthread_detach(pthread_t thread)
{
    if (thread == 0) return DOS_ESRCH;
    uint32_t expected = 0;
    if (!__atomic_compare_exchange_n(&thread->detached, &expected, 1U, 0,
        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return DOS_EINVAL;
    reap_detached();
    return 0;
}

void pthread_exit(void *return_value)
{
    pthread_t self = pthread_self();
    if (self != 0) {
        self->return_value = return_value;
        __atomic_store_n(&self->completed, 1U, __ATOMIC_RELEASE);
    }
    (void)syscall1(DOS_SYS_EXIT, 0);
    for (;;) __asm__ volatile("hlt");
}

int pthread_cancel(pthread_t thread)
{
    if (thread == 0 || __atomic_load_n(&thread->tid, __ATOMIC_ACQUIRE) == 0U) return DOS_ESRCH;
    __atomic_store_n(&thread->cancel_requested, 1U, __ATOMIC_RELEASE);
    return 0;
}

int pthread_setcancelstate(int state, int *old_state)
{
    if (state != PTHREAD_CANCEL_ENABLE && state != PTHREAD_CANCEL_DISABLE) return DOS_EINVAL;
    pthread_t self = pthread_self();
    if (self == 0) return DOS_ESRCH;
    uint32_t old = __atomic_exchange_n(&self->cancel_state, (uint32_t)state, __ATOMIC_ACQ_REL);
    if (old_state != 0) *old_state = (int)old;
    if (state == PTHREAD_CANCEL_ENABLE) pthread_testcancel();
    return 0;
}

int pthread_setcanceltype(int type, int *old_type)
{
    if (type != PTHREAD_CANCEL_DEFERRED && type != PTHREAD_CANCEL_ASYNCHRONOUS) return DOS_EINVAL;
    pthread_t self = pthread_self();
    if (self == 0) return DOS_ESRCH;
    uint32_t old = __atomic_load_n(&self->cancel_type, __ATOMIC_ACQUIRE);
    if (old_type != 0) *old_type = (int)old;
    if (type == PTHREAD_CANCEL_ASYNCHRONOUS) return DOS_ENOTSUP;
    __atomic_store_n(&self->cancel_type, PTHREAD_CANCEL_DEFERRED, __ATOMIC_RELEASE);
    return 0;
}

void pthread_testcancel(void)
{
    pthread_t self = pthread_self();
    if (self != 0 && __atomic_load_n(&self->cancel_state, __ATOMIC_ACQUIRE) == PTHREAD_CANCEL_ENABLE &&
        __atomic_load_n(&self->cancel_requested, __ATOMIC_ACQUIRE) != 0U)
        pthread_exit(PTHREAD_CANCELED);
}

int pthread_getstack_np(pthread_t thread, void **stack_base, size_t *stack_size)
{
    if (thread == 0 || stack_base == 0 || stack_size == 0) return DOS_EINVAL;
    *stack_base = thread->stack_base;
    *stack_size = thread->stack_size;
    return 0;
}

int pthread_mutexattr_init(pthread_mutexattr_t *attr)
{
    if (attr == 0) return DOS_EINVAL;
    attr->robust = PTHREAD_MUTEX_STALLED;
    return 0;
}

int pthread_mutexattr_destroy(pthread_mutexattr_t *attr)
{
    if (attr == 0) return DOS_EINVAL;
    attr->robust = PTHREAD_MUTEX_STALLED;
    return 0;
}

int pthread_mutexattr_setrobust(pthread_mutexattr_t *attr, int robust)
{
    if (attr == 0 || (robust != PTHREAD_MUTEX_STALLED && robust != PTHREAD_MUTEX_ROBUST))
        return DOS_EINVAL;
    attr->robust = robust;
    return 0;
}

int pthread_mutex_init(pthread_mutex_t *mutex, const pthread_mutexattr_t *attr)
{
    if (mutex == 0) return DOS_EINVAL;
    mutex->robust_next = 0;
    mutex->futex_word = 0;
    mutex->flags = attr != 0 && attr->robust == PTHREAD_MUTEX_ROBUST
        ? DOS_MUTEX_ROBUST_FLAG : 0U;
    return 0;
}

int pthread_mutex_destroy(pthread_mutex_t *mutex)
{
    if (mutex == 0) return DOS_EINVAL;
    if ((__atomic_load_n(&mutex->futex_word, __ATOMIC_ACQUIRE) & DOS_MUTEX_TID_MASK) != 0U)
        return DOS_EBUSY;
    mutex->robust_next = 0;
    mutex->flags = 0;
    return 0;
}

static void robust_pending(pthread_t self, pthread_mutex_t *mutex)
{
    if ((mutex->flags & DOS_MUTEX_ROBUST_FLAG) != 0U)
        self->robust.pending = (uintptr_t)&mutex->robust_next;
}

static void robust_insert(pthread_t self, pthread_mutex_t *mutex)
{
    if ((mutex->flags & DOS_MUTEX_ROBUST_FLAG) == 0U) return;
    mutex->robust_next = self->robust.next;
    self->robust.next = (uintptr_t)&mutex->robust_next;
    self->robust.pending = 0;
}

static int robust_remove(pthread_t self, pthread_mutex_t *mutex)
{
    if ((mutex->flags & DOS_MUTEX_ROBUST_FLAG) == 0U) return 1;
    uintptr_t target = (uintptr_t)&mutex->robust_next;
    uintptr_t *link = &self->robust.next;
    for (unsigned int count = 0; count < 64U; ++count) {
        uintptr_t node = *link;
        if (node == (uintptr_t)&self->robust) break;
        if (node == target) {
            *link = mutex->robust_next;
            mutex->robust_next = 0;
            return 1;
        }
        link = (uintptr_t *)node;
    }
    return 0;
}

static int mutex_acquire(pthread_mutex_t *mutex, int try_only)
{
    if (mutex == 0) return DOS_EINVAL;
    if ((mutex->flags & DOS_MUTEX_NOT_RECOVERABLE_FLAG) != 0U) return PTHREAD_ENOTRECOVERABLE;
    pthread_t self = pthread_self();
    if (self == 0) return DOS_ESRCH;
    uint32_t tid = self->tid & DOS_MUTEX_TID_MASK;
    if (tid == 0U) return DOS_ESRCH;
    robust_pending(self, mutex);
    for (;;) {
        uint32_t current = __atomic_load_n(&mutex->futex_word, __ATOMIC_ACQUIRE);
        if ((current & DOS_MUTEX_TID_MASK) == tid) {
            self->robust.pending = 0;
            return DOS_EDEADLK;
        }
        if ((current & DOS_MUTEX_TID_MASK) == 0U) {
            uint32_t desired = tid | (current & (DOS_MUTEX_OWNER_DIED | DOS_MUTEX_WAITERS));
            if (__atomic_compare_exchange_n(&mutex->futex_word, &current, desired, 0,
                __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                robust_insert(self, mutex);
                if ((desired & DOS_MUTEX_OWNER_DIED) != 0U) {
                    mutex->flags |= DOS_MUTEX_INCONSISTENT_FLAG;
                    return PTHREAD_EOWNERDEAD;
                }
                return 0;
            }
            continue;
        }
        if (try_only) {
            self->robust.pending = 0;
            return DOS_EBUSY;
        }
        if ((current & DOS_MUTEX_WAITERS) == 0U)
            (void)__atomic_fetch_or(&mutex->futex_word, DOS_MUTEX_WAITERS, __ATOMIC_ACQ_REL);
        self->robust.pending = 0;
        (void)dos_syscall6(DOS_SYS_FUTEX, (unsigned long)&mutex->futex_word,
            DOS_FUTEX_WAIT_PRIVATE, __atomic_load_n(&mutex->futex_word, __ATOMIC_ACQUIRE),
            0, 0, 0);
        pthread_testcancel();
        robust_pending(self, mutex);
    }
}

int pthread_mutex_lock(pthread_mutex_t *mutex) { return mutex_acquire(mutex, 0); }
int pthread_mutex_trylock(pthread_mutex_t *mutex) { return mutex_acquire(mutex, 1); }

int pthread_mutex_consistent(pthread_mutex_t *mutex)
{
    if (mutex == 0 || (mutex->flags & DOS_MUTEX_INCONSISTENT_FLAG) == 0U) return DOS_EINVAL;
    pthread_t self = pthread_self();
    if (self == 0 || (__atomic_load_n(&mutex->futex_word, __ATOMIC_ACQUIRE) &
        DOS_MUTEX_TID_MASK) != (self->tid & DOS_MUTEX_TID_MASK)) return DOS_EPERM;
    mutex->flags &= ~DOS_MUTEX_INCONSISTENT_FLAG;
    (void)__atomic_fetch_and(&mutex->futex_word, ~DOS_MUTEX_OWNER_DIED, __ATOMIC_ACQ_REL);
    return 0;
}

int pthread_mutex_unlock(pthread_mutex_t *mutex)
{
    if (mutex == 0) return DOS_EINVAL;
    pthread_t self = pthread_self();
    if (self == 0) return DOS_ESRCH;
    uint32_t current = __atomic_load_n(&mutex->futex_word, __ATOMIC_ACQUIRE);
    if ((current & DOS_MUTEX_TID_MASK) != (self->tid & DOS_MUTEX_TID_MASK)) return DOS_EPERM;
    robust_pending(self, mutex);
    if (!robust_remove(self, mutex)) {
        self->robust.pending = 0;
        return DOS_EINVAL;
    }
    if ((mutex->flags & DOS_MUTEX_INCONSISTENT_FLAG) != 0U) {
        mutex->flags &= ~DOS_MUTEX_INCONSISTENT_FLAG;
        mutex->flags |= DOS_MUTEX_NOT_RECOVERABLE_FLAG;
    }
    __atomic_store_n(&mutex->futex_word, 0U, __ATOMIC_RELEASE);
    self->robust.pending = 0;
    if ((current & DOS_MUTEX_WAITERS) != 0U)
        (void)dos_syscall6(DOS_SYS_FUTEX, (unsigned long)&mutex->futex_word,
            DOS_FUTEX_WAKE_PRIVATE, 1, 0, 0, 0);
    return 0;
}

int pthread_cond_init(pthread_cond_t *condition, const void *unused_attr)
{
    (void)unused_attr;
    if (condition == 0) return DOS_EINVAL;
    condition->sequence = 0;
    condition->waiters = 0;
    return 0;
}

int pthread_cond_destroy(pthread_cond_t *condition)
{
    if (condition == 0) return DOS_EINVAL;
    return __atomic_load_n(&condition->waiters, __ATOMIC_ACQUIRE) == 0U ? 0 : DOS_EBUSY;
}

int pthread_cond_wait(pthread_cond_t *condition, pthread_mutex_t *mutex)
{
    if (condition == 0 || mutex == 0) return DOS_EINVAL;
    uint32_t sequence = __atomic_load_n(&condition->sequence, __ATOMIC_ACQUIRE);
    (void)__atomic_fetch_add(&condition->waiters, 1U, __ATOMIC_ACQ_REL);
    int unlocked = pthread_mutex_unlock(mutex);
    if (unlocked != 0) {
        (void)__atomic_fetch_sub(&condition->waiters, 1U, __ATOMIC_ACQ_REL);
        return unlocked;
    }
    (void)dos_syscall6(DOS_SYS_FUTEX, (unsigned long)&condition->sequence,
        DOS_FUTEX_WAIT_PRIVATE, sequence, 0, 0, 0);
    (void)__atomic_fetch_sub(&condition->waiters, 1U, __ATOMIC_ACQ_REL);
    int locked = pthread_mutex_lock(mutex);
    pthread_testcancel();
    return locked;
}

int pthread_cond_signal(pthread_cond_t *condition)
{
    if (condition == 0) return DOS_EINVAL;
    (void)__atomic_fetch_add(&condition->sequence, 1U, __ATOMIC_RELEASE);
    (void)dos_syscall6(DOS_SYS_FUTEX, (unsigned long)&condition->sequence,
        DOS_FUTEX_WAKE_PRIVATE, 1, 0, 0, 0);
    return 0;
}

int pthread_cond_broadcast(pthread_cond_t *condition)
{
    if (condition == 0) return DOS_EINVAL;
    (void)__atomic_fetch_add(&condition->sequence, 1U, __ATOMIC_RELEASE);
    (void)dos_syscall6(DOS_SYS_FUTEX, (unsigned long)&condition->sequence,
        DOS_FUTEX_WAKE_PRIVATE, 0x7FFFFFFFUL, 0, 0, 0);
    return 0;
}

int pthread_once(pthread_once_t *once_control, void (*initialization_routine)(void))
{
    if (once_control == 0 || initialization_routine == 0) return DOS_EINVAL;
    uint32_t state = __atomic_load_n(&once_control->state, __ATOMIC_ACQUIRE);
    if (state == 2U) return 0;
    uint32_t expected = 0;
    if (__atomic_compare_exchange_n(&once_control->state, &expected, 1U, 0,
        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        initialization_routine();
        __atomic_store_n(&once_control->state, 2U, __ATOMIC_RELEASE);
        (void)dos_syscall6(DOS_SYS_FUTEX, (unsigned long)&once_control->state,
            DOS_FUTEX_WAKE_PRIVATE, 0x7FFFFFFFUL, 0, 0, 0);
        return 0;
    }
    while (__atomic_load_n(&once_control->state, __ATOMIC_ACQUIRE) != 2U)
        (void)dos_syscall6(DOS_SYS_FUTEX, (unsigned long)&once_control->state,
            DOS_FUTEX_WAIT_PRIVATE, 1, 0, 0, 0);
    return 0;
}
