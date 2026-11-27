#ifndef DEFENDEROS_PTHREAD_LITE_H
#define DEFENDEROS_PTHREAD_LITE_H

#include <stddef.h>
#include <stdint.h>
#include "defenderos_compat.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PTHREAD_CREATE_JOINABLE 0
#define PTHREAD_CREATE_DETACHED 1
#define PTHREAD_CANCEL_ENABLE 0
#define PTHREAD_CANCEL_DISABLE 1
#define PTHREAD_CANCEL_DEFERRED 0
#define PTHREAD_CANCEL_ASYNCHRONOUS 1
#define PTHREAD_MUTEX_STALLED 0
#define PTHREAD_MUTEX_ROBUST 1
#define PTHREAD_CANCELED ((void *)(intptr_t)-1)

#define PTHREAD_STACK_MIN (64U * 1024U)
#define PTHREAD_EOWNERDEAD 130
#define PTHREAD_ENOTRECOVERABLE 131

struct dos_pthread;
typedef struct dos_pthread *pthread_t;

typedef struct {
    size_t stack_size;
    int detach_state;
} pthread_attr_t;

typedef struct {
    int robust;
} pthread_mutexattr_t;

typedef struct {
    uintptr_t robust_next;
    uint32_t futex_word;
    uint32_t flags;
} pthread_mutex_t;

typedef struct {
    uint32_t sequence;
    uint32_t waiters;
} pthread_cond_t;

typedef struct {
    uint32_t state;
} pthread_once_t;

#define PTHREAD_MUTEX_INITIALIZER { 0, 0, 0 }
#define PTHREAD_COND_INITIALIZER { 0, 0 }
#define PTHREAD_ONCE_INIT { 0 }

int pthread_runtime_init_np(void);
int pthread_attr_init(pthread_attr_t *attr);
int pthread_attr_destroy(pthread_attr_t *attr);
int pthread_attr_setstacksize(pthread_attr_t *attr, size_t stack_size);
int pthread_attr_setdetachstate(pthread_attr_t *attr, int detach_state);
int pthread_create(pthread_t *thread, const pthread_attr_t *attr,
    void *(*start_routine)(void *), void *argument);
int pthread_join(pthread_t thread, void **return_value);
int pthread_detach(pthread_t thread);
pthread_t pthread_self(void);
int pthread_equal(pthread_t left, pthread_t right);
void pthread_exit(void *return_value) __attribute__((noreturn));
int pthread_cancel(pthread_t thread);
int pthread_setcancelstate(int state, int *old_state);
int pthread_setcanceltype(int type, int *old_type);
void pthread_testcancel(void);
int pthread_getstack_np(pthread_t thread, void **stack_base, size_t *stack_size);

int pthread_mutexattr_init(pthread_mutexattr_t *attr);
int pthread_mutexattr_destroy(pthread_mutexattr_t *attr);
int pthread_mutexattr_setrobust(pthread_mutexattr_t *attr, int robust);
int pthread_mutex_init(pthread_mutex_t *mutex, const pthread_mutexattr_t *attr);
int pthread_mutex_destroy(pthread_mutex_t *mutex);
int pthread_mutex_lock(pthread_mutex_t *mutex);
int pthread_mutex_trylock(pthread_mutex_t *mutex);
int pthread_mutex_unlock(pthread_mutex_t *mutex);
int pthread_mutex_consistent(pthread_mutex_t *mutex);

int pthread_cond_init(pthread_cond_t *condition, const void *unused_attr);
int pthread_cond_destroy(pthread_cond_t *condition);
int pthread_cond_wait(pthread_cond_t *condition, pthread_mutex_t *mutex);
int pthread_cond_signal(pthread_cond_t *condition);
int pthread_cond_broadcast(pthread_cond_t *condition);
int pthread_once(pthread_once_t *once_control, void (*initialization_routine)(void));

#ifdef __cplusplus
}
#endif

#endif
