#ifndef SND_SRC_COMMON_SPINLOCK_H
#define SND_SRC_COMMON_SPINLOCK_H

#include <sindri/common/macros.h>

#ifdef _MSC_VER
#include <intrin.h>
#pragma intrinsic(_InterlockedCompareExchange)
#pragma intrinsic(_InterlockedExchange)
#define SND_SPIN_PAUSE() _mm_pause()
#else
#define SND_SPIN_PAUSE() ((void)0)
#endif

typedef volatile long snd_spinlock_t;

SND_FORCE_INLINE void snd_spinlock_acquire(snd_spinlock_t *lock) {
#ifdef _MSC_VER
    while (_InterlockedCompareExchange(lock, 1, 0) != 0) {
        while (*lock != 0) {
            SND_SPIN_PAUSE();
        }
    }
#else
    while (__sync_lock_test_and_set(lock, 1) != 0) {
        SND_SPIN_PAUSE();
    }
#endif
}

SND_FORCE_INLINE void snd_spinlock_release(snd_spinlock_t *lock) {
#ifdef _MSC_VER
    _InterlockedExchange(lock, 0);
#else
    __sync_lock_release(lock);
#endif
}

#endif /* SND_SRC_COMMON_SPINLOCK_H */
