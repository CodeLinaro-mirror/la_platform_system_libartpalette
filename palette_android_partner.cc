/*
 * Copyright (C) 2021 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "palette/palette.h"

#include <android-base/macros.h>
#include <stdbool.h>

// For PaletteWaitPrivateWithBlockerHint() demo implementation.
#include <android-base/logging.h>
#include <atomic>
#include <linux/futex.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <unistd.h>

// Unless explicitly mentioned otherwise, the following methods have been
// introduced in version 1 API, corresponding to SDK level 31.

palette_status_t PaletteShouldReportDex2oatCompilation(bool* value) {
  *value = 0;
  return PALETTE_STATUS_OK;
}

palette_status_t PaletteNotifyStartDex2oatCompilation(int source_fd ATTRIBUTE_UNUSED,
                                                      int art_fd ATTRIBUTE_UNUSED,
                                                      int oat_fd ATTRIBUTE_UNUSED,
                                                      int vdex_fd ATTRIBUTE_UNUSED) {
  return PALETTE_STATUS_OK;
}

palette_status_t PaletteNotifyEndDex2oatCompilation(int source_fd ATTRIBUTE_UNUSED,
                                                    int art_fd ATTRIBUTE_UNUSED,
                                                    int oat_fd ATTRIBUTE_UNUSED,
                                                    int vdex_fd ATTRIBUTE_UNUSED) {
  return PALETTE_STATUS_OK;
}

palette_status_t PaletteNotifyDexFileLoaded(const char* path ATTRIBUTE_UNUSED) {
  return PALETTE_STATUS_OK;
}

palette_status_t PaletteNotifyOatFileLoaded(const char* path ATTRIBUTE_UNUSED) {
  return PALETTE_STATUS_OK;
}

palette_status_t PaletteShouldReportJniInvocations(bool* value) {
  *value = 0;
  return PALETTE_STATUS_OK;
}

palette_status_t PaletteNotifyBeginJniInvocation(JNIEnv* env ATTRIBUTE_UNUSED) {
  return PALETTE_STATUS_OK;
}

palette_status_t PaletteNotifyEndJniInvocation(JNIEnv* env ATTRIBUTE_UNUSED) {
  return PALETTE_STATUS_OK;
}

// Introduced in version 2 API, corresponding to SDK level 33.
palette_status_t PaletteReportLockContention(
    JNIEnv* env ATTRIBUTE_UNUSED, int32_t wait_ms ATTRIBUTE_UNUSED,
    const char* filename ATTRIBUTE_UNUSED, int32_t line_number ATTRIBUTE_UNUSED,
    const char* method_name ATTRIBUTE_UNUSED, const char* owner_filename ATTRIBUTE_UNUSED,
    int32_t owner_line_number ATTRIBUTE_UNUSED, const char* owner_method_name ATTRIBUTE_UNUSED,
    const char* proc_name ATTRIBUTE_UNUSED, const char* thread_name ATTRIBUTE_UNUSED) {
  return PALETTE_STATUS_OK;
}

// Introduced in version 6 API, corresponding to SDK level 38.
palette_status_t PaletteWaitPrivateWithBlockerHint(
    uint32_t* uaddr, uint32_t val,
    const struct timespec *timeout,
    [[maybe_unused]] _Atomic(pid_t)* blocker_hint) {
  // This is intended to be replaceable by partner code. The code must implement the required futex
  // wait functionality. See palette_method_list.h in the art tree for details. If the partner
  // implements hint functionality for priority inheritance, this is where it would be invoked.
  // By default (kUseFakePI = false), we supply a minimal implementation that ignores the hint.
  // With kUseFakePI = true, we supply a user level implementation intended for demonstration
  // purposes. It has not been sufficiently tested, and it has some inherent disadvantages versus
  // a hypothetical kernel implementation.
  int res;
  static constexpr bool kUseFakePI = false;
  if (!kUseFakePI) {
    // Partner code would normally add any kernel communication here.
    res = syscall(SYS_futex, uaddr, FUTEX_WAIT_PRIVATE, val, timeout, nullptr, 0);
    return res == 0 ? PALETTE_STATUS_OK : PALETTE_STATUS_CHECK_ERRNO;
  }
  // Existence proof for a user level implementation. Whether this is useful is TBD,
  // but we want the API to be general enough to accommodate it.

  // Converts `timespec` to nanoseconds. The return value can be negative, which should be
  // interpreted as a time before the epoch.
  auto TimeSpecToNs = [](timespec ts) constexpr {
    DCHECK_GE(ts.tv_nsec, 0);  // According to POSIX.
    return static_cast<int64_t>(ts.tv_sec) * INT64_C(1'000'000'000) + ts.tv_nsec;
  };

  // Converts positive nanoseconds to `timespec`.
  auto NsToTimeSpec = [](int64_t nanos) constexpr {
    DCHECK_GE(nanos, int64_t(0));
    int64_t secs = nanos / 1'000'000'000;
    time_t secs_saturated = std::min(secs, int64_t(std::numeric_limits<time_t>::max()));
    return timespec{.tv_sec = secs_saturated, .tv_nsec = int32_t(nanos % 1'000'000'000)};
  };

  constexpr int64_t kInitNanos = 1'000'000;  // Initial wait before any PI attempt.
  bool long_timeout = timeout == nullptr || timeout->tv_sec > 0
      || timeout->tv_nsec > 3 * kInitNanos;
  static constexpr timespec kInitTimeSpec(NsToTimeSpec(kInitNanos));
  // First wait as we normally would, with just an added timeout, to avoid adding overhead in the
  // common brief wait case.
  res = syscall(SYS_futex,
                uaddr,
                FUTEX_WAIT_PRIVATE,
                val,
                long_timeout ? &kInitTimeSpec : timeout,
                nullptr,
                0);
  if (res == 0 || errno != ETIMEDOUT || !long_timeout) {
    // Yields EAGAIN if initially *uaddr != val, which is expected by caller.
    return res == 0 ? PALETTE_STATUS_OK : PALETTE_STATUS_CHECK_ERRNO;
  }
  int64_t requested_nanos =
      (timeout == nullptr ? std::numeric_limits<int64_t>::max() : TimeSpecToNs(*timeout));
  int64_t rem_nanos = requested_nanos - kInitNanos;
  uint32_t fake_pi_mutex;
  int my_niceness = getpriority(PRIO_PROCESS, 0);
  uint64_t start_nanotime = 0;
  // Then alternately yield to the holding thread using a "fake" pi futex, and wait for real.
  for (int64_t next_timeout = 2 * kInitNanos;; next_timeout *= 2) {
    bool blocked_by_low_priority = false;
    pid_t blocker_tid = atomic_load_explicit(blocker_hint, std::memory_order_relaxed);
    if (blocker_tid != 0) {
      errno = 0;
      int blocker_niceness = getpriority(PRIO_PROCESS, blocker_tid);
      if (blocker_niceness != -1 || errno == 0) {
        // Fake priority inheritance has a significant cost; only use it with a substantial
        // niceness difference.
        static constexpr int kNicenessThreshold = 3;
        blocked_by_low_priority = (blocker_niceness >= my_niceness + kNicenessThreshold);
      }
    }
    if (!blocked_by_low_priority) {
      // We could continue monitoring priorities. But in the interest of minimizing overhead, just
      // fall back to the standard futex implementation now.
      break;
    }
    if (rem_nanos < next_timeout) {
      break;
    }
    // `yield_time` is 1/4 of the time we waited so far. Hence we should not increase wait time by
    // too much beyond the time at which contention disappears.
    struct timespec yield_time = NsToTimeSpec(next_timeout / 8);
    struct timespec wait_time = NsToTimeSpec((next_timeout / 8) * 7);
    // Briefly wait for the other thread while elevating its priority.
    fake_pi_mutex = blocker_tid;
    res = syscall(SYS_futex, &fake_pi_mutex, FUTEX_LOCK_PI, 0, &yield_time, nullptr, 0);
    // Fake mutex is "held" by thread that doesn't know about us. Acquisition times out.
    // But we boost blocker_tid while we're waiting. We could do this with setpriority(), but that
    // would visibly alter getpriority() results, and thus potentially introduce races which we
    // avoid.
    DCHECK(res != 0);
    if (errno != ETIMEDOUT) {
      // Not necessarily wrong, since hint may have been wrong.
      LOG(WARNING) << "Unexpected FUTEX_LOCK_PI errno: " << strerror(errno);
    }
    errno = 0;
    {
      // val may have changed while we were yielding. If so, avoid a further system call.
      std::atomic_ref<uint32_t> uaddr_ref(*uaddr);
      if (uaddr_ref.load() != val) {
        return PALETTE_STATUS_OK;
      }
    }
    res = syscall(SYS_futex, uaddr, FUTEX_WAIT_PRIVATE, val, &wait_time, nullptr, 0);
    if (res == 0 || errno != ETIMEDOUT) {
      return res == 0 ? PALETTE_STATUS_OK : PALETTE_STATUS_CHECK_ERRNO;
    }

    timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    uint64_t current_time = TimeSpecToNs(now);
    if (start_nanotime == 0) {
      // Reconstruct a plausible start time no earlier than the real one. We initially avoided
      // that so as not to slow down the more common cases that don't get here.
      start_nanotime = current_time - kInitNanos - next_timeout;
      rem_nanos -= next_timeout;
    } else {
      uint64_t elapsed_time = current_time - start_nanotime;
      rem_nanos = requested_nanos - elapsed_time;
    }
  }
  struct timespec rem_timeout = NsToTimeSpec(rem_nanos);
  res = syscall(SYS_futex, uaddr, FUTEX_WAIT_PRIVATE, val, &rem_timeout, nullptr, 0);
  return res == 0 ? PALETTE_STATUS_OK : PALETTE_STATUS_CHECK_ERRNO;
}
