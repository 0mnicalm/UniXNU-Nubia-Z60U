// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <stdint.h>

// The device gate serializes lookup, validated fills, and media retirement.
// Only the fixed 21H461 pair image has these SystemOS boundaries.
struct Nx721jReadAhead {
  static constexpr uint64_t first = 1484032;
  static constexpr uint64_t end = 2290432;
  static constexpr uint64_t imageBlocks = end + 5;
  static constexpr unsigned bytes = 4096;
  static constexpr unsigned slots = 16;
  static constexpr unsigned initialWindow = 8;
  static constexpr unsigned sequentialWindow = 16;
  static constexpr unsigned sequentialThreshold = 3;
  unsigned char *data = nullptr;
  uint64_t tags[slots] = {};
  uint64_t age[slots] = {};
  uint64_t tick = 0;
  uint64_t next = 0;
  unsigned sequentialRun = 0;
  unsigned hits = 0, misses = 0, fetched = 0;

  void invalidate()
  {
    for (unsigned i = 0; i < slots; ++i) tags[i] = age[i] = 0;
    next = tick = 0;
    sequentialRun = 0;
  }

  unsigned lookup(uint64_t block) const
  {
    for (unsigned i = 0; i < slots; ++i) {
      if (tags[i] == block) return i;
    }
    return slots;
  }

  // The first block of a fill is the requested block. The caller only
  // copies the requested bytes from staging to the I/O descriptor.
  template <class Reader>
  int fetch(uint64_t block, unsigned count, void *staging, Reader read)
  {
    if (!data || count != 1 || block < first || block >= end) {
      next = 0;
      sequentialRun = 0;
      return read(block, count, staging);
    }
    const bool sequential = block == next;
    sequentialRun = sequential ?
        (sequentialRun < sequentialThreshold ? sequentialRun + 1 : sequentialThreshold) : 1;
    next = block + 1;
    const unsigned slot = lookup(block);
    if (slot != slots) {
      ++hits;
      age[slot] = ++tick;
      __builtin_memcpy(staging, data + slot * bytes, bytes);
      return 0;
    }
    ++misses;
    const unsigned window = sequentialRun >= sequentialThreshold ? sequentialWindow : initialWindow;
    const unsigned n = !sequential ? 1U :
        (end - block < window ? static_cast<unsigned>(end - block) : window);
    const int result = read(block, n, staging);
    if (result != 0) {
      invalidate();
      return result;
    }
    fetched += n;
    for (unsigned j = 0; j < n; ++j) {
      unsigned pos = lookup(block + j);
      if (pos == slots) {
        pos = 0;
        for (unsigned k = 1; k < slots; ++k) {
          if (age[k] < age[pos]) pos = k;
        }
      }
      __builtin_memcpy(data + pos * bytes, static_cast<unsigned char *>(staging) + j * bytes, bytes);
      tags[pos] = block + j;
      age[pos] = ++tick;
    }
    return 0;
  }
};
