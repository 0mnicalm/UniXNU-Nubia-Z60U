// Compile on the host with a C++17 compiler. Optional stdin: one SystemOS LBA per line.
#include "../drivers/Nx721jUsbBlock/Nx721jReadAhead.h"
#include <cassert>
#include <cstdio>
#include <cstring>
using Cache = Nx721jReadAhead;
static unsigned char store[Cache::bytes * Cache::slots], buf[sizeof(store)];
static unsigned calls, last;
static int reader(uint64_t lba, unsigned n, void *out)
{
  ++calls;
  last = n;
  assert(n > 0 && n <= 16 && lba + n <= Cache::imageBlocks);
  for (unsigned i = 0; i < n; ++i)
    memset(static_cast<unsigned char *>(out) + i * Cache::bytes, (lba + i) % 251, Cache::bytes);
  return 0;
}
int main()
{
  Cache c;
  auto get = [&](uint64_t x, unsigned n = 1) {
    assert(!c.fetch(x, n, buf, reader));
    for (unsigned i = 0; i < n * Cache::bytes; ++i)
      assert(buf[i] == (x + i / Cache::bytes) % 251);
  };
  const auto a = Cache::first;
  get(a); get(a + 1); assert(last == 1 && calls == 2);
  c.data = store;
  get(a); assert(last == 1);
  get(a + 1); assert(last == 8);
  get(a + 8); assert(c.hits == 1 && calls == 4);
  get(a, 16); assert(last == 16);
  get(a - 1); get(a); assert(c.hits == 2);
  get(Cache::end - 3); get(Cache::end - 2); assert(last == 2);
  get(Cache::end - 1); get(Cache::end); assert(last == 1);
  c.invalidate();
  for (unsigned i = 0; i < 16; ++i) get(a + 2*i);
  get(a); get(a + 50);
  assert(c.lookup(a) < 16 && c.lookup(a + 2) == 16);
  assert(c.fetch(a + 51, 1, buf, [](uint64_t, unsigned n, void *p) {
    assert(n == 8); memset(p, 0, Cache::bytes); return -7;
  }) == -7);
  assert(c.lookup(a) == 16 && c.lookup(a + 51) == 16);
  get(a + 52); assert(last == 1);
  c = Cache{};
  c.data = store;
  get(a + 100); assert(last == 1);
  get(a + 101); assert(last == 8);
  for (uint64_t block = a + 102; block <= a + 108; ++block) get(block);
  get(a + 109); assert(last == 16);
  c = Cache{};
  c.data = store;
  unsigned input;
  while (scanf("%u", &input) == 1) get(input);
  printf("hits=%u misses=%u blocks=%u\n", c.hits, c.misses, c.fetched);
}
