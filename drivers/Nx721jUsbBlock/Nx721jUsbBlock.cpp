// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "Nx721jUsbBlock.h"
#include "Nx721jUsbBlockTransport.h"
#include "Nx721jReadAhead.h"

#include <IOKit/IOCatalogue.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IORegistryEntry.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/storage/IOBlockStorageDevice.h>
#include <libkern/c++/OSArray.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSData.h>
#if defined(NX721J_NATIVE_AES_DELAYED)
#include <kern/thread.h>
#include <libkern/c++/OSNumber.h>
#endif
#include <libkern/c++/OSOrderedSet.h>
#include <libkern/c++/OSString.h>
#include <libkern/c++/OSSymbol.h>
#include <pexpert/pexpert.h>
#include <sys/vnode.h>

extern "C" uint32_t nx721j_apfs_match_trace();
extern "C" void nx721j_usb_apfs_user_publish(const char *devicePath);
extern "C" int nx721j_usb_apfs_user_result();
extern "C" int nx721j_usb_apfs_mount_errno(int *stage);
extern "C" unsigned nx721j_usb_root_phase();
extern "C" unsigned nx721j_usb_root_wait_result();
extern "C" void nx721j_usb_volume_seen();
extern "C" int nx721j_usb_apfs_user_progress(int *deviceAccess, int *mainReached);
extern "C" int nx721j_usb_apfs_user_log(char *log, int capacity);
extern "C" int nx721j_usb_apfs_user_thread_sample(char *info, char *stackLog, int capacity, int *stackLength);
extern "C" int nx721j_usb_apfs_image4_sample(char *log, int capacity);
extern "C" void nx113_report(char *, int);
extern "C" void nx120_report(char *, int);
extern "C" void nx125_live(char *, int);
extern "C" int nx157_trigger(void);
extern "C" int nx162_stop(void);
extern "C" int nx165_stop(void);
extern "C" int nx187_report(char *, int);
extern "C" const char *nx187_path(unsigned);
extern "C" void nx185_sample(unsigned);
extern "C" void nx182_early(char *, int);
extern "C" void nx175_usb(unsigned);
extern "C" void nx163_followup(char *, int);
extern "C" void nx160_checkpoint(char *, int);
extern "C" int nx123_compact(char *, int, unsigned);
extern "C" int nx128_sixth(char *, int);
extern "C" int nx721j_pair_check(const char *, const char *, char *, int, int, void (*)(void *, const char *), void *);
extern "C" int nx721j_usb_apfs_readonly_check(const char *devicePath, int osVolume, int preflight, int *mountStep,
                                             int *readError, int *unmountError,
                                             char *log, int *logLength);
#if defined(NX721J_NATIVE_AES_DELAYED)
extern "C" void nx721j_resources_trace_arm();
extern "C" unsigned nx_pair_read(unsigned, unsigned *, unsigned *, unsigned *);
extern "C" unsigned nx_pair_wait_snapshot(bool);
extern "C" void nx_pair_ack(unsigned, unsigned);
extern "C" void nx721j_resources_trace_disarm();
extern "C" uint64_t nx721j_resources_trace_read();
extern "C" const char *nx721j_resources_trace_candidate();
extern "C" uint64_t nx721j_native_aes_registration_read();
extern "C" unsigned nx721j_aes_wait_read(uint64_t *tid, uintptr_t *caller);
extern "C" uint64_t nx721j_native_aes_call_read(unsigned method);
extern "C" void nx721j_diag_bind(bool (*send)(void *, const void *, uint32_t), void *context);
extern "C" int nx721j_aes_exception_read(unsigned kind, char *message, unsigned capacity);
#endif

namespace {
constexpr UInt64 blockBytes = 4096;
constexpr UInt32 maxBlocksPerRead = 16;
constexpr IOByteCount stagingBytes = blockBytes * maxBlocksPerRead;
constexpr unsigned probeSeconds = 45;
constexpr unsigned userspaceProbeSeconds = 120;
constexpr unsigned probeIntervalSeconds = 5;
constexpr char apfsContentHint[] = "7C3457EF-0000-11AA-AA11-00306543ECAC";
constexpr UInt32 mountStatusTag = 0x4e580000;
constexpr UInt32 mountLogTag = 0x4e590000;
constexpr int mountLogCapacity = 240;
constexpr UInt32 mountAttempt = 34;
constexpr UInt32 userspaceReady = 35;
constexpr int mountCallbackStep = 8;
enum ProbePhase : UInt32 {
  kProbePublished = 1,
  kProbeReadCompleted,
  kProbeDetached,
  kProbeDetachPending,
  kProbeGptScheme,
  kProbeApfsPartition,
  kProbeApfsContainer,
  kProbeApfsVolume,
  kProbeApfsBsdName,
  kProbePartitionBsdName,
  kProbeApfsPersonality,
  kProbeApfsClassRegistered,
  kProbeHighBlockRequest = 28,
  kProbeInvalidBlockRequest,
  kProbeNonReadRequest,
  kProbeBlockIoFailed,
  kProbeApfsDevfsBlock,
  kProbeApfsMountPoint,
};
constexpr UInt64 mountPrerequisites = (1ULL << kProbeApfsDevfsBlock) | (1ULL << kProbeApfsMountPoint);
enum MountStage : UInt32 {
  kMountVolume = 1,
  kMountReadFile,
  kMountUnmount,
  kMountFailureStep,
  kMountLogLength,
  kMountUserspaceResult,
  kMountUserspaceExec,
  kMountUserspaceDeviceAccess,
  kMountUserspaceLogLength,
  kMountUserspaceMain,
  kMountUserspaceThreadSample,
  kMountUserspaceThreadStack,
  kMountUserspaceImage4,
  kMountUserspaceErrno,
  kMountUserspaceStage,
  kMountRootTimeline,
};

#if defined(NX721J_NATIVE_AES_DELAYED)
enum NativeAesMatchPhase : unsigned {
  kAesMatchQueued,
  kAesMatchWaiting,
  kAesMatchEntered,
  kAesMatchReturned,
  kAesMatchExpired,
};
enum NativeAesMatchGate : unsigned {
  kAesGateHold,
  kAesGateRelease,
  kAesGateCancel,
  kAesGatePaired,
};
unsigned aesMatchPhase = kAesMatchQueued;
unsigned aesMatchGate = kAesGateHold;
unsigned pairedEntryAck = 0;

void runNativeAesMatching(void *context, wait_result_t)
{
  auto *resources = static_cast<IOService *>(context);
  __atomic_store_n(&aesMatchPhase, kAesMatchWaiting, __ATOMIC_RELEASE);
  for (unsigned attempt = 0; attempt < 500 &&
      __atomic_load_n(&aesMatchGate, __ATOMIC_ACQUIRE) == kAesGateHold; ++attempt) {
    IOSleep(20);
  }
  const unsigned gate = __atomic_load_n(&aesMatchGate, __ATOMIC_ACQUIRE);
  if (gate == kAesGateRelease || gate == kAesGatePaired) {
    __atomic_store_n(&aesMatchPhase, kAesMatchEntered, __ATOMIC_RELEASE);
    if (gate == kAesGatePaired) {
      for (unsigned poll = 0; poll < 100; ++poll) {
        if (__atomic_load_n(&pairedEntryAck, __ATOMIC_ACQUIRE)) break;
        IOSleep(10);
      }
    }
    if (gate == kAesGateRelease) nx721j_resources_trace_arm();
    resources->registerService(kIOServiceAsynchronous);
    if (gate == kAesGateRelease) nx721j_resources_trace_disarm();
    __atomic_store_n(&aesMatchPhase, kAesMatchReturned, __ATOMIC_RELEASE);
  } else {
    __atomic_store_n(&aesMatchPhase, kAesMatchExpired, __ATOMIC_RELEASE);
  }
  resources->release();
  thread_terminate(current_thread());
}

OSArray *makeNativeAesPersonality()
{
  auto *drivers = OSArray::withCapacity(1);
  auto *entry = OSDictionary::withCapacity(4);
  auto *serviceClass = OSString::withCString("NativeAES");
  auto *providerClass = OSString::withCString("IOResources");
  auto *resource = OSString::withCString("IOBSD");
  auto *score = OSNumber::withNumber(1000ULL, 32);
  const bool prepared = drivers && entry && serviceClass && providerClass &&
      resource && score && entry->setObject("IOClass", serviceClass) &&
      entry->setObject("IOProviderClass", providerClass) &&
      entry->setObject("IOResourceMatch", resource) && entry->setObject("IOProbeScore", score) &&
      drivers->setObject(entry);
  if (score) score->release();
  if (resource) resource->release();
  if (providerClass) providerClass->release();
  if (serviceClass) serviceClass->release();
  if (entry) entry->release();
  if (!prepared && drivers) drivers->release();
  return prepared ? drivers : nullptr;
}

const char *startPairedAes()
{
  auto *resources = IOService::getResourceService();
  if (!resources || !resources->getProperty("IOBSD")) return "PAIR_AES no IOBSD";
  auto *drivers = makeNativeAesPersonality();
  if (!drivers) return "PAIR_AES personality failed";
  const bool added = gIOCatalogue && gIOCatalogue->addDrivers(drivers, false);
  drivers->release();
  if (!added) return "PAIR_AES catalogue rejected";
  thread_t worker = THREAD_NULL;
  resources->retain();
  if (kernel_thread_start(runNativeAesMatching, resources, &worker) != KERN_SUCCESS) {
    resources->release();
    return "PAIR_AES worker failed";
  }
  thread_deallocate(worker);
  return nullptr;
}

#endif

bool hasApfsPartitionPersonality(IOService *partition)
{
  if (!gIOCatalogue) {
    return false;
  }
  SInt32 generation = 0;
  auto *drivers = gIOCatalogue->findDrivers(partition, &generation);
  if (!drivers) {
    return false;
  }
  bool found = false;
  for (unsigned i = 0; !found && i < drivers->getCount(); ++i) {
    auto *personality = OSDynamicCast(OSDictionary, drivers->getObject(i));
    if (!personality) {
      continue;
    }
    auto *name = OSDynamicCast(OSString, personality->getObject("IOClass"));
    auto *properties = OSDynamicCast(OSArray, personality->getObject("IOPropertyMatch"));
    if (!name || !name->isEqualTo("AppleAPFSContainerScheme") || !properties) {
      continue;
    }
    for (unsigned j = 0; j < properties->getCount(); ++j) {
      auto *match = OSDynamicCast(OSDictionary, properties->getObject(j));
      auto *hint = match ? OSDynamicCast(OSString, match->getObject("Content Hint")) : nullptr;
      if (hint && hint->isEqualTo(apfsContentHint)) {
        found = true;
        break;
      }
    }
  }
  drivers->release();
  return found;
}

// Inventory only. Never choose a root by enumeration order or by BSD name.
struct PairSnapshot {
  char names[2][32];
  char uuids[2][48];
  unsigned count;
};

bool readPairSnapshot(IOService *device, PairSnapshot &sample)
{
  auto entries = IORegistryIterator::iterateOver(device, gIOServicePlane, kIORegistryIterateRecursively);
  if (!entries) {
    return false;
  }
  while (auto *entry = entries->getNextObject()) {
    if (!entry->metaCast("AppleAPFSVolume")) {
      continue;
    }
    auto *property = entry->copyProperty("BSD Name");
    auto *name = property ? OSDynamicCast(OSString, property) : nullptr;
    if (name && name->getLength() && name->getLength() < sizeof(sample.names[0]) &&
        (!sample.count || !name->isEqualTo(sample.names[0])) &&
        (sample.count < 2 || !name->isEqualTo(sample.names[1]))) {
      if (sample.count < 2) {
        const unsigned i = sample.count;
        snprintf(sample.names[i], sizeof(sample.names[i]), "%s", name->getCStringNoCopy());
        auto *id = entry->copyProperty("UUID");
        auto *uuid = id ? OSDynamicCast(OSString, id) : nullptr;
        if (uuid && uuid->getLength() == 36) {
          snprintf(sample.uuids[i], sizeof(sample.uuids[i]), "%s", uuid->getCStringNoCopy());
        }
        if (id) {
          id->release();
        }
      }
      ++sample.count;
    }
    if (property) {
      property->release();
    }
  }
  const bool valid = entries->isValid();
  entries->release();
  return valid;
}

UInt64 storageTopology(IOService *device, char (&devicePath)[64])
{
  UInt64 seen = 0;
  devicePath[0] = '\0';
  auto entries = IORegistryIterator::iterateOver(device, gIOServicePlane, kIORegistryIterateRecursively);
  if (!entries) {
    return seen;
  }
  while (auto *entry = entries->getNextObject()) {
    if (entry->metaCast("IOGUIDPartitionScheme")) {
      seen |= 1U << kProbeGptScheme;
    }
    if (entry->metaCast("IOMedia")) {
      if (auto *hint = entry->copyProperty("Content Hint")) {
        auto *type = OSDynamicCast(OSString, hint);
        if (type && type->isEqualTo(apfsContentHint)) {
          seen |= 1U << kProbeApfsPartition;
          if (auto *name = entry->copyProperty("BSD Name")) {
            seen |= 1U << kProbePartitionBsdName;
            name->release();
          }
          if (auto *partition = OSDynamicCast(IOService, entry)) {
            if (hasApfsPartitionPersonality(partition)) {
              seen |= 1U << kProbeApfsPersonality;
            }
          }
          if (auto *name = OSSymbol::withCString("AppleAPFSContainerScheme")) {
            if (OSMetaClass::getMetaClassWithName(name)) {
              seen |= 1U << kProbeApfsClassRegistered;
            }
            name->release();
          }
        }
        hint->release();
      }
    }
    if (entry->metaCast("AppleAPFSContainerScheme") || entry->metaCast("AppleAPFSContainer")) {
      seen |= 1U << kProbeApfsContainer;
    }
    if (entry->metaCast("AppleAPFSVolume")) {
      seen |= 1U << kProbeApfsVolume;
      if (auto *name = entry->copyProperty("BSD Name")) {
        seen |= 1U << kProbeApfsBsdName;
        auto *bsd = OSDynamicCast(OSString, name);
        if (!devicePath[0] && bsd && bsd->getLength() &&
            bsd->getLength() <= sizeof(devicePath) - sizeof("/dev/")) {
          snprintf(devicePath, sizeof(devicePath), "/dev/%s", bsd->getCStringNoCopy());
        }
        name->release();
      }
    }
  }
  const bool valid = entries->isValid();
  entries->release();
  if (!valid) {
    return nx721j_apfs_match_trace();
  }

  // Do not hold the USB I/O lock across VFS operations.
  if (devicePath[0]) {
    // IOKit can publish a BSD name before the root and devfs are usable.
    nx721j_usb_volume_seen();
    if (nx721j_usb_root_phase() != 4) {
      return seen | nx721j_apfs_match_trace();
    }
    auto ctx = vfs_context_current();
    vnode_t vnode = nullptr;
    if (vnode_lookup(devicePath, 0, &vnode, ctx) == 0) {
      if (vnode_vtype(vnode) == VBLK) {
        seen |= 1ULL << kProbeApfsDevfsBlock;
      }
      vnode_put(vnode);
    }
    constexpr int flags = VNODE_LOOKUP_NOFOLLOW | VNODE_LOOKUP_NOCROSSMOUNT;
    if (vnode_lookup("/mnt", flags, &vnode, ctx) == 0) {
      if (vnode_vtype(vnode) == VDIR && !vnode_mountedhere(vnode)) {
        seen |= 1ULL << kProbeApfsMountPoint;
      }
      vnode_put(vnode);
    }
  }
  return seen | nx721j_apfs_match_trace();
}
}

class Nx721jUsbBlock : public IOBlockStorageDevice {
  OSDeclareDefaultStructors(Nx721jUsbBlock)

  IOLock *gate = nullptr;
  void *staging = nullptr;
  Nx721jReadAhead cache;
  static_assert(stagingBytes == Nx721jReadAhead::slots * Nx721jReadAhead::bytes &&
                Nx721jReadAhead::sequentialWindow <= maxBlocksPerRead, "USB read-ahead size");
  Nx721jUsbReadBlocks *readBlocks = nullptr;
  void *context = nullptr;
  UInt64 capacity = 0;
  bool online = false;
  bool mediaChanged = false;
  bool completedRead = false;
  UInt32 requestTrace = 0;

  void traceRequest(ProbePhase phase)
  {
    __atomic_fetch_or(&requestTrace, 1U << phase, __ATOMIC_RELAXED);
  }

  // The caller holds gate and can retire the context after releasing it.
  void clearTransport()
  {
    cache.invalidate();
    mediaChanged |= online;
    online = false;
    readBlocks = nullptr;
    context = nullptr;
  }

public:
  bool configure(UInt64 blocks, Nx721jUsbReadBlocks *reader, void *readerContext)
  {
    if (!reader || !blocks || blocks > 0xffffffffULL) {
      return false;
    }
    gate = IOLockAlloc();
    staging = IOMalloc(stagingBytes);
    if (!gate || !staging) {
      return false;
    }
    int enabled = 0;
    if (blocks == Nx721jReadAhead::imageBlocks &&
        PE_parse_boot_argn("nx721j-readahead", &enabled, sizeof(enabled)) && enabled == 1) {
      cache.data = static_cast<unsigned char *>(IOMalloc(stagingBytes));
      if (!cache.data) return false;
    }
    capacity = blocks;
    readBlocks = reader;
    context = readerContext;
    return true;
  }

  bool start(IOService *provider) override
  {
    if (!gate || !readBlocks || !IOBlockStorageDevice::start(provider)) {
      return false;
    }
    IOLockLock(gate);
    online = true;
    IOLockUnlock(gate);
    registerService();
    return true;
  }

  void reportCache(Nx721jUsbBlockTransport &transport)
  {
    if (!cache.data) return;
    char text[128];
    IOLockLock(gate);
    const int length = snprintf(text, sizeof(text), "READAHEAD hits=%u misses=%u blocks=%u",
                                cache.hits, cache.misses, cache.fetched);
    IOLockUnlock(gate);
    if (length > 0 && static_cast<unsigned>(length) < sizeof(text))
      reportMountLog(transport, kMountRootTimeline, text, length);
  }

  void quiesce()
  {
    // Wait for the serialized transport call before retiring its context.
    IOLockLock(gate);
    clearTransport();
    IOLockUnlock(gate);
  }

  bool reportProbeProgress(Nx721jUsbBlockTransport &transport, UInt64 topology)
  {
    IOLockLock(gate);
    bool reported = online && transport.report(completedRead ? kProbeReadCompleted : kProbePublished);
    for (UInt32 phase = kProbeGptScheme; reported && phase <= kProbeApfsMountPoint; ++phase) {
      if (topology & (1ULL << phase)) {
        reported = transport.report(phase);
      }
    }
    if (!reported) {
      clearTransport();
    }
    IOLockUnlock(gate);
    return reported;
  }

  bool reportMountStatus(Nx721jUsbBlockTransport &transport, UInt32 status)
  {
    IOLockLock(gate);
    const bool reported = online && transport.report(status);
    if (!reported) {
      clearTransport();
    }
    IOLockUnlock(gate);
    return reported;
  }

  bool reportMountResult(Nx721jUsbBlockTransport &transport, MountStage stage, int value)
  {
    return reportMountStatus(transport, mountStatusTag | (stage << 8) | (static_cast<UInt32>(value) & 0xff));
  }

  bool reportMountLog(Nx721jUsbBlockTransport &transport, MountStage stage, const char *log, int length)
  {
    if (length < 0 || length > mountLogCapacity ||
        !reportMountResult(transport, stage, length)) {
      return false;
    }
    for (int i = 0; i < length; i += 2) {
      const UInt32 first = static_cast<UInt8>(log[i]);
      const UInt32 second = i + 1 < length ? static_cast<UInt8>(log[i + 1]) : 0;
      if (!reportMountStatus(transport, mountLogTag | (second << 8) | first)) {
        return false;
      }
    }
    return true;
  }

  UInt32 blockRequestTrace() const
  {
    return __atomic_load_n(&requestTrace, __ATOMIC_RELAXED);
  }

  bool observedRead()
  {
    IOLockLock(gate);
    const bool observed = completedRead;
    IOLockUnlock(gate);
    return observed;
  }

  void stop(IOService *provider) override
  {
    quiesce();
    IOBlockStorageDevice::stop(provider);
  }

  void free() override
  {
    if (cache.data) IOFree(cache.data, stagingBytes);
    if (staging) {
      IOFree(staging, stagingBytes);
    }
    if (gate) {
      IOLockFree(gate);
    }
    IOBlockStorageDevice::free();
  }

  IOReturn doEjectMedia() override { return kIOReturnUnsupported; }
  IOReturn doFormatMedia(UInt64) override { return kIOReturnNotWritable; }
  UInt32 doGetFormatCapacities(UInt64 *, UInt32) const override { return 0; }
  char *getVendorString() override { return const_cast<char *>("UniXNU"); }
  char *getProductString() override { return const_cast<char *>("NX721J USB SystemOS"); }
  char *getRevisionString() override { return const_cast<char *>("1.0"); }
  char *getAdditionalDeviceInfoString() override { return const_cast<char *>("Read-only USB image"); }
  IOReturn reportBlockSize(UInt64 *value) override { *value = blockBytes; return kIOReturnSuccess; }
  IOReturn reportMaxValidBlock(UInt64 *value) override { *value = capacity - 1; return kIOReturnSuccess; }
  IOReturn reportEjectability(bool *value) override { *value = false; return kIOReturnSuccess; }
  // The backing image is fixed for this device's lifetime. USB removal detaches the device itself.
  IOReturn reportRemovability(bool *value) override { *value = false; return kIOReturnSuccess; }
  IOReturn reportWriteProtection(bool *value) override { *value = true; return kIOReturnSuccess; }
  IOReturn getWriteCacheState(bool *value) override { *value = false; return kIOReturnSuccess; }
  IOReturn setWriteCacheState(bool) override { return kIOReturnUnsupported; }

  IOReturn reportMediaState(bool *present, bool *changed) override
  {
    IOLockLock(gate);
    *present = online;
    if (changed) {
      *changed = mediaChanged;
      mediaChanged = false;
    }
    IOLockUnlock(gate);
    return kIOReturnSuccess;
  }

  IOReturn doSynchronizeCache() override
  {
    IOLockLock(gate);
    const bool active = online;
    IOLockUnlock(gate);
    return active ? kIOReturnSuccess : kIOReturnNotReady;
  }

  IOReturn doSynchronize(UInt64, UInt64, IOStorageSynchronizeOptions) override
  {
    return doSynchronizeCache();
  }

  IOReturn doAsyncReadWrite(IOMemoryDescriptor *buffer, UInt64 block, UInt64 count,
                           IOStorageAttributes *, IOStorageCompletion *completion) override
  {
    // The host's GPT experiment places the APFS container at logical block 256.
    if (block >= 256 || count > 256 - block) {
      traceRequest(kProbeHighBlockRequest);
    }
    if (!buffer || !completion || !completion->action || !count ||
        block >= capacity || count > capacity - block ||
        buffer->getLength() < count * blockBytes) {
      traceRequest(kProbeInvalidBlockRequest);
      return kIOReturnBadArgument;
    }
    if (buffer->getDirection() != kIODirectionIn) {
      traceRequest(kProbeNonReadRequest);
      return kIOReturnNotWritable;
    }

    IOByteCount done = 0;
    IOLockLock(gate);
    IOReturn result = online ? kIOReturnSuccess : kIOReturnNotReady;
    while (result == kIOReturnSuccess && done < count * blockBytes) {
      const UInt64 completedBlocks = done / blockBytes;
      const UInt64 remaining = count - completedBlocks;
      const UInt32 burst = static_cast<UInt32>(remaining < maxBlocksPerRead ? remaining : maxBlocksPerRead);
      const IOByteCount length = burst * blockBytes;
      result = cache.fetch(block + completedBlocks, burst, staging,
          [this](uint64_t start, unsigned n, void *out) {
            return readBlocks(context, start, n, out);
          });
      if (result == kIOReturnNoDevice) {
        clearTransport();
      }
      if (result == kIOReturnSuccess) {
        const IOByteCount copied = buffer->writeBytes(done, staging, length);
        done += copied;
        if (copied != length) {
          result = kIOReturnIOError;
        }
      }
    }
    if (result == kIOReturnSuccess) {
      completedRead = true;
    } else {
      traceRequest(kProbeBlockIoFailed);
    }
    IOLockUnlock(gate);
    completion->action(completion->target, completion->parameter, result, done);
    return kIOReturnSuccess;
  }
};

OSDefineMetaClassAndStructors(Nx721jUsbBlock, IOBlockStorageDevice)

IOService *nx721j_usb_publish_block(IOService *provider, UInt64 blocks,
                                   Nx721jUsbReadBlocks *reader, void *context)
{
  if (!provider) {
    return nullptr;
  }
  auto *device = new Nx721jUsbBlock;
  if (!device) {
    return nullptr;
  }
  if (!device->init(nullptr) || !device->configure(blocks, reader, context) || !device->attach(provider)) {
    device->release();
    return nullptr;
  }
  if (!device->start(provider)) {
    device->detach(provider);
    device->release();
    return nullptr;
  }
  return device;
}

void nx721j_usb_quiesce_block(IOService *device)
{
  if (auto *block = OSDynamicCast(Nx721jUsbBlock, device)) {
    block->quiesce();
  }
}

static unsigned completedUsbBlocks;
static unsigned cacheWatch;
extern "C" unsigned nx131_watch(unsigned, unsigned, int *);
extern "C" unsigned nx132_map_site(int *);
extern "C" void nx144_report(char *, int, unsigned);
extern "C" void nx143_report(char *, int, unsigned);
extern "C" void nx141_report(char *, int, unsigned);
extern "C" void nx140_sources_report(char *, int);
extern "C" int nx135_console_result(unsigned *, unsigned *);

static IOReturn readUsbBlocks(void *context, UInt64 block, UInt32 count, void *destination)
{
  auto *transport = static_cast<Nx721jUsbBlockTransport *>(context);
  if (!transport->online) {
    return kIOReturnNoDevice;
  }
  nx175_usb(0);
  const bool received = transport->read(block, count, destination);
  nx175_usb(received ? 1U : 2U);
  if (received) {
    __atomic_fetch_add(&completedUsbBlocks, count, __ATOMIC_RELAXED);
    if (block == 2192314 && count == 7 && __atomic_load_n(&cacheWatch, __ATOMIC_ACQUIRE)) {
      if (!transport->report(0x4e5a0131)) return kIOReturnIOError;
    }
    return kIOReturnSuccess;
  }
  return transport->online ? kIOReturnIOError : kIOReturnNoDevice;
}

IOService *nx721j_usb_publish_transport(IOService *provider, Nx721jUsbBlockTransport *transport)
{
  if (!provider || !transport || !transport->open()) {
    return nullptr;
  }
  auto *device = nx721j_usb_publish_block(provider, transport->capacity, readUsbBlocks, transport);
  if (!device) {
    transport->online = false;
  }
  return device;
}

unsigned nx721j_usb_run_registration_probe(Nx721jUsbBlockTransport *transport)
{
  const auto *storage = static_cast<const OSMetaClass *>(&IOBlockStorageDevice::gMetaClass);
  const auto *block = static_cast<const OSMetaClass *>(&Nx721jUsbBlock::gMetaClass);
  if (storage->getClassSize() != sizeof(IOBlockStorageDevice) ||
      block->getClassSize() != sizeof(Nx721jUsbBlock)) {
    return 51;
  }
  const unsigned beforePublish = nx721j_usb_root_phase();
  auto *device = static_cast<Nx721jUsbBlock *>(
      nx721j_usb_publish_transport(IOService::getServiceRoot(), transport));
  const unsigned afterPublish = nx721j_usb_root_phase();
  if (!device) {
    return 52;
  }

  UInt64 reportedTopology = 0;
  int userspaceOption = 0;
  const bool userspace = PE_parse_boot_argn("nx721j-usb-userspace", &userspaceOption, sizeof(userspaceOption)) &&
                         userspaceOption == 1;
  int launchOption = 0;
  const bool launchProbe = userspace &&
      PE_parse_boot_argn("nx721j-usb-launch-probe", &launchOption, sizeof(launchOption)) && launchOption == 1;
  const unsigned sessionSeconds = userspace ? userspaceProbeSeconds : probeSeconds;
  bool reportedUserspaceReady = false;
  int userspaceResult = -1;
  const auto reportUserResult = [&](int result) {
    if (result == 3) {
      int stage = 0;
      const int error = nx721j_usb_apfs_mount_errno(&stage);
      if (!device->reportMountResult(*transport, kMountUserspaceStage, stage)) {
        return false;
      }
      // Send the mount diagnostic first, before PID 1 can exit during handoff.
      if (!device->reportMountResult(*transport, kMountUserspaceErrno,
                                     error < 0 ? 255 : (error > 253 ? 254 : error))) {
        return false;
      }
    }
    return device->reportMountResult(*transport, kMountUserspaceResult, result);
  };
  bool mountAttempted = false;
  int mountError = 0;
  int readError = 0;
  int unmountError = 0;
#if defined(NX721J_NATIVE_AES_DELAYED)
  bool aesRequested = false;
  bool aesMatchingStarted = false;
  const auto reportAes = [&](const char *message) {
    return device->reportMountLog(*transport, kMountUserspaceImage4, message, __builtin_strlen(message));
  };
  const auto reportPid1 = [&](const char *stage) {
    int access = 0;
    int main = 0;
    const int exec = nx721j_usb_apfs_user_progress(&access, &main);
    return reportAes(stage) &&
           device->reportMountResult(*transport, kMountUserspaceExec, exec) &&
           device->reportMountResult(*transport, kMountUserspaceMain, main) &&
           device->reportMountResult(*transport, kMountUserspaceDeviceAccess, access);
  };
#endif
  char devicePath[64];
  bool reportedVolume = false;
  unsigned reportedWait = 0;
  int pairOption = 0;
  const bool pairOnly = userspace && !launchProbe &&
      PE_parse_boot_argn("nx721j-root-pair", &pairOption, sizeof(pairOption)) && (pairOption >= 1 && pairOption <= 8);
  PairSnapshot inventory = {};
  bool pairSeen = false;
  if (pairOnly) {
    // Mode 1 remains inventory-only. Modes 2 through 5 reuse the empty md0 /mnt serially.
    unsigned lastCount = ~0U;
    for (unsigned poll = 0; poll < 400; ++poll) {
      PairSnapshot sample = {};
      if (readPairSnapshot(device, sample) && (sample.count != lastCount || poll == 399)) {
        char line[mountLogCapacity];
        const int length = snprintf(line, sizeof(line),
            "PAIR phase=%u wait=%u count=%u a=%s,%s b=%s,%s",
            nx721j_usb_root_phase(), nx721j_usb_root_wait_result(), sample.count,
            sample.names[0], sample.uuids[0], sample.names[1], sample.uuids[1]);
        if (length <= 0 || length >= mountLogCapacity ||
            !device->reportMountLog(*transport, kMountRootTimeline, line, length)) {
          break;
        }
        lastCount = sample.count;
        if (sample.count >= 2) {
          if (sample.count == 2) {
            inventory = sample;
            pairSeen = true;
            nx721j_usb_volume_seen();
          }
          break;
        }
      }
      IOSleep(100);
    }
  }
  if (pairOnly && pairOption >= 2 && pairSeen) {
    pairSeen = false;
    const char *ids[] = {"04769D26-2CA0-4825-B443-E2E5F88300F2",
                         "8846FE78-2910-4297-AF97-D59BB6F8FC16"};
    const auto same = [](const char *a, const char *b) {
      while (*a && *a == *b) { ++a; ++b; }
      return *a == *b;
    };
    const auto matches = [&](const PairSnapshot &snap, unsigned i, unsigned role) {
      return same(snap.uuids[i], ids[role]);
    };
    const unsigned os = matches(inventory, 0, 0) ? 0 : 1;
    const auto note = [&](const char *text) {
      return device->reportMountLog(*transport, kMountRootTimeline, text, static_cast<int>(__builtin_strlen(text)));
    };
    // Sample the same device-tree property used by IOGetApfsPrebootUUID.
    // Do not publish identifiers, alter properties or choose a fallback volume.
    const auto prebootSample = [&](unsigned stage) {
      char line[144];
      auto *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane);
      auto *obj = chosen ? chosen->copyProperty("apfs-preboot-uuid") : nullptr;
      auto *data = obj ? OSDynamicCast(OSData, obj) : nullptr;
      unsigned length = data ? data->getLength() : 0;
      const char *role = !chosen ? "no-chosen" : !obj ? "absent" : !data ? "not-data" : "invalid";
      if (length == 36 || length == 37) {
        const auto *raw = static_cast<const char *>(data->getBytesNoCopy());
        if (raw && (length == 36 || raw[36] == 0)) {
          char uuid[37] = {};
          bool valid = true;
          for (unsigned i = 0; i < 36; ++i) {
            char c = raw[i];
            if (c >= 'a' && c <= 'f') c = static_cast<char>(c - 'a' + 'A');
            const bool sep = i == 8 || i == 13 || i == 18 || i == 23;
            if (sep ? c != '-' : !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'))) valid = false;
            uuid[i] = c;
          }
          if (valid) role = same(uuid, ids[0]) ? "OS" : same(uuid, ids[1]) ? "SystemOS" : "other";
        }
      }
      snprintf(line, sizeof(line), "PREBOOT_DT stage=%u chosen=%u property=%u bytes=%u match=%s",
               stage, chosen ? 1U : 0U, obj ? 1U : 0U, length, role);
      if (obj) obj->release();
      if (chosen) chosen->release();
      return note(line);
    };
    if (pairOption == 8) prebootSample(1);
    if (!matches(inventory, os, 0) || !matches(inventory, 1 - os, 1)) {
      note("RO UUID mismatch");
    } else {
      unsigned verified = 0;
      for (unsigned role = 0; role < 2; ++role) {
        const unsigned index = role ? 1 - os : os;
        char path[64];
        snprintf(path, sizeof(path), "/dev/%s", inventory.names[index]);
        bool ready = false;
        for (unsigned poll = 0; poll < 600; ++poll) {
          if ((storageTopology(device, devicePath) & mountPrerequisites) == mountPrerequisites) {
            PairSnapshot current = {};
            if (readPairSnapshot(device, current) && current.count == 2) {
              for (unsigned i = 0; i < 2; ++i) {
                if (matches(current, i, role) &&
                    same(current.names[i], inventory.names[index])) {
                  vnode_t node = nullptr;
                  if (!vnode_lookup(path, VNODE_LOOKUP_NOFOLLOW, &node, vfs_context_current())) {
                    ready = vnode_vtype(node) == VBLK;
                    vnode_put(node);
                  }
                }
              }
            }
          }
          if (ready) break;
          IOSleep(100);
        }
        if (!ready) {
          note("RO devfs or mountpoint unavailable");
          break;
        }
        if (!note(role ? "RO SystemOS begin" : "RO OS begin")) break;
        char log[mountLogCapacity], result[144];
        int length = sizeof(log), step = 0, check = -1, detach = -1;
        const int level = pairOption >= 5 ? 3 : (pairOption == 4 ? 2 : (pairOption == 3 ? 1 : 0));
        const int err = nx721j_usb_apfs_readonly_check(path, role == 0, level, &step, &check, &detach, log, &length);
        snprintf(result, sizeof(result), "RO %s %s mount=%d step=%d plist=%d unmount=%d",
                 role ? "SystemOS" : "OS", path, err, step, check, detach);
        const bool sent = note(result);
        if (!err && detach) {
          // Never tear down a disk under a live mount. Keep serving until reboot.
          for (;;) IOSleep(1000);
        }
        if (!sent || (length && !device->reportMountLog(*transport, err ? kMountLogLength : kMountRootTimeline, log, length))) break;
        if (!err && !check) ++verified;
      }
      pairSeen = verified == 2;
      if (pairSeen && pairOption >= 6 && note("PAIRED begin")) {
        char outer[64], inner[64], summary[mountLogCapacity];
        snprintf(outer, sizeof(outer), "/dev/%s", inventory.names[os]);
        snprintf(inner, sizeof(inner), "/dev/%s", inventory.names[1 - os]);
        auto sampleServices = [&]() {
          const int length = nx721j_usb_apfs_image4_sample(summary, sizeof(summary));
          if (length > 0 && length < mountLogCapacity) {
            device->reportMountLog(*transport, kMountUserspaceImage4, summary, length);
          }
        };
        if (pairOption == 8) sampleServices();
        auto sampleThread = [&]() {
          char frames[mountLogCapacity];
          int used = 0;
          const int size = nx721j_usb_apfs_user_thread_sample(summary, frames, sizeof(summary), &used);
          device->reportMountLog(*transport, kMountUserspaceThreadSample, summary, size);
          if (size && used) device->reportMountLog(*transport, kMountUserspaceThreadStack, frames, used);
        };
        void (*observe)(void *, const char *) = nullptr;
        void *context = nullptr;
#if defined(NX721J_NATIVE_AES_DELAYED)
        auto watch = [&](const char *stage) {
          if (stage) {
            note(stage);
            return;
          }
          if (!note("PAIR_AES verified")) return;
          const char *failure = startPairedAes();
          if (!note(failure ? failure : "PAIR_AES worker created")) {
            __atomic_store_n(&aesMatchGate, kAesGateCancel, __ATOMIC_RELEASE);
            return;
          }
          unsigned phases[8] = {};
          unsigned previous = ~0U;
          unsigned previousWait = ~0U;
          unsigned matchedPolls = 0;
          bool released = false;
          char message[mountLogCapacity];
          bool secondSent = false;
          unsigned livePolls = 0;
          const auto reportDyld = [&](const char *point, unsigned index, bool afterAck) {
            char result[160];
            unsigned retries = afterAck && !matchedPolls ? 20 : 0;
            while (!nx123_compact(result, sizeof(result), index)) {
              if (!retries) {
                if (afterAck && matchedPolls) return true;
                snprintf(message, sizeof(message), "%s c%u=pending", point, index + 1);
                return !!note(message);
              }
              --retries;
              IOSleep(1);
            }
            nx125_live(summary, sizeof(summary));
            snprintf(message, sizeof(message), "%s %s %s", point, result, summary);
            if (afterAck) secondSent = true;
            return !!note(message);
          };
          unsigned lastBlocks = __atomic_load_n(&completedUsbBlocks, __ATOMIC_RELAXED);
          unsigned idlePolls = 0;
          unsigned mapAck = 0;
          int mapResult = 0;
          nx131_watch(1, 0, &mapResult);
          __atomic_store_n(&cacheWatch, 1U, __ATOMIC_RELEASE);
          for (unsigned poll = 0; poll < 7600; ++poll) {
            IOSleep(poll < 200 ? 10 : (poll < 400 ? 190 : 1000));
            const unsigned event = nx131_watch(1, 0, &mapResult);
            if (event > mapAck) {
              int lookup = -1;
              const unsigned site = nx132_map_site(&lookup);
              snprintf(message, sizeof(message), "MAP phase=%u rc=%d site=%u lookup=%d blocks=%u", event,
                       mapResult, site, lookup,
                       __atomic_load_n(&completedUsbBlocks, __ATOMIC_RELAXED));
              bool sent = note(message);
              if (sent && event == 2 && site == 2576) {
                nx140_sources_report(summary, sizeof(summary));
                if (summary[0]) sent = note(summary);
              }
              if (sent && event == 2) {
                nx141_report(summary, sizeof(summary), 2);
                sent = note(summary);
              }
              if (sent && event == 2) {
                nx143_report(summary, sizeof(summary), 2);
                sent = note(summary);
              }
              if (sent && event == 2) {
                nx144_report(summary, sizeof(summary), 2);
                sent = note(summary);
              }
              mapAck = event;
              nx131_watch(1, mapAck, &mapResult);
              if (!sent) return;
            }
            const unsigned worker = __atomic_load_n(&aesMatchPhase, __ATOMIC_ACQUIRE);
            if (worker != previous) {
              snprintf(message, sizeof(message), "PAIR_AES worker=%u", worker);
              if (!note(message)) return;
              previous = worker;
              if (worker == kAesMatchEntered) {
                __atomic_store_n(&pairedEntryAck, 1U, __ATOMIC_RELEASE);
              }
            }
            const unsigned waiting = nx_pair_wait_snapshot(false);
            if (waiting != previousWait) {
              snprintf(message, sizeof(message), "PAIR_AES wait=%u", waiting);
              if (!note(message)) return;
              previousWait = waiting;
              if (waiting == 3) {
                nx128_sixth(summary, sizeof(summary));
                snprintf(message, sizeof(message), "PRE_ACK %s", summary);
                if (!note(message)) return;
              }
              if (waiting >= 2) nx_pair_wait_snapshot(true);
              if (waiting == 3) {
                for (unsigned retry = 0; retry < 20; ++retry) {
                  if (nx128_sixth(summary, sizeof(summary))) break;
                  IOSleep(1);
                }
                nx128_sixth(summary, sizeof(summary));
                snprintf(message, sizeof(message), "ACK_PATH %s", summary);
                // Preserve ACK_PATH while prioritizing the later open snapshot.
                unsigned waits = 0;
                int trigger = nx157_trigger();
                while (!trigger && waits < 8) {
                  IOSleep(1);
                  ++waits;
                  trigger = nx157_trigger();
                }
                nx144_report(summary, sizeof(summary), 0);
                char first[mountLogCapacity];
                snprintf(first, sizeof(first), "W%d/%u %s", trigger, waits, summary);
                if (summary[0] == 'O' && __builtin_strlen(first) > 16) first[16] = 0;
                if (!note(first)) return;
                // Recheck after the first transfer before spending any extra wait.
                unsigned lateWaits = 0;
                int lateTrigger = nx157_trigger();
                while (!lateTrigger && lateWaits < 4) {
                  IOSleep(1);
                  ++lateWaits;
                  lateTrigger = nx157_trigger();
                }
                nx144_report(summary, sizeof(summary), 0);
                char late[mountLogCapacity];
                snprintf(late, sizeof(late), "L%d%u%s", lateTrigger, lateWaits, summary);
                // Reserve the next fragment for open 135. Keep exit reasons intact.
                if (summary[0] == 'O' && __builtin_strlen(late) > 16) late[16] = 0;
                if (!note(late)) return;
                for (unsigned retry = 0; retry < 2 && !nx162_stop(); ++retry) IOSleep(1);
                nx160_checkpoint(summary, sizeof(summary));
                if (!note(summary)) return;
                for (unsigned retry = 0; retry < 4 && !nx165_stop(); ++retry) IOSleep(1);
                nx182_early(summary, sizeof(summary));
                if (!note(summary)) return;
                for (unsigned retry = 0; retry < 12 && !nx165_stop(); ++retry) {
                  IOSleep(1);
                  if (retry == 3 || retry == 7) nx185_sample(retry / 4);
                }
                int paths = nx187_report(summary, sizeof(summary));
                if (!paths) nx163_followup(summary, sizeof(summary));
                // The first followup may be the final USB transfer. Keep the
                // initial Q snapshot, but prioritize a newly completed stat.
                char earlyCall[9] = {};
                if (!paths && summary[0] == 'Q') {
                  __builtin_memcpy(earlyCall, summary, 8);
                  for (unsigned i = 0; i < 8 && !paths; ++i) {
                    IOSleep(1);
                    paths = nx187_report(summary, sizeof(summary));
                  }
                  if (!paths) __builtin_memcpy(summary, earlyCall, sizeof(earlyCall));
                }
                // A disconnect can leave only the first eight bytes on the host.
                if (paths && summary[0] == 'T' && __builtin_strlen(summary) > 8) {
                  const char *firstPath = nx187_path(0);
                  if (!firstPath) return;
                  size_t length = __builtin_strlen(firstPath);
                  char previous[9] = {};
                  constexpr char suffix[] = "c/swift/iphoneos";
                  constexpr size_t tail = sizeof(suffix) - 1;
                  if (length > tail && !__builtin_memcmp(firstPath + length - tail, suffix, tail)) {
                    size_t width = length - tail >= 8 ? 8 : length - tail;
                    __builtin_memcpy(previous, firstPath + length - tail - width, width);
                    if (!note(previous)) return;
                  } else if (!note("new-tail")) return;
                }
                if (summary[0] == 'J' && __builtin_strlen(summary) > 8 && summary[8] == ':') {
                  summary[8] = 0;
                  if (!note(summary) || !note(summary + 9)) return;
                } else if (!note(summary)) return;
                for (int i = 0; i < paths; ++i) {
                  const char *path = nx187_path(i);
                  if (!path) return;
                  snprintf(summary, sizeof(summary), "stat%d=%s", i, path);
                  if (!note(summary)) return;
                }
                if (earlyCall[0]) {
                  if (paths) {
                    if (!note(earlyCall)) return;
                  } else {
                    nx163_followup(summary, sizeof(summary));
                    char lateCall[32];
                    snprintf(lateCall, sizeof(lateCall), "late=%.16s", summary);
                    if (!note(lateCall)) return;
                  }
                }
                char check[160];
                bool haveCheck = nx123_compact(check, sizeof(check), 1);
                if (!note(haveCheck ? check : "c2=pending")) return;
                if (!haveCheck && nx123_compact(check, sizeof(check), 1)) {
                  if (!note(check)) return;
                }
                if (!note(message)) return;
                nx141_report(summary, sizeof(summary), 0);
                if (!note(summary)) return;
                nx143_report(summary, sizeof(summary), 0);
                if (!note(summary)) return;
              }
            }
            if (waiting == 3 && !secondSent && !reportDyld("POST_ACK", 1, true)) return;
            if (!failure && !released && worker == kAesMatchWaiting) {
              if (!reportDyld("PRE_RELEASE", 0, false)) {
                __atomic_store_n(&aesMatchGate, kAesGateCancel, __ATOMIC_RELEASE);
                return;
              }
              __atomic_store_n(&aesMatchGate, kAesGatePaired, __ATOMIC_RELEASE);
              released = true;
              if (!note("PAIR_AES worker released")) return;
            }
            for (unsigned index = 0; index < 8; ++index) {
              unsigned method = 0, selector = 0, status = 0;
              const unsigned phase = nx_pair_read(index, &method, &selector, &status);
              if (!phase || phase == phases[index]) continue;
              snprintf(message, sizeof(message),
                       "PAIR_AES call=%u method=%u selector=%u phase=%u status=%08x",
                       index, method, selector, phase, status);
              if (!note(message)) return;
              phases[index] = phase;
              nx_pair_ack(index, phase);
            }
            if (waiting == 3) ++matchedPolls;
            if (secondSent && (++livePolls == 2 || livePolls == 6 || livePolls == 21)) {
              nx125_live(summary, sizeof(summary));
              snprintf(message, sizeof(message), "POST_CHECK poll=%u %s", livePolls, summary);
              if (!note(message)) return;
            }
            if (livePolls == 21 || (!secondSent && matchedPolls == 100 && waiting == 3)) {
              unsigned chunks = 0;
              unsigned stages = 0;
              const int ignition = nx135_console_result(&chunks, &stages);
              snprintf(message, sizeof(message), "PID1_CONSOLE chunks=%u ignite_rc=%d stages=%u", chunks, ignition, stages);
              if (!note(message)) return;
              sampleThread();
              if (!note("Early PID 1 sample returned")) return;
              if (!prebootSample(2)) return;
              nx144_report(summary, sizeof(summary), 1);
              if (!note(summary)) return;
              nx143_report(summary, sizeof(summary), 1);
              if (!note(summary)) return;
              nx141_report(summary, sizeof(summary), 1);
              if (!note(summary)) return;
              nx120_report(summary, sizeof(summary));
              if (!note(summary)) return;
            }
            if (poll >= 399) {
              const unsigned blocks = __atomic_load_n(&completedUsbBlocks, __ATOMIC_RELAXED);
              idlePolls = blocks == lastBlocks ? idlePolls + 1 : 0;
              lastBlocks = blocks;
            }
            if ((poll < 400 && poll % 100 == 99) || (poll >= 400 && poll % 15 == 9)) {
              nx125_live(summary, sizeof(summary));
              snprintf(message, sizeof(message), "CACHE blocks=%u idle=%u %s",
                       __atomic_load_n(&completedUsbBlocks, __ATOMIC_RELAXED), idlePolls, summary);
              if (!note(message)) return;
            }
            if (idlePolls >= 60) break;
          }
          note("AES monitor complete");
        };
        if (pairOption == 8) {
          observe = [](void *opaque, const char *stage) { (*static_cast<decltype(watch) *>(opaque))(stage); };
          context = &watch;
        }
#endif
        const int mounted = nx721j_pair_check(outer, inner, summary, sizeof(summary),
            pairOption == 8 ? 2 : (pairOption == 7 ? 1 : 0), observe, context);
        __atomic_store_n(&cacheWatch, 0U, __ATOMIC_RELEASE);
        int unusedResult = 0;
        nx131_watch(0, 0, &unusedResult);
        note(summary);
        if (pairOption == 8) {
          nx113_report(summary, sizeof(summary));
          note(summary);
          sampleThread();
          sampleServices();
        }
        if (mounted) {
          for (;;) IOSleep(1000);
        }
      }
    }
  }
  for (unsigned elapsed = 0; !pairOnly && elapsed < sessionSeconds; elapsed += probeIntervalSeconds) {
    const UInt64 topology = storageTopology(device, devicePath) | device->blockRequestTrace();
    const unsigned waitResult = nx721j_usb_root_wait_result();
    if (launchProbe && (!elapsed || (!reportedVolume && devicePath[0]) || reportedWait != waitResult)) {
      char summary[144];
      const int length = snprintf(summary, sizeof(summary),
          "USB publish=%u->%u topology=%u wait=%u volume=%s", beforePublish, afterPublish,
          nx721j_usb_root_phase(), waitResult, devicePath[0] ? devicePath : "pending");
      if (length <= 0 || static_cast<size_t>(length) >= sizeof(summary) ||
          !device->reportMountLog(*transport, kMountRootTimeline, summary, length)) {
        break;
      }
      reportedVolume = devicePath[0] != 0;
      reportedWait = waitResult;
    }
    if (!device->reportProbeProgress(*transport, topology & ~reportedTopology)) {
      break;
    }
    reportedTopology |= topology;
    const bool ready = (topology & mountPrerequisites) == mountPrerequisites;
#if defined(NX721J_NATIVE_AES_DELAYED)
    if (launchProbe && ready && !aesRequested) {
      if (!reportAes("NativeAES personality build requested")) {
        break;
      }
      aesRequested = true;
      if (auto *drivers = makeNativeAesPersonality()) {
        if (!reportAes("NativeAES personality built, adding without matching")) {
          drivers->release();
          break;
        }
        const bool added = gIOCatalogue && gIOCatalogue->addDrivers(drivers, false);
        drivers->release();
        if (!reportAes(added ? "NativeAES catalogue entry added without matching" :
            "NativeAES catalogue entry rejected")) {
          break;
        }
        if (added) {
          auto *resources = IOService::getResourceService();
          if (resources && resources->getProperty("IOBSD")) {
            if (!reportAes("NativeAES matching worker requested")) {
              break;
            }
            thread_t worker = THREAD_NULL;
            resources->retain();
            if (kernel_thread_start(runNativeAesMatching, resources, &worker) == KERN_SUCCESS) {
              const bool reportedCreation = reportAes("NativeAES matching worker creation returned");
              thread_deallocate(worker);
              aesMatchingStarted = true;
              if (!reportedCreation) {
                __atomic_store_n(&aesMatchGate, kAesGateCancel, __ATOMIC_RELEASE);
                break;
              }
            } else {
              resources->release();
              if (!reportAes("NativeAES matching worker creation failed")) {
                break;
              }
            }
            if (aesMatchingStarted) {
              static constexpr const char *heartbeats[] = {
                "NativeAES USB heartbeat, matching worker queued",
                "NativeAES USB heartbeat, matching worker waiting for release",
                "NativeAES USB heartbeat, matching call entered",
                "NativeAES USB heartbeat, matching call returned",
                "NativeAES USB heartbeat, matching worker exited without trigger",
              };
              // Sample outside IOKit before making further registry queries.
              bool heartbeatOk = true;
              for (unsigned beat = 0; beat < 2; ++beat) {
                const unsigned phase = __atomic_load_n(&aesMatchPhase, __ATOMIC_ACQUIRE);
                heartbeatOk = reportAes(heartbeats[phase]);
                if (!heartbeatOk) {
                  break;
                }
                IOSleep(1000);
              }
              if (!heartbeatOk || !reportAes("NativeAES USB heartbeat complete, releasing matching worker")) {
                __atomic_store_n(&aesMatchGate, kAesGateCancel, __ATOMIC_RELEASE);
                break;
              }
              nx721j_diag_bind(transport->send, transport->context);
              __atomic_store_n(&aesMatchGate, kAesGateRelease, __ATOMIC_RELEASE);
              static constexpr const char *registrationStages[] = {
                "IOResources registerService not observed",
                "IOResources registerService entered",
                "IOResources registry membership confirmed",
                "IOResources platform adjustment returned",
                "IOResources platform actions installed",
                "IOResources sleep actions installed, entering matching",
                "IOResources startMatching before arbitration",
                "IOResources startMatching after arbitration",
                "IOResources scheduling asynchronous matching job",
                "IOResources matching job allocation returned",
                "IOResources matching job initialized",
                "IOResources matching job queue lock acquired",
                "IOResources matching job insertion returned",
                "IOResources matching job queue lock released",
                "IOResources creating matching config thread",
                "IOResources matching config thread creation returned",
                "IOResources signaling matching job semaphore",
                "IOResources matching job semaphore signal returned",
                "IOResources matching config thread dequeued job",
                "IOResources doServiceMatch returned",
                "IOResources matching job allocation or initialization failed",
                "IOResources config thread about to call doServiceMatch",
                "IOResources doServiceMatch entered",
                "IOResources before first IOCatalogue findDrivers",
                "IOResources first IOCatalogue findDrivers returned",
                "IOResources first matching arbitration released",
                "IOResources first matching notifications returned",
                "IOResources probing first matching candidates",
                "IOResources first candidate probe returned",
                "IOResources matching loop finished",
                "IOResources final matching notifications returned",
                "IOResources probeCandidates entered",
                "IOResources candidate queue traversal starting",
                "IOResources invoking candidate notifier",
                "IOResources candidate notifier returned",
                "IOResources handling candidate driver personality",
                "IOResources checking candidate module",
                "IOResources candidate module check returned",
                "IOResources allocating candidate driver class",
                "IOResources candidate driver class allocation returned",
                "IOResources calling candidate driver probe",
                "IOResources candidate driver probe returned",
                "IOResources calling candidate driver start",
                "IOResources candidate driver start returned",
                "IOResources startCandidate entered",
                nullptr, // The first candidate's class-name checkpoint.
                "IOResources candidate user-server lookup returned",
                "IOResources attaching candidate driver",
                "IOResources candidate driver attach succeeded",
                "IOResources candidate driver attach failed",
                "IOResources invoking candidate driver start method",
                "IOResources candidate driver start method returned true",
                "IOResources candidate driver start method returned false",
                "IOResources unused checkpoint",
                "NativeAES entered start",
                "NativeAES CBC functions unavailable",
                "NativeAES calling base IOService start",
                "NativeAES base IOService start failed",
                "NativeAES known-answer test started",
                "NativeAES known-answer test failed",
                "NativeAES known-answer test passed",
                "NativeAES software-key property call returned",
                "NativeAES calling registerService",
                "NativeAES registerService returned",
              };
              static_assert(sizeof(registrationStages) / sizeof(registrationStages[0]) == 64,
                            "IOResources checkpoint labels must cover the complete trace mask");
              static constexpr const char *nativeRegistrationStages[] = {
                "NativeAES IOService registerService entered",
                "NativeAES is outside the service registry",
                "NativeAES service registry membership confirmed",
                "NativeAES rejected by Platform Expert",
                "NativeAES Platform Expert adjustment returned",
                "NativeAES platform actions installed",
                "NativeAES calling startMatching",
                "NativeAES startMatching entered",
                "NativeAES startMatching arbitration released",
                "NativeAES startMatching waking existing match",
                "NativeAES startMatching submitting asynchronous job",
                "NativeAES asynchronous job submission returned",
                "NativeAES startMatching running synchronous match",
                "NativeAES synchronous match returned",
                "NativeAES startMatching returned from dispatch",
                "NativeAES matching job initialized",
                "NativeAES matching config thread dequeued job",
                "NativeAES matching config thread returned from doServiceMatch",
                "NativeAES matching config thread calling doServiceMatch",
                "NativeAES doServiceMatch entered",
                "NativeAES calling IOCatalogue findDrivers",
                "NativeAES IOCatalogue findDrivers returned",
                "NativeAES dispatching first publish notifications",
                "NativeAES first publish notifications returned",
                "NativeAES probing matching candidates",
                "NativeAES candidate probing returned",
                "NativeAES marked matched in IOKit",
                "NativeAES dispatching matched notifications",
                "NativeAES matched notifications returned",
                "NativeAES first-match notifications returned",
                "NativeAES doServiceMatch cleanup finished",
                "NativeAES invoking IOAESAccelerator waiter callback",
                "NativeAES IOAESAccelerator waiter callback returned",
                "IOAESAccelerator wait obtained NativeAES, holding caller return",
                "IOAESAccelerator returning NativeAES to caller",
              };
              static_assert(sizeof(nativeRegistrationStages) / sizeof(nativeRegistrationStages[0]) == 35,
                            "NativeAES registration labels must match the recorded checkpoints");
              const auto reportStages = [&](uint64_t stages, uint64_t &reported, const auto &labels) {
                for (unsigned stage = 0; stage < sizeof(labels) / sizeof(labels[0]); ++stage) {
                  const uint64_t bit = 1ULL << stage;
                  if ((stages & bit) && !(reported & bit)) {
                    const char *message = labels[stage];
                    if (!reportAes(message ? message : nx721j_resources_trace_candidate())) {
                      return false;
                    }
                  }
                }
                reported = stages;
                return true;
              };
              uint64_t reportedStages = 0;
              uint64_t reportedNativeStages = 0;
              unsigned reportedWaitPhase = 0;
              uint64_t reportedCalls[2] = {};
              unsigned reportedExceptions = 0;
              for (unsigned sample = 0; sample < 620; ++sample) {
                for (unsigned kind = 0; kind < 3; ++kind) {
                  const unsigned bit = 1U << kind;
                  char message[128];
                  if (!(reportedExceptions & bit) &&
                      nx721j_aes_exception_read(kind, message, sizeof(message)) > 0) {
                    if (!reportAes(message)) {
                      heartbeatOk = false;
                      break;
                    }
                    reportedExceptions |= bit;
                  }
                }
                if (!heartbeatOk) {
                  break;
                }
                uint64_t waitTid = 0;
                uintptr_t waitCaller = 0;
                const unsigned waitPhase = nx721j_aes_wait_read(&waitTid, &waitCaller);
                if (waitPhase != reportedWaitPhase) {
                  char message[112];
                  snprintf(message, sizeof(message),
                           "IOAESAccelerator wait phase=%u tid=%llu caller=0x%llx",
                           waitPhase, static_cast<unsigned long long>(waitTid),
                           static_cast<unsigned long long>(waitCaller));
                  if (!reportAes(message)) {
                    heartbeatOk = false;
                    break;
                  }
                  reportedWaitPhase = waitPhase;
                }
                for (unsigned method = 0; method < 2; ++method) {
                  const uint64_t call = nx721j_native_aes_call_read(method);
                  if (call != reportedCalls[method]) {
                    char message[112];
                    snprintf(message, sizeof(message), "NativeAES waiter call %s phase=%u status=0x%08x",
                             method == 0 ? "descriptor" : "address",
                             static_cast<unsigned>(call >> 32), static_cast<unsigned>(call));
                    if (!reportAes(message)) {
                      heartbeatOk = false;
                      break;
                    }
                    reportedCalls[method] = call;
                  }
                }
                if (!heartbeatOk) {
                  break;
                }
                if (!reportStages(nx721j_resources_trace_read(), reportedStages, registrationStages) ||
                    !reportStages(nx721j_native_aes_registration_read(), reportedNativeStages,
                                  nativeRegistrationStages)) {
                  heartbeatOk = false;
                  break;
                }
                if (sample % 10 == 0) {
                  const unsigned phase = __atomic_load_n(&aesMatchPhase, __ATOMIC_ACQUIRE);
                  if (!reportAes(heartbeats[phase])) {
                    heartbeatOk = false;
                    break;
                  }
                }
                IOSleep(100);
              }
              if (!heartbeatOk) {
                break;
              }
            }
          } else if (!reportAes("NativeAES matching skipped, IOBSD resource unavailable")) {
            break;
          }
        }
      } else if (!reportAes("NativeAES personality build failed")) {
        break;
      }
    }
#endif
    if (userspace && ready && !reportedUserspaceReady) {
      if (!device->reportMountStatus(*transport, userspaceReady)) {
        break;
      }
      reportedUserspaceReady = true;
      if (launchProbe) {
#if defined(NX721J_NATIVE_AES_DELAYED)
        if (!reportPid1("PID 1 before APFS device publication")) {
          break;
        }
#endif
        nx721j_usb_apfs_user_publish(devicePath);
#if defined(NX721J_NATIVE_AES_DELAYED)
        if (!reportPid1("PID 1 after APFS device publication")) {
          break;
        }
#endif
      }
    }
    if (launchProbe && userspaceResult < 0) {
      userspaceResult = nx721j_usb_apfs_user_result();
      if (userspaceResult >= 0 &&
          !reportUserResult(userspaceResult)) {
        break;
      }
    }
    if (!userspace && ready && !mountAttempted) {
      if (!device->reportMountStatus(*transport, mountAttempt)) {
        break;
      }
      mountAttempted = true;
      int mountStep = 0;
      char mountLog[mountLogCapacity];
      int mountLogLength = sizeof(mountLog);
      mountError = nx721j_usb_apfs_readonly_check(devicePath, 0, 0, &mountStep, &readError, &unmountError,
                                                mountLog, &mountLogLength);
      if (!device->reportMountResult(*transport, kMountVolume, mountError) ||
          (mountError &&
           (!device->reportMountResult(*transport, kMountFailureStep, mountStep) ||
            (mountStep == mountCallbackStep &&
             !device->reportMountLog(*transport, kMountLogLength, mountLog, mountLogLength)))) ||
          (!mountError &&
           (!device->reportMountResult(*transport, kMountReadFile, readError) ||
            !device->reportMountResult(*transport, kMountUnmount, unmountError)))) {
        break;
      }
    }
#if defined(NX721J_NATIVE_AES_DELAYED)
    if (launchProbe && reportedUserspaceReady && userspaceResult < 0 &&
        !reportPid1("PID 1 awaiting APFS mount result")) {
      break;
    }
#endif
    IOSleep(probeIntervalSeconds * 1000);
  }
  if (launchProbe && userspaceResult < 0) {
    // Include a result submitted during the final sleep before the deadline.
    userspaceResult = nx721j_usb_apfs_user_result();
    if (reportUserResult(userspaceResult) &&
        userspaceResult < 0) {
      int deviceAccess = 0;
      int mainReached = 0;
      const int execResult = nx721j_usb_apfs_user_progress(&deviceAccess, &mainReached);
      if (device->reportMountResult(*transport, kMountUserspaceExec, execResult) &&
          device->reportMountResult(*transport, kMountUserspaceMain, mainReached) &&
          device->reportMountResult(*transport, kMountUserspaceDeviceAccess, deviceAccess) &&
          execResult == 0) {
        char log[mountLogCapacity];
        char stackLog[mountLogCapacity];
        int stackLength = 0;
        const int sampleLength = nx721j_usb_apfs_user_thread_sample(log, stackLog, sizeof(log), &stackLength);
        if (device->reportMountLog(*transport, kMountUserspaceThreadSample, log, sampleLength) &&
            (!sampleLength || device->reportMountLog(*transport, kMountUserspaceThreadStack, stackLog, stackLength))) {
          const int image4Length = nx721j_usb_apfs_image4_sample(log, sizeof(log));
          if (device->reportMountLog(*transport, kMountUserspaceImage4, log, image4Length)) {
            const int length = nx721j_usb_apfs_user_log(log, sizeof(log));
            device->reportMountLog(*transport, kMountUserspaceLogLength, log, length);
          }
        }
      }
    }
  }
#if defined(NX721J_NATIVE_AES_DELAYED)
  if (aesMatchingStarted) {
    nx721j_diag_bind(nullptr, nullptr);
  }
#endif
  device->reportCache(*transport);
  device->quiesce();
  const bool read = device->observedRead();
  const bool terminationRequested = device->terminate();
  if (terminationRequested) {
    for (unsigned attempt = 0; attempt < 30 && device->getProvider(); ++attempt) {
      IOSleep(100);
    }
  }
  const bool detached = device->getProvider() == nullptr;
  transport->report(detached ? kProbeDetached : kProbeDetachPending);
  const bool closed = transport->close();
  device->release();
  if (!detached) {
    return 53;
  }
  if (!read) {
    return 54;
  }
  if (pairOnly) {
    return pairSeen ? (closed ? 0 : 55) : 58;
  }
  if (userspace ? !reportedUserspaceReady : (!mountAttempted || mountError || readError || unmountError)) {
    return 56;
  }
  if (launchProbe && userspaceResult != 0) {
    return 57;
  }
  return closed ? 0 : 55;
}
