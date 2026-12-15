// SPDX-License-Identifier: GPL-3.0-only
// The HCI hook follows IntelBTPatcher (OpenIntelWireless/IntelBluetoothFirmware, GPLv3),
// the page hook follows BlueToolFixup (acidanthera/BrcmPatchRAM).
//
// Separate Lilu plugin: lets bluetoothd use extended LE advertising on a third-party
// controller. It only patches a process in memory, and does nothing without its boot
// flag. See docs/HOW-IT-WORKS.md. Nothing on disk changes.
#include <Headers/kern_api.hpp>
#include <Headers/kern_user.hpp>
#include <Headers/kern_util.hpp>
#include <Headers/plugin_start.hpp>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/usb/IOUSBHostDevice.h>
#include <kern/clock.h>
#include <kern/thread_call.h>
#include <mach/mach_time.h>
#include <sys/vnode.h>
#include <sys/sysctl.h>
#include "BTLEAdvPatches.hpp"
#include "BTLEAdvHci.hpp"
#include "BTLEAdvVerify.hpp"
#include "BTLEAdvAdvLog.hpp"
#include "BTLEAdvKcSymbol.hpp"
#include "BTLEAdvIrk.hpp"
#include "BTLEAdvSwIrk.hpp"

// Patches bluetoothd's pages as they're validated, the same way BlueToolFixup does.
// Lilu's onProcLoad route was tried first and didn't apply to this process.
static mach_vm_address_t orig_cs_validate {};
// bluetoothd pages validated again while still patched, given their original bytes for the check (#62).
static uint32_t revalidations {};
static bool patchScanning {};
// Experimental, off by default: -btleadvnodupfilter turns bluetoothd's scan duplicate filter off.
static bool patchDuplicateFilter {};
// Experimental, off by default: -btleadvlocalkeys makes bluetoothd read paired LE devices' keys from the local System
// keychain instead of the synced one it can't reach here (Instant Hotspot; BTLEAdvPatches.hpp localKeys).
// localKeysPages counts the bluetoothd pages that got the patch (BTLEAdvLocalKeys).
static bool patchLocalKeys {};
static uint32_t localKeysPages {};
// Experimental, off by default: -btleadvirklist gives the controller the paired devices' IRKs (BTLEAdvIrk.hpp).
// irkPages counts bluetoothd pages patched with the irkList set (BTLEAdvIrkPatches, 0: this bluetoothd isn't one it
// knows). The translation state is atomic: written by the command thread, read on the USB workloop.
static bool patchIrkList {};
static bool patchSwIrk {};
static BTLEAdv::SwIrkTable swIrkTable {};
static uint32_t swIrkResolved {}, swIrkFalAdds {}, swIrkConnRewrites {};
// -btleadvhfpcodec: enable WBS (mSBC), UWBS (AAC-ELD), and UWBSStereo in bluetoothd and
// swallow Broadcom-only HFP VSCs (0xFC7E / 0xFC1C) before they reach Intel 8087:0AAA.
static bool patchHfpCodec {};
static uint32_t hfpCodecPages {}, hfpBm3AltPatched {}, hfpVscHandled {}, scoCount {};
static int hfpScoLock {};
static uint32_t hfpScoBlocked {};
SYSCTL_INT(_kern, OID_AUTO, btleadv_hfp_lock,
           CTLFLAG_RW | CTLFLAG_ANYBODY | CTLFLAG_LOCKED,
           &hfpScoLock, 0, "Block Bluetooth HFP SCO setup when 1");
static void *scoInPipe {};
static mach_vm_address_t orig_pipe_isoc_io {};
static uint32_t scoInPipes {}, scoInPkts96 {}, scoOutPkts60 {};
struct ScoReframerState {
    uint8_t hciHdr[3] {};
    uint8_t hciHdrGot {};
    uint8_t hciNeed {};
    uint8_t hciGot {};
    uint8_t lastH0 {};
    uint8_t lastH1 {};
    bool active96 {};
    bool synced {};
    uint8_t lastSeq {};
    uint8_t rxBuf[1024] {};
    uint32_t rxLen {};
    uint8_t outBuf[1024] {};
    uint32_t outLen {};
};
static ScoReframerState scoReframer {};
static void *scoOutPipe {};
static uint32_t scoOutPipes {};
static uint16_t hfpVscQueue[8] {};
static uint8_t hfpVscHead {}, hfpVscTail {}, hfpVscCount {};
static bool patchIrkPauseAcl {};
static bool irkPausedForAcl {};
static bool classicAclPending {};
static uint16_t classicAclHandle {};
static uint8_t savedScanEnable[9] {};
static bool haveSavedScan {};
static uint8_t savedAdvEnable[32] {};
static size_t savedAdvLen {};
static uint32_t irkAclPauses {}, irkAclResumes {};
static bool scoScanPaused {};
static uint16_t activeScoHandle {};
static uint32_t scoScanPauses {}, scoScanResumes {};
static thread_call_t aclResumeCall {};
static void *aclResumeThat {};
static IOService *aclResumeProvider {};
static StandardUSB::DeviceRequest aclResumeRequest {};
static uint32_t aclResumeTimeout {};
static uint32_t irkPages {};
static uint32_t irkAdds {}, irkRemoves {}, irkClears {}, irkUnknown {}, irkSkippedZero {}, irkSendFailures {};
static uint32_t irkPrivacySent {}, irkResolutionSent {};
static uint32_t irkMarkers {}, irkMarkersRewritten {}, irkMarkersExpired {};
static BTLEAdv::IrkMarkerQueue irkQueue {};           // answers owed to bluetoothd, oldest first (under lengthLock)
static uint32_t irkRefusedSeen {}, irkMissedSeen {};
static uint64_t irkMarkerSinceNs {};                   // when the oldest pending one went out
static bool irkResolutionOn {};                  // LE Set Address Resolution Enable(1) sent since the last reset
static int32_t irkLastAddStatus = -1, irkLastPrivacyStatus = -1, irkLastResolutionStatus = -1;   // the controller's own answers
static constexpr uint64_t kIrkMarkerExpiryNs = 2000000000ULL;

// The original bytes of every bluetoothd page a kext patched, for APFS's integrity check (BTLEAdvVerify.hpp, #62).
// This hook sees BlueToolFixup's patches too when it runs outside BlueToolFixup's, that is when BTLEAdvFixup loads
// after BlueToolFixup. pagesLock, a mutex, guards patchedPages, pageScratch and the bluetoothd vnode; it's held
// across the validation of one bluetoothd page, never across an allocation, a registry write or the check itself.
static BTLEAdv::PatchedPages *patchedPages {};
static uint8_t *pageScratch {};
static IOLock *pagesLock {};
static vnode_t bluetoothdVnode {};
static uint32_t bluetoothdVid {};
static thread_call_t publishCall {};

static void patched_cs_validate_page(vnode_t vp, memory_object_t pager, memory_object_offset_t page_offset,
                                     const void *data, int *validated_p, int *tainted_p, int *nx_p) {
    char path[PATH_MAX];
    int pathlen = PATH_MAX;
    if (vn_getpath(vp, path, &pathlen) != 0 || LIKELY(strcmp(path, "/usr/sbin/bluetoothd") != 0)) {
        FunctionCast(patched_cs_validate_page, orig_cs_validate)(vp, pager, page_offset, data, validated_p, tainted_p, nx_p);
        return;
    }
    // The page as it came from disk, before any hook in the chain changes it.
    const bool keep = data && patchedPages && pageScratch && pagesLock;
    // A page validated again while it still holds its patches (#62, "Code Signature Invalid"): it gets its original
    // bytes back for the check, and its patches again after it.
    const BTLEAdv::PatchedPage *again = nullptr;
    if (keep) {
        IOLockLock(pagesLock);
        if (bluetoothdVnode == vp && bluetoothdVid == vnode_vid(vp))
            again = BTLEAdv::patchedPageAt(*patchedPages, page_offset, static_cast<const uint8_t *>(data));
        if (again) {
            memcpy(const_cast<void *>(data), again->original, PAGE_SIZE);
            __atomic_add_fetch(&revalidations, 1, __ATOMIC_RELAXED);
        }
        memcpy(pageScratch, data, PAGE_SIZE);
    }
    FunctionCast(patched_cs_validate_page, orig_cs_validate)(vp, pager, page_offset, data, validated_p, tainted_p, nx_p);
    // Each set only matches its own bluetoothd build; on any other build nothing changes.
    if (data)
        for (const auto &patch : BTLEAdv::kPatches)
            if ((!patch.scanningOnly || patchScanning) && (!patch.dupFilter || patchDuplicateFilter) &&
                (!patch.localKeys || patchLocalKeys) && (!patch.irkList || patchIrkList) &&
                KernelPatcher::findAndReplace(const_cast<void *>(data), PAGE_SIZE, patch.find, patch.size,
                                              patch.replace, patch.size)) {
                if (patch.localKeys)
                    __atomic_add_fetch(&localKeysPages, 1, __ATOMIC_RELAXED);
                if (patch.irkList)
                    __atomic_add_fetch(&irkPages, 1, __ATOMIC_RELAXED);
            }
    if (patchHfpCodec && data) {
        auto *p = static_cast<uint8_t *>(const_cast<void *>(data));
        static const uint8_t retTrue[3] {0xb0, 0x01, 0xc3}; // movb $1, %al; retq
        static const uint8_t sigWbs[16] {
            0x55,0x48,0x89,0xe5,0xe8,0x31,0xfd,0x01,0x00,0x8b,0x88,0x34,0x03,0x00,0x00,0x8d
        };
        static const uint8_t sigUwbs[16] {
            0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x48,0x83,0xec,0x20,0xe8,0xde,0xfc,0x01,0x00
        };
        static const uint8_t sigBm3Alt[21] {
            0x45,0x31,0xff,0x80,0xfa,0x03,0x41,0x0f,0x94,0xc7,0x48,0x8b,0x06,
            0x42,0x8d,0x34,0x7d,0x02,0x00,0x00,0x00
        };
        static const uint8_t sigAlt2[7] {0x45,0x00,0xff,0x41,0x80,0xc7,0x02};
        static const uint8_t repAlt1[8] {0xbe,0x02,0x00,0x00,0x00,0x44,0x29,0xfe};
        static const uint8_t repAlt2[7] {0x41,0xf6,0xdf,0x41,0x80,0xc7,0x02};
        uint32_t applied = 0;
        for (size_t off = 0; off + sizeof(sigWbs) <= PAGE_SIZE; ++off) {
            if (memcmp(p + off, sigWbs, sizeof(sigWbs)) == 0) {
                memcpy(p + off, retTrue, sizeof(retTrue));
                applied++;
                break;
            }
        }
        for (size_t off = 0; off + sizeof(sigUwbs) <= PAGE_SIZE; ++off) {
            if (memcmp(p + off, sigUwbs, sizeof(sigUwbs)) == 0) {
                memcpy(p + off, retTrue, sizeof(retTrue));
                applied++;
                break;
            }
        }
        if (applied > 0)
            __atomic_add_fetch(&hfpCodecPages, applied, __ATOMIC_RELAXED);
        for (size_t off = 0; off + 0x26 + sizeof(sigAlt2) <= PAGE_SIZE; ++off) {
            if (memcmp(p + off, sigBm3Alt, sizeof(sigBm3Alt)) == 0 &&
                memcmp(p + off + 0x26, sigAlt2, sizeof(sigAlt2)) == 0) {
                memcpy(p + off + 0x0d, repAlt1, sizeof(repAlt1));
                memcpy(p + off + 0x26, repAlt2, sizeof(repAlt2));
                __atomic_add_fetch(&hfpBm3AltPatched, 1, __ATOMIC_RELAXED);
                break;
            }
        }
    }
    if (!keep)
        return;
    // Every recorded patch back, BlueToolFixup's included when its hook isn't in this chain. Only after a validation
    // that passed: a page that failed keeps the bytes it was checked with.
    if (again && validated_p && *validated_p && !(tainted_p && *tainted_p))
        memcpy(const_cast<void *>(data), again->patched, PAGE_SIZE);
    // A new vnode for the file has its own pages: the old records don't apply to it.
    const uint32_t vid = vnode_vid(vp);
    if (bluetoothdVnode != vp || bluetoothdVid != vid) {
        patchedPages->count = 0;
        bluetoothdVnode = vp;
        bluetoothdVid = vid;
    }
    const bool added = BTLEAdv::recordPatchedPage(*patchedPages, page_offset, pageScratch, static_cast<const uint8_t *>(data));
    IOLockUnlock(pagesLock);
    if (added && publishCall)
        thread_call_enter(publishCall);
}

// bluetoothd talks to the controller over USB control requests. Commands it doesn't send in
// the required order are added here, after the command they depend on. Their completion
// events reach bluetoothd as unmatched, as they already do for IntelBTPatcher's command.
static mach_vm_address_t orig_device_request {};
// deviceRequest runs on many threads at once. hciState is only read or changed with hciLock held,
// never across a USB call, and belongs to the one controller in hciOwner.
static BTLEAdv::State hciState {};
static IOLock *hciLock {};
static void *hciOwner {};
// An added command never waits longer than this, even when the caller's request had no timeout.
static constexpr uint32_t kExtraTimeoutMS = 1000;

// The LE Data Length Change fix (OpenIntelWireless#514) needs the controller's interrupt IN pipe,
// which is only reachable through IOUSBHostPipe: the pipe is remembered when it's created.
static mach_vm_address_t orig_pipe_io {};
static mach_vm_address_t orig_init_pipe {};
static mach_vm_address_t orig_init_pipe_config {};
static void *interruptPipe {};
// Written when a command goes out (any thread) and read when an interrupt read is submitted or completes
// (the USB workloop). lengthLock is a spinlock held only around the table itself: never across a USB
// call, an allocation or a registry write. Taken after hciLock when both are needed, never before.
// Entries are per connection handle and expire after 2 s (audit BT03; this also bounds BT02's window).
static BTLEAdv::DataLengthState lengthState {};
static IOSimpleLock *lengthLock {};
static uint32_t lengthRewrites {}, lengthFailures {}, lengthExpiredSeen {}, lengthAbortsSeen {};
static uint32_t bumpCounter(uint32_t &counter) { return __atomic_add_fetch(&counter, 1, __ATOMIC_RELAXED); }
static uint64_t nowNanoseconds() {
    uint64_t now = 0;
    absolutetime_to_nanoseconds(mach_absolute_time(), &now);
    return now;
}
// Asynchronous originals the added commands were sent beside (audit P-R06), so testers' reports show
// whether that case happens before anything is changed for it.
static uint32_t asyncSeen {};
// Interrupt IN pipes of the Intel controller seen being created.
static uint32_t eventPipes {};

static IOReturn patched_device_request(void *that, IOService *provider, StandardUSB::DeviceRequest &request, void *data,
                                       IOMemoryDescriptor *descriptor, unsigned int &length,
                                       IOUSBHostCompletion *completion, uint32_t timeout);

// Evidence for tests, in the I/O Registry root. Set only on rare events, in thread context.
static uint32_t extraCommands {}, setAddresses {}, extraFailures {}, enableAddresses {};
static BTLEAdv::PrivacyStats privacyStats {};   // under hciLock
static bool privacyChanged {};
// -btleadvlog, or itlawdlsched with bit 2 (ForbiddenItlwm's diagnostics): advertising parameters and enables as
// bluetoothd sends them (BTLEAdvAdvLog.hpp; BTLEAdvAdvSets, BTLEAdvAdvLog). Read-only; under hciLock.
static bool advLogOn {};
static BTLEAdv::AdvLog advLog {};
static void publishAdvLog();
static void noteHook(const char *key, uint32_t value) {
    IORegistryEntry::getRegistryRoot()->setProperty(key, value, 32);
}

// APFS's check of file data read from disk (#62). For bluetoothd's file, when the block being checked holds a
// page as the patches left it, the check gets a copy with that page's original bytes; the pages themselves keep
// their patches. Every other file, and every other kind of call, goes straight through.
// decmpfs calls the filesystem's function through the vnode's operation table (the kernel inlines VNOP_VERIFY
// there), so the hook is on APFS's apfs_vnop_verify, which takes the arguments as one struct.
struct VerifyArgs {
    void *desc;
    vnode_t vp;
    off_t foffset;
    uint8_t *buf;
    size_t bufsize;
    size_t *verifyBlockSize;
    void **verifyContext;
    int flags;
    vfs_context_t context;
#if !defined(BTLEADV_SEQUOIA) && !defined(BTLEADV_SONOMA) && !defined(BTLEADV_VENTURA)
    void *verifyKind;   // from macOS 26 (22H730's VNOP_VERIFY passes the Sonoma layout)
#endif
};
static mach_vm_address_t orig_apfs_verify {};
static uint32_t verifyRescues {}, verifyRescueFailures {};

// #121: _apfs_vnop_verify's address, found in the Boot KC's symbol table when Lilu's patcher loads
// (BTLEAdvKcSymbol.hpp). Without keepsyms=1 the kernel frees that table about a second into boot, at about the time
// APFS loads, so a lookup by name on APFS's load event can read freed memory (Lilu faulted at boot on one Mac).
// Found early, the hook is routed by address and needs no lookup then. BTLEAdvVerifyLookup is the early lookup's
// result (1 found, other values as BTLEAdv::KcLookup). With keepsyms=1, BTLEAdvVerifyLookupMatch is 1 when Lilu's
// own lookup on APFS's load gives the same address.
static bool apfsHookWanted {}, keepSymbols {};
static mach_vm_address_t apfsVerifyAddress {};
static const uint8_t *readRunningKC(void *, uint64_t addr, uint64_t) {
    return reinterpret_cast<const uint8_t *>(addr);
}
static void findApfsVerify() {
    uint32_t result = BTLEAdv::KcNoHeader;
    MachInfo *kc = MachInfo::create();
    if (kc) {
        const mach_vm_address_t base = kc->findKernelBase();
        MachInfo::deleter(kc);
        uint64_t value = 0;
        if (base)
            result = BTLEAdv::kcFindSymbol(nullptr, readRunningKC, base, "com.apple.filesystems.apfs",
                                           "_apfs_vnop_verify", value);
        if (result == BTLEAdv::KcFound)
            apfsVerifyAddress = value;
    }
    if (result != BTLEAdv::KcFound)
        SYSLOG("btleadv", "integrity check: _apfs_vnop_verify not found in the Boot KC (%u)", result);
    noteHook("BTLEAdvVerifyLookup", result);
}

static int patched_apfs_verify(VerifyArgs *args) {
    // Only checks of file data: no flags, or the filesystem's own context (VNODE_VERIFY_WITH_CONTEXT).
    if (LIKELY(!args || args->vp != bluetoothdVnode) || !args->buf || !args->bufsize || args->foffset < 0 ||
        (args->flags & ~2) || !pagesLock)
        return FunctionCast(patched_apfs_verify, orig_apfs_verify)(args);
    IOLockLock(pagesLock);
    const bool needed = args->vp == bluetoothdVnode && vnode_vid(args->vp) == bluetoothdVid &&
                        BTLEAdv::holdsPatchedBytes(*patchedPages, uint64_t(args->foffset), args->buf, args->bufsize);
    IOLockUnlock(pagesLock);
    if (!needed)
        return FunctionCast(patched_apfs_verify, orig_apfs_verify)(args);
    uint8_t *copy = static_cast<uint8_t *>(IOMalloc(args->bufsize));
    int error;
    if (copy) {
        memcpy(copy, args->buf, args->bufsize);
        IOLockLock(pagesLock);
        BTLEAdv::restoreOriginalBytes(*patchedPages, uint64_t(args->foffset), copy, args->bufsize);
        IOLockUnlock(pagesLock);
        VerifyArgs copied = *args;
        copied.buf = copy;
        error = FunctionCast(patched_apfs_verify, orig_apfs_verify)(&copied);
        IOFree(copy, args->bufsize);
    } else {
        error = FunctionCast(patched_apfs_verify, orig_apfs_verify)(args);
    }
    bumpCounter(copy && !error ? verifyRescues : verifyRescueFailures);
    if (publishCall)
        thread_call_enter(publishCall);
    return error;
}

// Registry keys for the above, written from a thread call: the hooks run where a registry write isn't safe.
static void publishVerify(thread_call_param_t, thread_call_param_t) {
    uint32_t count = 0, full = 0;
    IOLockLock(pagesLock);
    count = uint32_t(patchedPages->count);
    full = patchedPages->full;
    IOLockUnlock(pagesLock);
    noteHook("BTLEAdvPatchedPages", count);
    noteHook("BTLEAdvPatchedPagesFull", full);
    noteHook("BTLEAdvVerifyRescues", __atomic_load_n(&verifyRescues, __ATOMIC_RELAXED));
    noteHook("BTLEAdvVerifyRevalidations", __atomic_load_n(&revalidations, __ATOMIC_RELAXED));
    noteHook("BTLEAdvVerifyRescueFailures", __atomic_load_n(&verifyRescueFailures, __ATOMIC_RELAXED));
    if (patchLocalKeys)
        noteHook("BTLEAdvLocalKeys", __atomic_load_n(&localKeysPages, __ATOMIC_RELAXED));
    if (patchIrkList) {
        noteHook("BTLEAdvIrkPatches", __atomic_load_n(&irkPages, __ATOMIC_RELAXED));
        noteHook("BTLEAdvIrkLastAddStatus", uint32_t(__atomic_load_n(&irkLastAddStatus, __ATOMIC_RELAXED)));
        noteHook("BTLEAdvIrkPrivacyStatus", uint32_t(__atomic_load_n(&irkLastPrivacyStatus, __ATOMIC_RELAXED)));
        noteHook("BTLEAdvIrkResolutionStatus", uint32_t(__atomic_load_n(&irkLastResolutionStatus, __ATOMIC_RELAXED)));
    }
    if (patchHfpCodec) {
        noteHook("BTLEAdvHfpCodecPages", __atomic_load_n(&hfpCodecPages, __ATOMIC_RELAXED));
        noteHook("BTLEAdvHfpBm3AltPatched", __atomic_load_n(&hfpBm3AltPatched, __ATOMIC_RELAXED));
    }
}

// Intel's vendor ID is also on hubs and other devices. Without the controller's product name, it
// must at least be a wireless controller (USB class 0xE0).
static bool isIntelBluetooth(void *that) {
    auto *device = static_cast<IORegistryEntry *>(that);
    auto *vendor = OSDynamicCast(OSNumber, device->getProperty("idVendor"));
    if (!vendor || vendor->unsigned32BitValue() != 0x8087)
        return false;
    if (auto *name = OSDynamicCast(OSString, device->getProperty("USB Product Name")))
        return name->isEqualTo("Bluetooth USB Host Controller");
    auto *deviceClass = OSDynamicCast(OSNumber, device->getProperty("bDeviceClass"));
    return deviceClass && deviceClass->unsigned32BitValue() == 0xE0;
}

static IOReturn sendExtra(void *that, IOService *provider, const StandardUSB::DeviceRequest &request,
                          const uint8_t *bytes, size_t size, uint32_t timeout) {
    auto *extra = IOBufferMemoryDescriptor::withBytes(bytes, size, kIODirectionOut);
    if (!extra)
        return kIOReturnNoMemory;
    StandardUSB::DeviceRequest extraRequest = request;
    extraRequest.wLength = uint16_t(size);
    unsigned int extraLength = uint32_t(size);
    // Synchronous (no completion), so bounded: a stalled controller can't hold the thread forever.
    const uint32_t extraTimeout = timeout == 0 || timeout > kExtraTimeoutMS ? kExtraTimeoutMS : timeout;
    IOReturn result = extra->prepare(kIODirectionOut);
    if (result == kIOReturnSuccess) {
        result = FunctionCast(patched_device_request, orig_device_request)(that, provider, extraRequest, nullptr, extra,
                                                                           extraLength, nullptr, extraTimeout);
        extra->complete(kIODirectionOut);
    }
    extra->release();
    return result;
}

static IOReturn setResolutionClean(void *that, IOService *provider, const StandardUSB::DeviceRequest &request,
                                   uint32_t timeout, bool enable) {
    uint8_t scanCopy[9] = {};
    bool restoreScan = false;
    uint8_t advCopy[32] = {};
    size_t advLen = 0;
    if (hciLock) {
        IOLockLock(hciLock);
        restoreScan = haveSavedScan;
        if (restoreScan)
            lilu_os_memcpy(scanCopy, savedScanEnable, sizeof(scanCopy));
        advLen = savedAdvLen;
        if (advLen >= 5 && advLen <= sizeof(advCopy))
            lilu_os_memcpy(advCopy, savedAdvEnable, advLen);
        else
            advLen = 0;
        IOLockUnlock(hciLock);
    }
    (void)sendExtra(that, provider, request, BTLEAdv::kScanDisable, sizeof(BTLEAdv::kScanDisable), timeout);
    (void)sendExtra(that, provider, request, BTLEAdv::kAdvDisableAll, sizeof(BTLEAdv::kAdvDisableAll), timeout);
    IOSleep(5);
    const uint8_t *cmd = enable ? BTLEAdv::kIrkEnable : BTLEAdv::kIrkDisable;
    const IOReturn res = sendExtra(that, provider, request, cmd, 4, timeout);
    IOSleep(5);
    if (restoreScan)
        (void)sendExtra(that, provider, request, scanCopy, sizeof(scanCopy), timeout);
    if (advLen >= 5)
        (void)sendExtra(that, provider, request, advCopy, advLen, timeout);
    return res;
}

static void runAclResume(thread_call_param_t, thread_call_param_t) {
    if (!__atomic_exchange_n(&irkPausedForAcl, false, __ATOMIC_RELAXED))
        return;
    void *that = nullptr;
    IOService *provider = nullptr;
    StandardUSB::DeviceRequest request {};
    uint32_t timeout = 0;
    if (hciLock) {
        IOLockLock(hciLock);
        that = aclResumeThat;
        provider = aclResumeProvider;
        request = aclResumeRequest;
        timeout = aclResumeTimeout;
        IOLockUnlock(hciLock);
    }
    if (!that)
        return;
    if (setResolutionClean(that, provider, request, timeout, true) == kIOReturnSuccess) {
        __atomic_store_n(&irkResolutionOn, true, __ATOMIC_RELAXED);
        noteHook("BTLEAdvIrkAclResumes", bumpCounter(irkAclResumes));
    }
}

// Per set: requested interval range (ms), primary channel map (bits 37/38/39), TX power (dBm, 127 = no preference),
// primary PHY, enabled now, enable/disable counts. Then the last 16 commands: uptime ms, P (parameters: max interval
// ms, channels, TX power) or E/D (enable/disable, handle 255 = all sets, duration in 10 ms units).
static void publishAdvLog() {
    BTLEAdv::AdvLog copy;
    IOLockLock(hciLock);
    copy = advLog;
    IOLockUnlock(hciLock);
    char sets[600];
    size_t used = size_t(snprintf(sets, sizeof(sets), "params %u, enables %u, malformed %u:", copy.paramsSeen,
                                  copy.enablesSeen, copy.malformed));
    for (unsigned h = 0; h < BTLEAdv::kAdvLogSets && used < sizeof(sets); ++h) {
        const BTLEAdv::AdvSetParams &x = copy.sets[h];
        if (!x.known)
            continue;
        used += size_t(snprintf(sets + used, sizeof(sets) - used,
                                " h%u props 0x%x int %u.%u-%u.%u ms ch 0x%x tx %d phy %u %s (en %u dis %u);", h,
                                x.properties, x.intervalMin * 625 / 1000, (x.intervalMin * 625 / 100) % 10,
                                x.intervalMax * 625 / 1000, (x.intervalMax * 625 / 100) % 10, x.channelMap,
                                int(x.txPower), x.primaryPhy, x.enabled ? "on" : "off", x.enables, x.disables));
    }
    IORegistryEntry::getRegistryRoot()->setProperty("BTLEAdvAdvSets", sets);
    char ring[900];
    used = 0;
    const uint32_t total = copy.ringNext < BTLEAdv::kAdvLogRing ? copy.ringNext : BTLEAdv::kAdvLogRing;
    const uint32_t show = total < 16 ? total : 16;
    ring[0] = 0;
    for (uint32_t k = 0; k < show && used < sizeof(ring); ++k) {
        const BTLEAdv::AdvLogEntry &e = copy.ring[(copy.ringNext - show + k) % BTLEAdv::kAdvLogRing];
        if (e.kind == 'P')
            used += size_t(snprintf(ring + used, sizeof(ring) - used, " %u P h%u %u.%u ms ch 0x%x tx %d;", e.ms,
                                    e.handle, e.intervalMs10 / 10, e.intervalMs10 % 10, e.channelMap, int(e.txPower)));
        else
            used += size_t(snprintf(ring + used, sizeof(ring) - used, " %u %c h%u d%u;", e.ms, e.kind, e.handle,
                                    e.intervalMs10));
    }
    IORegistryEntry::getRegistryRoot()->setProperty("BTLEAdvAdvLog", ring);
}

// -btleadvirklist: bluetoothd's 0xFCE9 IRK command (BTLEAdvIrk.hpp). Preceding standard commands go out first,
// from this thread (LE Add Resolving List and, on the first add, LE Set Privacy Mode = Device Privacy Mode); then
// bluetoothd's own request carries the final real command (LE Set Address Resolution Enable on the first add,
// LE Set Privacy Mode on later adds, or LE Remove/Clear on remove/clear — or the 0x1001 marker when no real
// command goes out), whose Command Complete is rewritten into 0xFCE9's on the event pipe (BTLEAdvIrk.hpp
// IrkMarkerQueue). The vendor command never reaches the controller.
struct IrkMarkerCompletion {
    IOUSBHostCompletion original;
    IOBufferMemoryDescriptor *buffer;
    IOUSBHostCompletion wrapped;
    uint32_t originalLength;
};

static void irkMarkerDone(void *owner, void *, IOReturn status, uint32_t bytesTransferred) {
    auto *ctx = static_cast<IrkMarkerCompletion *>(owner);
    IOUSBHostCompletion original = ctx->original;
    const uint32_t reported = status == kIOReturnSuccess ? ctx->originalLength : bytesTransferred;
    if (ctx->buffer) {
        ctx->buffer->complete(kIODirectionOut);
        ctx->buffer->release();
    }
    IOFree(ctx, sizeof(*ctx));
    if (original.action)
        original.action(original.owner, original.parameter, status, reported);
}

static IOReturn sendIrkTranslation(void *that, IOService *provider, StandardUSB::DeviceRequest &request, void *data,
                                   IOMemoryDescriptor *descriptor, unsigned int &length, IOUSBHostCompletion *completion,
                                   uint32_t timeout, const uint8_t *hci, size_t hciLength) {
    const BTLEAdv::IrkTranslation t = BTLEAdv::translateIrkCommand(hci, hciLength);
    if (patchSwIrk) {
        size_t tableCount = 0;
        if (lengthLock) {
            IOSimpleLockLock(lengthLock);
            if (t.kind == BTLEAdv::kIrkAdd)
                swIrkTable.add(t.command[3], t.command + 4, t.command + 10);
            else if (t.kind == BTLEAdv::kIrkRemove)
                swIrkTable.remove(t.command[3], t.command + 4);
            else if (t.kind == BTLEAdv::kIrkClear)
                swIrkTable.clear();
            tableCount = swIrkTable.count();
            IOSimpleLockUnlock(lengthLock);
        }
        auto *markerBuf = IOBufferMemoryDescriptor::withBytes(BTLEAdv::kIrkMarker, sizeof(BTLEAdv::kIrkMarker), kIODirectionOut);
        const bool prepared = markerBuf && markerBuf->prepare(kIODirectionOut) == kIOReturnSuccess;
        IrkMarkerCompletion *ctx = (prepared && completion) ?
            static_cast<IrkMarkerCompletion *>(IOMalloc(sizeof(IrkMarkerCompletion))) : nullptr;
        if (!prepared || (completion && !ctx)) {
            if (prepared)
                markerBuf->complete(kIODirectionOut);
            if (markerBuf)
                markerBuf->release();
            noteHook("BTLEAdvIrkSendFailures", bumpCounter(irkSendFailures));
            return kIOReturnNoMemory;
        }
        BTLEAdv::IrkMarkerSlot slot {-1, 0};
        if (lengthLock) {
            IOSimpleLockLock(lengthLock);
            slot = BTLEAdv::reserveIrkMarker(irkQueue, false, BTLEAdv::kOpReadLocalVersion, false);
            if (slot.index >= 0) {
                if (irkQueue.count == 1)
                    irkMarkerSinceNs = nowNanoseconds();
                if (t.kind == BTLEAdv::kIrkUnknown)
                    BTLEAdv::settleIrkMarker(irkQueue, slot, 0x11, BTLEAdv::kOpReadLocalVersion);
            }
            IOSimpleLockUnlock(lengthLock);
        }
        if (slot.index < 0) {
            markerBuf->complete(kIODirectionOut);
            markerBuf->release();
            if (ctx)
                IOFree(ctx, sizeof(*ctx));
            noteHook("BTLEAdvIrkSendFailures", bumpCounter(irkSendFailures));
            return kIOReturnNoResources;
        }
        StandardUSB::DeviceRequest markerRequest = request;
        markerRequest.wLength = uint16_t(sizeof(BTLEAdv::kIrkMarker));
        unsigned int markerLength = uint32_t(sizeof(BTLEAdv::kIrkMarker));
        IOUSBHostCompletion *markerCompletion = nullptr;
        if (completion) {
            ctx->original = *completion;
            ctx->buffer = markerBuf;
            ctx->originalLength = uint32_t(hciLength);
            ctx->wrapped = {ctx, irkMarkerDone, nullptr};
            markerCompletion = &ctx->wrapped;
        }
        noteHook("BTLEAdvIrkMarkers", bumpCounter(irkMarkers));
        const IOReturn result = FunctionCast(patched_device_request, orig_device_request)(
            that, provider, markerRequest, nullptr, markerBuf, markerLength, markerCompletion, timeout);
        if (!completion) {
            markerBuf->complete(kIODirectionOut);
            markerBuf->release();
        } else if (result != kIOReturnSuccess) {
            markerBuf->complete(kIODirectionOut);
            markerBuf->release();
            IOFree(ctx, sizeof(*ctx));
        }
        if (result != kIOReturnSuccess) {
            IOSimpleLockLock(lengthLock);
            BTLEAdv::dropIrkMarker(irkQueue, slot);
            if (!irkQueue.count)
                irkMarkerSinceNs = 0;
            IOSimpleLockUnlock(lengthLock);
            noteHook("BTLEAdvIrkSendFailures", bumpCounter(irkSendFailures));
        } else {
            noteHook("BTLEAdvSwIrkCount", uint32_t(tableCount));
            if (t.kind == BTLEAdv::kIrkAdd)
                noteHook("BTLEAdvIrkAdds", bumpCounter(irkAdds));
            else if (t.kind == BTLEAdv::kIrkRemove)
                noteHook("BTLEAdvIrkRemoves", bumpCounter(irkRemoves));
            else if (t.kind == BTLEAdv::kIrkClear)
                noteHook("BTLEAdvIrkClears", bumpCounter(irkClears));
            else if (t.kind == BTLEAdv::kIrkSkip)
                noteHook("BTLEAdvIrkSkippedZero", bumpCounter(irkSkippedZero));
            else if (t.kind == BTLEAdv::kIrkUnknown)
                noteHook("BTLEAdvIrkUnknown", bumpCounter(irkUnknown));
        }
        if (result == kIOReturnSuccess && !completion)
            length = uint32_t(hciLength);
        return result;
    }
    // Carry the last real command in bluetoothd's own request so its Command Complete can be rewritten into
    // 0xFCE9's. This caps the burst at <= 3 commands on the first add (0x2027, 0x204e, 0x202d), 2 on later adds
    // (0x2027, 0x204e), and 1 on remove/clear (0x2028/0x2029), avoiding Intel AX201's 3-command EP0 burst limit
    // (a 4th back-to-back 0x1001 marker is silently dropped by the controller, causing BD_VSC_LE_META_ADD_IRK_TO_LIST
    // to time out).
    const bool wantResolution = t.kind == BTLEAdv::kIrkAdd && !__atomic_load_n(&irkPausedForAcl, __ATOMIC_RELAXED);
    const uint8_t *finalCmd = BTLEAdv::kIrkMarker;
    size_t finalLen = sizeof(BTLEAdv::kIrkMarker);
    uint16_t expectedOp = BTLEAdv::kOpReadLocalVersion;
    bool waitForCommand = false;
    bool useOwnStatus = false;
    if (t.kind == BTLEAdv::kIrkAdd) {
        if (wantResolution) {
            waitForCommand = true;
            finalCmd = BTLEAdv::kIrkEnable;
            finalLen = sizeof(BTLEAdv::kIrkEnable);
            expectedOp = BTLEAdv::kOpResolutionEnable;
        } else {
            finalCmd = t.command;
            finalLen = t.length;
            expectedOp = BTLEAdv::kOpResolvingAdd;
            useOwnStatus = true;
        }
    } else if (t.kind == BTLEAdv::kIrkRemove || t.kind == BTLEAdv::kIrkClear) {
        finalCmd = t.command;
        finalLen = t.length;
        expectedOp = BTLEAdv::hciOpcode(t.command, t.length);
        useOwnStatus = true;
    }
    // The final command goes out in its own buffer: IOBluetoothHostControllerUSBTransport passes a read-only
    // IOMemoryDescriptor, so writing into bluetoothd's descriptor returns 0 bytes. Everything that can fail is
    // set up before any extra command goes out, so a failure here sends the controller nothing.
    auto *markerBuf = IOBufferMemoryDescriptor::withBytes(finalCmd, finalLen, kIODirectionOut);
    const bool prepared = markerBuf && markerBuf->prepare(kIODirectionOut) == kIOReturnSuccess;
    IrkMarkerCompletion *ctx = (prepared && completion) ?
        static_cast<IrkMarkerCompletion *>(IOMalloc(sizeof(IrkMarkerCompletion))) : nullptr;
    if (!prepared || (completion && !ctx)) {
        if (prepared)
            markerBuf->complete(kIODirectionOut);
        if (markerBuf)
            markerBuf->release();
        noteHook("BTLEAdvIrkSendFailures", bumpCounter(irkSendFailures));
        return kIOReturnNoMemory;
    }
    // The answer's slot, before any command goes out: the controller can answer before sendExtra returns.
    BTLEAdv::IrkMarkerSlot slot {-1, 0};
    if (lengthLock) {
        IOSimpleLockLock(lengthLock);
        slot = BTLEAdv::reserveIrkMarker(irkQueue, waitForCommand, expectedOp, useOwnStatus);
        if (slot.index >= 0 && irkQueue.count == 1)
            irkMarkerSinceNs = nowNanoseconds();
        IOSimpleLockUnlock(lengthLock);
    }
    if (slot.index < 0) {
        markerBuf->complete(kIODirectionOut);
        markerBuf->release();
        if (ctx)
            IOFree(ctx, sizeof(*ctx));
        noteHook("BTLEAdvIrkSendFailures", bumpCounter(irkSendFailures));
        return kIOReturnNoResources;
    }
    uint8_t scanCopy[9] = {};
    bool restoreScan = false;
    uint8_t advCopy[32] = {};
    size_t advLen = 0;
    bool pausedScanAdv = false;
    if (t.kind == BTLEAdv::kIrkAdd) {
        if (hciLock) {
            IOLockLock(hciLock);
            restoreScan = haveSavedScan;
            if (restoreScan)
                lilu_os_memcpy(scanCopy, savedScanEnable, sizeof(scanCopy));
            advLen = savedAdvLen;
            if (advLen >= 5 && advLen <= sizeof(advCopy))
                lilu_os_memcpy(advCopy, savedAdvEnable, advLen);
            else
                advLen = 0;
            IOLockUnlock(hciLock);
        }
        (void)sendExtra(that, provider, request, BTLEAdv::kScanDisable, sizeof(BTLEAdv::kScanDisable), timeout);
        (void)sendExtra(that, provider, request, BTLEAdv::kAdvDisableAll, sizeof(BTLEAdv::kAdvDisableAll), timeout);
        IOSleep(5);
        pausedScanAdv = true;
    }
    bool fallbackMarker = false;
    if (t.kind == BTLEAdv::kIrkAdd && wantResolution) {
        if (__atomic_exchange_n(&irkResolutionOn, false, __ATOMIC_RELAXED)) {
            (void)sendExtra(that, provider, request, BTLEAdv::kIrkDisable, sizeof(BTLEAdv::kIrkDisable), timeout);
            IOSleep(5);
        }
        const IOReturn sent = sendExtra(that, provider, request, t.command, t.length, timeout);
        if (sent != kIOReturnSuccess) {
            noteHook("BTLEAdvIrkSendFailures", bumpCounter(irkSendFailures));
            // 0x2027 couldn't be sent: fall back to the 3-byte 0x1001 marker and answer 0x1f.
            markerBuf->writeBytes(0, BTLEAdv::kIrkMarker, sizeof(BTLEAdv::kIrkMarker));
            finalLen = sizeof(BTLEAdv::kIrkMarker);
            fallbackMarker = true;
            IOSimpleLockLock(lengthLock);
            BTLEAdv::settleIrkMarker(irkQueue, slot, 0x1f, BTLEAdv::kOpReadLocalVersion);
            IOSimpleLockUnlock(lengthLock);
        } else {
            IOSleep(5);
            noteHook("BTLEAdvIrkAdds", bumpCounter(irkAdds));
        }
    } else if (t.kind == BTLEAdv::kIrkSkip) {
        noteHook("BTLEAdvIrkSkippedZero", bumpCounter(irkSkippedZero));
    } else if (t.kind == BTLEAdv::kIrkUnknown) {
        noteHook("BTLEAdvIrkUnknown", bumpCounter(irkUnknown));
        IOSimpleLockLock(lengthLock);
        BTLEAdv::settleIrkMarker(irkQueue, slot, 0x11, BTLEAdv::kOpReadLocalVersion);
        IOSimpleLockUnlock(lengthLock);
    }
    // Mark resolution enabled before submitting 0x202d so an early refusal completion (irkRes > 0) can clear it
    // without being overwritten when orig_device_request returns.
    const bool sendingResolution = wantResolution && !fallbackMarker;
    if (sendingResolution)
        __atomic_store_n(&irkResolutionOn, true, __ATOMIC_RELAXED);
    StandardUSB::DeviceRequest markerRequest = request;
    markerRequest.wLength = uint16_t(finalLen);
    unsigned int markerLength = uint32_t(finalLen);
    IOUSBHostCompletion *markerCompletion = nullptr;
    if (completion) {
        ctx->original = *completion;
        ctx->buffer = markerBuf;
        ctx->originalLength = uint32_t(hciLength);
        ctx->wrapped = {ctx, irkMarkerDone, nullptr};
        markerCompletion = &ctx->wrapped;
    }
    noteHook("BTLEAdvIrkMarkers", bumpCounter(irkMarkers));
    const IOReturn result = FunctionCast(patched_device_request, orig_device_request)(that, provider, markerRequest, nullptr,
                                                                                    markerBuf, markerLength,
                                                                                    markerCompletion, timeout);
    if (pausedScanAdv) {
        IOSleep(5);
        if (restoreScan)
            (void)sendExtra(that, provider, request, scanCopy, sizeof(scanCopy), timeout);
        if (advLen >= 5)
            (void)sendExtra(that, provider, request, advCopy, advLen, timeout);
    }
    if (!completion) {
        markerBuf->complete(kIODirectionOut);
        markerBuf->release();
    } else if (result != kIOReturnSuccess) {
        markerBuf->complete(kIODirectionOut);
        markerBuf->release();
        IOFree(ctx, sizeof(*ctx));
    }
    if (result != kIOReturnSuccess) {
        if (sendingResolution)
            __atomic_store_n(&irkResolutionOn, false, __ATOMIC_RELAXED);
        IOSimpleLockLock(lengthLock);
        BTLEAdv::dropIrkMarker(irkQueue, slot);
        if (!irkQueue.count)
            irkMarkerSinceNs = 0;
        IOSimpleLockUnlock(lengthLock);
        noteHook("BTLEAdvIrkSendFailures", bumpCounter(irkSendFailures));
    } else if (!fallbackMarker) {
        if (t.kind == BTLEAdv::kIrkAdd) {
            if (sendingResolution)
                noteHook("BTLEAdvIrkResolutionSent", bumpCounter(irkResolutionSent));
            else
                noteHook("BTLEAdvIrkAdds", bumpCounter(irkAdds));
        } else if (t.kind == BTLEAdv::kIrkRemove) {
            noteHook("BTLEAdvIrkRemoves", bumpCounter(irkRemoves));
        } else if (t.kind == BTLEAdv::kIrkClear) {
            noteHook("BTLEAdvIrkClears", bumpCounter(irkClears));
        }
    }
    if (result == kIOReturnSuccess && !completion)
        length = uint32_t(hciLength);
    return result;
}

static IOReturn patched_device_request(void *that, IOService *provider, StandardUSB::DeviceRequest &request, void *data,
                                       IOMemoryDescriptor *descriptor, unsigned int &length,
                                       IOUSBHostCompletion *completion, uint32_t timeout) {
    uint8_t hci[32] = {};
    size_t hciLength = 0;
    // Every USB device comes through here, so only look at the Intel Bluetooth controller.
    // Class requests to the device carry HCI commands; bRequest isn't reliable for this.
    // HCI commands are class requests, host to device, addressed to the device (or its interface).
    if (hciLock && (request.bmRequestType == 0x20 || request.bmRequestType == 0x21) && isIntelBluetooth(that)) {
        if (data) {
            hciLength = min(size_t(request.wLength), sizeof(hci));
            lilu_os_memcpy(hci, data, hciLength);
        }
#if defined(BTLEADV_VENTURA)
        // Ventura: the command's descriptor reaches this hook already prepared, so it is read as it is.
        // IntelBTPatcher reads it this way before Sequoia and prepares it only from Sequoia, where it comes
        // unprepared (IntelBluetoothFirmware 50e971c5, 01cc1806: "reduce side effect for systems before
        // Sequoia"). With the prepare and complete here, Ventura's bluetoothd got "Read Stored Keys failed
        // STATUS 701" right after it opened the controller and restarted Bluetooth in a loop; IntelBTPatcher
        // alone didn't. Whether this pair caused it is still to be tested on hardware.
        else if (descriptor) {
            hciLength = min(size_t(request.wLength), min(size_t(descriptor->getLength()), sizeof(hci)));
            descriptor->readBytes(0, hci, hciLength);
        }
#else
        else if (descriptor && descriptor->prepare(kIODirectionOut) == kIOReturnSuccess) {
            hciLength = min(size_t(request.wLength), min(size_t(descriptor->getLength()), sizeof(hci)));
            descriptor->readBytes(0, hci, hciLength);
            descriptor->complete(kIODirectionOut);
        }
#endif
    }
    if (patchHfpCodec && hciLength >= 3) {
        const uint16_t hfpOp = BTLEAdv::hciOpcode(hci, hciLength);
        const bool blockSco = (hfpOp == 0x0428 || hfpOp == 0x043D) &&
                              __atomic_load_n(&hfpScoLock, __ATOMIC_RELAXED) != 0;
        if (blockSco || hfpOp == 0xFC7E || hfpOp == 0xFC1C) {
            auto *markerBuf = IOBufferMemoryDescriptor::withBytes(BTLEAdv::kIrkMarker, sizeof(BTLEAdv::kIrkMarker), kIODirectionOut);
            const bool prepared = markerBuf && markerBuf->prepare(kIODirectionOut) == kIOReturnSuccess;
            IrkMarkerCompletion *ctx = (prepared && completion) ?
                static_cast<IrkMarkerCompletion *>(IOMalloc(sizeof(IrkMarkerCompletion))) : nullptr;
            if (!prepared || (completion && !ctx)) {
                if (prepared)
                    markerBuf->complete(kIODirectionOut);
                if (markerBuf)
                    markerBuf->release();
                return kIOReturnNoMemory;
            }
            bool queued = false;
            if (lengthLock) {
                IOSimpleLockLock(lengthLock);
                if (hfpVscCount < 8) {
                    hfpVscQueue[hfpVscTail] = hfpOp;
                    hfpVscTail = uint8_t((hfpVscTail + 1) & 7);
                    hfpVscCount++;
                    queued = true;
                }
                IOSimpleLockUnlock(lengthLock);
            }
            if (!queued) {
                markerBuf->complete(kIODirectionOut);
                markerBuf->release();
                if (ctx)
                    IOFree(ctx, sizeof(*ctx));
                return kIOReturnNoResources;
            }
            StandardUSB::DeviceRequest markerRequest = request;
            markerRequest.wLength = uint16_t(sizeof(BTLEAdv::kIrkMarker));
            unsigned int markerLength = uint32_t(sizeof(BTLEAdv::kIrkMarker));
            IOUSBHostCompletion *markerCompletion = nullptr;
            if (completion) {
                ctx->original = *completion;
                ctx->buffer = markerBuf;
                ctx->originalLength = uint32_t(hciLength);
                ctx->wrapped = {ctx, irkMarkerDone, nullptr};
                markerCompletion = &ctx->wrapped;
            }
            const IOReturn result = FunctionCast(patched_device_request, orig_device_request)(
                that, provider, markerRequest, nullptr, markerBuf, markerLength, markerCompletion, timeout);
            if (!completion) {
                markerBuf->complete(kIODirectionOut);
                markerBuf->release();
            } else if (result != kIOReturnSuccess) {
                markerBuf->complete(kIODirectionOut);
                markerBuf->release();
                IOFree(ctx, sizeof(*ctx));
            }
            if (result == kIOReturnSuccess) {
                if (blockSco)
                    noteHook("BTLEAdvHfpScoBlocked", bumpCounter(hfpScoBlocked));
                else
                    noteHook("BTLEAdvHfpVscHandled", bumpCounter(hfpVscHandled));
            }
            return result;
        }
        if (hfpOp == 0x0428 && hciLength >= 18) {
            const uint32_t voice = uint32_t(hci[15]) | (uint32_t(hci[16]) << 8);
            noteHook("BTLEAdvScoLastOp", hfpOp);
            noteHook("BTLEAdvScoLastVoice", voice);
            noteHook("BTLEAdvScoCount", bumpCounter(scoCount));
            if (hciLength == 20 && (hci[15] & 0x03) == 0x03) {
                if (lengthLock) {
                    IOSimpleLockLock(lengthLock);
                    scoReframer = {};
                    IOSimpleLockUnlock(lengthLock);
                }
                if (!__atomic_exchange_n(&scoScanPaused, true, __ATOMIC_RELAXED)) {
                    (void)sendExtra(that, provider, request, BTLEAdv::kScanDisable, sizeof(BTLEAdv::kScanDisable), timeout);
                    noteHook("BTLEAdvScoScanPauses", bumpCounter(scoScanPauses));
                }
                uint8_t mod[20];
                lilu_os_memcpy(mod, hci, 20);
                const uint16_t origPkt = uint16_t(mod[18]) | (uint16_t(mod[19]) << 8);
                const uint16_t newPkt = (origPkt & ~uint16_t(0x0040)) | uint16_t(0x0380);
                mod[18] = uint8_t(newPkt & 0xFF);
                mod[19] = uint8_t((newPkt >> 8) & 0xFF);
                const uint16_t lat = uint16_t(mod[13]) | (uint16_t(mod[14]) << 8);
                if (lat > 13) {
                    mod[13] = 13;
                    mod[14] = 0;
                }
                noteHook("BTLEAdvScoOrigPktType", origPkt);
                noteHook("BTLEAdvScoNewPktType", newPkt);
                auto *modBuf = IOBufferMemoryDescriptor::withBytes(mod, 20, kIODirectionOut);
                const bool prepared = modBuf && modBuf->prepare(kIODirectionOut) == kIOReturnSuccess;
                IrkMarkerCompletion *ctx = (prepared && completion) ?
                    static_cast<IrkMarkerCompletion *>(IOMalloc(sizeof(IrkMarkerCompletion))) : nullptr;
                if (!prepared || (completion && !ctx)) {
                    if (prepared)
                        modBuf->complete(kIODirectionOut);
                    if (modBuf)
                        modBuf->release();
                    return kIOReturnNoMemory;
                }
                IOUSBHostCompletion *modCompletion = nullptr;
                if (completion) {
                    ctx->original = *completion;
                    ctx->buffer = modBuf;
                    ctx->originalLength = uint32_t(hciLength);
                    ctx->wrapped = {ctx, irkMarkerDone, nullptr};
                    modCompletion = &ctx->wrapped;
                }
                const IOReturn result = FunctionCast(patched_device_request, orig_device_request)(
                    that, provider, request, nullptr, modBuf, length, modCompletion, timeout);
                if (!completion) {
                    modBuf->complete(kIODirectionOut);
                    modBuf->release();
                } else if (result != kIOReturnSuccess) {
                    modBuf->complete(kIODirectionOut);
                    modBuf->release();
                    IOFree(ctx, sizeof(*ctx));
                }
                return result;
            }
        } else if (hfpOp == 0x043D && hciLength >= 25) {
            const uint32_t voice = uint32_t(hci[13]) | (uint32_t(hci[18]) << 8) | (uint32_t(hci[23]) << 16);
            noteHook("BTLEAdvScoLastOp", hfpOp);
            noteHook("BTLEAdvScoLastVoice", voice);
            noteHook("BTLEAdvScoCount", bumpCounter(scoCount));
        } else if (hfpOp == 0x0406 && hciLength >= 5) {
            const uint16_t discHandle = uint16_t((hci[3] | (hci[4] << 8)) & 0x0fff);
            const uint16_t curSco = __atomic_load_n(&activeScoHandle, __ATOMIC_RELAXED);
            if ((curSco == 0 || discHandle == curSco) && __atomic_load_n(&scoScanPaused, __ATOMIC_RELAXED)) {
                __atomic_store_n(&scoScanPaused, false, __ATOMIC_RELAXED);
                __atomic_store_n(&activeScoHandle, 0, __ATOMIC_RELAXED);
                const IOReturn result = FunctionCast(patched_device_request, orig_device_request)(
                    that, provider, request, data, descriptor, length, completion, timeout);
                uint8_t scanCopy[9] = {};
                bool restoreScan = false;
                if (hciLock) {
                    IOLockLock(hciLock);
                    restoreScan = haveSavedScan;
                    if (restoreScan)
                        lilu_os_memcpy(scanCopy, savedScanEnable, sizeof(scanCopy));
                    IOLockUnlock(hciLock);
                }
                if (restoreScan)
                    (void)sendExtra(that, provider, request, scanCopy, sizeof(scanCopy), timeout);
                noteHook("BTLEAdvScoScanResumes", bumpCounter(scoScanResumes));
                return result;
            }
        }
    }
    if (patchIrkList && hciLength >= 3) {
        const uint16_t op = BTLEAdv::hciOpcode(hci, hciLength);
        if (hciLock) {
            if (op == BTLEAdv::kOpExtScanEnable && hciLength >= 9) {
                IOLockLock(hciLock);
                if (hci[3] == 1) {
                    lilu_os_memcpy(savedScanEnable, hci, 9);
                    haveSavedScan = true;
                } else {
                    haveSavedScan = false;
                }
                IOLockUnlock(hciLock);
                if (patchHfpCodec && hci[3] == 1 && __atomic_load_n(&scoScanPaused, __ATOMIC_RELAXED)) {
                    uint8_t mod[9];
                    lilu_os_memcpy(mod, hci, 9);
                    mod[3] = 0;
                    auto *modBuf = IOBufferMemoryDescriptor::withBytes(mod, 9, kIODirectionOut);
                    const bool prepared = modBuf && modBuf->prepare(kIODirectionOut) == kIOReturnSuccess;
                    IrkMarkerCompletion *ctx = (prepared && completion) ?
                        static_cast<IrkMarkerCompletion *>(IOMalloc(sizeof(IrkMarkerCompletion))) : nullptr;
                    if (!prepared || (completion && !ctx)) {
                        if (prepared)
                            modBuf->complete(kIODirectionOut);
                        if (modBuf)
                            modBuf->release();
                        return kIOReturnNoMemory;
                    }
                    IOUSBHostCompletion *modCompletion = nullptr;
                    if (completion) {
                        ctx->original = *completion;
                        ctx->buffer = modBuf;
                        ctx->originalLength = uint32_t(hciLength);
                        ctx->wrapped = {ctx, irkMarkerDone, nullptr};
                        modCompletion = &ctx->wrapped;
                    }
                    const IOReturn result = FunctionCast(patched_device_request, orig_device_request)(
                        that, provider, request, nullptr, modBuf, length, modCompletion, timeout);
                    if (!completion) {
                        modBuf->complete(kIODirectionOut);
                        modBuf->release();
                    } else if (result != kIOReturnSuccess) {
                        modBuf->complete(kIODirectionOut);
                        modBuf->release();
                        IOFree(ctx, sizeof(*ctx));
                    }
                    return result;
                }
            } else if (op == BTLEAdv::kOpExtAdvEnable && hciLength >= 5 && hciLength <= sizeof(savedAdvEnable)) {
                IOLockLock(hciLock);
                if (hci[3] == 1) {
                    lilu_os_memcpy(savedAdvEnable, hci, hciLength);
                    savedAdvLen = hciLength;
                } else if (hci[3] == 0 && hci[4] == 0) {
                    savedAdvLen = 0;
                }
                IOLockUnlock(hciLock);
            }
        }
        if (op == BTLEAdv::kOpHciReset) {
            __atomic_store_n(&irkResolutionOn, false, __ATOMIC_RELAXED);
            __atomic_store_n(&irkPausedForAcl, false, __ATOMIC_RELAXED);
            __atomic_store_n(&classicAclPending, false, __ATOMIC_RELAXED);
            __atomic_store_n(&classicAclHandle, 0, __ATOMIC_RELAXED);
            __atomic_store_n(&scoScanPaused, false, __ATOMIC_RELAXED);
            __atomic_store_n(&activeScoHandle, 0, __ATOMIC_RELAXED);
            if (hciLock) {
                IOLockLock(hciLock);
                haveSavedScan = false;
                savedAdvLen = 0;
                aclResumeThat = nullptr;
                IOLockUnlock(hciLock);
            }
            if (lengthLock) {
                IOSimpleLockLock(lengthLock);
                BTLEAdv::clearIrkMarkers(irkQueue);
                irkMarkerSinceNs = 0;
                if (patchSwIrk)
                    swIrkTable.clear();
                hfpVscHead = hfpVscTail = hfpVscCount = 0;
                IOSimpleLockUnlock(lengthLock);
            }
        }
        if (patchSwIrk && lengthLock) {
            if (op == BTLEAdv::kOpFalClear) {
                IOSimpleLockLock(lengthLock);
                swIrkTable.clearFalFlags();
                IOSimpleLockUnlock(lengthLock);
            } else if (op == BTLEAdv::kOpFalAdd && hciLength >= 10 && (hci[3] == 0x00 || hci[3] == 0x01)) {
                uint8_t rpa[6] = {};
                bool doInject = false;
                IOSimpleLockLock(lengthLock);
                if (BTLEAdv::SwIrkEntry *e = swIrkTable.findByIdentity(hci[3], hci + 4)) {
                    if (e->hasRpa) {
                        lilu_os_memcpy(rpa, e->lastRpa, 6);
                        lilu_os_memcpy(e->falRpa, e->lastRpa, 6);
                        e->injectedInFal = true;
                        doInject = true;
                    }
                }
                IOSimpleLockUnlock(lengthLock);
                if (doInject) {
                    uint8_t falCmd[10] = {0x11, 0x20, 7, 0x01};
                    lilu_os_memcpy(falCmd + 4, rpa, 6);
                    if (sendExtra(that, provider, request, falCmd, sizeof(falCmd), timeout) == kIOReturnSuccess)
                        noteHook("BTLEAdvSwIrkFalAdds", bumpCounter(swIrkFalAdds));
                }
            } else if (op == BTLEAdv::kOpFalRemove && hciLength >= 10 && (hci[3] == 0x00 || hci[3] == 0x01)) {
                uint8_t rpa[6] = {};
                bool doRemove = false;
                IOSimpleLockLock(lengthLock);
                if (BTLEAdv::SwIrkEntry *e = swIrkTable.findByIdentity(hci[3], hci + 4)) {
                    if (e->injectedInFal) {
                        lilu_os_memcpy(rpa, e->falRpa, 6);
                        e->injectedInFal = false;
                        doRemove = true;
                    }
                }
                IOSimpleLockUnlock(lengthLock);
                if (doRemove) {
                    uint8_t falCmd[10] = {0x12, 0x20, 7, 0x01};
                    lilu_os_memcpy(falCmd + 4, rpa, 6);
                    (void)sendExtra(that, provider, request, falCmd, sizeof(falCmd), timeout);
                }
            }
        }
        if (patchIrkPauseAcl && (op == BTLEAdv::kOpCreateConnection || op == BTLEAdv::kOpAcceptConnection)) {
            if (hciLock) {
                IOLockLock(hciLock);
                aclResumeThat = that;
                aclResumeProvider = provider;
                aclResumeRequest = request;
                aclResumeTimeout = timeout;
                IOLockUnlock(hciLock);
            }
            __atomic_store_n(&classicAclPending, true, __ATOMIC_RELAXED);
            if (__atomic_load_n(&irkResolutionOn, __ATOMIC_RELAXED)) {
                if (setResolutionClean(that, provider, request, timeout, false) == kIOReturnSuccess) {
                    __atomic_store_n(&irkResolutionOn, false, __ATOMIC_RELAXED);
                    __atomic_store_n(&irkPausedForAcl, true, __ATOMIC_RELAXED);
                    noteHook("BTLEAdvIrkAclPauses", bumpCounter(irkAclPauses));
                }
            }
        }
        if (patchIrkPauseAcl && op == BTLEAdv::kOpDisconnect && hciLength >= 5) {
            const uint16_t h = uint16_t((hci[3] | (hci[4] << 8)) & 0x0fff);
            const uint16_t tracked = __atomic_load_n(&classicAclHandle, __ATOMIC_RELAXED);
            if (tracked != 0 && h == tracked) {
                __atomic_store_n(&classicAclHandle, 0, __ATOMIC_RELAXED);
                __atomic_store_n(&classicAclPending, false, __ATOMIC_RELAXED);
                if (__atomic_exchange_n(&irkPausedForAcl, false, __ATOMIC_RELAXED)) {
                    if (setResolutionClean(that, provider, request, timeout, true) == kIOReturnSuccess) {
                        __atomic_store_n(&irkResolutionOn, true, __ATOMIC_RELAXED);
                        noteHook("BTLEAdvIrkAclResumes", bumpCounter(irkAclResumes));
                    }
                }
            }
        }
        if (op == BTLEAdv::kOpVendorLeMeta)
            return sendIrkTranslation(that, provider, request, data, descriptor, length, completion, timeout, hci,
                                      hciLength);
    }
    bool legacyScanAddress = false;
    unsigned remoteReads = 0;
    BTLEAdv::Action action {};
    if (hciLength) {
        IOLockLock(hciLock);
        // A different controller than last time starts from nothing.
        if (hciOwner != that) {
            hciState = BTLEAdv::State{};
            hciOwner = that;
            aclResumeThat = nullptr;
            // A different controller object (re-enumerated, or a second one): any pending duplicates
            // belonged to the old one (audit BT02). The pipe is kept: it's created before the controller's
            // first command, so forgetting it here left the data-length fix off for good (#71). A new
            // controller's pipe replaces it when that pipe is created.
            if (lengthLock) {
                IOSimpleLockLock(lengthLock);
                const uint32_t expired = lengthState.expired, aborts = lengthState.aborts;
                lengthState = BTLEAdv::DataLengthState{};
                lengthState.expired = expired;
                lengthState.aborts = aborts;
                BTLEAdv::clearIrkMarkers(irkQueue);
                irkMarkerSinceNs = 0;
                IOSimpleLockUnlock(lengthLock);
            }
        }
        legacyScanAddress = BTLEAdv::wantsLegacyScanAddress(hciState, hci, hciLength);
        BTLEAdv::notePrivacy(privacyStats, hci, hciLength);
        privacyChanged = true;
        action = BTLEAdv::onCommand(hciState, hci, hciLength, patchScanning, patchIrkList);
        if (advLogOn)
            advLog.onCommand(hci, hciLength, nowNanoseconds() / 1000000ULL);
        IOLockUnlock(hciLock);
        if (lengthLock) {
            const uint64_t now = nowNanoseconds();
            IOSimpleLockLock(lengthLock);
            remoteReads = BTLEAdv::extraRemoteReads(lengthState, hci, hciLength, now);
            IOSimpleLockUnlock(lengthLock);
        }
    }
    if (completion && (remoteReads || legacyScanAddress || action.sendSetAddress || action.sendEventMask ||
                       action.beforeCount))
        noteHook("BTLEAdvAsyncSeen", bumpCounter(asyncSeen));
    for (unsigned i = 0; i < remoteReads; ++i) {
        // Sent before the real command, as IntelBTPatcher does: the three completions carry the
        // same features, so the first one reaches bluetoothd unchanged and the other two are
        // rewritten into the events it's missing.
        if (sendExtra(that, provider, request, hci, hciLength, timeout) != kIOReturnSuccess) {
            IOSimpleLockLock(lengthLock);
            BTLEAdv::forgetRemoteRead(lengthState, hci, hciLength);
            IOSimpleLockUnlock(lengthLock);
            noteHook("BTLEAdvLengthFailures", bumpCounter(lengthFailures));
        }
    }
    if (legacyScanAddress) {
        // IntelBTPatcher's workaround, sent before the scan command like the original.
        uint8_t fixed[9] = {0x05, 0x20, 0x06};
        lilu_os_memcpy(fixed + 3, BTLEAdv::kFixedPatcherAddress, 6);
        sendExtra(that, provider, request, fixed, sizeof(fixed), timeout);
    }
    // A set's address again right before its first enable (#102), in order with the enable: sent from this thread
    // before the enable itself. One that doesn't go out is put back, so the next enable tries again.
    for (unsigned i = 0; i < action.beforeCount; ++i) {
        const IOReturn sent = sendExtra(that, provider, request, action.before[i], sizeof(action.before[i]), timeout);
        if (sent == kIOReturnSuccess) {
            noteHook("BTLEAdvExtraCommands", ++extraCommands);
            noteHook("BTLEAdvEnableAddresses", ++enableAddresses);
        } else {
            IOLockLock(hciLock);
            if (hciOwner == that)
                hciState.checkAtEnable |= 1U << action.beforeHandle[i];
            IOLockUnlock(hciLock);
            noteHook("BTLEAdvExtraFailures", ++extraFailures);
        }
    }
    static bool sawCommand {};
    if (hciLength >= 3 && !sawCommand) {
        sawCommand = true;
        noteHook("BTLEAdvFirstRequest", request.bRequest);
    }
    const IOReturn result = FunctionCast(patched_device_request, orig_device_request)(that, provider, request, data, descriptor, length, completion, timeout);
    if (advLogOn && hciLength >= 3) {
        const uint16_t op = uint16_t(hci[0] | hci[1] << 8);
        if (op == BTLEAdv::kOpLeSetExtAdvParams || op == BTLEAdv::kOpLeSetExtAdvEnable)
            publishAdvLog();
    }
    if (hciLength >= 3 && privacyChanged) {
        const uint16_t op = uint16_t(hci[0] | hci[1] << 8);
        if (op == BTLEAdv::kOpLeAddResolving || op == BTLEAdv::kOpLeAddressResolution ||
            op == BTLEAdv::kOpLeCreateConnection || op == BTLEAdv::kOpLeExtCreateConnection) {
            IOLockLock(hciLock);
            const BTLEAdv::PrivacyStats p = privacyStats;
            privacyChanged = false;
            IOLockUnlock(hciLock);
            noteHook("BTLEAdvResolvingAdds", p.resolvingAdds);
            noteHook("BTLEAdvResolutionOn", p.resolutionOn);
            noteHook("BTLEAdvResolutionOff", p.resolutionOff);
            noteHook("BTLEAdvResolutionEnabled", p.resolutionEnabled ? 1 : 0);
            noteHook("BTLEAdvConnectsPublic", p.connects[0]);
            noteHook("BTLEAdvConnectsRandom", p.connects[1]);
            noteHook("BTLEAdvConnectsIdentity", p.connects[2] + p.connects[3]);
            noteHook("BTLEAdvConnectsNoResolution", p.connectsWithoutResolution);
        }
    }
    if (action.sendSetAddress || action.sendEventMask) {
        // Only after the command it depends on was accepted. A set address that didn't go out is
        // forgotten, so the next parameters command for that set tries again.
        const IOReturn extra = result == kIOReturnSuccess ?
            sendExtra(that, provider, request, action.output, action.outputLength, timeout) : result;
        if (action.sendSetAddress && extra != kIOReturnSuccess) {
            IOLockLock(hciLock);
            if (hciOwner == that)
                hciState.addressedSets &= ~(1U << action.output[3]);
            IOLockUnlock(hciLock);
        }
        if (extra == kIOReturnSuccess) {
            noteHook("BTLEAdvExtraCommands", ++extraCommands);
            if (action.sendSetAddress)
                noteHook("BTLEAdvSetAddresses", ++setAddresses);
        } else {
            noteHook("BTLEAdvExtraFailures", ++extraFailures);
        }
    }
    return result;
}

// The controller's events arrive on its interrupt IN pipe, and only the pipe object can be used
// to wrap them, so it's remembered when it's created. Anything else on the bus is left alone.
static void captureInterruptPipe(void *that, StandardUSB::EndpointDescriptor const *descriptor, IOUSBHostDevice *device) {
    if (!descriptor || !device || !isIntelBluetooth(device))
        return;
    // The endpoint is picked apart by hand: StandardUSB::getEndpointType/getEndpointDirection are
    // exports of IOUSBHostFamily, and OpenCore's prelinker resolves them to 0 (RIP-relative
    // overflow), which makes injection fail. The descriptor is the 7-byte USB layout:
    // bEndpointAddress (offset 2, bit 7 = direction in), bmAttributes (offset 3, bits 0-1 = type).
    auto *bytes = reinterpret_cast<const uint8_t *>(descriptor);
    if (bytes[2] & 0x80 && (bytes[3] & 0x03) == 0x03) {
        interruptPipe = that;
        // Shows in reports that the fix has a pipe to work with (#71).
        noteHook("BTLEAdvEventPipes", bumpCounter(eventPipes));
    } else if (patchHfpCodec && (bytes[2] & 0x80) && (bytes[3] & 0x03) == 0x01) {
        __atomic_store_n(&scoInPipe, that, __ATOMIC_RELAXED);
        if (lengthLock) {
            IOSimpleLockLock(lengthLock);
            scoReframer = {};
            IOSimpleLockUnlock(lengthLock);
        }
        noteHook("BTLEAdvScoInPipes", bumpCounter(scoInPipes));
    } else if (patchHfpCodec && !(bytes[2] & 0x80) && (bytes[3] & 0x03) == 0x01) {
        __atomic_store_n(&scoOutPipe, that, __ATOMIC_RELAXED);
        noteHook("BTLEAdvScoOutPipes", bumpCounter(scoOutPipes));
    }
}

// The pipe is created through one of two overloads, depending on the macOS version.
static bool patched_init_pipe(void *that, StandardUSB::EndpointDescriptor const *descriptor,
                              StandardUSB::SuperSpeedEndpointCompanionDescriptor const *companion, void *controller,
                              IOUSBHostDevice *device, void *interface, unsigned char a7, unsigned short a8) {
    const bool result = FunctionCast(patched_init_pipe, orig_init_pipe)(that, descriptor, companion, controller, device,
                                                                        interface, a7, a8);
    captureInterruptPipe(that, descriptor, device);
    return result;
}

static bool patched_init_pipe_config(void *that, StandardUSB::EndpointDescriptor const *descriptor,
                                     StandardUSB::ConfigurationDescriptor const *config, void *controller,
                                     IOUSBHostDevice *device, void *interface, unsigned char a7, unsigned short a8) {
    const bool result = FunctionCast(patched_init_pipe_config, orig_init_pipe_config)(that, descriptor, config, controller,
                                                                                      device, interface, a7, a8);
    captureInterruptPipe(that, descriptor, device);
    return result;
}

// A completion owns the caller's closure, so the original one is kept here while ours runs.
struct DelayedCompletion {
    IOUSBHostCompletion original;
    IOMemoryDescriptor *buffer;
    IOUSBHostCompletion wrapped;    // what the USB stack is given (audit BT01)
    bool lengthWrapped;             // true when wrapRead(lengthState) requested this wrap
};

// Publishes a counter that changed, outside the spinlock (a registry write allocates).
static void noteChanged(const char *key, uint32_t value, uint32_t &seen) {
    if (value != __atomic_load_n(&seen, __ATOMIC_RELAXED)) {
        __atomic_store_n(&seen, value, __ATOMIC_RELAXED);
        noteHook(key, value);
    }
}

static void rewriteCompletion(void *owner, void *parameter, IOReturn status, uint32_t bytesTransferred) {
    auto *delayed = static_cast<DelayedCompletion *>(owner);
    IOMemoryDescriptor *buffer = delayed->buffer;
    // -btleadvirklist wraps every read, since one submitted before an IRK command can carry its answer, but only
    // looks at the event while one of its commands waits (BTLEAdv::irkWantsEvents, #62). Otherwise, unless the
    // LE Data Length fix asked for this read, it passes through untouched: no prepare(), no copy, no lock held longer.
    bool look = delayed->lengthWrapped;
    if (!look && patchIrkList && status == kIOReturnSuccess && lengthLock) {
        IOSimpleLockLock(lengthLock);
        look = patchSwIrk || BTLEAdv::irkWantsEvents(irkQueue) ||
               (patchIrkPauseAcl && (__atomic_load_n(&classicAclPending, __ATOMIC_RELAXED) ||
                                     __atomic_load_n(&classicAclHandle, __ATOMIC_RELAXED) != 0 ||
                                     __atomic_load_n(&irkPausedForAcl, __ATOMIC_RELAXED)));
        IOSimpleLockUnlock(lengthLock);
    }
    if (!look) {
        const IOUSBHostCompletion original = delayed->original;
        IOFree(delayed, sizeof(*delayed));
        if (original.action)
            original.action(original.owner, parameter, status, bytesTransferred);
        return;
    }
    // readBytes() and writeBytes() need the descriptor wired, and only a hold this call took is known to
    // be there: touching a buffer this call couldn't prepare panics with "IOGMD: not wired for the
    // IODMACommand" (PR #61). Before, a refused prepare() was assumed to mean "already prepared on
    // Tahoe", which was never tested; PR #61's Tahoe test shows prepare() succeeds. A hold taken here is
    // also the only one released here.
    const bool held = status == kIOReturnSuccess && buffer &&
        buffer->getLength() >= BTLEAdv::kDataLengthEventLength &&
        buffer->prepare(kIODirectionInOut) == kIOReturnSuccess;
    bool abort = !held;
    if (held) {
        // Events shorter than 6 bytes can't be the one rewritten; they pass through untouched.
        if (bytesTransferred >= 6) {
            uint8_t event[32] = {};
            const size_t size = min(size_t(bytesTransferred), sizeof(event));
            buffer->readBytes(0, event, size);
            IOSimpleLockLock(lengthLock);
            size_t rewritten = size;
            bool irkRewrote = false;
            bool triggerAclResume = false;
            bool newlyResolved = false;
            bool swConnRewrote = false;
            bool scoBufRewrote = false;
            int irkAdd = -1, irkPriv = -1, irkRes = -1;
            uint32_t irkRefused = 0, irkMissed = 0;
            if (patchIrkList) {
                if (patchSwIrk) {
                    (void)swIrkTable.observeAdvEvent(event, size, &newlyResolved);
                    swConnRewrote = swIrkTable.rewriteEnhancedConnComplete(event, size);
                }
                if (patchIrkPauseAcl && event[0] == BTLEAdv::kEvtConnectionComplete && size >= 13) {
                    __atomic_store_n(&classicAclPending, false, __ATOMIC_RELAXED);
                    if (event[2] == 0x00 && event[11] == 0x01) {
                        const uint16_t h = uint16_t((event[3] | (event[4] << 8)) & 0x0fff);
                        __atomic_store_n(&classicAclHandle, h, __ATOMIC_RELAXED);
                    }
                }
                if (patchIrkPauseAcl && event[0] == BTLEAdv::kEvtDisconnectionComplete && size >= 6 &&
                    event[2] == 0x00) {
                    const uint16_t h = uint16_t((event[3] | (event[4] << 8)) & 0x0fff);
                    const uint16_t tracked = __atomic_load_n(&classicAclHandle, __ATOMIC_RELAXED);
                    if (tracked != 0 && h == tracked) {
                        __atomic_store_n(&classicAclHandle, 0, __ATOMIC_RELAXED);
                        triggerAclResume = true;
                    }
                }
                // Capture controller statuses before rewriteIrkQueueHead overwrites the opcode in place.
                irkAdd = BTLEAdv::irkCompletionStatus(event, size, BTLEAdv::kOpResolvingAdd);
                irkPriv = BTLEAdv::irkCompletionStatus(event, size, BTLEAdv::kOpPrivacyMode);
                irkRes = BTLEAdv::irkCompletionStatus(event, size, BTLEAdv::kOpResolutionEnable);
                if (irkRes > 0)   // refused (e.g. 0x0c while scanning): tried again at the next add
                    __atomic_store_n(&irkResolutionOn, false, __ATOMIC_RELAXED);
                if (irkQueue.count) {
                    // -btleadvirklist: the head slot's final command completion becomes 0xFCE9's, carrying the
                    // status the controller gave the standard command.
                    rewritten = BTLEAdv::rewriteIrkQueueHead(irkQueue, event, size, &irkRewrote);
                    if (irkRewrote)
                        irkMarkerSinceNs = irkQueue.count ? nowNanoseconds() : 0;
                }
                if (!irkRewrote)
                    (void)BTLEAdv::noteIrkCommandCompletion(irkQueue, event, size);
                irkRefused = irkQueue.refused;
                irkMissed = irkQueue.missed;
            }
            if (patchHfpCodec && event[0] == 0x2C && size >= 5 && event[2] == 0x00) {
                const uint16_t h = uint16_t((event[3] | (event[4] << 8)) & 0x0fff);
                __atomic_store_n(&activeScoHandle, h, __ATOMIC_RELAXED);
            }
            if (patchHfpCodec && event[0] == BTLEAdv::kEvtDisconnectionComplete && size >= 6 && event[2] == 0x00) {
                const uint16_t h = uint16_t((event[3] | (event[4] << 8)) & 0x0fff);
                const uint16_t trackedSco = __atomic_load_n(&activeScoHandle, __ATOMIC_RELAXED);
                if (trackedSco != 0 && h == trackedSco) {
                    __atomic_store_n(&activeScoHandle, 0, __ATOMIC_RELAXED);
                    __atomic_store_n(&scoScanPaused, false, __ATOMIC_RELAXED);
                }
            }
            if (!irkRewrote && patchHfpCodec && event[0] == 0x0E && size >= 6 && event[3] == 0x01 && event[4] == 0x10 &&
                hfpVscCount > 0) {
                const uint16_t vscOp = hfpVscQueue[hfpVscHead];
                hfpVscHead = uint8_t((hfpVscHead + 1) & 7);
                hfpVscCount--;
                if (vscOp == 0x0428 || vscOp == 0x043D) {
                    event[0] = 0x0F; // HCI_Command_Status
                    event[1] = 4;
                    event[2] = 0x0C; // Command Disallowed
                    event[3] = 0x01; // Num_HCI_Command_Packets
                    event[4] = uint8_t(vscOp & 0xFF);
                    event[5] = uint8_t((vscOp >> 8) & 0xFF);
                } else {
                    event[1] = 4;
                    event[3] = uint8_t(vscOp & 0xFF);
                    event[4] = uint8_t((vscOp >> 8) & 0xFF);
                    event[5] = 0x00;
                }
                rewritten = 6;
                irkRewrote = true;
            }
            if (!irkRewrote && patchHfpCodec && event[0] == 0x0E && size >= 13 &&
                event[3] == 0x05 && event[4] == 0x10 && event[5] == 0x00 && event[8] > 60) {
                event[8] = 60;
                scoBufRewrote = true;
            }
            if (!irkRewrote && delayed->lengthWrapped)
                rewritten = BTLEAdv::rewriteEvent(lengthState, event, size);
            IOSimpleLockUnlock(lengthLock);
            if (triggerAclResume && aclResumeCall)
                thread_call_enter(aclResumeCall);
            if (newlyResolved)
                noteHook("BTLEAdvSwIrkResolved", bumpCounter(swIrkResolved));
            if (swConnRewrote)
                noteHook("BTLEAdvSwIrkConnRewrites", bumpCounter(swIrkConnRewrites));
            if (scoBufRewrote)
                noteHook("BTLEAdvHfpScoBufClamped", 60);
            if (irkRewrote) {
                noteHook("BTLEAdvIrkMarkersRewritten", bumpCounter(irkMarkersRewritten));
                // Answers bluetoothd got that weren't success, and markers answered before their command's own
                // completion was seen (passed on as success, as before).
                noteChanged("BTLEAdvIrkRefused", irkRefused, irkRefusedSeen);
                noteChanged("BTLEAdvIrkAnswersMissed", irkMissed, irkMissedSeen);
            }
            if (irkAdd >= 0) {
                __atomic_store_n(&irkLastAddStatus, irkAdd, __ATOMIC_RELAXED);
                noteHook("BTLEAdvIrkLastAddStatus", uint32_t(irkAdd));
            }
            if (irkPriv >= 0) {
                __atomic_store_n(&irkLastPrivacyStatus, irkPriv, __ATOMIC_RELAXED);
                noteHook("BTLEAdvIrkPrivacyStatus", uint32_t(irkPriv));
            }
            if (irkRes >= 0) {
                __atomic_store_n(&irkLastResolutionStatus, irkRes, __ATOMIC_RELAXED);
                noteHook("BTLEAdvIrkResolutionStatus", uint32_t(irkRes));
            }
            // writeBytes returns the number of bytes written, not an IOReturn. The shrunk size may only
            // be claimed when every rewritten byte is really in the buffer: forwarding the original
            // size leaves stale feature bytes behind, which the stack parses as garbage events and
            // bluetoothd takes the parser desync as fatal (reason 607).
            if (irkRewrote || rewritten != size) {
                if (buffer->writeBytes(0, event, rewritten) == rewritten) {
                    bytesTransferred = uint32_t(rewritten);
                    if (!irkRewrote)
                        noteHook("BTLEAdvLengthRewrites", bumpCounter(lengthRewrites));
                } else {
                    noteHook("BTLEAdvLengthFailures", bumpCounter(lengthFailures));
                    abort = true;   // a duplicate that can't be rewritten can't be waited for either
                }
            } else if (swConnRewrote || scoBufRewrote) {
                (void)buffer->writeBytes(0, event, size);
            }
        }
        buffer->complete(kIODirectionInOut);
    }
    if (abort && delayed->lengthWrapped) {
        // Nothing could be rewritten into this read (failed transfer, no hold of our own, short write):
        // drop the pending round so no further read is wrapped for it (PR #61).
        IOSimpleLockLock(lengthLock);
        BTLEAdv::abortLinks(lengthState);
        const uint32_t aborts = lengthState.aborts;
        IOSimpleLockUnlock(lengthLock);
        noteChanged("BTLEAdvLengthAborts", aborts, lengthAbortsSeen);
    }
    const IOUSBHostCompletion original = delayed->original;
    IOFree(delayed, sizeof(*delayed));
    if (original.action)
        original.action(original.owner, parameter, status, bytesTransferred);
}

static IOReturn patched_pipe_io(void *that, IOMemoryDescriptor *dataBuffer, uint32_t bytesTransferred,
                                IOUSBHostCompletion *completion, uint32_t completionTimeoutMs) {
    bool lengthWrapped = false;
    bool wrap = false;
    if (completion && dataBuffer && lengthLock && that == interruptPipe) {
        const uint64_t now = nowNanoseconds();
        const size_t bufferLength = dataBuffer->getLength();
        IOSimpleLockLock(lengthLock);
        // Only while a link waits, for a buffer that can hold the rewritten event, and at most
        // kMaxWrappedReads per round (PR #61). Entries expire after 2 s (audit BT03).
        lengthWrapped = BTLEAdv::wrapRead(lengthState, now, bufferLength);
        wrap = lengthWrapped;
        // -btleadvirklist: wrap every interrupt IN read so pre-submitted reads also see marker and
        // resolving-list completions; expire stuck markers after 2 s.
        bool irkExpired = false;
        if (patchIrkList) {
            if (irkQueue.count && now - irkMarkerSinceNs > kIrkMarkerExpiryNs) {
                BTLEAdv::clearIrkMarkers(irkQueue);
                irkMarkerSinceNs = 0;
                irkExpired = true;
            }
            if (bufferLength >= BTLEAdv::kDataLengthEventLength)
                wrap = true;
        }
        const uint32_t expired = lengthState.expired, aborts = lengthState.aborts;
        IOSimpleLockUnlock(lengthLock);
        if (irkExpired)
            noteHook("BTLEAdvIrkMarkersExpired", bumpCounter(irkMarkersExpired));
        // Their own counters: BTLEAdvLengthFailures counts copies that couldn't be sent or written back.
        noteChanged("BTLEAdvLengthExpired", expired, lengthExpiredSeen);
        noteChanged("BTLEAdvLengthAborts", aborts, lengthAbortsSeen);
    }
    if (wrap) {
        auto *delayed = static_cast<DelayedCompletion *>(IOMalloc(sizeof(DelayedCompletion)));
        if (delayed) {
            // The caller's completion is never modified: ours is a copy held in the same allocation, so
            // a caller that reuses its structure can't send a read pointing at a freed wrapper, and a
            // failed submit leaves the caller's structure as it was (audit BT01).
            delayed->original = *completion;
            delayed->buffer = dataBuffer;
            delayed->wrapped = *completion;
            delayed->wrapped.action = rewriteCompletion;
            delayed->wrapped.owner = delayed;
            delayed->lengthWrapped = lengthWrapped;
            const IOReturn result = FunctionCast(patched_pipe_io, orig_pipe_io)(that, dataBuffer, bytesTransferred,
                                                                                &delayed->wrapped, completionTimeoutMs);
            // A refused submit never calls the completion, so nothing else would free this. That is the
            // documented contract: IOUSBHostIOSource::io (which IOUSBHostPipe::io refers to) returns
            // "kIOReturnSuccess if the completion will be called in the future, otherwise error" (audit V-2).
            if (result != kIOReturnSuccess)
                IOFree(delayed, sizeof(*delayed));
            return result;
        }
    }
    return FunctionCast(patched_pipe_io, orig_pipe_io)(that, dataBuffer, bytesTransferred, completion, completionTimeoutMs);
}

struct ScoIsocCompletion {
    IOUSBHostIsochronousCompletion original;
    IOMemoryDescriptor *buffer;
    uint32_t frameListCount;
    IOUSBHostIsochronousCompletion wrapped;
};

static void scoIsocReadDone(void *owner, void *, IOReturn status, IOUSBHostIsochronousFrame *frameList) {
    auto *ctx = static_cast<ScoIsocCompletion *>(owner);
    const IOUSBHostIsochronousCompletion original = ctx->original;
    IOMemoryDescriptor *buffer = ctx->buffer;
    const uint32_t frameListCount = ctx->frameListCount;
    IOFree(ctx, sizeof(*ctx));

    if ((status == kIOReturnSuccess || status == kIOReturnUnderrun) &&
        frameList && buffer && frameListCount > 0 && lengthLock &&
        buffer->prepare(kIODirectionInOut) == kIOReturnSuccess) {
        bool active = false;
        uint32_t offset = 0;

        for (uint32_t i = 0; i < frameListCount; i++) {
            const uint32_t req = frameList[i].requestCount;
            const uint32_t comp = frameList[i].completeCount;
            if ((frameList[i].status == kIOReturnSuccess || frameList[i].status == kIOReturnUnderrun) && comp > 0) {
                uint8_t tmp[128];
                const uint32_t toRead = min(comp, uint32_t(sizeof(tmp)));
                const uint32_t got = uint32_t(buffer->readBytes(offset, tmp, toRead));
                IOSimpleLockLock(lengthLock);
                for (uint32_t j = 0; j < got; j++) {
                    const uint8_t b = tmp[j];
                    if (scoReframer.hciHdrGot < 3) {
                        scoReframer.hciHdr[scoReframer.hciHdrGot++] = b;
                        if (scoReframer.hciHdrGot == 3) {
                            scoReframer.hciNeed = scoReframer.hciHdr[2];
                            scoReframer.hciGot = 0;
                            if (scoReframer.hciNeed == 0)
                                scoReframer.hciHdrGot = 0;
                        }
                    } else {
                        if (scoReframer.hciNeed > 0 && scoReframer.hciNeed != 60) {
                            scoReframer.active96 = true;
                            scoReframer.lastH0 = scoReframer.hciHdr[0];
                            scoReframer.lastH1 = scoReframer.hciHdr[1] & 0x0F;
                            if (scoReframer.rxLen >= sizeof(scoReframer.rxBuf)) {
                                memmove(scoReframer.rxBuf, scoReframer.rxBuf + 1, sizeof(scoReframer.rxBuf) - 1);
                                scoReframer.rxLen = sizeof(scoReframer.rxBuf) - 1;
                            }
                            scoReframer.rxBuf[scoReframer.rxLen++] = b;
                        }
                        scoReframer.hciGot++;
                        if (scoReframer.hciGot >= scoReframer.hciNeed) {
                            if (scoReframer.hciNeed > 0 && scoReframer.hciNeed != 60)
                                scoInPkts96++;
                            scoReframer.hciHdrGot = 0;
                        }
                    }
                }
                IOSimpleLockUnlock(lengthLock);
            }
            offset += req;
        }

        IOSimpleLockLock(lengthLock);
        active = scoReframer.active96;
        if (active) {
            while (scoReframer.rxLen >= 60) {
                if (!scoReframer.synced) {
                    if (scoReframer.rxLen < 180)
                        break;
                    const uint8_t d1 = uint8_t(scoReframer.rxBuf[60] - scoReframer.rxBuf[0]);
                    const uint8_t d2 = uint8_t(scoReframer.rxBuf[120] - scoReframer.rxBuf[60]);
                    if (d1 >= 1 && d1 <= 2 && d2 >= 1 && d2 <= 2 &&
                        scoReframer.rxBuf[1] >= 10 && scoReframer.rxBuf[1] <= 58 &&
                        scoReframer.rxBuf[61] >= 10 && scoReframer.rxBuf[61] <= 58 &&
                        scoReframer.rxBuf[121] >= 10 && scoReframer.rxBuf[121] <= 58) {
                        scoReframer.synced = true;
                        scoReframer.lastSeq = uint8_t(scoReframer.rxBuf[0] - 1);
                    } else {
                        memmove(scoReframer.rxBuf, scoReframer.rxBuf + 1, scoReframer.rxLen - 1);
                        scoReframer.rxLen--;
                    }
                } else {
                    if (uint8_t(scoReframer.rxBuf[0] - scoReframer.lastSeq) > 16 || scoReframer.rxBuf[1] > 58) {
                        scoReframer.synced = false;
                        continue;
                    }
                    if (scoReframer.outLen + 63 <= sizeof(scoReframer.outBuf)) {
                        scoReframer.outBuf[scoReframer.outLen++] = scoReframer.lastH0;
                        scoReframer.outBuf[scoReframer.outLen++] = scoReframer.lastH1;
                        scoReframer.outBuf[scoReframer.outLen++] = 60;
                        lilu_os_memcpy(scoReframer.outBuf + scoReframer.outLen, scoReframer.rxBuf, 60);
                        scoReframer.outLen += 60;
                        scoReframer.lastSeq = scoReframer.rxBuf[0];
                        memmove(scoReframer.rxBuf, scoReframer.rxBuf + 60, scoReframer.rxLen - 60);
                        scoReframer.rxLen -= 60;
                        scoOutPkts60++;
                    } else {
                        break;
                    }
                }
            }
        }
        IOSimpleLockUnlock(lengthLock);

        if (active) {
            offset = 0;
            for (uint32_t i = 0; i < frameListCount; i++) {
                const uint32_t req = frameList[i].requestCount;
                uint8_t chunk[128];
                uint32_t take = 0;
                IOSimpleLockLock(lengthLock);
                take = min(req, min(scoReframer.outLen, uint32_t(sizeof(chunk))));
                if (take > 0) {
                    lilu_os_memcpy(chunk, scoReframer.outBuf, take);
                    if (scoReframer.outLen > take)
                        memmove(scoReframer.outBuf, scoReframer.outBuf + take, scoReframer.outLen - take);
                    scoReframer.outLen -= take;
                }
                IOSimpleLockUnlock(lengthLock);
                if (take > 0)
                    buffer->writeBytes(offset, chunk, take);
                frameList[i].completeCount = take;
                frameList[i].status = kIOReturnSuccess;
                offset += req;
            }
        }

        buffer->complete(kIODirectionInOut);
    }

    if (original.action)
        original.action(original.owner, original.parameter, status, frameList);
}

static IOReturn patched_pipe_isoc_io(void *that, IOMemoryDescriptor *dataBuffer, IOUSBHostIsochronousFrame *frameList,
                                     uint32_t frameListCount, uint64_t firstFrameNumber,
                                     IOUSBHostIsochronousCompletion *completion) {
    if (patchHfpCodec && that == __atomic_load_n(&scoOutPipe, __ATOMIC_RELAXED)) {
        return FunctionCast(patched_pipe_isoc_io, orig_pipe_isoc_io)(
            that, dataBuffer, frameList, frameListCount, 0, completion);
    }
    if (patchHfpCodec && that == __atomic_load_n(&scoInPipe, __ATOMIC_RELAXED) &&
        dataBuffer && frameList && frameListCount > 0 && completion && lengthLock) {
        auto *ctx = static_cast<ScoIsocCompletion *>(IOMalloc(sizeof(ScoIsocCompletion)));
        if (ctx) {
            ctx->original = *completion;
            ctx->buffer = dataBuffer;
            ctx->frameListCount = frameListCount;
            ctx->wrapped = {ctx, scoIsocReadDone, nullptr};
            const IOReturn result = FunctionCast(patched_pipe_isoc_io, orig_pipe_isoc_io)(
                that, dataBuffer, frameList, frameListCount, 0, &ctx->wrapped);
            if (result != kIOReturnSuccess)
                IOFree(ctx, sizeof(*ctx));
            return result;
        }
    }
    return FunctionCast(patched_pipe_isoc_io, orig_pipe_isoc_io)(
        that, dataBuffer, frameList, frameListCount, firstFrameNumber, completion);
}

static const char *usbHostPaths[] {"/System/Library/Extensions/IOUSBHostFamily.kext/Contents/MacOS/IOUSBHostFamily"};
static KernelPatcher::KextInfo usbHostInfo {"com.apple.iokit.IOUSBHostFamily", usbHostPaths, 1, {true}, {}, KernelPatcher::KextInfo::Unloaded};
static const char *apfsPaths[] {"/System/Library/Extensions/apfs.kext/Contents/MacOS/apfs"};
static KernelPatcher::KextInfo apfsInfo {"com.apple.filesystems.apfs", apfsPaths, 1, {true}, {}, KernelPatcher::KextInfo::Unloaded};

static const char *bootargOff[] = {"-btleadvoff"};
static const char *bootargDebug[] = {"-btleadvdbg"};
static const char *bootargBeta[] = {"-btleadvbeta"};

PluginConfiguration ADDPR(config) {
    xStringify(PRODUCT_NAME),
    parseModuleVersion(xStringify(MODULE_VERSION)),
    LiluAPI::AllowNormal | LiluAPI::AllowInstallerRecovery | LiluAPI::AllowSafeMode,
    bootargOff, arrsize(bootargOff),
    bootargDebug, arrsize(bootargDebug),
    bootargBeta, arrsize(bootargBeta),
    // Lilu disables a plugin outside this range. Each build declares only its own macOS version:
    // before 0.8.3 the Sequoia build declared Tahoe here too, so Lilu never started it on Sequoia.
#if defined(BTLEADV_VENTURA)
    KernelVersion::Ventura,
    KernelVersion::Ventura,
#elif defined(BTLEADV_SONOMA)
    KernelVersion::Sonoma,
    KernelVersion::Sonoma,
#elif defined(BTLEADV_SEQUOIA)
    KernelVersion::Sequoia,
    KernelVersion::Sequoia,
#else
    KernelVersion::Tahoe,
    KernelVersion::Tahoe,
#endif
    []() {
        // Off unless asked for, so this kext can sit in the EFI doing nothing.
        if (!checkKernelArgument("-btleadv"))
            return;
        // Advertising alone, to compare with both.
        patchScanning = !checkKernelArgument("-btlenoscan");
        patchDuplicateFilter = checkKernelArgument("-btleadvnodupfilter");
        patchLocalKeys = checkKernelArgument("-btleadvlocalkeys");
        patchIrkList = checkKernelArgument("-btleadvirklist");
        patchSwIrk = patchIrkList && checkKernelArgument("-btleadvswirk");
        patchIrkPauseAcl = !patchSwIrk && checkKernelArgument("-btleadvirkpauseacl");
        patchHfpCodec = checkKernelArgument("-btleadvhfpcodec");
        if (patchSwIrk)
            noteHook("BTLEAdvSwIrkEnabled", 1);
        if (patchHfpCodec) {
            sysctl_register_oid(&sysctl__kern_btleadv_hfp_lock);
            noteHook("BTLEAdvHfpCodecEnabled", 1);
        }
        if (patchIrkList && patchIrkPauseAcl)
            aclResumeCall = thread_call_allocate(runAclResume, nullptr);
        {
            uint32_t sched = 0;
            advLogOn = checkKernelArgument("-btleadvlog") ||
                (PE_parse_boot_argn("itlawdlsched", &sched, sizeof(sched)) && (sched & 2));
        }
        // For the integrity check of bluetoothd's patched pages (#62). Without any of these it stays off and the
        // pages are patched as before.
        pagesLock = IOLockAlloc();
        patchedPages = static_cast<BTLEAdv::PatchedPages *>(IOMalloc(sizeof(BTLEAdv::PatchedPages)));
        pageScratch = static_cast<uint8_t *>(IOMalloc(PAGE_SIZE));
        if (patchedPages)
            memset(patchedPages, 0, sizeof(BTLEAdv::PatchedPages));
        if (pagesLock && patchedPages && pageScratch)
            publishCall = thread_call_allocate(publishVerify, nullptr);
        if (!pagesLock || !patchedPages || !pageScratch || !publishCall) {
            SYSLOG("btleadv", "no memory for the integrity check fix, it stays off");
            if (patchedPages)
                IOFree(patchedPages, sizeof(BTLEAdv::PatchedPages));
            if (pageScratch)
                IOFree(pageScratch, PAGE_SIZE);
            if (pagesLock)
                IOLockFree(pagesLock);
            patchedPages = nullptr;
            pageScratch = nullptr;
            pagesLock = nullptr;
        }
        // -btleadvnoapfs skips the APFS hook (#121). The #62 crash after long uptimes can then come back.
        const bool noApfs = checkKernelArgument("-btleadvnoapfs");
        apfsHookWanted = pagesLock && !noApfs;
        {
            int keep = 0;
            keepSymbols = PE_parse_boot_argn("keepsyms", &keep, sizeof(keep)) && keep;
        }
        lilu.onPatcherLoadForce([](void *, KernelPatcher &patcher) {
            // Before anything else: the Boot KC's symbols are only sure to be there this early (#121).
            if (apfsHookWanted)
                findApfsVerify();
            KernelPatcher::RouteRequest route("_cs_validate_page", patched_cs_validate_page, orig_cs_validate);
            if (!patcher.routeMultipleLong(KernelPatcher::KernelID, &route, 1))
                SYSLOG("btleadv", "failed to route cs validation");
        });
        // Routed on its own: if it fails, bluetoothd is still patched, as before. BTLEAdvVerifyHook: 1 routed,
        // 0 failed, 2 skipped by -btleadvnoapfs, 3 skipped because the address wasn't found early and, without
        // keepsyms=1, a lookup by name now could read freed memory, 4 skipped because another plugin routed it
        // first and, without keepsyms=1, routing on top of its jump would make Lilu panic, 5 skipped because another
        // plugin routed it first with a short jump, which Lilu can't share even with keepsyms=1.
        if (noApfs) {
            SYSLOG("btleadv", "-btleadvnoapfs: APFS integrity check hook skipped");
            noteHook("BTLEAdvVerifyHook", 2);
        } else if (apfsHookWanted)
            lilu.onKextLoadForce(&apfsInfo, 1, [](void *, KernelPatcher &patcher, size_t index, mach_vm_address_t address, size_t size) {
                if (index != apfsInfo.loadIndex)
                    return;
                mach_vm_address_t from = apfsVerifyAddress;
                if (from && size && (from < address || from - address >= size))
                    from = 0;   // not inside the APFS that loaded
                mach_vm_address_t byName = 0;
                if (keepSymbols) {
                    // The symbols stay mapped, so Lilu's own lookup is safe: check the early address against it.
                    byName = patcher.solveSymbol(index, "_apfs_vnop_verify", address, size);
                    patcher.clearError();
                    if (from)
                        noteHook("BTLEAdvVerifyLookupMatch", byName == from ? 1 : 0);
                }
                uint32_t state = 3;
                if (byName && BTLEAdv::multiRouteWouldPanic(reinterpret_cast<const uint8_t *>(byName))) {
                    // Another plugin routed it first with a short jump, which Lilu can't chain onto even by name
                    // ("previous plugin had short jump type on a multiroute function"). Left out instead.
                    SYSLOG("btleadv", "integrity check hook skipped: another plugin already routes it with a short jump");
                    state = 5;
                } else if (byName) {
                    // By name, Lilu's multi-route call chains with another plugin's route of the same function,
                    // in either load order (#121: a NootedRed fork also hooks it, and routeFunctionLong panics on
                    // top of its slotted jump). 0.9.8 routed this way; it's only safe with the symbols mapped.
                    KernelPatcher::RouteRequest route("_apfs_vnop_verify", patched_apfs_verify, orig_apfs_verify);
                    patcher.clearError();
                    const bool ok = patcher.routeMultipleLong(index, &route, 1, address, size);
                    if (!ok) {
                        orig_apfs_verify = 0;
                        SYSLOG("btleadv", "failed to route the integrity check");
                    }
                    patcher.clearError();
                    state = ok ? 1 : 0;
                } else if (from && BTLEAdv::routeByAddressWouldPanic(reinterpret_cast<const uint8_t *>(from))) {
                    // Another plugin routed it first with a jump only routeMultipleLong can chain onto, and that
                    // needs a lookup by name. Left out instead of letting Lilu panic.
                    SYSLOG("btleadv", "integrity check hook skipped: another plugin already routes it, boot with keepsyms=1 to share it");
                    state = 4;
                } else if (from) {
                    patcher.clearError();
                    const mach_vm_address_t routed =
                        patcher.routeFunctionLong(from, reinterpret_cast<mach_vm_address_t>(patched_apfs_verify), true);
                    const bool ok = patcher.getError() == KernelPatcher::Error::NoError && routed && routed != EINVAL;
                    orig_apfs_verify = ok ? routed : 0;
                    state = ok ? 1 : 0;
                    if (!ok) {
                        SYSLOG("btleadv", "failed to route the integrity check");
                        patcher.clearError();
                    }
                } else {
                    SYSLOG("btleadv", "integrity check hook skipped: no early address and no keepsyms=1");
                }
                noteHook("BTLEAdvVerifyHook", state);
            });
        hciLock = IOLockAlloc();
        lengthLock = IOSimpleLockAlloc();
        if (!lengthLock)
            SYSLOG("btleadv", "no lock for the data length fix, it stays off");
        lilu.onKextLoadForce(&usbHostInfo, 1, [](void *, KernelPatcher &patcher, size_t index, mach_vm_address_t address, size_t size) {
            if (index != usbHostInfo.loadIndex || !hciLock)
                return;
            // Another plugin that loaded earlier (IntelBTPatcher, #131) may already route these functions with a
            // short jump, and Lilu panics if a second plugin routes them then. BTLEAdvFixup already does that
            // plugin's jobs, so leave all four hooks to it instead of panicking: the advertising patches in
            // bluetoothd still apply, the HCI fixes don't (BTLEAdvHookRouted 2).
            static const char *const usbTargets[] = {
                "__ZN15IOUSBHostDevice13deviceRequestEP9IOServiceRN11StandardUSB13DeviceRequestEPvP18IOMemoryDescriptorRjP19IOUSBHostCompletionj",
                "__ZN13IOUSBHostPipe2ioEP18IOMemoryDescriptorjP19IOUSBHostCompletionj",
                "__ZN13IOUSBHostPipe28initWithDescriptorsAndOwnersEPKN11StandardUSB18EndpointDescriptorEPKNS0_23ConfigurationDescriptorEP22AppleUSBHostControllerP15IOUSBHostDeviceP18IOUSBHostInterfaceht",
                "__ZN13IOUSBHostPipe28initWithDescriptorsAndOwnersEPKN11StandardUSB18EndpointDescriptorEPKNS0_37SuperSpeedEndpointCompanionDescriptorEP22AppleUSBHostControllerP15IOUSBHostDeviceP18IOUSBHostInterfaceht",
            };
            for (const char *target : usbTargets) {
                const mach_vm_address_t at = patcher.solveSymbol(index, target, address, size);
                patcher.clearError();   // one of the two pipe-creation symbols never exists
                if (at && BTLEAdv::multiRouteWouldPanic(reinterpret_cast<const uint8_t *>(at))) {
                    SYSLOG("btleadv", "USB hooks skipped: another plugin (IntelBTPatcher?) already routes %s; "
                           "disable it when you use -btleadv", target);
                    noteHook("BTLEAdvHookRouted", 2);
                    noteHook("BTLEAdvPipeHooks", 0);
                    return;
                }
            }
            KernelPatcher::RouteRequest route(
                "__ZN15IOUSBHostDevice13deviceRequestEP9IOServiceRN11StandardUSB13DeviceRequestEPvP18IOMemoryDescriptorRjP19IOUSBHostCompletionj",
                patched_device_request, orig_device_request);
            const bool routed = patcher.routeMultiple(index, &route, 1, address, size);
            if (!routed) {
                SYSLOG("btleadv", "failed to route device request");
                patcher.clearError();
            }
            noteHook("BTLEAdvHookRouted", routed ? 1 : 0);
            // The LE Data Length Change fix also needs the pipe object and its completions.
            KernelPatcher::RouteRequest ioRoute("__ZN13IOUSBHostPipe2ioEP18IOMemoryDescriptorjP19IOUSBHostCompletionj",
                                                patched_pipe_io, orig_pipe_io);
            const bool ioRouted = patcher.routeMultiple(index, &ioRoute, 1, address, size);
            if (!ioRouted) {
                SYSLOG("btleadv", "failed to route pipe io");
                patcher.clearError();
            }
            // 26.5 and later take the configuration descriptor where older builds take the
            // endpoint companion one. Only one of the two exists, so a miss is not an error.
            KernelPatcher::RouteRequest configRoute("__ZN13IOUSBHostPipe28initWithDescriptorsAndOwnersEPKN11StandardUSB18EndpointDescriptorEPKNS0_23ConfigurationDescriptorEP22AppleUSBHostControllerP15IOUSBHostDeviceP18IOUSBHostInterfaceht",
                                                    patched_init_pipe_config, orig_init_pipe_config);
            const bool configRouted = patcher.routeMultiple(index, &configRoute, 1, address, size);
            if (!configRouted)
                patcher.clearError();
            KernelPatcher::RouteRequest initRoute("__ZN13IOUSBHostPipe28initWithDescriptorsAndOwnersEPKN11StandardUSB18EndpointDescriptorEPKNS0_37SuperSpeedEndpointCompanionDescriptorEP22AppleUSBHostControllerP15IOUSBHostDeviceP18IOUSBHostInterfaceht",
                                                  patched_init_pipe, orig_init_pipe);
            const bool initRouted = patcher.routeMultiple(index, &initRoute, 1, address, size);
            if (!initRouted)
                patcher.clearError();
            if (!configRouted && !initRouted)
                SYSLOG("btleadv", "failed to route pipe creation");
            noteHook("BTLEAdvPipeHooks", (configRouted ? 1U : 0U) | (initRouted ? 2U : 0U) | (ioRouted ? 4U : 0U));
            KernelPatcher::RouteRequest isocRoute(
                "__ZN13IOUSBHostPipe2ioEP18IOMemoryDescriptorP25IOUSBHostIsochronousFramejyP30IOUSBHostIsochronousCompletion",
                patched_pipe_isoc_io, orig_pipe_isoc_io);
            const bool isocRouted = patcher.routeMultiple(index, &isocRoute, 1, address, size);
            if (!isocRouted) {
                SYSLOG("btleadv", "failed to route pipe isoc io");
                patcher.clearError();
            }
            noteHook("BTLEAdvScoIsocHooked", isocRouted ? 1U : 0U);
        });
    }
};

// Match Xcode's kext lifecycle. The kernel runs C++ initializers; libkmod
// forwards the start/stop callbacks through _realmain and _antimain.
extern "C" {
extern kern_return_t _start(kmod_info_t *, void *);
extern kern_return_t _stop(kmod_info_t *, void *);
extern kern_return_t BTLEAdvFixup_kern_start(kmod_info_t *, void *);
extern kern_return_t BTLEAdvFixup_kern_stop(kmod_info_t *, void *);
__attribute__((visibility("default"))) KMOD_EXPLICIT_DECL(com.retropineaple.BTLEAdvFixup, xStringify(MODULE_VERSION), _start, _stop)
__attribute__((visibility("hidden"))) kmod_start_func_t *_realmain = BTLEAdvFixup_kern_start;
__attribute__((visibility("hidden"))) kmod_stop_func_t *_antimain = BTLEAdvFixup_kern_stop;
__attribute__((visibility("hidden"))) int _kext_apple_cc = __APPLE_CC__;
}
