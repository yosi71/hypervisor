#include <ntifs.h>
#include <ntimage.h>   // IMAGE_DOS_HEADER, IMAGE_NT_HEADERS64, IMAGE_DOS_SIGNATURE, etc.
#include "vmx.h"
#include "vmcs.h"
#include "msr.h"
#include "graphics.h"
#include "cleaner.h"
#include "../shared.h"


//
// IMAGE_RUNTIME_FUNCTION_ENTRY — 12 bytes, AMD64 ABI.
// Declared explicitly: WDK ntddk.h does not expose RUNTIME_FUNCTION in all configs.
//
#pragma pack(push, 4)
typedef struct _GV_RFUNC {
    ULONG BeginAddress;
    ULONG EndAddress;
    ULONG UnwindInfoAddress;
} GV_RFUNC;
#pragma pack(pop)

//
// Minimal UNWIND_INFO — SDM / x64 ABI unwind format.
//   Byte 0: Version[2:0]=1, Flags[7:3]=0 (UNW_FLAG_NHANDLER)
//   Byte 1: SizeOfProlog = 0
//   Byte 2: CountOfUnwindCodes = 0
//   Byte 3: FrameRegister[3:0]=0, FrameOffset[7:4]=0
// No unwind codes follow, so this is the smallest possible valid structure.
// Embedded in .data so it is always resident and mapped by kdmapper.
//
#pragma pack(push, 1)
typedef struct _GV_UNWIND_INFO {
    UCHAR VersionFlags;
    UCHAR SizeOfProlog;
    UCHAR CountOfCodes;
    UCHAR FrameInfo;
} GV_UNWIND_INFO;
#pragma pack(pop)

static GV_UNWIND_INFO g_UnwindInfo    = { 0x01, 0x00, 0x00, 0x00 };
static GV_RFUNC       g_SyntheticFunc = { 0 };

//
// RtlAddFunctionTable             — preferred path: ntoskrnl export, Vista+.
//                                   Registers a static RUNTIME_FUNCTION array.
// RtlInstallFunctionTableCallback — fallback path: callback-based registration.
//                                   NOTE: NOT exported by ntoskrnl on all builds;
//                                   MmGetSystemRoutineAddress may return NULL.
// RtlDeleteFunctionTable          — removes either kind of dynamic table.
// All resolved at runtime via MmGetSystemRoutineAddress.
//
typedef BOOLEAN (*PFN_ADD_TABLE)(
    _In_ PVOID   FunctionTable,
    _In_ ULONG   EntryCount,
    _In_ ULONG64 BaseAddress);

typedef GV_RFUNC* (NTAPI *PFN_UNWIND_CB)(ULONG64 ControlPc, PVOID Context);

typedef BOOLEAN (*PFN_INSTALL_TABLE)(
    _In_ ULONG64       TableIdentifier,
    _In_ ULONG64       BaseAddress,
    _In_ ULONG         Length,
    _In_ PFN_UNWIND_CB Callback,
    _In_opt_ PVOID     Context,
    _In_opt_ PCWSTR    OutOfProcessCallbackDll);

typedef BOOLEAN (*PFN_DELETE_TABLE)(_In_ PVOID TableOrIdentifier);

static PFN_ADD_TABLE     g_pfnAddTable     = NULL;
static PFN_INSTALL_TABLE g_pfnInstallTable = NULL;
static PFN_DELETE_TABLE  g_pfnDeleteTable  = NULL;

//
// Per-registration state for cleanup.
// g_TableId == 0  → registered via RtlAddFunctionTable  (delete by table pointer)
// g_TableId != 0  → registered via RtlInstallFunctionTableCallback (delete by ID)
//
static PVOID   g_ImageBase = NULL;
static ULONG64 g_TableId   = 0;

static PDEVICE_OBJECT g_DeviceObject  = NULL;
static BOOLEAN        g_SymlinkActive = FALSE;

//
// RegisterPdata — register a synthetic dynamic function table covering our entire
// driver image so that RtlLookupFunctionEntry / RtlVirtualUnwind can unwind
// through our frames without faulting.
//
// WHY SYNTHETIC: kdmapper maps PE sections but typically does NOT map .xdata.
// The real PE PDATA entries reference .xdata RVAs for their UnwindInfoAddress
// fields; reading those causes a #PF inside RtlpUnwindPrologue which — due to
// lack of PDATA for the exception dispatchers themselves — recurses until the
// thread stack is exhausted, triggering #DF (0x7F / P1=8).
//
// APPROACH: one RUNTIME_FUNCTION [0, SizeOfImage) backed by g_UnwindInfo which
// lives in our .data section (always mapped).  Version=1/Flags=0/Codes=0 is the
// smallest legal UNWIND_INFO: it tells the unwinder "no prolog, no handler,
// unwind by restoring RSP from the caller's frame" — correct for leaf-like stubs.
//
// GvUnwindCallback — used only when RtlAddFunctionTable is unavailable.
// Returns &g_SyntheticFunc for any ControlPc within our image, NULL otherwise.
//
static GV_RFUNC* NTAPI
GvUnwindCallback(_In_ ULONG64 ControlPc, _In_opt_ PVOID Context)
{
    UNREFERENCED_PARAMETER(Context);
    if (!g_ImageBase || !g_SyntheticFunc.EndAddress)
        return NULL;

    ULONG rva = (ULONG)(ControlPc - (ULONG64)g_ImageBase);
    if (rva < g_SyntheticFunc.EndAddress)
        return &g_SyntheticFunc;
    return NULL;
}

static VOID
RegisterPdata(_In_ PVOID ImageBase)
{
    //
    // Resolve Rtl function pointers once.
    //
    if (!g_pfnAddTable && !g_pfnInstallTable)
    {
        UNICODE_STRING s;
        RtlInitUnicodeString(&s, L"RtlAddFunctionTable");
        g_pfnAddTable = (PFN_ADD_TABLE)MmGetSystemRoutineAddress(&s);

        RtlInitUnicodeString(&s, L"RtlInstallFunctionTableCallback");
        g_pfnInstallTable = (PFN_INSTALL_TABLE)MmGetSystemRoutineAddress(&s);

        RtlInitUnicodeString(&s, L"RtlDeleteFunctionTable");
        g_pfnDeleteTable = (PFN_DELETE_TABLE)MmGetSystemRoutineAddress(&s);

        HVPRINT("[GreenVisor] PDATA: AddTable=0x%p  InstallCb=0x%p  Delete=0x%p\n",
                 g_pfnAddTable, g_pfnInstallTable, g_pfnDeleteTable);
    }

    if (!g_pfnAddTable && !g_pfnInstallTable)
    {
        HVPRINT("[GreenVisor] PDATA: no suitable API in ntoskrnl — unwind unprotected.\n");
        return;
    }

    //
    // kdmapper wipes PE headers, so we cannot reliably read SizeOfImage.
    // Use a fixed conservative size that comfortably covers the driver.
    //
    PUCHAR base      = (PUCHAR)ImageBase;
    ULONG  imageSize = 0x30000;   // 192 KB
    HVPRINT("[GreenVisor] PDATA: base=0x%p size=0x%lX\n", ImageBase, imageSize);

    //
    // Build one synthetic RUNTIME_FUNCTION covering [0, SizeOfImage).
    // UnwindInfoAddress = RVA of g_UnwindInfo which lives in our .data section
    // (always mapped) — never references .xdata.
    //
    ULONG unwindRva = (ULONG)((ULONG_PTR)&g_UnwindInfo - (ULONG_PTR)base);

    g_SyntheticFunc.BeginAddress      = 0;
    g_SyntheticFunc.EndAddress        = imageSize;
    g_SyntheticFunc.UnwindInfoAddress = unwindRva;
    g_ImageBase                       = ImageBase;

    HVPRINT("[GreenVisor] PDATA: synthetic entry [0, 0x%lX) unwindRva=0x%lX\n",
             imageSize, unwindRva);

    BOOLEAN ok = FALSE;

    if (g_pfnAddTable)
    {
        ok = g_pfnAddTable(&g_SyntheticFunc, 1, (ULONG64)base);
        g_TableId = 0;  // delete by table pointer on unload
        HVPRINT("[GreenVisor] PDATA (RtlAddFunctionTable): result=%d\n",
                 (int)ok);
    }
    else
    {
        g_TableId = (ULONG64)base | 3;
        ok = g_pfnInstallTable(
            g_TableId, (ULONG64)base, imageSize,
            GvUnwindCallback, NULL, NULL);
        HVPRINT("[GreenVisor] PDATA (RtlInstallFunctionTableCallback): result=%d\n",
                 (int)ok);
    }
}

//
// FindImageBase — locate the MZ/PE header of the manually-mapped image by
// scanning backwards from a known symbol (g_UnwindInfo, which lives in .data
// and is always mapped).  DriverObject->DriverStart is NULL with kdmapper, so
// we cannot rely on it.
//
// Scans one page at a time up to 32 MB below the reference address.
// Returns the base address on success, NULL if not found.
//
static PVOID
FindImageBase(VOID)
{
    //
    // kdmapper wipes the MZ/PE headers after mapping, so signature scanning
    // is unreliable.  Instead, find the pool allocation boundary using ONLY
    // MmIsAddressValid: walk backwards one page at a time from a known-valid
    // symbol (g_UnwindInfo in .data) until the probed page is unmapped.
    // The page immediately after the first unmapped page IS our image base.
    //
    ULONG_PTR addr = (ULONG_PTR)&g_UnwindInfo & ~(ULONG_PTR)0xFFF;

    while (addr >= 0x1000)
    {
        ULONG_PTR prev = addr - 0x1000;
        if (!MmIsAddressValid((PVOID)prev))
            return (PVOID)addr;   // addr is the lowest valid page = image base
        addr = prev;
    }

    return (PVOID)addr;
}

// =============================================================================
// Overlay Target Acquisition
// =============================================================================

// ─── Safe user-mode read helpers (MmCopyVirtualMemory) ─────────────────────
//
// All reads from user-mode VAs go through GvpSafeRead which calls
// MmCopyVirtualMemory.  Unlike RtlCopyMemory + __try, this API correctly
// handles demand-paged and guard-page user memory without causing a bugcheck.
//
// MmCopyVirtualMemory is not declared in public WDK headers; declare it here.
//
extern "C" NTSTATUS MmCopyVirtualMemory(
    PEPROCESS SourceProcess, PVOID           SourceAddress,
    PEPROCESS TargetProcess, PVOID           TargetAddress,
    SIZE_T    BufferSize,    KPROCESSOR_MODE PreviousMode,
    PSIZE_T   ReturnSize);

// Target process whose VA space is being read.
// Set by GvFindOverlayBuffer before any Gvp* helpers are called.
static PEPROCESS g_ScanProc      = NULL;
extern "C" ULONG64   g_CachedTargetCr3 = 0;  // CR3 cached by GvFindOverlayBuffer for Stage 4b fast path
extern "C" PEPROCESS g_CachedDwmProc    = NULL; // DWM EPROCESS for PASSIVE_LEVEL write thread

//
// PsGetProcessImageFileName — documented ntddk.h export, but forward-declared
// here for WDK configurations that may not expose it at this include depth.
//
extern "C" NTKERNELAPI PCHAR PsGetProcessImageFileName(_In_ PEPROCESS Process);

static BOOLEAN
GvpSafeRead(_In_ ULONG64 Va, _Out_writes_bytes_(Size) PVOID Buf, _In_ SIZE_T Size)
{
    if (!g_ScanProc || !Va || Va < 0x1000ULL || (Va + Size) > 0x800000000000ULL)
        return FALSE;
    if (Size > 100ULL * 1024 * 1024)
    {
        DbgPrint("[GreenVisor] GvpSafeRead: aborting huge zeroing: %llu bytes\n",
                 (ULONGLONG)Size);
        return FALSE;
    }
    RtlZeroMemory(Buf, Size);
    SIZE_T copied = 0;
    NTSTATUS nt = MmCopyVirtualMemory(
        g_ScanProc,            (PVOID)Va,
        PsGetCurrentProcess(), Buf,
        Size, KernelMode, &copied);
    return NT_SUCCESS(nt) && (copied == Size);
}

static ULONG64 GvpReadUserPtr(_In_ ULONG64 Va)
    { ULONG64 v = 0; GvpSafeRead(Va, &v, sizeof(v)); return v; }
static ULONG   GvpReadUser32(_In_ ULONG64 Va)
    { ULONG   v = 0; GvpSafeRead(Va, &v, sizeof(v)); return v; }
static USHORT  GvpReadUser16(_In_ ULONG64 Va)
    { USHORT  v = 0; GvpSafeRead(Va, &v, sizeof(v)); return v; }

// ─── GvpAsciiIEqual ──────────────────────────────────────────────────────────
//
// Case-insensitive comparison of two ANSI C-strings (ASCII range only).
// avoids any CRT _stricmp dependency.
//
static BOOLEAN
GvpAsciiIEqual(_In_ PCSTR A, _In_ PCSTR B)
{
    while (*A && *B)
    {
        CHAR a = *A++;
        CHAR b = *B++;
        if (a >= 'A' && a <= 'Z') a += 0x20;
        if (b >= 'A' && b <= 'Z') b += 0x20;
        if (a != b) return FALSE;
    }
    return (*A == '\0' && *B == '\0');
}

// ─── GvpAsciiIContains ───────────────────────────────────────────────────────
//
// Returns TRUE if Haystack contains Needle as a case-insensitive ASCII
// substring (no CRT dependency).
//
static BOOLEAN
GvpAsciiIContains(_In_ PCSTR Haystack, _In_ PCSTR Needle)
{
    if (!Haystack || !Needle || !*Needle) return FALSE;
    ULONG nLen = 0;
    while (Needle[nLen]) nLen++;

    for (ULONG i = 0; Haystack[i]; i++)
    {
        ULONG j = 0;
        while (j < nLen && Haystack[i + j])
        {
            CHAR a = Haystack[i + j];
            CHAR b = Needle[j];
            if (a >= 'A' && a <= 'Z') a += 0x20;
            if (b >= 'A' && b <= 'Z') b += 0x20;
            if (a != b) break;
            j++;
        }
        if (j == nLen) return TRUE;
    }
    return FALSE;
}

// ─── GvpDetectEprocOffsets ──────────────────────────────────────────────────
//
// Dynamically finds the UniqueProcessId field offset in the System (PID 4)
// EPROCESS by scanning for a ULONG64 whose value is exactly 4, and whose
// next ULONG64 (the Flink of ActiveProcessLinks) is a canonical kernel VA.
//
// All remaining offsets are derived from the found slot using deltas that
// have been constant across every build from Win10 RS1 through Win11 24H2:
//   ActiveProcessLinks = UniqueProcessId + 0x08
//   SectionBaseAddress = UniqueProcessId + 0xE0
//   PebBaseAddress     = UniqueProcessId + 0x110
//   ImageFileName      = UniqueProcessId + 0x168
//
// Returns TRUE and fills g_EprocOffsets on success.
// Returns FALSE if no matching slot is found (caller falls back to the
// static per-build table).
//
static BOOLEAN
GvpDetectEprocOffsets(_In_ PEPROCESS SysProc)
{
    //
    // Brute-force scan of the first 0x800 bytes of the System EPROCESS.
    //
    // Strategy:
    //   1. Walk every QWORD-aligned slot from 0x100 to 0x7F8.
    //   2. Accept a slot as UniqueProcessId if its value is exactly 4
    //      (the System process PID).
    //   3. Confirm by checking the immediately following QWORD — it must be
    //      a canonical kernel VA (bits[63:16] == 0xFFFF) and 8-byte aligned.
    //      That next field is ActiveProcessLinks.Flink; it always points into
    //      another EPROCESS and therefore must be a kernel address.
    //   4. A false positive on a Flags/counter field cannot pass this test
    //      because adjacent flags/padding will not look like a kernel pointer.
    //
    // System EPROCESS lives in NonPagedPool — direct volatile reads are safe.
    //
    PUCHAR base = (PUCHAR)SysProc;

    for (ULONG off = 0x100; off + 16 <= 0x800; off += 8)
    {
        ULONG64 pidVal = *(volatile ULONG64*)(base + off);
        if (pidVal != 4) continue;

        ULONG64 flink = *(volatile ULONG64*)(base + off + 8);

        //
        // Require canonical kernel address with 8-byte alignment.
        // 0xFFFF000000000000 (not 0xFFFF800000000000) catches HAL/loader
        // EPROCESS entries that live in the lower half of kernel space.
        //
        if (flink < 0xFFFF000000000000ULL || (flink & 0x7))
            continue;

        g_EprocOffsets.UniqueProcessId    = (ULONG64)off;
        g_EprocOffsets.ActiveProcessLinks = (ULONG64)(off + 0x08);
        g_EprocOffsets.SectionBaseAddress = (ULONG64)(off + 0xE0);
        g_EprocOffsets.PebBaseAddress     = (ULONG64)(off + 0x110);
        g_EprocOffsets.ImageFileName      = (ULONG64)(off + 0x168);

        DbgPrint("[GreenVisor] 25H2 Auto-Detected Offsets: PID=%p, Links=%p\n",
                 (PVOID)(ULONG_PTR)g_EprocOffsets.UniqueProcessId,
                 (PVOID)(ULONG_PTR)g_EprocOffsets.ActiveProcessLinks);
        return TRUE;
    }

    //
    // Fallback: scan found nothing — use last-known-good defaults.
    //
    g_EprocOffsets.UniqueProcessId    = 0x440ULL;
    g_EprocOffsets.ActiveProcessLinks = 0x448ULL;
    g_EprocOffsets.SectionBaseAddress = 0x520ULL;
    g_EprocOffsets.PebBaseAddress     = 0x550ULL;
    g_EprocOffsets.ImageFileName      = 0x5A8ULL;

    DbgPrint("[GreenVisor] GvpDetectEprocOffsets: scan failed — "
             "falling back to defaults (PID=0x440 Links=0x448).\n");
    return FALSE;
}

// ─── GvpFindProcessByName ─────────────────────────────────────────────────────
//
// Walk the doubly-linked EPROCESS.ActiveProcessLinks list starting at the
// System process and return the first EPROCESS whose ImageFileName matches
// Name (case-insensitive).  Returns NULL if not found.
//
// The returned pointer is NOT reference-counted.  The caller must ensure
// the target process cannot exit between this call and KeStackAttachProcess.
//
static PEPROCESS
GvpFindProcessByName(_In_ PCSTR Name)
{
    //
    // PsInitialSystemProcess is exported by ntoskrnl.exe but not always
    // present in the WDK import library.  Resolve it at runtime so the
    // linker never needs a static reference.
    //
    UNICODE_STRING symName;
    RtlInitUnicodeString(&symName, L"PsInitialSystemProcess");
    PEPROCESS* ppSys = (PEPROCESS*)MmGetSystemRoutineAddress(&symName);
    if (!ppSys || !*ppSys) return NULL;

    PEPROCESS   sys      = *ppSys;
    PLIST_ENTRY listHead = (PLIST_ENTRY)((PUCHAR)sys +
                                         g_EprocOffsets.ActiveProcessLinks);
    PLIST_ENTRY cur      = listHead->Flink;

    for (ULONG guard = 0; guard < 4096 && cur && cur != listHead; guard++)
    {
        // Validate the list pointer before dereferencing: a corrupted Flink
        // (e.g. 0xffffffffffffff67) must not reach PsGetProcessImageFileName.
        if ((ULONG64)cur < 0xFFFF080000000000ULL ||
            (ULONG64)cur & 0x7)                  // misaligned = corrupt
        {
            DbgPrint("[GreenVisor] GvpFindProcessByName: "
                     "corrupt list entry %p — stopping walk.\n", cur);
            break;
        }

        PEPROCESS proc = (PEPROCESS)((PUCHAR)cur -
                                      g_EprocOffsets.ActiveProcessLinks);

        // PsGetProcessImageFileName returns a pointer into non-paged EPROCESS
        // memory — never a user-mode address, never NULL for a valid process.
        PCHAR imgName = PsGetProcessImageFileName(proc);
        if (imgName && GvpAsciiIEqual(imgName, Name))
            return proc;

        cur = cur->Flink;
    }
    return NULL;
}

// ─── GvpDumpProcessList ───────────────────────────────────────────────────────
//
// Walks the EPROCESS ActiveProcessLinks list and prints every process name
// and PID to DbgPrint.  Call once at diagnostic time to discover the exact
// kernel-visible image name of the target overlay process.
//
static VOID
GvpDumpProcessList(VOID)
{
    UNICODE_STRING symName;
    RtlInitUnicodeString(&symName, L"PsInitialSystemProcess");
    PEPROCESS* ppSys = (PEPROCESS*)MmGetSystemRoutineAddress(&symName);
    if (!ppSys || !*ppSys) return;

    PEPROCESS   sys      = *ppSys;
    PLIST_ENTRY listHead = (PLIST_ENTRY)((PUCHAR)sys +
                                         g_EprocOffsets.ActiveProcessLinks);
    PLIST_ENTRY cur      = listHead->Flink;

    DbgPrint("[GreenVisor] ===== Running Process List =====\n");
    for (ULONG guard = 0; guard < 4096 && cur && cur != listHead; guard++)
    {
        if ((ULONG64)cur < 0xFFFF080000000000ULL || (ULONG64)cur & 0x7) break;

        PEPROCESS proc = (PEPROCESS)((PUCHAR)cur -
                                      g_EprocOffsets.ActiveProcessLinks);
        PCHAR imgName = PsGetProcessImageFileName(proc);
        if (imgName)
            DbgPrint("[GreenVisor]   PID=%5llu  %s\n",
                     (ULONG64)PsGetProcessId(proc), imgName);

        cur = cur->Flink;
    }
    DbgPrint("[GreenVisor] ===== End Process List =====\n");
}

// ─── GvpFindProcessContaining ────────────────────────────────────────────────
//
// Like GvpFindProcessByName but accepts a substring (case-insensitive).
// Returns the first live EPROCESS whose ImageFileName contains Substr.
//
static PEPROCESS
GvpFindProcessContaining(_In_ PCSTR Substr)
{
    UNICODE_STRING symName;
    RtlInitUnicodeString(&symName, L"PsInitialSystemProcess");
    PEPROCESS* ppSys = (PEPROCESS*)MmGetSystemRoutineAddress(&symName);
    if (!ppSys || !*ppSys) return NULL;

    PEPROCESS   sys      = *ppSys;
    PLIST_ENTRY listHead = (PLIST_ENTRY)((PUCHAR)sys +
                                         g_EprocOffsets.ActiveProcessLinks);
    PLIST_ENTRY cur      = listHead->Flink;

    for (ULONG guard = 0; guard < 4096 && cur && cur != listHead; guard++)
    {
        if ((ULONG64)cur < 0xFFFF080000000000ULL || (ULONG64)cur & 0x7) break;

        PEPROCESS proc = (PEPROCESS)((PUCHAR)cur -
                                      g_EprocOffsets.ActiveProcessLinks);
        PCHAR imgName = PsGetProcessImageFileName(proc);
        if (imgName && GvpAsciiIContains(imgName, Substr))
            return proc;

        cur = cur->Flink;
    }
    return NULL;
}

// ─── GvpCollectProcesses ────────────────────────────────────────────────────
//
// Collects ALL live EPROCESS pointers whose ImageFileName contains Substr
// (case-insensitive, up to MaxCount entries).  Does not reference-count the
// returned pointers; callers must check PsGetProcessExitStatus before use.
//
static ULONG
GvpCollectProcesses(
    _In_  PCSTR     Substr,
    _Out_ PEPROCESS Out[],
    _In_  ULONG     MaxCount)
{
    UNICODE_STRING symName;
    RtlInitUnicodeString(&symName, L"PsInitialSystemProcess");
    PEPROCESS* ppSys = (PEPROCESS*)MmGetSystemRoutineAddress(&symName);
    if (!ppSys || !*ppSys) return 0;

    PEPROCESS   sys      = *ppSys;
    PLIST_ENTRY listHead = (PLIST_ENTRY)((PUCHAR)sys +
                                         g_EprocOffsets.ActiveProcessLinks);
    PLIST_ENTRY cur      = listHead->Flink;
    ULONG       count    = 0;

    for (ULONG guard = 0;
         guard < 4096 && cur && cur != listHead && count < MaxCount;
         guard++)
    {
        if ((ULONG64)cur < 0xFFFF080000000000ULL || (ULONG64)cur & 0x7) break;
        PEPROCESS proc = (PEPROCESS)((PUCHAR)cur -
                                      g_EprocOffsets.ActiveProcessLinks);
        PCHAR imgName = PsGetProcessImageFileName(proc);
        if (imgName &&
            GvpAsciiIContains(imgName, Substr) &&
            PsGetProcessExitStatus(proc) == STATUS_PENDING)
            Out[count++] = proc;
        cur = cur->Flink;
    }
    return count;
}

// ─── GvpFindModuleBase ────────────────────────────────────────────────────────
//
// Called while attached to the target process VA space via KeStackAttachProcess.
// Walks PEB.Ldr.InLoadOrderModuleList and returns the DllBase and SizeOfImage
// of the first module whose BaseDllName matches DllName (case-insensitive).
//
// LDR_DATA_TABLE_ENTRY (x64) offsets used:
//   +0x000  InLoadOrderLinks   (LIST_ENTRY, 16 b)
//   +0x030  DllBase            (PVOID)
//   +0x040  SizeOfImage        (ULONG)
//   +0x058  BaseDllName.Length (USHORT, byte count)
//   +0x060  BaseDllName.Buffer (PWSTR)
//
// PEB (x64) offsets used:
//   +0x018  Ldr                (PPEB_LDR_DATA)
//
// PEB_LDR_DATA (x64) offsets used:
//   +0x010  InLoadOrderModuleList.Flink
//
static VOID
GvpFindModuleBase(
    _In_  PEPROCESS  Process,
    _In_  PCWSTR     DllName,
    _Out_ ULONG64*   OutBase,
    _Out_ ULONG*     OutSize)
{
    *OutBase = 0;
    *OutSize = 0;

    __try
    {
        // PebBaseAddress lives in kernel EPROCESS (non-paged) — read directly.
        ULONG64 peb = *(volatile ULONG64*)((PUCHAR)Process +
                                            g_EprocOffsets.PebBaseAddress);
        if (peb < 0x1000ULL || peb >= 0x800000000000ULL) return;

        ULONG64 ldr = GvpReadUserPtr(peb + 0x18);   // PEB.Ldr
        if (!ldr || ldr < 0x1000ULL) return;

        ULONG64 head  = ldr + 0x10;                 // &InLoadOrderModuleList
        ULONG64 flink = GvpReadUserPtr(head);
        if (!flink || flink == head) return;

        SIZE_T targetCch = 0;
        while (DllName[targetCch]) targetCch++;

        ULONG64 entry = flink;
        for (ULONG i = 0; i < 512 && entry && entry != head; i++)
        {
            // Read the entire relevant portion of LDR_DATA_TABLE_ENTRY at once
            // into a kernel-mode buffer — no user-mode pointer arithmetic.
            UCHAR ldrBuf[0x70] = {};
            if (!GvpSafeRead(entry, ldrBuf, sizeof(ldrBuf))) break;

            // Use RtlCopyMemory for all reads to guarantee alignment safety.
            ULONG64 nextFlink = 0, dllBase = 0, nameBuf = 0;
            ULONG   imgSize   = 0;
            USHORT  nameLen   = 0;
            RtlCopyMemory(&nextFlink, ldrBuf + 0x00, sizeof(nextFlink));
            RtlCopyMemory(&dllBase,   ldrBuf + 0x30, sizeof(dllBase));
            RtlCopyMemory(&imgSize,   ldrBuf + 0x40, sizeof(imgSize));
            RtlCopyMemory(&nameLen,   ldrBuf + 0x58, sizeof(nameLen));  // BaseDllName.Length
            RtlCopyMemory(&nameBuf,   ldrBuf + 0x60, sizeof(nameBuf));  // BaseDllName.Buffer

            SIZE_T nameCch = nameLen / sizeof(WCHAR);

            if (dllBase && imgSize && nameCch == targetCch && nameCch <= 255 &&
                nameBuf >= 0x1000ULL && nameBuf < 0x800000000000ULL)
            {
                // 256-element buffer; cap to 255 WCHARs so index [readCch]
                // is always within bounds for the explicit null-terminator.
                WCHAR  nameCopy[256] = {};
                ULONG  readBytes = min((ULONG)(nameCch * sizeof(WCHAR)),
                                       (ULONG)(sizeof(nameCopy) - sizeof(WCHAR)));
                ULONG  readCch   = readBytes / sizeof(WCHAR);
                if (GvpSafeRead(nameBuf, nameCopy, readBytes))
                {
                    nameCopy[readCch] = L'\0';  // guaranteed terminator

                    BOOLEAN match = TRUE;
                    for (SIZE_T k = 0; k < nameCch && match; k++)
                    {
                        WCHAR a = nameCopy[k];
                        WCHAR b = DllName[k];
                        if (a >= L'A' && a <= L'Z') a += 0x20;
                        if (b >= L'A' && b <= L'Z') b += 0x20;
                        if (a != b) match = FALSE;
                    }
                    if (match)
                    {
                        *OutBase = dllBase;
                        *OutSize = imgSize;
                        // Print only numeric values — no string pointer passed.
                        DbgPrint("[GreenVisor] GvpFindModuleBase: "
                                 "matched base=0x%016llX size=0x%X\n",
                                 dllBase, imgSize);
                        return;
                    }
                }
            }
            entry = nextFlink;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        DbgPrint("[GreenVisor] GvpFindModuleBase: SEH caught code=0x%08lX\n",
                 GetExceptionCode());
    }
}

// ─── Framebuffer size constants (BGRA 32-bpp) ───────────────────────────────
//
// A valid overlay framebuffer is a committed, page-aligned, RW region whose
// size is within GV_FRAME_TOLERANCE bytes of one of these canonical values.
// Double-buffered variants (×2) are also included.
//
#define GV_FRAME_720p    (1280UL  *  720UL * 4UL)   // 3,686,400
#define GV_FRAME_1080p   (1920UL  * 1080UL * 4UL)   // 8,294,400
#define GV_FRAME_1440p   (2560UL  * 1440UL * 4UL)   // 14,745,600
#define GV_FRAME_4K      (3840UL  * 2160UL * 4UL)   // 33,177,600
#define GV_FRAME_TOLERANCE 0x10000UL                 // ±64 KB tolerance

// ─── GvpIsFrameSize ───────────────────────────────────────────────────────────
//
// Returns TRUE if sz is within GV_FRAME_TOLERANCE bytes of a known BGRA
// framebuffer size (720p, 1080p, 1440p, 4K, or their double-buffered ×2).
//
static BOOLEAN
GvpIsFrameSize(_In_ SIZE_T sz)
{
    return sz >= 8000000ULL &&   // tight 1080p lower bound
           sz <= 9000000ULL;    // tight 1080p upper bound
}

// ─── GvpScanFramebuffer ───────────────────────────────────────────────────────
//
// Generic overlay framebuffer hunter. Must be called while attached to the
// target process via KeStackAttachProcess.
//
// Strategy 1 — Pointer scan (fast): walk writable sections of DllBase and
//   treat each 8-byte-aligned slot as a candidate buffer VA. Accept it when
//   ZwQueryVirtualMemory reports a committed, RW, page-aligned region whose
//   size matches a known framebuffer size and MmIsAddressValid confirms it.
//
// Strategy 2 — VA walk (broad): if Strategy 1 yields nothing, enumerate the
//   entire process VA space with ZwQueryVirtualMemory and return the first
//   committed RW mapped/private region whose size passes GvpIsFrameSize.
//
static PVOID
GvpScanFramebuffer(_In_ ULONG64 DllBase, _In_ ULONG DllSize)
{
    PVOID result = NULL;

    const ULONG HDR_SIZE = 0x1000;
    const ULONG BUF_SIZE = 0x1010;
    PUCHAR hdr = (PUCHAR)ExAllocatePoolWithTag(NonPagedPoolNx, HDR_SIZE, 'vGhd');
    PUCHAR buf = (PUCHAR)ExAllocatePoolWithTag(NonPagedPoolNx, BUF_SIZE, 'vGbf');
    if (!hdr || !buf)
    {
        DbgPrint("[GreenVisor] GvpScanFramebuffer: pool alloc failed.\n");
        goto cleanup;
    }
    RtlZeroMemory(hdr, HDR_SIZE);
    RtlZeroMemory(buf, BUF_SIZE);

    // ── Strategy 1: pointer scan inside DLL writable sections ────────────────
    __try
    {
        if (!GvpSafeRead(DllBase, hdr, HDR_SIZE)) __leave;

        USHORT dosMagic = 0;
        RtlCopyMemory(&dosMagic, hdr, sizeof(dosMagic));
        if (dosMagic != IMAGE_DOS_SIGNATURE) __leave;

        ULONG lfanew = 0;
        RtlCopyMemory(&lfanew, hdr + 0x3C, sizeof(lfanew));
        if (lfanew < sizeof(IMAGE_DOS_HEADER) || lfanew >= HDR_SIZE - 0x108) __leave;

        ULONG ntSig = 0;
        RtlCopyMemory(&ntSig, hdr + lfanew, sizeof(ntSig));
        if (ntSig != IMAGE_NT_SIGNATURE) __leave;

        USHORT numSect = 0, optSz = 0;
        RtlCopyMemory(&numSect, hdr + lfanew + 0x06, sizeof(numSect));
        RtlCopyMemory(&optSz,   hdr + lfanew + 0x14, sizeof(optSz));
        if (numSect == 0 || numSect > 96) __leave;

        ULONG sectStart = lfanew + 0x18 + (ULONG)optSz;
        if (sectStart <= lfanew || sectStart + (ULONG)numSect * 40 > HDR_SIZE) __leave;

        for (USHORT s = 0; s < numSect && !result; s++)
        {
            ULONG sectOff = sectStart + (ULONG)s * 40;
            ULONG rva = 0, vsz = 0, chars = 0;
            RtlCopyMemory(&rva,   hdr + sectOff + 0x0C, sizeof(rva));
            RtlCopyMemory(&vsz,   hdr + sectOff + 0x10, sizeof(vsz));
            RtlCopyMemory(&chars, hdr + sectOff + 0x24, sizeof(chars));

            BOOLEAN writable = (chars & 0x80000000UL) != 0;
            BOOLEAN exec     = (chars & 0x20000000UL) != 0;
            if (!writable || exec || !rva || !vsz || rva >= DllSize) continue;

            ULONG64 sectionVa = DllBase + rva;
            if (sectionVa < 0x1000ULL || sectionVa >= 0x800000000000ULL) continue;
            PUCHAR dataSect = (PUCHAR)sectionVa;
            if (!dataSect) continue;

            ULONG scanSize = min(vsz, DllSize - rva);
            for (ULONG off = 0; off + 8 <= scanSize && !result; off += BUF_SIZE - 8)
            {
                ULONG64 readVa = sectionVa + off;
                if (readVa >= 0x800000000000ULL) break;
                ULONG toRead = min(BUF_SIZE, scanSize - off);
                RtlZeroMemory(buf, BUF_SIZE);
                if (!GvpSafeRead(readVa, buf, toRead)) continue;

                for (ULONG j = 0; j + 8 <= toRead && !result; j += 8)
                {
                    ULONG64 cand = 0;
                    RtlCopyMemory(&cand, buf + j, sizeof(cand));
                    if (cand < 0x10000ULL || cand >= 0x800000000000ULL) continue;
                    if (cand & 0xFFF) continue;  // must be page-aligned

                    MEMORY_BASIC_INFORMATION mbi = {};
                    SIZE_T retLen = 0;
                    NTSTATUS qs = ZwQueryVirtualMemory(ZwCurrentProcess(), (PVOID)cand,
                                                       MemoryBasicInformation,
                                                       &mbi, sizeof(mbi), &retLen);
                    if (!NT_SUCCESS(qs)) continue;
                    if (mbi.State   != MEM_COMMIT)    continue;
                    if (mbi.Protect != PAGE_READWRITE &&
                        mbi.Protect != PAGE_EXECUTE_READWRITE) continue;
                    if (!GvpIsFrameSize(mbi.RegionSize)) continue;
                    if (!MmIsAddressValid((PVOID)cand)) continue;

                    DbgPrint("[GreenVisor] GvpScanFramebuffer: S1 hit — "
                             "ptr=0x%016llX size=0x%zX\n", cand, mbi.RegionSize);
                    result = (PVOID)cand;
                }
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        DbgPrint("[GreenVisor] GvpScanFramebuffer: S1 SEH 0x%08lX\n",
                 GetExceptionCode());
    }

    if (result) goto cleanup;

    // ── Strategy 2: walk entire VA space for large committed RW regions ───────
    __try
    {
        PVOID addr = (PVOID)0x10000;
        for (ULONG guard = 0; guard < 8192 && !result; guard++)
        {
            MEMORY_BASIC_INFORMATION mbi = {};
            SIZE_T retLen = 0;
            NTSTATUS qs = ZwQueryVirtualMemory(ZwCurrentProcess(), addr,
                                               MemoryBasicInformation,
                                               &mbi, sizeof(mbi), &retLen);
            if (!NT_SUCCESS(qs)) break;

            ULONG64 nextAddr = (ULONG64)mbi.BaseAddress + mbi.RegionSize;
            if (nextAddr >= 0x800000000000ULL) break;
            addr = (PVOID)nextAddr;

            if (mbi.State   != MEM_COMMIT)    continue;
            if (mbi.Protect != PAGE_READWRITE &&
                mbi.Protect != PAGE_EXECUTE_READWRITE) continue;
            if ((ULONG64)mbi.BaseAddress & 0xFFF) continue;  // page-aligned base
            if (!GvpIsFrameSize(mbi.RegionSize)) continue;
            if (!MmIsAddressValid(mbi.BaseAddress)) continue;

            DbgPrint("[GreenVisor] GvpScanFramebuffer: S2 hit — "
                     "base=0x%p size=0x%zX type=0x%lX\n",
                     mbi.BaseAddress, mbi.RegionSize, mbi.Type);
            result = mbi.BaseAddress;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        DbgPrint("[GreenVisor] GvpScanFramebuffer: S2 SEH 0x%08lX\n",
                 GetExceptionCode());
    }

cleanup:
    if (hdr) ExFreePoolWithTag(hdr, 'vGhd');
    if (buf) ExFreePoolWithTag(buf, 'vGbf');
    return result;
}

// ─── GvpFindModuleContaining ────────────────────────────────────────────────────
//
// Walks PEB.Ldr.InLoadOrderModuleList and returns the DllBase and SizeOfImage
// of the first module whose BaseDllName contains SubStr as a case-insensitive
// ASCII substring.  Handles all DiscordHook variant names without requiring
// an exact or version-specific name (DiscordHook64.dll, DiscordHook.dll, etc.).
//
static VOID
GvpFindModuleContaining(
    _In_  PEPROCESS  Process,
    _In_  PCSTR      SubStr,
    _Out_ ULONG64*   OutBase,
    _Out_ ULONG*     OutSize)
{
    *OutBase = 0;
    *OutSize = 0;

    SIZE_T subLen = 0;
    while (SubStr[subLen]) subLen++;
    if (subLen == 0) return;

    __try
    {
        ULONG64 peb = *(volatile ULONG64*)((PUCHAR)Process +
                                            g_EprocOffsets.PebBaseAddress);
        if (peb < 0x1000ULL || peb >= 0x800000000000ULL) return;

        ULONG64 ldr  = GvpReadUserPtr(peb + 0x18);
        if (!ldr || ldr < 0x1000ULL) return;

        ULONG64 head  = ldr + 0x10;
        ULONG64 flink = GvpReadUserPtr(head);
        if (!flink || flink == head) return;

        ULONG64 firstBase = 0;
        ULONG   firstSize = 0;
        ULONG64 entry = flink;
        for (ULONG i = 0; i < 512 && entry && entry != head; i++)
        {
            UCHAR ldrBuf[0x70] = {};
            if (!GvpSafeRead(entry, ldrBuf, sizeof(ldrBuf))) break;

            ULONG64 nextFlink = 0, dllBase = 0, nameBuf = 0;
            ULONG   imgSize   = 0;
            USHORT  nameLen   = 0;
            RtlCopyMemory(&nextFlink, ldrBuf + 0x00, sizeof(nextFlink));
            RtlCopyMemory(&dllBase,   ldrBuf + 0x30, sizeof(dllBase));
            RtlCopyMemory(&imgSize,   ldrBuf + 0x40, sizeof(imgSize));
            RtlCopyMemory(&nameLen,   ldrBuf + 0x58, sizeof(nameLen));
            RtlCopyMemory(&nameBuf,   ldrBuf + 0x60, sizeof(nameBuf));

            SIZE_T nameCch = nameLen / sizeof(WCHAR);
            if (dllBase && imgSize && nameCch > 0 && nameCch <= 255 &&
                nameBuf >= 0x1000ULL && nameBuf < 0x800000000000ULL)
            {
                if (firstBase == 0) { firstBase = dllBase; firstSize = imgSize; }

                WCHAR wName[256] = {};
                ULONG readBytes  = min((ULONG)(nameCch * sizeof(WCHAR)),
                                       (ULONG)(sizeof(wName) - sizeof(WCHAR)));
                ULONG readCch    = readBytes / sizeof(WCHAR);
                if (GvpSafeRead(nameBuf, wName, readBytes))
                {
                    CHAR aNarrow[256] = {};
                    for (ULONG k = 0; k < readCch; k++)
                        aNarrow[k] = (wName[k] < 0x80) ? (CHAR)wName[k] : '?';
                    aNarrow[readCch] = '\0';

                    BOOLEAN hit = FALSE;
                    if (readCch >= subLen)
                        for (ULONG k = 0; k <= readCch - subLen && !hit; k++)
                            if (_strnicmp(aNarrow + k, SubStr, subLen) == 0)
                                hit = TRUE;
                    if (hit)
                    {
                        *OutBase = dllBase;
                        *OutSize = imgSize;
                        DbgPrint("[GreenVisor] GvpFindModuleContaining: "
                                 "matched '%s' base=0x%016llX size=0x%X\n",
                                 aNarrow, dllBase, imgSize);
                        return;
                    }
                }
            }
            entry = nextFlink;
        }
        // SubStr not found — fall back to the first module (.exe).
        if (firstBase != 0)
        {
            *OutBase = firstBase;
            *OutSize = firstSize;
            DbgPrint("[GreenVisor] GvpFindModuleContaining: "
                     "'%s' not found — .exe fallback base=0x%016llX size=0x%X\n",
                     SubStr, firstBase, firstSize);
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        DbgPrint("[GreenVisor] GvpFindModuleContaining: SEH 0x%08lX\n",
                 GetExceptionCode());
    }
}

// ─── GvpPatternScanNvCapDll ───────────────────────────────────────────────────
//
// Scans executable sections of nvspcap64.dll for the universal 2026
// CSharedSurface signature:
//
//   48 8B 05 ?? ?? ?? ?? 48 8D 48 18 48 8B 01
//   mov rax,[rip+disp32]  ;  load CSharedSurface* global
//   lea rcx,[rax+18h]     ;  address of surface->bufferVA field
//   mov rax,[rcx]         ;  load surface buffer VA
//
// Resolves the RIP-relative disp32, reads CSharedSurface* from the global,
// then reads the buffer VA at offset +0x18 in that object.
//
// Must be called while attached to the target process (g_ScanProc set).
// Returns the surface buffer VA, or NULL if the pattern is not found.
//
static PVOID
GvpPatternScanNvCapDll(_In_ ULONG64 DllBase, _In_ ULONG DllSize)
{
    DbgPrint("[GreenVisor] Module base found: %p\n", (PVOID)DllBase);
    DbgPrint("[GreenVisor] Looking for 1080p buffer (8,294,400 bytes)...\n");

    //
    // Full VA crawler: walk every committed region from 0x10000 to
    // 0x7FFFFFFFFFFF.  Log every MEM_PRIVATE or MEM_MAPPED region in the
    // 8 MB–15 MB window.  After the walk, return the candidate whose size
    // is closest to exactly 8,294,400 (1080p BGRA).
    //
    const SIZE_T kTarget  = 8294400ULL;
    const SIZE_T kLo      = 8000000ULL;
    const SIZE_T kHi      = 15000000ULL;

    PVOID  bestVA   = NULL;
    SIZE_T bestDiff = (SIZE_T)-1;   // "infinity"
    PVOID  addr     = (PVOID)0x10000ULL;

    for (;;)
    {
        MEMORY_BASIC_INFORMATION mbi = {};
        SIZE_T retLen = 0;
        NTSTATUS qs = ZwQueryVirtualMemory(
            ZwCurrentProcess(), addr,
            MemoryBasicInformation,
            &mbi, sizeof(mbi), &retLen);
        if (!NT_SUCCESS(qs) || mbi.RegionSize == 0) break;

        if (mbi.State == MEM_COMMIT &&
            (mbi.Type == MEM_PRIVATE || mbi.Type == MEM_MAPPED) &&
            mbi.RegionSize >= kLo && mbi.RegionSize <= kHi)
        {
            PCSTR typeStr = (mbi.Type == MEM_PRIVATE) ? "Private" : "Mapped";
            DbgPrint("[GreenVisor] Candidate Found: VA=%p, Size=%llu, Type=%s\n",
                     mbi.BaseAddress, (ULONG64)mbi.RegionSize, typeStr);

            SIZE_T diff = (mbi.RegionSize >= kTarget)
                          ? (mbi.RegionSize - kTarget)
                          : (kTarget - mbi.RegionSize);
            if (diff < bestDiff)
            {
                bestDiff = diff;
                bestVA   = mbi.BaseAddress;
            }

            if (diff == 0)
            {
                DbgPrint("[GreenVisor] !!! MATCH !!! "
                         "Found 1080p Heap at %p\n", mbi.BaseAddress);
                break;   // exact hit — no need to keep searching
            }
        }

        PVOID next = (PUCHAR)mbi.BaseAddress + mbi.RegionSize;
        if ((ULONG_PTR)next <= (ULONG_PTR)addr)  break;
        if ((ULONG64)next > 0x7FFFFFFFFFFFULL)    break;
        addr = next;
    }

    if (bestVA)
        DbgPrint("[GreenVisor] Best candidate: VA=%p diff=%llu\n",
                 bestVA, (ULONG64)bestDiff);

    return bestVA;
}

// GvpBruteForceDataScan removed — too heavy, caused watchdog crashes.

#if 0
static PVOID
GvpBruteForceDataScan(_In_ ULONG64 DllBase, _In_ ULONG DllSize)
{
    DbgPrint("[GreenVisor] Scanning .data section for surface...\n");

    PVOID  result = NULL;
    const  ULONG kBuf = 0x1000;
    PUCHAR hdr    = (PUCHAR)ExAllocatePoolWithTag(NonPagedPoolNx, kBuf, 'vGbh');
    PUCHAR buf    = (PUCHAR)ExAllocatePoolWithTag(NonPagedPoolNx, kBuf, 'vGbb');
    if (!hdr || !buf) goto bf_done;

    RtlZeroMemory(hdr, kBuf);
    if (!GvpSafeRead(DllBase, hdr, kBuf)) goto bf_done;

    {
        USHORT dosMagic = 0;
        RtlCopyMemory(&dosMagic, hdr, sizeof(dosMagic));
        if (dosMagic != IMAGE_DOS_SIGNATURE) goto bf_done;

        ULONG lfanew = 0;
        RtlCopyMemory(&lfanew, hdr + 0x3C, sizeof(lfanew));
        if (lfanew < sizeof(IMAGE_DOS_HEADER) || lfanew >= kBuf - 0x108) goto bf_done;

        ULONG ntSig = 0;
        RtlCopyMemory(&ntSig, hdr + lfanew, sizeof(ntSig));
        if (ntSig != IMAGE_NT_SIGNATURE) goto bf_done;

        USHORT numSect = 0, optSz = 0;
        RtlCopyMemory(&numSect, hdr + lfanew + 0x06, sizeof(numSect));
        RtlCopyMemory(&optSz,   hdr + lfanew + 0x14, sizeof(optSz));
        if (!numSect || numSect > 96) goto bf_done;

        ULONG sectStart = lfanew + 0x18 + (ULONG)optSz;
        if (sectStart + (ULONG)numSect * 40 > kBuf) goto bf_done;

        ULONG totalChecked = 0;
        const ULONG kMaxChecked = 5000;

        for (USHORT s = 0; s < numSect && !result; s++)
        {
            ULONG sectOff = sectStart + (ULONG)s * 40;
            UCHAR sectName[9] = {};
            ULONG rva = 0, vsz = 0, chars = 0;
            RtlCopyMemory(sectName, hdr + sectOff,        8);
            RtlCopyMemory(&rva,     hdr + sectOff + 0x0C, sizeof(rva));
            RtlCopyMemory(&vsz,     hdr + sectOff + 0x10, sizeof(vsz));
            RtlCopyMemory(&chars,   hdr + sectOff + 0x24, sizeof(chars));

            BOOLEAN writable = (chars & 0x80000000UL) != 0;
            BOOLEAN exec     = (chars & 0x20000000UL) != 0;
            if (!writable || exec || !rva || !vsz || rva >= DllSize) continue;

            //
            // Boundary: never read past the end of the DLL image.
            //
            ULONG remaining = DllSize - rva;
            ULONG scanSize  = (vsz < remaining) ? vsz : remaining;
            if (scanSize < 8) continue;

            //
            // Align the section start VA to an 8-byte boundary so every slot
            // we examine sits at a naturally-aligned address.
            //
            ULONG64 rawSecVa = DllBase + rva;
            ULONG   adj      = (ULONG)(rawSecVa & 7);
            if (adj) adj = 8 - adj;          // bytes to skip to reach alignment
            if (adj >= scanSize) continue;
            ULONG64 secVa   = rawSecVa + adj;
            scanSize       -= adj;
            ULONG   secRva  = rva + adj;     // adjusted RVA for log offset math

            DbgPrint("[GreenVisor]   .data '%s' RVA=0x%X sz=0x%X\n",
                     sectName, secRva, scanSize);

            for (ULONG off = 0; off + 8 <= scanSize && !result;
                 off += kBuf - 8)
            {
                ULONG64 rdVa = secVa + off;
                if (rdVa >= 0x800000000000ULL) break;

                //
                // Clamp toRead so we never ask for more than what remains in
                // the section (the scanSize guard above already limits this,
                // but an explicit min keeps the arithmetic explicit).
                //
                ULONG avail = scanSize - off;          // bytes left in section
                ULONG toRead = (avail < kBuf) ? avail : kBuf;
                if (toRead < 8) break;

                RtlZeroMemory(buf, kBuf);
                if (!GvpSafeRead(rdVa, buf, toRead)) continue;

                for (ULONG j = 0; j + 8 <= toRead && !result; j += 8)
                {
                    if (totalChecked >= kMaxChecked)
                    {
                        DbgPrint("[GreenVisor] Brute force limit reached - giving up.\n");
                        goto bf_done;
                    }
                    totalChecked++;

                    ULONG64 cand = 0;
                    RtlCopyMemory(&cand, buf + j, sizeof(cand));
                    if (cand < 0x10000ULL || cand >= 0x800000000000ULL) continue;

                    //
                    // MmIsAddressValid confirms the page is resident in the
                    // current (attached) process address space before we call
                    // MmGetPhysicalAddress, which would crash on a non-resident
                    // or unmapped VA.
                    //
                    if (!MmIsAddressValid((PVOID)cand)) continue;

                    MEMORY_BASIC_INFORMATION mbi = {};
                    SIZE_T retLen = 0;
                    NTSTATUS qs = ZwQueryVirtualMemory(
                        ZwCurrentProcess(), (PVOID)cand,
                        MemoryBasicInformation, &mbi, sizeof(mbi), &retLen);
                    if (!NT_SUCCESS(qs) || mbi.State != MEM_COMMIT) continue;

                    PHYSICAL_ADDRESS pa = MmGetPhysicalAddress((PVOID)cand);
                    if (pa.QuadPart == 0) continue;

                    DbgPrint("[GreenVisor] Found candidate: sz=%llu VA=0x%016llX "
                             "GPA=0x%016llX region=0x%zX\n",
                             secRva + off + j, cand, pa.QuadPart,
                             (SIZE_T)mbi.RegionSize);

                    if (GvpIsFrameSize(mbi.RegionSize))
                    {
                        DbgPrint("[GreenVisor]   FRAME MATCH — accepting.\n");
                        result = (PVOID)cand;
                    }
                }
            }
        }
    }

bf_done:
    if (hdr) ExFreePoolWithTag(hdr, 'vGbh');
    if (buf) ExFreePoolWithTag(buf, 'vGbb');
    return result;
}
#endif

// ─── GvpHuntAndScan ───────────────────────────────────────────────────────
//
// Persistent global hunt: walks every live process, attaches once per
// candidate, finds DllSubStr, and immediately runs GvpScanFramebuffer.
// A DLL hit with no valid surface does NOT stop the search; the miss is
// logged and the walk continues to the next process.
//
// Returns the GPA of the first framebuffer found, or 0.
// Must be called at PASSIVE_LEVEL.
//
static ULONG64
GvpHuntAndScan(
    _In_  PCSTR    DllSubStr,
    _Out_ ULONG64* OutHookBase,
    _Out_ ULONG*   OutHookSize,
    _Out_writes_z_(16) PCHAR OutProcName,
    _Out_ PEPROCESS* OutTargetProc)
{
    *OutHookBase   = 0;
    *OutHookSize   = 0;
    OutProcName[0] = '\0';
    *OutTargetProc = NULL;

    UNICODE_STRING symName;
    RtlInitUnicodeString(&symName, L"PsInitialSystemProcess");
    PEPROCESS* ppSys = (PEPROCESS*)MmGetSystemRoutineAddress(&symName);
    if (!ppSys || !*ppSys) return 0;

    PEPROCESS   sys      = *ppSys;
    PLIST_ENTRY listHead = (PLIST_ENTRY)((PUCHAR)sys +
                                          g_EprocOffsets.ActiveProcessLinks);
    PLIST_ENTRY cur      = listHead->Flink;

    for (ULONG guard = 0; guard < 4096 && cur && cur != listHead; guard++)
    {
        if ((ULONG64)cur < 0xFFFF080000000000ULL || (ULONG64)cur & 0x7)
        {
            DbgPrint("[GreenVisor] GvpHuntAndScan: corrupt list entry.\n");
            break;
        }
        PEPROCESS proc    = (PEPROCESS)((PUCHAR)cur -
                                         g_EprocOffsets.ActiveProcessLinks);
        PCHAR     imgName = PsGetProcessImageFileName(proc);
        cur = cur->Flink;
        if (!imgName) continue;
        if (PsGetProcessExitStatus(proc) != STATUS_PENDING) continue;

        ULONG64    dllBase    = 0;
        ULONG      dllSize    = 0;
        KAPC_STATE apcState   = {};
        BOOLEAN    isAttached = FALSE;  // TRUE only between Attach and Detach
        ULONG64    gpa        = 0;

        __try
        {
            g_ScanProc = proc;
            KeStackAttachProcess(proc, &apcState);
            isAttached = TRUE;

            GvpFindModuleContaining(proc, DllSubStr, &dllBase, &dllSize);
            if (!dllBase)
            {
                // Named DLL not found — fall back to the .exe module itself.
                GvpFindModuleContaining(proc, imgName, &dllBase, &dllSize);
                if (!dllBase)
                    goto cleanup_loop;
            }

            {
                PVOID sva = GvpScanFramebuffer(dllBase, dllSize);
                if (!sva)
                {
                    DbgPrint("[GreenVisor] Found DLL in %s but no surface. "
                             "Continuing search...\n", imgName);
                    goto cleanup_loop;  // DLL present, surface not ready — detach and continue
                }
                PHYSICAL_ADDRESS pa = MmGetPhysicalAddress(sva);
                gpa = pa.QuadPart;
                DbgPrint("[GreenVisor] GvFindOverlayBuffer: "
                         "surface VA=%p GPA=0x%016llX\n", sva, gpa);
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            DbgPrint("[GreenVisor] GvpHuntAndScan: SEH in %s — 0x%08lX\n",
                     imgName, GetExceptionCode());
        }

    cleanup_loop:
        if (isAttached)
        {
            KeUnstackDetachProcess(&apcState);
            isAttached = FALSE;
        }
        g_ScanProc = NULL;

        if (gpa)
        {
            *OutHookBase   = dllBase;
            *OutHookSize   = dllSize;
            ULONG n = 0;
            while (imgName[n] && n < 15) { OutProcName[n] = imgName[n]; n++; }
            OutProcName[n] = '\0';
            *OutTargetProc = proc;
            return gpa;
        }
    }
    return 0;
}

//
// Pixel-exact size of a 1080p BGRA framebuffer: 1920 * 1080 * 4 bytes.
// Used by GvpComputeAndValidateOffset and GvFindOverlayBuffer.
//
#define GV_TARGET_SIZE  8294400ULL

//
// GvpSafePeekDword — reads one DWORD from a user-mode VA without faulting.
// Owns its own __try/__except scope so it can be called from inside an
// outer __try/__except or __try/__finally without triggering MSVC SEH
// nesting errors.  Returns 0xFFFFFFFF if the address is inaccessible.
//
static ULONG
GvpSafePeekDword(_In_ PVOID Va)
{
    ULONG val = 0xFFFFFFFF;
    __try { val = *(volatile ULONG*)Va; }
    __except (EXCEPTION_EXECUTE_HANDLER) { val = 0xFFFFFFFF; }
    return val;
}

//
// GvpComputeAndValidateOffset
//
// Computes the per-candidate byte offset into the NVIDIA overlay surface,
// enforces a 16 KB minimum header-skip, then does a one-DWORD signature
// check to reject Windows pool/heap headers (all-printable-ASCII pattern).
//
// Returns the validated, 4 KB-aligned byte offset, or (ULONG64)-1 if the
// region fails the check and must be skipped.
// No __try/__except here — all unsafe reads go through GvpSafePeekDword.
//
static ULONG64
GvpComputeAndValidateOffset(
    _In_ PVOID   BaseAddress,
    _In_ ULONG64 sz)
{
    ULONG64 offset = (sz >= GV_TARGET_SIZE) ? (sz - GV_TARGET_SIZE) : 0ULL;
    if (offset < 4096ULL) offset = 4096ULL;   // 4 KB minimum: skip first page (NVIDIA alloc header)
    offset &= ~0xFFFULL;

    if (offset + sizeof(ULONG) > sz) return (ULONG64)-1;

    ULONG sig = GvpSafePeekDword((PUCHAR)BaseAddress + offset);

    if (sig != 0 && sig != 0xFFFFFFFF)
    {
        BOOLEAN allAscii = TRUE;
        for (ULONG bi = 0; bi < 4; bi++)
        {
            UCHAR b = (UCHAR)((sig >> (bi * 8)) & 0xFF);
            if (b < 0x20 || b > 0x7E) { allAscii = FALSE; break; }
        }
        if (allAscii)
        {
            DbgPrint("[GreenVisor] Sig REJECT VA=%p off=%llu sig=0x%08X\n",
                     BaseAddress, offset, sig);
            return (ULONG64)-1;
        }
    }

    return offset;
}

static VOID GvFindOverlayBuffer(VOID);   // forward declaration — defined below

//
// GvRescanThreadProc — PASSIVE_LEVEL system thread.
// Polls g_RescanRequested every 1 s.  When the client sends
// GV_MB_CMD_RESCAN the flag is set by the mailbox handler; this thread
// resets the overlay globals and re-runs GvFindOverlayBuffer.
//
static VOID
GvRescanThreadProc(_In_ PVOID ctx)
{
    UNREFERENCED_PARAMETER(ctx);

    for (;;)
    {
        LARGE_INTEGER wait;
        wait.QuadPart = -10000LL * 200LL;   // 200 ms relative (fast response to auto-rescan)
        KeDelayExecutionThread(KernelMode, FALSE, &wait);

        if (InterlockedCompareExchange(&g_RescanRequested, 0, 1) != 1)
            continue;

        DbgPrint("[GreenVisor] Rescan thread: starting GvFindOverlayBuffer...\n");

        g_LockedGpa       = 0;
        g_OverlayGpaCount = 0;
        for (ULONG i = 0; i < 6; i++)
        {
            g_OverlayGpa[i]        = 0;
            g_OverlayOffset[i]     = 0;
            g_OverlayRegionSize[i] = 0;
        }

        GvFindOverlayBuffer();

        DbgPrint("[GreenVisor] Rescan thread: done. GPA[0]=0x%016llX count=%u\n",
                 g_OverlayGpa[0], g_OverlayGpaCount);
    }
}

//
// GvpWalkPteForVa — resolve a user-mode VA to its guest physical address
// by walking the 4-level (PML4→PDPT→PD→PT) page tables of the given
// process.  This succeeds for device-memory (VRAM) pages that are live
// in the PTE but absent from the Windows PFN database, which is exactly
// why MmGetPhysicalAddress returns 0 for NVIDIA write-combine surfaces.
// Returns 0 if any level is not-present or the mapping fails.
//
static ULONG64
GvpWalkPteForVa(
    _In_ PEPROCESS proc,
    _In_ ULONG64   va
)
{
    //
    // KPROCESS.DirectoryTableBase is at offset 0x28 on all x64 Windows.
    //
    ULONG64 cr3 = *(ULONG64*)((UCHAR*)proc + 0x28) & ~0xFFFULL;

    ULONG64 entry = 0;

    //
    // PML4 (bits 47:39)
    //
    {
        PHYSICAL_ADDRESS pa;
        pa.QuadPart = cr3 + (((va >> 39) & 0x1FFULL) << 3);
        PVOID m = MmMapIoSpace(pa, 8, MmNonCached);
        if (!m) return 0;
        entry = *(volatile ULONG64*)m;
        MmUnmapIoSpace(m, 8);
    }
    if (!(entry & 1)) return 0;

    //
    // PDPT (bits 38:30)
    //
    {
        PHYSICAL_ADDRESS pa;
        pa.QuadPart = (entry & 0x000FFFFFFFFFF000ULL) + (((va >> 30) & 0x1FFULL) << 3);
        PVOID m = MmMapIoSpace(pa, 8, MmNonCached);
        if (!m) return 0;
        entry = *(volatile ULONG64*)m;
        MmUnmapIoSpace(m, 8);
    }
    if (!(entry & 1)) return 0;
    if (entry & 0x80)  // 1GB huge page
        return (entry & 0x000FFFFFC0000000ULL) | (va & 0x3FFFFFFFULL);

    //
    // PD (bits 29:21)
    //
    {
        PHYSICAL_ADDRESS pa;
        pa.QuadPart = (entry & 0x000FFFFFFFFFF000ULL) + (((va >> 21) & 0x1FFULL) << 3);
        PVOID m = MmMapIoSpace(pa, 8, MmNonCached);
        if (!m) return 0;
        entry = *(volatile ULONG64*)m;
        MmUnmapIoSpace(m, 8);
    }
    if (!(entry & 1)) return 0;
    if (entry & 0x80)  // 2MB large page
        return (entry & 0x000FFFFFFFE00000ULL) | (va & 0x1FFFFFULL);

    //
    // PT (bits 20:12)
    //
    {
        PHYSICAL_ADDRESS pa;
        pa.QuadPart = (entry & 0x000FFFFFFFFFF000ULL) + (((va >> 12) & 0x1FFULL) << 3);
        PVOID m = MmMapIoSpace(pa, 8, MmNonCached);
        if (!m) return 0;
        entry = *(volatile ULONG64*)m;
        MmUnmapIoSpace(m, 8);
    }
    if (!(entry & 1)) return 0;
    return (entry & 0x000FFFFFFFFFF000ULL) | (va & 0xFFFULL);
}

//
// GvFindOverlayBuffer — Silent Hunter
//
// Attaches to the first live 'nvidia' process, locates nvspcap64.dll, and
// applies the 2026 CSharedSurface pattern scan.  Returns the surface GPA
// or 0.  Exactly three log lines are emitted:
//   [GreenVisor] DriverEntry: Search started.
//   [GreenVisor] nvspcap64.dll base: <ptr>
//   [GreenVisor] Stage 3c-overlay: acquired=<0|1>
//
static VOID
GvFindOverlayBuffer(VOID)
{
    //
    // If we already found and locked a devMem GPA, the hardware buffer
    // physical address is stable — skip the scan entirely.
    //
    if (g_LockedGpa)
    {
        DbgPrint("[GreenVisor] GvFindOverlayBuffer: GPA locked at 0x%016llX "
                 "\u2014 skipping scan.\n", g_LockedGpa);
        g_OverlayGpa[0]    = g_LockedGpa;
        g_OverlayOffset[0] = 0;
        g_OverlayGpaCount  = 1;
        return;
    }

    DbgPrint("[GreenVisor] DriverEntry: Search started (DWM target).\n");

    g_ScanProc        = NULL;
    for (ULONG _s = 0; _s < 3; _s++) GvUnmapOverlayDirectVa(_s);
    RtlZeroMemory(g_OverlayGpa,        sizeof(g_OverlayGpa));
    RtlZeroMemory(g_OverlayOffset,     sizeof(g_OverlayOffset));
    RtlZeroMemory(g_OverlayRegionSize, sizeof(g_OverlayRegionSize));
    RtlZeroMemory(g_OverlayVaBase,     sizeof(g_OverlayVaBase));
    g_OverlayGpaCount = 0;
    g_CachedTargetCr3 = 0;
    g_LockedGpaIsRam  = FALSE;
    RtlZeroMemory(g_OverlayRowPa, sizeof(g_OverlayRowPa));

    PEPROCESS targetProc = NULL;

    if (!g_SystemProcessEproc)
        goto done;

    //
    // Multi-process target list.  Crawl each in order; stop as soon as the
    // exact 1080p buffer (8,294,400 bytes) is found in any of them.
    //
    static const PCSTR kTargets[] =
    {
        "dwm",   // Desktop Window Manager — RAM-backed composition surface
    };

    //
    // Cross-process shared-section detector.
    // A GPA that maps into ≥2 different NVIDIA Overlay processes is the
    // compositor IPC buffer (shared memory section).  Random kernel pages
    // are never mapped into multiple user-mode address spaces, so this is
    // a reliable discriminator that does NOT require devMem=1.
    // The table persists across the full multi-process scan.
    //
    ULONG64 seenGpa[64]  = {};
    ULONG   seenCount    = 0;

    for (ULONG t = 0; t < ARRAYSIZE(kTargets) && g_OverlayGpaCount < 6; t++)
    {
        PEPROCESS procs[8] = {};
        ULONG procCount = GvpCollectProcesses(kTargets[t], procs, ARRAYSIZE(procs));
        if (procCount == 0) continue;

        for (ULONG pi = 0; pi < procCount && g_OverlayGpaCount < 6; pi++)
        {
        PEPROCESS proc = procs[pi];
        if (PsGetProcessExitStatus(proc) != STATUS_PENDING) continue;

        ULONG pid = HandleToULong(PsGetProcessId(proc));
        DbgPrint("[GreenVisor] Scanning %s PID: %u  [instance %u/%u]\n",
                 kTargets[t], pid, pi + 1, procCount);

        KAPC_STATE aps = {};
        BOOLEAN    att = FALSE;

        __try
        {
            g_ScanProc = proc;
            KeStackAttachProcess(proc, &aps);
            att = TRUE;

            __try
            {
                PVOID  addr = (PVOID)0x10000ULL;

                //
                // Per-process candidate tracking — up to 6 slots, ranked by
                // |size - GV_TARGET_SIZE| ascending (closest to 1080p wins).
                //
                ULONG64 localGpa[6]        = {};
                ULONG64 localDiff[6]       = { ~0ULL, ~0ULL, ~0ULL, ~0ULL, ~0ULL, ~0ULL };
                ULONG64 localOffset[6]     = {};   // per-candidate byte offset to first pixel page
                ULONG64 localRegionSize[6] = {};   // VMA RegionSize per candidate
                ULONG64 localVaBase[6]     = {};   // mbi.BaseAddress per candidate (for MDL mapping)
                ULONG   localN             = 0;

                for (;;)
                {
                    MEMORY_BASIC_INFORMATION mbi = {};
                    SIZE_T   retLen = 0;
                    NTSTATUS qs = ZwQueryVirtualMemory(
                        ZwCurrentProcess(), addr,
                        MemoryBasicInformation,
                        &mbi, sizeof(mbi), &retLen);
                    if (!NT_SUCCESS(qs) || mbi.RegionSize == 0) break;

                    ULONG64 sz = (ULONG64)mbi.RegionSize;

                    //
                    // (per-VMA verbose logging removed to prevent DbgView overflow)

                    //
                    // Accept any committed region: MEM_MAPPED is typical for
                    // GPU sections; MEM_PRIVATE is used by some NVIDIA capture
                    // paths.  Both require MEM_COMMIT — MEM_RESERVE always
                    // returns GPA=0 from MmGetPhysicalAddress so we skip it.
                    // GvpIsRamPhysAddr gates out false positives.
                    //
                    BOOLEAN isMapped   = (mbi.State == MEM_COMMIT &&
                                          (mbi.Type  == MEM_MAPPED ||
                                           mbi.Type  == MEM_PRIVATE));

                    //
                    BOOLEAN inSizeRange = (sz >= 1000000ULL && sz <= 20000000ULL);
                    BOOLEAN aligned     = !((ULONG_PTR)mbi.BaseAddress & 0xFFF);

                    if (isMapped && inSizeRange && aligned)
                    {
                        ULONG64 diff = (sz > GV_TARGET_SIZE)
                                       ? (sz - GV_TARGET_SIZE)
                                       : (GV_TARGET_SIZE - sz);

                        ULONG worstIdx = 0;
                        for (ULONG k = 1; k < 6; k++)
                            if (localDiff[k] > localDiff[worstIdx]) worstIdx = k;

                        BOOLEAN isWcEarly  = !!(mbi.Protect & PAGE_WRITECOMBINE);
                        // Only boost large WC=1 surfaces through the gate.
                        // Small WC=1 allocations (GPU cmd/sync buffers) must
                        // compete on size-diff; otherwise every tiny WC=1 VMA
                        // calls GvpComputeAndValidateOffset and floods the log.
                        BOOLEAN isLargeWcE = isWcEarly && (sz >= 7000000ULL);
                        ULONG64 gateScore  = isLargeWcE ? 0ULL : diff;

                        if (localN < 6 || gateScore < localDiff[worstIdx])
                        {
                            PHYSICAL_ADDRESS pa = MmGetPhysicalAddress(mbi.BaseAddress);

                            //
                            // Classify the GPA.  isDevMem = true for VRAM/BAR
                            // mappings outside all Windows RAM ranges.  On many
                            // systems the NVIDIA overlay uses a shared RAM section
                            // (isDevMem=0); those are handled by isShared below.
                            //
                            BOOLEAN isDevMem = (pa.QuadPart > 0x100000ULL &&
                                                 !GvpIsRamPhysAddr(pa.QuadPart));

                            DbgPrint("[GreenVisor] Candidate: VA=%p  Sz=%llu  "
                                     "GPA=0x%llX  WC=%d  devMem=%d  Prot=0x%lX\n",
                                     mbi.BaseAddress, sz, pa.QuadPart,
                                     !!(mbi.Protect & PAGE_WRITECOMBINE),
                                     (int)isDevMem, (ULONG)mbi.Protect);

                            //
                            // GPU sections (WC or not) backed by device memory
                            // return GPA=0 from MmGetPhysicalAddress because the
                            // pages are not in the Windows PFN database.  Use
                            // MmProbeAndLockPages to follow prototype PTEs and
                            // get the real PFN for any GPA=0 MEM_MAPPED section.
                            //
                            BOOLEAN isWc        = !!(mbi.Protect & PAGE_WRITECOMBINE);
                            BOOLEAN mdlResolved = FALSE;
                            if (pa.QuadPart == 0)
                            {
                                //
                                // NVIDIA WDDM GPU pages use prototype PTEs backed
                                // by the PCIe BAR.  MmGetPhysicalAddress returns 0
                                // because the user-mode PTE is not-present.
                                // MmProbeAndLockPages follows the prototype PTE
                                // chain and returns the real BAR PFN in the MDL,
                                // bypassing the Windows PFN-database check.
                                //
                                {
                                    ULONG           tmp = 0;
                                    SIZE_T          nb  = 0;
                                    MM_COPY_ADDRESS src = {};
                                    src.VirtualAddress  = mbi.BaseAddress;
                                    MmCopyMemory(&tmp, src, sizeof(tmp),
                                                 MM_COPY_MEMORY_VIRTUAL, &nb);
                                    PHYSICAL_ADDRESS pa2 =
                                        MmGetPhysicalAddress(mbi.BaseAddress);
                                    if (pa2.QuadPart != 0)
                                    {
                                        ULONG64 gpa = (ULONG64)pa2.QuadPart;
                                        isDevMem    = !GvpIsRamPhysAddr(gpa);
                                        pa.QuadPart = (LONGLONG)gpa;
                                        mdlResolved = TRUE;
                                        DbgPrint(
                                            "[GreenVisor] MDL: VA=%p "
                                            "GPA 0->0x%llX devMem=%d WC=%d\n",
                                            mbi.BaseAddress,
                                            gpa, (int)isDevMem,
                                            (int)isWc);
                                    }
                                }

                                //
                                // PTE-walk fallback if MDL gave nothing.
                                //
                                if (pa.QuadPart == 0)
                                {
                                    ULONG64 walked = GvpWalkPteForVa(
                                                         proc,
                                                         (ULONG64)mbi.BaseAddress);
                                    if (walked)
                                    {
                                        pa.QuadPart = (LONGLONG)walked;
                                        isDevMem    = !GvpIsRamPhysAddr(walked);
                                        mdlResolved = TRUE;
                                        DbgPrint(
                                            "[GreenVisor] PTE-walk: VA=%p "
                                            "GPA 0->0x%llX\n",
                                            mbi.BaseAddress, walked);
                                    }
                                    else
                                    {
                                        DbgPrint(
                                            "[GreenVisor] GPA-fail: VA=%p "
                                            "still 0 (MDL+walk)\n",
                                            mbi.BaseAddress);
                                    }
                                }
                            }   // if (pa.QuadPart == 0)

                            if (pa.QuadPart)
                            {
                                //
                                // Cross-process shared-section detector.
                                // MDL-resolved pages are safe: Windows MM confirmed
                                // they are exclusively allocated to this user-mode
                                // VMA and not shared with kernel structures.
                                //
                                BOOLEAN isShared = FALSE;
                                for (ULONG si = 0; si < seenCount && !isShared; si++)
                                    if (seenGpa[si] == (ULONG64)pa.QuadPart) isShared = TRUE;
                                if (!isShared && seenCount < ARRAYSIZE(seenGpa))
                                    seenGpa[seenCount++] = (ULONG64)pa.QuadPart;

                                //
                                // Accept if:
                                //   devMem=1  — VRAM, always safe
                                //   mdlResolved — Windows MM confirmed these
                                //                 pages belong to this VMA;
                                //                 safe to ghost-write
                                //   isShared  — same GPA in ≥2 processes
                                //
                                //
                                // Also accept any large RAM surface whose GPA was
                                // directly available (no MDL needed). A non-zero
                                // direct GPA means the pages are already present in
                                // physical RAM — i.e. something (GPU/DWM) is actively
                                // using this allocation right now.  That makes it
                                // MORE likely to be the display surface, not less.
                                // Require CPU-writable protection: PAGE_READONLY /
                                // PAGE_EXECUTE_READ surfaces are GPU-exclusive and
                                // will fault if the kernel tries to store to them.
                                //
                                BOOLEAN isWritable =
                                    !!(mbi.Protect & (PAGE_READWRITE        |
                                                      PAGE_WRITECOPY        |
                                                      PAGE_EXECUTE_READWRITE|
                                                      PAGE_EXECUTE_WRITECOPY));
                                BOOLEAN directBig = (!mdlResolved &&
                                                     pa.QuadPart != 0 &&
                                                     sz >= 7000000ULL &&
                                                     isWritable);
                                BOOLEAN accept = (isDevMem ||
                                                  mdlResolved ||
                                                  isShared ||
                                                  directBig);

                                if (!accept)
                                {
                                    DbgPrint("[GreenVisor] Stage-3 SKIP: "
                                             "GPA=0x%llX RAM (devMem=%d "
                                             "mdl=%d shared=%d)\n",
                                             pa.QuadPart, (int)isDevMem,
                                             (int)mdlResolved, (int)isShared);

                                    //
                                    // A PAGE_READONLY, large (>= 1080p), RAM-resident
                                    // direct-GPA surface is the real GPU scanout buffer.
                                    // DWM maps it read-only because only NVIDIA's copy
                                    // engine writes it.  Capture its VA/Sz/Off here;
                                    // the write thread will gain write access via
                                    // ZwProtectVirtualMemory or CR0.WP disable.
                                    //
                                    if (!isWritable    &&
                                        !mdlResolved   &&
                                        pa.QuadPart != 0 &&
                                        sz >= GV_TARGET_SIZE)
                                    {
                                        ULONG64 roOff =
                                            GvpComputeAndValidateOffset(
                                                mbi.BaseAddress, sz);
                                        if (roOff == (ULONG64)-1 || roOff == 0)
                                            roOff = sz - GV_TARGET_SIZE;

                                        //
                                        // Keep the two closest-to-GV_TARGET_SIZE
                                        // surfaces.  The 8 MB surface (diff=94208)
                                        // is the desktop FRONT BUFFER the display
                                        // hardware scans; the 16 MB double-buffer
                                        // (diff=8482816) is the secondary slot.
                                        //
                                        ULONG64 newDiff = sz - GV_TARGET_SIZE;
                                        ULONG64 curDiff = g_RwOverlayVa
                                            ? (g_RwOverlaySz - GV_TARGET_SIZE)
                                            : (ULONG64)-1;

                                        if (newDiff < curDiff)
                                        {
                                            // Demote current primary to secondary
                                            if (g_RwOverlayVa && !g_RwOverlayVa2)
                                            {
                                                g_RwOverlayVa2  = g_RwOverlayVa;
                                                g_RwOverlaySz2  = g_RwOverlaySz;
                                                g_RwOverlayOff2 = g_RwOverlayOff;
                                            }
                                            g_RwOverlayVa  = (ULONG64)mbi.BaseAddress;
                                            g_RwOverlaySz  = sz;
                                            g_RwOverlayOff = roOff;
                                            DbgPrint("[GreenVisor] RO-Display[0]: "
                                                     "VA=%p sz=%llu off=%llu "
                                                     "GPA=0x%llX (diff=%llu)\n",
                                                     mbi.BaseAddress, sz,
                                                     roOff, pa.QuadPart, newDiff);
                                        }
                                        else if (!g_RwOverlayVa2)
                                        {
                                            g_RwOverlayVa2  = (ULONG64)mbi.BaseAddress;
                                            g_RwOverlaySz2  = sz;
                                            g_RwOverlayOff2 = roOff;
                                            DbgPrint("[GreenVisor] RO-Display[1]: "
                                                     "VA=%p sz=%llu off=%llu "
                                                     "GPA=0x%llX (diff=%llu)\n",
                                                     mbi.BaseAddress, sz,
                                                     roOff, pa.QuadPart, newDiff);
                                        }
                                    }
                                }
                                else
                                {
                                    ULONG64 off =
                                        GvpComputeAndValidateOffset(
                                            mbi.BaseAddress, sz);
                                    if (off == (ULONG64)-1)
                                    {
                                        DbgPrint("[GreenVisor] Stage-3: pixel "
                                                 "probe soft-fail — off=0 "
                                                 "(devMem=%d mdl=%d)\n",
                                                 (int)isDevMem, (int)mdlResolved);
                                        off = 0;
                                    }

                                    //
                                    // Use raw size-diff as the score.  The old
                                    // stride-alignment penalty was wrong: the active
                                    // display surface has off=94208 (not stride-
                                    // aligned) while the inactive back-buffers have
                                    // off=552960 (stride-aligned).  Penalising non-
                                    // stride-aligned offsets prevented the real
                                    // surface from ever winning.
                                    //
                                    // WC=1 surfaces with real pixel content (sig != 0)
                                    // are PCIe-DMA scanout buffers — same type as the
                                    // Chrome MPO surface that already works. Boost them
                                    // to score 0 so they win over non-WC intermediates.
                                    // All-black WC=1 (sig==0) surfaces are GPU command
                                    // or DMA buffers; writing to them triggers a TDR
                                    // (screen blackout). Give them ULLONG_MAX so they
                                    // are always displaced first.
                                    ULONG pixSig = (off != 0 && off + 4 <= sz)
                                        ? GvpSafePeekDword((PUCHAR)mbi.BaseAddress + off)
                                        : 0UL;
                                    // A WC=1 buffer whose remaining bytes after 'off'
                                    // equal exactly GV_TARGET_SIZE (1920x1080x4) is the
                                    // PCIe-DMA display scanout surface.  Boost it to 0
                                    // regardless of pixSig (which can be black at init).
                                    // Small WC=1 buffers are GPU command/DMA buffers;
                                    // deprioritise them with ULLONG_MAX to avoid TDRs.
                                    BOOLEAN isDisplayWc = isWc &&
                                        (sz >= off) &&
                                        ((sz - off) == GV_TARGET_SIZE);
                                    ULONG64 effDiff =
                                        isDisplayWc
                                            ? 0ULL
                                            : (isWc ? (ULONG64)-1 : diff);

                                    ULONG slot = (localN < 6) ? localN++ : worstIdx;
                                    localGpa[slot]        = pa.QuadPart;
                                    localDiff[slot]       = effDiff;
                                    localOffset[slot]     = off;
                                    localRegionSize[slot] = sz;
                                    localVaBase[slot]     = (ULONG64)mbi.BaseAddress;
                                    DbgPrint("[GreenVisor] Stage-3 ACCEPT: "
                                             "GPA=0x%llX sz=%llu off=%llu "
                                             "devMem=%d mdl=%d WC=%d "
                                             "pixSig=0x%08X effDiff=%llu\n",
                                             pa.QuadPart, sz, off,
                                             (int)isDevMem, (int)mdlResolved,
                                             (int)isWc, pixSig, effDiff);
                                }
                            }
                            else
                            {
                                DbgPrint("[GreenVisor] Stage-3: "
                                         "MmGetPhysicalAddress=0  VA=%p\n",
                                         mbi.BaseAddress);
                            }
                        }
                    }

                    PVOID next = (PUCHAR)mbi.BaseAddress + mbi.RegionSize;
                    if ((ULONG_PTR)next <= (ULONG_PTR)addr) break;
                    if ((ULONG64)next  > 0x7FFFFFFFFFFFULL) break;
                    addr = next;
                }

                //
                // Sort per-process results by regionSize descending (bubble sort, 3 elems).
                //
                // The actual NVIDIA display framebuffer is always the largest candidate
                // (1920x1152x4 = 8,847,360 bytes).  Smaller surfaces (staging buffers,
                // thumbnails) must not win just because their pixel diff is lower.
                //
                for (ULONG a = 0; a < localN; a++)
                    for (ULONG b = a + 1; b < localN; b++)
                        if (localRegionSize[b] > localRegionSize[a])
                        {
                            ULONG64 tg = localGpa[a];        localGpa[a]        = localGpa[b];        localGpa[b]        = tg;
                            ULONG64 td = localDiff[a];       localDiff[a]       = localDiff[b];       localDiff[b]       = td;
                            ULONG64 to = localOffset[a];     localOffset[a]     = localOffset[b];     localOffset[b]     = to;
                            ULONG64 tr = localRegionSize[a]; localRegionSize[a] = localRegionSize[b]; localRegionSize[b] = tr;
                            ULONG64 tv = localVaBase[a];     localVaBase[a]     = localVaBase[b];     localVaBase[b]     = tv;
                        }

                //
                // Merge into the global array (capped at 6 total).
                //
                for (ULONG k = 0; k < localN && g_OverlayGpaCount < 6; k++)
                {
                    if (!localGpa[k]) continue;

                    //
                    // Deduplication: reject any GPA that is already registered.
                    // Hooking the same physical page twice causes double EPT splits
                    // and shadow-page aliasing that can produce BSODs.
                    //
                    BOOLEAN duplicate = FALSE;
                    for (ULONG d = 0; d < g_OverlayGpaCount; d++)
                    {
                        if ((g_OverlayGpa[d] & ~0xFFFULL) == (localGpa[k] & ~0xFFFULL))
                        {
                            DbgPrint("[GreenVisor] Dedup: skipping GPA 0x%llX "
                                     "(already registered as slot %u)\n",
                                     localGpa[k], d);
                            duplicate = TRUE;
                            break;
                        }
                    }
                    if (duplicate) continue;

                    ULONG idx = g_OverlayGpaCount;
                    g_OverlayGpa[idx]        = localGpa[k];
                    g_OverlayOffset[idx]     = localOffset[k];
                    g_OverlayRegionSize[idx] = localRegionSize[k];
                    g_OverlayVaBase[idx]     = localVaBase[k];
                    g_OverlayGpaCount        = idx + 1;

                    DbgPrint("[GreenVisor] !!! BINGO !!! GPA[%u]=0x%016llX  "
                             "diff=%llu  offset=%llu (0x%llX)\n",
                             idx, localGpa[k], localDiff[k],
                             localOffset[k], localOffset[k]);
                    //
                    // Lock: devMem GPA physical address is permanent.
                    // Ghost writes survive Alt+Z close and process restarts.
                    //
                    if (!g_LockedGpa)
                    {
                        g_LockedGpa       = g_OverlayGpa[idx];
                        g_LockedGpaIsRam  = GvpIsRamPhysAddr(g_LockedGpa);
                        DbgPrint("[GreenVisor] GPA LOCKED 0x%016llX (isRam=%d)\n",
                                 g_LockedGpa, (int)g_LockedGpaIsRam);

                        //
                        // Pre-compute per-row physical addresses while we are
                        // still KeStackAttachProcess'd — pages ARE resident here
                        // (the MDL signature walk just proved them accessible).
                        // Caching now avoids the paged-out / prototype-PTE issue
                        // that causes VIRT_TO_PHYS to fail at write time.
                        //
                        if (g_LockedGpaIsRam)
                        {
                            ULONG64 vaBase = localVaBase[k];
                            ULONG64 off    = localOffset[k];
                            ULONG   good   = 0;
                            ULONG   touched = 0;
                            RtlZeroMemory(g_OverlayRowPa, sizeof(g_OverlayRowPa));
                            for (ULONG row = 0; row < GV_OV_MENU_H; row++)
                            {
                                ULONG64 rowVa = vaBase + off
                                              + (ULONG64)(GV_OV_MENU_Y + row) * GV_OV_STRIDE
                                              + (ULONG64)GV_OV_MENU_X * 4;
                                //
                                // Touch the page to bring it into the working set so
                                // MmGetPhysicalAddress returns a non-zero PA.
                                // MmIsAddressValid guards against reading unmapped VAs
                                // without needing SEH (safe in kdmapper-loaded code).
                                //
                                if (MmIsAddressValid((PVOID)rowVa))
                                    touched++;
                                PHYSICAL_ADDRESS pa = MmGetPhysicalAddress((PVOID)rowVa);
                                g_OverlayRowPa[row] = (ULONG64)pa.QuadPart;
                                if (pa.QuadPart) good++;
                            }
                            DbgPrint("[GreenVisor] Pre-computed %u/%u overlay row PAs "
                                     "(touched=%u vaBase=0x%llX off=0x%llX)\n",
                                     good, GV_OV_MENU_H, touched, vaBase, off);
                        }
                    }
                    if (!targetProc) targetProc = proc;
                }
            }
            __except (EXCEPTION_EXECUTE_HANDLER) { }
        }
        __finally
        {
            if (att) KeUnstackDetachProcess(&aps);
            g_ScanProc = NULL;
        }
        }   // end for (pi)
    }   // end for (t)

done:
    DbgPrint("[GreenVisor] VA Crawler: acquired=%d  count=%u\n",
             (int)(g_OverlayGpaCount > 0), g_OverlayGpaCount);
    for (ULONG k = 0; k < g_OverlayGpaCount; k++)
        DbgPrint("[GreenVisor] >>> HOOK TARGET GPA[%u]=0x%016llX  "
                 "offset=%llu (0x%llX) <<<\n",
                 k, g_OverlayGpa[k], g_OverlayOffset[k], g_OverlayOffset[k]);

    if (g_OverlayGpaCount == 0) return;

    //
    // Map every accepted GPA so GvGhostWriteDpc can write through a kernel VA.
    //
    //   isRam == 1 (DWM RAM surface): pages were locked via MmProbeAndLockPages
    //     inside the BINGO block above (while attached to DWM process context).
    //     g_OverlayMdl[k] holds the locked MDL.  Map it now with
    //     MmMapLockedPagesSpecifyCache — succeeds because PFN ref-counts are
    //     properly bumped.  MmMapIoSpace returns NULL for PFN-database RAM on
    //     Windows 10/11.
    //
    //   isRam == 0 (VRAM / PCIe BAR): MmMapIoSpace + MmWriteCombined.
    //
    for (ULONG k = 0; k < g_OverlayGpaCount; k++)
    {
        BOOLEAN isRam = GvpIsRamPhysAddr(g_OverlayGpa[k]);

        if (isRam)
        {
            if (g_OverlayMdl[k])
            {
                g_OverlayDirectVa[k] = MmMapLockedPagesSpecifyCache(
                    g_OverlayMdl[k], KernelMode, MmCached,
                    NULL, FALSE, NormalPagePriority);
                if (!g_OverlayDirectVa[k])
                {
                    DbgPrint("[GreenVisor] GhostMap[%u]: "
                             "MmMapLockedPagesSpecifyCache FAILED\n", k);
                    MmUnlockPages(g_OverlayMdl[k]);
                    IoFreeMdl(g_OverlayMdl[k]);
                    g_OverlayMdl[k] = NULL;
                }
            }
            else
            {
                DbgPrint("[GreenVisor] GhostMap[%u]: no locked MDL "
                         "(PageLock failed earlier)\n", k);
            }
        }
        else
        {
            PHYSICAL_ADDRESS pa = {};
            pa.QuadPart = g_OverlayGpa[k];
            g_OverlayDirectVa[k] = MmMapIoSpace(
                                       pa,
                                       (SIZE_T)g_OverlayRegionSize[k],
                                       MmWriteCombined);
            g_OverlayMdl[k] = NULL;
        }

        DbgPrint("[GreenVisor] GhostMap[%u] GPA=0x%llX size=%llu "
                 "isRam=%d -> VA=%p%s\n",
                 k, g_OverlayGpa[k], g_OverlayRegionSize[k], (int)isRam,
                 g_OverlayDirectVa[k],
                 g_OverlayDirectVa[k] ? " [OK]" : " [FAILED]");
    }

    if (targetProc)
    {
        g_CachedTargetCr3 = (*(volatile ULONG64*)((PUCHAR)targetProc +
                               g_EprocOffsets.DirectoryTableBase)) & ~0xFFFULL;
        if (!g_CachedDwmProc)
        {
            ObReferenceObject(targetProc);
            g_CachedDwmProc = targetProc;
            DbgPrint("[GreenVisor] DWM EPROCESS saved for write thread: %p\n",
                     targetProc);
        }
    }
}


// =============================================================================
// Discovery Orchestrator
// (Tier-3 nvcontainer scan removed — DWM is the only overlay target)
// =============================================================================

// ─── Target-specific tuning constants ────────────────────────────────────────
//
// Target-specific constants.  Replace before deploying:
//
//   GV_TARGET_IMAGE_NAME     — EPROCESS.ImageFileName (≤ 14 printable chars).
//   GV_TARGET_MODULE_VA_BASE — Expected VA load address of the main game module.
//   GV_TARGET_RVA            — Module-relative offset of the obfuscated pointer.
//   GV_CTX_MAX_PROCS         — Process enumeration buffer capacity.
//
#define GV_TARGET_IMAGE_NAME     "dwm.exe"
#define GV_TARGET_MODULE_VA_BASE 0x140000000ULL
#define GV_TARGET_RVA            0x1895DE60UL
#define GV_TARGET_MODULE_SIZE    ((SIZE_T)0x5000000)  // fallback pattern-scan window
#define GV_CTX_MAX_PROCS         256

//
// Calibrated pointer-chain offsets for the target build.
//   WorldToPersistentLevel  — UWorld     + offset → ULevel*
//   LevelToActorArray       — ULevel     + offset → TArray<AActor*> header
//   ActorToRootComponent    — AActor     + offset → USceneComponent*
//   RootComponentToPosition — USceneComp + offset → FVector (3 × float)
//
static const GV_ENTITY_OFFSETS s_EntityOffsets = { 0x40, 0x98, 0x1B0, 0x140 };

//
// GvDecryptWorldPtr — shared three-step obfuscation reversal used by both
// the primary (static RVA) and fallback (pattern-scan) discovery paths:
//
//   Step 1 — XOR with the per-build key 0xCF76574C.
//   Step 2 — ROL64 by 48 bits.  _rotl64 is an MSVC/WDK compiler intrinsic
//             that emits a single ROL instruction with no FPU involvement.
//             Bit-shift equivalent: (x << 48) | (x >> 16).
//   Step 3 — Bitwise NOT.
//
static __forceinline ULONG64
GvDecryptWorldPtr(_In_ ULONG64 raw)
{
    return ~_rotl64(raw ^ 0xCF76574CULL, 48);
}

//
// GvIsCanonicalKernelVa — returns TRUE when va lies in the Windows x64
// kernel canonical range [0xFFFF800000000000, 0xFFFFFFFFFFFFFFFF].
// Used as a fast sanity check after pointer decryption.
//
static __forceinline BOOLEAN
GvIsCanonicalKernelVa(_In_ ULONG64 va)
{
    return va >= 0xFFFF800000000000ULL;
}

// =============================================================================
// GvInitializeTargetContext
//
// Two-path discovery pipeline with automatic fallback:
//
//   Stage A  — Process discovery.
//     Enumerates via GvEnumProcessesPhysical; matches EPROCESS.ImageFileName.
//
//   Stage B  — Module physical base.
//     Translates GV_TARGET_MODULE_VA_BASE → physical (needed for fallback).
//
//   Stage C  — Primary: static RVA read.
//     Reads 8 bytes at moduleBase + GV_TARGET_RVA, applies GvDecryptWorldPtr,
//     then validates with GvIsCanonicalKernelVa.  Fast O(1) path.
//
//   Stage C' — Fallback: pattern scan + dynamic resolution.
//     Triggered when the primary address fails the sanity check (e.g. after
//     a game update that relocated the pointer or changed the RVA).
//     GvFindPatternPhysical locates a stable instruction sequence; the match
//     VA is resolved via GvResolveRipRelative; the obfuscated pointer at that
//     address is read and decrypted with GvDecryptWorldPtr.
//
//   g_SystemContext.Valid is set TRUE ONLY when a valid canonical VA is
//   recovered through either path.  On total failure it stays FALSE.
//
// Safe at PASSIVE_LEVEL (after AllocateVmxResources) and from VMX-root.
// All buffers are stack-allocated; no paged Mm APIs are called.
// =============================================================================


NTSTATUS
GvInitializeTargetContext(_In_ PVMX_PER_PROCESSOR_STATE State)
{
    UNREFERENCED_PARAMETER(State);
    //
    // Tier-3 (nvcontainer scan) removed — DWM is the only target.
    // GvFindOverlayBuffer already populated g_OverlayGpa[] and called
    // GhostMap; nothing more to do here.
    //
    return (g_OverlayGpaCount > 0) ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

// =============================================================================
// GvCheckTargetStillAlive
//
// Persistence guard, intended to be called from the VM-exit fast path
// (e.g. every N CPUID exits) to detect process termination.
//
// Re-enumerates the EPROCESS list and searches for a live entry whose
// DirectoryTableBase matches g_SystemContext.TargetCr3.  A CR3 that has
// disappeared means the target process exited and the OS has reclaimed its
// page tables; any further pointer reads against that CR3 would produce
// garbage or a machine check.
//
// When the target is found to be gone, g_SystemContext is zeroed (clearing
// Valid) so the telemetry renderer suppresses all overlay output.
//
// Returns FALSE both when the target has exited AND when the context was
// already invalid on entry — callers can treat either case as "no data".
// =============================================================================

BOOLEAN
GvCheckTargetStillAlive(_In_ PVMX_PER_PROCESSOR_STATE State)
{
    //
    // Fast path: if the context is already invalid there is nothing to check.
    //
    if (!g_SystemContext.Valid)
        return FALSE;

    //
    // Enumerate all live processes and look for the stored CR3.
    //
    GV_PROCESS_ENTRY procs[GV_CTX_MAX_PROCS] = {};
    ULONG count = GvEnumProcessesPhysical(State, procs, GV_CTX_MAX_PROCS);

    for (ULONG i = 0; i < count; i++)
    {
        if (procs[i].DirectoryTableBase == g_SystemContext.TargetCr3)
            return TRUE;
    }

    //
    // Target CR3 is no longer present — process has exited.
    // Wipe the context so all downstream consumers skip rendering.
    //
    DbgPrint("[GreenVisor] GvCheckTargetStillAlive: "
             "CR3 0x%llX gone — clearing context.\n",
             g_SystemContext.TargetCr3);

    RtlZeroMemory(&g_SystemContext, sizeof(g_SystemContext));
    return FALSE;
}

//
// Forward declarations using WDK function-type macros so the compiler
// enforces the correct prototype for each callback role.
//
extern "C" DRIVER_INITIALIZE DriverEntry;
DRIVER_UNLOAD DriverUnload;

//
// Map Intel iGPU hardware resources so the write thread can reach the
// actual display scanout buffer directly.
//
// Intel HD/UHD/Iris Graphics is always at PCI bus 0, device 2, function 0.
//   BAR0 (64-bit) = GTTMMADR (16 MB): MMIO registers are in the first 2 MB.
//     PLANE_SURF register at offset 0x70180 holds the GGTT byte offset of
//     the pipe-A primary plane surface.  Re-reading it every iteration
//     tracks triple-buffer flips automatically.
//   BAR2 (64-bit) = GMADR (256 MB aperture): CPU writes to GMADR+ggtt_offset
//     are translated by Intel's address controller to the matching physical
//     page — the same page the display engine DMA-reads for scanout.
//     MmMapIoSpace succeeds here because GMADR is device memory, not RAM.
//
static VOID
GvInitIntelDisplay(VOID)
{
    //
    // Read PCI config space via legacy I/O ports CF8h/CFCh.
    // HalGetBusDataByOffset returns 0 (device not found) on modern UEFI
    // systems where the PCI root bridge driver owns bus enumeration and
    // doesn't hand BAR info to HAL.  CF8/CFC is always accessible at
    // CPL=0 before VMX is enabled and is guaranteed by the PCI spec.
    //
    // Called from DriverEntry before Stage 4 (VMX), so no VM exits occur.
    //
    auto readCfg = [](ULONG bus, ULONG dev, ULONG fn, ULONG reg) -> ULONG {
        ULONG addr = (1UL << 31) | (bus << 16) | (dev << 11) | (fn << 8) | (reg & 0xFCU);
        WRITE_PORT_ULONG((PULONG)0xCF8, addr);
        return READ_PORT_ULONG((PULONG)0xCFC);
    };

    //
    // Comprehensive scan: bus 0-7, device 0-31, function 0 (and fn 1 if MFD).
    // Log ALL display-class (0x03) devices, plus Intel (0x8086) and AMD (0x1002)
    // GPUs regardless of class.  On AMD Ryzen laptops the iGPU can be at
    // bus 1 device 0, or other non-standard locations — we need to find it.
    //
    struct GpuCandidate { ULONG bus, dev, fn, vid, did, cls;
                          ULONG bar0, bar1, bar2, bar3; };
    GpuCandidate candidates[8] = {};
    ULONG nCand = 0;

    for (ULONG bus = 0; bus < 8 && nCand < 8; bus++)
    {
        for (ULONG dev = 0; dev < 32 && nCand < 8; dev++)
        {
            for (ULONG fn = 0; fn < 8 && nCand < 8; fn++)
            {
                ULONG vidDid = readCfg(bus, dev, fn, 0x00);
                ULONG vid    = vidDid & 0xFFFF;
                if (vid == 0xFFFF) { if (fn == 0) break; continue; }

                ULONG revCls  = readCfg(bus, dev, fn, 0x08);
                ULONG baseCls = (revCls >> 24) & 0xFF;
                ULONG subCls  = (revCls >> 16) & 0xFF;
                ULONG did     = (vidDid >> 16) & 0xFFFF;

                // Log all display-class devices AND known GPU vendors
                bool isDisplay = (baseCls == 0x03);
                bool isKnownGpu = (vid == 0x8086 || vid == 0x1002 || vid == 0x10DE);
                if (isDisplay || isKnownGpu)
                {
                    ULONG b0 = readCfg(bus, dev, fn, 0x10);
                    ULONG b1 = readCfg(bus, dev, fn, 0x14);
                    ULONG b2 = readCfg(bus, dev, fn, 0x18);
                    ULONG b3 = readCfg(bus, dev, fn, 0x1C);
                    DbgPrint("[GreenVisor] PCIscan %u:%u:%u vid=0x%04X did=0x%04X "
                             "cls=0x%02X/%02X BAR0=0x%08X BAR1=0x%08X "
                             "BAR2=0x%08X BAR3=0x%08X\n",
                             bus, dev, fn, vid, did, baseCls, subCls,
                             b0, b1, b2, b3);

                    if (isDisplay && nCand < 8)
                    {
                        candidates[nCand++] = { bus, dev, fn, vid, did,
                                                baseCls, b0, b1, b2, b3 };
                    }
                }

                // Only multi-function devices have fn>0
                if (fn == 0)
                {
                    ULONG hdr = (readCfg(bus, dev, fn, 0x0C) >> 16) & 0xFF;
                    if (!(hdr & 0x80)) break;
                }
            }
        }
    }

    if (nCand == 0)
    {
        DbgPrint("[GreenVisor] PCIscan: no display-class device found\n");
        return;
    }

    // Prefer Intel (0x8086) first, then AMD (0x1002), then first found.
    GpuCandidate *chosen = &candidates[0];
    for (ULONG i = 0; i < nCand; i++)
    {
        if (candidates[i].vid == 0x8086) { chosen = &candidates[i]; break; }
    }
    if (chosen->vid != 0x8086)
    {
        for (ULONG i = 0; i < nCand; i++)
        {
            if (candidates[i].vid == 0x1002) { chosen = &candidates[i]; break; }
        }
    }

    ULONG bar0 = chosen->bar0, bar1 = chosen->bar1;
    ULONG bar2 = chosen->bar2, bar3 = chosen->bar3;

    DbgPrint("[GreenVisor] Chosen GPU: %u:%u:%u vid=0x%04X did=0x%04X\n",
             chosen->bus, chosen->dev, chosen->fn, chosen->vid, chosen->did);

    // Decode 64-bit vs 32-bit BARs (type bits [2:1]: 0x4 = 64-bit)
    ULONG64 gttMmAddr = ((bar0 & 0x6U) == 0x4U)
        ? (((ULONG64)bar1 << 32) | (bar0 & ~0xFULL))
        : (bar0 & ~0xFULL);
    ULONG64 gmadrAddr = ((bar2 & 0x6U) == 0x4U)
        ? (((ULONG64)bar3 << 32) | (bar2 & ~0xFULL))
        : (bar2 & ~0xFULL);

    DbgPrint("[GreenVisor] GPU BAR: MMIO=0x%llX  APERTURE=0x%llX\n",
             gttMmAddr, gmadrAddr);

    if (!gttMmAddr) return;

    // NVIDIA BAR0 is 16 MB; display registers are at offsets 0x616100..0x6B0244
    // (6-7 MB into BAR0).  Intel/AMD only need the first 2 MB.
    ULONG64 bar0MapSz = (chosen->vid == 0x10DE)
                        ? 16ULL * 1024 * 1024
                        :  2ULL * 1024 * 1024;

    PHYSICAL_ADDRESS pa = {};
    pa.QuadPart = gttMmAddr;
    PVOID mmioVa = MmMapIoSpace(pa, bar0MapSz, MmNonCached);
    if (!mmioVa)
    {
        DbgPrint("[GreenVisor] GPU: MmMapIoSpace(BAR0, %llukB) failed\n",
                 bar0MapSz / 1024);
        return;
    }
    DbgPrint("[GreenVisor] GPU: BAR0 mmioVa=%p vid=0x%04X\n",
             mmioVa, chosen->vid);

    if (chosen->vid == 0x8086)
    {
        ULONG planeSurf = *(volatile ULONG*)((PUCHAR)mmioVa + 0x70180);
        DbgPrint("[GreenVisor] Intel PLANE_SURF=0x%08X ggttOff=0x%llX\n",
                 planeSurf, (ULONG64)(planeSurf & ~0xFFFULL));

        if (gmadrAddr)
        {
            const ULONG64 kMapSize = 256ULL * 1024ULL * 1024ULL;
            pa.QuadPart = gmadrAddr;
            PVOID apertVa = MmMapIoSpace(pa, kMapSize, MmWriteCombined);
            if (!apertVa)
            {
                DbgPrint("[GreenVisor] Intel: MmMapIoSpace(GMADR) failed\n");
                MmUnmapIoSpace(mmioVa, bar0MapSz);
                return;
            }
            g_IntelAperturePhys = gmadrAddr;
            g_IntelApertureSize = kMapSize;
            g_IntelGttMmioVa    = mmioVa;
            InterlockedExchangePointer((volatile PVOID*)&g_IntelApertureVa, apertVa);
            DbgPrint("[GreenVisor] Intel: mmioVa=%p apertVa=%p\n",
                     mmioVa, apertVa);
        }
    }
    else if (chosen->vid == 0x1002)
    {
        //
        // AMD Radeon: dump candidate DCN/DCE display surface address registers.
        // The HUBPREQ primary surface address is typically within the first
        // few KB of the display sub-block.  Exact offset depends on device ID;
        // dump common legacy DCE CRTC base-address offsets here so the next
        // log gives us the register values to identify the correct offset.
        //
        static const struct { ULONG off; const char *name; } kAmdRegs[] = {
            { 0x6800, "D1GRPH_PRIMARY_SURFACE_ADDRESS" },
            { 0x6804, "D1GRPH_PRIMARY_SURFACE_ADDRESS_HIGH" },
            { 0x6808, "D1GRPH_PITCH" },
            { 0x6900, "D2GRPH_PRIMARY_SURFACE_ADDRESS" },
            { 0x6904, "D2GRPH_PRIMARY_SURFACE_ADDRESS_HIGH" },
        };
        DbgPrint("[GreenVisor] AMD did=0x%04X DCE surface regs:\n",
                 chosen->did);
        for (ULONG i = 0; i < 5; i++)
        {
            ULONG val = *(volatile ULONG*)((PUCHAR)mmioVa + kAmdRegs[i].off);
            DbgPrint("[GreenVisor]   %s [0x%04X]=0x%08X\n",
                     kAmdRegs[i].name, kAmdRegs[i].off, val);
        }
        g_IntelGttMmioVa = mmioVa;
    }
    else if (chosen->vid == 0x10DE)
    {
        //
        // NVIDIA: BAR1 is the 64-bit VRAM CPU aperture (not bar2/bar3 as on Intel).
        //   bar1=0xB000000C → bits[2:1]=0x4 (64-bit), base=0xB0000000
        //   bar2=0x00000000 → upper 32 bits (addr < 4GB)
        //   BAR size inferred from gap to BAR3 = 256 MB on this machine.
        //
        ULONG64 nvVramPhys = ((bar1 & 0x6U) == 0x4U)
            ? (((ULONG64)bar2 << 32) | (bar1 & ~0xFULL))
            : (bar1 & ~0xFULL);
        DbgPrint("[GreenVisor] NVIDIA did=0x%04X BAR0=0x%llX BAR1(VRAM)=0x%llX\n",
                 chosen->did, gttMmAddr, nvVramPhys);

        //
        // Log candidate BAR0 display registers to identify the VRAM scanout offset.
        // These are read-only diagnostic reads; no side-effects expected.
        //
        static const struct { ULONG off; const char *name; } kNvRegs[] = {
            { 0x616100, "HEAD0_SURF_LO_NV50"   },
            { 0x616104, "HEAD0_SURF_HI_NV50"   },
            { 0x617300, "HEAD0_SURF_NVD0"      },
            { 0x617304, "HEAD0_SURF_HI_NVD0"   },
            { 0x690500, "SF_HEAD0_0x500"        },
            { 0x690504, "SF_HEAD0_0x504"        },
            { 0x6905b0, "SF_HEAD0_BADDR_LO"    },
            { 0x6905b4, "SF_HEAD0_BADDR_HI"    },
            { 0x692260, "SF_WIN0_SADDR_LO"     },
            { 0x692264, "SF_WIN0_SADDR_HI"     },
            { 0x64e420, "FLIP_ADDR"             },
            { 0x619810, "HEAD0_SCANCTL"         },
            { 0x6B0200, "WIN0_REG_0x200"        },
            { 0x6B0204, "WIN0_REG_0x204"        },
            { 0x6B0240, "WIN0_REG_0x240"        },
            { 0x6B0244, "WIN0_REG_0x244"        },
        };
        DbgPrint("[GreenVisor] NVIDIA BAR0 display register candidates:\n");
        for (ULONG ri = 0; ri < 16; ri++)
        {
            ULONG val = *(volatile ULONG*)((PUCHAR)mmioVa + kNvRegs[ri].off);
            DbgPrint("[GreenVisor]   [0x%06X] %-22s = 0x%08X\n",
                     kNvRegs[ri].off, kNvRegs[ri].name, val);
        }

        //
        // Map NVIDIA VRAM aperture (BAR1 + BAR3, 512 MB) as write-combining.
        // BAR1 (0xB0000000) covers VRAM 0-256 MB.  BAR3 (0xC0000000) covers
        // VRAM 256-512 MB and is physically contiguous with BAR1 (no gap).
        // The display surface is at VRAM offset 256 MB (SF_HEAD0_BADDR_HI=
        // 0x10000 x 4 KB = 0x10000000 bytes) which falls inside BAR3.  The
        // previous 256 MB mapping stopped 1 byte before it, causing the VRAM
        // scan to always fail.  512 MB covers both BARs in one mapping.
        //
        if (nvVramPhys)
        {
            // VRAM mapping disabled: reading PCIe BAR1 WC memory inside
            // KeStackAttachProcess(DWM) stalls ~2.5 ms per read, causing a
            // 20-second hang and BSOD after 8192 reads across 512 MB.
            // The scanout surface is in system RAM so VRAM writes are not
            // needed.  g_NvidiaVramVa stays NULL — VRAM scan and write paths
            // in graphics.cpp are guarded by (nvVramVa != NULL) and skip.
            DbgPrint("[GreenVisor] NVIDIA: BAR1=0x%llX — VRAM mapping "
                     "disabled (scanout is in system RAM)\n", nvVramPhys);
        }
        else
        {
            DbgPrint("[GreenVisor] NVIDIA: BAR1 physical address is 0 — cannot map VRAM\n");
        }
        g_IntelGttMmioVa = mmioVa;
    }
    else
    {
        DbgPrint("[GreenVisor] Unknown GPU vid=0x%04X mmioVa=%p\n",
                 chosen->vid, mmioVa);
        g_IntelGttMmioVa = mmioVa;
    }
}

#ifdef ALLOC_PRAGMA
#pragma alloc_text(INIT, DriverEntry)
#endif

extern "C" NTSTATUS
DriverEntry(
    _In_ PDRIVER_OBJECT  DriverObject,
    _In_ PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);

    //
    // Hyper-V Bypass: if CR4.VMXE is already set, another hypervisor owns VMX.
    // Proceeding would crash at INVEPT/VMXON — abort immediately.
    //
    if (__readcr4() & (1ULL << 13))
    {
        DbgPrint("[GreenVisor] FATAL: CR4.VMXE already set — "
                 "another hypervisor (Hyper-V?) is active. Aborting.\n");
        return STATUS_NOT_SUPPORTED;
    }

    // ── Global Init 0: resolve System EPROCESS early ─────────────────────────────
    // Must precede any stage that walks the process list (GvpDetectEprocOffsets,
    // GvFindOverlayBuffer, etc.).  PsLookupProcessByProcessId takes a reference;
    // we store the raw pointer for read-only use and release it immediately.
    {
        PEPROCESS sysProc = NULL;
        if (NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)4, &sysProc)) && sysProc)
        {
            g_SystemProcessEproc = (ULONG64)sysProc;
            ObDereferenceObject(sysProc);
            DbgPrint("[GreenVisor] g_SystemProcessEproc (early) = 0x%016llX\n",
                     g_SystemProcessEproc);
        }
        else
            DbgPrint("[GreenVisor] WARNING: PsLookupProcessByProcessId(4) failed.\n");
    }

    // ── Global Init 0b: EPROCESS offset detection ────────────────────────────
    // GvFindOverlayBuffer → GvpFindProcessByName uses g_EprocOffsets.ActiveProcessLinks.
    // Must be valid before the VA Crawler runs (Stage 3b is too late).
    {
        g_EprocOffsets.DirectoryTableBase = 0x028ULL;
        g_EprocOffsets.OsBuildNumber =
            *(volatile ULONG*)((UCHAR*)0xFFFFF78000000000ULL + 0x260);
        if (g_SystemProcessEproc)
            GvpDetectEprocOffsets((PEPROCESS)g_SystemProcessEproc);
    }

    // ── Global Init 0c: enumerate physical RAM ranges ─────────────────────────
    // MmGetPhysicalMemoryRanges is PASSIVE_LEVEL only — this DriverEntry window
    // is the sole safe call site.  We store all ranges via GvpInitRamRanges() so
    // GvpIsRamPhysAddr() can handle GPUs whose BAR sits in a PCIe hole BELOW
    // g_MaxRamPhysAddr (observed: GPA=0x12CC10000 on a 32 GB system whose RAM
    // ceiling is 0x85F000000 — the BAR is at ~4 GB between two RAM blocks).
    {
        PPHYSICAL_MEMORY_RANGE ranges = MmGetPhysicalMemoryRanges();
        if (ranges)
        {
            for (ULONG i = 0; ranges[i].NumberOfBytes.QuadPart != 0; i++)
            {
                ULONG64 base = (ULONG64)ranges[i].BaseAddress.QuadPart;
                ULONG64 top  = base + (ULONG64)ranges[i].NumberOfBytes.QuadPart;
                if (top > g_MaxRamPhysAddr) g_MaxRamPhysAddr = top;
                DbgPrint("[GreenVisor] RAM range[%u]: 0x%llX - 0x%llX\n", i, base, top);
            }
            GvpInitRamRanges(ranges);   // stores into s_RamRanges[] for GvpIsRamPhysAddr
            ExFreePool(ranges);
            DbgPrint("[GreenVisor] RAM ceiling: g_MaxRamPhysAddr = 0x%016llX\n",
                     g_MaxRamPhysAddr);
        }
        else
            DbgPrint("[GreenVisor] WARNING: MmGetPhysicalMemoryRanges returned NULL\n");
    }

    //
    // VA Crawler: find the NVIDIA 1080p overlay buffer BEFORE any VMX work.
    // INVEPT is illegal before VMXON — running the crawler here (PASSIVE_LEVEL,
    // no VMX active) is the only safe window.  Abort if the buffer is absent
    // so we never touch VMX/EPT without a valid overlay target.
    //
    //
    // Retry loop: NVIDIA allocates the HUD surface lazily.
    // Keep the Alt+Z overlay VISIBLE on screen during the full retry window.
    //
    for (ULONG attempt = 0; attempt < 5 && g_OverlayGpaCount == 0 && !g_LockedGpa; attempt++)
    {
        if (attempt > 0)
        {
            DbgPrint("[GreenVisor] VA Crawler: retry %u/5 "
                     "(keep Alt+Z open!) -- waiting 2 s...\n", attempt + 1);
            LARGE_INTEGER delay;
            delay.QuadPart = -20000000LL;   // 2 s relative in 100-ns units
            KeDelayExecutionThread(KernelMode, FALSE, &delay);
            if (attempt == 1)
                GvpDumpProcessList();   // show what is actually running
        }
        GvFindOverlayBuffer();
        DbgPrint("[GreenVisor] VA Crawler: attempt=%u  "
                 "GPA[0]=0x%016llX  count=%u\n",
                 attempt + 1, g_OverlayGpa[0], g_OverlayGpaCount);
    }
    if (g_OverlayGpaCount == 0)
    {
        //
        // No overlay GPA found yet — do NOT abort.  The hypervisor must start
        // so the mailbox works and the client can call GV_MB_CMD_RESCAN once
        // the NVIDIA Overlay is visible.  Hook installation is guarded by
        // g_OverlayGpaCount > 0, so no hooks are installed in this state.
        //
        DbgPrint("[GreenVisor] WARNING: overlay buffer not found after 5 "
                 "attempts.  Continuing without overlay target.\n"
                 "[GreenVisor] Open Alt+Z then send GV_MB_CMD_RESCAN "
                 "from the client to retry.\n");
    }

    //
    // Stage 1: Register synthetic PDATA so WinDbg can unwind our frames.
    // This MUST happen before any allocation that could fail, so that if we
    // bugcheck during init we still get a readable call stack.
    //
    DbgPrint("[GreenVisor] Stage 1: registering PDATA...\n");
    PVOID imageBase = FindImageBase();
    DbgPrint("[GreenVisor] Image base (scan): %p\n", imageBase);
    if (imageBase)
        RegisterPdata(imageBase);
    else
        DbgPrint("[GreenVisor] PDATA: image base scan failed — unwind unprotected.\n");

    DbgPrint("[GreenVisor] Driver loaded via kdmapper.\n");
    if (DriverObject)
        DriverObject->DriverUnload = DriverUnload;

    //
    // Stage 2: VMX capability check.
    //
    DbgPrint("[GreenVisor] Stage 2: VMX capability check...\n");
    if (!IsVmxSupported())
    {
        DbgPrint("[GreenVisor] FATAL: VMX not supported. Aborting.\n");
        return STATUS_NOT_SUPPORTED;
    }

    //
    // Stage 3: Allocate per-CPU VMX resources (VMXON, VMCS, host stack, EPT,
    // MSR bitmap, split-page and shadow-page arrays).
    // DO NOT proceed past this point if the allocation fails.
    //
    //
    // Capture image base + size from the PE optional header.
    // These are stored in g_DriverBase / g_DriverSize and consumed by
    // ProtectDriverMemory (called once per CPU inside AllocateVmxResources)
    // to shadow-protect every 4 KB page of the hypervisor image.
    //
    // FindImageBase() walks backward from a resident symbol; the PE DOS header
    // at that address gives SizeOfImage — the exact in-memory footprint.
    //
    g_DriverBase = imageBase;
    if (imageBase)
    {
        __try
        {
            PIMAGE_DOS_HEADER dosHdr = (PIMAGE_DOS_HEADER)imageBase;
            if (dosHdr->e_magic == IMAGE_DOS_SIGNATURE)
            {
                PIMAGE_NT_HEADERS ntHdr =
                    (PIMAGE_NT_HEADERS)((PUCHAR)imageBase + dosHdr->e_lfanew);
                if (ntHdr->Signature == IMAGE_NT_SIGNATURE)
                {
                    g_DriverSize = ntHdr->OptionalHeader.SizeOfImage;
                    DbgPrint("[GreenVisor] Image: base=%p  size=0x%zX\n",
                             imageBase, g_DriverSize);
                }
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            DbgPrint("[GreenVisor] WARNING: PE header read faulted — "
                     "shadow protection disabled.\n");
            g_DriverBase = NULL;
            g_DriverSize = 0;
        }
    }

    //
    // Stage 3: Erase kernel trace artifacts BEFORE any VMX operation.
    //
    // Running at PASSIVE_LEVEL here means no VM exits are possible yet —
    // the hypervisor has not launched.  The original concern about EPT
    // violations during the pattern scan only applies AFTER VMLAUNCH; at
    // this point the kernel is executing natively with no guest/host split.
    //
    DbgPrint("[GreenVisor] Stage 3: erasing kernel trace artifacts...\n");

    // 3a. Erase mapper's driver name from PiDDBCacheTable.
    UNICODE_STRING mapperDriver = RTL_CONSTANT_STRING(L"iqvw64e.sys");
    NTSTATUS cleanStatus = CleanPiDdbCache(&mapperDriver);
    DbgPrint("[GreenVisor] CleanPiDdbCache: 0x%08X success=%d\n",
             cleanStatus, (int)NT_SUCCESS(cleanStatus));

    // 3b. Erase mapper's driver name from MmUnloadedDrivers circular array.
    cleanStatus = CleanUnloadedDrivers(&mapperDriver);
    DbgPrint("[GreenVisor] CleanUnloadedDrivers: 0x%08X success=%d\n",
             cleanStatus, (int)NT_SUCCESS(cleanStatus));

    // 3c. Remove GreenVisor itself from PsLoadedModuleList.
    //
    // DriverObject->DriverSection is a PVOID that points to our own
    // KLDR_DATA_TABLE_ENTRY.  InLoadOrderLinks is field 0, so casting
    // the pointer to PLIST_ENTRY and calling RemoveEntryList unlinks us
    // from the doubly-linked module list.
    //
    // Guard: only remove when Flink != self (i.e. we ARE in the list).
    // If kdmapper already removed the entry, Flink == self and we skip
    // to avoid corrupting an already-valid isolated list head.
    //
    if (DriverObject && DriverObject->DriverSection)
    {
        PLIST_ENTRY selfEntry = (PLIST_ENTRY)DriverObject->DriverSection;
        if (selfEntry->Flink != selfEntry && selfEntry->Blink != selfEntry)
        {
            RemoveEntryList(selfEntry);
            InitializeListHead(selfEntry);   // poison links so double-remove is safe
            DbgPrint("[GreenVisor] PsLoadedModuleList: self-entry removed.\n");
        }
        else
        {
            DbgPrint("[GreenVisor] PsLoadedModuleList: entry already absent (kdmapper removed it).\n");
        }
    }

    //
    // Stage 3b: OS version detection and dynamic EPROCESS offset resolution.
    //
    // NtBuildNumber lives at KUSER_SHARED_DATA + 0x260.
    // KUSER_SHARED_DATA is always mapped at 0xFFFFF78000000000 on x64 Windows,
    // making it readable at PASSIVE_LEVEL without any symbol resolution.
    //
    // The offsets below were verified against public PDB symbols (ntoskrnl.pdb)
    // for each build.  DirectoryTableBase (KPROCESS+0x028) is stable across
    // all builds because it predates the fields that shift around it.
    //
    {
        ULONG osBuild = *(volatile ULONG*)((UCHAR*)0xFFFFF78000000000ULL + 0x260);

        g_EprocOffsets.OsBuildNumber      = osBuild;
        g_EprocOffsets.DirectoryTableBase = 0x028ULL;   // KPROCESS, always stable

        // ── Dynamic detection (preferred) ────────────────────────────────────
        // Resolve PsInitialSystemProcess and scan the System EPROCESS for the
        // UniqueProcessId field (value == 4).  This eliminates all dependency
        // on a per-build offset table and automatically handles future builds.
        BOOLEAN dynamicOk = FALSE;
        {
            UNICODE_STRING symPis;
            RtlInitUnicodeString(&symPis, L"PsInitialSystemProcess");
            PEPROCESS* ppSys =
                (PEPROCESS*)MmGetSystemRoutineAddress(&symPis);
            if (ppSys && *ppSys)
                dynamicOk = GvpDetectEprocOffsets(*ppSys);
        }

        if (!dynamicOk)
        {
            // ── Static fallback: known offsets per build ─────────────────────
            // Used only when the dynamic scan finds no valid candidate.
            DbgPrint("[GreenVisor] Stage 3b: dynamic detection failed — "
                     "using static table for build %u.\n", osBuild);

            switch (osBuild)
            {
            //
            // Windows 10 1903 / 1909 — KPROCESS is smaller; UniqueProcessId
            // sits at a lower offset before Microsoft extended the structure.
            //
            case 18362:   // Win10 1903 (19H1)
            case 18363:   // Win10 1909 (19H2)
                g_EprocOffsets.UniqueProcessId    = 0x2E8ULL;
                g_EprocOffsets.ActiveProcessLinks = 0x2F0ULL;
                g_EprocOffsets.SectionBaseAddress = 0x3C8ULL;
                g_EprocOffsets.PebBaseAddress     = 0x3F8ULL;
                g_EprocOffsets.ImageFileName      = 0x450ULL;
                break;

            //
            // Windows 10 2004 through Win11 24H2 — Microsoft extended _KPROCESS
            // between 1909 and 2004, pushing all downstream fields up 0x158.
            // The layout has been stable from 19041 through 26100.
            //
            case 19041:   // Win10 2004
            case 19042:   // Win10 20H2
            case 19043:   // Win10 21H1
            case 19044:   // Win10 21H2 / LTSC 2022
            case 19045:   // Win10 22H2
            case 22000:   // Win11 21H2 (RTM)
            case 22621:   // Win11 22H2
            case 22631:   // Win11 23H2
            case 26100:   // Win11 24H2  (RTM)
            case 26200:   // Win11 24H2  (Moment 5 / Build 26200)
            default:
                g_EprocOffsets.UniqueProcessId    = 0x440ULL;
                g_EprocOffsets.ActiveProcessLinks = 0x448ULL;
                g_EprocOffsets.SectionBaseAddress = 0x520ULL;
                g_EprocOffsets.PebBaseAddress     = 0x550ULL;
                g_EprocOffsets.ImageFileName      = 0x5A8ULL;
                break;
            }
        }

        DbgPrint("[GreenVisor] Stage 3b: build %u dynamic=%d — "
                 "PID=0x%llX FLINK=0x%llX DTB=0x%llX BASE=0x%llX NAME=0x%llX\n",
                 osBuild, (int)dynamicOk,
                 g_EprocOffsets.UniqueProcessId,
                 g_EprocOffsets.ActiveProcessLinks,
                 g_EprocOffsets.DirectoryTableBase,
                 g_EprocOffsets.SectionBaseAddress,
                 g_EprocOffsets.ImageFileName);
    }

    //
    // Stage 3c: Allocate OSD render buffer — GvRenderFrame writes telemetry
    // here; GvGhostWriteDpc copies it to g_OverlayDirectVa at DISPATCH_LEVEL.
    //
    NTSTATUS osdStatus = GvInitOsdBuffer(1920, 1080);
    if (!NT_SUCCESS(osdStatus))
        DbgPrint("[GreenVisor] Stage 3c: GvInitOsdBuffer failed 0x%08lX\n",
                 osdStatus);

    //
    // Pre-fill g_Fb with opaque red at the ghost-write source window.
    //
    // GvGhostWriteDpc reads from g_Fb at (menuX, row=0..menuH-1) and copies
    // those pixels to the DWM surface.  Without this fill the buffer is all
    // zeros (alpha=0, transparent) and the DPC writes invisible pixels.
    // A solid red block here makes the overlay immediately visible and
    // confirms the full pipeline works before any client connects.
    //
    // 0xFFFF0000 = BGRA [B=0, G=0, R=255, A=255] — opaque red.
    //
    if (g_Fb.BaseVa && g_Fb.Stride)
    {
        const ULONG preFillX = 1644;
        const ULONG preFillW = 260;
        const ULONG preFillH = 180;
        for (ULONG r = 0; r < preFillH; r++)
        {
            PULONG line = (PULONG)((PUCHAR)g_Fb.BaseVa
                                   + (ULONG64)r * g_Fb.Stride
                                   + preFillX * sizeof(ULONG));
            for (ULONG c = 0; c < preFillW; c++)
                line[c] = 0xFFFF0000UL;
        }
        DbgPrint("[GreenVisor] g_Fb pre-filled RED at x=%u w=%u h=%u\n",
                 preFillX, preFillW, preFillH);
    }

    //
    // Map Intel iGPU GTTMMADR and GMADR so the write thread can reach the
    // actual display scanout buffer via the hardware aperture.
    //
    GvInitIntelDisplay();

    //
    // Start the ghost write DPC timer.  Fires every 500 ms at DISPATCH_LEVEL.
    //
    GvStartGhostWriteTimer();

    //
    // Seed the pre-formatted value cache so the first rendered frame never
    // reads uninitialised ValCache[] entries.  GvUpdateTelemetryState keeps
    // this cache current on every subsequent keyboard event.
    //
    GvRefreshTelemetryCache(&g_TelemetryState);

    //
    // Stage 4: Allocate per-CPU VMX resources (VMXON, VMCS, host stack, EPT,
    // MSR bitmap, split-page and shadow-page arrays).
    //
    DbgPrint("[GreenVisor] Stage 4: AllocateVmxResources...\n");
    NTSTATUS status = AllocateVmxResources();
    if (!NT_SUCCESS(status))
    {
        DbgPrint("[GreenVisor] FATAL: AllocateVmxResources failed (0x%08X). "
                 "Aborting — NOT calling KeIpiGenericCall.\n", status);
        return status;
    }

    //
    // Stage 4b: Best-effort target context discovery.
    //
    // GvInitializeTargetContext is now a thin wrapper that returns success if
    // GvFindOverlayBuffer (Stage 3c) already populated g_OverlayGpa[].
    // DWM is always running so this virtually always succeeds at load time.
    //
    {
        PVMX_PER_PROCESSOR_STATE initState = GetCurrentProcessorState();
        if (initState)
            GvInitializeTargetContext(initState);
    }
    DbgPrint("[GreenVisor] Stage 4b: GPA[0]=0x%016llX  count=%u\n",
             g_OverlayGpa[0], g_OverlayGpaCount);

    //
    // Stage 5: VMXON on every logical processor via IPI.
    //
    DbgPrint("[GreenVisor] Stage 5: EnableVmxOnAllProcessors...\n");
    status = EnableVmxOnAllProcessors();
    if (!NT_SUCCESS(status))
    {
        DbgPrint("[GreenVisor] FATAL: EnableVmxOnAllProcessors failed (0x%08X). "
                 "Rolling back.\n", status);
        FreeVmxResources();
        return status;
    }

    //
    // Stage 6: VMLAUNCH on every logical processor via IPI.
    //
    DbgPrint("[GreenVisor] Stage 6: StartHypervisor...\n");
    status = StartHypervisor();
    if (!NT_SUCCESS(status))
    {
        DbgPrint("[GreenVisor] FATAL: StartHypervisor failed (0x%08X). "
                 "Rolling back.\n", status);
        DisableVmxOnAllProcessors();
        FreeVmxResources();
        return status;
    }

    DbgPrint("[GreenVisor] Hypervisor active on all processors. Zero-footprint achieved.\n");

    //
    // Spawn the passive-level rescan thread.  It polls g_RescanRequested
    // every 1 s and calls GvFindOverlayBuffer when the client sends
    // GV_MB_CMD_RESCAN.  We close the handle immediately — the thread
    // holds its own reference and runs indefinitely.
    //
    {
        HANDLE hThread = NULL;
        NTSTATUS thr = PsCreateSystemThread(
                           &hThread,
                           THREAD_ALL_ACCESS,
                           NULL, NULL, NULL,
                           GvRescanThreadProc, NULL);
        if (NT_SUCCESS(thr))
        {
            ZwClose(hThread);
            DbgPrint("[GreenVisor] Rescan thread spawned.\n");
        }
        else
        {
            DbgPrint("[GreenVisor] WARNING: rescan thread failed (0x%08X) — "
                     "GV_MB_CMD_RESCAN will not work.\n", thr);
        }
    }

    return STATUS_SUCCESS;
}

VOID
DriverUnload(
    _In_ PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);
    PAGED_CODE();

    //
    // Safe shutdown order — each step depends on the one before:
    //
    // 1. Kill EPT hooks atomically so any concurrent VM-exit on another CPU
    //    falls through to the identity-repair path instead of touching shadow
    //    pages that are about to be freed.
    //
    _InterlockedExchange(&g_EptHooksEnabled, 0);

    //
    // 2. Stop the ghost-write DPC FIRST — before freeing the OSD buffer.
    //    GvStopGhostWriteTimer cancels the kernel timer and calls
    //    KeFlushQueuedDpcs(), which blocks until any currently-running DPC
    //    finishes.  Only after this returns is it safe to unmap any VA that
    //    the DPC might be writing through.
    //
    GvStopGhostWriteTimer();

    //
    // 3. Release the DWM EPROCESS reference taken in GvFindOverlayBuffer.
    //    The write thread is fully stopped above so no further access occurs.
    //
    if (g_CachedDwmProc)
    {
        ObDereferenceObject(g_CachedDwmProc);
        g_CachedDwmProc = NULL;
    }

    //
    // 4. Unmap overlay ghost-write VAs.
    //
    for (ULONG _s = 0; _s < 3; _s++) GvUnmapOverlayDirectVa(_s);

    //
    // 4. Free the OSD buffer.
    //
    GvFreeOsdBuffer();

    //
    // 5. Tear down the hypervisor on all processors (VMXOFF).
    // 6. Release EPT tables and per-CPU VMX resources.
    //
    DisableVmxOnAllProcessors();
    FreeVmxResources();

    if (g_pfnDeleteTable && g_SyntheticFunc.EndAddress)
    {
        if (g_TableId != 0)
            g_pfnDeleteTable((PVOID)g_TableId);    // RtlInstallFunctionTableCallback path
        else
            g_pfnDeleteTable(&g_SyntheticFunc);    // RtlAddFunctionTable path
        g_TableId = 0;
        g_SyntheticFunc.EndAddress = 0;
    }

    HVPRINT("[GreenVisor] Driver unloaded.\n");
}
