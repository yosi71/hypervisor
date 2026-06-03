#include <ntifs.h>
#include <ntimage.h>
#include <ntddk.h>
#include "cleaner.h"

//
// ntoskrnl exports that are conditionally guarded in some WDK header
// configurations.  Declaring them explicitly lets the linker resolve them
// against ntoskrnl.lib regardless of which header path exposed them.
//
extern "C" {

PVOID NTAPI
RtlPcToFileHeader(
    _In_  PVOID  PcValue,
    _Out_ PVOID *BaseOfImage);

extern LIST_ENTRY PsLoadedModuleList;

}

// =============================================================================
// Internal structures
// =============================================================================

//
// Reverse-engineered layout of an entry stored in PiDDBCacheTable.
// The AVL table stores user data beginning right after the RTL_BALANCED_LINKS
// header that RtlInsertElementGenericTableAvl prepends internally.
// The comparison key is (TimeDateStamp, DriverName).
//
typedef struct _PiDDB_CACHE_ENTRY
{
    LIST_ENTRY     List;          // +0x00  linked into a per-hash-bucket list
    UNICODE_STRING DriverName;    // +0x10
    ULONG          TimeDateStamp; // +0x20
    NTSTATUS       LoadStatus;    // +0x24
    LIST_ENTRY     Links;         // +0x28  (supplemental hash links)
} PiDDB_CACHE_ENTRY, *PPiDDB_CACHE_ENTRY;

//
// One slot in the MmUnloadedDrivers circular array (50 entries).
//
typedef struct _MM_UNLOADED_DRIVER
{
    UNICODE_STRING Name;         // +0x00
    PVOID          StartAddress; // +0x10
    PVOID          EndAddress;   // +0x18
    ULONG64        CurrentTime;  // +0x20
} MM_UNLOADED_DRIVER, *PMM_UNLOADED_DRIVER;

#define MM_UNLOADED_DRIVERS_SIZE 50

// =============================================================================
// NT internals (available in ntddk.h on Windows 8+ / WDK 10)
// =============================================================================

NTKERNELAPI
PVOID
RtlEnumerateGenericTableAvl(
    _In_ PRTL_AVL_TABLE Table,
    _In_ BOOLEAN        Restart);

NTKERNELAPI
BOOLEAN
RtlDeleteElementGenericTableAvl(
    _In_ PRTL_AVL_TABLE Table,
    _In_ PVOID          Buffer);

NTKERNELAPI
VOID
FASTCALL
ExAcquirePushLockExclusiveEx(
    _Inout_ PEX_PUSH_LOCK PushLock,
    _In_    ULONG         Flags);

NTKERNELAPI
VOID
FASTCALL
ExReleasePushLockExclusiveEx(
    _Inout_ PEX_PUSH_LOCK PushLock,
    _In_    ULONG         Flags);

// =============================================================================
// Static helpers
// =============================================================================

//
// Locate the ntoskrnl.exe load base using RtlPcToFileHeader on the address of
// a known ntoskrnl global (PsLoadedModuleList).  Reads the PE optional header
// to return the full image size so the scanner knows where to stop.
//
static PUCHAR
GetNtoskrnlRange(_Out_ SIZE_T* OutSize)
{
    PVOID base = NULL;
    RtlPcToFileHeader((PVOID)&PsLoadedModuleList, &base);
    if (!base) { *OutSize = 0; return NULL; }

    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) { *OutSize = 0; return NULL; }

    PIMAGE_NT_HEADERS nt =
        (PIMAGE_NT_HEADERS)((PUCHAR)base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) { *OutSize = 0; return NULL; }

    *OutSize = nt->OptionalHeader.SizeOfImage;
    return (PUCHAR)base;
}

//
// Linear byte-pattern scan over [Base, Base+Size).
// Wildcard bytes are denoted by '?' in Mask; exact bytes by 'x'.
//
static PUCHAR
FindPattern(
    _In_ PUCHAR      Base,
    _In_ SIZE_T      Size,
    _In_ const UCHAR Pattern[],
    _In_ const CHAR  Mask[])
{
    SIZE_T len = strlen(Mask);
    if (Size < len) return NULL;

    for (SIZE_T i = 0; i <= Size - len; i++)
    {
        BOOLEAN ok = TRUE;
        for (SIZE_T j = 0; j < len && ok; j++)
            if (Mask[j] == 'x' && Base[i + j] != Pattern[j])
                ok = FALSE;
        if (ok) return Base + i;
    }
    return NULL;
}

//
// Resolve a RIP-relative 32-bit displacement that immediately follows the
// instruction bytes at [InstrBase, InstrBase+InstrLen).
// The displacement is stored at InstrBase[DispOffset] and the RIP used in
// the calculation is InstrBase + InstrLen (the start of the NEXT instruction).
//
static PVOID
ResolveRipRelative(
    _In_ PUCHAR InstrBase,
    _In_ ULONG  DispOffset,
    _In_ ULONG  InstrLen)
{
    LONG disp = *(PLONG)(InstrBase + DispOffset);
    return (PVOID)((PUCHAR)(InstrBase + InstrLen) + disp);
}

// =============================================================================
// CleanPiDdbCache
// =============================================================================

NTSTATUS
CleanPiDdbCache(_In_ PUNICODE_STRING DriverName)
{
    PAGED_CODE();

    SIZE_T  ntSize = 0;
    PUCHAR  ntBase = GetNtoskrnlRange(&ntSize);
    if (!ntBase)
        return STATUS_NOT_FOUND;

    //
    // Signature (Win10/11 x64, stable across builds):
    //
    //   48 8D 0D ?? ?? ?? ??        LEA   RCX, [RIP+??]  ; -> PiDDBLock
    //   E8 ?? ?? ?? ??              CALL  ...             ; ExAcquirePushLockExclusive*
    //   48 8D 1D ?? ?? ?? ??        LEA   RBX, [RIP+??]  ; -> PiDDBCacheTable
    //   48 85 C0                    TEST  RAX, RAX
    //
    static const UCHAR kSig[] =
    {
        0x48, 0x8D, 0x0D, 0x00, 0x00, 0x00, 0x00,   // LEA RCX,[rip+??]
        0xE8, 0x00, 0x00, 0x00, 0x00,                // CALL ...
        0x48, 0x8D, 0x1D, 0x00, 0x00, 0x00, 0x00,   // LEA RBX,[rip+??]
        0x48, 0x85, 0xC0                             // TEST RAX,RAX
    };
    static const CHAR kMask[] = "xxx????x????xxx????xxx";

    PUCHAR hit = FindPattern(ntBase, ntSize, kSig, kMask);
    if (!hit)
        return STATUS_NOT_FOUND;

    //
    // LEA RCX, [RIP+??] is 7 bytes: 3 opcode + 4 displacement.
    // RIP at execution = hit + 7 (next instruction start).
    //
    PEX_PUSH_LOCK  lock  = (PEX_PUSH_LOCK) ResolveRipRelative(hit,  3,  7);

    //
    // LEA RBX, [RIP+??] starts at hit+12 (after 7-byte LEA + 5-byte CALL),
    // is also 7 bytes: displacement at offset +3 within the instruction,
    // RIP = hit + 12 + 7 = hit + 19.
    //
    PRTL_AVL_TABLE table = (PRTL_AVL_TABLE)ResolveRipRelative(hit + 12, 3, 7);

    KeEnterCriticalRegion();
    ExAcquirePushLockExclusiveEx(lock, 0);

    PPiDDB_CACHE_ENTRY found = NULL;

    for (PPiDDB_CACHE_ENTRY e =
             (PPiDDB_CACHE_ENTRY)RtlEnumerateGenericTableAvl(table, TRUE);
         e != NULL;
         e = (PPiDDB_CACHE_ENTRY)RtlEnumerateGenericTableAvl(table, FALSE))
    {
        if (RtlEqualUnicodeString(&e->DriverName, DriverName, TRUE))
        {
            found = e;
            break;
        }
    }

    if (found)
    {
        RemoveEntryList(&found->List);
        RtlDeleteElementGenericTableAvl(table, found);
    }

    ExReleasePushLockExclusiveEx(lock, 0);
    KeLeaveCriticalRegion();

    return found ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

// =============================================================================
// CleanUnloadedDrivers
// =============================================================================

NTSTATUS
CleanUnloadedDrivers(_In_ PUNICODE_STRING DriverName)
{
    PAGED_CODE();

    SIZE_T  ntSize = 0;
    PUCHAR  ntBase = GetNtoskrnlRange(&ntSize);
    if (!ntBase)
        return STATUS_NOT_FOUND;

    //
    // Signature (Win10/11 x64, stable across builds):
    //
    //   4C 8B 05 ?? ?? ?? ??        MOV  R8,  [RIP+??]  ; -> MmUnloadedDrivers
    //   4C 8B 0D ?? ?? ?? ??        MOV  R9,  [RIP+??]  ; -> MmLastUnloadedDriver
    //   52                          PUSH RDX
    //
    static const UCHAR kSig[] =
    {
        0x4C, 0x8B, 0x05, 0x00, 0x00, 0x00, 0x00,   // MOV R8, [rip+??]
        0x4C, 0x8B, 0x0D, 0x00, 0x00, 0x00, 0x00,   // MOV R9, [rip+??]
        0x52                                         // PUSH RDX
    };
    static const CHAR kMask[] = "xxx????xxx????x";

    PUCHAR hit = FindPattern(ntBase, ntSize, kSig, kMask);
    if (!hit)
        return STATUS_NOT_FOUND;

    //
    // MOV R8, [RIP+??] is 7 bytes: 3 opcode + 4 displacement.
    // The instruction loads an 8-byte value from memory (the array pointer).
    // &MmUnloadedDrivers = RIP + disp = (hit + 7) + *(PLONG)(hit + 3)
    //
    PMM_UNLOADED_DRIVER* ppArray =
        (PMM_UNLOADED_DRIVER*)ResolveRipRelative(hit,     3, 7);

    //
    // MOV R9, [RIP+??] starts at hit+7, is also 7 bytes.
    // &MmLastUnloadedDriver = (hit + 7 + 7) + *(PLONG)(hit + 7 + 3)
    //                       = (hit + 14)    + *(PLONG)(hit + 10)
    //
    PULONG pLast =
        (PULONG)ResolveRipRelative(hit + 7, 3, 7);

    PMM_UNLOADED_DRIVER array = *ppArray;
    if (!array)
        return STATUS_NOT_FOUND;

    ULONG count = min(*pLast, (ULONG)MM_UNLOADED_DRIVERS_SIZE);

    for (ULONG i = 0; i < count; i++)
    {
        if (!array[i].Name.Buffer)
            continue;
        if (!RtlEqualUnicodeString(&array[i].Name, DriverName, TRUE))
            continue;

        //
        // Shift all subsequent entries one slot earlier, then zero the now-
        // vacated last slot.  This closes the gap without leaving a hole and
        // keeps the array contiguous for any consumer that reads it linearly.
        // We do NOT free Name.Buffer to avoid a pool-tag mismatch crash;
        // zeroing Name.Length is sufficient to make comparisons miss.
        //
        ULONG tail = count - i - 1;
        if (tail > 0)
            RtlMoveMemory(&array[i], &array[i + 1],
                          tail * sizeof(MM_UNLOADED_DRIVER));

        RtlZeroMemory(&array[count - 1], sizeof(MM_UNLOADED_DRIVER));

        if (*pLast > 0)
            (*pLast)--;

        return STATUS_SUCCESS;
    }

    return STATUS_NOT_FOUND;
}
