#pragma once
#include <ntddk.h>

//
// Remove the specified driver's entry from PiDDBCacheTable
// (kernel code-integrity AVL table).
//
// Returns STATUS_SUCCESS  : entry found and removed.
// Returns STATUS_NOT_FOUND: pattern or entry absent (non-fatal).
//
NTSTATUS CleanPiDdbCache(_In_ PUNICODE_STRING DriverName);

//
// Remove the specified driver's entry from MmUnloadedDrivers
// (kernel debug circular array of the last 50 unloaded drivers).
//
// Returns STATUS_SUCCESS  : entry found and removed.
// Returns STATUS_NOT_FOUND: pattern or entry absent (non-fatal).
//
NTSTATUS CleanUnloadedDrivers(_In_ PUNICODE_STRING DriverName);
