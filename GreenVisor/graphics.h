#pragma once
#include <ntddk.h>

// =============================================================================
// GreenVisor framebuffer graphics primitives
//
// All functions operate on a GV_FRAMEBUFFER context that describes a linear
// framebuffer mapped into kernel virtual address space (typically via
// GvMapMmioRange with GvCacheWriteCombine).
//
// Pixel format: BGRA / DXGI_FORMAT_B8G8R8X8_UNORM — NVIDIA scanout default.
//   Byte order in memory: [+0 Blue] [+1 Green] [+2 Red] [+3 unused/X]
//   ULONG encoding (little-endian): 0x00RRGGBB
//     RED=0x00FF0000  GREEN=0x0000FF00  BLUE=0x000000FF  WHITE=0x00FFFFFF
//
// Coordinate system: (0, 0) is the top-left corner.  X increases rightward,
// Y increases downward.  Signed coordinates are accepted; pixels that fall
// outside [0, Width) × [0, Height) are silently discarded.
//
// IRQL: all functions are non-paged and safe at any IRQL, provided
// BaseVa points at a non-paged (MMIO or NonPagedPool) mapping.
// =============================================================================

//
// GV_COLOR_TRANSPARENT — sentinel passed as BgColor to GvDrawString to
// request that background (unlit) pixels are skipped entirely.  The high
// byte (alpha/X) is 0xFF, which is not a valid 0x00RRGGBB XRGB pixel.
// When used with GvDrawString the caller is responsible for pre-filling
// the character cell background (e.g. via GvFillRect) before rendering.
//
#define GV_COLOR_TRANSPARENT  0xFF000000UL

//
// GV_RENDER_TIMEOUT_CYCLES — maximum TSC cycles allowed for one full OSD
// render pass (~100 µs at 3 GHz).  GvRenderTelemetryOSD checks this after
// each row and returns early if the budget is exceeded.
//
#define GV_RENDER_TIMEOUT_CYCLES  300000ULL

//
// GV_ROW_TIMEOUT_CYCLES — per-row budget for GvRenderNextRow (~50 µs at 3 GHz).
// If a single row exceeds this the function aborts without advancing the
// row counter, so the same row is retried on the next VM exit.
//
#define GV_ROW_TIMEOUT_CYCLES     150000ULL

//
// GV_FRAMEBUFFER — describes the mapped linear framebuffer.
//
// BaseVa  — virtual address of the first pixel (top-left corner).
// Width   — visible width in pixels.
// Height  — visible height in pixels.
// Stride  — bytes per scan line; must be >= Width * 4.
//           (GPU scan-line pitch is often rounded to a power-of-two boundary
//            and therefore wider than Width * 4.)
//
typedef struct _GV_FRAMEBUFFER
{
    PVOID BaseVa;    // start of the mapped framebuffer
    ULONG Width;     // visible columns in pixels
    ULONG Height;    // visible rows in pixels
    ULONG Stride;    // bytes per row  (>= Width * sizeof(ULONG))
} GV_FRAMEBUFFER, *PGV_FRAMEBUFFER;

//
// Global OSD framebuffer populated by GvInitOsdBuffer at PASSIVE_LEVEL.
// VmExitDispatcher reads this from VMX root — BaseVa is zero until init succeeds.
//
extern "C" GV_FRAMEBUFFER g_Fb;

//
// OSD buffer initialisation status written by GvInitOsdBuffer:
//   0  — not yet initialised.
//   1  — allocated successfully.
//  -2  — MmAllocatePagesForMdlEx or MmGetSystemAddressForMdlSafe failed; g_Fb.BaseVa is NULL.
//
extern "C" LONG g_FbInitStatus;

//
// GvInitOsdBuffer
//
// Allocates a Width × Height × 4-byte buffer for the OSD rendering target
// using MmAllocatePagesForMdlEx + MmGetSystemAddressForMdlSafe.  This is more
// reliable than ExAllocatePoolZero for large (8 MB) buffers when the Non-Paged
// Pool is fragmented.  On success g_Fb and g_OsdPagePhys are populated and
// g_FbInitStatus is set to 1.  On failure g_FbInitStatus is -2 and
// g_Fb.BaseVa remains NULL.
//
// Must be called at PASSIVE_LEVEL.
//
NTSTATUS GvInitOsdBuffer(
    _In_ ULONG Width,
    _In_ ULONG Height);

//
// GvFreeOsdBuffer
//
// Unmaps and releases the MDL-backed OSD buffer allocated by GvInitOsdBuffer.
// Must be called at PASSIVE_LEVEL, typically from DriverUnload.
//
VOID GvFreeOsdBuffer(VOID);

//
// GvPutPixel
//
// Writes a single 32-bit XRGB pixel at pixel coordinates (x, y).
// No-op when (x, y) lies outside [0, Width) × [0, Height).
//
VOID GvPutPixel(
    _In_ PGV_FRAMEBUFFER Fb,
    _In_ LONG            x,
    _In_ LONG            y,
    _In_ ULONG           Color);

//
// GvDrawLine
//
// Rasterises the line segment from (x0, y0) to (x1, y1) using Bresenham's
// integer algorithm.  Handles all octants.  Each pixel is individually
// bounds-checked, so partially visible lines are rendered correctly.
//
VOID GvDrawLine(
    _In_ PGV_FRAMEBUFFER Fb,
    _In_ LONG            x0,
    _In_ LONG            y0,
    _In_ LONG            x1,
    _In_ LONG            y1,
    _In_ ULONG           Color);

//
// GvDrawRect
//
// Draws a hollow (outline-only) axis-aligned rectangle.
// The top-left corner is (x, y); the rectangle spans w pixels wide and
// h pixels tall, so the bottom-right corner is at (x+w-1, y+h-1).
// No-op when w <= 0 or h <= 0.  Partially visible rectangles are clipped
// per-pixel by GvPutPixel.
//
VOID GvDrawRect(
    _In_ PGV_FRAMEBUFFER Fb,
    _In_ LONG            x,
    _In_ LONG            y,
    _In_ LONG            w,
    _In_ LONG            h,
    _In_ ULONG           Color);

//
// GvFillRect
//
// Fills a solid axis-aligned rectangle.
//
VOID GvFillRect(
    _In_ PGV_FRAMEBUFFER Fb,
    _In_ LONG            x,
    _In_ LONG            y,
    _In_ LONG            w,
    _In_ LONG            h,
    _In_ ULONG           Color);

// =============================================================================
// TELEMETRY_STATE — internal state tracked by the System Telemetry OSD.
// =============================================================================

typedef struct _TELEMETRY_STATE
{
    bool  DisplayActive;
    int   CurrentSelection;
    bool  SpatialFilter;
    int   ProjectionType;
    ULONG InterpolationFactor;   // fixed-point, units of 1/100 (0=0.00 … 100=1.00)
    bool  VectorAlignment;

    //
    // Rendering orchestrator fields — written only by VmExitDispatcher on
    // logical processor 0.  Declared volatile so the compiler does not cache
    // them across the CAS / Interlocked calls.
    //
    // RenderingLock  : 0 = free, 1 = held.  Acquired with
    //                  _InterlockedCompareExchange(RenderingLock, 1, 0).
    // LastRenderTsc  : __rdtsc() value at the start of the last drawn frame.
    //                  Used for the 16-ms TSC throttle gate.
    //
    volatile LONG    RenderingLock;
    volatile ULONG64 LastRenderTsc;

    //
    // Dirty flag — set to 1 by GvRefreshTelemetryCache (state change) and by
    // the CPUID 0x1337 handler (display toggle).  Cleared to 0 by the
    // rendering orchestrator immediately before calling GvRenderTelemetryOSD.
    // This ensures the OSD is only drawn when something actually changed,
    // eliminating redundant VRAM writes on every VM exit.
    //
    volatile LONG    Dirty;

    //
    // RenderRow — incremental render state machine counter.
    // 0 = title row, 1–6 = data rows 0–5, wraps to 0 after row 6.
    // Advanced by GvRenderNextRow on each successful VM-exit slice.
    // Dirty is cleared only when this wraps back to 0 (all rows done).
    //
    volatile LONG    RenderRow;

    //
    // Pre-formatted value strings, one per OSD row (indices 0..5 match the
    // row order in GvRenderTelemetryOSD).  Refreshed by
    // GvRefreshTelemetryCache on every call to GvUpdateTelemetryState so
    // that GvRenderTelemetryOSD never needs RtlStringCbPrintfA in VMX root.
    //
    char ValCache[6][32];
} TELEMETRY_STATE, *PTELEMETRY_STATE;

//
// GvDrawString
//
// Renders a null-terminated ASCII string using the built-in 8x8 bitmap font
// directly onto the framebuffer at pixel coordinates (x, y).
//
VOID GvDrawString(
    _In_ PGV_FRAMEBUFFER Fb,
    _In_ LONG            x,
    _In_ LONG            y,
    _In_ const char*     Text,
    _In_ ULONG           FgColor,
    _In_ ULONG           BgColor);

//
// GvRenderTelemetryOSD
//
// Draws a dark-themed on-screen display at a fixed screen position showing
// all fields in State.
//
VOID GvRenderTelemetryOSD(
    _In_ PGV_FRAMEBUFFER   Fb,
    _In_ PTELEMETRY_STATE  State);

//
// GvRenderNextRow
//
// Incremental renderer — draws exactly one row slice per call and returns.
// Called from VmExitDispatcher so each VM exit contributes at most one row
// to the OSD, keeping per-exit latency under GV_ROW_TIMEOUT_CYCLES.
//
// Internal state machine (State->RenderRow):
//   0        = title line
//   1 – 6    = data rows 0 – 5
//   wraps to 0 after row 6 and clears State->Dirty
//
// Returns TRUE when the last row was just drawn (render cycle complete).
// Returns FALSE when more rows remain (Dirty stays set; retry next exit).
//
BOOLEAN GvRenderNextRow(
    _In_    PGV_FRAMEBUFFER   Fb,
    _Inout_ PTELEMETRY_STATE  State);

//
// GvRenderFrame
//
// Full-frame single-pass renderer.  Draws the complete OSD panel (title +
// 6 data rows) in one call, giving every row a solid GvFillRect background
// fill on each VM exit.  Continuously overwrites DWM compositor pixels,
// eliminating the stripe flicker of the incremental slice approach.
//
// Font data is in non-paged driver .rdata — safe to call from VMX root.
//
VOID GvRenderFrame(
    _In_    PGV_FRAMEBUFFER   Fb,
    _Inout_ PTELEMETRY_STATE  State);

//
// GvUpdateTelemetryState
//
// Updates State based on a keyboard scancode:
//   0x48 (Up)    — decrement CurrentSelection
//   0x50 (Down)  — increment CurrentSelection
//   0x1F (S)     — toggle SpatialFilter
//   0x2F (V)     — toggle VectorAlignment
//   0x20 (D)     — toggle DisplayActive
//   0x19 (P)     — increment ProjectionType (wraps at 4)
//   0x17 (I)     — increment InterpolationFactor by 10 (= 0.10), clamps at 100 (= 1.00)
//
VOID GvUpdateTelemetryState(
    _In_    int               Scancode,
    _Inout_ PTELEMETRY_STATE  State);

//
// GvRefreshTelemetryCache
//
// Rebuilds State->ValCache for all six OSD rows using only integer
// arithmetic — no RtlStringCbPrintfA, no heap allocation.  Safe to call
// at any IRQL including VMX root.
//
// Called automatically by GvUpdateTelemetryState on every state change.
// Callers that modify TELEMETRY_STATE fields directly must call this
// manually to keep the cache consistent.
//
VOID GvRefreshTelemetryCache(_Inout_ PTELEMETRY_STATE State);

//
// GvStartGhostWriteTimer / GvStopGhostWriteTimer
//
// Manage a periodic KTIMER + KDPC that stamps the 800x800 red square into
// every g_OverlayDirectVa[] slot at DISPATCH_LEVEL every 500 ms.
//
// GvStartGhostWriteTimer — idempotent; safe to call multiple times.
//   Call after GvInitOsdBuffer succeeds (Stage 3c) at PASSIVE_LEVEL.
//
// GvStopGhostWriteTimer  — cancels the timer and flushes any pending DPC.
//   Must be called from DriverUnload at PASSIVE_LEVEL before GvFreeOsdBuffer.
//
VOID GvStartGhostWriteTimer(VOID);
VOID GvStopGhostWriteTimer(VOID);
