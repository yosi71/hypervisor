#include <ntifs.h>
#include <intrin.h>
#include "graphics.h"
#include "msr.h"

extern "C" ULONG ExSetTimerResolution(ULONG DesiredTime, BOOLEAN SetResolution);

static PMDL  s_OsdMdl     = NULL;   // MDL built over the paged-pool buffer; freed by GvFreeOsdBuffer
static PVOID s_OsdPoolBuf = NULL;   // original ExAllocatePool2 allocation; freed by GvFreeOsdBuffer

// =============================================================================
// GvInitOsdBuffer
// =============================================================================

//
// Allocates a Width × Height × 4-byte NonPagedPool buffer as the OSD rendering
// target.  Unlike the former GvInitFramebuffer this is a plain RAM allocation —
// no MMIO mapping, no write-combining, no PCI BAR required.
//
// The physical address of the buffer is stored in g_OsdPagePhys for use by
// GvHookOverlayPage when wiring up the EPT overlay-hijack shadow entry.
//
// GvRenderFrame writes to g_Fb.BaseVa using ordinary CPU stores.  The
// hypervisor does NOT need to flush any write-combining buffers before or
// after rendering.
//
NTSTATUS
GvInitOsdBuffer(
    _In_ ULONG Width,
    _In_ ULONG Height)
{
    //
    // Fallback resolution ladder — tried in order from largest to smallest.
    // ExAllocatePool2(POOL_FLAG_PAGED) draws from the paged pool which can
    // use any physical page on the system and almost never fails for < 8 MB
    // on machines with >= 4 GB RAM.  Pages are then locked via
    // MmProbeAndLockPages so they cannot be swapped out while the driver is
    // active, making them safe to write from VMX-root mode.
    //
    static const struct { ULONG w; ULONG h; } kSizes[] =
    {
        { 1920, 1080 },
        { 1280, 720  },
        { 1024, 768  },
        { 800,  600  },
        { 640,  480  },
    };

    PVOID  poolBuf  = NULL;
    PMDL   mdl      = NULL;
    PVOID  va       = NULL;
    ULONG  usedW    = 0;
    ULONG  usedH    = 0;
    SIZE_T usedBuf  = 0;

    //
    // Phase 1 — paged pool allocation with size fallback.
    //
    for (ULONG i = 0; i < ARRAYSIZE(kSizes); ++i)
    {
        if (kSizes[i].w > Width || kSizes[i].h > Height)
            continue;

        ULONG  tryW   = kSizes[i].w;
        ULONG  tryH   = kSizes[i].h;
        SIZE_T tryBuf = (SIZE_T)tryH * tryW * sizeof(ULONG);

        DbgPrint("[GreenVisor] GvInitOsdBuffer: trying %ux%u (%zu bytes)...\n",
                 tryW, tryH, tryBuf);

        poolBuf = ExAllocatePool2(POOL_FLAG_PAGED, tryBuf, 'fBvG');
        if (!poolBuf)
        {
            DbgPrint("[GreenVisor] GvInitOsdBuffer: ExAllocatePool2 failed at %ux%u — trying next.\n",
                     tryW, tryH);
            continue;
        }

        usedW   = tryW;
        usedH   = tryH;
        usedBuf = tryBuf;
        break;
    }

    if (!poolBuf)
    {
        DbgPrint("[GreenVisor] FATAL: OSD Allocation Failed! "
                 "All fallback sizes exhausted. g_FbInitStatus=-2\n");
        g_Fb.BaseVa = NULL;                         // explicit sentinel
        InterlockedExchange(&g_FbInitStatus, -2);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    //
    // Phase 2 — build an MDL that describes the paged pool buffer.
    //
    mdl = IoAllocateMdl(poolBuf, (ULONG)usedBuf, FALSE, FALSE, NULL);
    if (!mdl)
    {
        DbgPrint("[GreenVisor] GvInitOsdBuffer: IoAllocateMdl failed.\n");
        ExFreePoolWithTag(poolBuf, 'fBvG');
        InterlockedExchange(&g_FbInitStatus, -2);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    //
    // Phase 3 — lock the pages in physical memory.
    // MmProbeAndLockPages can raise STATUS_ACCESS_VIOLATION or
    // STATUS_INSUFFICIENT_RESOURCES; catch both with SEH.
    //
    DbgPrint("[GreenVisor] GvInitOsdBuffer: calling MmProbeAndLockPages "
             "(poolBuf=%p usedBuf=%zu)...\n", poolBuf, usedBuf);
    __try
    {
        MmProbeAndLockPages(mdl, KernelMode, IoReadAccess);
        DbgPrint("[GreenVisor] GvInitOsdBuffer: MmProbeAndLockPages succeeded.\n");
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        DbgPrint("[GreenVisor] GvInitOsdBuffer: MmProbeAndLockPages FAILED — "
                 "exception 0x%08lX (HVCI or quota may be blocking page locking).\n",
                 GetExceptionCode());
        IoFreeMdl(mdl);
        ExFreePoolWithTag(poolBuf, 'fBvG');
        g_Fb.BaseVa = NULL;                         // explicit sentinel
        InterlockedExchange(&g_FbInitStatus, -2);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    //
    // Phase 4 — map the locked pages into non-paged system address space.
    // This VA is safe to write from VMX-root mode (no page faults possible).
    //
    va = MmGetSystemAddressForMdlSafe(mdl, HighPagePriority | MdlMappingNoExecute);
    if (va != NULL)
    {
        //
        // Only zero the mapped system VA — never the original paged pool pointer.
        // ExAllocatePool2 already zeroed poolBuf; this pass clears any stale
        // content visible through the new non-paged mapping.
        //
        if (usedBuf > 100ULL * 1024 * 1024)
        {
            DbgPrint("[GreenVisor] GvInitOsdBuffer: aborting huge zeroing: %llu bytes\n",
                     (ULONGLONG)usedBuf);
            MmUnmapLockedPages(va, mdl);
            MmUnlockPages(mdl);
            IoFreeMdl(mdl);
            ExFreePoolWithTag(poolBuf, 'fBvG');
            g_Fb.BaseVa = NULL;
            InterlockedExchange(&g_FbInitStatus, -2);
            return STATUS_INVALID_PARAMETER;
        }
        RtlZeroMemory(va, usedBuf);

        s_OsdMdl        = mdl;
        s_OsdPoolBuf    = poolBuf;
        g_OsdPagePhys   = MmGetPhysicalAddress(va).QuadPart;
        g_Fb.BaseVa     = va;
        g_Fb.Width      = usedW;
        g_Fb.Height     = usedH;
        g_Fb.Stride     = usedW * sizeof(ULONG);

        //
        // Pre-fill the menu rectangle with solid red so the DPC's very first
        // ghost write produces a visible diagnostic block on screen.  Once the
        // client starts streaming, it overwrites this area with real content.
        // Menu position: (1644, 16), size 260×180 — matches shared.h constants.
        //
        {
            const ULONG kMenuX = 1644, kMenuY = 16, kMenuW = 260, kMenuH = 180;
            for (ULONG dy = 0; dy < kMenuH && (kMenuY + dy) < usedH; dy++)
            {
                PULONG row = (PULONG)((PUCHAR)va
                             + (ULONG64)(kMenuY + dy) * (usedW * sizeof(ULONG))
                             + (ULONG64)kMenuX * sizeof(ULONG));
                for (ULONG dx = 0; dx < kMenuW && (kMenuX + dx) < usedW; dx++)
                    row[dx] = 0x00FF0000UL;  // RED
            }
        }

        InterlockedExchange(&g_FbInitStatus, 1);

        DbgPrint("[GreenVisor] Paged-to-Locked transition successful.\n");
        DbgPrint("[GreenVisor] OSD settled on %dx%d resolution.\n",
                 (int)usedW, (int)usedH);
        DbgPrint("[GreenVisor] GvInitOsdBuffer: OK — stride=%u VA=%p "
                 "phys=0x%016llX size=%zu\n",
                 g_Fb.Stride, va, g_OsdPagePhys, usedBuf);
        return STATUS_SUCCESS;
    }
    else
    {
        DbgPrint("[GreenVisor] GvInitOsdBuffer: MmGetSystemAddressForMdlSafe failed.\n");
        MmUnlockPages(mdl);
        IoFreeMdl(mdl);
        ExFreePoolWithTag(poolBuf, 'fBvG');
        g_Fb.BaseVa = NULL;                         // explicit sentinel
        InterlockedExchange(&g_FbInitStatus, -2);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
}

VOID
GvFreeOsdBuffer(VOID)
{
    if (g_Fb.BaseVa && s_OsdMdl)
    {
        MmUnmapLockedPages(g_Fb.BaseVa, s_OsdMdl);
        g_Fb.BaseVa = NULL;
    }
    if (s_OsdMdl)
    {
        MmUnlockPages(s_OsdMdl);
        IoFreeMdl(s_OsdMdl);
        s_OsdMdl = NULL;
    }
    if (s_OsdPoolBuf)
    {
        ExFreePoolWithTag(s_OsdPoolBuf, 'fBvG');
        s_OsdPoolBuf = NULL;
    }
    g_OsdPagePhys = 0;
    InterlockedExchange(&g_FbInitStatus, 0);
}

// =============================================================================
// GvPutPixel
// =============================================================================

//
// Writes one 32-bit XRGB pixel to the framebuffer at pixel coordinates (x, y).
//
// Bounds check:
//   x must be in [0, Fb->Width)   — signed comparison rejects negatives.
//   y must be in [0, Fb->Height)  — signed comparison rejects negatives.
//
// Address calculation:
//   pixel VA = BaseVa + (y * Stride) + (x * 4)
//
// The write is through a volatile PULONG to prevent the compiler from
// eliminating or reordering stores to memory-mapped device registers.
// On Write-Combining (WC) framebuffers the CPU's write-combine buffer
// coalesces sequential stores into cache-line-wide bursts automatically.
//
VOID
GvPutPixel(
    _In_ PGV_FRAMEBUFFER Fb,
    _In_ LONG            x,
    _In_ LONG            y,
    _In_ ULONG           Color)
{
    if (!Fb || !Fb->BaseVa)
        return;

    //
    // Casting to ULONG before the comparison lets the single unsigned test
    // reject both negative values and values >= dimension in one branch.
    //
    if ((ULONG)x >= Fb->Width || (ULONG)y >= Fb->Height)
        return;

    volatile PULONG pixel =
        (volatile PULONG)((PUCHAR)Fb->BaseVa
                          + (ULONG)y * Fb->Stride
                          + (ULONG)x * sizeof(ULONG));
    *pixel = Color;
}

// =============================================================================
// GvDrawLine
// =============================================================================

//
// Rasterises the segment (x0,y0)→(x1,y1) using Bresenham's line algorithm.
//
// Algorithm overview  (Bresenham 1965, generalised for all octants):
//
//   dx = |x1 - x0|,  sx = sign(x1 - x0)
//   dy = |y1 - y0|,  sy = sign(y1 - y0)
//   err = dx - dy
//
//   At each step the decision variable 'err' determines whether to step in x,
//   y, or both:
//     e2 > -dy  →  step x  (err -= dy)
//     e2 <  dx  →  step y  (err += dx)
//
//   The loop terminates when (x0, y0) reaches (x1, y1), guaranteeing that
//   exactly max(|dx|, |dy|) + 1 pixels are plotted for any segment.
//
//   Only integer arithmetic is used; no division, no multiplication beyond
//   the trivial e2 = 2 * err (one left-shift).
//
// Bounds safety:
//   Every pixel is individually forwarded to GvPutPixel which rejects
//   out-of-bounds coordinates, so lines that are partially or wholly outside
//   the framebuffer are handled correctly without pre-clipping.
//
VOID
GvDrawLine(
    _In_ PGV_FRAMEBUFFER Fb,
    _In_ LONG            x0,
    _In_ LONG            y0,
    _In_ LONG            x1,
    _In_ LONG            y1,
    _In_ ULONG           Color)
{
    if (!Fb || !Fb->BaseVa)
        return;

    LONG dx = (x1 > x0) ? (x1 - x0) : (x0 - x1);   // |x1 - x0|
    LONG dy = (y1 > y0) ? (y1 - y0) : (y0 - y1);   // |y1 - y0|
    LONG sx = (x0 < x1) ? 1 : -1;                    // x step direction
    LONG sy = (y0 < y1) ? 1 : -1;                    // y step direction
    LONG err = dx - dy;                               // initial decision variable

    for (;;)
    {
        GvPutPixel(Fb, x0, y0, Color);

        if (x0 == x1 && y0 == y1)
            break;

        LONG e2 = 2 * err;

        if (e2 > -dy)   // decision: advance x
        {
            err -= dy;
            x0  += sx;
        }
        if (e2 < dx)    // decision: advance y (not else — diagonal step when both)
        {
            err += dx;
            y0  += sy;
        }
    }
}

// =============================================================================
// GvDrawRect
// =============================================================================

//
// Draws a hollow axis-aligned rectangle as four line segments:
//
//   Top    : (x,    y   ) → (x+w-1, y   )
//   Bottom : (x,    y+h-1) → (x+w-1, y+h-1)
//   Left   : (x,    y   ) → (x,     y+h-1)
//   Right  : (x+w-1, y  ) → (x+w-1, y+h-1)
//
// Corner pixels are written exactly once (top/bottom edges own all four
// corners; left/right edges run between them exclusive of corners):
//
//   Top edge    draws: (x, y)       … (x+w-1, y)
//   Bottom edge draws: (x, y+h-1)  … (x+w-1, y+h-1)
//   Left edge   draws: (x, y+1)    … (x,     y+h-2)   [skip shared corners]
//   Right edge  draws: (x+w-1,y+1) … (x+w-1, y+h-2)   [skip shared corners]
//
// A degenerate width=1 or height=1 rectangle collapses to a single line
// segment without duplication because GvDrawLine correctly handles zero-length
// or single-pixel segments in each axis.
//
VOID
GvDrawRect(
    _In_ PGV_FRAMEBUFFER Fb,
    _In_ LONG            x,
    _In_ LONG            y,
    _In_ LONG            w,
    _In_ LONG            h,
    _In_ ULONG           Color)
{
    if (!Fb || !Fb->BaseVa || w <= 0 || h <= 0)
        return;

    LONG x1 = x + w - 1;
    LONG y1 = y + h - 1;

    //
    // Top and bottom horizontal edges  (full width, own all four corners).
    //
    GvDrawLine(Fb, x, y,  x1, y,  Color);
    GvDrawLine(Fb, x, y1, x1, y1, Color);

    //
    // Left and right vertical edges  (interior rows only, corners excluded).
    // When h == 1, y+1 > y1-1, so GvDrawLine is called with a reversed range
    // and immediately exits after plotting zero pixels — correct behaviour.
    //
    GvDrawLine(Fb, x,  y + 1, x,  y1 - 1, Color);
    GvDrawLine(Fb, x1, y + 1, x1, y1 - 1, Color);
}

// =============================================================================
// GvFillRect
// =============================================================================

VOID
GvFillRect(
    _In_ PGV_FRAMEBUFFER Fb,
    _In_ LONG            x,
    _In_ LONG            y,
    _In_ LONG            w,
    _In_ LONG            h,
    _In_ ULONG           Color)
{
    if (!Fb || !Fb->BaseVa || w <= 0 || h <= 0)
        return;

    //
    // Clamp to framebuffer bounds once, then write every scan line with a
    // direct pointer walk — no per-pixel bounds check or function-call
    // overhead.  On a write-combining framebuffer the CPU coalesces the
    // sequential 32-bit stores into cache-line-wide bursts automatically.
    //
    LONG x0 = (x < 0) ? 0 : x;
    LONG y0 = (y < 0) ? 0 : y;
    LONG x1 = x + w;  if ((ULONG)x1 > Fb->Width)  x1 = (LONG)Fb->Width;
    LONG y1 = y + h;  if ((ULONG)y1 > Fb->Height) y1 = (LONG)Fb->Height;
    if (x0 >= x1 || y0 >= y1) return;

    ULONG  fillW   = (ULONG)(x1 - x0);
    ULONG64 pixel64  = (ULONG64)Color | ((ULONG64)Color << 32);

    for (LONG row = y0; row < y1; ++row)
    {
        //
        // Byte offset = row * Stride + x0 * 4.
        // For 1920x1080 with Stride=7680: offset = row * 7680 + x0 * 4.
        // No additional values are added; this is the sole address term.
        //
        PUCHAR          rowBase = (PUCHAR)Fb->BaseVa
                                + (ULONG)row * Fb->Stride
                                + (ULONG)x0  * sizeof(ULONG);
        volatile PULONG  p32    = (volatile PULONG)rowBase;
        ULONG            rem    = fillW;

        //
        // Align to 8-byte boundary — write one leading ULONG if the row
        // pointer falls on a 4-byte (not 8-byte) boundary.
        //
        if ((ULONG_PTR)rowBase & 4)
        {
            *p32++ = Color;
            --rem;
        }

        //
        // Write pixel pairs as ULONG64.  The CPU fuses adjacent write-
        // combining stores into full 64-byte cache-line bursts before
        // pushing them across PCIe to the GPU framebuffer.
        //
        volatile PULONG64 p64   = (volatile PULONG64)p32;
        ULONG             pairs = rem >> 1;
        for (ULONG i = 0; i < pairs; ++i)
            p64[i] = pixel64;

        //
        // Trailing pixel when fill width is odd.
        //
        if (rem & 1)
            ((volatile PULONG)(p64 + pairs))[0] = Color;
    }
}

// =============================================================================
// GvRefreshTelemetryCache  — integer-only value-string formatter
// =============================================================================

//
// Converts a ULONG to its decimal ASCII representation without any
// library calls.  Returns the number of characters written (not counting
// the null terminator).  dst must point to a buffer of at least 12 bytes.
//
static int
WriteUlong(_Out_writes_z_(12) char* dst, ULONG val)
{
    if (val == 0) { dst[0] = '0'; dst[1] = '\0'; return 1; }
    char tmp[12]; int n = 0;
    while (val > 0) { tmp[n++] = (char)('0' + val % 10); val /= 10; }
    for (int i = 0; i < n; i++) dst[i] = tmp[n - 1 - i];
    dst[n] = '\0';
    return n;
}

//
// Copies a short string literal into dst without ntstrsafe or CRT.
// At most 31 characters are copied; dst is always null-terminated.
//
static void
CopyLiteral(_Out_writes_z_(32) char* dst, _In_z_ const char* src)
{
    int i = 0;
    while (i < 31 && src[i]) { dst[i] = src[i]; ++i; }
    dst[i] = '\0';
}

VOID
GvRefreshTelemetryCache(_Inout_ PTELEMETRY_STATE State)
{
    if (!State) return;

    //
    // [0] DisplayActive
    //
    CopyLiteral(State->ValCache[0], State->DisplayActive ? "ON" : "OFF");

    //
    // [1] CurrentSelection
    //
    WriteUlong(State->ValCache[1],
               (ULONG)(State->CurrentSelection < 0 ? 0 : State->CurrentSelection));

    //
    // [2] SpatialFilter
    //
    CopyLiteral(State->ValCache[2], State->SpatialFilter ? "ON" : "OFF");

    //
    // [3] ProjectionType
    //
    WriteUlong(State->ValCache[3], (ULONG)State->ProjectionType);

    //
    // [4] InterpolationFactor — fixed-point units of 1/100, format as "X.YY"
    //
    {
        ULONG whole = State->InterpolationFactor / 100;
        ULONG frac  = State->InterpolationFactor % 100;
        int   pos   = WriteUlong(State->ValCache[4], whole);
        State->ValCache[4][pos++] = '.';
        State->ValCache[4][pos++] = (char)('0' + frac / 10);
        State->ValCache[4][pos++] = (char)('0' + frac % 10);
        State->ValCache[4][pos]   = '\0';
    }

    //
    // [5] VectorAlignment
    //
    CopyLiteral(State->ValCache[5], State->VectorAlignment ? "ON" : "OFF");

    //
    // Signal to the rendering orchestrator that the OSD content has changed
    // and a single repaint is needed.  Using _InterlockedExchange so the
    // write is visible to the CPU-0 render loop even without a memory fence.
    //
    _InterlockedExchange(&State->Dirty, 1);
}

// =============================================================================
// 8x8 bitmap font  (ASCII 32 – 126, MSB = leftmost pixel per row)
// =============================================================================

static const UCHAR g_Font8x8[95][8] =
{
    { 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00 }, // 0x20 ' '
    { 0x18,0x3C,0x3C,0x18,0x18,0x00,0x18,0x00 }, // 0x21 '!'
    { 0x36,0x36,0x00,0x00,0x00,0x00,0x00,0x00 }, // 0x22 '"'
    { 0x36,0x36,0x7F,0x36,0x7F,0x36,0x36,0x00 }, // 0x23 '#'
    { 0x0C,0x3E,0x03,0x1E,0x30,0x1F,0x0C,0x00 }, // 0x24 '$'
    { 0x00,0x63,0x33,0x18,0x0C,0x66,0x63,0x00 }, // 0x25 '%'
    { 0x1C,0x36,0x1C,0x6E,0x3B,0x33,0x6E,0x00 }, // 0x26 '&'
    { 0x06,0x06,0x03,0x00,0x00,0x00,0x00,0x00 }, // 0x27 '\''
    { 0x18,0x0C,0x06,0x06,0x06,0x0C,0x18,0x00 }, // 0x28 '('
    { 0x06,0x0C,0x18,0x18,0x18,0x0C,0x06,0x00 }, // 0x29 ')'
    { 0x00,0x66,0x3C,0xFF,0x3C,0x66,0x00,0x00 }, // 0x2A '*'
    { 0x00,0x0C,0x0C,0x3F,0x0C,0x0C,0x00,0x00 }, // 0x2B '+'
    { 0x00,0x00,0x00,0x00,0x00,0x0C,0x0C,0x06 }, // 0x2C ','
    { 0x00,0x00,0x00,0x3F,0x00,0x00,0x00,0x00 }, // 0x2D '-'
    { 0x00,0x00,0x00,0x00,0x00,0x0C,0x0C,0x00 }, // 0x2E '.'
    { 0x60,0x30,0x18,0x0C,0x06,0x03,0x01,0x00 }, // 0x2F '/'
    { 0x3E,0x63,0x73,0x7B,0x6F,0x67,0x3E,0x00 }, // 0x30 '0'
    { 0x0C,0x0E,0x0C,0x0C,0x0C,0x0C,0x3F,0x00 }, // 0x31 '1'
    { 0x1E,0x33,0x30,0x1C,0x06,0x33,0x3F,0x00 }, // 0x32 '2'
    { 0x1E,0x33,0x30,0x1C,0x30,0x33,0x1E,0x00 }, // 0x33 '3'
    { 0x38,0x3C,0x36,0x33,0x7F,0x30,0x78,0x00 }, // 0x34 '4'
    { 0x3F,0x03,0x1F,0x30,0x30,0x33,0x1E,0x00 }, // 0x35 '5'
    { 0x1C,0x06,0x03,0x1F,0x33,0x33,0x1E,0x00 }, // 0x36 '6'
    { 0x3F,0x33,0x30,0x18,0x0C,0x0C,0x0C,0x00 }, // 0x37 '7'
    { 0x1E,0x33,0x33,0x1E,0x33,0x33,0x1E,0x00 }, // 0x38 '8'
    { 0x1E,0x33,0x33,0x3E,0x30,0x18,0x0E,0x00 }, // 0x39 '9'
    { 0x00,0x0C,0x0C,0x00,0x00,0x0C,0x0C,0x00 }, // 0x3A ':'
    { 0x00,0x0C,0x0C,0x00,0x00,0x0C,0x0C,0x06 }, // 0x3B ';'
    { 0x18,0x0C,0x06,0x03,0x06,0x0C,0x18,0x00 }, // 0x3C '<'
    { 0x00,0x00,0x3F,0x00,0x00,0x3F,0x00,0x00 }, // 0x3D '='
    { 0x06,0x0C,0x18,0x30,0x18,0x0C,0x06,0x00 }, // 0x3E '>'
    { 0x1E,0x33,0x30,0x18,0x0C,0x00,0x0C,0x00 }, // 0x3F '?'
    { 0x3E,0x63,0x7B,0x7B,0x7B,0x03,0x1E,0x00 }, // 0x40 '@'
    { 0x0C,0x1E,0x33,0x33,0x3F,0x33,0x33,0x00 }, // 0x41 'A'
    { 0x3F,0x66,0x66,0x3E,0x66,0x66,0x3F,0x00 }, // 0x42 'B'
    { 0x3C,0x66,0x03,0x03,0x03,0x66,0x3C,0x00 }, // 0x43 'C'
    { 0x1F,0x36,0x66,0x66,0x66,0x36,0x1F,0x00 }, // 0x44 'D'
    { 0x7F,0x46,0x16,0x1E,0x16,0x46,0x7F,0x00 }, // 0x45 'E'
    { 0x7F,0x46,0x16,0x1E,0x16,0x06,0x0F,0x00 }, // 0x46 'F'
    { 0x3C,0x66,0x03,0x03,0x73,0x66,0x7C,0x00 }, // 0x47 'G'
    { 0x33,0x33,0x33,0x3F,0x33,0x33,0x33,0x00 }, // 0x48 'H'
    { 0x1E,0x0C,0x0C,0x0C,0x0C,0x0C,0x1E,0x00 }, // 0x49 'I'
    { 0x78,0x30,0x30,0x30,0x33,0x33,0x1E,0x00 }, // 0x4A 'J'
    { 0x67,0x66,0x36,0x1E,0x36,0x66,0x67,0x00 }, // 0x4B 'K'
    { 0x0F,0x06,0x06,0x06,0x46,0x66,0x7F,0x00 }, // 0x4C 'L'
    { 0x63,0x77,0x7F,0x7F,0x6B,0x63,0x63,0x00 }, // 0x4D 'M'
    { 0x63,0x67,0x6F,0x7B,0x73,0x63,0x63,0x00 }, // 0x4E 'N'
    { 0x1C,0x36,0x63,0x63,0x63,0x36,0x1C,0x00 }, // 0x4F 'O'
    { 0x3F,0x66,0x66,0x3E,0x06,0x06,0x0F,0x00 }, // 0x50 'P'
    { 0x1E,0x33,0x33,0x33,0x3B,0x1E,0x38,0x00 }, // 0x51 'Q'
    { 0x3F,0x66,0x66,0x3E,0x36,0x66,0x67,0x00 }, // 0x52 'R'
    { 0x1E,0x33,0x07,0x0E,0x38,0x33,0x1E,0x00 }, // 0x53 'S'
    { 0x3F,0x2D,0x0C,0x0C,0x0C,0x0C,0x1E,0x00 }, // 0x54 'T'
    { 0x33,0x33,0x33,0x33,0x33,0x33,0x3F,0x00 }, // 0x55 'U'
    { 0x33,0x33,0x33,0x33,0x33,0x1E,0x0C,0x00 }, // 0x56 'V'
    { 0x63,0x63,0x63,0x6B,0x7F,0x77,0x63,0x00 }, // 0x57 'W'
    { 0x63,0x63,0x36,0x1C,0x1C,0x36,0x63,0x00 }, // 0x58 'X'
    { 0x33,0x33,0x33,0x1E,0x0C,0x0C,0x1E,0x00 }, // 0x59 'Y'
    { 0x7F,0x63,0x31,0x18,0x4C,0x66,0x7F,0x00 }, // 0x5A 'Z'
    { 0x1E,0x06,0x06,0x06,0x06,0x06,0x1E,0x00 }, // 0x5B '['
    { 0x03,0x06,0x0C,0x18,0x30,0x60,0x40,0x00 }, // 0x5C '\\'
    { 0x1E,0x18,0x18,0x18,0x18,0x18,0x1E,0x00 }, // 0x5D ']'
    { 0x08,0x1C,0x36,0x63,0x00,0x00,0x00,0x00 }, // 0x5E '^'
    { 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xFF }, // 0x5F '_'
    { 0x0C,0x0C,0x18,0x00,0x00,0x00,0x00,0x00 }, // 0x60 '`'
    { 0x00,0x00,0x1E,0x30,0x3E,0x33,0x6E,0x00 }, // 0x61 'a'
    { 0x07,0x06,0x06,0x3E,0x66,0x66,0x3B,0x00 }, // 0x62 'b'
    { 0x00,0x00,0x1E,0x33,0x03,0x33,0x1E,0x00 }, // 0x63 'c'
    { 0x38,0x30,0x30,0x3E,0x33,0x33,0x6E,0x00 }, // 0x64 'd'
    { 0x00,0x00,0x1E,0x33,0x3F,0x03,0x1E,0x00 }, // 0x65 'e'
    { 0x1C,0x36,0x06,0x0F,0x06,0x06,0x0F,0x00 }, // 0x66 'f'
    { 0x00,0x00,0x6E,0x33,0x33,0x3E,0x30,0x1F }, // 0x67 'g'
    { 0x07,0x06,0x36,0x6E,0x66,0x66,0x67,0x00 }, // 0x68 'h'
    { 0x0C,0x00,0x0E,0x0C,0x0C,0x0C,0x1E,0x00 }, // 0x69 'i'
    { 0x30,0x00,0x30,0x30,0x30,0x33,0x33,0x1E }, // 0x6A 'j'
    { 0x07,0x06,0x66,0x36,0x1E,0x36,0x67,0x00 }, // 0x6B 'k'
    { 0x0E,0x0C,0x0C,0x0C,0x0C,0x0C,0x1E,0x00 }, // 0x6C 'l'
    { 0x00,0x00,0x33,0x7F,0x7F,0x6B,0x63,0x00 }, // 0x6D 'm'
    { 0x00,0x00,0x1F,0x33,0x33,0x33,0x33,0x00 }, // 0x6E 'n'
    { 0x00,0x00,0x1E,0x33,0x33,0x33,0x1E,0x00 }, // 0x6F 'o'
    { 0x00,0x00,0x3B,0x66,0x66,0x3E,0x06,0x0F }, // 0x70 'p'
    { 0x00,0x00,0x6E,0x33,0x33,0x3E,0x30,0x78 }, // 0x71 'q'
    { 0x00,0x00,0x3B,0x6E,0x66,0x06,0x0F,0x00 }, // 0x72 'r'
    { 0x00,0x00,0x3E,0x03,0x1E,0x30,0x1F,0x00 }, // 0x73 's'
    { 0x08,0x0C,0x3E,0x0C,0x0C,0x2C,0x18,0x00 }, // 0x74 't'
    { 0x00,0x00,0x33,0x33,0x33,0x33,0x6E,0x00 }, // 0x75 'u'
    { 0x00,0x00,0x33,0x33,0x33,0x1E,0x0C,0x00 }, // 0x76 'v'
    { 0x00,0x00,0x63,0x6B,0x7F,0x7F,0x36,0x00 }, // 0x77 'w'
    { 0x00,0x00,0x63,0x36,0x1C,0x36,0x63,0x00 }, // 0x78 'x'
    { 0x00,0x00,0x33,0x33,0x33,0x3E,0x30,0x1F }, // 0x79 'y'
    { 0x00,0x00,0x3F,0x19,0x0C,0x26,0x3F,0x00 }, // 0x7A 'z'
    { 0x38,0x0C,0x0C,0x07,0x0C,0x0C,0x38,0x00 }, // 0x7B '{'
    { 0x18,0x18,0x18,0x00,0x18,0x18,0x18,0x00 }, // 0x7C '|'
    { 0x07,0x0C,0x0C,0x38,0x0C,0x0C,0x07,0x00 }, // 0x7D '}'
    { 0x6E,0x3B,0x00,0x00,0x00,0x00,0x00,0x00 }, // 0x7E '~'
};

// =============================================================================
// GvDrawString
// =============================================================================

VOID
GvDrawString(
    _In_ PGV_FRAMEBUFFER Fb,
    _In_ LONG            x,
    _In_ LONG            y,
    _In_ const char*     Text,
    _In_ ULONG           FgColor,
    _In_ ULONG           BgColor)
{
    if (!Fb || !Fb->BaseVa || !Text)
        return;

    LONG cx = x;
    for (const char* p = Text; *p != '\0'; ++p, cx += 8)
    {
        UCHAR ch = (UCHAR)*p;
        if (ch < 32 || ch > 126)
            ch = '?';

        const UCHAR* glyph = g_Font8x8[ch - 32];
        for (int row = 0; row < 8; ++row)
        {
            UCHAR bits = glyph[row];
            for (int col = 0; col < 8; ++col)
            {
                //
                // LSB-first bit scan: col=0 → bit 0 (least significant).
                // VMware SVGA II writes pixels left-to-right in memory, and
                // the font data in g_Font8x8 is stored LSB=leftmost, so this
                // produces un-mirrored glyphs on VMware framebuffers.
                //
                BOOLEAN isFg = (BOOLEAN)((bits & (1 << col)) != 0);
                if (!isFg && BgColor == GV_COLOR_TRANSPARENT)
                    continue;
                GvPutPixel(Fb, cx + col, y + row, isFg ? FgColor : BgColor);
            }
        }
    }
}

// =============================================================================
// GvRenderTelemetryOSD
// =============================================================================

//
// OSD layout — hardcoded to (50, 50); no dynamic positioning.
//
#define OSD_X          50
#define OSD_Y          50
#define OSD_W          300
#define OSD_TITLE_H    14
#define OSD_ROW_H      14
#define OSD_PAD_X      6
#define OSD_PAD_Y      4

//
// BGRA colour constants for NVIDIA scanout (DXGI_FORMAT_B8G8R8X8_UNORM).
//
// Memory byte order: [B, G, R, X] = little-endian ULONG = 0x00RRGGBB.
// Confirmed mapping:  RED=0x00FF0000  GREEN=0x0000FF00  BLUE=0x000000FF
//                    WHITE=0x00FFFFFF  YELLOW=0x0000FFFF
//
#define OSD_COLOR_BG       0x00FF0000   // solid RED background
#define OSD_COLOR_TITLE_FG 0x00FFFFFF   // WHITE title text
#define OSD_COLOR_LABEL_FG 0x00FFFFFF   // WHITE label text
#define OSD_COLOR_VALUE_FG 0x0000FFFF   // YELLOW value text (high contrast on red)
#define OSD_COLOR_SEL_FG   0x0000FFFF   // YELLOW for selected row

static VOID
OsdRenderRow(
    PGV_FRAMEBUFFER Fb,
    LONG            rowY,
    int             rowIdx,
    int             selection,
    const char*     label,
    const char*     value)
{
    //
    // Solid background fill per row: overwrites whatever DWM painted last.
    // Each slice repaints its own row region so the panel stays solid even
    // under heavy compositor activity.
    //
    GvFillRect(Fb, OSD_X, rowY, OSD_W, OSD_ROW_H, OSD_COLOR_BG);

    ULONG fgLabel = (rowIdx == selection) ? OSD_COLOR_SEL_FG : OSD_COLOR_LABEL_FG;
    ULONG fgValue = (rowIdx == selection) ? OSD_COLOR_SEL_FG : OSD_COLOR_VALUE_FG;

    GvDrawString(Fb, OSD_X + OSD_PAD_X,       rowY + OSD_PAD_Y / 2, label, fgLabel, GV_COLOR_TRANSPARENT);
    GvDrawString(Fb, OSD_X + OSD_PAD_X + 144, rowY + OSD_PAD_Y / 2, value, fgValue, GV_COLOR_TRANSPARENT);
}

// =============================================================================
// GvRenderNextRow  —  incremental one-row-per-VM-exit renderer
// =============================================================================

//
// Row label table, indexed by data-row slot (0..5).
// Kept as a static const array so there is no stack allocation on each call.
//
static const char* const s_OsdLabels[6] =
{
    "DisplayActive :",
    "CurrentSelect :",
    "SpatialFilter :",
    "ProjectionType:",
    "InterpFactor  :",
    "VectorAlign   :",
};

BOOLEAN
GvRenderNextRow(
    _In_    PGV_FRAMEBUFFER   Fb,
    _Inout_ PTELEMETRY_STATE  State)
{
    if (!Fb || !Fb->BaseVa || !State || !State->DisplayActive)
    {
        //
        // Guard failed: reset the counter and signal completion so the
        // orchestrator clears Dirty and stops calling us.
        //
        _InterlockedExchange(&State->RenderRow, 0);
        return TRUE;
    }

    LONG slice = State->RenderRow;   // which slice to draw this exit

    //
    // Per-row TSC budget: ~50 µs at 3 GHz.
    // Captured BEFORE the draw so any render overhead is included.
    //
    ULONG64 sliceStart = __rdtsc();

    if (slice == 0)
    {
        //
        // Slice 0: fill the title bar with the background colour first,
        // then draw the title text.  The fill ensures DWM pixels in this
        // row are overwritten on every render pass.
        //
        GvFillRect(Fb, OSD_X, OSD_Y, OSD_W, 14, OSD_COLOR_BG);
        GvDrawString(Fb, OSD_X + OSD_PAD_X, OSD_Y + 3,
                     "GreenVisor OSD", OSD_COLOR_TITLE_FG, GV_COLOR_TRANSPARENT);
    }
    else
    {
        //
        // Slices 1–6: data rows 0–5.
        //
        int idx = (int)(slice - 1);
        OsdRenderRow(Fb,
                     OSD_Y + 14 + idx * OSD_ROW_H,
                     idx,
                     State->CurrentSelection,
                     s_OsdLabels[idx],
                     State->ValCache[idx]);
    }

    //
    // Emergency exit: if this slice took longer than GV_ROW_TIMEOUT_CYCLES
    // (~50 µs), abort WITHOUT advancing the counter.  The same row will be
    // retried on the next VM exit.  Dirty remains set so the orchestrator
    // keeps scheduling us.
    //
    if ((__rdtsc() - sliceStart) > GV_ROW_TIMEOUT_CYCLES)
        return FALSE;

    //
    // Advance the state machine.
    //
    LONG nextSlice = slice + 1;

    if (nextSlice >= 7)   // 1 title + 6 data rows = 7 total slices
    {
        //
        // All slices drawn — mark the render cycle complete.
        // Clear Dirty now (VRAM sync: last row is in the WC buffer, about
        // to be flushed by the VMRESUME path).
        //
        _InterlockedExchange(&State->RenderRow, 0);
        _InterlockedExchange(&State->Dirty,     0);
        return TRUE;
    }

    _InterlockedExchange(&State->RenderRow, nextSlice);
    return FALSE;   // more slices pending; Dirty stays set
}

// =============================================================================
// GvRenderFrame  —  full-frame single-pass renderer
// =============================================================================
//
// Renders the complete OSD panel in one VM-exit call.  Every row receives a
// fresh GvFillRect background fill so DWM compositor writes are continuously
// overwritten without flickering stripes.
//
// Memory safety:
//   The embedded 8×8 bitmap font resides in the driver .rdata section, which
//   is pinned in non-paged physical memory for the entire driver lifetime.
//   No page fault can occur from VMX root mode when reading font data.
//
// Colour format — BGRA / DXGI_FORMAT_B8G8R8X8_UNORM (NVIDIA default):
//   ULONG = 0x00RRGGBB   RED=0x00FF0000  WHITE=0x00FFFFFF  YELLOW=0x0000FFFF
//
VOID
GvRenderFrame(
    _In_    PGV_FRAMEBUFFER  Fb,
    _Inout_ PTELEMETRY_STATE State)
{
    //
    // IRQL SAFETY: GvRenderFrame is called from VmExitDispatcher at VM-exit
    // IRQL (interrupts disabled, effectively HIGH_LEVEL).  DbgPrint acquires
    // a serialisation spinlock; any call here risks deadlocking the system.
    // ALL DbgPrint calls have been removed from this function.
    //
    // Ghost writes to g_OverlayDirectVa[] are also banned here: 800×800 ×
    // 2 offsets × 3 slots = 3.84M stores per event at HIGH IRQL stalls the
    // clock interrupt watchdog.  Use GvGhostWriteDpc (DISPATCH_LEVEL) instead.
    //
    if (!Fb || !Fb->BaseVa || !State || !State->DisplayActive)
        return;

    //
    // Draw the 800×800 red diagnostic square into the NonPagedPool OSD shadow
    // buffer.  GvFillRect is a pure CPU store loop with no locking, no paged
    // access, and no kernel API calls — safe at any IRQL.
    //
    GvFillRect(Fb, 0, 0, 800, 800, 0xFFFF0000UL);   // RED: A=FF R=FF G=00 B=00
}

// =============================================================================
// Overlay Write Thread  (PASSIVE_LEVEL)
// =============================================================================
//
// Runs as a dedicated kernel thread.  Every GV_GHOST_INTERVAL_MS milliseconds
// it attaches to the DWM process context via KeStackAttachProcess and writes
// the OSD pixels directly through DWM's own user-mode surface VA.
//
// This approach sidesteps every Win10/11 kernel hardening restriction that
// blocks kernel-VA mapping of RAM-backed DWM surfaces:
//   • MmMapIoSpace returns NULL for PFN-database RAM pages.
//   • MmMapLockedPagesSpecifyCache requires MmProbeAndLockPages to bump PFN
//     reference counts; that function raises SEH exceptions which
//     kdmapper-loaded code cannot catch reliably (missing .pdata coverage).
//
// At PASSIVE_LEVEL with DWM's address space active, ordinary pointer writes to
// DWM user-mode VAs are fully supported.  Page faults are handled normally by
// the kernel fault handler — no SEH needed.
//
#define GV_GHOST_INTERVAL_MS  2

typedef NTSTATUS (NTAPI *PFN_ZwProtectVm)(
    HANDLE   ProcessHandle,
    PVOID   *BaseAddress,
    SIZE_T  *NumberOfBytesToProtect,
    ULONG    NewAccessProtection,
    PULONG   OldAccessProtection);

static LONG   s_WriteThreadStop   = 0;
static HANDLE s_WriteThreadHandle = NULL;
static KTIMER s_OverlayTimer;
static LONG   s_OverlayTimerInited = 0;

static VOID
GvOverlayWriteThread(PVOID Ctx)
{
    UNREFERENCED_PARAMETER(Ctx);

    const ULONG menuX = 1644;
    const ULONG menuY = 16;
    const ULONG menuW = 260;
    const ULONG menuH = 180;

    if (InterlockedCompareExchange(&s_OverlayTimerInited, 1, 0) == 0)
        KeInitializeTimerEx(&s_OverlayTimer, SynchronizationTimer);

    ExSetTimerResolution(10000, TRUE);   // request 1 ms system timer resolution

    while (!InterlockedCompareExchange(&s_WriteThreadStop, 0, 0))
    {
        LARGE_INTEGER due;
        due.QuadPart = -10000LL * GV_GHOST_INTERVAL_MS;
        KeSetCoalescableTimer(&s_OverlayTimer, due, GV_GHOST_INTERVAL_MS, 0, NULL);
        KeWaitForSingleObject(&s_OverlayTimer, Executive, KernelMode, FALSE, NULL);

        if (InterlockedCompareExchange(&s_WriteThreadStop, 0, 0))
        {
            ExSetTimerResolution(10000, FALSE);  // restore default timer resolution
            break;
        }

        PEPROCESS dwmProc = (PEPROCESS)
            InterlockedCompareExchangePointer((volatile PVOID*)&g_CachedDwmProc,
                                             NULL, NULL);
        if (!dwmProc) continue;
        if (PsGetProcessExitStatus(dwmProc) != STATUS_PENDING) continue;

        ULONG slotCount = g_OverlayGpaCount;
        if (!slotCount) continue;
        if (slotCount > 6) slotCount = 6;

        //
        // Timing diagnostic: confirm ExSetTimerResolution gives ~2 ms ticks.
        //
        static LARGE_INTEGER s_LastIterTime = {};
        LARGE_INTEGER nowTime;
        KeQuerySystemTime(&nowTime);
        ULONG64 deltaMs = (s_LastIterTime.QuadPart)
            ? (ULONG64)(nowTime.QuadPart - s_LastIterTime.QuadPart) / 10000
            : 0;
        s_LastIterTime = nowTime;

        KAPC_STATE aps;
        KeStackAttachProcess(dwmProc, &aps);

        static LONG s_IterCount = 0;
        LONG  iter = InterlockedIncrement(&s_IterCount);

        if (iter <= 5)
            DbgPrint("[GreenVisor] IterTiming[%ld]: delta=%llums\n", iter, deltaMs);

        BOOLEAN iterAnyWritten = FALSE;   // set if any slot or RO path wrote pixels

        for (ULONG gi = 0; gi < slotCount; gi++)
        {
            ULONG64 vaBase = g_OverlayVaBase[gi];
            ULONG64 off    = g_OverlayOffset[gi];
            if (!vaBase) continue;

            //
            // Skip slots that cannot plausibly hold a display frame.
            // Threshold = 1920x700x4 (5.1 MB) to include WC surfaces that
            // are slightly smaller than 1080p but are the actual display
            // scanout buffer (WC memory type = hardware display indicator).
            //
            static const ULONG64 GV_TARGET_SIZE_L = 1920ULL * 700ULL * 4ULL;
            if (off == 0 || g_OverlayRegionSize[gi] < GV_TARGET_SIZE_L) continue;

            //
            // Surface pitch equals g_Fb.Stride (7680 for 1920-wide).
            // Verified: off[0]=552960 = 72 × 7680 (exact integer).
            //
            ULONG surfStride = g_Fb.Stride ? g_Fb.Stride : 7680;

            //
            // 'off' is the byte offset where the sig-scan first found a
            // non-black pixel.  For large-header surfaces (off >= surfStride)
            // this coincides with row-0 of the framebuffer.  For surfaces
            // that start at byte 0 (off < surfStride), 'off' is just the
            // column offset within row-0 and row-0 starts at byte 0.
            //
            ULONG64 writeOff = (off < (ULONG64)surfStride) ? 0ULL : off;

            if (iter == 1)
                DbgPrint("[GreenVisor] OverlayThread[%u]: surfStride=%u vaBase=%p off=0x%llX writeOff=0x%llX\n",
                         gi, surfStride, (PVOID)vaBase, off, writeOff);

            ULONG dbgValid = 0, dbgCopied = 0, dbgWritten = 0;

            for (ULONG row = 0; row < menuH; row++)
            {
                ULONG64 rowVa = vaBase + writeOff
                              + (ULONG64)(menuY + row) * surfStride
                              + (ULONG64)menuX * sizeof(ULONG);

                if (!MmIsAddressValid((PVOID)rowVa))
                {
                    ULONG           tmp = 0;
                    SIZE_T          nb  = 0;
                    MM_COPY_ADDRESS src = {};
                    src.VirtualAddress  = (PVOID)rowVa;
                    MmCopyMemory(&tmp, src, sizeof(tmp),
                                 MM_COPY_MEMORY_VIRTUAL, &nb);
                    if (nb > 0) dbgCopied++;

                    if (!MmIsAddressValid((PVOID)rowVa))
                        continue;
                }
                else
                {
                    dbgValid++;
                }

                PULONG dst = (PULONG)rowVa;

                if (g_Fb.BaseVa &&
                    g_Fb.Width  >= menuX + menuW &&
                    g_Fb.Height >= menuY + menuH)
                {
                    PULONG src = (PULONG)((PUCHAR)g_Fb.BaseVa
                                         + (ULONG64)row * g_Fb.Stride
                                         + (ULONG64)menuX * sizeof(ULONG));
                    for (ULONG col = 0; col < menuW; col++)
                        dst[col] = src[col];
                }
                else
                {
                    for (ULONG col = 0; col < menuW; col++)
                        dst[col] = 0xFFFF0000UL;
                }
                dbgWritten++;
                iterAnyWritten = TRUE;
            }

            if (iter % 500 == 1 || (iter <= 5))
            {
                ULONG readback = 0xDEADBEEF;
                if (dbgWritten > 0)
                {
                    ULONG64 firstVa = vaBase + writeOff
                                    + (ULONG64)menuY * surfStride
                                    + (ULONG64)menuX * sizeof(ULONG);
                    if (MmIsAddressValid((PVOID)firstVa))
                        readback = *(volatile ULONG*)firstVa;
                }
                DbgPrint("[GreenVisor] OverlayIter[%ld] gi=%u: "
                         "valid=%u copied=%u written=%u readback=0x%08X\n",
                         iter, gi, dbgValid, dbgCopied, dbgWritten, readback);
            }
        }

        //
        // Write to the PAGE_READONLY display scanout surface.
        // The GPU copy engine DMA-writes a new frame every ~16 ms,
        // so we must rewrite each 2 ms iteration to keep the overlay
        // visible between NVIDIA's copies.
        //
        {
            ULONG64 roVa  = g_RwOverlayVa;
            ULONG64 roOff = g_RwOverlayOff;
            ULONG64 roSz  = g_RwOverlaySz;

            if (roVa != 0 && roOff != 0)
            {
                //
                // State: 0 = not tried, 1 = ZwProtect succeeded (pages now RW),
                //        2 = ZwProtect failed; must use CR0.WP disable each time.
                //
                static volatile LONG s_RoState   = 0;
                static PFN_ZwProtectVm s_ZwProt  = NULL;

                LONG roState = InterlockedCompareExchange(&s_RoState, 0, 0);

                if (roState == 0)
                {
                    if (!s_ZwProt)
                    {
                        UNICODE_STRING fn =
                            RTL_CONSTANT_STRING(L"ZwProtectVirtualMemory");
                        s_ZwProt = (PFN_ZwProtectVm)
                            MmGetSystemRoutineAddress(&fn);
                    }

                    NTSTATUS st = STATUS_NOT_SUPPORTED;
                    if (s_ZwProt)
                    {
                        PVOID  base   = (PVOID)roVa;
                        SIZE_T protSz = (SIZE_T)roSz;
                        ULONG  old    = 0;
                        st = s_ZwProt(ZwCurrentProcess(),
                                      &base, &protSz,
                                      PAGE_READWRITE, &old);
                    }
                    DbgPrint("[GreenVisor] RO-Display ZwProtect "
                             "VA=%p sz=%llu st=0x%08X\n",
                             (PVOID)roVa, roSz, (ULONG)st);
                    roState = NT_SUCCESS(st) ? 1 : 2;
                    InterlockedExchange(&s_RoState, roState);
                }

                ULONG surfStride = g_Fb.Stride ? g_Fb.Stride : 7680;

                //
                // Fault-in every page covering the write range via MmCopyMemory.
                //
                // NVIDIA's DMA copy engine writes directly to physical RAM and
                // never updates the CPU's page-table PTE present bit for DWM's
                // mapping.  MmIsAddressValid therefore returns FALSE for these
                // pages even though the data is in RAM (PTE P=0, frame in PFN).
                //
                // MmCopyMemory triggers the demand-page fault handler from
                // kernel mode at PASSIVE_LEVEL, which sets PTE P=1 for each
                // page.  After this loop every page in the write range is
                // CPU-present, so the CR0.WP stores at DISPATCH_LEVEL succeed
                // without causing a page fault (which would BSOD at DISPATCH).
                //
                ULONG64 writeStart = roVa + roOff
                    + (ULONG64)menuY * surfStride
                    + (ULONG64)menuX * sizeof(ULONG);
                ULONG64 writeEnd = roVa + roOff
                    + (ULONG64)(menuY + menuH - 1) * surfStride
                    + (ULONG64)(menuX + menuW) * sizeof(ULONG);
                BOOLEAN allValid = TRUE;
                for (ULONG64 pg = writeStart & ~(ULONG64)0xFFF;
                     pg < writeEnd;
                     pg += PAGE_SIZE)
                {
                    ULONG           tmp = 0;
                    SIZE_T          nb  = 0;
                    MM_COPY_ADDRESS ma  = {};
                    ma.VirtualAddress   = (PVOID)pg;
                    MmCopyMemory(&tmp, ma, sizeof(tmp),
                                 MM_COPY_MEMORY_VIRTUAL, &nb);
                    if (nb == 0) { allValid = FALSE; break; }
                }

                ULONG dbgRo = 0;

                if (allValid && roState == 1)
                {
                    //
                    // ZwProtect succeeded: pages are now RW.
                    // Plain stores at PASSIVE_LEVEL are sufficient.
                    //
                    for (ULONG row = 0; row < menuH; row++)
                    {
                        ULONG64 rowVa = roVa + roOff
                                      + (ULONG64)(menuY + row) * surfStride
                                      + (ULONG64)menuX * sizeof(ULONG);
                        PULONG dst = (PULONG)rowVa;
                        for (ULONG col = 0; col < menuW; col++)
                            dst[col] = 0xFFFF0000UL;
                        //
                        // Flush dirty L3 cache lines to DRAM so DMA readers
                        // (Intel display engine, NVIDIA copy engine) see our
                        // writes without waiting for natural eviction.
                        //
                        for (ULONG cb = 0;
                             cb < menuW * sizeof(ULONG);
                             cb += 64)
                            _mm_clflush((PUCHAR)dst + cb);
                        dbgRo++;
                    }
                }
                else if (allValid && roState == 2)
                {
                    //
                    // ZwProtect failed (section view opened read-only).
                    // Clear CR0.WP at DISPATCH_LEVEL so supervisor writes
                    // bypass the read-only PTE protection.
                    // DISPATCH_LEVEL prevents preemption during the window.
                    // No page faults expected (pages confirmed in RAM above).
                    //
                    KIRQL oldIrql;
                    KeRaiseIrql(DISPATCH_LEVEL, &oldIrql);
                    ULONG_PTR savedCr0 = __readcr0();
                    __writecr0(savedCr0 & ~0x10000UL);

                    for (ULONG row = 0; row < menuH; row++)
                    {
                        ULONG64 rowVa = roVa + roOff
                                      + (ULONG64)(menuY + row) * surfStride
                                      + (ULONG64)menuX * sizeof(ULONG);
                        PULONG dst = (PULONG)rowVa;
                        for (ULONG col = 0; col < menuW; col++)
                            dst[col] = 0xFFFF0000UL;
                        for (ULONG cb = 0;
                             cb < menuW * sizeof(ULONG);
                             cb += 64)
                            _mm_clflush((PUCHAR)dst + cb);
                        dbgRo++;
                    }

                    __writecr0(savedCr0);
                    KeLowerIrql(oldIrql);
                }

                //
                // Readback: confirm the write persisted in DRAM.
                // 0xFFFF0000 = write landed; any other value means NVIDIA
                // already overwrote it (copy too fast) or wrong surface.
                //
                ULONG rbVal = 0xDEADBEEF;
                if (dbgRo > 0)
                {
                    ULONG64 rbVa = roVa + roOff
                        + (ULONG64)menuY * surfStride
                        + (ULONG64)menuX * sizeof(ULONG);
                    if (MmIsAddressValid((PVOID)rbVa))
                        rbVal = *(volatile ULONG*)rbVa;
                }

                if (dbgRo > 0) iterAnyWritten = TRUE;

                if (iter % 500 == 1 || iter <= 5)
                    DbgPrint("[GreenVisor] RO-OverlayIter[%ld] "
                             "state=%ld valid=%d written=%u rb=0x%08X\n",
                             iter, roState, (int)allValid, dbgRo, rbVal);
            }
        }

        //
        // Second RO-Display slot: write to g_RwOverlayVa2 (the desktop front
        // buffer that best-match placed here).  Identical CR0.WP path.
        //
        {
            ULONG64 roVa  = g_RwOverlayVa2;
            ULONG64 roOff = g_RwOverlayOff2;
            ULONG64 roSz  = g_RwOverlaySz2;

            if (roVa != 0 && roOff != 0)
            {
                static volatile LONG s_RoState2  = 0;
                static PFN_ZwProtectVm s_ZwProt2 = NULL;

                LONG roState2 = InterlockedCompareExchange(&s_RoState2, 0, 0);

                if (roState2 == 0)
                {
                    if (!s_ZwProt2)
                    {
                        UNICODE_STRING fn =
                            RTL_CONSTANT_STRING(L"ZwProtectVirtualMemory");
                        s_ZwProt2 = (PFN_ZwProtectVm)
                            MmGetSystemRoutineAddress(&fn);
                    }
                    NTSTATUS st2 = STATUS_NOT_SUPPORTED;
                    if (s_ZwProt2)
                    {
                        PVOID  base2   = (PVOID)roVa;
                        SIZE_T protSz2 = (SIZE_T)roSz;
                        ULONG  old2    = 0;
                        st2 = s_ZwProt2(ZwCurrentProcess(),
                                        &base2, &protSz2,
                                        PAGE_READWRITE, &old2);
                    }
                    DbgPrint("[GreenVisor] RO2-Display ZwProtect "
                             "VA=%p sz=%llu st=0x%08X\n",
                             (PVOID)roVa, roSz, (ULONG)st2);
                    roState2 = NT_SUCCESS(st2) ? 1 : 2;
                    InterlockedExchange(&s_RoState2, roState2);
                }

                ULONG surfStride2 = g_Fb.Stride ? g_Fb.Stride : 7680;
                ULONG64 writeStart2 = roVa + roOff
                    + (ULONG64)menuY * surfStride2
                    + (ULONG64)menuX * sizeof(ULONG);
                ULONG64 writeEnd2 = roVa + roOff
                    + (ULONG64)(menuY + menuH - 1) * surfStride2
                    + (ULONG64)(menuX + menuW) * sizeof(ULONG);
                BOOLEAN allValid2 = TRUE;
                for (ULONG64 pg = writeStart2 & ~(ULONG64)0xFFF;
                     pg < writeEnd2;
                     pg += PAGE_SIZE)
                {
                    ULONG tmp2 = 0; SIZE_T nb2 = 0;
                    MM_COPY_ADDRESS ma2 = {};
                    ma2.VirtualAddress = (PVOID)pg;
                    MmCopyMemory(&tmp2, ma2, sizeof(tmp2),
                                 MM_COPY_MEMORY_VIRTUAL, &nb2);
                    if (nb2 == 0) { allValid2 = FALSE; break; }
                }

                ULONG dbgRo2 = 0;

                if (allValid2 && roState2 == 1)
                {
                    for (ULONG row = 0; row < menuH; row++)
                    {
                        ULONG64 rowVa2 = roVa + roOff
                                       + (ULONG64)(menuY + row) * surfStride2;
                        PULONG  dst2   = (PULONG)(rowVa2 + menuX * sizeof(ULONG));
                        if (g_Fb.BaseVa && g_Fb.Width >= menuX+menuW &&
                            g_Fb.Height >= menuY+menuH)
                        {
                            PULONG src2 = (PULONG)((PUCHAR)g_Fb.BaseVa
                                + (ULONG64)row * g_Fb.Stride
                                + (ULONG64)menuX * sizeof(ULONG));
                            for (ULONG col = 0; col < menuW; col++)
                                dst2[col] = src2[col];
                        }
                        else
                        {
                            for (ULONG col = 0; col < menuW; col++)
                                dst2[col] = 0xFFFF0000UL;
                        }
                        dbgRo2++;
                    }
                }
                else if (allValid2 && roState2 == 2)
                {
                    _disable();
                    ULONG64 cr0 = __readcr0();
                    __writecr0(cr0 & ~(ULONG64)0x10000);
                    _ReadWriteBarrier();

                    for (ULONG row = 0; row < menuH; row++)
                    {
                        ULONG64 rowVa2 = roVa + roOff
                                       + (ULONG64)(menuY + row) * surfStride2;
                        PULONG  dst2   = (PULONG)(rowVa2 + menuX * sizeof(ULONG));
                        if (g_Fb.BaseVa && g_Fb.Width >= menuX+menuW &&
                            g_Fb.Height >= menuY+menuH)
                        {
                            PULONG src2 = (PULONG)((PUCHAR)g_Fb.BaseVa
                                + (ULONG64)row * g_Fb.Stride
                                + (ULONG64)menuX * sizeof(ULONG));
                            for (ULONG col = 0; col < menuW; col++)
                                dst2[col] = src2[col];
                        }
                        else
                        {
                            for (ULONG col = 0; col < menuW; col++)
                                dst2[col] = 0xFFFF0000UL;
                        }
                        dbgRo2++;
                        for (ULONG col = 0; col < menuW; col++)
                            _mm_clflush(dst2 + col);
                    }

                    _ReadWriteBarrier();
                    __writecr0(cr0);
                    _enable();
                }

                if (dbgRo2 > 0) iterAnyWritten = TRUE;

                if (iter % 500 == 1 || iter <= 5)
                    DbgPrint("[GreenVisor] RO2-OverlayIter[%ld] "
                             "state=%ld valid=%d written=%u\n",
                             iter, roState2, (int)allValid2, dbgRo2);
            }
        }

        //
        // One-time NVIDIA VRAM surface scan.
        // We are inside DWM process context, so g_RwOverlayVa (DWM user VA)
        // is accessible via MmCopyMemory.  Compare its pixel content row 0 and
        // row 50 against VRAM (kernel VA) walking at 64KB increments to locate
        // the exact VRAM surface the display controller reads from.
        //
        {
            static volatile LONG s_VramScanDone = 0;
            PVOID nvVramVa = g_NvidiaVramVa;

            if (nvVramVa && g_RwOverlayVa && g_RwOverlayOff &&
                !InterlockedCompareExchange(&s_VramScanDone, 1, 0))
            {
                ULONG   scanStride = g_Fb.Stride ? g_Fb.Stride : 7680;
                ULONG64 roOff      = g_RwOverlayOff;
                ULONG64 vramSize   = g_NvidiaVramSize;
                PUCHAR  vramBase   = (PUCHAR)nvVramVa;

                UCHAR  sig0[16]  = {};
                UCHAR  sig50[16] = {};
                SIZE_T nb0 = 0, nb50 = 0;
                MM_COPY_ADDRESS ma0 = {}, ma50 = {};
                ma0.VirtualAddress  = (PVOID)(g_RwOverlayVa + roOff);
                ma50.VirtualAddress = (PVOID)(g_RwOverlayVa + roOff
                                              + 50ULL * scanStride);
                MmCopyMemory(sig0,  ma0,  sizeof(sig0),
                             MM_COPY_MEMORY_VIRTUAL, &nb0);
                MmCopyMemory(sig50, ma50, sizeof(sig50),
                             MM_COPY_MEMORY_VIRTUAL, &nb50);

                DbgPrint("[GreenVisor] VRAM scan start: "
                         "sig0[0..3]=0x%08X sig50[0..3]=0x%08X nb0=%zu\n",
                         *(ULONG*)sig0, *(ULONG*)sig50, nb0);

                BOOLEAN scanFound = FALSE;
                ULONG64 scanLimit = vramSize; // scan full mapped range (512 MB after BAR3 fix)

                if (nb0 >= sizeof(sig0) &&
                    (*(ULONG*)sig0 != 0 || *(ULONG*)sig50 != 0))
                {
                    for (ULONG64 off = 0;
                         !scanFound &&
                         off + roOff + 50ULL*scanStride + sizeof(sig50) <= scanLimit;
                         off += 0x10000)
                    {
                        // sig50 cross-check only if it is distinctive (non-zero).
                        // When sig50==0 the desktop row 50 is black; VRAM also has
                        // real zero-pixel runs that would cause false negatives, so
                        // we rely on sig0 alone in that case.
                        BOOLEAN needSig50 = (*(ULONG*)sig50 != 0);

                        // Case A: VRAM surface starts at 'off' (no header)
                        if (RtlEqualMemory(vramBase + off, sig0, sizeof(sig0)))
                        {
                            BOOLEAN sig50ok = !needSig50 ||
                                (nb50 >= sizeof(sig50) &&
                                 RtlEqualMemory(vramBase + off + 50ULL*scanStride,
                                                sig50, sizeof(sig50)));
                            if (sig50ok)
                            {
                                InterlockedExchange64(
                                    (volatile LONGLONG*)&g_NvidiaScanoutOff,
                                    (LONGLONG)off);
                                DbgPrint("[GreenVisor] VRAM scan FOUND "
                                         "(no-hdr) off=0x%llX\n", off);
                                scanFound = TRUE;
                            }
                        }

                        // Case B: VRAM surface also has roOff-byte header
                        if (!scanFound &&
                            off + roOff + 50ULL*scanStride + sizeof(sig50) <= scanLimit)
                        {
                            if (RtlEqualMemory(vramBase + off + roOff,
                                               sig0, sizeof(sig0)))
                            {
                                BOOLEAN sig50ok = !needSig50 ||
                                    (nb50 >= sizeof(sig50) &&
                                     RtlEqualMemory(vramBase + off + roOff
                                                    + 50ULL*scanStride,
                                                    sig50, sizeof(sig50)));
                                if (sig50ok)
                                {
                                    ULONG64 finalOff = off + roOff;
                                    InterlockedExchange64(
                                        (volatile LONGLONG*)&g_NvidiaScanoutOff,
                                        (LONGLONG)finalOff);
                                    DbgPrint("[GreenVisor] VRAM scan FOUND "
                                             "(with-hdr) off=0x%llX\n", finalOff);
                                    scanFound = TRUE;
                                }
                            }
                        }
                    }
                }

                if (!scanFound)
                    DbgPrint("[GreenVisor] VRAM scan: surface NOT found "
                             "— VRAM write path disabled (avoids TDR)\n");
            }
        }

        KeUnstackDetachProcess(&aps);

        //
        // Auto-rescan: if nothing was written for 50 consecutive iterations
        // (~100 ms at 2 ms/iter), all stored VAs have gone invalid (e.g.
        // Chrome closed and its surfaces were unmapped).  Signal the rescan
        // thread to re-run GvFindOverlayBuffer so desktop surfaces are found.
        //
        {
            static volatile LONG s_AllFailStreak = 0;
            if (!iterAnyWritten)
            {
                if (InterlockedIncrement(&s_AllFailStreak) == 50)
                {
                    DbgPrint("[GreenVisor] WriteThread: all VAs invalid for 100 ms "
                             "— triggering auto-rescan\n");
                    InterlockedExchange(&g_RescanRequested, 1);
                }
            }
            else
            {
                InterlockedExchange(&s_AllFailStreak, 0);
            }
        }

        //
        // Intel GMADR aperture write.
        //
        // g_IntelGttMmioVa points into the mapped GTTMMADR BAR.
        // PLANE_SURF at offset 0x70180 holds the current GGTT byte offset
        // of Intel's pipe-A primary scanout surface.  We re-read it every
        // iteration to follow triple-buffer flips automatically.
        //
        // g_IntelApertureVa is the MmMapIoSpace mapping of Intel GMADR.
        // Writing to apertureVA + ggtt_offset goes through Intel's address
        // controller to the exact physical page the display DMA-reads.
        // This is the ONLY CPU write path that is guaranteed to appear on
        // screen regardless of DWM's internal composition state.
        //
        {
            PVOID   apertVa = g_IntelApertureVa;
            PVOID   mmioVa  = g_IntelGttMmioVa;
            ULONG64 apertSz = g_IntelApertureSize;

            if (apertVa && mmioVa)
            {
                ULONG   surfStride = g_Fb.Stride ? g_Fb.Stride : 7680;

                // Re-read PLANE_SURF every iteration to track flips.
                ULONG   planeSurf = *(volatile ULONG*)((PUCHAR)mmioVa + 0x70180);
                ULONG64 ggttOff   = (ULONG64)(planeSurf & ~0xFFFU);

                // Last byte we will write — must fit inside mapped aperture.
                ULONG64 lastByte = ggttOff
                    + (ULONG64)(menuY + menuH) * surfStride
                    + (ULONG64)(menuX + menuW) * sizeof(ULONG);

                ULONG dbgAp = 0;
                if (ggttOff > 0 && lastByte <= apertSz)
                {
                    for (ULONG row = 0; row < menuH; row++)
                    {
                        PULONG dst = (PULONG)((PUCHAR)apertVa
                            + ggttOff
                            + (ULONG64)(menuY + row) * surfStride
                            + (ULONG64)menuX * sizeof(ULONG));
                        for (ULONG col = 0; col < menuW; col++)
                            dst[col] = 0xFFFF0000UL;
                        dbgAp++;
                    }
                }

                if (iter % 500 == 1 || iter <= 5)
                    DbgPrint("[GreenVisor] IntelApertIter[%ld] "
                             "planeSurf=0x%08X ggttOff=0x%llX written=%u\n",
                             iter, planeSurf, ggttOff, dbgAp);
            }
        }

        //
        // NVIDIA VRAM direct write.
        // g_NvidiaVramVa  = MmMapIoSpace WC mapping of NVIDIA BAR1 (256 MB).
        // g_NvidiaScanoutOff = byte offset inside BAR1 of display pixel row 0.
        // Writing WC→VRAM; _mm_sfence() flushes the WC buffer so the display
        // controller sees the updated pixels before the next scanline read.
        //
        {
            PVOID   nvVramVa   = g_NvidiaVramVa;
            ULONG64 scanoutOff = g_NvidiaScanoutOff;

            if (nvVramVa && scanoutOff)
            {
                ULONG  surfStride = g_Fb.Stride ? g_Fb.Stride : 7680;
                PUCHAR pixBase    = (PUCHAR)nvVramVa + scanoutOff;
                ULONG  dbgNv      = 0;

                for (ULONG row = 0; row < menuH; row++)
                {
                    PULONG dst = (PULONG)(pixBase
                        + (ULONG64)(menuY + row) * surfStride
                        + (ULONG64)menuX * sizeof(ULONG));

                    if (g_Fb.BaseVa && g_Fb.Width  >= menuX + menuW
                                    && g_Fb.Height >= menuY + menuH)
                    {
                        PULONG src = (PULONG)((PUCHAR)g_Fb.BaseVa
                            + (ULONG64)row * g_Fb.Stride
                            + (ULONG64)menuX * sizeof(ULONG));
                        for (ULONG col = 0; col < menuW; col++)
                            dst[col] = src[col];
                    }
                    else
                    {
                        for (ULONG col = 0; col < menuW; col++)
                            dst[col] = 0xFFFF0000UL;
                    }
                    dbgNv++;
                }
                _mm_sfence();
                iterAnyWritten = TRUE;

                if (iter % 500 == 1 || iter <= 5)
                    DbgPrint("[GreenVisor] NV-VRAM-Iter[%ld] "
                             "written=%u scanoutOff=0x%llX\n",
                             iter, dbgNv, scanoutOff);
            }
        }
    }

    PsTerminateSystemThread(STATUS_SUCCESS);
}

VOID
GvStartGhostWriteTimer(VOID)
{
    if (s_WriteThreadHandle) return;

    InterlockedExchange(&s_WriteThreadStop, 0);

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);

    NTSTATUS st = PsCreateSystemThread(
        &s_WriteThreadHandle, THREAD_ALL_ACCESS,
        &oa, NULL, NULL, GvOverlayWriteThread, NULL);

    if (!NT_SUCCESS(st))
    {
        DbgPrint("[GreenVisor] Overlay write thread: PsCreateSystemThread "
                 "failed 0x%08lX\n", st);
        s_WriteThreadHandle = NULL;
    }
    else
    {
        DbgPrint("[GreenVisor] Overlay write thread started (%d ms interval)\n",
                 GV_GHOST_INTERVAL_MS);
    }
}

VOID
GvStopGhostWriteTimer(VOID)
{
    if (!s_WriteThreadHandle) return;

    InterlockedExchange(&s_WriteThreadStop, 1);

    PVOID threadObj = NULL;
    if (NT_SUCCESS(ObReferenceObjectByHandle(s_WriteThreadHandle,
                                             THREAD_ALL_ACCESS,
                                             *PsThreadType,
                                             KernelMode,
                                             &threadObj, NULL)))
    {
        KeWaitForSingleObject(threadObj, Executive, KernelMode, FALSE, NULL);
        ObDereferenceObject(threadObj);
    }

    ZwClose(s_WriteThreadHandle);
    s_WriteThreadHandle = NULL;
    DbgPrint("[GreenVisor] Overlay write thread stopped.\n");
}

VOID
GvRenderTelemetryOSD(
    _In_ PGV_FRAMEBUFFER   Fb,
    _In_ PTELEMETRY_STATE  State)
{
    if (!Fb || !Fb->BaseVa || !State || !State->DisplayActive)
        return;

    //
    // Capture TSC at the start of the render pass.  After each row we check
    // whether the elapsed cycle count has exceeded GV_RENDER_TIMEOUT_CYCLES
    // (~100 µs at 3 GHz).  If so we abort immediately to prevent a VM-exit
    // stall that would trigger the Watchdog or cause a black-screen hang.
    //
    ULONG64 renderStart = __rdtsc();

    //
    // Title line: text only, no background fill, no border rectangle.
    // Every GvFillRect and GvDrawRect call has been removed from this
    // function.  Only lit glyph pixels reach VRAM.
    //
    GvDrawString(Fb, OSD_X + OSD_PAD_X, OSD_Y + 3,
                 "GreenVisor OSD", OSD_COLOR_TITLE_FG, GV_COLOR_TRANSPARENT);

    //
    // Data rows — value strings from ValCache; no string formatting in VMX root.
    //
    LONG rowBase = OSD_Y + 14;

    OsdRenderRow(Fb, rowBase + 0 * OSD_ROW_H, 0, State->CurrentSelection,
                 "DisplayActive :", State->ValCache[0]);
    if ((__rdtsc() - renderStart) > GV_RENDER_TIMEOUT_CYCLES) return;

    OsdRenderRow(Fb, rowBase + 1 * OSD_ROW_H, 1, State->CurrentSelection,
                 "CurrentSelect :", State->ValCache[1]);
    if ((__rdtsc() - renderStart) > GV_RENDER_TIMEOUT_CYCLES) return;

    OsdRenderRow(Fb, rowBase + 2 * OSD_ROW_H, 2, State->CurrentSelection,
                 "SpatialFilter :", State->ValCache[2]);
    if ((__rdtsc() - renderStart) > GV_RENDER_TIMEOUT_CYCLES) return;

    OsdRenderRow(Fb, rowBase + 3 * OSD_ROW_H, 3, State->CurrentSelection,
                 "ProjectionType:", State->ValCache[3]);
    if ((__rdtsc() - renderStart) > GV_RENDER_TIMEOUT_CYCLES) return;

    OsdRenderRow(Fb, rowBase + 4 * OSD_ROW_H, 4, State->CurrentSelection,
                 "InterpFactor  :", State->ValCache[4]);
    if ((__rdtsc() - renderStart) > GV_RENDER_TIMEOUT_CYCLES) return;

    OsdRenderRow(Fb, rowBase + 5 * OSD_ROW_H, 5, State->CurrentSelection,
                 "VectorAlign   :", State->ValCache[5]);
}

// =============================================================================
// GvUpdateTelemetryState
// =============================================================================

VOID
GvUpdateTelemetryState(
    _In_    int               Scancode,
    _Inout_ PTELEMETRY_STATE  State)
{
    if (!State)
        return;

    switch (Scancode)
    {
    case 0x48:  // Up arrow — decrement selection
        if (State->CurrentSelection > 0)
            State->CurrentSelection--;
        break;

    case 0x50:  // Down arrow — increment selection
        if (State->CurrentSelection < 5)
            State->CurrentSelection++;
        break;

    case 0x20:  // D — toggle DisplayActive
        State->DisplayActive = !State->DisplayActive;
        break;

    case 0x1F:  // S — toggle SpatialFilter
        State->SpatialFilter = !State->SpatialFilter;
        break;

    case 0x2F:  // V — toggle VectorAlignment
        State->VectorAlignment = !State->VectorAlignment;
        break;

    case 0x19:  // P — cycle ProjectionType (0..3)
        State->ProjectionType = (State->ProjectionType + 1) & 3;
        break;

    case 0x17:  // I — increment InterpolationFactor by 0.10, clamp at 1.00
        State->InterpolationFactor += 10;
        if (State->InterpolationFactor > 100)
            State->InterpolationFactor = 100;
        break;

    default:
        break;
    }

    //
    // Refresh pre-formatted value strings so GvRenderTelemetryOSD never
    // needs RtlStringCbPrintfA on the VMX-root render path.  Also marks the
    // state dirty so the orchestrator schedules exactly one repaint.
    //
    GvRefreshTelemetryCache(State);
}
