#ifndef LZBITMAP_PROBE_H
#define LZBITMAP_PROBE_H

#ifdef __cplusplus
extern "C" {
#endif

// CVE-2026-113910: decmpfs LZBITMAP copy-period 0 leaks uninitialized kernel
// page-pool memory.  Creates a crafted com.apple.decmpfs file (type 13),
// sets UF_COMPRESSED, page-ins it, and appends the decoded pages to
// Documents/lzbitmap_leak.bin.  Returns 0 on success, negative errno on the
// first fatal error.
int run_lzbitmap_probe(int loops);

#ifdef __cplusplus
}
#endif

#endif
