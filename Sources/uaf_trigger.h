#ifndef UAF_TRIGGER_H
#define UAF_TRIGGER_H

#ifdef __cplusplus
extern "C" {
#endif

// mode 0: calibrate only (sync vs async shapes; no race, no panic expected)
// mode 1: lockdeg loop (public CVE-2026-112477 trigger; may panic)
// mode 2: single lockdeg iteration (debug)
int run_uaf_probe(int mode);

#ifdef __cplusplus
}
#endif

#endif
