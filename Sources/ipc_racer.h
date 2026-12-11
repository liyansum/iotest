#ifndef IPC_RACER_H
#define IPC_RACER_H

#ifdef __cplusplus
extern "C" {
#endif

// K-IPC1: races the per-space ipc_port request table (send-possible
// notification mark path vs table grow / request cancel).  On iOS 27.0.1 the
// mark path uses the saved request index without a bounds check; 27.2 adds
// idx-vs-size and NULL gates.  May panic the kernel.
int run_ipc_racer(int seconds);

#ifdef __cplusplus
}
#endif

#endif
