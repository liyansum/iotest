#import <Foundation/Foundation.h>

#include <errno.h>
#include <mach/mach.h>
#include <mach/mach_port.h>
#include <mach/port.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#import "ipc_racer.h"

// Some SDK headers do not expose this MIG routine; declare it explicitly.
extern kern_return_t mach_port_request_notification(
    ipc_space_t task, mach_port_name_t name, mach_msg_id_t msgid,
    mach_port_mscount_t sync, mach_port_t notify,
    mach_msg_type_name_t notify_type, mach_port_t *previous);

#define MAX_FILLERS 2048
#define SENDER_THREADS 4

static FILE *gLog = NULL;
static FILE *gLast = NULL;
static _Atomic int gStop = 0;
static _Atomic unsigned long gSends = 0;
static _Atomic unsigned long gCancels = 0;
static _Atomic unsigned long gGrows = 0;

static mach_port_t gTargetRecv = MACH_PORT_NULL;
static mach_port_t gTargetSend = MACH_PORT_NULL;
static mach_port_t gNotifyRecv = MACH_PORT_NULL;
static mach_port_t gFillers[MAX_FILLERS];
static _Atomic int gFillerCount = 0;

static NSString *IpcDocsDir(void) {
    NSArray *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    return docs.firstObject ?: NSTemporaryDirectory();
}

static void ILog(NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    time_t now = time(NULL);
    struct tm tmv;
    localtime_r(&now, &tmv);
    char ts[32];
    strftime(ts, sizeof(ts), "%H:%M:%S", &tmv);
    if (gLog) {
        fprintf(gLog, "[%s] %s\n", ts, s.UTF8String);
        fflush(gLog);
    }
    NSLog(@"[ipc] %@", s);
}

static void IBreadcrumb(NSString *s) {
    if (!gLast) return;
    fprintf(gLast, "%s\n", s.UTF8String);
    fflush(gLast);
    fsync(fileno(gLast));
}

static int make_recv_port(mach_port_t *out) {
    mach_port_t p = MACH_PORT_NULL;
    kern_return_t kr = mach_port_allocate((ipc_space_t)mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &p);
    if (kr != KERN_SUCCESS) return (int)kr;
    kr = mach_port_insert_right((ipc_space_t)mach_task_self(), p, p, MACH_MSG_TYPE_MAKE_SEND);
    if (kr != KERN_SUCCESS) {
        mach_port_destroy((ipc_space_t)mach_task_self(), p);
        return (int)kr;
    }
    *out = p;
    return 0;
}

static uint32_t read_mscount(mach_port_t name) {
    mach_port_status_t st;
    mach_msg_type_number_t cnt = MACH_PORT_RECEIVE_STATUS_COUNT;
    memset(&st, 0, sizeof(st));
    kern_return_t kr = mach_port_get_attributes((ipc_space_t)mach_task_self(), name,
                                                MACH_PORT_RECEIVE_STATUS,
                                                (mach_port_info_t)&st, &cnt);
    if (kr != KERN_SUCCESS) return 0;
    return st.mps_mscount;
}

static kern_return_t request_notify(mach_port_t send, mach_port_t notify, uint32_t sync) {
    mach_port_t prev = MACH_PORT_NULL;
    kern_return_t kr = mach_port_request_notification((ipc_space_t)mach_task_self(), send, 0x1234, sync,
                                                      notify, MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev);
    if (prev != MACH_PORT_NULL) {
        mach_port_deallocate((ipc_space_t)mach_task_self(), prev);
    }
    return kr;
}

static kern_return_t cancel_notify(mach_port_t send) {
    mach_port_t prev = MACH_PORT_NULL;
    kern_return_t kr = mach_port_request_notification((ipc_space_t)mach_task_self(), send, 0, 0,
                                                      MACH_PORT_NULL, MACH_MSG_TYPE_MOVE_SEND_ONCE, &prev);
    if (prev != MACH_PORT_NULL) {
        mach_port_deallocate((ipc_space_t)mach_task_self(), prev);
    }
    return kr;
}

// Send a complex message carrying a MAKE_SEND descriptor for dst.  The
// descriptor makes a send right in the receiver, bumping dst's mscount; the
// send-possible notification mark path runs when mscount reaches sync.
static kern_return_t send_make_send(mach_port_t dst) {
    struct {
        mach_msg_header_t hdr;
        mach_msg_body_t body;
        mach_msg_port_descriptor_t desc;
    } msg;
    memset(&msg, 0, sizeof(msg));
    msg.hdr.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0) | MACH_MSGH_BITS_COMPLEX;
    msg.hdr.msgh_size = sizeof(msg);
    msg.hdr.msgh_remote_port = dst;
    msg.hdr.msgh_local_port = MACH_PORT_NULL;
    msg.hdr.msgh_id = 0x1234;
    msg.body.msgh_descriptor_count = 1;
    msg.desc.name = dst;
    msg.desc.type = (uint8_t)MACH_MSG_TYPE_MAKE_SEND;
    msg.desc.disposition = (uint8_t)MACH_MSG_TYPE_MAKE_SEND;
    msg.desc.deallocate = FALSE;
    return mach_msg(&msg.hdr, MACH_SEND_MSG | MACH_SEND_TIMEOUT, sizeof(msg), 0,
                    MACH_PORT_NULL, 1, MACH_PORT_NULL);
}

static void *sender_thread(void *arg) {
    (void)arg;
    while (!atomic_load(&gStop)) {
        send_make_send(gTargetSend);
        atomic_fetch_add(&gSends, 1);
    }
    return NULL;
}

static void *recv_thread(void *arg) {
    (void)arg;
    struct {
        mach_msg_header_t hdr;
        mach_msg_body_t body;
        mach_msg_port_descriptor_t desc;
        char pad[128];
    } msg;
    while (!atomic_load(&gStop)) {
        memset(&msg, 0, sizeof(msg));
        kern_return_t kr = mach_msg(&msg.hdr, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(msg),
                                    gTargetRecv, 1, MACH_PORT_NULL);
        if (kr == MACH_MSG_SUCCESS && (msg.hdr.msgh_bits & MACH_MSGH_BITS_COMPLEX)) {
            if (msg.body.msgh_descriptor_count >= 1 && msg.desc.name != MACH_PORT_NULL) {
                mach_port_deallocate((ipc_space_t)mach_task_self(), msg.desc.name);
            }
        }
    }
    return NULL;
}

static void *notify_thread(void *arg) {
    (void)arg;
    struct {
        mach_msg_header_t hdr;
        char body[128];
    } msg;
    while (!atomic_load(&gStop)) {
        memset(&msg, 0, sizeof(msg));
        mach_msg(&msg.hdr, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(msg),
                 gNotifyRecv, 1, MACH_PORT_NULL);
    }
    return NULL;
}

static _Atomic int gCancelErrLogged = 0;

static void *cancel_thread(void *arg) {
    (void)arg;
    while (!atomic_load(&gStop)) {
        kern_return_t c = cancel_notify(gTargetSend);
        kern_return_t r = request_notify(gTargetSend, gNotifyRecv, read_mscount(gTargetSend) + 1);
        if ((c != KERN_SUCCESS || r != KERN_SUCCESS) && !atomic_exchange(&gCancelErrLogged, 1)) {
            ILog(@"cancel/request error: cancel=%#x request=%#x", c, r);
        }
        atomic_fetch_add(&gCancels, 1);
    }
    return NULL;
}

static void *grow_thread(void *arg) {
    (void)arg;
    while (!atomic_load(&gStop)) {
        int n = atomic_load(&gFillerCount);
        if (n >= MAX_FILLERS) break;
        int batch = 32;
        for (int i = 0; i < batch && n + i < MAX_FILLERS && !atomic_load(&gStop); i++) {
            mach_port_t p = MACH_PORT_NULL;
            if (make_recv_port(&p) != 0) break;
            kern_return_t kr = request_notify(p, gNotifyRecv, read_mscount(p) + 1);
            if (kr != KERN_SUCCESS) {
                mach_port_destroy((ipc_space_t)mach_task_self(), p);
                break;
            }
            gFillers[n + i] = p;
        }
        int added = 0;
        for (int i = 0; i < batch; i++) {
            if (n + i < MAX_FILLERS && gFillers[n + i] != MACH_PORT_NULL) added++;
        }
        atomic_store(&gFillerCount, n + added);
        atomic_fetch_add(&gGrows, (unsigned long)added);
        if (added) {
            IBreadcrumb([NSString stringWithFormat:@"grow: fillers=%d", n + added]);
        } else {
            usleep(1000);
        }
    }
    return NULL;
}

static int calibrate(void) {
    mach_port_t p = MACH_PORT_NULL, n = MACH_PORT_NULL;
    if (make_recv_port(&p) != 0 || make_recv_port(&n) != 0) {
        ILog(@"calib: port allocation failed");
        if (p) mach_port_destroy((ipc_space_t)mach_task_self(), p);
        if (n) mach_port_destroy((ipc_space_t)mach_task_self(), n);
        return -1;
    }
    uint32_t msc = read_mscount(p);
    kern_return_t kr = request_notify(p, n, msc + 1);
    ILog(@"calib: mscount=%u request_notify(sync=%u) = %#x", msc, msc + 1, kr);
    if (kr != KERN_SUCCESS) {
        mach_port_destroy((ipc_space_t)mach_task_self(), p);
        mach_port_destroy((ipc_space_t)mach_task_self(), n);
        return -1;
    }

    send_make_send(p);

    struct {
        mach_msg_header_t hdr;
        char body[128];
    } msg;
    memset(&msg, 0, sizeof(msg));
    kr = mach_msg(&msg.hdr, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(msg), n, 200, MACH_PORT_NULL);
    ILog(@"calib: notify recv = %#x id=%u", kr, msg.hdr.msgh_id);

    cancel_notify(p);
    mach_port_destroy((ipc_space_t)mach_task_self(), p);
    mach_port_destroy((ipc_space_t)mach_task_self(), n);
    return (kr == MACH_MSG_SUCCESS) ? 0 : -2;
}

int run_ipc_racer(int seconds) {
    if (seconds <= 0) seconds = 20;
    if (seconds > 120) seconds = 120;

    NSString *dir = IpcDocsDir();
    NSString *logPath = [dir stringByAppendingPathComponent:@"ipc.log"];
    NSString *lastPath = [dir stringByAppendingPathComponent:@"ipc_last.txt"];
    gLog = fopen(logPath.UTF8String, "a");
    gLast = fopen(lastPath.UTF8String, "w");

    ILog(@"start: seconds=%d", seconds);
    IBreadcrumb(@"start");

    int cal = calibrate();
    ILog(@"calibration: %d", cal);
    if (cal != 0) {
        ILog(@"calibration failed; send-possible mark path not confirmed, aborting");
        if (gLog) fclose(gLog);
        if (gLast) fclose(gLast);
        return cal;
    }

    int rc = 0;
    for (int phase = 0; phase < 2 && !atomic_load(&gStop); phase++) {
        IBreadcrumb([NSString stringWithFormat:@"phase %d start", phase]);
        ILog(@"phase %d start", phase);

        if (make_recv_port(&gTargetRecv) != 0 || make_recv_port(&gNotifyRecv) != 0) {
            ILog(@"phase %d: port allocation failed", phase);
            rc = -1;
            break;
        }
        gTargetSend = gTargetRecv;
        request_notify(gTargetSend, gNotifyRecv, read_mscount(gTargetSend) + 1);

        atomic_store(&gStop, 0);
        pthread_t senders[SENDER_THREADS], rx, nx, cx, gx;
        int senderOk[SENDER_THREADS] = {0};
        int rxOk = 0, nxOk = 0, cxOk = 0, gxOk = 0;
        for (int i = 0; i < SENDER_THREADS; i++) {
            senderOk[i] = (pthread_create(&senders[i], NULL, sender_thread, NULL) == 0);
        }
        rxOk = (pthread_create(&rx, NULL, recv_thread, NULL) == 0);
        nxOk = (pthread_create(&nx, NULL, notify_thread, NULL) == 0);
        if (phase == 0) {
            gxOk = (pthread_create(&gx, NULL, grow_thread, NULL) == 0);
        }
        cxOk = (pthread_create(&cx, NULL, cancel_thread, NULL) == 0);

        for (int t = 0; t < seconds; t++) {
            sleep(1);
            ILog(@"phase %d t=%d sends=%lu cancels=%lu fillers=%d grows=%lu",
                 phase, t + 1,
                 atomic_load(&gSends), atomic_load(&gCancels),
                 atomic_load(&gFillerCount), atomic_load(&gGrows));
        }

        atomic_store(&gStop, 1);
        for (int i = 0; i < SENDER_THREADS; i++) {
            if (senderOk[i]) pthread_join(senders[i], NULL);
        }
        if (rxOk) pthread_join(rx, NULL);
        if (nxOk) pthread_join(nx, NULL);
        if (cxOk) pthread_join(cx, NULL);
        if (phase == 0 && gxOk) pthread_join(gx, NULL);

        cancel_notify(gTargetSend);
        mach_port_destroy((ipc_space_t)mach_task_self(), gTargetRecv);
        mach_port_destroy((ipc_space_t)mach_task_self(), gNotifyRecv);
        gTargetRecv = gTargetSend = gNotifyRecv = MACH_PORT_NULL;

        IBreadcrumb([NSString stringWithFormat:@"phase %d done", phase]);
        ILog(@"phase %d done", phase);
    }

    for (int i = 0; i < atomic_load(&gFillerCount); i++) {
        if (gFillers[i] != MACH_PORT_NULL) {
            cancel_notify(gFillers[i]);
            mach_port_destroy((ipc_space_t)mach_task_self(), gFillers[i]);
            gFillers[i] = MACH_PORT_NULL;
        }
    }

    ILog(@"done: sends=%lu cancels=%lu fillers=%d grows=%lu rc=%d",
         atomic_load(&gSends), atomic_load(&gCancels),
         atomic_load(&gFillerCount), atomic_load(&gGrows), rc);
    IBreadcrumb(@"done");
    if (gLog) fclose(gLog);
    if (gLast) fclose(gLast);
    return rc;
}
