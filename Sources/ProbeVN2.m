// ProbeVN2.m
//
// Secondary (risky) probe: the vnode_link_lock() route that the earlier
// vnlink_race / probe8 probes did NOT exercise on the suspended directory.
//
// 27.3 vfs_subr.c changes:
//   vnode_suspend()  : now waits for VE_LINKCHANGE to clear and returns EBUSY
//                      when v_lflag & (VL_SUSPENDED|VL_DRAIN|VL_TERMINATE) or
//                      v_owner != NULL.
//   vnode_link_lock(): now sleeps while VL_SUSPENDED ("vnode_link_lock_suspended")
//                      and sets v_owner = current_thread.
//   vnode_link_unlock(): clears v_owner when owned by current_thread.
//
// 27.0.1/27.2: vnode_link_lock() ignores VL_SUSPENDED and vnode_suspend()
// silently returns 0 when v_owner != NULL.
//
// linkat(2) calls vnode_link_lock(vp) on the existing target vnode BEFORE
// vnode_authorize(KAUTH_VNODE_LINKTARGET).  For a directory the syscall still
// ends in EPERM, but it has already executed vnode_link_lock(D) -> that is a
// way to race vnode_link_lock(D) against rmdir(D) -> orphan appleDouble ->
// vnode_suspend(D).
//
// Phase: one builder continuously recreates directory D with two "._a"/"._b"
// orphan files; 3 threads call rmdir(D), 3 threads call link(D, DL),
// 2 threads rename(D, D2)/rename(D2, D), 2 threads unlink(D), 1 thread
// open(D, O_RDONLY|O_UNIQUE).  Old code lets link(D,..) hold link_lock on D
// while another thread's orphan cleanup believes it is the suspension owner.

#import <Foundation/Foundation.h>
#import <pthread.h>
#include <errno.h>
#ifndef ENOTCAPABLE
#define ENOTCAPABLE 107
#endif
#import <unistd.h>
#import <fcntl.h>
#import <errno.h>
#import <limits.h>
#import <stdio.h>
#import <string.h>
#import <stdlib.h>
#import <stdint.h>
#import <stdatomic.h>
#import <sys/stat.h>
#import <time.h>
#import "ProbeLog.h"
#import "Probes.h"

#ifndef O_UNIQUE
#define O_UNIQUE 0x00002000
#endif

static double vn2_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static char g_vn2_d[PATH_MAX], g_vn2_d2[PATH_MAX], g_vn2_dl[PATH_MAX];
static atomic_int g_vn2_stop;

static atomic_int c_rm_ok, c_rm_enotempty, c_rm_enoent, c_rm_other;
static atomic_int c_lk_ok, c_lk_err, c_lk_enoent;
static atomic_int c_rn_ok, c_rn_err, c_un_ok, c_un_err, c_ou_ok, c_ou_notcap, c_ou_err;

static int vn2_touch(const char *dir, const char *name) {
    char p[PATH_MAX];
    snprintf(p, sizeof p, "%s/%s", dir, name);
    int fd = open(p, O_CREAT | O_RDWR, 0600);
    if (fd < 0) return -1;
    close(fd);
    return 0;
}

static void vn2_rm_orphans(const char *dir) {
    char p[PATH_MAX];
    snprintf(p, sizeof p, "%s/._a", dir); unlink(p);
    snprintf(p, sizeof p, "%s/._b", dir); unlink(p);
}

static void *vn2_rmdir_worker(void *a) {
    (void)a;
    while (!atomic_load(&g_vn2_stop)) {
        errno = 0;
        int r = rmdir(g_vn2_d);
        int e = errno;
        if (r == 0) atomic_fetch_add(&c_rm_ok, 1);
        else if (e == ENOTEMPTY) atomic_fetch_add(&c_rm_enotempty, 1);
        else if (e == ENOENT) atomic_fetch_add(&c_rm_enoent, 1);
        else atomic_fetch_add(&c_rm_other, 1);
    }
    return NULL;
}

static void *vn2_link_worker(void *a) {
    (void)a;
    while (!atomic_load(&g_vn2_stop)) {
        errno = 0;
        int r = link(g_vn2_d, g_vn2_dl);
        int e = errno;
        if (r == 0) { atomic_fetch_add(&c_lk_ok, 1); unlink(g_vn2_dl); }
        else if (e == ENOENT) atomic_fetch_add(&c_lk_enoent, 1);
        else atomic_fetch_add(&c_lk_err, 1);
    }
    return NULL;
}

static void *vn2_rename_worker(void *a) {
    (void)a;
    while (!atomic_load(&g_vn2_stop)) {
        errno = 0;
        if (rename(g_vn2_d, g_vn2_d2) == 0) {
            atomic_fetch_add(&c_rn_ok, 1);
            (void)rename(g_vn2_d2, g_vn2_d);
        } else {
            atomic_fetch_add(&c_rn_err, 1);
        }
    }
    return NULL;
}

static void *vn2_unlink_worker(void *a) {
    (void)a;
    while (!atomic_load(&g_vn2_stop)) {
        if (unlink(g_vn2_d) == 0) atomic_fetch_add(&c_un_ok, 1);
        else atomic_fetch_add(&c_un_err, 1);
    }
    return NULL;
}

static void *vn2_ou_worker(void *a) {
    (void)a;
    while (!atomic_load(&g_vn2_stop)) {
        errno = 0;
        int fd = open(g_vn2_d, O_RDONLY | O_UNIQUE);
        int e = errno;
        if (fd >= 0) { atomic_fetch_add(&c_ou_ok, 1); close(fd); }
        else if (e == ENOTCAPABLE) atomic_fetch_add(&c_ou_notcap, 1);
        else atomic_fetch_add(&c_ou_err, 1);
    }
    return NULL;
}

static void vn2_write_last(NSString *s) {
    NSArray *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    if (!docs.count) return;
    [s writeToFile:[docs[0] stringByAppendingPathComponent:@"last_case.txt"]
        atomically:YES encoding:NSUTF8StringEncoding error:nil];
}

void ProbeVNLink2(void) {
    [[ProbeLog shared] log:@"vnlink2: start (link(D,..) vs rmdir(D) orphan-cleanup suspend)"];
    vn2_write_last(@"vnlink2: begin");

    NSArray *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    if (!docs.count) { [[ProbeLog shared] log:@"vnlink2: no Documents"]; return; }
    NSString *base = [docs[0] stringByAppendingPathComponent:@"vn2"];
    NSFileManager *fm = [NSFileManager defaultManager];
    [fm removeItemAtPath:base error:nil];
    [fm createDirectoryAtPath:base withIntermediateDirectories:YES attributes:nil error:nil];

    snprintf(g_vn2_d, sizeof g_vn2_d, "%s/d", base.UTF8String);
    snprintf(g_vn2_d2, sizeof g_vn2_d2, "%s/d2", base.UTF8String);
    snprintf(g_vn2_dl, sizeof g_vn2_dl, "%s/dl", base.UTF8String);

    // seed
    mkdir(g_vn2_d, 0700);
    vn2_touch(g_vn2_d, "._a");
    vn2_touch(g_vn2_d, "._b");

    atomic_store(&g_vn2_stop, 0);
    pthread_t th[16]; int nth = 0;
    for (int i = 0; i < 3; i++) if (pthread_create(&th[nth], NULL, vn2_rmdir_worker, NULL) == 0) nth++;
    for (int i = 0; i < 3; i++) if (pthread_create(&th[nth], NULL, vn2_link_worker, NULL) == 0) nth++;
    for (int i = 0; i < 2; i++) if (pthread_create(&th[nth], NULL, vn2_rename_worker, NULL) == 0) nth++;
    for (int i = 0; i < 2; i++) if (pthread_create(&th[nth], NULL, vn2_unlink_worker, NULL) == 0) nth++;
    for (int i = 0; i < 1; i++) if (pthread_create(&th[nth], NULL, vn2_ou_worker, NULL) == 0) nth++;
    [[ProbeLog shared] log:@"vnlink2: workers=%d (rmdir=3 link=3 rename=2 unlink=2 O_UNIQUE=1)", nth];

    double t0 = vn2_now(), tlast = t0;
    const double dur = 15.0;
    while (vn2_now() - t0 < dur) {
        // builder: keep D populated with only "._" entries
        mkdir(g_vn2_d, 0700);
        vn2_touch(g_vn2_d, "._a");
        vn2_touch(g_vn2_d, "._b");
        // cleanup strays
        unlink(g_vn2_dl);
        struct stat st;
        if (lstat(g_vn2_d2, &st) == 0 && S_ISDIR(st.st_mode)) {
            vn2_rm_orphans(g_vn2_d2);
            rmdir(g_vn2_d2);
        }
        usleep(80);
        double tl = vn2_now();
        if (tl - tlast >= 3.0) {
            tlast = tl;
            [[ProbeLog shared] log:@"vnlink2: t=%.0fs rm{ok=%d,ne=%d,noent=%d,oth=%d} link{ok=%d,err=%d,noent=%d} ren{ok=%d,err=%d} un{ok=%d,err=%d} ou{ok=%d,cap=%d,err=%d}",
                tl - t0, atomic_load(&c_rm_ok), atomic_load(&c_rm_enotempty), atomic_load(&c_rm_enoent), atomic_load(&c_rm_other),
                atomic_load(&c_lk_ok), atomic_load(&c_lk_err), atomic_load(&c_lk_enoent),
                atomic_load(&c_rn_ok), atomic_load(&c_rn_err), atomic_load(&c_un_ok), atomic_load(&c_un_err),
                atomic_load(&c_ou_ok), atomic_load(&c_ou_notcap), atomic_load(&c_ou_err)];
        }
    }
    atomic_store(&g_vn2_stop, 1);
    for (int i = 0; i < nth; i++) pthread_join(th[i], NULL);
    [[ProbeLog shared] log:@"vnlink2: done rm{ok=%d,ne=%d,noent=%d,oth=%d} link{ok=%d,err=%d,noent=%d} ren{ok=%d,err=%d} un{ok=%d,err=%d} ou{ok=%d,cap=%d,err=%d}",
        atomic_load(&c_rm_ok), atomic_load(&c_rm_enotempty), atomic_load(&c_rm_enoent), atomic_load(&c_rm_other),
        atomic_load(&c_lk_ok), atomic_load(&c_lk_err), atomic_load(&c_lk_enoent),
        atomic_load(&c_rn_ok), atomic_load(&c_rn_err), atomic_load(&c_un_ok), atomic_load(&c_un_err),
        atomic_load(&c_ou_ok), atomic_load(&c_ou_notcap), atomic_load(&c_ou_err)];

    [fm removeItemAtPath:base error:nil];
    vn2_write_last(@"vnlink2: done");
}
