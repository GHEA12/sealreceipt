/* seald.c - SealReceipt daemon for QNX 8.0.
 *
 * A QNX resource manager that owns /dev/sealreceipt. A client writes an
 * artifact path to the device; the daemon verifies the artifact against a
 * signed-out manifest (SHA-256 digest + exact size + policy cap), measures
 * the verification latency with the QNX cycle counter, appends a
 * hash-chained receipt to its ledger, and the client reads the receipt
 * back from the same device. Tampering with any earlier ledger line breaks
 * every later receipt hash, which sealverify detects.
 *
 * Usage: seald <manifest-file> <ledger-file>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <inttypes.h>
#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <sys/resmgr.h>
#include <sys/neutrino.h>
#include <sys/syspage.h>

#include "core.h"

#define SEAL_DEVICE "/dev/sealreceipt"
#define SEAL_RESULT_MAX 2048

static seal_manifest g_manifest;
static char g_ledger_path[512];
static long g_seq = 0;
static char g_prev_hash[65] =
    "0000000000000000000000000000000000000000000000000000000000000000";

static char g_result[SEAL_RESULT_MAX];
static int  g_result_len = 0;

static resmgr_connect_funcs_t connect_funcs;
static resmgr_io_funcs_t      io_funcs;
static iofunc_attr_t          attr;

/* Resume the chain if a ledger already exists: seq and prev hash come from
 * its last line's "hash" field. Keeps the chain intact across restarts. */
static void ledger_resume(void) {
    FILE *f = fopen(g_ledger_path, "r");
    if (!f) return;
    char line[2048], last[2048] = "";
    long n = 0;
    while (fgets(line, sizeof line, f)) {
        if (line[0] == '{') { strncpy(last, line, sizeof last - 1); n++; }
    }
    fclose(f);
    if (n == 0) return;
    const char *h = strstr(last, "\"hash\":\"");
    if (h) {
        h += 8;
        if (strlen(h) >= 64) {
            memcpy(g_prev_hash, h, 64);
            g_prev_hash[64] = '\0';
            g_seq = n;
        }
    }
}

static void ledger_append(const char *receipt_json) {
    FILE *f = fopen(g_ledger_path, "a");
    if (!f) return;
    fputs(receipt_json, f);
    fputc('\n', f);
    fflush(f);
    fsync(fileno(f));
    fclose(f);
}

static const char *base_name(const char *path) {
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

/* Run one verification and format the receipt into g_result. */
static void process_request(const char *path) {
    uint64_t start = ClockCycles();
    const char *verdict = SEAL_VERDICT_ERROR;
    char digest[65];
    uint64_t size = 0;
    seal_check(&g_manifest, path, &verdict, digest, &size);
    uint64_t delta = ClockCycles() - start;
    uint64_t cps = SYSPAGE_ENTRY(qtime)->cycles_per_sec;
    uint64_t latency_us = cps ? (delta * 1000000ULL) / cps : 0;

    const char *name = base_name(path);
    char safe_name[SEAL_NAME_MAX];
    size_t i;
    for (i = 0; i < sizeof safe_name - 1 && name[i]; i++)
        safe_name[i] = (name[i] == '"' || name[i] == '\\') ? '_' : name[i];
    safe_name[i] = '\0';

    g_seq++;
    char hash[65];
    seal_chain_hash(g_prev_hash, g_seq, safe_name, digest, size, verdict, hash);

    char ts[32];
    time_t now = time(NULL);
    struct tm tmv;
    gmtime_r(&now, &tmv);
    strftime(ts, sizeof ts, "%Y-%m-%dT%H:%M:%SZ", &tmv);

    int n = snprintf(g_result, sizeof g_result,
        "{\"seq\":%ld,\"ts\":\"%s\",\"artifact\":\"%s\",\"sha256\":\"%s\","
        "\"size\":%llu,\"verdict\":\"%s\",\"latency_us\":%llu,"
        "\"prev\":\"%s\",\"hash\":\"%s\"}",
        g_seq, ts, safe_name, digest, (unsigned long long)size, verdict,
        (unsigned long long)latency_us, g_prev_hash, hash);
    if (n < 0) n = 0;
    if (n >= (int)sizeof g_result) n = (int)sizeof g_result - 1;
    g_result_len = n;

    ledger_append(g_result);
    strcpy(g_prev_hash, hash);

    printf("seald: #%ld %s -> %s (%llu us)\n", g_seq, safe_name, verdict,
           (unsigned long long)latency_us);
    fflush(stdout);
}

static int seal_io_write(resmgr_context_t *ctp, io_write_t *msg,
                         RESMGR_OCB_T *ocb) {
    int status = iofunc_write_verify(ctp, msg, ocb, NULL);
    if (status != EOK) return status;
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) return ENOSYS;

    char req[1024];
    int want = (int)msg->i.nbytes;
    if (want > (int)sizeof req - 1) want = (int)sizeof req - 1;
    if (want < 0) want = 0;
    int got = resmgr_msgread(ctp, req, want, sizeof msg->i);
    if (got < 0) got = 0;
    req[got] = '\0';
    /* Strip trailing newline / CR / spaces. */
    while (got > 0 && (req[got - 1] == '\n' || req[got - 1] == '\r' ||
                       req[got - 1] == ' ' || req[got - 1] == '\t'))
        req[--got] = '\0';

    if (got > 0) process_request(req);
    else {
        g_result_len = snprintf(g_result, sizeof g_result,
            "{\"verdict\":\"ERROR\",\"detail\":\"empty request\"}");
    }

    _IO_SET_WRITE_NBYTES(ctp, msg->i.nbytes);
    ocb->offset = 0; /* the client's next read starts at the receipt start */
    return EOK;
}

static int seal_io_read(resmgr_context_t *ctp, io_read_t *msg,
                        RESMGR_OCB_T *ocb) {
    int status = iofunc_read_verify(ctp, msg, ocb, NULL);
    if (status != EOK) return status;
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) return ENOSYS;

    if (ocb->offset >= g_result_len) {
        _IO_SET_READ_NBYTES(ctp, 0);
        return EOK;
    }
    int n = g_result_len - (int)ocb->offset;
    if (n > (int)msg->i.nbytes) n = (int)msg->i.nbytes;
    _IO_SET_READ_NBYTES(ctp, n);
    resmgr_msgwrite(ctp, g_result + ocb->offset, n, 0);
    ocb->offset += n;
    return EOK;
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: seald <manifest-file> <ledger-file>\n");
        return 2;
    }
    if (seal_manifest_load(argv[1], &g_manifest) != 0) {
        fprintf(stderr, "seald: cannot load manifest %s\n", argv[1]);
        return 1;
    }
    strncpy(g_ledger_path, argv[2], sizeof g_ledger_path - 1);
    ledger_resume();

    dispatch_t *dpp = dispatch_create();
    if (!dpp) { perror("dispatch_create"); return 1; }

    resmgr_attr_t rattr;
    memset(&rattr, 0, sizeof rattr);
    rattr.nparts_max = 1;
    rattr.msg_max_size = 8192;

    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs,
                     _RESMGR_IO_NFUNCS, &io_funcs);
    io_funcs.read  = seal_io_read;
    io_funcs.write = seal_io_write;
    iofunc_attr_init(&attr, S_IFCHR | 0666, 0, 0);

    if (resmgr_attach(dpp, &rattr, SEAL_DEVICE, _FTYPE_ANY, 0,
                      &connect_funcs, &io_funcs, &attr) == -1) {
        perror("resmgr_attach");
        return 1;
    }

    /* Serve with the thread-pool pattern from the QNX Programmer's
     * Guide: dispatch_block / dispatch_handler run in pool threads. */
    thread_pool_attr_t pool_attr;
    memset(&pool_attr, 0, sizeof pool_attr);
    pool_attr.handle = dpp;
    pool_attr.context_alloc = dispatch_context_alloc;
    pool_attr.context_free = dispatch_context_free;
    pool_attr.block_func = dispatch_block;
    pool_attr.unblock_func = dispatch_unblock;
    pool_attr.handler_func = dispatch_handler;
    pool_attr.lo_water = 2;
    pool_attr.hi_water = 4;
    pool_attr.increment = 1;
    pool_attr.maximum = 50;

    thread_pool_t *tpp = thread_pool_create(&pool_attr, POOL_FLAG_EXIT_SELF);
    if (!tpp) { perror("thread_pool_create"); return 1; }

    printf("seald: SealReceipt daemon ready on %s "
           "(%d manifest entries, chain at seq %ld)\n",
           SEAL_DEVICE, g_manifest.count, g_seq);
    fflush(stdout);

    thread_pool_start(tpp); /* never returns with POOL_FLAG_EXIT_SELF */
    return 0;
}
