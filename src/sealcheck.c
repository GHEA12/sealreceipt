/* sealcheck.c - SealReceipt client.
 *
 * Sends one artifact path to the seald resource manager at
 * /dev/sealreceipt over QNX message passing and prints the receipt it
 * issues. Exit code: 0 = SEALED, 2 = MISMATCH, 3 = UNLISTED,
 * 4 = POLICY_FAIL, 1 = anything else (including daemon unreachable).
 *
 * Usage: sealcheck <artifact-path>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>

#define SEAL_DEVICE "/dev/sealreceipt"

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: sealcheck <artifact-path>\n");
        return 1;
    }
    int fd = open(SEAL_DEVICE, O_RDWR);
    if (fd < 0) {
        perror("sealcheck: open " SEAL_DEVICE);
        return 1;
    }
    char req[1024];
    int reqlen = snprintf(req, sizeof req, "%s\n", argv[1]);
    if (write(fd, req, reqlen) != reqlen) {
        perror("sealcheck: write");
        close(fd);
        return 1;
    }
    char buf[2048];
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0) {
        fprintf(stderr, "sealcheck: no receipt from daemon\n");
        return 1;
    }
    buf[n] = '\0';
    printf("%s\n", buf);

    if (strstr(buf, "\"verdict\":\"SEALED\""))      return 0;
    if (strstr(buf, "\"verdict\":\"MISMATCH\""))    return 2;
    if (strstr(buf, "\"verdict\":\"UNLISTED\""))    return 3;
    if (strstr(buf, "\"verdict\":\"POLICY_FAIL\"")) return 4;
    return 1;
}
