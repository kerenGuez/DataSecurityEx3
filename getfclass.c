#include <stdio.h>
#include <stdlib.h>
#include <sys/xattr.h>
#include <errno.h> // Required for errno and ENODATA

#define COMPSEC_XATTR_NAME "security.compsec"
#define COMPSEC_UNCLASSIFIED 0U

int main(int argc, char *argv[]) {
    unsigned int classification = COMPSEC_UNCLASSIFIED; // Default
    ssize_t ret;

    if (argc != 2) {
        return EXIT_FAILURE;
    }

    char *filename = argv[1];
    ret = getxattr(filename, COMPSEC_XATTR_NAME, &classification, sizeof(classification));

    if (ret == -1) {
        if (errno == ENODATA) {
            classification = COMPSEC_UNCLASSIFIED;
        } else {
            return EXIT_FAILURE; // Signal error via exit code
        }
    } else if (ret != sizeof(unsigned int)) {
        // Attribute exists but has an unexpected size or is empty (ret==0).
        classification = COMPSEC_UNCLASSIFIED;
    }

    printf("%u\n", classification);
    return EXIT_SUCCESS;
}