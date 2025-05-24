/* getfclass.c – print the file’s MLS label (unsigned int only) */
#define _GNU_SOURCE
#include <sys/xattr.h>
#include <stdio.h>
#include <errno.h>

#define XATTR "security.compsec"

int main(int argc, char **argv)
{
    if (argc != 2) { fprintf(stderr,"usage: %s FILE\n", argv[0]); return 1; }

    unsigned int lvl = 0;
    ssize_t n = getxattr(argv[1], XATTR, &lvl, sizeof(lvl));

    if (n < 0 && errno != ENODATA) {   /* real error, not “attr missing”   */
        perror("getxattr");
        return 1;
    }
    /* ENODATA ⇒ default - already 0 in lvl                               */
    printf("%u\n", lvl);
    return 0;
}
