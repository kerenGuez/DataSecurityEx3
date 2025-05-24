/*--------------------------------------------------------------------
 * setfclass.c – label a file or directory tree with an MLS class
 *   usage: setfclass -c CLASS [-r] FILE|DIR
 *------------------------------------------------------------------*/
#define _XOPEN_SOURCE 500                 /* nftw                      */
#include <sys/xattr.h>
#include <ftw.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

#define XATTR "security.compsec"

static unsigned int new_level   = 0;
static int          recursive   = 0;

/*-------------------------------------------------- helpers --------*/
static int set_one(const char *path)
{
    unsigned int old = 0;
    getxattr(path, XATTR, &old, sizeof(old));          /* ignore ENODATA */

    if (new_level < old) {                             /* downgrade ask  */
        printf("Lower %s from %u to %u? [y/N] ", path, old, new_level);
        int ch = getchar();  getchar();                /* gulp '\n'      */
        if (ch != 'y' && ch != 'Y') return 0;
    }
    if (setxattr(path, XATTR, &new_level, sizeof(new_level), 0) < 0) {
        fprintf(stderr, "setfclass: %s: %s\n", path, strerror(errno));
        return -1;
    }
    return 0;
}

/* nftw callback – label regular files only */
static int walker(const char *fpath, const struct stat *sb,
                  int typeflag, struct FTW *ftwbuf)
{
    if (typeflag == FTW_F) set_one(fpath);
    return 0;                                          /* keep walking   */
}

/*---------------------------------------------------- main ---------*/
int main(int argc, char *argv[])
{
    int opt;
    while ((opt = getopt(argc, argv, "c:r")) != -1) {
        switch (opt) {
        case 'c':
            new_level = (unsigned int)atoi(optarg);
            if (new_level > 3) {
                fputs("class must be 0-3\n", stderr);
                return 1;
            }
            break;
        case 'r': recursive = 1; break;
        default:
            fprintf(stderr, "usage: %s -c CLASS [-r] FILE|DIR\n", argv[0]);
            return 1;
        }
    }
    if (optind >= argc) {
        fputs("missing filename\n", stderr);
        return 1;
    }

    const char *target = argv[optind];
    if (recursive)
        return nftw(target, walker, 20, FTW_PHYS);
    else
        return set_one(target);
}
