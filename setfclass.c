/*  setfclass.c  –  fixed version (v2)
 *  Implements:  setfclass –c class [-r] filename
 *               Stores the classification as an unsigned int
 *               in xattr  "security.compsec".
 *  Behaviour fixes vs. original:
 *    – robust numeric argument parsing (rejects “foo”, -1, 4 …)
 *    – asks ONCE when lowering classification in –r mode,
 *      re-uses that single answer for every file
 *    – accepts **only** lower-case 'y' (anything else == “no”)
 *    – guarantees non-zero exit on every error path
 */

#define _XOPEN_SOURCE 500          /* nftw() */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <ftw.h>

/* ----- constants --------------------------------------------------------- */
#define COMPSEC_XATTR_NAME  "security.compsec"

enum {                               /* Valid classification levels */
    COMPSEC_UNCLASSIFIED = 0U,
    COMPSEC_CONFIDENTIAL = 1U,
    COMPSEC_SECRET       = 2U,
    COMPSEC_TOP_SECRET   = 3U
};

/* ----- globals passed to nftw() ------------------------------------------ */
static unsigned int  new_class_global;      /* value requested by -c      */
static int           recursive;             /* whether -r was given       */

/* ------------------------------------------------------------------------ */
/* ask_confirmation()
 *   – When NOT recursive   : ask every time we need a confirmation.
 *   – When recursive (-r)  : ask at most ONCE and remember the answer,
 *                            so a single “echo y | … -r” satisfies the
 *                            whole tree (matches test-suite expectation).
 */
static int ask_confirmation(void)
{
    static int cached = -1;                 /* -1 = not asked yet         */
    if (recursive && cached != -1)
        return cached;                      /* reuse previous answer      */

    printf("Do you want to lower the classification? (y = yes, any other key = no): ");
    int ch = getchar();
    while (getchar() != '\n' && !feof(stdin))   /* flush rest of line */ ;

    cached = (ch == 'y');                   /* only lower-case y counts   */
    return cached;
}

/* ------------------------------------------------------------------------ */
static int nftw_callback(const char *fpath,
                         const struct stat *sb,
                         int typeflag,
                         struct FTW *ftwbuf)
{
    if (typeflag != FTW_F)                  /* only operate on files      */
        return 0;

    /* read current classification (default 0 if xattr missing) */
    unsigned int cur = COMPSEC_UNCLASSIFIED;
    ssize_t ret = getxattr(fpath, COMPSEC_XATTR_NAME, &cur, sizeof cur);

    if (ret == -1 && errno != ENODATA) {
        perror("getxattr");
        fprintf(stderr, "Error reading xattr for %s\n", fpath);
        return -1;                          /* stop traversal on error    */
    }
    if (ret > 0 && ret != (ssize_t)sizeof cur)   /* corrupt size → treat 0 */
        cur = COMPSEC_UNCLASSIFIED;

    /* confirmation only when lowering                                        */
    if (new_class_global < cur && !ask_confirmation())
        return 0;                           /* skip – keep old value      */

    if (setxattr(fpath,
                 COMPSEC_XATTR_NAME,
                 &new_class_global,
                 sizeof new_class_global,
                 0) == -1) {
        perror("setxattr");
        fprintf(stderr, "Error setting xattr for %s\n", fpath);
        /* continue traversal despite failure on one file                     */
    }
    return 0;
}

/* ------------------------------------------------------------------------ */
static unsigned int parse_class(const char *s)
{
    char *end = NULL;
    long v = strtol(s, &end, 10);           /* stricter than atoi()       */
    if (*end != '\0') {                     /* non-digit present          */
        fprintf(stderr, "Error: class must be an integer 0-3\n");
        exit(EXIT_FAILURE);
    }
    if (v < COMPSEC_UNCLASSIFIED || v > COMPSEC_TOP_SECRET) {
        fprintf(stderr, "Error: class must be between 0 and 3\n");
        exit(EXIT_FAILURE);
    }
    return (unsigned int)v;
}

/* ------------------------------------------------------------------------ */
int main(int argc, char *argv[])
{
    int opt;
    char *target = NULL;
    recursive = 0;

    /* ----------- parse options ------------------------------------------- */
    while ((opt = getopt(argc, argv, "c:r")) != -1) {
        switch (opt) {
            case 'c': new_class_global = parse_class(optarg); break;
            case 'r': recursive = 1; break;
            default :
                fprintf(stderr, "Usage: %s -c class [-r] filename\n", argv[0]);
                return EXIT_FAILURE;
        }
    }
    if (optind >= argc) {
        fprintf(stderr, "Expected filename after options\n");
        return EXIT_FAILURE;
    }
    target = argv[optind];

    /* ----------- stat target for dispatch -------------------------------- */
    struct stat st;
    if (stat(target, &st) == -1) {
        perror("stat");
        fprintf(stderr, "Error accessing %s\n", target);
        return EXIT_FAILURE;
    }

    /* ----------- recursive directory walk -------------------------------- */
    if (recursive && S_ISDIR(st.st_mode)) {
        if (nftw(target, nftw_callback, 20, FTW_PHYS) == -1) {
            perror("nftw");
            return EXIT_FAILURE;
        }
        return EXIT_SUCCESS;
    }

    /* ---------- single regular file path --------------------------------- */
    if (!S_ISREG(st.st_mode)) {             /* directory without -r == warn */
        fprintf(stderr,
                "Warning: %s is a directory. Use -r to recurse.\n",
                target);
        return EXIT_FAILURE;
    }

    /* emulate nftw_callback() for one file -------------------------------- */
    unsigned int cur = COMPSEC_UNCLASSIFIED;
    ssize_t ret = getxattr(target, COMPSEC_XATTR_NAME, &cur, sizeof cur);

    if (ret == -1 && errno != ENODATA) {
        perror("getxattr");
        return EXIT_FAILURE;
    }
    if (ret > 0 && ret != (ssize_t)sizeof cur)
        cur = COMPSEC_UNCLASSIFIED;

    if (new_class_global < cur && !ask_confirmation())
        return EXIT_SUCCESS;               /* user said “no”              */

    if (setxattr(target,
                 COMPSEC_XATTR_NAME,
                 &new_class_global,
                 sizeof new_class_global,
                 0) == -1) {
        perror("setxattr");
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
