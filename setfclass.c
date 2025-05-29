#define _XOPEN_SOURCE 500 // Required for nftw
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/xattr.h>
#include <errno.h>
#include <unistd.h>
#include <sys/stat.h>
#include <ftw.h>

#define COMPSEC_XATTR_NAME "security.compsec"
#define XATTR_NAMESPACE_SECURITY "security."

// Classification levels (unsigned int)
#define COMPSEC_UNCLASSIFIED 0U
#define COMPSEC_CONFIDENTIAL 1U
#define COMPSEC_SECRET 2U
#define COMPSEC_TOP_SECRET 3U

static unsigned int new_class_global; // Global variable to pass new_class to nftw_callback

// Callback function for nftw
static int nftw_callback(const char *fpath, const struct stat *sb, int typeflag, struct FTW *ftwbuf) {
    if (typeflag == FTW_F) { // It's a regular file
        unsigned int current_class;
        ssize_t ret;

        // Get current classification
        ret = getxattr(fpath, COMPSEC_XATTR_NAME, &current_class, sizeof(current_class));
        if (ret == -1 && errno == ENODATA) { // Attribute does not exist
            current_class = COMPSEC_UNCLASSIFIED; // Treat as unclassified
            ret = sizeof(current_class); // Simulate successful read for logic below
        } else if (ret == -1) {
            perror("getxattr error");
            fprintf(stderr, "Error getting xattr for %s\n", fpath);
            return -1; // Stop nftw traversal on error
        } else if (ret!= sizeof(unsigned int)) {
            fprintf(stderr, "Warning: Unexpected xattr size %zd for %s. Treating as Unclassified.\n", ret, fpath);
            current_class = COMPSEC_UNCLASSIFIED;
        }


        if (new_class_global < current_class) {
            printf("Current classification of '%s' is %u. New classification is %u.\n", fpath, current_class, new_class_global);
            printf("Do you want to lower the classification? (y/n): ");
            char response = getchar();
            // Consume rest of the line
            int c;
            while ((c = getchar())!= '\n' && c!= EOF);

            if (response!= 'y') {
                printf("Skipping file: %s\n", fpath);
                return 0; // Continue nftw traversal
            }
        }

        if (setxattr(fpath, COMPSEC_XATTR_NAME, &new_class_global, sizeof(new_class_global), 0) == -1) {
            perror("setxattr error");
            fprintf(stderr, "Error setting xattr for %s\n", fpath);
            // Decide if we should stop traversal or continue. Let's continue.
        } else {
            // printf("Successfully set classification %u for %s\n", new_class_global, fpath);
        }
    }
    return 0; // Continue nftw traversal
}

int main(int argc, char *argv[]) {
    int opt;
    char *filename = NULL;
    int class_val = -1;
    int recursive = 0;
    struct stat st;

    while ((opt = getopt(argc, argv, "c:r"))!= -1) {
        switch (opt) {
            case 'c':
                class_val = atoi(optarg);
                break;
            case 'r':
                recursive = 1;
                break;
            default:
                fprintf(stderr, "Usage: %s -c class [-r] filename\n", argv[0]);
                exit(EXIT_FAILURE);
        }
    }

    if (class_val < COMPSEC_UNCLASSIFIED || class_val > COMPSEC_TOP_SECRET) {
        fprintf(stderr, "Error: Invalid classification value. Must be between %u and %u.\n",
                COMPSEC_UNCLASSIFIED, COMPSEC_TOP_SECRET);
        exit(EXIT_FAILURE);
    }

    if (optind >= argc) {
        fprintf(stderr, "Expected filename after options\n");
        fprintf(stderr, "Usage: %s -c class [-r] filename\n", argv[0]);
        exit(EXIT_FAILURE);
    }
    filename = argv[optind];

    new_class_global = (unsigned int)class_val;

    if (stat(filename, &st) == -1) {
        perror("stat error");
        fprintf(stderr, "Error accessing %s\n", filename);
        exit(EXIT_FAILURE);
    }

    if (recursive && S_ISDIR(st.st_mode)) {
        if (nftw(filename, nftw_callback, 20, FTW_PHYS) == -1) {
            perror("nftw error");
            exit(EXIT_FAILURE);
        }
    } else if (S_ISREG(st.st_mode) || S_ISCHR(st.st_mode)) { // It's a regular file or not recursive on a dir
        if (S_ISDIR(st.st_mode) &&!recursive) {
            fprintf(stderr, "Warning: %s is a directory. Use -r to set classification recursively.\n", filename);
            // Setting classification on directory itself if needed (not specified, usually files)
            // For this assignment, we only set on files.
            exit(EXIT_SUCCESS);
        }
        // Call the logic directly for a single file
        // This is essentially what nftw_callback does for a single file
        unsigned int current_class;
        ssize_t ret;

        ret = getxattr(filename, COMPSEC_XATTR_NAME, &current_class, sizeof(current_class));
        if (ret == -1 && errno == ENODATA) {
            current_class = COMPSEC_UNCLASSIFIED;
            ret = sizeof(current_class);
        } else if (ret == -1) {
            perror("getxattr error");
            fprintf(stderr, "Error getting xattr for %s\n", filename);
            exit(EXIT_FAILURE);
        } else if (ret!= sizeof(unsigned int)) {
            fprintf(stderr, "Warning: Unexpected xattr size %zd for %s. Treating as Unclassified.\n", ret, filename);
            current_class = COMPSEC_UNCLASSIFIED;
        }


        if (new_class_global < current_class) {
            printf("Current classification of '%s' is %u. New classification is %u.\n", filename, current_class, new_class_global);
            printf("Do you want to lower the classification? (y/n): ");
            char response = getchar();
            int c;
            while ((c = getchar())!= '\n' && c!= EOF); // Consume rest of the line

            if (response!= 'y') {
                printf("Operation cancelled for file: %s\n", filename);
                exit(EXIT_SUCCESS);
            }
        }

        if (setxattr(filename, COMPSEC_XATTR_NAME, &new_class_global, sizeof(new_class_global), 0) == -1) {
            perror("setxattr error");
            fprintf(stderr, "Error setting xattr for %s\n", filename);
            exit(EXIT_FAILURE);
        } else {
            // printf("Successfully set classification %u for %s\n", new_class_global, filename);
        }
    } else {
        fprintf(stderr, "%s is not a regular file or directory.\n", filename);
        exit(EXIT_FAILURE);
    }

    return 0;
}