/*
 * File integrity checker
 *
 * "save"  stores a fingerprint (a SHA-256 hash) of each file you name.
 * "check" makes the fingerprints again and tells you which files changed.
 *
 * It only reads your files. The one file it writes is baseline.txt.
 */

#include <errno.h>   /* errno, ENOENT */
#include <stdio.h>   /* printf, fopen, fread, fgets */
#include <string.h>  /* strcmp, strlen, strcspn, strspn */

#include "sha256.h"

#define BASELINE_FILE "baseline.txt"
#define HASH_TEXT 64      /* 32 bytes, written as 2 characters each */
#define MAX_FILES 100
#define MAX_NAME 500
#define MAX_LINE (HASH_TEXT + 2 + MAX_NAME + 2)  /* hash, spaces, name, '\n', '\0' */

/* What can happen when we try to read a file. */
#define FILE_OK 0
#define FILE_MISSING 1
#define FILE_ERROR 2

/* Makes the fingerprint of one file and writes it as text into hash_text. */
int hash_file(const char *name, char hash_text[HASH_TEXT + 1])
{
    unsigned char buffer[4096];
    uint8_t hash[SHA256_SIZE];
    Sha256 sha;
    size_t count;
    int i, failed;
    FILE *file;

    /* "rb" means read the exact bytes. Plain "r" can alter them on Windows. */
    errno = 0;
    file = fopen(name, "rb");
    if (file == NULL) {
        return errno == ENOENT ? FILE_MISSING : FILE_ERROR;
    }

    /* Read in small pieces, so even a huge file needs little memory. */
    sha256_start(&sha);
    while ((count = fread(buffer, 1, sizeof(buffer), file)) > 0) {
        sha256_add(&sha, buffer, count);
    }
    failed = ferror(file);
    fclose(file);
    if (failed) {
        return FILE_ERROR;
    }
    sha256_finish(&sha, hash);

    /* Write each byte as two characters, for example 255 becomes "ff". */
    for (i = 0; i < SHA256_SIZE; i++) {
        snprintf(hash_text + i * 2, 3, "%02x", (unsigned int)hash[i]);
    }
    return FILE_OK;
}

/* Saves the fingerprints of all the named files. Returns 0 if it worked. */
int save_baseline(int count, char *names[])
{
    static char hashes[MAX_FILES][HASH_TEXT + 1];
    FILE *baseline;
    int i, failed;

    if (count > MAX_FILES) {
        printf("Too many files. The limit is %d.\n", MAX_FILES);
        return 2;
    }

    /* Read every file first, so a mistake cannot ruin the old baseline. */
    for (i = 0; i < count; i++) {
        if (strlen(names[i]) > MAX_NAME || strchr(names[i], '\n') != NULL) {
            printf("This file name cannot be used: %s\n", names[i]);
            return 2;
        }
        if (hash_file(names[i], hashes[i]) != FILE_OK) {
            printf("Could not read %s. Nothing was saved.\n", names[i]);
            return 2;
        }
    }

    baseline = fopen(BASELINE_FILE, "w");
    if (baseline == NULL) {
        printf("Could not create %s.\n", BASELINE_FILE);
        return 2;
    }
    for (i = 0; i < count; i++) {
        fprintf(baseline, "%s  %s\n", hashes[i], names[i]);
    }

    /* The disk could be full, so make sure the writing really worked. */
    failed = ferror(baseline);
    if (fclose(baseline) != 0 || failed) {
        printf("Could not write %s.\n", BASELINE_FILE);
        return 2;
    }

    for (i = 0; i < count; i++) {
        printf("SAVED    %s\n", names[i]);
    }
    printf("\nFingerprints saved in %s: %d\n", BASELINE_FILE, count);
    return 0;
}

/*
 * Compares every file in the baseline with its saved fingerprint.
 * Returns 0 if all are the same, 1 if any changed or is missing,
 * and 2 if something could not be checked.
 */
int check_baseline(void)
{
    char line[MAX_LINE];
    char new_hash[HASH_TEXT + 1];
    int same = 0, changed = 0, missing = 0, errors = 0;
    FILE *baseline = fopen(BASELINE_FILE, "r");

    if (baseline == NULL) {
        printf("Could not open %s. Use \"save\" first.\n", BASELINE_FILE);
        return 2;
    }

    while (fgets(line, sizeof(line), baseline) != NULL) {
        char *old_hash = line;
        char *name;
        int result;

        line[strcspn(line, "\r\n")] = '\0';

        /* A good line has 64 hash characters, two spaces, then a name. */
        if (strspn(line, "0123456789abcdef") != HASH_TEXT
            || strncmp(line + HASH_TEXT, "  ", 2) != 0
            || line[HASH_TEXT + 2] == '\0') {
            printf("ERROR    damaged line in %s\n", BASELINE_FILE);
            errors++;
            continue;
        }

        /* Cut the line into two strings: the hash and the name. */
        line[HASH_TEXT] = '\0';
        name = line + HASH_TEXT + 2;

        result = hash_file(name, new_hash);
        if (result == FILE_MISSING) {
            printf("MISSING  %s\n", name);
            missing++;
        } else if (result == FILE_ERROR) {
            printf("ERROR    could not read %s\n", name);
            errors++;
        } else if (strcmp(old_hash, new_hash) == 0) {
            printf("OK       %s\n", name);
            same++;
        } else {
            printf("CHANGED  %s\n", name);
            changed++;
        }
    }
    if (ferror(baseline)) {
        printf("ERROR    could not read all of %s\n", BASELINE_FILE);
        errors++;
    }
    fclose(baseline);

    if (same + changed + missing + errors == 0) {
        printf("%s is empty. Use \"save\" first.\n", BASELINE_FILE);
        return 2;
    }

    printf("\nOK: %d  Changed: %d  Missing: %d  Errors: %d\n",
           same, changed, missing, errors);

    if (errors > 0) return 2;
    if (changed + missing > 0) return 1;
    return 0;
}

/* argc is the number of words typed, and argv holds the words themselves. */
int main(int argc, char *argv[])
{
    if (argc >= 3 && strcmp(argv[1], "save") == 0) {
        /* Skip the program name and "save". The rest are file names. */
        return save_baseline(argc - 2, argv + 2);
    }
    if (argc == 2 && strcmp(argv[1], "check") == 0) {
        return check_baseline();
    }

    printf("How to use it:\n");
    printf("  file_checker save FILE [MORE FILES]   remember these files\n");
    printf("  file_checker check                    see if they changed\n");
    return 2;
}
