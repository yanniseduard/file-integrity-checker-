# File integrity checker

A small C program that tells you when a file has been changed or is missing. It is a beginner cybersecurity project.

It saves a fingerprint of each file you choose. Later, it makes the fingerprints again and compares them. It only reads your files, and the only file it writes is `baseline.txt`.

## Build

You need a C compiler. These commands use GCC. Open a terminal in this folder.

On Windows:

```
gcc -Wall -Wextra file_checker.c sha256.c -o file_checker.exe
```

On Linux or macOS:

```
gcc -Wall -Wextra file_checker.c sha256.c -o file_checker
```

Both `.c` files are needed, because the program is split into two parts.

## Try it

These commands are for Windows PowerShell. On Linux or macOS, write `./file_checker` instead of `.\file_checker.exe`.

1. Make a test file and save its fingerprint:

   ```
   echo "hello" > notes.txt
   .\file_checker.exe save notes.txt README.md
   ```

2. Change the test file, then check:

   ```
   echo "one more line" >> notes.txt
   .\file_checker.exe check
   ```

The result:

```
CHANGED  notes.txt
OK       README.md

OK: 1  Changed: 1  Missing: 0  Errors: 0
```

Good to know:

- Put quotes around names with spaces: `save "my notes.txt"`.
- `save` replaces the old list, so name every file you want to watch each time.
- Run `check` from the same folder where you ran `save`.

## The files

| File | What it does |
| --- | --- |
| `file_checker.c` | The main program. Start reading here. |
| `sha256.c` | Makes the fingerprints. The hardest part, so read it last. |
| `sha256.h` | Lists what `sha256.c` offers to the main program. |

## The security ideas behind it

- **A hash is a fingerprint.** SHA-256 turns a file of any size into 64 characters. Changing even one letter gives a completely different result.
- **Hashes work one way.** Nobody knows a practical way to make a different file with the same SHA-256 hash, so an attacker cannot hide a change that way.
- **Defenders use this idea.** Security tools such as Tripwire watch important system files like this, and download pages often list a SHA-256 hash so you can check the file you received.
- **The baseline must be protected.** Someone who can change your files and `baseline.txt` can hide the change. Keep a copy somewhere else, such as on a USB stick.

## Check it against Windows

PowerShell can make the same hash. Compare it with the line in `baseline.txt`. PowerShell shows capital letters, but the value is the same.

```
Get-FileHash notes.txt
```

## Limits

- It tells you that a file changed, not what changed or who did it.
- It only checks when you run it.
- It does not notice new files.
- It can watch up to 100 files, and you must name them one by one, not as a folder.

## Ideas for next steps

1. Print the date and time of each check.
2. Add an `add` command that adds a file without replacing the list.
3. Save the results of each check to a log file.
4. Watch every file in a folder.
