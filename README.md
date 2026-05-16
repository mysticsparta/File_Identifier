# File_Identifier
Identify any file by its raw bytes — magic numbers, metadata, hashes, and entropy. No dependencies, works on Windows and Linux.

Before running `FileIdentifier.py`:

1. Download the signature database ZIP file.
2. Extract the archive.
3. Place `file_sigs.json` in the same folder as `FileIdentifier.py`.

## Download Signature Database

[GCK File Signature Table](https://www.garykessler.net/software/FileSigs.zip)

## Folder Structure

```text
project-folder/
│
├── FileIdentifier.py
├── file_sigs.json
└── README.md
