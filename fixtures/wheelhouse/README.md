# Offline wheels for Python 3.12 Linux containers

All seven wheels carry the exact `py3-none-any` tag in both their filenames and metadata. The filenames and hashes were checked against the corresponding PyPI releases.

- [Exact versions and pip hashes](requirements-py312-linux.txt)
- [Archive checksums](SHA256SUMS)

In this directory, run `sha256sum -c SHA256SUMS` to verify each file. The Python dependencies used on the host belong to Taster's package metadata.

The peppercorn wheel is sampleproject's declared runtime dependency. The distribution includes its original license.
