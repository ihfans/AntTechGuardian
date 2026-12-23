# Lockfile injection fixtures

Every file in this directory is synthetic. Package names, hashes, commits and
hosts are invented (`example.invalid` never resolves), and nothing here was
produced by a package manager or taken from a real attack.

Each directory holds one lockfile in which most entries were tampered with.
The entry called `clean` is untouched and must give no finding. The expected
findings are listed in `cmd/antguard/scan_integrity_test.go`.

| Entry | Change |
| --- | --- |
| `host`, `userinfo`, `lookalike`, `archive`, `redirect`, `tarball` | the file comes from a host that is not a registry |
| `git`, `branch` | the source is a git repository, pinned or not |
| `http` | the registry is contacted without encryption |
| `nohash`, `badhash`, `weak` | the hash is missing or not usable |
| `index` | the entry names a registry that is not configured |
| `other`, `oldversion` | the file belongs to another package or version |
