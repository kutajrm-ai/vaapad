# Security policy

VAAPAD reviews source files and produces potentially sensitive findings. Run it
only on repositories you own or are authorized to assess. Use synthetic data.
Do not publish reports that identify secrets, private infrastructure or customers.
The Python core does not upload code or ask for credentials. `vpad audit` can
invoke separately installed scanners; dependency checks disclose dependency
metadata to advisory services only with `--allow-network`. See
[scanner privacy and boundaries](docs/scanners.md). This is not an OS sandbox.

For security issues in this toolkit, use GitHub's private vulnerability reporting
feature if enabled, or contact the maintainer privately using their verified
GitHub profile. Do not post credentials, exploit details or private reports in a
public issue. There is no guaranteed response time or bug bounty.

Only the current 0.3 series is supported at this early stage. The scanners have
false positives and false negatives. The supplied workflows depend on the host
assistant, its tools, permissions and correct human review. An evidence gate
validates assertions supplied to it; it is not independent verification.

If a credential is exposed, preserve redacted evidence and revoke/rotate it with
the responsible service owner. Removing a file or rewriting Git history does not
revoke a credential. VAAPAD never rotates secrets automatically.
