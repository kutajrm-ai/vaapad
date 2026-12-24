# Reuse the VAAPAD workflow

`ci.yml` mirrors `.github/workflows/ci.yml`: a Python test/build matrix and an
Ubuntu live-scanner/security job. See [CI scope, results and blockers](../../docs/ci.md).

To reuse it in another toolkit checkout, use GitHub's authenticated web editor to create
`.github/workflows/ci.yml` with the contents of this template and commit it to
`main`, or use a Git credential authorized for workflow changes:

```bash
mkdir -p .github/workflows
cp examples/github-actions/ci.yml .github/workflows/ci.yml
git add .github/workflows/ci.yml
git commit -m "Enable VAAPAD CI"
git push
```

The CLI credential can be granted the additional scope through GitHub's normal
authorization flow if desired. Do not paste tokens into commands or source files.
The scanner job installs checksum-pinned native tools, pins the Semgrep release,
runs real synthetic tests and scans code, history and installed Python dependencies.
It does not suppress scanner/tooling advisories or publish raw finding reports.

The template pins checkout and setup-python to verified commits and grants only
read access to repository contents. Dependabot is configured to maintain active
Actions workflows after activation.
