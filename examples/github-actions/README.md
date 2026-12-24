# Activate hosted CI

`ci.yml` is a tested-command template for the repository's Python test/build
matrix. It is stored here because the GitHub CLI token used to publish the initial
repository lacks the `workflow` scope. No hosted CI results are claimed.

To activate it, use GitHub's authenticated web editor to create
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
The template pins checkout and setup-python to verified commits and grants only
read access to repository contents. Dependabot is configured to maintain active
Actions workflows after activation.
