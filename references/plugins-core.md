# Retired Claude Plugin Bundle

`repo-harness` no longer installs or recommends legacy Claude marketplace plugin bundles during setup.

Global host setup:

```bash
npx -y -p repo-harness@latest rh install
```

Repository adoption:

```bash
npx -y -p repo-harness@latest rh init
```

New repository structure presets route through `repo-harness-setup` (`assets/skills/repo-harness-setup/references/scaffold.md`).
