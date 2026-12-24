"""Load versioned workflow assets without network access."""

import json
from importlib.resources import files


def asset(name):
    return files("vpad").joinpath("data", name).read_text(encoding="utf-8")


def controls():
    return json.loads(asset("controls.json"))


def modes():
    return json.loads(asset("modes.json"))


ALIASES = {"UIUX": "UI UX", "UX": "UI UX", "UI": "UI UX", "FIBE": "BE",
           "BACKEND": "BE", "FRONTEND": "FE", "SECURITY": "SEC", "TEST": "QA"}


def mode_name(value):
    value = " ".join(value.upper().replace("_", " ").split())
    value = ALIASES.get(value, value)
    if value not in modes():
        raise ValueError(f"Unknown mode: {value}. Run vpad list.")
    return value


def brief(mode, style="preserve"):
    mode = mode_name(mode)
    spec = modes()[mode]
    selected = [c for c in controls() if c["domain"] in spec["domains"]]
    lines = [asset("protocol.md"), f"\n# VPAD {mode}: {spec['title']}",
             f"\nIntent: {spec['intent']}", f"\nDesign style: {style}.",
             "\n" + asset(f"design-{style}.md"), "\n## Deliverables"]
    lines.extend(f"- {item}" for item in spec["deliverables"])
    profiles = json.loads(asset('agents.json'))
    if mode in profiles:
        profile = profiles[mode]
        lines += ["\n## Role execution", *[f"{i}. {step}" for i, step in enumerate(profile['steps'], 1)],
                  "\nRequired artifacts: " + ', '.join(profile['artifacts']),
                  "Required verifications: " + ', '.join(profile['verifications']),
                  "Prepare with vpad run; execute in the host assistant; verify with vpad verify-run."]
    else:
        lines.append("\nALL prepares each of the 16 roles as assessment-only sessions; every child must be verified.")
    lines.append("\n## Applicable starting checks")
    lines.extend(f"- {c['id']} [{c['priority']}] {c['title']} — Verify: {c['verify']}" for c in selected)
    lines.append("\nRecord applicability, evidence, owner, fix, test and remaining risk for each check. "
                 "Do not treat these checks as exhaustive or claim certification.")
    return "\n".join(lines) + "\n"
