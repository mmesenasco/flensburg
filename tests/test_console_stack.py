from pathlib import Path

import yaml

STACK = Path(__file__).resolve().parents[1] / "examples" / "console-stack.yaml"


def test_stack_references_are_consistent():
    stack = yaml.safe_load(STACK.read_text())
    service = stack["services"]["console"]
    used = {s["source"] for s in service["secrets"]}
    assert used == set(stack["secrets"])
    assert all(stack["secrets"][name]["external"] for name in used)
    assert {c["source"] for c in service["configs"]} == set(stack["configs"])
    # Secret names are the file names the example configuration points to.
    example = (STACK.parent / "console.yaml").read_text()
    for s in service["secrets"]:
        assert f"/run/secrets/{s['target']}" in example
    assert "${FLENSBURG_CONSOLE_TAG:-edge}" in service["image"]


def test_stack_keeps_nothing_secret():
    text = STACK.read_text().lower()
    assert "begin" not in text and "password" not in text


def test_stack_is_pinned_to_a_node():
    stack = yaml.safe_load(STACK.read_text())
    constraints = stack["services"]["console"]["deploy"]["placement"]["constraints"]
    assert any(c.startswith("node.hostname ==") for c in constraints)


def test_stack_mounts_a_writable_tmp():
    # docker stack deploy ignores the "tmpfs:" service key; only a mount of type tmpfs works.
    service = yaml.safe_load(STACK.read_text())["services"]["console"]
    assert "tmpfs" not in service
    assert {"type": "tmpfs", "target": "/tmp", "tmpfs": {"size": 67108864}} in service["volumes"]
