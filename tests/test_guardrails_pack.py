from pathlib import Path

from octagon.adapters.guardrails.runtime import GuardrailsAdapter


def test_default_policy_pack_exists():
    pack = Path("configs/policy-packs/default")
    assert (pack / "config.yml").is_file()
    assert (pack / "rails.co").is_file()


def test_adapter_reports_unavailable_without_nemoguardrails(monkeypatch):
    adapter = GuardrailsAdapter(config_path="configs/policy-packs/default")

    import builtins

    real_import = builtins.__import__

    def guarded_import(name, *args, **kwargs):
        if name.startswith("nemoguardrails"):
            raise ImportError("blocked for test")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", guarded_import)
    assert adapter.available() is False
