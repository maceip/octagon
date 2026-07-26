from pathlib import Path

import yaml


def test_cloud_compose_does_not_publish_aig_8088():
    doc = yaml.safe_load(Path("deploy/docker-compose.cloud.yml").read_text(encoding="utf-8"))
    services = doc.get("services") or {}
    aig = services.get("aig-webserver") or {}
    ports = aig.get("ports") or []
    assert ports == [], f"aig-webserver must not publish host ports, found {ports}"
    # octagon-api may publish 8787; ensure no service maps host 8088
    for name, svc in services.items():
        for binding in svc.get("ports") or []:
            text = str(binding)
            assert "8088" not in text.split(":")[0], f"{name} publishes 8088: {binding}"


def test_aig_overlay_binds_localhost_only():
    doc = yaml.safe_load(Path("deploy/docker-compose.aig.yml").read_text(encoding="utf-8"))
    ports = (doc.get("services") or {}).get("aig-webserver", {}).get("ports") or []
    assert ports, "laptop AIG overlay should expose localhost-only debug port"
    assert any(str(p).startswith("127.0.0.1:8088") for p in ports)


def test_aig_images_pinned_by_digest():
    for path in (
        Path("deploy/docker-compose.cloud.yml"),
        Path("deploy/docker-compose.aig.yml"),
        Path("third_party/pins.env"),
    ):
        text = path.read_text(encoding="utf-8")
        assert "sha256:" in text, f"{path} missing digest pin"
