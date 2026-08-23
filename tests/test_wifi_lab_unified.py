#!/usr/bin/env python3
import json
from pathlib import Path

import wifi_lab_unified as lab


def main() -> None:
    fixture = Path(__file__).resolve().parents[1] / "examples" / "wifi_audit_fixture.json"
    networks = lab.load_networks(fixture)
    assert len(networks) == 4
    findings = lab.audit_findings(networks)
    codes = {item.code for item in findings}
    assert "OPEN_NETWORK" in codes
    assert "WEP_NETWORK" in codes
    simulation = lab.simulate(networks)
    assert simulation["network_packets_sent"] is False
    assert simulation["secrets_included"] is False
    assert len(simulation["blocked_actions"]) >= 8
    assert all(record["status"] in {"simulated", "finding", "not_attempted"} for record in simulation["records"])

    weak = lab.audit_passphrase("password123", "Home")
    assert weak["strength"] == "ضعيفة"
    assert weak["secret_included"] is False
    assert any(item["code"] == "COMMON_PATTERN" for item in weak["findings"])

    generated = lab.generate_password(24)
    assert len(generated) == 24
    assert any(char.islower() for char in generated)
    assert any(char.isupper() for char in generated)
    assert any(char.isdigit() for char in generated)
    assert any(not char.isalnum() for char in generated)

    try:
        lab.generate_password(8)
    except ValueError:
        pass
    else:
        raise AssertionError("invalid generation length must fail")

    print(json.dumps({"status": "ok", "checks": 12}, ensure_ascii=False))


if __name__ == "__main__":
    main()
