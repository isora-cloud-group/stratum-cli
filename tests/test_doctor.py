"""
Unit tests for Stratum CLI System Doctor (`stratum doctor`).
Covers NPM_ADMIN_BIND IP validation, port-binding audit, network isolation,
bay reconciliation, host route collisions, daemon `/28` pool, and workload profile exclusivity.
"""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

from stratum_cli.commands.doctor import (
    check_daemon_pool_config,
    check_host_route_collisions,
    detect_profile_conflicts,
    evaluate_container_port_bindings,
    is_allowed_admin_bind_ip,
    run_diagnostics,
)


class TestDoctorDiagnostics(unittest.TestCase):
    """Validates binary PASS/WARN/FAIL security auditing rules in stratum doctor."""

    def test_npm_admin_bind_ip_validation(self):
        self.assertTrue(is_allowed_admin_bind_ip("127.0.0.1"))
        self.assertTrue(is_allowed_admin_bind_ip("127.0.0.5"))
        self.assertTrue(is_allowed_admin_bind_ip("::1"))
        self.assertTrue(is_allowed_admin_bind_ip("[::1]"))
        self.assertTrue(is_allowed_admin_bind_ip("100.64.10.5"))
        self.assertTrue(is_allowed_admin_bind_ip("100.127.255.254"))

        for bad_ip in ("0.0.0.0", "::", "", "192.168.1.10", "10.0.0.1", "100.128.0.1", "8.8.8.8", "invalid"):
            self.assertFalse(is_allowed_admin_bind_ip(bad_ip), f"Should reject {bad_ip}")

    def test_evaluate_container_port_bindings_npm_and_test(self):
        npm_public = [{
            "Name": "/stratum-gateway-npm",
            "Config": {"Image": "jc21/nginx-proxy-manager:2.12.3", "Labels": {"stratum.role": "npm"}},
            "NetworkSettings": {"Ports": {"81/tcp": [{"HostIp": "0.0.0.0", "HostPort": "81"}]}},
        }]
        self.assertTrue(any(s == "FAIL" for s, _ in evaluate_container_port_bindings(npm_public, npm_env_bind="0.0.0.0")))

        npm_ts = [{
            "Name": "/stratum-gateway-npm",
            "Config": {"Image": "jc21/nginx-proxy-manager:2.12.3", "Labels": {"stratum.role": "npm"}},
            "NetworkSettings": {"Ports": {"81/tcp": [{"HostIp": "100.64.10.5", "HostPort": "81"}]}},
        }]
        self.assertFalse(any(s == "FAIL" for s, _ in evaluate_container_port_bindings(npm_ts, npm_env_bind="100.64.10.5")))

        # App outside test profile publishing port -> FAIL
        app_prod_port = [{
            "Name": "/stratum-app-laravel",
            "Config": {"Image": "stratum-laravel:1.0", "Labels": {"stratum.mode": "delegated"}},
            "NetworkSettings": {"Ports": {"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}]}},
        }]
        self.assertTrue(any(s == "FAIL" for s, _ in evaluate_container_port_bindings(app_prod_port)))

        # App in test profile on 127.0.0.1 -> PASS
        app_test = [{
            "Name": "/stratum-app-laravel-test",
            "Config": {"Image": "stratum-laravel:1.0", "Labels": {"stratum.mode": "test"}},
            "NetworkSettings": {"Ports": {"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}]}},
        }]
        res_test = evaluate_container_port_bindings(app_test)
        self.assertFalse(any(s in ("FAIL", "WARN") for s, _ in res_test))

        # App in test profile on non-loopback LAN IP -> WARN
        app_test_lan = [{
            "Name": "/stratum-app-laravel-test",
            "Config": {"Image": "stratum-laravel:1.0", "Labels": {"stratum.mode": "test"}},
            "NetworkSettings": {"Ports": {"80/tcp": [{"HostIp": "192.168.1.50", "HostPort": "8080"}]}},
        }]
        self.assertTrue(any(s == "WARN" for s, _ in evaluate_container_port_bindings(app_test_lan)))

    def test_detect_profile_conflicts(self):
        # Retired profiles rejected
        self.assertTrue(detect_profile_conflicts({".env": ["multi-org"]}, []))
        self.assertTrue(detect_profile_conflicts({".env": ["unique-org"]}, []))
        self.assertTrue(detect_profile_conflicts({".env": ["standalone"]}, []))
        self.assertTrue(detect_profile_conflicts({".env": ["all"]}, []))

        # Conflicting exclusive modes in .env rejected
        self.assertTrue(detect_profile_conflicts({".env": ["delegated", "isolated"]}, []))
        self.assertTrue(detect_profile_conflicts({".env": ["isolated", "test"]}, []))

        # Valid single mode + worker/mode-worker/outbound allowed
        self.assertEqual(detect_profile_conflicts({".env": ["delegated", "worker", "outbound"]}, []), [])
        self.assertEqual(detect_profile_conflicts({".env": ["delegated", "delegated-worker", "outbound"]}, []), [])
        self.assertTrue(detect_profile_conflicts({".env": ["delegated", "isolated-worker"]}, []))
        self.assertEqual(
            detect_profile_conflicts(
                {".env": ["test", "test-worker"]},
                [
                    {"Name": "/app-test", "Config": {"Labels": {"com.docker.compose.project": "stratum-laravel", "stratum.mode": "test"}}},
                    {"Name": "/worker-dedicated", "Config": {"Labels": {"com.docker.compose.project": "stratum-laravel", "stratum.role": "worker"}}},
                ],
            ),
            [],
        )

        # Different projects using different modes -> VALID
        c_diff = [
            {"Name": "/app-python", "Config": {"Labels": {"com.docker.compose.project": "stratum-python", "stratum.mode": "delegated"}}},
            {"Name": "/app-overleaf", "Config": {"Labels": {"com.docker.compose.project": "stratum-overleaf", "stratum.mode": "isolated"}}},
        ]
        self.assertEqual(detect_profile_conflicts({}, c_diff), [])

        # Same project mixing delegated + isolated -> CONFLICT
        c_same_mix = [
            {"Name": "/app-web", "Config": {"Labels": {"com.docker.compose.project": "stratum-laravel", "stratum.mode": "delegated"}}},
            {"Name": "/app-worker", "Config": {"Labels": {"com.docker.compose.project": "stratum-laravel", "stratum.mode": "isolated"}}},
        ]
        self.assertTrue(detect_profile_conflicts({}, c_same_mix))

    def test_host_route_collisions_and_daemon_pool_check(self):
        clean_res = check_host_route_collisions("default via 192.168.1.1 dev eth0\n192.168.1.0/24 dev eth0\n", ["172.17.0.0/16"])
        self.assertEqual(clean_res[0][0], "PASS")

        overlap_res = check_host_route_collisions("10.200.0.0/16 via 10.0.0.1 dev tun0\n", [])
        self.assertEqual(overlap_res[0][0], "WARN")

        with tempfile.TemporaryDirectory() as tmp_dir:
            daemon_file = Path(tmp_dir) / "daemon.json"
            daemon_file.write_text(json.dumps({
                "default-address-pools": [{"base": "10.200.0.0/16", "size": 28}],
                "live-restore": True,
            }), encoding="utf-8")
            with patch("stratum_cli.commands.doctor.sys.platform", "linux"), \
                 patch("stratum_cli.commands.doctor.os.name", "posix"):
                stat, _ = check_daemon_pool_config(daemon_file)
            self.assertEqual(stat, "PASS")

    def test_run_diagnostics_bay_integrity_and_reconcile(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            (root / "dmz").mkdir()
            (root / "dmz" / "docker-compose.yml").write_text("services: {}", encoding="utf-8")
            (root / "database").mkdir()
            (root / "database" / "docker-compose.yml").write_text("services: {}", encoding="utf-8")
            (root / "gateway").mkdir()
            gw_env = root / "gateway" / ".env"
            gw_env.write_text("NPM_ADMIN_BIND=127.0.0.1\n", encoding="utf-8")
            if os.name != "nt":
                os.chmod(gw_env, 0o600)
            bk_dir = root / "backups"
            bk_dir.mkdir()

            net_names = "stratum_dmz\nstratum_database_internal\nstratum_acme_ingress\nstratum_tunnel\nstratum_npm_admin_local\n"
            nets_json = json.dumps([
                {"Name": "stratum_dmz", "Internal": True, "Labels": {"stratum.role": "dmz"}, "IPAM": {"Config": [{"Subnet": "10.201.0.0/26"}]}, "Containers": {"g2": {"Name": "stratum-gateway-npm"}}},
                {"Name": "stratum_database_internal", "Internal": True, "Labels": {"stratum.role": "blind"}, "IPAM": {"Config": [{"Subnet": "10.201.0.192/28"}]}, "Containers": {}},
                {"Name": "stratum_acme_ingress", "Internal": True, "Labels": {"stratum.role": "bay"}, "IPAM": {"Config": [{"Subnet": "10.200.0.0/28"}]}, "Containers": {"t1": {"Name": "stratum-tunnel-acme"}, "g2": {"Name": "stratum-gateway-npm"}}},
                {"Name": "stratum_tunnel", "Internal": False, "Options": {"com.docker.network.bridge.enable_icc": "false"}, "IPAM": {"Config": [{"Subnet": "10.201.0.64/26"}]}, "Containers": {"t1": {"Name": "stratum-tunnel-acme"}}},
                {"Name": "stratum_npm_admin_local", "Internal": False, "Options": {"com.docker.network.bridge.enable_icc": "false", "com.docker.network.bridge.enable_ip_masquerade": "false"}, "IPAM": {"Config": [{"Subnet": "10.201.0.208/28"}]}, "Containers": {"g2": {"Name": "stratum-gateway-npm"}}},
            ])
            ps_ids = "t1\ng2\n"
            containers_json = json.dumps([
                {"Name": "/stratum-tunnel-acme", "Config": {"Image": "cloudflare/cloudflared:2026.2.0", "Labels": {"stratum.role": "tunnel-agent"}}, "NetworkSettings": {"Ports": {}}},
                {"Name": "/stratum-gateway-npm", "Config": {"Image": "jc21/nginx-proxy-manager:2.12.3", "Labels": {"stratum.role": "npm"}}, "NetworkSettings": {"Ports": {"81/tcp": [{"HostIp": "127.0.0.1", "HostPort": "81"}]}}},
            ])

            with patch("stratum_cli.commands.doctor.is_docker_available", return_value=True), \
                 patch("stratum_cli.commands.doctor.resolve_stratum_root_with_source", return_value=(root, "test")), \
                 patch("stratum_cli.commands.doctor.get_active_config_file", return_value=None), \
                 patch("stratum_cli.commands.doctor.get_backup_dir", return_value=bk_dir), \
                 patch("stratum_cli.commands.doctor.exec_in_container", return_value=(2, "", "")), \
                 patch("stratum_cli.commands.doctor.subprocess.run") as mock_sub:
                mock_sub.side_effect = [
                    MagicMock(returncode=0, stdout=net_names, stderr=""),
                    MagicMock(returncode=0, stdout=nets_json, stderr=""),
                    MagicMock(returncode=0, stdout=ps_ids, stderr=""),
                    MagicMock(returncode=0, stdout=containers_json, stderr=""),
                ]
                buf = io.StringIO()
                with redirect_stdout(buf):
                    run_diagnostics(live_probes=False)
                out = buf.getvalue()
                self.assertIn("Bay 'stratum_acme_ingress' verified intact", out)
                self.assertIn("0 failed", out)


if __name__ == "__main__":
    unittest.main()
