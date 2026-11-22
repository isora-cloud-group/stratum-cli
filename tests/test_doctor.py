"""
Unit tests for Stratum CLI System Doctor (`stratum doctor`).
Covers NPM_ADMIN_BIND IP validation, port-binding audit, network isolation,
engine confinement, incompatible profile detection, and live probes.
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
    detect_profile_conflicts,
    evaluate_container_port_bindings,
    is_allowed_admin_bind_ip,
    run_diagnostics,
)


class TestDoctorDiagnostics(unittest.TestCase):
    """Validates binary PASS/FAIL security auditing rules in stratum doctor."""

    def test_npm_admin_bind_ip_validation(self):
        # Allowed: loopback & Tailscale CGNAT 100.64.0.0/10
        self.assertTrue(is_allowed_admin_bind_ip("127.0.0.1"))
        self.assertTrue(is_allowed_admin_bind_ip("127.0.0.5"))
        self.assertTrue(is_allowed_admin_bind_ip("::1"))
        self.assertTrue(is_allowed_admin_bind_ip("[::1]"))
        self.assertTrue(is_allowed_admin_bind_ip("100.64.10.5"))
        self.assertTrue(is_allowed_admin_bind_ip("100.127.255.254"))

        # Rejected: 0.0.0.0, ::, LAN, public, outside CGNAT
        for bad_ip in ("0.0.0.0", "::", "", "192.168.1.10", "10.0.0.1", "100.128.0.1", "8.8.8.8", "invalid"):
            self.assertFalse(is_allowed_admin_bind_ip(bad_ip), f"Should reject {bad_ip}")

    def test_evaluate_container_port_bindings_npm_and_standalone(self):
        # NPM on 0.0.0.0 -> FAIL
        npm_public = [{
            "Name": "/stratum-gateway-npm",
            "Config": {"Image": "jc21/nginx-proxy-manager:2.12.3", "Labels": {}},
            "NetworkSettings": {"Ports": {"81/tcp": [{"HostIp": "0.0.0.0", "HostPort": "81"}]}},
        }]
        res_bad = evaluate_container_port_bindings(npm_public, npm_env_bind="0.0.0.0")
        self.assertTrue(any(s == "FAIL" for s, _ in res_bad))

        # NPM on Tailscale CGNAT 100.64.10.5 -> PASS
        npm_ts = [{
            "Name": "/stratum-gateway-npm",
            "Config": {"Image": "jc21/nginx-proxy-manager:2.12.3", "Labels": {}},
            "NetworkSettings": {"Ports": {"81/tcp": [{"HostIp": "100.64.10.5", "HostPort": "81"}]}},
        }]
        res_ts = evaluate_container_port_bindings(npm_ts, npm_env_bind="100.64.10.5")
        self.assertFalse(any(s == "FAIL" for s, _ in res_ts))

        # NPM on 127.0.0.1 -> PASS
        res_lo = evaluate_container_port_bindings([], npm_env_bind="127.0.0.1")
        self.assertFalse(any(s == "FAIL" for s, _ in res_lo))

        # App on 127.0.0.1 OUTSIDE standalone -> FAIL
        app_prod_port = [{
            "Name": "/stratum-app-laravel",
            "Config": {"Image": "stratum-laravel:1.0", "Labels": {"com.stratum-core.scenario": "unique-org"}},
            "NetworkSettings": {"Ports": {"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}]}},
        }]
        self.assertTrue(any(s == "FAIL" for s, _ in evaluate_container_port_bindings(app_prod_port)))

        # App on 127.0.0.1 INSIDE standalone -> PASS
        app_standalone = [{
            "Name": "/stratum-app-laravel-standalone",
            "Config": {"Image": "stratum-laravel:1.0", "Labels": {"com.stratum-core.scenario": "standalone"}},
            "NetworkSettings": {"Ports": {"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}]}},
        }]
        self.assertFalse(any(s == "FAIL" for s, _ in evaluate_container_port_bindings(app_standalone)))

    def test_detect_profile_conflicts(self):
        # COMPOSE_PROFILES conflicts
        self.assertTrue(detect_profile_conflicts({".env": ["multi-org", "unique-org"]}, []))
        self.assertTrue(detect_profile_conflicts({".env": ["unique-org", "unique-org-dedicated"]}, []))
        self.assertTrue(detect_profile_conflicts({".env": ["standalone", "unique-org"]}, []))
        self.assertTrue(detect_profile_conflicts({".env": ["all"]}, []))

        # Simultaneous containers: multi-org + unique-org -> conflict
        c_mix = [
            {"Name": "/stratum-gateway-cloudflared", "Config": {"Labels": {"com.stratum-core.scenario": "unique-org", "com.stratum-core.role": "edge-tunnel"}}},
            {"Name": "/stratum-org-acme-nginx", "Config": {"Labels": {"com.stratum-core.scenario": "multi-org"}}},
        ]
        self.assertTrue(detect_profile_conflicts({}, c_mix))

        # Simultaneous containers: unique-org gateway + unique-org-dedicated workload -> VALID (0 conflicts)
        c_valid_ded = [
            {"Name": "/stratum-gateway-cloudflared", "Config": {"Labels": {"com.stratum-core.scenario": "unique-org", "com.stratum-core.role": "edge-tunnel"}}},
            {"Name": "/stratum-app-overleaf", "Config": {"Labels": {"com.docker.compose.project": "stratum-overleaf", "com.stratum-core.scenario": "unique-org-dedicated"}}},
        ]
        self.assertEqual(detect_profile_conflicts({}, c_valid_ded), [])

        # Mixed architecture across DIFFERENT projects (App A unique-org + App B unique-org-dedicated) -> VALID
        c_diff_projects = [
            {"Name": "/stratum-app-python", "Config": {"Labels": {"com.docker.compose.project": "stratum-python", "com.stratum-core.scenario": "unique-org"}}},
            {"Name": "/stratum-app-overleaf", "Config": {"Labels": {"com.docker.compose.project": "stratum-overleaf", "com.stratum-core.scenario": "unique-org-dedicated"}}},
        ]
        self.assertEqual(detect_profile_conflicts({}, c_diff_projects), [])

        # Mixed architecture across DIFFERENT multi-org projects -> VALID
        c_diff_multi = [
            {"Name": "/stratum-app-acme-python", "Config": {"Labels": {"com.docker.compose.project": "stratum-python", "com.stratum-core.scenario": "multi-org"}}},
            {"Name": "/stratum-app-acme-overleaf", "Config": {"Labels": {"com.docker.compose.project": "stratum-overleaf", "com.stratum-core.scenario": "multi-org-dedicated"}}},
        ]
        self.assertEqual(detect_profile_conflicts({}, c_diff_multi), [])

        # Same project mixing unique-org + unique-org-dedicated -> CONFLICT
        c_same_project_mix = [
            {"Name": "/stratum-app-laravel", "Config": {"Labels": {"com.docker.compose.project": "stratum-laravel", "com.stratum-core.scenario": "unique-org"}}},
            {"Name": "/stratum-app-laravel-worker", "Config": {"Labels": {"com.docker.compose.project": "stratum-laravel", "com.stratum-core.scenario": "unique-org-dedicated"}}},
        ]
        self.assertTrue(detect_profile_conflicts({}, c_same_project_mix))

        # Same project mixing multi-org + multi-org-dedicated -> CONFLICT
        c_same_multi_mix = [
            {"Name": "/stratum-app-nextcloud", "Config": {"Labels": {"com.docker.compose.project": "stratum-nextcloud", "com.stratum-core.scenario": "multi-org"}}},
            {"Name": "/stratum-app-nextcloud-cron", "Config": {"Labels": {"com.docker.compose.project": "stratum-nextcloud", "com.stratum-core.scenario": "multi-org-dedicated"}}},
        ]
        self.assertTrue(detect_profile_conflicts({}, c_same_multi_mix))

        # Standalone + prod container -> conflict
        c_st_prod = [
            {"Name": "/stratum-app-laravel-standalone", "Config": {"Labels": {"com.stratum-core.scenario": "standalone"}}},
            {"Name": "/stratum-dmz-anchor", "Config": {"Labels": {}}},
        ]
        self.assertTrue(detect_profile_conflicts({}, c_st_prod))

    def test_run_diagnostics_fails_on_engine_in_dmz_and_passes_clean_topology(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            (root / "dmz").mkdir()
            (root / "dmz" / "docker-compose.yml").write_text("services: {}", encoding="utf-8")
            (root / "database").mkdir()
            (root / "database" / "docker-compose.yml").write_text("services: {}", encoding="utf-8")
            (root / "gateway").mkdir()
            gw_env_file = root / "gateway" / ".env"
            gw_env_file.write_text("NPM_ADMIN_BIND=127.0.0.1\n", encoding="utf-8")
            if os.name != "nt":
                os.chmod(gw_env_file, 0o600)
            bk_dir = root / "backups"
            bk_dir.mkdir()

            net_names = "stratum_dmz\nstratum_database_internal\nstratum_gateway_internal\nstratum_applications\nstratum_egress\n"
            bad_nets_json = json.dumps([
                {"Name": "stratum_dmz", "Internal": True, "Containers": {"c1": {"Name": "stratum-database-postgres"}}},
                {"Name": "stratum_database_internal", "Internal": False, "Containers": {}},
                {"Name": "stratum_gateway_internal", "Internal": True, "Containers": {"g1": {"Name": "stratum-gateway-cloudflared"}, "g2": {"Name": "stratum-gateway-npm"}}},
                {"Name": "stratum_applications", "Internal": True, "Containers": {}},
            ])
            egress_json = json.dumps([{
                "Name": "stratum_egress",
                "Internal": False,
                "Options": {"com.docker.network.bridge.enable_icc": "false"},
                "Containers": {"g1": {"Name": "stratum-gateway-cloudflared"}},
            }])
            ps_ids = "c1\ng1\ng2\n"
            containers_json = json.dumps([
                {"Name": "/stratum-database-postgres", "Config": {"Image": "postgres:16-alpine", "Labels": {}}, "NetworkSettings": {"Ports": {}}},
                {"Name": "/stratum-gateway-cloudflared", "Config": {"Image": "cloudflare/cloudflared:2026.2.0", "Labels": {"com.stratum-core.role": "edge-tunnel"}}, "NetworkSettings": {"Ports": {}}},
                {"Name": "/stratum-gateway-npm", "Config": {"Image": "jc21/nginx-proxy-manager:2.12.3", "Labels": {"com.stratum-core.role": "reverse-proxy"}}, "NetworkSettings": {"Ports": {"81/tcp": [{"HostIp": "127.0.0.1", "HostPort": "81"}]}}},
            ])

            with patch("stratum_cli.commands.doctor.is_docker_available", return_value=True), \
                 patch("stratum_cli.commands.doctor.resolve_stratum_root_with_source", return_value=(root, "test")), \
                 patch("stratum_cli.commands.doctor.get_active_config_file", return_value=None), \
                 patch("stratum_cli.commands.doctor.get_backup_dir", return_value=bk_dir), \
                 patch("stratum_cli.commands.doctor.subprocess.run") as mock_sub:
                mock_sub.side_effect = [
                    MagicMock(returncode=0, stdout=net_names, stderr=""),
                    MagicMock(returncode=0, stdout=bad_nets_json, stderr=""),
                    MagicMock(returncode=0, stdout=ps_ids, stderr=""),
                    MagicMock(returncode=0, stdout=containers_json, stderr=""),
                    MagicMock(returncode=0, stdout=egress_json, stderr=""),
                ]
                buf = io.StringIO()
                with redirect_stdout(buf), self.assertRaises(SystemExit) as ctx:
                    run_diagnostics(live_probes=False)
                self.assertEqual(ctx.exception.code, 1)
                self.assertIn("[FAIL]", buf.getvalue())
                self.assertIn("stratum-database-postgres", buf.getvalue())

    def test_run_diagnostics_clean_topology_with_live_probes(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            (root / "dmz").mkdir()
            (root / "dmz" / "docker-compose.yml").write_text("services: {}", encoding="utf-8")
            (root / "database").mkdir()
            (root / "database" / "docker-compose.yml").write_text("services: {}", encoding="utf-8")
            (root / "gateway").mkdir()
            gw_env_file = root / "gateway" / ".env"
            gw_env_file.write_text("NPM_ADMIN_BIND=100.64.10.5\n", encoding="utf-8")
            if os.name != "nt":
                os.chmod(gw_env_file, 0o600)
            bk_dir = root / "backups"
            bk_dir.mkdir()

            net_names = "stratum_dmz\nstratum_database_internal\nstratum_gateway_internal\nstratum_applications\nstratum_egress\n"
            clean_nets_json = json.dumps([
                {"Name": "stratum_dmz", "Internal": True, "Containers": {"g2": {"Name": "stratum-gateway-npm"}}},
                {"Name": "stratum_database_internal", "Internal": True, "Containers": {}},
                {"Name": "stratum_gateway_internal", "Internal": True, "Containers": {"g1": {"Name": "stratum-gateway-cloudflared"}, "g2": {"Name": "stratum-gateway-npm"}}},
                {"Name": "stratum_applications", "Internal": True, "Containers": {"a1": {"Name": "stratum-app-nextcloud"}, "gk": {"Name": "stratum-apps-gatekeeper"}}},
            ])
            egress_json = json.dumps([{
                "Name": "stratum_egress",
                "Internal": False,
                "Options": {"com.docker.network.bridge.enable_icc": "false"},
                "Containers": {"g1": {"Name": "stratum-gateway-cloudflared"}},
            }])
            ps_ids = "g1\ng2\ngk\na1\n"
            containers_json = json.dumps([
                {"Name": "/stratum-gateway-cloudflared", "Config": {"Image": "cloudflare/cloudflared:2026.2.0", "Labels": {"com.stratum-core.role": "edge-tunnel"}}, "NetworkSettings": {"Ports": {}, "Networks": {"stratum_egress": {}, "stratum_gateway_internal": {}}}},
                {"Name": "/stratum-gateway-npm", "Config": {"Image": "jc21/nginx-proxy-manager:2.12.3", "Labels": {"com.stratum-core.role": "reverse-proxy"}}, "NetworkSettings": {"Ports": {"81/tcp": [{"HostIp": "100.64.10.5", "HostPort": "81"}]}, "Networks": {"stratum_dmz": {}, "stratum_gateway_internal": {}}}},
                {"Name": "/stratum-apps-gatekeeper", "Config": {"Image": "nginx:1.28-alpine", "Labels": {"com.stratum-core.role": "apps-gatekeeper"}}, "NetworkSettings": {"Ports": {}, "Networks": {"stratum_dmz": {}, "stratum_applications": {}}}},
                {"Name": "/stratum-app-nextcloud", "Config": {"Image": "stratum-nextcloud:31", "Labels": {"com.stratum-core.scenario": "unique-org"}}, "NetworkSettings": {"Ports": {}, "Networks": {"stratum_applications": {}}}},
            ])

            with patch("stratum_cli.commands.doctor.is_docker_available", return_value=True), \
                 patch("stratum_cli.commands.doctor.resolve_stratum_root_with_source", return_value=(root, "test")), \
                 patch("stratum_cli.commands.doctor.get_active_config_file", return_value=None), \
                 patch("stratum_cli.commands.doctor.get_backup_dir", return_value=bk_dir), \
                 patch("stratum_cli.commands.doctor.is_container_running", return_value=True), \
                 patch("stratum_cli.commands.doctor.exec_in_container") as mock_exec, \
                 patch("stratum_cli.commands.doctor.subprocess.run") as mock_sub:
                mock_sub.side_effect = [
                    MagicMock(returncode=0, stdout=net_names, stderr=""),
                    MagicMock(returncode=0, stdout=clean_nets_json, stderr=""),
                    MagicMock(returncode=0, stdout=ps_ids, stderr=""),
                    MagicMock(returncode=0, stdout=containers_json, stderr=""),
                    MagicMock(returncode=0, stdout=egress_json, stderr=""),
                ]
                # Live probes: 1. app DNS fail (code=2), 2. app->gatekeeper 403, 3. dmz->gatekeeper 400
                mock_exec.side_effect = [
                    (2, "", ""),
                    (0, "403\n", ""),
                    (0, "400\n", ""),
                ]
                buf = io.StringIO()
                with redirect_stdout(buf):
                    run_diagnostics(live_probes=True)
                output = buf.getvalue()
                self.assertIn("[PASS]", output)
                self.assertNotIn("[FAIL]", output)
                self.assertIn("0 failed", output)
                sub_cmds = [call.args[0] for call in mock_sub.call_args_list if call.args]
                self.assertIn(["docker", "container", "inspect", "g1", "g2", "gk", "a1"], sub_cmds)

    def test_npm_admin_bind_env_fallback_and_standalone_local_network(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            (root / "dmz").mkdir()
            (root / "dmz" / "docker-compose.yml").write_text("services: {}", encoding="utf-8")
            (root / "database").mkdir()
            (root / "database" / "docker-compose.yml").write_text("services: {}", encoding="utf-8")
            bk_dir = root / "backups"
            bk_dir.mkdir()

            # 1. No gateway/.env, NPM_ADMIN_BIND=0.0.0.0 in os.environ -> FAIL
            with patch.dict(os.environ, {"NPM_ADMIN_BIND": "0.0.0.0"}, clear=False), \
                 patch("stratum_cli.commands.doctor.is_docker_available", return_value=False), \
                 patch("stratum_cli.commands.doctor.resolve_stratum_root_with_source", return_value=(root, "test")), \
                 patch("stratum_cli.commands.doctor.get_active_config_file", return_value=None), \
                 patch("stratum_cli.commands.doctor.get_backup_dir", return_value=bk_dir):
                buf = io.StringIO()
                with redirect_stdout(buf), self.assertRaises(SystemExit) as ctx:
                    run_diagnostics(live_probes=False)
                self.assertEqual(ctx.exception.code, 1)
                self.assertIn("NPM_ADMIN_BIND='0.0.0.0'", buf.getvalue())

            # 2. stratum_laravel_standalone_local (enable_icc=false, Internal=False) -> PASS
            net_names = "stratum_laravel_standalone_local\n"
            st_net_json = json.dumps([{
                "Name": "stratum_laravel_standalone_local",
                "Internal": False,
                "Options": {"com.docker.network.bridge.enable_icc": "false"},
                "Containers": {},
            }])
            with patch.dict(os.environ, {"NPM_ADMIN_BIND": "127.0.0.1"}, clear=False), \
                 patch("stratum_cli.commands.doctor.is_docker_available", return_value=True), \
                 patch("stratum_cli.commands.doctor.resolve_stratum_root_with_source", return_value=(root, "test")), \
                 patch("stratum_cli.commands.doctor.get_active_config_file", return_value=None), \
                 patch("stratum_cli.commands.doctor.get_backup_dir", return_value=bk_dir), \
                 patch("stratum_cli.commands.doctor.subprocess.run") as mock_sub:
                mock_sub.side_effect = [
                    MagicMock(returncode=0, stdout=net_names, stderr=""),
                    MagicMock(returncode=0, stdout=st_net_json, stderr=""),
                    MagicMock(returncode=0, stdout="", stderr=""),
                ]
                buf2 = io.StringIO()
                with redirect_stdout(buf2):
                    run_diagnostics(live_probes=False)
                out2 = buf2.getvalue()
                self.assertIn("stratum_laravel_standalone_local", out2)
                self.assertIn("0 failed", out2)

    def test_npm_admin_local_bridge_audit(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            (root / "dmz").mkdir()
            (root / "dmz" / "docker-compose.yml").write_text("services: {}", encoding="utf-8")
            (root / "database").mkdir()
            (root / "database" / "docker-compose.yml").write_text("services: {}", encoding="utf-8")
            bk_dir = root / "backups"
            bk_dir.mkdir()

            net_names = "stratum_npm_admin_local\n"
            good_net_json = json.dumps([{
                "Name": "stratum_npm_admin_local",
                "Internal": False,
                "Options": {
                    "com.docker.network.bridge.enable_icc": "false",
                    "com.docker.network.bridge.enable_ip_masquerade": "false",
                },
                "Containers": {"g2": {"Name": "stratum-gateway-npm"}},
            }])
            with patch("stratum_cli.commands.doctor.is_docker_available", return_value=True), \
                 patch("stratum_cli.commands.doctor.resolve_stratum_root_with_source", return_value=(root, "test")), \
                 patch("stratum_cli.commands.doctor.get_active_config_file", return_value=None), \
                 patch("stratum_cli.commands.doctor.get_backup_dir", return_value=bk_dir), \
                 patch("stratum_cli.commands.doctor.subprocess.run") as mock_sub:
                mock_sub.side_effect = [
                    MagicMock(returncode=0, stdout=net_names, stderr=""),
                    MagicMock(returncode=0, stdout=good_net_json, stderr=""),
                    MagicMock(returncode=0, stdout="", stderr=""),
                ]
                buf = io.StringIO()
                with redirect_stdout(buf):
                    run_diagnostics(live_probes=False)
                out = buf.getvalue()
                self.assertIn("stratum_npm_admin_local", out)
                self.assertIn("0 failed", out)

            bad_masq_json = json.dumps([{
                "Name": "stratum_npm_admin_local",
                "Internal": False,
                "Options": {
                    "com.docker.network.bridge.enable_icc": "false",
                    "com.docker.network.bridge.enable_ip_masquerade": "true",
                },
                "Containers": {"g2": {"Name": "stratum-gateway-npm"}},
            }])
            with patch("stratum_cli.commands.doctor.is_docker_available", return_value=True), \
                 patch("stratum_cli.commands.doctor.resolve_stratum_root_with_source", return_value=(root, "test")), \
                 patch("stratum_cli.commands.doctor.get_active_config_file", return_value=None), \
                 patch("stratum_cli.commands.doctor.get_backup_dir", return_value=bk_dir), \
                 patch("stratum_cli.commands.doctor.subprocess.run") as mock_sub:
                mock_sub.side_effect = [
                    MagicMock(returncode=0, stdout=net_names, stderr=""),
                    MagicMock(returncode=0, stdout=bad_masq_json, stderr=""),
                    MagicMock(returncode=0, stdout="", stderr=""),
                ]
                buf_bad = io.StringIO()
                with redirect_stdout(buf_bad), self.assertRaises(SystemExit) as ctx:
                    run_diagnostics(live_probes=False)
                self.assertEqual(ctx.exception.code, 1)
                self.assertIn("enable_ip_masquerade='true'", buf_bad.getvalue())

    def test_unique_org_startup_order_violation_fails(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            (root / "dmz").mkdir()
            (root / "dmz" / "docker-compose.yml").write_text("services: {}", encoding="utf-8")
            (root / "database").mkdir()
            (root / "database" / "docker-compose.yml").write_text("services: {}", encoding="utf-8")
            bk_dir = root / "backups"
            bk_dir.mkdir()

            # stratum_applications + app running WITHOUT gateway/NPM -> FAIL startup order
            net_names = "stratum_dmz\nstratum_applications\n"
            nets_json = json.dumps([
                {"Name": "stratum_dmz", "Internal": True, "Containers": {}},
                {"Name": "stratum_applications", "Internal": True, "Containers": {"a1": {"Name": "stratum-app-python"}}},
            ])
            ps_ids = "a1\n"
            containers_json = json.dumps([{
                "Name": "/stratum-app-python",
                "Config": {"Image": "stratum-python:3.12-slim", "Labels": {"com.stratum-core.scenario": "unique-org"}},
                "NetworkSettings": {"Ports": {}, "Networks": {"stratum_applications": {}}},
            }])

            with patch("stratum_cli.commands.doctor.is_docker_available", return_value=True), \
                 patch("stratum_cli.commands.doctor.resolve_stratum_root_with_source", return_value=(root, "test")), \
                 patch("stratum_cli.commands.doctor.get_active_config_file", return_value=None), \
                 patch("stratum_cli.commands.doctor.get_backup_dir", return_value=bk_dir), \
                 patch("stratum_cli.commands.doctor.subprocess.run") as mock_sub:
                mock_sub.side_effect = [
                    MagicMock(returncode=0, stdout=net_names, stderr=""),
                    MagicMock(returncode=0, stdout=nets_json, stderr=""),
                    MagicMock(returncode=0, stdout=ps_ids, stderr=""),
                    MagicMock(returncode=0, stdout=containers_json, stderr=""),
                ]
                buf = io.StringIO()
                with redirect_stdout(buf), self.assertRaises(SystemExit) as ctx:
                    run_diagnostics(live_probes=False)
                self.assertEqual(ctx.exception.code, 1)
                self.assertIn("Unique-org startup order violation", buf.getvalue())
                self.assertIn("gateway", buf.getvalue())
                self.assertIn("applications", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
