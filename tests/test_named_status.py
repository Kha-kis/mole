"""Status must never substitute another instance for a failed named lookup."""

import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from mole_pkg import cli
from mole_pkg.instance import Instance
from mole_pkg.utils import VPNState, read_runtime_readiness, write_runtime_readiness


class NamedStatusTests(unittest.TestCase):
    def setUp(self):
        self.args = SimpleNamespace(config="/example/instances/alpha/config")
        instance = Mock(spec=Instance)
        instance.name = "alpha"
        instance.handoff = Path("/example/run/alpha.net")
        self.state = Path("/example/state/alpha")
        self.config = self.mock("mole_pkg.cli.Config")
        self.config.return_value = SimpleNamespace(
            instance=instance, netns="alpha", state_dir=self.state,
            vpn_provider="proton", proton_connection_mode="provisioned",
        )
        self.validate = self.mock("mole_pkg.cli.validate_config")
        self.validate.return_value = (True, [])
        self.inspect = self.mock("mole_pkg.profile_commands.inspect_config")
        self.inspect.return_value = {
            "active_profile_id": "first", "profiles": [{"id": "first"}],
            "activation_status": "active",
        }
        self.readiness = self.mock("mole_pkg.utils.read_runtime_readiness")
        self.readiness.return_value = {"profile_id": "first", "workload_ready": True}
        self.mock("mole_pkg.cli.os.geteuid").return_value = 0
        self.service = self.mock("mole_pkg.cli.subprocess.run")
        self.service.return_value = SimpleNamespace(returncode=0, stdout="active\n")
        self.namespaces = self.mock("mole_pkg.cli.run_cmd")
        self.namespaces.return_value = SimpleNamespace(returncode=0, stdout="alpha (id: 7)\n")
        self.identity = self.mock("mole_pkg.instance_network._namespace_identity")
        self.identity.return_value = (1, 7)
        self.probe = self.mock("mole_pkg.cli.run_in_netns")
        links = [{"ifname": "lo"}, {"ifname": "mole", "flags": ["UP"], "linkinfo": {"info_kind": "wireguard"}}]
        self.probe.return_value = SimpleNamespace(returncode=0, stdout=json.dumps(links), stderr="")
        self.exists = self.mock("pathlib.Path.exists", autospec=True)
        self.exists.return_value = True
        self.read = self.mock("pathlib.Path.read_text", autospec=True)
        self.read.return_value = "alpha-state\n"

    def mock(self, target, **kwargs):
        patcher = patch(target, **kwargs)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def status(self):
        with redirect_stdout(io.StringIO()) as output:
            code = cli.cmd_status(self.args)
        return code, output.getvalue()

    def runtime_files(self, state=None):
        self.readiness.side_effect = read_runtime_readiness
        self.process = self.mock("mole_pkg.utils._process_identity")
        self.process.return_value = "boot:42"
        clock = self.mock("mole_pkg.utils.time")
        clock.monotonic.return_value = 100
        clock.time.return_value = 1000
        state = state or VPNState(
            generation=2, recovery_mode="validated",
            connection_mode="provisioned", profile_id="first", credential_status="valid",
            credential_expires_at=2000, credential_deadline=200, tunnel_ready=True,
            tunnel_deadline=150, forwarding_ready=True, port=23456, port_deadline=120,
            client_ready=True, authorization_ready=True, authorization_deadline=150,
            gate_open=True, gate_verification_deadline=150, dns_ready=True, dns_deadline=150,
            dns_generation=2, forwarding_required=True, client_required=True,
        )
        files = {"hostname": "alpha", "server_ip": "192.0.2.1", "port": "54321"}
        with patch("mole_pkg.utils.os") as system, patch("mole_pkg.utils.secure_write_file") as write:
            system.getpid.return_value = 123
            write_runtime_readiness(self.state, state)
            for path, content in (c.args for c in write.call_args_list):
                files[path.stem] = content

        def read(path):
            self.assertEqual(path.parent, self.state)
            value = files[path.name]
            if isinstance(value, Exception):
                raise value
            return value

        self.read.side_effect = read
        return files, json.loads(files["runtime_readiness.json"])

    def assert_no_probes(self, output):
        self.service.assert_not_called()
        self.namespaces.assert_not_called()
        self.probe.assert_not_called()
        self.exists.assert_not_called()
        self.read.assert_not_called()
        self.assertNotIn("Service:", output)
        self.assertNotIn("Namespace ", output)
        self.assertNotIn("detail", output)

    def test_named_config_errors_stop_before_any_default_lookup(self):
        for error in (FileNotFoundError, PermissionError, ValueError):
            with self.subTest(error=error):
                self.config.side_effect = error("detail")
                code, output = self.status()
                self.assertNotEqual(code, 0)
                self.assertIn("unavailable", output)
                self.inspect.assert_not_called()
                self.readiness.assert_not_called()
                self.assert_no_probes(output)

    def test_named_profile_error_stops_before_probes(self):
        self.inspect.side_effect = ValueError("detail")
        code, output = self.status()
        self.assertNotEqual(code, 0)
        self.assertIn("Profile state unavailable", output)
        self.readiness.assert_not_called()
        self.assert_no_probes(output)

    def test_invalid_alternate_config_cannot_silently_select_defaults(self):
        self.config.return_value = SimpleNamespace(instance=None, vpn_provider="pia", get={}.get)
        self.validate.return_value = (False, ["detail"])
        code, output = self.status()
        self.assertNotEqual(code, 0)
        self.assert_no_probes(output)

    def test_legacy_status_does_not_require_startup_dependencies(self):
        self.validate.return_value = (False, ["missing SDK or CA"])
        for provider in ("pia", "proton"):
            with self.subTest(provider=provider):
                self.config.return_value = SimpleNamespace(
                    instance=None, vpn_provider=provider, proton_connection_mode="api",
                    get={"VPN_PROVIDER": provider}.get, netns="custom", state_dir="/example/legacy")
                self.namespaces.return_value.stdout = "custom\n"
                code, output = self.status()
                self.assertEqual(code, 0)
                self.assertIn("Namespace 'custom': exists", output)
                self.validate.assert_not_called()
                self.assertEqual({c.args[1] for c in self.probe.call_args_list}, {"custom"})
                self.assertEqual({c.args[0].parent for c in self.read.call_args_list}, {Path("/example/legacy")})

    def test_explicit_missing_profile_cannot_select_environment_defaults(self):
        self.config.return_value.instance = None
        self.exists.return_value = False
        code, output = self.status()
        self.assertNotEqual(code, 0)
        self.assertNotIn("Service:", output)
        self.inspect.assert_not_called()
        self.service.assert_not_called()

    def test_unavailable_validation_command_is_not_a_traceback(self):
        import subprocess
        self.validate.side_effect = subprocess.TimeoutExpired("detail", 10)
        code, output = self.status()
        self.assertNotEqual(code, 0)
        self.assert_no_probes(output)

    def test_parsed_instance_does_not_override_failed_validation(self):
        self.validate.return_value = (False, ["detail"])
        code, output = self.status()
        self.assertNotEqual(code, 0)
        self.validate.assert_called_once_with(self.args.config)
        self.inspect.assert_not_called()
        self.readiness.assert_not_called()
        self.assert_no_probes(output)

    def test_named_targets_must_not_point_at_the_default_instance(self):
        for attr, default in (("netns", "vpn"), ("state_dir", cli.DEFAULT_STATE_DIR)):
            with self.subTest(attr=attr), patch.object(self.config.return_value, attr, default):
                code, output = self.status()
                self.assertNotEqual(code, 0)
                self.inspect.assert_not_called()
                self.readiness.assert_not_called()
                self.assert_no_probes(output)

    def test_incomplete_named_profile_is_not_a_success(self):
        self.inspect.return_value = {"profiles": []}
        code, output = self.status()
        self.assertNotEqual(code, 0)
        self.assertNotIn("Profile:", output)
        self.assertNotIn("Workload ready: yes", output)
        self.assert_no_probes(output)

    def test_unreadable_named_readiness_is_an_error(self):
        self.readiness.side_effect = PermissionError("detail")
        code, output = self.status()
        self.assertNotEqual(code, 0)
        self.readiness.assert_called_once_with(self.state, strict=True)
        self.assert_no_probes(output)

    def test_invalid_readiness_is_not_reported_as_offline(self):
        self.readiness.return_value = None
        code, output = self.status()
        self.assertNotEqual(code, 0)
        self.assertIn("Profile state unavailable", output)
        self.assert_no_probes(output)

    def test_bad_runtime_files_stop_named_status_but_default_reader_stays_blocked(self):
        files, _ = self.runtime_files()
        for name, value in (
            ("runtime_readiness.json", PermissionError("detail")),
            ("runtime_generation", PermissionError("detail")),
            ("runtime_generation", "detail"),
            ("runtime_readiness.json", "{detail"),
            ("runtime_readiness.json", "[]"),
            ("runtime_readiness.json", "{}"),
        ):
            with self.subTest(name=name, value=value), patch.dict(files, {name: value}):
                self.assertFalse(read_runtime_readiness(self.state)["forwarding_ready"])
                code, output = self.status()
                self.assertNotEqual(code, 0)
                self.assertIn("unavailable", output)
                self.assertNotIn("detail", output)
                self.assertNotIn("Workload ready:", output)
                self.service.assert_not_called()
                self.probe.assert_not_called()

    def test_inaccessible_process_evidence_is_not_a_dead_process(self):
        self.runtime_files()
        self.process.side_effect = PermissionError("detail")
        code, output = self.status()
        self.assertNotEqual(code, 0)
        self.assertIn("unavailable", output)
        self.assertNotIn("detail", output)
        self.service.assert_not_called()

    def test_malformed_current_fields_cannot_be_used_or_ignored(self):
        files, evidence = self.runtime_files()
        for changes in ({"pid": True}, {"generation": "2"}, {"process_identity": None},
                        {"tunnel_ready": "true"}, {"port_deadline": "detail"},
                        {"credential_expires_at": "detail"}, {"dns_generation": True},
                        {"connection_mode": None}, {"port": 65536}, {"profile_id": ["detail"]},
                        {"tunnel_ready": False, "port_deadline": "detail"}):
            with self.subTest(changes=changes):
                files["runtime_readiness.json"] = json.dumps(dict(evidence, **changes))
                code, output = self.status()
                self.assertNotEqual(code, 0)
                self.assertIn("unavailable", output)
                self.assertNotIn("detail", output)
                self.service.assert_not_called()

    def test_strict_current_record_distinguishes_absent_and_null_proofs(self):
        files, evidence = self.runtime_files()
        for field in ('authorization_ready', 'gate_open', 'dns_ready', 'hook_ready'):
            with self.subTest(field=field):
                partial = {key: value for key, value in evidence.items() if key != field}
                files["runtime_readiness.json"] = json.dumps(partial)
                code, output = self.status()
                self.assertNotEqual(code, 0)
                self.assertIn("unavailable", output)
                files["runtime_readiness.json"] = json.dumps(dict(partial, **{field: None}))
                self.assertEqual(self.status()[0], 0)

    def test_missing_or_stale_runtime_evidence_can_report_offline(self):
        files, evidence = self.runtime_files()
        self.service.return_value = SimpleNamespace(returncode=3, stdout="inactive\n")
        self.namespaces.return_value.stdout = ""
        for changes, error in (
            ({"runtime_readiness.json": FileNotFoundError()}, None),
            ({"runtime_generation": FileNotFoundError()}, None),
            ({"runtime_generation": "3"}, None),
            ({"runtime_readiness.json": json.dumps(dict(evidence, process_identity="old:42"))}, None),
            ({}, FileNotFoundError()),
        ):
            with self.subTest(changes=changes, error=error), patch.dict(files, changes):
                self.process.side_effect = error
                code, output = self.status()
                self.assertEqual(code, 0)
                self.assertIn("Workload ready: no", output)
                self.assertIn("Namespace 'alpha': missing", output)
                self.identity.assert_not_called()
                self.probe.assert_not_called()

    def test_pre_start_record_has_no_lease_or_required_profile(self):
        self.runtime_files(VPNState(connection_mode="provisioned", recovery_mode="validated"))
        code, output = self.status()
        self.assertEqual(code, 0)
        self.assertIn("Workload ready: no", output)
        self.assertIn("port: no current lease", output)
        self.assertNotIn("54321", output)

    def test_named_port_requires_a_current_lease_not_a_saved_port(self):
        files, evidence = self.runtime_files()
        for changes, current in (({}, True), ({"port_deadline": 100}, False),
                                 ({"forwarding_ready": False, "port": None}, False),
                                 ({"tunnel_ready": False, "tunnel_deadline": 0}, False)):
            with self.subTest(changes=changes):
                files["runtime_readiness.json"] = json.dumps(dict(evidence, **changes))
                code, output = self.status()
                self.assertEqual(code, 0)
                self.assertIn("Workload ready: " + ("yes" if current else "no"), output)
                self.assertNotIn("54321", output)
                self.assertEqual("port: 23456" in output, current)
                self.assertNotIn(self.state / "port", [c.args[0] for c in self.read.call_args_list])

    def test_probe_time_expiry_is_not_a_live_lease(self):
        files, record = self.runtime_files()
        def delayed_service(*args, **kwargs):
            files["runtime_readiness.json"] = json.dumps(dict(record, port_deadline=100))
            return self.service.return_value
        self.service.side_effect = delayed_service
        code, output = self.status()
        self.assertEqual(code, 0)
        self.assertIn("Workload ready: no", output)
        self.assertIn("port: no current lease", output)
        self.assertNotIn("23456", output)

    def test_admin_down_or_inactive_cannot_show_saved_readiness(self):
        self.runtime_files()
        for active, flags in ((True, []), (False, ["UP"])):
            with self.subTest(active=active):
                self.service.return_value = SimpleNamespace(returncode=0 if active else 3,
                                                            stdout="active" if active else "inactive")
                links = json.loads(self.probe.return_value.stdout)
                links[1]["flags"] = flags
                self.probe.return_value.stdout = json.dumps(links)
                code, output = self.status()
                self.assertEqual(code, 0)
                if not flags:
                    self.assertIn("WireGuard interface: down", output)
                self.assertIn("Workload ready: no", output)
                self.assertIn("port: no current lease", output)
                self.assertNotIn("23456", output)

    def test_named_status_uses_only_selected_resources(self):
        self.config.return_value.netns = "tunnel-alpha"
        self.namespaces.return_value.stdout = "alpha2\n\ntunnel-alpha (id: 7)\n"
        code, output = self.status()
        self.assertEqual(code, 0)
        self.config.assert_called_once_with(self.args.config)
        self.inspect.assert_called_once_with(self.config.return_value)
        self.assertEqual(self.readiness.call_args_list, [call(self.state, strict=True)] * 2)
        self.service.assert_called_once()
        self.assertEqual(self.service.call_args.args[0], ["systemctl", "is-active", "mole@alpha.service"])
        self.assertIn("mole@alpha.service", output)
        self.namespaces.assert_called_once_with(["ip", "netns", "list"], check=False)
        self.assertIn("Namespace 'tunnel-alpha': exists", output)
        self.assertIn("WireGuard interface: up", output)
        self.assertIn("Profile: first", output)
        self.assertIn("Workload ready: yes", output)
        self.assertEqual({c.args[1] for c in self.probe.call_args_list}, {"tunnel-alpha"})
        files = [self.state / name for name in ("hostname", "server_ip")]
        self.assertEqual([c.args[0] for c in self.exists.call_args_list], files)
        self.assertEqual([c.args[0] for c in self.read.call_args_list], files)
        self.assertIn("hostname: alpha-state", output)

    def test_namespace_must_be_the_whole_first_field(self):
        self.namespaces.return_value.stdout = "alpha2 (id: 7)\nother-alpha\nother alpha\n"
        _, output = self.status()
        self.assertIn("Namespace 'alpha': missing", output)
        self.probe.assert_not_called()
        self.exists.assert_not_called()
        self.read.assert_not_called()

    def test_inactive_named_service_is_a_valid_status(self):
        self.service.return_value = SimpleNamespace(returncode=3, stdout="inactive\n")
        self.namespaces.return_value.stdout = ""
        self.readiness.return_value = {}
        code, output = self.status()
        self.assertEqual(code, 0)
        self.assertIn("Service: inactive (mole@alpha.service)", output)
        self.assertIn("Namespace 'alpha': missing", output)
        self.assertIn("Workload ready: no", output)
        self.probe.assert_not_called()

    def test_failed_service_query_is_not_an_inactive_instance(self):
        self.service.return_value = SimpleNamespace(returncode=1, stdout="")
        for error in (None, FileNotFoundError("detail")):
            with self.subTest(error=error):
                self.service.side_effect = error
                code, output = self.status()
                self.assertNotEqual(code, 0)
                self.assertIn("Service: unavailable (mole@alpha.service)", output)
                self.assertNotIn("detail", output)
                self.namespaces.assert_not_called()
                self.probe.assert_not_called()

    def test_contradictory_or_incomplete_service_state_stops_probing(self):
        for rc, state in ((1, "active"), (4, "unknown"), (0, "active\ninactive")):
            with self.subTest(rc=rc, state=state):
                self.service.return_value = SimpleNamespace(returncode=rc, stdout=state)
                code, output = self.status()
                self.assertNotEqual(code, 0)
                self.assertIn("Service: unavailable", output)
                self.namespaces.assert_not_called()

    def test_failed_namespace_query_does_not_use_partial_output(self):
        self.namespaces.return_value.returncode = 1
        for error in (None, FileNotFoundError("detail")):
            with self.subTest(error=error):
                self.namespaces.side_effect = error
                code, output = self.status()
                self.assertNotEqual(code, 0)
                self.assertIn("Namespace 'alpha': unavailable", output)
                self.assertNotIn("detail", output)
                self.probe.assert_not_called()
                self.read.assert_not_called()

    def test_named_namespace_requires_the_same_accessible_handoff(self):
        for handoff in (None, (1, 8), PermissionError("detail"), RuntimeError("detail")):
            with self.subTest(handoff=handoff):
                self.identity.side_effect = [(1, 7), handoff]
                code, output = self.status()
                self.assertNotEqual(code, 0)
                self.assertEqual(self.identity.call_args.args[0], self.config.return_value.instance.handoff)
                self.assertIn("Namespace 'alpha': unavailable", output)
                self.assertNotIn("detail", output)
                self.assertNotIn("WireGuard interface:", output)
                self.probe.assert_not_called()

    def test_failed_namespace_entry_is_not_a_down_interface(self):
        for error in (PermissionError("detail"), "nsenter: cannot open detail",
                      "nsenter: reassociate to namespace failed: Operation not permitted"):
            with self.subTest(error=error):
                self.probe.side_effect = [error if isinstance(error, Exception) else
                                          SimpleNamespace(returncode=1, stdout="", stderr=error)]
                code, output = self.status()
                self.assertNotEqual(code, 0)
                self.assertIn("unavailable", output)
                self.assertNotIn("detail", output)
                self.assertNotIn("WireGuard interface: down", output)
                self.assertNotIn("WireGuard interface: up", output)
                self.read.assert_not_called()

    def test_changed_handoff_invalidates_the_interface_probe(self):
        self.identity.side_effect = [(1, 7), (1, 7), (1, 8)]
        code, output = self.status()
        self.assertNotEqual(code, 0)
        self.assertIn("Namespace 'alpha': unavailable", output)
        self.assertNotIn("WireGuard interface:", output)
        self.probe.assert_called_once()

    def test_named_missing_interface_can_still_be_down(self):
        self.probe.return_value.stdout = '[{"ifname":"lo"}]'
        code, output = self.status()
        self.assertEqual(code, 0)
        self.assertIn("WireGuard interface: down", output)
        self.probe.assert_called_once_with(["ip", "-j", "-d", "link", "show"], "alpha", check=False)

    def test_incomplete_or_wrong_interface_inventory_is_unavailable(self):
        for links in ("detail", "[]", '[{"ifname":"lo"},{"ifname":null}]',
                      '[{"ifname":"lo"},{"ifname":"mole"}]',
                      '[{"ifname":"lo"},{"ifname":"mole","linkinfo":{"info_kind":"wireguard"}}]',
                      '[{"ifname":"lo"},{"ifname":"mole","flags":"UP","linkinfo":{"info_kind":"wireguard"}}]'):
            with self.subTest(links=links):
                self.probe.return_value.stdout = links
                code, output = self.status()
                self.assertNotEqual(code, 0)
                self.assertIn("unavailable", output)
                self.assertNotIn("detail", output)
                self.assertNotIn("WireGuard interface:", output)
                self.read.assert_not_called()

    def test_named_state_read_error_is_reported_without_details(self):
        self.read.side_effect = PermissionError("detail")
        code, output = self.status()
        self.assertNotEqual(code, 0)
        self.assertIn("unavailable", output)
        self.assertNotIn("detail", output)
        self.assertEqual(self.read.call_args.args[0], self.state / "hostname")

    def test_valid_unnamed_provisioned_config_keeps_custom_state(self):
        self.config.return_value.instance = None
        self.namespaces.return_value.stdout = "alpha\n"
        code, output = self.status()
        self.assertEqual(code, 0)
        self.assertEqual(self.service.call_args.args[0][-1], "mole")
        self.assertIn("Namespace 'alpha': exists", output)
        self.readiness.assert_called_once_with(self.state)
        self.identity.assert_not_called()
        self.assertIn("port: alpha-state", output)
        self.assertEqual({c.args[0].parent for c in self.read.call_args_list}, {self.state})

    def test_legacy_missing_config_still_shows_default_status(self):
        self.args = SimpleNamespace()
        self.config.side_effect = FileNotFoundError()
        self.namespaces.return_value.stdout = "vpn\n"
        code, output = self.status()
        self.assertEqual(code, 0)
        self.config.assert_called_once_with(cli.DEFAULT_CONFIG_FILE)
        self.assertEqual(self.service.call_args.args[0], ["systemctl", "is-active", "mole"])
        self.assertIn("Service: active", output)
        self.assertIn("Namespace 'vpn': exists", output)
        self.assertEqual({c.args[1] for c in self.probe.call_args_list}, {"vpn"})
        self.assertEqual({c.args[0].parent for c in self.read.call_args_list}, {Path(cli.DEFAULT_STATE_DIR)})
