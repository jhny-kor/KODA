import importlib.util
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("gateway_hotfix", ROOT / "platforms/linux/patch/20261205/apply.py")
hotfix = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hotfix)

FIXED = (ROOT / "platforms/linux/suite/gateway.conf.template").read_text()
# Gateway templates as installed servers have them (before the fix).
INSTALLED = {
    "scheduled-release contract": ROOT / "platforms/linux/scheduled-release/contract/tracker/gateway/gateway.conf.template",
    "2026-11-20 patch": ROOT / "platforms/linux/patch/20261120/gateway-upload-locations.conf",
}


def directives(config, selector):
    first, last = hotfix.block_span(config, selector)
    block = config[first:last]
    body = block[block.index("{") + 1:block.rindex("}")]
    return sorted(" ".join(part.split()) for part in body.split(";") if part.strip())


def without_public(config):
    for selector in hotfix.PUBLIC:
        first, last = hotfix.block_span(config, selector)
        config = config[:first] + config[last:]
    return config


class GatewayHotfixTests(unittest.TestCase):
    def test_installed_templates_get_the_reviewed_public_locations(self) -> None:
        for name, path in INSTALLED.items():
            old = path.read_text()
            self.assertNotIn("/koda/ready;", old, name)  # the fixture really is the vulnerable form
            new, missing = hotfix.harden_config(old)
            self.assertEqual(missing, [], name)
            for selector in hotfix.PUBLIC:
                self.assertEqual(directives(new, selector), directives(FIXED, selector), f"{name}: {selector}")
            self.assertEqual(without_public(new), without_public(old), name)
            self.assertEqual(hotfix.harden_config(new), (new, []), name)
            self.assertFalse(hotfix.other_proof_locations(new), name)

    def test_customised_blocks_keep_their_own_directives(self) -> None:
        old = """server {
    location = /koda/live { proxy_pass http://koda:8765; }
    location = /koda/ready {  # health for the load balancer
        auth_request /_tracker_health;
        proxy_set_header x-koda-identity-id $http_x_koda_identity_id;
        proxy_read_timeout 5s;
        proxy_pass http://koda:8765/anything;  # was unpinned
        proxy_set_header X-KODA-Gateway-Proof ${KODA_GATEWAY_PROOF};
    }
    location ^~ /internal/ {
        proxy_pass http://koda:8765;
        proxy_set_header X-KODA-Gateway-Proof ${KODA_GATEWAY_PROOF};
    }
}
"""
        new, missing = hotfix.harden_config(old)
        self.assertEqual(missing, ["= /koda/login", "^~ /koda/assets/"])
        ready = directives(new, "= /koda/ready")
        self.assertIn("proxy_pass http://koda:8765/koda/ready", ready)
        self.assertIn("proxy_read_timeout 5s", ready)
        self.assertIn("proxy_set_header X-KODA-Gateway-Proof ${KODA_GATEWAY_PROOF}", ready)
        self.assertNotIn("$http_x_koda_identity_id", new)
        self.assertIn("# health for the load balancer", new)
        self.assertEqual(directives(new, "= /koda/live"), sorted(
            ["proxy_pass http://koda:8765/koda/live"]
            + [f'proxy_set_header {name} ""' for name in (*hotfix.IDENTITY, hotfix.PROOF)]))
        self.assertTrue(hotfix.other_proof_locations(new))
        self.assertTrue(hotfix.other_proof_locations(new.replace("        proxy_pass http://koda:8765;\n        proxy_set", "        proxy_pass http://koda:8765; proxy_set")))
        self.assertEqual(hotfix.harden_config(new)[0], new)
        for hidden in ('proxy_set_header "X-KODA-Gateway-Proof" $proof;', 'add_header X-Note "a#b"; proxy_set_header X-KODA-Gateway-Proof $proof;'):
            self.assertTrue(hotfix.other_proof_locations("server {\n    location /x/ {\n        " + hidden + "\n    }\n}\n"), hidden)

    def test_unrecognised_gateways_are_refused(self) -> None:
        with self.assertRaises(ValueError):
            hotfix.harden_config("server {\n    location / { proxy_pass http://web; }\n}\n")
        with self.assertRaises(ValueError):
            hotfix.harden_config("server {\n    location = /koda/ready {\n        proxy_pass $koda_upstream;\n    }\n}\n")
        with self.assertRaises(ValueError):
            hotfix.harden_config("server {\n    location = /koda/ready {\n        return 204;\n    }\n}\n")

    def test_edits_that_would_leave_a_hole_are_refused(self) -> None:
        installed = INSTALLED["scheduled-release contract"].read_text()
        ready = "        proxy_pass http://${KODA_PORTAL_UPSTREAM};\n        proxy_set_header X-KODA-Gateway-Proof ${KODA_GATEWAY_PROOF};"
        assets = "    location ^~ /koda/assets/ {\n        proxy_pass http://${KODA_PORTAL_UPSTREAM};"
        forward = "proxy_set_header X-KODA-Identity-ID $http_x_koda_identity_id;"
        variants = {
            "setter on the brace line": ("    location = /koda/ready {", "    location = /koda/ready { " + forward),
            "setter after another directive": (ready, ready.replace(";\n", "; " + forward + "\n", 1)),
            "proof next to another directive": (assets, assets + " proxy_set_header X-KODA-Gateway-Proof ${KODA_GATEWAY_PROOF};"),
            "rewrite before proxy_pass": (ready, "        rewrite ^ $request_uri break;\n" + ready),
            "request uri appended": (ready, ready.replace("};", "}$request_uri;", 1)),
            "unix socket upstream": (ready, ready.replace("http://${KODA_PORTAL_UPSTREAM}", "http://unix:/run/koda.sock:", 1)),
            "second proxy_pass in an if": (ready, "        if ($arg_debug) { proxy_pass http://debug:1; }\n" + ready),
            "quoted header name": (assets, assets + '\n        proxy_set_header "X-KODA-Gateway-Proof" ${KODA_GATEWAY_PROOF};'),
            "setter behind a # in a quoted value": (assets, assets + '\n        add_header X-Note "a#b"; ' + forward),
        }
        for name, (old, new) in variants.items():
            self.assertEqual(installed.count(old), 1, name)
            with self.assertRaises(ValueError, msg=name):
                hotfix.harden_config(installed.replace(old, new))


class GatewayHotfixRunTests(unittest.TestCase):
    """The apply/rollback flow with the Docker calls replaced."""

    def setUp(self) -> None:
        self.original = INSTALLED["scheduled-release contract"].read_text()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.prefix = Path(folder.name).resolve()
        self.template = self.prefix / hotfix.GATEWAY
        self.template.parent.mkdir(parents=True)
        self.template.write_text(self.original)
        self.restart = mock.Mock()
        self.exposure = mock.Mock(side_effect=["exposed", "blocked"])
        for name, value in (("gateway_container", mock.Mock(return_value="gw")), ("pretest", mock.Mock()),
                            ("restart", self.restart), ("exposure", self.exposure)):
            patcher = mock.patch.object(hotfix, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = mock.patch.object(hotfix.os, "uname", return_value=types.SimpleNamespace(sysname="Linux"))
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_tool(self, *arguments) -> None:
        with mock.patch.object(sys, "argv", ["apply.py", "--prefix", str(self.prefix), *arguments]):
            hotfix.main()

    def backups(self) -> list:
        return sorted((self.prefix / hotfix.BACKUPS).glob("*/gateway.conf.template"))

    def test_check_changes_nothing(self) -> None:
        self.run_tool("--check")
        self.assertEqual(self.template.read_text(), self.original)
        self.restart.assert_not_called()
        self.assertEqual(self.backups(), [])

    def test_apply_then_rollback_returns_the_exact_file(self) -> None:
        self.run_tool("--apply")
        self.assertEqual(self.template.read_text(), hotfix.harden_config(self.original)[0])
        saved, = self.backups()
        self.assertEqual(saved.read_text(), self.original)
        self.exposure.side_effect = ["blocked"]
        self.run_tool("--apply")  # already applied: no second backup, no restart
        self.assertEqual(len(self.backups()), 1)
        self.assertEqual(self.restart.call_count, 1)
        self.exposure.side_effect = ["exposed"]
        self.run_tool("--rollback", str(saved.parent))
        self.assertEqual(self.template.read_bytes(), self.original.encode())
        with self.assertRaises(ValueError):
            self.run_tool("--rollback", str(self.prefix))

    def test_failed_restart_restores_the_saved_template(self) -> None:
        self.restart.side_effect = [ValueError("gateway did not come back"), None]
        with self.assertRaises(ValueError):
            self.run_tool("--apply")
        self.assertEqual(self.template.read_text(), self.original)
        self.assertEqual(self.restart.call_count, 2)
        self.assertEqual(len(self.backups()), 1)

    def test_custom_proof_location_does_not_end_as_a_finished_run(self) -> None:
        custom = self.original.replace("    location = /healthz {", "    location ^~ /extra/ {\n        proxy_pass http://extra:1;\n"
                                       "        proxy_set_header X-KODA-Gateway-Proof ${KODA_GATEWAY_PROOF};\n    }\n    location = /healthz {")
        self.template.write_text(custom)
        with self.assertRaises(ValueError):
            self.run_tool("--apply")
        self.assertEqual(self.template.read_text(), hotfix.harden_config(custom)[0])
        self.exposure.side_effect = ["blocked"]
        self.run_tool("--check")

    def test_failed_restore_tells_the_operator(self) -> None:
        self.restart.side_effect = [ValueError("first"), ValueError("second")]
        with self.assertRaisesRegex(ValueError, "수동 복구"):
            self.run_tool("--apply")
        self.assertEqual(self.template.read_text(), self.original)

    def test_unconfirmed_block_is_an_error_but_keeps_the_fix(self) -> None:
        self.exposure.side_effect = ["exposed", "unknown: connection refused"]
        with self.assertRaises(ValueError):
            self.run_tool("--apply")
        self.assertEqual(self.template.read_text(), hotfix.harden_config(self.original)[0])


if __name__ == "__main__":
    unittest.main()
