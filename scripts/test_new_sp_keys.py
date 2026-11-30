# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

"""--new-sp-keys, the retire step, and the subject generate-keys is asked for.

    python3 -m unittest discover -s scripts -p 'test_*.py'
"""

import subprocess
import tempfile
import unittest
from pathlib import Path

import configure_iya_sts as mod

ENTITY = "http://localhost:3000/saml/metadata"


def make_cert(path: Path, cn: str) -> str:
    key = path.with_suffix(".key")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
                    "-out", str(path), "-days", "1", "-subj", f"/CN={cn}"], check=True, capture_output=True)
    return mod.certificate_sha256(path.read_text(encoding="utf-8"))


class NewSpKeysTests(unittest.TestCase):
    def test_the_flag_parses_and_is_off_by_default(self):
        self.assertFalse(mod.parse_args([], env={}).new_sp_keys)
        self.assertTrue(mod.parse_args(["--new-sp-keys"], env={}).new_sp_keys)
        self.assertIn("--new-sp-keys", mod.usage())

    def test_generate_keys_names_the_demo_and_its_entity_id(self):
        self.assertEqual(mod.SP_CERT_CN, "saml2-sp-csharp demo SP")
        self.assertNotIn("localhost", mod.SP_CERT_CN.lower())
        self.assertEqual(mod.generate_keys_args("demo/saml.json", ENTITY, force=True), [
            "generate-keys", "--config", "demo/saml.json", "--cn", "saml2-sp-csharp demo SP",
            "--entity-id", ENTITY, "--force",
        ])
        self.assertEqual(mod.generate_keys_args("c.json"), ["generate-keys", "--config", "c.json", "--cn", mod.SP_CERT_CN])

    def test_the_replaced_certificate_is_retired_once_and_then_taken_off(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            config = folder / "saml.json"
            config.write_text("{}", encoding="utf-8")
            cert = folder / "sp.crt"
            old = make_cert(cert, "localhost")
            mod.retire_current_sp_certificate(str(config), str(cert))
            mod.retire_current_sp_certificate(str(config), str(cert))
            retired = folder / mod.RETIRED_SP_CERTS
            self.assertEqual(retired.read_text(encoding="utf-8").split(), [old])
            new = make_cert(cert, mod.SP_CERT_CN)
            calls = []

            def call(path, body):
                calls.append((path, body.get("fingerprint") or body.get("sha256")))
                return {"status": 200, "body": {"ok": True}}

            files = mod.DemoFiles(cert=str(cert), entity_id=ENTITY)
            removed = mod.retire_sp_trust(call, files, str(config))
            self.assertIn(("/tls/trust/remove", old), calls)
            self.assertIn(("/applications/remove-certificate", old), calls)
            self.assertIn(("/tls/trust/remove", new), calls)
            self.assertEqual(len(removed), 4)
            self.assertEqual(retired.read_text(encoding="utf-8"), "")

    def test_a_missing_certificate_retires_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "saml.json"
            mod.retire_current_sp_certificate(str(config), str(Path(tmp) / "absent.crt"))
            self.assertFalse((Path(tmp) / mod.RETIRED_SP_CERTS).exists())


if __name__ == "__main__":
    unittest.main()
