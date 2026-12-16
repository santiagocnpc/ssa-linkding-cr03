import datetime as dt
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from gates import evaluate, run


def report(scan):
    if scan == "bandit":
        return {"errors": [], "metrics": {"_totals": {"loc": 1}}, "results": []}
    if scan == "iac":
        rows = [{"Target": "default.Dockerfile", "Type": "dockerfile",
                 "MisconfSummary": {"Successes": 1, "Failures": 0}}]
    else:
        targets = (("uv.lock", "uv"), ("package-lock.json", "npm")) if scan == "sca" else (
            ("debian", "debian"), ("Python", "python-pkg"))
        rows = [{"Target": name, "Type": kind, "Packages": [{"Name": "exemplo"}]} for name, kind in targets]
    return {"SchemaVersion": 2, "Results": rows}


TODAY = dt.date(2026, 12, 16)
ACCEPT = {"controlo": "sca", "id": "CVE-2026-0001", "pacote": "pyjwt",
          "justificacao": "Função afetada não é usada no percurso de execução da aplicação.",
          "responsavel": "Grupo SSA", "aprovado_em": "2026-12-10", "expira": "2027-01-31"}


class GateTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.reports = Path(temp.name)
        for scan in ("bandit", "sca", "iac", "image"):
            (self.reports / f"{scan}.json").write_text(json.dumps(report(scan)), encoding="utf-8")

    def aggregate(self, exceptions=None, today=TODAY):
        with redirect_stdout(io.StringIO()):
            return run(self.reports, exceptions, today)

    def summary(self):
        return json.loads((self.reports / "gates.json").read_text(encoding="utf-8"))

    def write(self, scan, data):
        (self.reports / f"{scan}.json").write_text(json.dumps(data), encoding="utf-8")

    def exceptions(self, *entries):
        path = self.reports / "risk-acceptance.json"
        path.write_text(json.dumps(list(entries)), encoding="utf-8")
        return path

    def blocking_sca(self, severity="HIGH"):
        data = report("sca")
        data["Results"][0]["Vulnerabilities"] = [
            {"VulnerabilityID": "CVE-2026-0001", "PkgName": "pyjwt", "Severity": severity}]
        self.write("sca", data)

    def test_complete_clean_run_passes(self):
        self.assertEqual(self.aggregate(), 0)

    def test_bandit_confidence_and_severity(self):
        for severity, confidence, expected in (("HIGH", "MEDIUM", 1), ("HIGH", "HIGH", 1),
                                              ("HIGH", "LOW", 0), ("MEDIUM", "HIGH", 0)):
            with self.subTest(severity=severity, confidence=confidence):
                data = report("bandit")
                data["results"].append({"issue_severity": severity, "issue_confidence": confidence})
                self.assertEqual(evaluate("bandit", data)["bloqueantes"], expected)

    def test_vulnerability_threshold_blocks_release(self):
        data = report("sca")
        data["Results"][0]["Vulnerabilities"] = [{"Severity": s} for s in ("MEDIUM", "HIGH", "CRITICAL")]
        (self.reports / "sca.json").write_text(json.dumps(data), encoding="utf-8")
        self.assertEqual(self.aggregate(), 1)
        summary = json.loads((self.reports / "gates.json").read_text(encoding="utf-8"))
        self.assertEqual(summary["controlos"]["sca"]["bloqueantes"], 2)

    def test_iac_only_counts_failed_checks(self):
        data = report("iac")
        row = data["Results"][0]
        row["MisconfSummary"]["Failures"] = 1
        row["Misconfigurations"] = [{"Severity": "HIGH", "Status": "PASS"}, {"Severity": "HIGH", "Status": "FAIL"}]
        self.assertEqual(evaluate("iac", data)["bloqueantes"], 1)

    def test_missing_image_is_not_a_pass(self):
        (self.reports / "image.json").unlink()
        self.assertEqual(self.aggregate(), 2)

    def test_corrupt_json_is_not_a_pass(self):
        (self.reports / "sca.json").write_text("{", encoding="utf-8")
        self.assertEqual(self.aggregate(), 2)

    def test_incomplete_coverage_is_an_error(self):
        for scan in ("sca", "image", "iac"):
            with self.subTest(scan=scan):
                data = report(scan)
                data["Results"].pop()
                with self.assertRaises(ValueError):
                    evaluate(scan, data)

    def test_bandit_error_is_not_a_pass(self):
        data = report("bandit")
        data["errors"] = [{"reason": "ficheiro ilegível"}]
        with self.assertRaises(ValueError):
            evaluate("bandit", data)

    def test_unknown_value_is_an_error(self):
        data = report("image")
        data["Results"][0]["Vulnerabilities"] = [{"Severity": "?"}]
        with self.assertRaises(ValueError):
            evaluate("image", data)

    # Sinalização e aceitação de risco
    def test_medium_findings_raise_a_warning(self):
        data = report("image")
        data["Results"][0]["Vulnerabilities"] = [{"VulnerabilityID": "CVE-2026-0002", "Severity": "MEDIUM"}]
        self.write("image", data)
        self.assertEqual(self.aggregate(), 3)
        self.assertEqual(self.summary()["decisao"], "AVISO")

    def test_valid_risk_acceptance_turns_block_into_warning(self):
        self.blocking_sca()
        self.assertEqual(self.aggregate(self.exceptions(ACCEPT)), 3)
        sca = self.summary()["controlos"]["sca"]
        self.assertEqual((sca["bloqueantes"], sca["aceites"]), (0, 1))
        self.assertEqual(sca["riscos_aceites"][0]["responsavel"], "Grupo SSA")

    def test_expired_risk_acceptance_blocks_again(self):
        self.blocking_sca()
        path = self.exceptions(dict(ACCEPT, expira="2026-12-15"))
        self.assertEqual(self.aggregate(path), 1)
        self.assertEqual(self.summary()["controlos"]["sca"]["excecoes_sem_efeito"], [1])

    def test_critical_acceptance_is_limited_to_30_days(self):
        self.blocking_sca("CRITICAL")
        self.assertEqual(self.aggregate(self.exceptions(ACCEPT)), 1)
        self.assertEqual(self.aggregate(self.exceptions(dict(ACCEPT, expira="2027-01-05"))), 3)

    def test_acceptance_only_covers_the_named_package(self):
        self.blocking_sca()
        self.assertEqual(self.aggregate(self.exceptions(dict(ACCEPT, pacote="outro"))), 1)
        self.assertEqual(self.summary()["excecoes"]["sem_correspondencia"], [1])

    def test_invalid_acceptance_register_is_an_error(self):
        incomplete = {k: v for k, v in ACCEPT.items() if k != "responsavel"}
        for path in (self.exceptions(incomplete), self.exceptions(dict(ACCEPT, justificacao="ok")),
                     self.reports / "nao-existe.json"):
            with self.subTest(path=path):
                self.assertEqual(self.aggregate(path), 2)

    def test_coverage_error_cannot_be_accepted(self):
        (self.reports / "image.json").unlink()
        self.assertEqual(self.aggregate(self.exceptions(dict(ACCEPT, controlo="image"))), 2)

    def test_secret_scan_without_findings_passes(self):
        self.write("secrets", {"SchemaVersion": 2, "ArtifactName": "."})
        self.assertEqual(self.aggregate(), 0)

    def test_detected_secret_blocks(self):
        self.write("secrets", {"SchemaVersion": 2, "ArtifactName": ".", "Results": [
            {"Target": "config.py", "Class": "secret",
             "Secrets": [{"RuleID": "github-pat", "Severity": "CRITICAL"}]}]})
        self.assertEqual(self.aggregate(), 1)


if __name__ == "__main__":
    unittest.main()
