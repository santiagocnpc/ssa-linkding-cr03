"""Política de aceitação dos relatórios Bandit e Trivy. Só usa a biblioteca padrão.

Decisões e códigos de saída:
  0 PASSAR    nenhuma ocorrência acima dos limiares e nada a sinalizar
  1 BLOQUEAR  pelo menos uma ocorrência bloqueante sem aceitação de risco válida
  2 ERRO      relatório ou ficheiro de exceções ausente, ilegível ou com cobertura incompleta
  3 AVISO     nada bloqueia, mas há ocorrências que requerem análise ou riscos aceites

Precedência: ERRO > BLOQUEAR > AVISO > PASSAR. No Jenkins, AVISO deixa o build UNSTABLE
e permite a promoção; BLOQUEAR e ERRO impedem-na.
"""
import argparse
import datetime as dt
import json
import sys
from collections import Counter
from pathlib import Path


REPORTS = ("bandit", "sca", "iac", "image")
OPTIONAL_REPORTS = ("secrets",)
LEVELS = {"LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN", "UNDEFINED"}
STATUS = {0: "PASSAR", 1: "BLOQUEAR", 2: "ERRO", 3: "AVISO"}
RANK = {0: 0, 3: 1, 1: 2, 2: 3}
# Validade máxima de uma aceitação de risco, em dias, pela gravidade da ocorrência aceite.
MAX_DAYS = {"CRITICAL": 30, "HIGH": 90}
REQUIRED_FIELDS = ("controlo", "id", "justificacao", "responsavel", "aprovado_em", "expira")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def level(value):
    require(value in LEVELS, f"Nível desconhecido ou ausente: {value!r}")
    return value


def finding(severity, block, warn, ident, package=None, location=None):
    return {"gravidade": severity, "bloqueia": block, "aviso": warn and not block,
            "id": ident, "pacote": package, "local": location}


def bandit_observations(data):
    require(data["errors"] == [], "Bandit registou ficheiros com erro")
    require(data["metrics"]["_totals"]["loc"] > 0, "Bandit sem linhas de código")
    require(isinstance(data["results"], list), "Lista de resultados Bandit inválida")
    observations = []
    for issue in data["results"]:
        severity = level(issue["issue_severity"])
        confidence = issue["issue_confidence"]
        require(confidence in {"LOW", "MEDIUM", "HIGH", "UNDEFINED"}, "Confiança inválida")
        block = severity == "HIGH" and confidence in {"MEDIUM", "HIGH"}
        # HIGH com confiança LOW e MEDIUM com confiança MEDIUM/HIGH exigem triagem.
        warn = severity == "HIGH" or (severity == "MEDIUM" and confidence in {"MEDIUM", "HIGH"})
        observations.append(finding(severity, block, warn, issue.get("test_id"),
                                    location=issue.get("filename")))
    return observations


def trivy_observations(data, scan):
    require(data["SchemaVersion"] == 2, "Versão de relatório Trivy incompatível")
    results = data.get("Results")
    if scan == "secrets":
        # Sem segredos encontrados, o Trivy pode omitir Results. Isso é um resultado válido.
        require(data.get("ArtifactName"), "Relatório de segredos sem alvo analisado")
        results = results or []
    else:
        require(isinstance(results, list) and results, "Trivy sem alvos analisados")
    if scan == "sca":
        targets = {(r["Target"], r["Type"]) for r in results}
        require({("package-lock.json", "npm"), ("uv.lock", "uv")} <= targets, "Falta um lockfile")
    if scan == "image":
        types = {r["Type"] for r in results}
        require({"debian", "python-pkg"} <= types, "Falta inventário Debian ou Python na imagem")
    if scan == "iac":
        results = [r for r in results if r["Type"] == "dockerfile"
                   and Path(r["Target"]).name == "default.Dockerfile"]
        require(len(results) == 1, "Dockerfile de produção ausente ou ambíguo")
    observations = []
    for result in results:
        if scan == "iac":
            summary = result["MisconfSummary"]
            require(summary.get("Successes", 0) + summary.get("Failures", 0) > 0, "Sem verificações IaC")
            issues = [i for i in result.get("Misconfigurations", []) if i["Status"] == "FAIL"]
            require(len(issues) == summary.get("Failures", 0), "Resumo IaC incoerente")
        elif scan == "secrets":
            issues = result.get("Secrets") or []
        else:
            issues = result.get("Vulnerabilities") or []
            require(result.get("Packages") or issues, "Inventário de pacotes vazio")
        require(isinstance(issues, list), "Lista de ocorrências Trivy inválida")
        for issue in issues:
            severity = level(issue["Severity"])
            block = severity in {"HIGH", "CRITICAL"}
            # Qualquer segredo exige análise; nas restantes, MEDIUM e UNKNOWN sinalizam.
            warn = scan == "secrets" or severity in {"MEDIUM", "UNKNOWN"}
            ident = issue.get("VulnerabilityID") or issue.get("ID") or issue.get("RuleID")
            observations.append(finding(severity, block, warn, ident, issue.get("PkgName"),
                                        result.get("Target") if scan == "secrets" else None))
    return observations


def parse_date(value, field):
    try:
        return dt.date.fromisoformat(value)
    except (TypeError, ValueError):
        raise ValueError(f"Data inválida em {field}: {value!r}") from None


def load_exceptions(path):
    """Lê e valida o registo de aceitação de risco. Uma entrada inválida torna a decisão ERRO."""
    if path is None:
        return []
    entries = json.loads(path.read_text(encoding="utf-8-sig"))
    require(isinstance(entries, list), "O ficheiro de exceções deve conter uma lista")
    for n, entry in enumerate(entries, 1):
        require(isinstance(entry, dict), f"Exceção {n}: entrada inválida")
        for field in REQUIRED_FIELDS:
            require(isinstance(entry.get(field), str) and entry[field].strip(),
                    f"Exceção {n}: campo {field} em falta")
        require(entry["controlo"] in REPORTS + OPTIONAL_REPORTS, f"Exceção {n}: controlo desconhecido")
        require(len(entry["justificacao"].strip()) >= 30, f"Exceção {n}: justificação insuficiente")
        approved = parse_date(entry["aprovado_em"], f"exceção {n}")
        expires = parse_date(entry["expira"], f"exceção {n}")
        require(expires > approved, f"Exceção {n}: expira antes da aprovação")
        entry["_aprovado"], entry["_expira"], entry["_n"] = approved, expires, n
    return entries


def matches(entry, scan, obs):
    return (entry["controlo"] == scan and entry["id"] == obs["id"]
            and entry.get("pacote") in (None, obs["pacote"])
            and entry.get("local") in (None, obs["local"]))


def apply_exceptions(scan, observations, exceptions, today):
    """Marca como aceites as ocorrências bloqueantes cobertas por uma exceção em vigor."""
    accepted, expired, used = [], set(), set()
    for obs in observations:
        if not obs["bloqueia"]:
            continue
        for entry in exceptions:
            if not matches(entry, scan, obs):
                continue
            limit = MAX_DAYS.get(obs["gravidade"], 90)
            too_long = (entry["_expira"] - entry["_aprovado"]).days > limit
            if today > entry["_expira"] or too_long or today < entry["_aprovado"]:
                expired.add(entry["_n"])
                continue
            obs["bloqueia"], obs["aceite"] = False, entry["_n"]
            used.add(entry["_n"])
            accepted.append({"excecao": entry["_n"], "id": obs["id"], "pacote": obs["pacote"],
                             "gravidade": obs["gravidade"], "responsavel": entry["responsavel"],
                             "expira": entry["expira"]})
            break
    return accepted, expired, used


def evaluate(scan, data, exceptions=(), today=None):
    result = _evaluate(scan, data, exceptions, today)
    result.pop("_usadas")
    return result


def _evaluate(scan, data, exceptions, today):
    today = today or dt.date.today()
    if scan == "bandit":
        observations = bandit_observations(data)
    else:
        observations = trivy_observations(data, scan)
    accepted, expired, used = apply_exceptions(scan, observations, exceptions, today)
    blocked = sum(o["bloqueia"] for o in observations)
    warnings = sum(o["aviso"] for o in observations)
    if blocked:
        decision = "BLOQUEAR"
    elif warnings or accepted:
        decision = "AVISO"
    else:
        decision = "PASSAR"
    result = {
        "decisao": decision,
        "ocorrencias": len(observations),
        "bloqueantes": blocked,
        "avisos": warnings,
        "aceites": len(accepted),
        "por_gravidade": dict(sorted(Counter(o["gravidade"] for o in observations).items())),
    }
    if accepted:
        result["riscos_aceites"] = accepted
    if expired:
        result["excecoes_sem_efeito"] = sorted(expired)
    result["_usadas"] = used
    return result


def run(directory, exceptions_path=None, today=None):
    decisions = {}
    status = 0

    def worse(new):
        nonlocal status
        if RANK[new] > RANK[status]:
            status = new

    try:
        exceptions = load_exceptions(exceptions_path)
    except (OSError, ValueError, KeyError, TypeError) as error:
        exceptions = []
        decisions["excecoes"] = {"decisao": "ERRO", "motivo": str(error)}
        worse(2)
    used = set()
    scans = list(REPORTS) + [s for s in OPTIONAL_REPORTS if (directory / f"{s}.json").exists()]
    for scan in scans:
        try:
            data = json.loads((directory / f"{scan}.json").read_text(encoding="utf-8-sig"))
            decision = _evaluate(scan, data, exceptions, today)
            used |= decision.pop("_usadas")
            decisions[scan] = decision
            worse({"BLOQUEAR": 1, "AVISO": 3, "PASSAR": 0}[decision["decisao"]])
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
            decisions[scan] = {"decisao": "ERRO", "motivo": str(error)}
            worse(2)
    summary = {"decisao": STATUS[status], "controlos": decisions}
    if exceptions:
        summary["excecoes"] = {
            "registadas": len(exceptions),
            "aplicadas": sorted(used),
            "sem_correspondencia": sorted(e["_n"] for e in exceptions if e["_n"] not in used),
        }
    encoded = json.dumps(summary, ensure_ascii=False, indent=2)
    (directory / "gates.json").write_text(encoded + "\n", encoding="utf-8")
    print(encoded)
    return status


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("relatorios", type=Path, help="pasta com bandit.json, sca.json, iac.json e image.json")
    parser.add_argument("--excecoes", type=Path, default=None,
                        help="registo de aceitação de risco (JSON); por omissão, nenhuma exceção")
    parser.add_argument("--data", type=lambda v: parse_date(v, "--data"), default=None,
                        help="data de referência AAAA-MM-DD para a validade das exceções (por omissão, hoje)")
    args = parser.parse_args(argv)
    return run(args.relatorios, args.excecoes, args.data)


if __name__ == "__main__":
    sys.exit(main())
