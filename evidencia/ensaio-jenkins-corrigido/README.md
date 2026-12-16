# Execução do pipeline corrigido (16 de dezembro de 2026)

Esta execução valida o Jenkinsfile com os estados AVISO e de aceitação de risco, a pesquisa de segredos e o SBOM. O Jenkins foi levantado de raiz com o `compose.yaml` deste repositório, em Docker Desktop sobre Windows, e o job `SSA-Linkding` correu o `Jenkinsfile` em modo local. O build n.º 1 desta instância obteve a revisão de referência do linkding e passou os 18 testes da política. Executou depois os cinco controlos estáticos e os 1 300 testes da aplicação, compilou a imagem candidata e analisou-a. Terminou em cerca de 22 min com **FAILURE**, porque os security gates decidiram **BLOQUEAR**. A etapa de promoção foi omitida.

![Etapas do build no Jenkins](jenkins-etapas.png)

![Resultado dos testes da aplicação](jenkins-testes.png)

| Controlo | Ocorrências | Bloqueantes | Avisos | Decisão |
|---|---:|---:|---:|---|
| Bandit no código Python | 18 | 3 | 6 | BLOQUEAR |
| Trivy nos ficheiros de lock | 61 | 26 | 33 | BLOQUEAR |
| Trivy no Dockerfile de produção | 5 | 5 | 0 | BLOQUEAR |
| Trivy na imagem candidata | 1 043 | 153 | 564 | BLOQUEAR |
| Trivy, pesquisa de segredos | 0 | 0 | 0 | PASSAR |

O `risk-acceptance.json` aplicado estava vazio (`[]`). Nenhuma ocorrência foi aceite.

## Diferenças face ao build n.º 2 de 11 de dezembro

A revisão do linkding é a mesma (`f279015…`), e o Bandit e o Dockerfile dão os mesmos resultados. Nas dependências, os bloqueantes passaram de 24 para 26, e na imagem de 148 para 153. A base de vulnerabilidades do Trivy foi atualizada a 16 de dezembro e inclui avisos publicados depois de dia 11. A imagem também instalou pacotes Debian mais recentes, porque o Dockerfile original não fixa as suas versões. O código analisado não mudou: mudou o conhecimento sobre as suas dependências. Por isso, a decisão de um gate só é reprodutível com os relatórios arquivados, e o pipeline deve voltar a correr regularmente.

Os testes da aplicação demoraram 15 min, contra 6 min 36 s no build n.º 2, por causa de uma máquina diferente (Windows com WSL 2 e Docker-in-Docker). O resultado foi o mesmo: 1 300 testes e 58 subtestes passaram.

## Ficheiros

| Ficheiro | Conteúdo |
|---|---|
| [execucao.json](execucao.json) | Ambiente, duração, revisão, hash do Jenkinsfile, ID da imagem, lista de artefactos arquivados e hashes SHA-256 dos relatórios originais. |
| [gates.json](gates.json) | Decisão arquivada pelo job, com ocorrências, bloqueantes, avisos e aceites por controlo. |
| [relatorios.zip](relatorios.zip) | Relatórios Bandit, SCA, Dockerfile, imagem e segredos, minimizados para o repositório. Conservam regras, pacotes, versões e gravidades. A política aplicada aos relatórios minimizados reproduz exatamente o `gates.json` arquivado. |
| [sbom.cdx.json](sbom.cdx.json) | SBOM CycloneDX 1.7 da imagem candidata, com 159 componentes. |
| [tests.xml](tests.xml) e [pytest-resumo.txt](pytest-resumo.txt) | JUnit sem o hostname temporário, e o resumo do pytest. |
| [testes-politica.txt](testes-politica.txt) | Saída dos 18 testes de `ci/gates.py`. |
| [trivy-versao.txt](trivy-versao.txt) e [bandit-versao.txt](bandit-versao.txt) | Versões das ferramentas e data da base de dados do Trivy. |

Para repetir a decisão, extrair `relatorios.zip` para uma pasta temporária e, na raiz do repositório, executar:

```sh
python ci/gates.py <pasta-temporária>/reports --excecoes ci/risk-acceptance.json
```

O código esperado é 1 (BLOQUEAR). Com `--excecoes ci/risk-acceptance.example.json`, as ocorrências B324 do Bandit aparecem como aceites, mas a decisão continua a ser BLOQUEAR por causa das restantes ocorrências.
