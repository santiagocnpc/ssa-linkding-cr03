# Execução integral do Jenkins em Linux

Em 11 de dezembro de 2026, o job `linkding-cr03` executou a revisão de referência em Linux/amd64. O build n.º 2 obteve o código, verificou o commit, realizou as análises estáticas, executou a suite da aplicação, compilou a imagem de produção e aplicou a política à imagem construída. Terminou em **9 min 19 s**, com **FAILURE** por decisão dos security gates. A etapa de promoção foi omitida.

![Estado e etapas do build n.º 2 no Jenkins](jenkins-linux.png)

| Ficheiro | Conteúdo |
|---|---|
| [execucao.json](execucao.json) | Número e duração do build, revisão da aplicação, hash do Jenkinsfile, ID da imagem e lista de artefactos arquivados. |
| [gates.json](gates.json) | Decisão arquivada pelo job. Três ocorrências de SAST, 24 de dependências, cinco de configuração e 148 da imagem ultrapassaram os limiares. |
| [tests-linux.xml](tests-linux.xml) e [pytest-resumo.txt](pytest-resumo.txt) | JUnit com o hostname temporário removido e resumo nativo. O atributo `tests="1358"` inclui os 58 subtestes, além dos 1 300 casos individuais. Todos passaram. |
| [testes-politica.txt](testes-politica.txt) | Saída original dos nove testes unitários de `ci/gates.py`. |
| [relatorios-linux.zip](relatorios-linux.zip) | Resultados Bandit, SCA, Dockerfile e imagem, minimizados para circulação no repositório. Conservam regras, inventário, versões e gravidades. A verificação após minimização reproduziu o gate de cada relatório original. |
| [trivy-versao.txt](trivy-versao.txt) e [bandit-versao.txt](bandit-versao.txt) | Versões efetivas das ferramentas e informação da base de dados Trivy. |

Para repetir a decisão sem reconstruir o projeto, extrair `relatorios-linux.zip` para uma pasta temporária e, na raiz do repositório, executar `python ci/gates.py <pasta-temporária>/reports`. O código esperado é 1. A política atual acrescenta contagens de avisos ao `gates.json`; as contagens bloqueantes coincidem com as arquivadas. Os originais completos foram arquivados pelo Jenkins. Os seus hashes SHA-256 constam de `execucao.json`.

O primeiro build foi interrompido durante a obtenção de Playwright pelo uv. O segundo build limitou a concorrência dos downloads, alargou o timeout e usou cache do uv. A imagem de testes omitiu Playwright, uma dependência da suite E2E de navegador. Todos os módulos da suite `bookmarks/tests` foram mantidos. A preparação do ensaio usou uma conta temporária e a criação automática do job. O conteúdo do Jenkinsfile executado é o do repositório.
