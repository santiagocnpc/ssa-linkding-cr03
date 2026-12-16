# Segurança de Software e Aplicacional · linkding v1.46.2

Este repositório contém a Parte II do projeto de 2026/2027. O Jenkins obtém o código do linkding, confirma a revisão, executa testes e analisa o código, as dependências, o Dockerfile e a imagem construída. A última etapa atribui uma etiqueta local à imagem que satisfaz os critérios de aceitação. O Change Request CR-03 é uma proposta arquitetural da Parte I.

## Executar com Docker Compose

Usar Docker Engine com o plugin Compose v2 ou posterior, ou Docker Desktop em modo de contentores Linux. Reservar espaço para imagens, cache de compilação e uma cópia temporária da imagem em formato tar. O primeiro arranque descarrega as imagens, plugins Jenkins e pacotes. A execução precisa de acesso HTTPS ao GitHub, Docker Hub, repositórios Debian, PyPI, npm, Astral, SQLite e aos repositórios da base de dados e das regras do Trivy. O repositório é público e não exige credenciais.

```sh
git clone https://github.com/santiagocnpc/ssa-linkding-cr03.git
cd ssa-linkding-cr03
docker version
docker compose version
docker compose config --quiet
docker compose up --build -d
docker compose ps
docker compose exec jenkins cat /var/jenkins_home/secrets/initialAdminPassword
```

Para executar a partir do ZIP, extrair os ficheiros e abrir o terminal na pasta que contém `compose.yaml`. Começar no comando `docker version`. A palavra-passe apresentada pelo último comando serve para o primeiro arranque.

1. Abrir [o Jenkins local](http://127.0.0.1:8080). Introduzir a palavra-passe inicial, concluir o assistente e criar o utilizador administrador. Os plugins necessários já estão incluídos na imagem. Se o assistente pedir plugins adicionais, usar a seleção manual e avançar com os já instalados.
2. Em **New Item**, criar um job do tipo **Pipeline** com o nome `linkding-cr03`. Em **Pipeline → Definition**, escolher **Pipeline script**. Copiar o conteúdo do ficheiro `Jenkinsfile` para **Script**, manter o sandbox Groovy ativo e guardar.
3. Selecionar **Build Now**. No modo local, o Compose disponibiliza ao Jenkins as cópias de `ci/` e `infra/` desta pasta. O código do linkding é obtido a cada execução. Jenkins, o daemon Docker e os contentores de teste têm papéis distintos. O daemon usa TLS e mantém os seus próprios volumes. O serviço `docker` requer modo privilegiado, pelo que esta configuração se destina a um laboratório local com jobs de confiança.
4. Abrir a execução e consultar **Console Output**, **Test Result** e **Build Artifacts**. Um resultado vermelho na etapa **Security gates** significa que a política decidiu bloquear a promoção. A falha de uma etapa anterior deve ser interpretada pelo respetivo log.

Para parar a infraestrutura e conservar os volumes, executar `docker compose down`. Para voltar a abrir a mesma instância, usar `docker compose up -d`.

## Executar a partir do GitHub

Na raiz do clone, criar um ficheiro local `.env` com a linha `CI_SOURCE_MODE=scm`. Reaplicar `docker compose up -d`. Como o repositório é público, não é necessária nenhuma credencial.

No job, escolher **Pipeline script from SCM → Git**. Indicar o URL `https://github.com/santiagocnpc/ssa-linkding-cr03.git`, deixar **Credentials** em *none*, definir a branch `*/main` e usar `Jenkinsfile` como **Script Path**. Guardar e selecionar **Build Now**. Neste modo, os scripts e as configurações vêm do checkout do job. Para executar após alterações, o job suporta a opção **Poll SCM** do Jenkins. Para regressar ao modo local, definir `CI_SOURCE_MODE=local`, reaplicar o Compose e voltar à definição **Pipeline script**.

## Etapas e critérios de aceitação

| Etapa | Controlo e decisão |
|---|---|
| Preparação | Confirma a tag `v1.46.2` e o commit `f279015767b734c8f9a17c402adaa68bcd9f8d90`. Uma revisão diferente ou uma falha nos testes da política interrompe o job. |
| SAST | O Bandit 1.9.4 analisa o Python em `bookmarks/`. Exclui testes e migrações para concentrar a triagem no código da aplicação. Uma ocorrência HIGH com confiança MEDIUM ou HIGH bloqueia a promoção. |
| Dependências | O Trivy 0.77.0 lê `uv.lock` e `package-lock.json`. A opção de inclusão das dependências de desenvolvimento está ativa para npm. A documentação, com um projeto npm independente, fica fora do âmbito da aplicação. HIGH e CRITICAL bloqueiam. |
| Infraestrutura | O Trivy avalia as instruções de `docker/default.Dockerfile`. Cada verificação com estado FAIL e gravidade HIGH ou CRITICAL bloqueia. |
| Segredos | O Trivy procura credenciais e chaves no código obtido (`secrets.json`). Um segredo HIGH ou CRITICAL bloqueia; qualquer outro segredo é sinalizado como AVISO. |
| Testes | Uma imagem de teste prepara Python 3.13.7, Node.js 22, dependências dos ficheiros de lock e pytest. O contentor executa `bookmarks/tests` com SQLite e produz JUnit XML. Uma falha impede o build da candidata. A suite E2E de navegador tem configuração própria no projeto original. |
| Artefacto | O Docker compila o alvo de produção `linkding`. O Trivy examina a imagem guardada em tar, incluindo pacotes Debian e Python. HIGH e CRITICAL bloqueiam. Gera também o SBOM CycloneDX `sbom.cdx.json`. |
| Decisão e promoção | O Jenkins aplica a política aos relatórios e ao registo `ci/risk-acceptance.json`. Ver a secção seguinte. Só PASSAR ou AVISO atribuem a etiqueta privada do daemon local `ssa-linkding:aceite-<identificador>` ao ID analisado. |

### Decisões dos security gates

| Código | Decisão | Estado no Jenkins | Promoção | Quando |
|---:|---|---|---|---|
| 0 | PASSAR | SUCCESS (verde) | Sim | Nenhuma ocorrência acima dos limiares e nada a sinalizar. |
| 3 | AVISO | UNSTABLE (amarelo) | Sim, com a decisão registada em `promocao.txt` | Nada bloqueia, mas há ocorrências que requerem análise (Trivy MEDIUM ou UNKNOWN, Bandit HIGH com confiança LOW ou MEDIUM com confiança MEDIUM/HIGH, qualquer segredo) ou ocorrências bloqueantes cobertas por uma aceitação de risco em vigor. |
| 1 | BLOQUEAR | FAILURE (vermelho) | Não | Pelo menos uma ocorrência bloqueante sem aceitação de risco válida. |
| 2 | ERRO | FAILURE (vermelho) | Não | Relatório ausente, ilegível ou com cobertura incompleta, ou registo de exceções inválido. Um erro de cobertura nunca pode ser aceite. |

A precedência é ERRO > BLOQUEAR > AVISO > PASSAR. O `gates.json` mostra, por controlo, as ocorrências, as bloqueantes, os avisos e os riscos aceites.

### Aceitação de risco

Uma ocorrência bloqueante só deixa de bloquear se constar de `ci/risk-acceptance.json` com todos os campos seguintes. O ficheiro entregue está vazio (`[]`): nenhum risco foi aceite na versão de referência. `ci/risk-acceptance.example.json` mostra o formato.

| Campo | Regra |
|---|---|
| `controlo` | `bandit`, `sca`, `iac`, `image` ou `secrets`. |
| `id` | Identificador da ocorrência: regra Bandit (ex.: `B324`), CVE/GHSA ou regra Trivy (ex.: `DS-0002`). |
| `pacote`, `local` | Opcionais. Restringem a exceção a um pacote ou ficheiro. |
| `justificacao` | Obrigatória, com pelo menos 30 caracteres: porque é que o risco é aceitável e o que obrigaria a revê-lo. |
| `responsavel` | Quem aprovou. |
| `aprovado_em`, `expira` | Datas `AAAA-MM-DD`. A validade máxima é de 30 dias para CRITICAL e 90 dias para HIGH. Uma exceção expirada, ainda não em vigor ou com validade excessiva fica sem efeito e a ocorrência volta a bloquear. |

Uma entrada inválida torna a decisão ERRO. As exceções que não correspondem a nenhuma ocorrência são listadas em `gates.json` para limpeza. Para demonstrar o mecanismo sem alterar o ficheiro real, usar os testes da política (`python -m unittest discover -s ci -p "test_*.py" -v`) ou correr o gate sobre os relatórios arquivados com `--excecoes ci/risk-acceptance.example.json`.

Antes de acrescentar uma exceção, confirmar a versão e o contexto do pacote ou da regra, documentar o impacto e, quando existir, a correção no projeto de origem. A aceitação é uma decisão do grupo, registada no Git com o autor do commit.

### Artefactos de uma execução

Em `reports/`, o Jenkins arquiva `revisao.txt`, versões das ferramentas e informação do Docker, hashes da configuração, `bandit.json`, `sca.json`, `iac.json`, `secrets.json`, o registo `risk-acceptance.json` aplicado, o relatório JUnit `tests.xml`, o log de testes, o ID da imagem, `image.json`, o SBOM `sbom.cdx.json` e a decisão `gates.json`. A existência de `promocao.txt` identifica a imagem aprovada. Se uma etapa falhar, o Jenkins arquiva os ficheiros já produzidos. O volume de Jenkins e as suas políticas de acesso protegem os relatórios e as credenciais.

### Resultados observados

O **pipeline corrigido** correu a 16 de dezembro de 2026, num Jenkins levantado de raiz com este `compose.yaml` (Docker Desktop em Windows). Passou os 18 testes da política e os **1 300 testes e 58 subtestes** da aplicação. Gerou também os novos artefactos `secrets.json` (sem segredos) e `sbom.cdx.json`. O gate decidiu BLOQUEAR, com 3, 26, 5 e 153 ocorrências bloqueantes no código, nas dependências, no Dockerfile e na imagem. A revisão do linkding era a mesma do build n.º 2. A diferença nas dependências e na imagem vem de uma base de vulnerabilidades mais recente e de pacotes Debian atualizados. [Evidência do pipeline corrigido](evidencia/ensaio-jenkins-corrigido/)

O **build Linux n.º 2** de `linkding-cr03` executou o Jenkinsfile completo em 9 min 19 s. O pytest passou os **1 300 testes e 58 subtestes** da aplicação. O Docker compilou a imagem candidata e o Trivy identificou 142 ocorrências HIGH e seis CRITICAL nessa imagem. O gate bloqueou a promoção. A execução anterior terminou durante a descarga de uma dependência de teste. A repetição usou uma cache de dependências, menor concorrência de downloads e a seleção das dependências da suite unitária. [Evidência do build Linux](evidencia/ensaio-linux/)

| Controlo do build n.º 2 | Ocorrências no relatório | Bloqueantes |
|---|---:|---:|
| Bandit no código Python | 18 | 3 |
| Trivy nos ficheiros de lock | 51 | 24 |
| Trivy no Dockerfile de produção | 5 | 5 |
| Trivy na imagem construída pelo Jenkins | 986 | 148 |

O histórico seguinte documenta o ensaio complementar que precedeu a execução integral em Linux. A comparação entre a imagem publicada pelo projeto e a candidata mostra por que motivo se deve registar o ID da imagem efetivamente analisada. O Dockerfile original instala pacotes do sistema a partir dos repositórios disponíveis no momento de cada build.

| Medição local em 11 de dezembro de 2026 | Resultado |
|---|---|
| Bandit na revisão fixada | 18 ocorrências em 6 664 linhas. Três atingem o limiar de bloqueio. |
| Trivy nos ficheiros de lock | npm tem 8 HIGH. uv tem 14 HIGH e 2 CRITICAL. O total bloqueante é 24. |
| Trivy no Dockerfile de produção | 25 verificações bem-sucedidas e cinco ocorrências HIGH. |
| Trivy na imagem oficial publicada para Linux/amd64 | 790 HIGH e 11 CRITICAL. Total bloqueante de 801 ocorrências entre pacotes Debian e Python. Digest do manifesto amd64 no JSON de medições. |
| Testes da aplicação executados localmente | No Windows/SQLite, os 41 testes dos módulos de saúde, partilha e permissões da API passaram em 15,66 s. Na suite completa, passaram 1 296 de 1 300 testes e 58 subtestes. Os quatro restantes falharam na limpeza de ficheiros temporários da suite SingleFile (`WinError 32`). A execução completa demorou 79,16 s. |
| Política e Jenkins | Nove testes unitários de política passaram. O linter do Jenkins 2.580.3 aceitou o Jenkinsfile. Um job complementar do Jenkins executou a política sobre os relatórios reais e arquivou a decisão de bloqueio. |

Dois dos três alertas HIGH do Bandit referem a regra B324. O código usa MD5 para identificar uma revisão do CSS personalizado e para derivar o nome de um ficheiro de pré-visualização. A triagem deve avaliar que conteúdo poderia ser confundido caso dois valores produzissem o mesmo identificador. No Dockerfile, quatro ocorrências da regra DS-0029 assinalam a instalação de pacotes recomendados pelo APT e a regra DS-0002 assinala o utilizador predefinido da imagem. Convém identificar em que etapa cada pacote permanece instalado e confirmar o utilizador efetivo em tempo de execução antes de decidir a correção.

As medições de segurança contam ocorrências por pacote, regra ou localização. Uma associação entre pacote e aviso necessita de triagem para determinar se a funcionalidade afetada está presente e acessível. Uma biblioteca detetada tanto no ficheiro de lock como na imagem pode aparecer em ambos os relatórios. A imagem usada no ensaio complementar foi descarregada do registo público. O job principal está configurado para analisar a sua própria compilação. As medições e capturas do ensaio local estão em [evidencia/](evidencia/). A data da base de vulnerabilidades e os hashes dos relatórios originais estão em [medicoes-locais.json](evidencia/medicoes-locais.json).

Para repetir a decisão sobre os dados observados, extrair [os relatórios locais sanitizados](evidencia/relatorios-locais.zip) para uma pasta temporária. A partir da raiz deste repositório, executar `python ci/gates.py caminho/para/reports`, indicando a pasta que contém os ficheiros `*.json` (o arquivo pode incluir uma subpasta `reports/`). O script grava `gates.json` nessa pasta, por isso não deve ser corrido diretamente sobre `evidencia/`. O resultado esperado é o código 1 com a decisão `BLOQUEAR`. Os builds n.º 1 e 2 são anteriores à introdução de AVISO, aceitação de risco, segredos e SBOM; a política atual reproduz as mesmas contagens bloqueantes (3, 24, 5 e 148) e acrescenta as contagens de avisos. Os relatórios conservam regras, pacotes, versões e gravidades. O ficheiro de contexto do arquivo identifica os campos removidos.

Para repetir a decisão do build n.º 2, usar o mesmo comando com os [relatórios sanitizados da imagem construída](evidencia/ensaio-linux/relatorios-linux.zip). O grupo pode repetir os testes dos limiares em qualquer máquina com Python 3, na raiz deste repositório.

```sh
python -m unittest discover -s ci -p "test_*.py" -v
```

## Relação com a Partilha Temporária de Bookmarks

Para o CR-03, SAST pode sinalizar algumas utilizações inseguras de primitivas em Python. A análise de dependências e de imagem acompanha bibliotecas de autenticação, o framework e a distribuição base. A eficácia do controlo de acesso depende do comportamento da aplicação. Numa implementação futura, os testes de integração devem verificar que só o proprietário gere o link, que cada bookmark tem no máximo um link ativo, que a capacidade só concede leitura e que expiração e revogação se aplicam inclusive perante pedidos concorrentes. A inspeção dos registos e da política de cache deve verificar que o URL de partilha não fica retido nem é propagado. O êxito dos testes da versão de referência não demonstra estes requisitos futuros.

| Ameaça / medida do CR-03 (Parte I) | Controlo do pipeline que contribui | Verificação adicional necessária |
|---|---|---|
| T1 · M7: URL de partilha em registos ou no `Referer` | Pesquisa de segredos (Trivy) deteta tokens escritos no código ou em ficheiros de configuração | Ensaio de integração que pede a rota com um token sintético e inspeciona os registos da aplicação e do proxy; verificação do cabeçalho `Referrer-Policy: no-referrer` (DAST ou teste HTTP) |
| T2, T5 · M2, M8: leitura limitada a um bookmark e aos campos aprovados | Testes da aplicação (`bookmarks/tests`), alargados com casos para P3/P4; o Bandit cobre padrões inseguros genéricos | Novos testes de autorização por objeto e de projeção de campos (resposta sem notas, etiquetas ou anexos) |
| T3 · M9: expiração e revogação sem cache | Nenhum automático na versão atual | Testes com relógio controlado (11:59:59 / 12:00:00) e verificação de `Cache-Control: no-store` através do proxy usado em produção |
| T4 · M10: no máximo uma ligação ativa | Nenhum automático na versão atual | Teste de concorrência contra PostgreSQL e SQLite com duas emissões simultâneas |
| T6 · M4: eventos de auditoria | Nenhum automático | Teste que confirma evento e alteração na mesma transação |
| T7 · M11: limites de leitura anónima | Nenhum automático | Ensaio de carga limitado (por exemplo, k6 ou Locust) que mede a latência da revogação |
| T8: enumeração do token | Análise de dependências e imagem acompanha a biblioteca criptográfica e o Django | Teste unitário do comprimento/entropia do token e do limite de pedidos |
| T9 · M12: XSS na vista anónima (`javascript:`) | Bandit (B308/B703, uso de `mark_safe`) | Teste que guarda um URL `javascript:` e confirma que a vista anónima não o torna clicável; DAST (OWASP ZAP baseline) sobre a candidata |
| A7 · M13: SSRF na recolha de metadados | Bandit (B310) e análise de dependências da biblioteca HTTP | Teste com destino interno (`127.0.0.1`, `169.254.169.254`) que confirma a recusa |
| Vulnerabilidades conhecidas em Django, PyJWT e pacotes Debian (todas) | SCA nos ficheiros de lock, análise da imagem e SBOM | Triagem e aceitação de risco documentada quando a correção não for possível |

## Versões e fontes

O Compose fixa os digests das ferramentas de base. A imagem Jenkins usa a versão 2.580.3 com JDK 21. As 67 entradas em `infra/plugins.txt` fixam os plugins do update center compatível. O cliente e o daemon Docker usam 29.3.0. O Dockerfile original do linkding conserva as referências de base do autor. Novos pacotes de sistema, novas regras e novas bases de vulnerabilidades podem alterar a compilação, a análise e a decisão entre execuções.

Implementação de referência e instruções de teste da versão analisada. [Release v1.46.2](https://github.com/sissbruecker/linkding/releases/tag/v1.46.2) · [CI de origem](https://github.com/sissbruecker/linkding/blob/f279015767b734c8f9a17c402adaa68bcd9f8d90/.github/workflows/main.yaml) · [Dockerfile de produção](https://github.com/sissbruecker/linkding/blob/f279015767b734c8f9a17c402adaa68bcd9f8d90/docker/default.Dockerfile)

Documentação técnica dos controlos e do executor. [Bandit](https://bandit.readthedocs.io/en/latest/man/bandit.html) · [Trivy](https://trivy.dev/docs/latest/) · [Jenkins Pipeline](https://www.jenkins.io/doc/book/pipeline/jenkinsfile/) · [Jenkins em Docker](https://www.jenkins.io/doc/book/installing/docker/)
