# Ensaios locais de 11 de dezembro de 2026

## Capturas

| Ficheiro | O que se observa |
|---|---|
| [Coleção do proprietário](colecao-local.png) | Após autenticação, o proprietário vê dois bookmarks. A indicação «Shared» aparece em «Bibliografia partilhada». «Plano de estudo» é privado. |
| [Lista pública](partilha-publica.png) | A mesma base de dados, aberta numa sessão de navegador sem autenticação. A ligação «Login» está visível e a lista apresenta apenas «Bibliografia partilhada». |
| [Resultado do job complementar em Jenkins](jenkins-gate.png) | A execução n.º 2 bloqueou a entrega segundo a política dos quatro controlos. A página mostra as contagens e os dois artefactos arquivados. |

## Aplicação de referência

O servidor de desenvolvimento executou a revisão `f279015767b734c8f9a17c402adaa68bcd9f8d90` em loopback, com Python 3.13.18, Django 6.0.7 e SQLite. Foi usada uma conta comum fictícia com as opções de partilha e de partilha pública ativas no perfil. O ensaio abrangeu login, criação e listagem de dois bookmarks. A recolha de metadados, as tarefas de fundo e os snapshots ficaram desativados durante as operações. O [registo das verificações](linkding.json) contém os códigos HTTP e os resultados observados.

Os três módulos de testes da versão analisada cobrem o estado do serviço, a vista de partilha e as permissões da API. O [relatório JUnit](testes-permissoes.xml) regista 41 testes concluídos, zero falhas, zero erros e zero omissões. O nome da máquina foi retirado dos metadados do XML.

Uma segunda execução abrangeu todos os 1 300 testes de `bookmarks/tests`, com quatro processos, SQLite e acesso de rede restrito a um proxy de loopback que recusava os pedidos. Passaram 1 296 testes e os 58 subtestes. Quatro testes de `test_singlefile_service.py` falharam na limpeza de ficheiros temporários, em 79,16 s de execução total. O método auxiliar retém o caminho devolvido por `tempfile.mkstemp` e deixa o descritor aberto. No Windows, `tearDown` recebeu `WinError 32` ao tentar remover esse ficheiro. O [JUnit da suite no Windows](suite-windows.xml) inclui os 1 358 registos (testes e subtestes), com o nome da máquina e os caminhos locais omitidos. Os 41 testes da primeira execução fazem parte desta suite.

### Reproduzir as duas vistas no navegador

Numa máquina Linux/amd64 com Docker, estes comandos arrancam a imagem oficial da versão analisada. O volume mantém os dados de demonstração e a porta fica acessível apenas no próprio computador.

```sh
docker volume create ssa-linkding-demo
docker run -d --name ssa-linkding-demo -p 127.0.0.1:19090:9090 -v ssa-linkding-demo:/etc/linkding/data sissbruecker/linkding@sha256:5e37e0c0a3cb915ab02e432a0c4026e8ad8b3a0f27c9ca9b7cc4feff7d2eefce
docker exec -it ssa-linkding-demo python manage.py createsuperuser
```

Após o arranque, criar uma conta de ensaio sem privilégios de administração no [painel Django](http://127.0.0.1:19090/admin/). Entrar no [linkding local](http://127.0.0.1:19090/) com essa conta e ativar a partilha e a partilha pública nas definições do perfil. Criar «Plano de estudo» como privado e marcar apenas «Bibliografia partilhada» como partilhado. Abrir [a lista partilhada](http://127.0.0.1:19090/bookmarks/shared) numa janela privada, sem sessão iniciada. A conta proprietária vê os dois itens e a janela privada vê um. Para parar e voltar a abrir esta instância, usar `docker stop ssa-linkding-demo` e `docker start ssa-linkding-demo`.

## Pipeline

O [linter declarativo oficial](linter.txt) validou o Jenkinsfile no Jenkins 2.580.3, com os 67 plugins do manifesto ativos. O CLI oficial Docker Compose v5.8.1 aceitou a configuração através de `docker compose config --quiet` e enumerou os serviços `docker` e `jenkins`.

O [registo do job complementar](jenkins.json) inclui o resumo SHA-256 do Jenkinsfile validado, as decisões da política e os artefactos produzidos. O job executou `ci/gates.py` sobre quatro relatórios reais já produzidos. Para o controlo da imagem foi usado o relatório da imagem de referência publicada no registo. O pipeline de entrega analisa a imagem que ele próprio constrói. A execução integral desse fluxo exige um motor Docker com suporte para contentores Linux.
