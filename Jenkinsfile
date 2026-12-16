pipeline {
    agent any
    options {
        skipDefaultCheckout(true)
        disableConcurrentBuilds()
        timeout(time: 90, unit: 'MINUTES')
        buildDiscarder(logRotator(numToKeepStr: '15'))
    }
    environment {
        UPSTREAM_TAG = 'v1.46.2'
        UPSTREAM_COMMIT = 'f279015767b734c8f9a17c402adaa68bcd9f8d90'
        TRIVY_NO_PROGRESS = 'true'
        TRIVY_TIMEOUT = '15m'
    }
    stages {
        stage('Preparação e revisão') {
            steps {
                deleteDir()
                script {
                    if (env.CI_SOURCE_MODE == 'scm') {
                        checkout scm
                    } else {
                        sh 'cp -R /opt/ssa-ci/ci /opt/ssa-ci/infra .'
                    }
                    env.RUN_KEY = sh(
                        script: 'printf "%s" "$BUILD_TAG" | sha256sum | cut -c1-16',
                        returnStdout: true
                    ).trim()
                }
                sh '''
                    set -eu
                    mkdir reports
                    git clone --quiet --depth 1 --branch "$UPSTREAM_TAG" https://github.com/sissbruecker/linkding.git src
                    git -C src rev-parse HEAD > reports/revisao.txt
                    test "$(cat reports/revisao.txt)" = "$UPSTREAM_COMMIT"
                    docker version > reports/docker.txt
                    docker buildx version >> reports/docker.txt
                    bandit --version > reports/bandit-versao.txt
                    cp infra/plugins.txt reports/plugins.txt
                    sha256sum ci/*.py ci/*.sh ci/*.json infra/*Dockerfile > reports/configuracao.sha256
                    python3 -m unittest discover -s ci -p 'test_*.py' -v > reports/testes-politica.txt 2>&1 || {
                        cat reports/testes-politica.txt
                        exit 1
                    }
                '''
            }
        }
        stage('Código, dependências e configuração') {
            steps {
                sh '''
                    set -eu
                    cd src
                    bandit -q -r bookmarks -x 'bookmarks/tests,bookmarks/tests_e2e,bookmarks/migrations' \
                        -f json -o ../reports/bandit.json --exit-zero
                    trivy fs --scanners vuln --skip-dirs docs --skip-dirs .venv --skip-dirs node_modules \
                        --include-dev-deps --list-all-pkgs --format json --output ../reports/sca.json .
                    trivy config --file-patterns 'dockerfile:default.Dockerfile' --include-non-failures \
                        --format json --output ../reports/iac.json docker/default.Dockerfile
                    trivy fs --scanners secret --skip-dirs .venv --skip-dirs node_modules \
                        --format json --output ../reports/secrets.json .
                    trivy --version > ../reports/trivy-versao.txt
                '''
            }
        }
        stage('Testes da aplicação') {
            steps {
                sh 'sh ci/test_application.sh'
            }
        }
        stage('Build e análise da imagem') {
            steps {
                sh '''
                    set -eu
                    docker build --file src/docker/default.Dockerfile --target linkding \
                        --tag "ssa-linkding:candidata-$RUN_KEY" src
                    docker image inspect "ssa-linkding:candidata-$RUN_KEY" --format '{{.Id}}' > reports/imagem-id.txt
                    docker image save --output candidate.tar "ssa-linkding:candidata-$RUN_KEY"
                    trivy image --input candidate.tar --scanners vuln --list-all-pkgs \
                        --format json --output reports/image.json
                    trivy image --input candidate.tar --format cyclonedx --output reports/sbom.cdx.json
                '''
            }
        }
        stage('Security gates') {
            steps {
                script {
                    // 0 PASSAR, 1 BLOQUEAR, 2 ERRO, 3 AVISO (ver ci/gates.py e README)
                    def code = sh(script: 'cp ci/risk-acceptance.json reports/ 2>/dev/null || true; python3 ci/gates.py reports --excecoes ci/risk-acceptance.json',
                                  returnStatus: true)
                    env.GATE_DECISION = ['0': 'PASSAR', '1': 'BLOQUEAR', '2': 'ERRO', '3': 'AVISO'][code.toString()] ?: 'ERRO'
                    if (code == 3) {
                        unstable('Security gates: AVISO. Há ocorrências a analisar ou riscos aceites; ver reports/gates.json.')
                    } else if (code != 0) {
                        error("Security gates: ${env.GATE_DECISION}. Promoção impedida; ver reports/gates.json.")
                    }
                }
            }
        }
        stage('Promoção local') {
            steps {
                sh '''
                    set -eu
                    id="$(cat reports/imagem-id.txt)"
                    docker tag "$id" "ssa-linkding:aceite-$RUN_KEY"
                    echo "ssa-linkding:aceite-$RUN_KEY $id decisao=$GATE_DECISION" > reports/promocao.txt
                '''
            }
        }
    }
    post {
        always {
            archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true, fingerprint: true
            script {
                if (fileExists('reports/tests.xml')) {
                    junit testResults: 'reports/tests.xml'
                }
            }
        }
        cleanup {
            sh '''
                rm -f candidate.tar
                if [ -n "${RUN_KEY:-}" ]; then
                    docker rm -f "ssa-testes-$RUN_KEY" >/dev/null 2>&1 || true
                    docker image rm "ssa-linkding:candidata-$RUN_KEY" "ssa-testes:$RUN_KEY" >/dev/null 2>&1 || true
                fi
            '''
        }
    }
}
