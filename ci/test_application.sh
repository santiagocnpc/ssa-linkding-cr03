#!/bin/sh
set -eu

docker build --file infra/Test.Dockerfile --tag "ssa-testes:$RUN_KEY" src
container="ssa-testes-$RUN_KEY"
docker create --network none --name "$container" "ssa-testes:$RUN_KEY" >/dev/null
docker start "$container" >/dev/null
test_status="$(docker wait "$container")"
docker logs "$container" > reports/pytest.log 2>&1
docker cp "$container:/tmp/junit.xml" reports/tests.xml
if [ "$test_status" != 0 ]; then
    tail -n 40 reports/pytest.log
    exit 1
fi
