import re
from pathlib import Path


def test_readme_does_not_instruct_demo_to_start_local_benchmark_supervisor() -> None:
    root = Path(__file__).parents[3]
    documents = [
        (root / "README.md").read_text(encoding="utf-8"),
        (root / "PROJECT_HANDOVER.md").read_text(encoding="utf-8"),
    ]

    for document in documents:
        assert not re.search(
            r"(?is)docker compose.{0,180}?--profile\s+benchmarking\s+up",
            document,
        )

    readme = documents[0]
    assert "not available in the demo" in readme
    assert "separately administered sandbox VM/host" in readme


def test_demo_documentation_describes_project_scoped_isolation_and_worker_limit() -> None:
    root = Path(__file__).parents[3]
    readme = (root / "README.md").read_text(encoding="utf-8")
    handover = (root / "PROJECT_HANDOVER.md").read_text(encoding="utf-8")

    assert "pqcguard-demo_postgres-data" in readme
    assert "distinct demo-only database name" in readme
    assert "pqcguard-demo_app-network" in readme
    assert "pqcguard-demo_proxy-network" in readme
    assert "PROXY_NETWORK_SUBNET=172.31.0.0/24" in readme
    assert "TRUSTED_PROXY_CIDRS=172.31.0.10/32" in readme
    assert "NGINX_PORT=8090" in readme
    assert "does not verify assessment-worker availability" in readme
    assert (
        "no assessment-worker or benchmark-supervisor container was present"
        in handover.lower()
    )


def test_local_lab_docs_keep_the_http_only_scope_and_deployment_state_clear() -> None:
    root = Path(__file__).parents[3]
    readme = (root / "README.md").read_text(encoding="utf-8")
    handover = (root / "PROJECT_HANDOVER.md").read_text(encoding="utf-8")

    for document in (readme, handover):
        assert "172.29.0.0/24" in document
        assert "172.29.0.10" in document
        assert "TLS" in document
        assert "not deployed" in document.lower()
        assert "arbitrary" in document.lower()
        assert "url" in document.lower()

    assert "docker network connect --ip 172.28.0.10" in readme
    assert "172.28.0.0/24" in readme
    assert "0014_local_lab_assessments" in readme
    assert "0014_local_lab_assessments" in handover
    environment_example = (root / ".env.example").read_text(encoding="utf-8")
    assert "LOCAL_LAB_MAX_RESPONSE_HEADER_BYTES=65536" in environment_example
